package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	scalibrinv "github.com/google/osv-scalibr/inventory"
)

// The worst case of one crafted file at these limits takes under 3 seconds and
// 70 MB. It was measured on generated files packed with the smallest possible
// entries.
const (
	// maxExtensionListSize holds several thousand extensions, at under a
	// kilobyte each.
	maxExtensionListSize = 4 << 20
	// maxExtensionManifestSize is larger than maxManifestSize because an
	// extension's package.json also declares every command, menu and setting
	// it adds. Popular ones are over 1 MB.
	maxExtensionManifestSize = 4 << 20
)

// editorFolders are the folders in a home directory whose "extensions" folder
// an editor installs into. The "-server" ones are on machines that an editor
// connects to, which include WSL and containers.
var editorFolders = map[string]bool{
	".vscode":                 true,
	".vscode-insiders":        true,
	".vscode-server":          true,
	".vscode-server-insiders": true,
	".cursor":                 true,
	".cursor-server":          true,
	".windsurf":               true,
	".windsurf-server":        true,
	// Windsurf is now called Devin Desktop. It installs here, and still
	// reads .windsurf.
	".devin": true,
}

// extensionExtractors returns the extractors for editor extensions: the
// editor's own list of what it installed, and each extension's folder.
//
// The two can disagree, and so can a folder's name and the package.json in it,
// which the extension's author writes. Every extension that any of them names
// is reported, so none can hide one that another shows. That includes folders
// missing from the list, such as an extension that belongs to another profile,
// or one that was removed and whose code is still on disk.
//
// SCALIBR's extractor isn't used: it reads only VS Code's list, never the
// folders, and drops the whole list for one bad entry.
func extensionExtractors() []ecosystemExtractor {
	return []ecosystemExtractor{
		{fileExtractor: extensionList{}, ecosystem: VSCode, maxSize: maxExtensionListSize},
		{fileExtractor: extensionManifest{}, ecosystem: VSCode, maxSize: maxExtensionManifestSize},
	}
}

// isExtensionsDir reports whether an editor installs extensions into dir.
func isExtensionsDir(dir string) bool {
	return path.Base(dir) == "extensions" && editorFolders[path.Base(path.Dir(dir))]
}

// extensionList reads extensions.json, an array in which the editor records
// each extension that it installed.
type extensionList struct{}

func (extensionList) Name() string { return "affectd/editor-extension-list" }

// FileRequired leaves out a project's .vscode/extensions.json, which only
// recommends extensions.
func (extensionList) FileRequired(api filesystem.FileAPI) bool {
	p := api.Path()
	return path.Base(p) == "extensions.json" && isExtensionsDir(path.Dir(p))
}

func (extensionList) Extract(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	var inv scalibrinv.Inventory
	dec := json.NewDecoder(input.Reader)
	start, err := dec.Token()
	if errors.Is(err, io.EOF) {
		return inv, nil // VS Code takes an empty file for an empty list
	}
	if err != nil {
		return inv, err
	}
	if start != json.Delim('[') {
		return inv, errNotList
	}
	var incomplete error
	for dec.More() {
		var entry json.RawMessage
		if err := dec.Decode(&entry); err != nil {
			return inv, err
		}
		if p := listedExtension(entry); p != nil {
			inv.Packages = append(inv.Packages, p)
		} else {
			incomplete = ErrIncomplete
		}
	}
	if _, err := dec.Token(); err != nil { // the closing bracket
		return inv, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return inv, errNotList
	}
	return inv, incomplete
}

var errNotList = errors.New("extensions.json is not one array")

// listedExtension returns the extension in one entry of extensions.json, or
// nil if the entry doesn't name one.
func listedExtension(entry json.RawMessage) *extractor.Package {
	var fields, identifier map[string]json.RawMessage
	if json.Unmarshal(entry, &fields) != nil || json.Unmarshal(fields["identifier"], &identifier) != nil {
		return nil
	}
	id, version := stringField(identifier, "id"), stringField(fields, "version")
	if id == "" || version == "" {
		return nil
	}
	return &extractor.Package{Name: id, Version: version}
}

// extensionManifest reads the package.json of an extension's folder.
type extensionManifest struct{}

func (extensionManifest) Name() string { return "affectd/editor-extension-manifest" }

// FileRequired accepts every folder in an extensions folder, whatever its
// name. It ignores the case of "package.json", because on Windows and macOS
// the editor also reads a file that an extension spelled differently.
func (extensionManifest) FileRequired(api filesystem.FileAPI) bool {
	p := api.Path()
	return strings.EqualFold(path.Base(p), "package.json") && isExtensionsDir(path.Dir(path.Dir(p)))
}

// Extract reports the extension under the ID and version in its folder's name,
// which the editor chose when it installed the extension, and under those in
// the manifest, which the editor goes by when it runs it. They are normally the
// same.
func (m extensionManifest) Extract(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	var inv scalibrinv.Inventory
	if id, version := m.nameFromPath(input.Path); version != "" {
		inv.Packages = append(inv.Packages, &extractor.Package{Name: id, Version: version})
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return inv, err
	}
	name, version := stringField(fields, "name"), stringField(fields, "version")
	if name == "" || version == "" {
		return inv, errNoIdentity
	}
	publisher := stringField(fields, "publisher")
	if publisher == "" {
		publisher = "undefined_publisher" // as VS Code does
	}
	inv.Packages = append(inv.Packages, &extractor.Package{Name: publisher + "." + name, Version: version})
	return inv, nil
}

var errNoIdentity = errors.New("package.json has no name or no version")

// extensionFolder matches the folder of an installed extension,
// publisher.name-version or publisher.name-version-platform, and captures the
// ID and the version. The version can have a pre-release tag, which Open VSX
// allows, so only what looks like a platform is taken for one.
var extensionFolder = regexp.MustCompile(`(?s)^([^.]+\..+)-(\d+\.\d+\.\d+.*?)(?:-(?:(?:win32|linux|alpine|darwin)-\w+|web|universal|unknown|undefined))?$`)

// nameFromPath returns nothing for a folder that the editor didn't name, such
// as one that was copied in by hand.
func (extensionManifest) nameFromPath(p string) (id, version string) {
	m := extensionFolder.FindStringSubmatch(path.Base(path.Dir(p)))
	if m == nil {
		return "", ""
	}
	return m[1], m[2]
}
