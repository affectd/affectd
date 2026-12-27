package inventory

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path"
	"regexp"
	"slices"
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

// editorFolders are the folders whose "extensions" folder an editor installs
// into. They are normally in a home directory, but are matched anywhere under
// the scan root, which can hold several homes. The "-server" ones are on
// machines that an editor connects to, which include WSL and containers.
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
// editor's own list of what it installed, and each extension's package.json.
// The scanner also reports what the extension's folder is named after, with
// namedByFolder.
//
// The three can disagree, and the extension's author writes the package.json.
// Every extension that any of them names is reported, so none can hide one
// that another shows. That includes folders missing from the list, such as an
// extension that belongs to another profile, or one that was removed and whose
// code is still on disk.
//
// These are affectd's own rather than SCALIBR's, to cover the folders as well
// as the list, and the other editors built on VS Code.
func extensionExtractors() []ecosystemExtractor {
	return []ecosystemExtractor{
		{fileExtractor: extensionList{}, ecosystem: VSCode, maxSize: maxExtensionListSize},
		{fileExtractor: extensionManifest{}, ecosystem: VSCode, maxSize: maxExtensionManifestSize},
	}
}

// isEditorFolder reports whether dir is one of editorFolders. Like
// isExtensionsDir, it ignores case: on Windows and macOS the editor still
// finds a folder that was renamed to another case.
func isEditorFolder(dir string) bool {
	return editorFolders[toLower(path.Base(dir))]
}

// isExtensionsDir reports whether an editor installs extensions into dir.
func isExtensionsDir(dir string) bool {
	return strings.EqualFold(path.Base(dir), "extensions") && isEditorFolder(path.Dir(dir))
}

// linkHidesExtensions reports whether a link at p can lead to extensions that
// the scan misses. They are recognised by the editor's path to them, and the
// walk reaches the link's target under another path, if at all.
func linkHidesExtensions(p string) bool {
	return isEditorFolder(p) || isExtensionsDir(p) || isExtensionsDir(path.Dir(p))
}

// inEditorFolder reports whether p is an editor's folder, its extensions folder
// or anything below that, where a scan that starts at p wouldn't recognise the
// extensions.
func inEditorFolder(p string) bool {
	for dir := p; dir != path.Dir(dir); dir = path.Dir(dir) {
		if isExtensionsDir(dir) {
			return true
		}
	}
	return isEditorFolder(p)
}

// extensionList reads extensions.json, an array in which the editor records
// each extension that it installed.
type extensionList struct{}

func (extensionList) Name() string { return "affectd/editor-extension-list" }

// FileRequired leaves out a project's .vscode/extensions.json, which only
// recommends extensions.
func (extensionList) FileRequired(api filesystem.FileAPI) bool {
	p := api.Path()
	return strings.EqualFold(path.Base(p), "extensions.json") && isExtensionsDir(path.Dir(p))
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
		p, complete := listedExtension(entry)
		if p != nil {
			inv.Packages = append(inv.Packages, p)
		}
		if !complete {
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
// nil if the entry doesn't name one. Its version is empty if the entry doesn't
// give it. An entry is complete if it gives both, and the scan looks at the
// folder that it points to.
func listedExtension(entry json.RawMessage) (p *extractor.Package, complete bool) {
	var fields, identifier map[string]json.RawMessage
	if json.Unmarshal(entry, &fields) != nil || json.Unmarshal(fields["identifier"], &identifier) != nil {
		return nil, false
	}
	id, version := stringField(identifier, "id"), cleanVersion(stringField(fields, "version"))
	if id == "" {
		return nil, false
	}
	return &extractor.Package{Name: id, Version: version}, version != "" && !isElsewhere(fields)
}

// isElsewhere reports whether the editor loads the extension in this entry of
// extensions.json from anywhere but a folder directly inside the list's own.
// The editor gives every extension there a relativeLocation, which is the
// folder's name, so an entry with only the address in location is elsewhere.
// VS Code briefly wrote the name in location instead. It doesn't load an entry
// that has neither.
func isElsewhere(entry map[string]json.RawMessage) bool {
	folder := cmp.Or(stringField(entry, "relativeLocation"), stringField(entry, "location"))
	if folder == "" {
		_, ok := entry["location"]
		return ok
	}
	// Windows also takes a backslash as a separator, and ignores dots and
	// spaces at the end of a name. Only "." and ".." lead out without one.
	return strings.ContainsAny(folder, `/\`) || strings.Trim(folder, ". ") == ""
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

// Extract reports the extension under the ID and version that the editor goes
// by when it runs it. If the manifest gives no version, it reports the ID
// without one, unless the folder's name already says which version it is.
func (extensionManifest) Extract(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return scalibrinv.Inventory{}, err
	}
	name, version := stringField(fields, "name"), cleanVersion(stringField(fields, "version"))
	if name == "" {
		return scalibrinv.Inventory{}, errNoName
	}
	publisher := stringField(fields, "publisher")
	if publisher == "" {
		publisher = "undefined_publisher" // as VS Code does
	}
	id := publisher + "." + name
	if version == "" {
		err = errNoVersion
		inFolder := func(p Package) bool { return p.Name == VSCode.normalize(id) }
		if slices.ContainsFunc(namedByFolder(path.Dir(input.Path)), inFolder) {
			return scalibrinv.Inventory{}, err
		}
	}
	return scalibrinv.Inventory{Packages: []*extractor.Package{{Name: id, Version: version}}}, err
}

var errNoName = errors.New("package.json has no name")

// These ignore case for the same reason as isEditorFolder.
var (
	// removedSuffix is what VS Code adds to a folder's name before it deletes
	// the folder. One stays behind if the deletion is interrupted.
	removedSuffix = regexp.MustCompile(`(?i)\.-?[0-9a-f]+\.vsctmp$`)
	// platformSuffix is the platform that a folder's name ends in if the
	// extension has a build for each. It lists the ones that VS Code has, or
	// had, because any other suffix is a pre-release tag, which Open VSX
	// allows, and belongs to the version. A tag spelled like a platform isn't
	// lost: Open VSX gives every extension a platform, so the folder of
	// version 1.2.3-web ends in -web-universal.
	platformSuffix = regexp.MustCompile(`(?i)-(?:(?:win32|linux|alpine|darwin)-(?:x64|arm64|armhf|ia32)|web|universal|unknown|undefined)$`)
	// versionStart matches where a version can start in a folder's name,
	// with the prefixes that cleanVersion removes.
	versionStart = regexp.MustCompile(`(?i)-[v=\s\v\x{85}\p{Z}\x{feff}]*\d+\.\d+\.\d+`)
)

// namedByFolder returns the extension that the folder at the slash-separated
// path p is named after, if an editor installed one there. The editor names
// the folder publisher.name-version or publisher.name-version-platform, so an
// extension can't hide by changing, removing or replacing its own files.
//
// Both a name and a pre-release tag can look like a version, so pub.x-1.0.0-2.0.0
// can be two extensions. Both are returned, as nothing in the folder's name
// tells which it is.
func namedByFolder(p string) []Package {
	if !isExtensionsDir(path.Dir(p)) {
		return nil
	}
	folder := removedSuffix.ReplaceAllString(path.Base(p), "")
	folder = platformSuffix.ReplaceAllString(folder, "")
	var pkgs []Package
	for _, m := range versionStart.FindAllStringIndex(folder, -1) {
		id, version, _ := identity(&extractor.Package{Name: folder[:m[0]], Version: folder[m[0]+1:]})
		if publisher, name, _ := strings.Cut(id, "."); publisher != "" && name != "" {
			pkgs = append(pkgs, Package{Ecosystem: VSCode, Name: VSCode.normalize(id), Version: version})
		}
	}
	return pkgs
}
