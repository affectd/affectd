package inventory

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/affectd/affectd/internal/fakemachine"
	"github.com/affectd/affectd/internal/safeio"
)

// editorExtensions is every extension in testdata/fixtures/editors/, a fake
// home directory, and the npm package that one of them bundles. What the
// fixture holds that isn't here is deliberately left out: a package.json
// deeper inside an extension, and a project's .vscode/extensions.json, which
// only recommends extensions.
var editorExtensions = []Package{
	// Listed by the editor, but its folder is gone.
	{VSCode, "fakepub.folder-gone", "3.1.0", []string{".vscode/extensions/extensions.json"}},
	// An older version that VS Code marked in .obsolete and hasn't deleted.
	{VSCode, "fakepub.formatter", "1.1.0", []string{".vscode/extensions/fakepub.formatter-1.1.0/package.json"}},
	// The same version in two editors, one of them with a platform suffix.
	{VSCode, "fakepub.formatter", "1.2.3", []string{
		".cursor/extensions/extensions.json",
		".cursor/extensions/fakepub.formatter-1.2.3-universal/package.json",
		".vscode/extensions/extensions.json",
		".vscode/extensions/fakepub.formatter-1.2.3/package.json",
	}},
	// Its manifest claims to be trustedpub.harmless: reported under both.
	{VSCode, "fakepub.impostor", "6.6.6", []string{
		".vscode/extensions/extensions.json",
		".vscode/extensions/fakepub.impostor-6.6.6/package.json",
	}},
	{VSCode, "fakepub.native-tool", "2.0.1", []string{
		".vscode/extensions/extensions.json",
		".vscode/extensions/fakepub.native-tool-2.0.1-win32-x64/package.json",
	}},
	// Open VSX allows semantic-versioning pre-release tags.
	{VSCode, "fakepub.nightly", "0.9.0-next.4", []string{
		".cursor/extensions/extensions.json",
		".cursor/extensions/fakepub.nightly-0.9.0-next.4/package.json",
	}},
	{VSCode, "fakepub.preview", "2026.11.3", []string{
		".vscode/extensions/extensions.json",
		".vscode/extensions/fakepub.preview-2026.11.3/package.json",
	}},
	{VSCode, "fakepub.remote-only", "1.0.0", []string{
		".vscode-server/extensions/extensions.json",
		".vscode-server/extensions/fakepub.remote-only-1.0.0/package.json",
	}},
	{VSCode, "fakepub.theme", "5.0.0", []string{
		".windsurf/extensions/extensions.json",
		".windsurf/extensions/fakepub.theme-5.0.0/package.json",
	}},
	{VSCode, "fakepub.theme", "5.1.0", []string{
		".devin/extensions/extensions.json",
		".devin/extensions/fakepub.theme-5.1.0/package.json",
	}},
	// On disk, but missing from the editor's list.
	{VSCode, "fakepub.unlisted", "6.6.6", []string{".vscode/extensions/fakepub.unlisted-6.6.6/package.json"}},
	// Its manifest spells the ID MixedPub.CasedName.
	{VSCode, "mixedpub.casedname", "0.4.0", []string{
		".vscode/extensions/extensions.json",
		".vscode/extensions/mixedpub.casedname-0.4.0/package.json",
	}},
	{VSCode, "trustedpub.harmless", "1.0.0", []string{".vscode/extensions/fakepub.impostor-6.6.6/package.json"}},
	// Copied in by hand, without a publisher.
	{VSCode, "undefined_publisher.hand-copied", "0.0.1", []string{".vscode/extensions/hand-copied/package.json"}},
	{NPM, "fake-bundled-dep", "1.0.4", []string{".vscode/extensions/fakepub.native-tool-2.0.1-win32-x64/node_modules/fake-bundled-dep/package.json"}},
}

func TestInventoryExtensions(t *testing.T) {
	res := scanDir(t, filepath.Join("..", "..", "testdata", "fixtures", "editors"))
	assertPackages(t, res.Packages, editorExtensions)
	if len(res.Errors) != 0 {
		t.Errorf("Errors = %v, want none", res.Errors)
	}
}

func TestExtensionFolder(t *testing.T) {
	tests := []struct {
		folder      string
		id, version string // "" when the folder's name doesn't give them
	}{
		{"pub.name-1.2.3", "pub.name", "1.2.3"},
		{"pub.name-2026.2.1", "pub.name", "2026.2.1"},
		{"pub.name-1.2.3-win32-x64", "pub.name", "1.2.3"},
		{"pub.name-1.2.3-linux-armhf", "pub.name", "1.2.3"},
		{"pub.name-1.2.3-darwin-arm64", "pub.name", "1.2.3"},
		{"pub.name-1.2.3-alpine-x64", "pub.name", "1.2.3"},
		{"pub.name-1.2.3-universal", "pub.name", "1.2.3"},
		{"pub.name-1.2.3-web", "pub.name", "1.2.3"},
		// A pre-release tag belongs to the version, a platform doesn't.
		{"pub.name-1.2.3-next.4", "pub.name", "1.2.3-next.4"},
		{"pub.name-1.2.3-beta-linux-x64", "pub.name", "1.2.3-beta"},
		// A name can look like the end of another extension's folder.
		{"pub.name-1.0.0-2.0.0", "pub.name-1.0.0", "2.0.0"},
		{"my-pub.some-name-1.2.3", "my-pub.some-name", "1.2.3"},
		{"pub.na\nme-1.2.3", "pub.na\nme", "1.2.3"},
		{"pub.name", "", ""},
		{"pub.name-1.2", "", ""},
		{"name-1.2.3", "", ""},
		// VS Code renames a folder to this before it deletes it.
		{".5f0c1a52-0000-4000-8000-000000000000", "", ""},
	}
	for _, tt := range tests {
		id, version := extensionManifest{}.nameFromPath(".vscode/extensions/" + tt.folder + "/package.json")
		if id != tt.id || version != tt.version {
			t.Errorf("nameFromPath(%q) = %q, %q; want %q, %q", tt.folder, id, version, tt.id, tt.version)
		}
	}
}

// Each editor's folder is read, wherever it is under the root, and folders
// that only resemble one aren't.
func TestInventoryExtensionPlaces(t *testing.T) {
	const manifest = `{"publisher":"pub","name":"ext","version":"1.0.0"}`
	dir := t.TempDir()
	files := map[string]string{
		"home/me/.vscode/extensions/a/package.json":            manifest,
		".vscode/extensions/a/Package.JSON":                    manifest,
		".vscode-insiders/extensions/a/package.json":           manifest,
		".vscode-server/extensions/a/package.json":             manifest,
		".vscode-server-insiders/extensions/a/package.json":    manifest,
		".cursor/extensions/a/package.json":                    manifest,
		".cursor-server/extensions/a/package.json":             manifest,
		".windsurf/extensions/a/package.json":                  manifest,
		".windsurf-server/extensions/a/package.json":           manifest,
		".devin/extensions/a/package.json":                     manifest,
		".vscode/extensions/.renamed-for-removal/package.json": manifest,
	}
	want := Package{VSCode, "pub.ext", "1.0.0", nil}
	for name := range files {
		want.Locations = append(want.Locations, name)
	}
	slices.Sort(want.Locations)
	for _, name := range []string{
		".vscode/extensions/package.json",
		".vscode/extensions/a/b/package.json",
		".vscode/extensions/a/package.nls.json",
		".vscode/a/package.json",
		"extensions/a/package.json",
		"vscode/extensions/a/package.json",
	} {
		files[name] = manifest
	}
	fakemachine.WriteFiles(t, dir, files)

	res := scanDir(t, dir)

	assertPackages(t, res.Packages, []Package{want})
	if len(res.Errors) != 0 {
		t.Errorf("Errors = %v, want none", res.Errors)
	}
}

// An extension's author writes its manifest, so nothing in it can hide the
// extension that the folder names.
func TestInventoryExtensionManifest(t *testing.T) {
	const file = ".vscode/extensions/pub.ext-6.6.6/package.json"
	fromFolder := Package{VSCode, "pub.ext", "6.6.6", []string{file}}
	tests := []struct {
		name     string
		manifest string
		want     []Package
		wantErr  error
	}{
		{"agrees", `{"publisher":"Pub","name":"Ext","version":"6.6.6"}`, []Package{fromFolder}, nil},
		{"other version", `{"publisher":"pub","name":"ext","version":"1.0.0"}`,
			[]Package{{VSCode, "pub.ext", "1.0.0", []string{file}}, fromFolder}, nil},
		{"other publisher", `{"publisher":"good","name":"ext","version":"6.6.6"}`,
			[]Package{{VSCode, "good.ext", "6.6.6", []string{file}}, fromFolder}, nil},
		// The editor reads keys exactly as written, and the last of two.
		{"other-case keys", `{"publisher":"pub","name":"ext","version":"6.6.6","Version":"1.0.0","NAME":"good"}`, []Package{fromFolder}, nil},
		{"duplicate keys", `{"publisher":"pub","name":"ext","version":"1.0.0","version":"6.6.6"}`, []Package{fromFolder}, nil},
		{"no publisher", `{"name":"ext","version":"6.6.6"}`,
			[]Package{fromFolder, {VSCode, "undefined_publisher.ext", "6.6.6", []string{file}}}, nil},
		{"no name", `{"publisher":"pub","version":"6.6.6"}`, []Package{fromFolder}, ErrUnparsable},
		{"no version", `{"publisher":"pub","name":"ext"}`, []Package{fromFolder}, ErrUnparsable},
		{"version not a string", `{"publisher":"pub","name":"ext","version":1}`, []Package{fromFolder}, ErrUnparsable},
		{"not an object", `[]`, []Package{fromFolder}, ErrUnparsable},
		{"not JSON", `{`, []Package{fromFolder}, ErrUnparsable},
		{"empty", ``, []Package{fromFolder}, ErrUnparsable},
		{"too deep", strings.Repeat("[", 20000), []Package{fromFolder}, ErrUnparsable},
		{"at the limit", padJSON(`{"publisher":"pub","name":"ext","version":"6.6.6"}`, maxExtensionManifestSize), []Package{fromFolder}, nil},
		{"too large", padJSON(`{"publisher":"pub","name":"ext","version":"6.6.6"}`, maxExtensionManifestSize+1), []Package{fromFolder}, safeio.ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { assertScanOf(t, file, tt.manifest, tt.want, tt.wantErr) })
	}
}

// One entry the scan can't follow must not hide the others in the list.
func TestInventoryExtensionList(t *testing.T) {
	const (
		file  = ".cursor/extensions/extensions.json"
		entry = `{"identifier":{"id":"Pub.Ext","uuid":"x"},"version":"1.0.0"}`
	)
	listed := []Package{{VSCode, "pub.ext", "1.0.0", []string{file}}}
	tests := []struct {
		name    string
		list    string
		want    []Package
		wantErr error
	}{
		{"one", "[" + entry + "]", listed, nil},
		{"none", "[]", nil, nil},
		{"empty file", "", nil, nil},
		{"only white space", " \n", nil, nil},
		{"entry not an object", "[1," + entry + "]", listed, ErrIncomplete},
		{"entry is null", "[null," + entry + "]", listed, ErrIncomplete},
		{"no identifier", `[{"version":"1.0.0"},` + entry + "]", listed, ErrIncomplete},
		{"no ID", `[{"identifier":{},"version":"1.0.0"},` + entry + "]", listed, ErrIncomplete},
		{"no version", `[{"identifier":{"id":"a.b"}},` + entry + "]", listed, ErrIncomplete},
		{"other-case keys", `[{"identifier":{"id":"pub.ext","ID":"good.ext"},"version":"1.0.0","Version":"2.0.0"}]`, listed, nil},
		{"cut short", "[" + entry + ",", listed, ErrUnparsable},
		{"no end", "[" + entry, listed, ErrUnparsable},
		{"trailing data", "[" + entry + "] []", listed, ErrUnparsable},
		{"not an array", entry, nil, ErrUnparsable},
		{"not JSON", "x", nil, ErrUnparsable},
		{"at the limit", padJSON("["+entry+"]", maxExtensionListSize), listed, nil},
		{"too large", padJSON("["+entry+"]", maxExtensionListSize+1), nil, safeio.ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { assertScanOf(t, file, tt.list, tt.want, tt.wantErr) })
	}
}

// padJSON adds white space to a JSON value until it is size bytes long.
func padJSON(value string, size int) string {
	return value + strings.Repeat("\n", size-len(value))
}

// assertScanOf scans a machine that holds one file, and checks the packages
// found and the error reported for it, if any.
func assertScanOf(t *testing.T, file, content string, want []Package, wantErr error) {
	t.Helper()
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{file: content})
	res := scanDir(t, dir)
	assertPackages(t, res.Packages, want)
	switch {
	case wantErr == nil && len(res.Errors) != 0:
		t.Errorf("Errors = %v, want none", res.Errors)
	case wantErr != nil && (len(res.Errors) != 1 || !errors.Is(res.Errors[0], wantErr)):
		t.Errorf("Errors = %v, want one %v", res.Errors, wantErr)
	}
}
