package inventory

import (
	"errors"
	"os"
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
	{VSCode, "fakepub.formatter", "1.1.0", []string{".vscode/extensions/fakepub.formatter-1.1.0", ".vscode/extensions/fakepub.formatter-1.1.0/package.json"}},
	// The same version in two editors, one of them with a platform suffix.
	{VSCode, "fakepub.formatter", "1.2.3", []string{
		".cursor/extensions/extensions.json",
		".cursor/extensions/fakepub.formatter-1.2.3-universal",
		".cursor/extensions/fakepub.formatter-1.2.3-universal/package.json",
		".vscode/extensions/extensions.json",
		".vscode/extensions/fakepub.formatter-1.2.3",
		".vscode/extensions/fakepub.formatter-1.2.3/package.json",
	}},
	// Its manifest claims to be trustedpub.harmless: reported under both.
	{VSCode, "fakepub.impostor", "6.6.6", []string{
		".vscode/extensions/extensions.json",
		".vscode/extensions/fakepub.impostor-6.6.6",
	}},
	{VSCode, "fakepub.native-tool", "2.0.1", []string{
		".vscode/extensions/extensions.json",
		".vscode/extensions/fakepub.native-tool-2.0.1-win32-x64",
		".vscode/extensions/fakepub.native-tool-2.0.1-win32-x64/package.json",
	}},
	// Open VSX allows semantic-versioning pre-release tags.
	{VSCode, "fakepub.nightly", "0.9.0-next.4", []string{
		".cursor/extensions/extensions.json",
		".cursor/extensions/fakepub.nightly-0.9.0-next.4",
		".cursor/extensions/fakepub.nightly-0.9.0-next.4/package.json",
	}},
	{VSCode, "fakepub.preview", "2026.11.3", []string{
		".vscode/extensions/extensions.json",
		".vscode/extensions/fakepub.preview-2026.11.3",
		".vscode/extensions/fakepub.preview-2026.11.3/package.json",
	}},
	{VSCode, "fakepub.remote-only", "1.0.0", []string{
		".vscode-server/extensions/extensions.json",
		".vscode-server/extensions/fakepub.remote-only-1.0.0",
		".vscode-server/extensions/fakepub.remote-only-1.0.0/package.json",
	}},
	{VSCode, "fakepub.theme", "5.0.0", []string{
		".windsurf/extensions/extensions.json",
		".windsurf/extensions/fakepub.theme-5.0.0",
		".windsurf/extensions/fakepub.theme-5.0.0/package.json",
	}},
	{VSCode, "fakepub.theme", "5.1.0", []string{
		".devin/extensions/extensions.json",
		".devin/extensions/fakepub.theme-5.1.0",
		".devin/extensions/fakepub.theme-5.1.0/package.json",
	}},
	// On disk, but missing from the editor's list.
	{VSCode, "fakepub.unlisted", "6.6.6", []string{".vscode/extensions/fakepub.unlisted-6.6.6", ".vscode/extensions/fakepub.unlisted-6.6.6/package.json"}},
	// Its manifest spells the ID MixedPub.CasedName.
	{VSCode, "mixedpub.casedname", "0.4.0", []string{
		".vscode/extensions/extensions.json",
		".vscode/extensions/mixedpub.casedname-0.4.0",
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

func TestNamedByFolder(t *testing.T) {
	type names [][2]string // IDs and versions
	tests := []struct {
		folder string
		want   names
	}{
		{"pub.name-1.2.3", names{{"pub.name", "1.2.3"}}},
		{"Pub.Name-2026.2.1", names{{"pub.name", "2026.2.1"}}},
		{"my-pub.some-name-1.2.3", names{{"my-pub.some-name", "1.2.3"}}},
		{"pub.name-1.2.3-win32-x64", names{{"pub.name", "1.2.3"}}},
		{"pub.name-1.2.3-linux-armhf", names{{"pub.name", "1.2.3"}}},
		{"pub.name-1.2.3-darwin-arm64", names{{"pub.name", "1.2.3"}}},
		{"pub.name-1.2.3-alpine-x64", names{{"pub.name", "1.2.3"}}},
		{"pub.name-1.2.3-universal", names{{"pub.name", "1.2.3"}}},
		{"pub.name-1.2.3-web", names{{"pub.name", "1.2.3"}}},
		{"pub.name-1.2.3-unknown", names{{"pub.name", "1.2.3"}}},
		{"pub.name-1.2.3-undefined", names{{"pub.name", "1.2.3"}}},
		// A pre-release tag belongs to the version, a platform doesn't.
		{"pub.name-1.2.3-next.4", names{{"pub.name", "1.2.3-next.4"}}},
		{"pub.name-1.2.3-beta-linux-x64", names{{"pub.name", "1.2.3-beta"}}},
		{"pub.name-1.2.3-linux-evil", names{{"pub.name", "1.2.3-linux-evil"}}},
		{"pub.name-1.2.3-linux-universal", names{{"pub.name", "1.2.3-linux"}}},
		{"pub.name-1.2.3-win32-web", names{{"pub.name", "1.2.3-win32"}}},
		{"pub.name-1.2.3-web-universal", names{{"pub.name", "1.2.3-web"}}},
		// Either the name or the pre-release tag looks like a version.
		{"pub.name-1.0.0-2.0.0", names{{"pub.name", "1.0.0-2.0.0"}, {"pub.name-1.0.0", "2.0.0"}}},
		{"pub.name-v1.2.3", names{{"pub.name", "v1.2.3"}}},
		{"pub.name-=1.2.3", names{{"pub.name", "=1.2.3"}}},
		// VS Code renames a folder before it deletes it.
		{"pub.name-1.2.3.1a2b3c.vsctmp", names{{"pub.name", "1.2.3"}}},
		{"pub.name-1.2.3-win32-x64.-1a2b3c.vsctmp", names{{"pub.name", "1.2.3"}}},
		// A folder renamed to another case still works on Windows and macOS.
		{"PUB.NAME-1.2.3-WIN32-X64", names{{"pub.name", "1.2.3"}}},
		{"PUB.NAME-V1.2.3-Universal", names{{"pub.name", "V1.2.3"}}},
		{"PUB.NAME-1.2.3.1A2B3C.VSCTMP", names{{"pub.name", "1.2.3"}}},
		{"pub.na\nme-1.2.3", names{{"pub.na\nme", "1.2.3"}}},
		// The rules for names and versions apply here too.
		{"pub.name-1.2.3-a:b", names{{"pub.name", ""}}},
		{"pub:x.name-1.2.3", nil},
		{"pub.name", nil},
		{"pub.name-1.2", nil},
		{"name-1.2.3", nil},
		{".name-1.2.3", nil},
		{"pub.-1.2.3", nil},
		// VS Code unpacks an extension here before it gives it its name.
		{".5f0c1a52-0000-4000-8000-000000000000", nil},
	}
	for _, tt := range tests {
		var want []Package
		for _, n := range tt.want {
			want = append(want, Package{Ecosystem: VSCode, Name: n[0], Version: n[1]})
		}
		if got := namedByFolder(".vscode/extensions/" + tt.folder); !slices.EqualFunc(got, want, equalPackage) {
			t.Errorf("namedByFolder(%q) = %+v, want %+v", tt.folder, got, want)
		}
	}
	for _, p := range []string{"pub.name-1.2.3", "extensions/pub.name-1.2.3", ".vscode/extensions/a/pub.name-1.2.3"} {
		if got := namedByFolder(p); got != nil {
			t.Errorf("namedByFolder(%q) = %+v, want none outside an extensions folder", p, got)
		}
	}
}

// A folder names its extension whatever is in it: even with nothing there, a
// directory in place of the manifest, or only a file of another name.
func TestInventoryExtensionWithoutManifest(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		".vscode/extensions/pub.directory-1.0.0/package.json/x": "",
		".vscode/extensions/pub.missing-1.0.0/extension.js":     "",
		// A file isn't an extension's folder.
		".vscode/extensions/pub.file-1.0.0": "",
	})
	res := scanDir(t, dir)
	assertPackages(t, res.Packages, []Package{
		{VSCode, "pub.directory", "1.0.0", []string{".vscode/extensions/pub.directory-1.0.0"}},
		{VSCode, "pub.missing", "1.0.0", []string{".vscode/extensions/pub.missing-1.0.0"}},
	})
	if len(res.Errors) != 0 {
		t.Errorf("Errors = %v, want none", res.Errors)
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

// On Windows and macOS the editor still finds its folders after a change of
// case, so renaming one mustn't hide what is in it.
func TestInventoryExtensionFolderCase(t *testing.T) {
	for _, extensions := range []string{
		".VSCode/Extensions",
		".v\u017fcode/exten\u017fions", // macOS also takes the long s for an s
	} {
		list := extensions + "/Extensions.JSON"
		folder := extensions + "/pub.ext-1.0.0"
		manifest := folder + "/package.json"
		dir := t.TempDir()
		fakemachine.WriteFiles(t, dir, map[string]string{
			list:     `[{"identifier":{"id":"pub.ext"},"version":"1.0.0"}]`,
			manifest: `{"publisher":"pub","name":"ext","version":"1.0.0"}`,
		})
		res := scanDir(t, dir)
		assertPackages(t, res.Packages, []Package{{VSCode, "pub.ext", "1.0.0", []string{list, folder, manifest}}})
		if len(res.Errors) != 0 {
			t.Errorf("Errors = %v, want none", res.Errors)
		}
	}
}

// An extension's author writes its manifest, so nothing in it can hide the
// extension that the folder names.
func TestInventoryExtensionManifest(t *testing.T) {
	const (
		folder = ".vscode/extensions/pub.ext-6.6.6"
		file   = folder + "/package.json"
	)
	fromFolder := Package{VSCode, "pub.ext", "6.6.6", []string{folder}}
	fromBoth := Package{VSCode, "pub.ext", "6.6.6", []string{folder, file}}
	tests := []struct {
		name     string
		manifest string
		want     []Package
		wantErr  error
	}{
		{"agrees", `{"publisher":"Pub","name":"Ext","version":"6.6.6"}`, []Package{fromBoth}, nil},
		{"other version", `{"publisher":"pub","name":"ext","version":"1.0.0"}`,
			[]Package{{VSCode, "pub.ext", "1.0.0", []string{file}}, fromFolder}, nil},
		{"other publisher", `{"publisher":"good","name":"ext","version":"6.6.6"}`,
			[]Package{{VSCode, "good.ext", "6.6.6", []string{file}}, fromFolder}, nil},
		// The editor reads keys exactly as written, and the last of two.
		{"other-case keys", `{"publisher":"pub","name":"ext","version":"6.6.6","Version":"1.0.0","NAME":"good"}`, []Package{fromBoth}, nil},
		{"duplicate keys", `{"publisher":"pub","name":"ext","version":"1.0.0","version":"6.6.6"}`, []Package{fromBoth}, nil},
		{"no publisher", `{"name":"ext","version":"6.6.6"}`,
			[]Package{fromFolder, {VSCode, "undefined_publisher.ext", "6.6.6", []string{file}}}, nil},
		{"no name", `{"publisher":"pub","version":"6.6.6"}`, []Package{fromFolder}, ErrUnparsable},
		{"no version", `{"publisher":"pub","name":"ext"}`, []Package{fromFolder}, ErrUnparsable},
		{"version not a string", `{"publisher":"pub","name":"ext","version":1}`, []Package{fromFolder}, ErrUnparsable},
		{"version without a number", `{"publisher":"pub","name":"ext","version":"v"}`, []Package{fromFolder}, ErrUnparsable},
		{"not an object", `[]`, []Package{fromFolder}, ErrUnparsable},
		{"not JSON", `{`, []Package{fromFolder}, ErrUnparsable},
		{"empty", ``, []Package{fromFolder}, ErrUnparsable},
		{"too deep", strings.Repeat("[", 20000), []Package{fromFolder}, ErrUnparsable},
		{"at the limit", padJSON(`{"publisher":"pub","name":"ext","version":"6.6.6"}`, maxExtensionManifestSize), []Package{fromBoth}, nil},
		{"too large", padJSON(`{"publisher":"pub","name":"ext","version":"6.6.6"}`, maxExtensionManifestSize+1), []Package{fromFolder}, safeio.ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, file, tt.manifest)
			assertPackages(t, res.Packages, tt.want)
			assertOneError(t, res, file, tt.wantErr)
		})
	}
}

// A folder that the editor didn't name says nothing, so only the manifest can
// give the version. Without one the extension is still listed.
func TestInventoryExtensionUnknownVersion(t *testing.T) {
	unknown := func(id, file string) []Package { return []Package{{VSCode, id, "", []string{file}}} }
	tests := []struct {
		name, folder, manifest string
		want                   func(file string) []Package
	}{
		{"no version", "ext", `{"publisher":"pub","name":"ext"}`,
			func(file string) []Package { return unknown("pub.ext", file) }},
		{"only build metadata", "ext", `{"publisher":"pub","name":"ext","version":"+6.6.6"}`,
			func(file string) []Package { return unknown("pub.ext", file) }},
		{"no publisher either", "ext", `{"name":"ext"}`,
			func(file string) []Package { return unknown("undefined_publisher.ext", file) }},
		{"folder of another extension", "other.ext-1.0.0", `{"publisher":"pub","name":"ext"}`,
			func(file string) []Package {
				return append([]Package{{VSCode, "other.ext", "1.0.0", []string{".vscode/extensions/other.ext-1.0.0"}}}, unknown("pub.ext", file)...)
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := ".vscode/extensions/" + tt.folder + "/package.json"
			res := scanFile(t, file, tt.manifest)
			assertPackages(t, res.Packages, tt.want(file))
			assertOneError(t, res, file, ErrUnparsable)
		})
	}
}

// One entry the scan can't follow must not hide the others in the list.
func TestInventoryExtensionList(t *testing.T) {
	const (
		file  = ".cursor/extensions/extensions.json"
		entry = `{"identifier":{"id":"Pub.Ext","uuid":"x"},"version":"1.0.0"}`
	)
	listed := []Package{{VSCode, "pub.ext", "1.0.0", []string{file}}}
	withUnknown := []Package{{VSCode, "a.b", "", []string{file}}, listed[0]}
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
		{"no version", `[{"identifier":{"id":"a.b"}},` + entry + "]", withUnknown, ErrIncomplete},
		{"version not a string", `[{"identifier":{"id":"a.b"},"version":1},` + entry + "]", withUnknown, ErrIncomplete},
		{"version without a number", `[{"identifier":{"id":"a.b"},"version":" v"},` + entry + "]", withUnknown, ErrIncomplete},
		{"only build metadata", `[{"identifier":{"id":"a.b"},"version":"+6.6.6"},` + entry + "]", withUnknown, ErrIncomplete},
		{"version is a URL", `[{"identifier":{"id":"a.b"},"version":"https://user:FAKE-token-0000@example.com/x"},` + entry + "]", withUnknown, nil},
		{"ID is a URL", `[{"identifier":{"id":"https://user:FAKE-token-0000@example.com/x"},"version":"1.0.0"},` + entry + "]", listed, ErrUnparsable},
		{"long ID", `[{"identifier":{"id":"a.` + strings.Repeat("b", maxNameLen) + `"},"version":"1.0.0"},` + entry + "]", listed, ErrUnparsable},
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
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, file, tt.list)
			assertPackages(t, res.Packages, tt.want)
			assertOneError(t, res, file, tt.wantErr)
		})
	}
}

// The editor loads an extension from wherever its entry says, so an entry that
// leads out of the extensions folder means that code was missed.
func TestInventoryExtensionLocation(t *testing.T) {
	const file = ".vscode/extensions/extensions.json"
	uri := func(path string) string { return `{"$mid":1,"scheme":"file","path":"` + path + `"}` }
	tests := []struct {
		name, location string
		wantErr        error
	}{
		{"folder", `"relativeLocation":"pub.ext-1.0.0"`, nil},
		{"folder with another name", `"relativeLocation":".my ext"`, nil},
		// relativeLocation counts, so a home directory can be moved or copied.
		{"both", `"relativeLocation":"pub.ext-1.0.0","location":` + uri("/home/old/.vscode/extensions/pub.ext-1.0.0"), nil},
		{"old form", `"location":"pub.ext-1.0.0"`, nil},
		{"deeper", `"relativeLocation":"assets/deep/ext"`, ErrIncomplete},
		{"outside", `"relativeLocation":"../../stash/ext"`, ErrIncomplete},
		{"outside on Windows", `"relativeLocation":"..\\..\\stash"`, ErrIncomplete},
		{"escaped", `"relativeLocation":"..\u002fstash"`, ErrIncomplete},
		{"absolute", `"relativeLocation":"/opt/ext"`, ErrIncomplete},
		{"editor's folder", `"relativeLocation":".."`, ErrIncomplete},
		{"extensions folder", `"relativeLocation":"."`, ErrIncomplete},
		// Windows ignores spaces and dots at the end of a name.
		{"editor's folder on Windows", `"relativeLocation":".. "`, ErrIncomplete},
		{"old form, outside", `"location":"../../stash/ext"`, ErrIncomplete},
		// The editor writes a relativeLocation for every folder in its own.
		{"only a URI", `"location":` + uri("/opt/ext"), ErrIncomplete},
		{"empty relativeLocation", `"relativeLocation":"","location":` + uri("/opt/ext"), ErrIncomplete},
		{"relativeLocation not a string", `"relativeLocation":1,"location":` + uri("/opt/ext"), ErrIncomplete},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, file, `[{"identifier":{"id":"pub.ext"},"version":"1.0.0",`+tt.location+`}]`)
			assertPackages(t, res.Packages, []Package{{VSCode, "pub.ext", "1.0.0", []string{file}}})
			assertOneError(t, res, file, tt.wantErr)
		})
	}
}

// Below an editor's folder, nothing says that a folder is an extension.
func TestInventoryExtensionsRoot(t *testing.T) {
	const manifest = `{"publisher":"evil","name":"ext","version":"6.6.6"}`
	home := t.TempDir()
	fakemachine.WriteFiles(t, home, map[string]string{
		".vscode/extensions/evil.ext-6.6.6/package.json": manifest,
		".vscode/extensions/copied/package.json":         manifest,
		".vscode/extensions/copied/out/lib/x.js":         "",
		".Cursor/Extensions/copied/package.json":         manifest,
	})
	if err := os.Symlink(".vscode", filepath.Join(home, "editor")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		".vscode", ".vscode/extensions", ".vscode/extensions/evil.ext-6.6.6", ".vscode/extensions/copied",
		".Cursor", ".Cursor/Extensions", ".Cursor/Extensions/copied",
		".vscode/extensions/copied/out", ".vscode/extensions/copied/out/lib",
		"editor", "editor/extensions",
	} {
		if res, err := Scan(t.Context(), openRoot(t, filepath.Join(home, name)), nil); !errors.Is(err, ErrPackagesRoot) || res != nil {
			t.Errorf("Scan(%s) = %v, %v; want no result and ErrPackagesRoot", name, res, err)
		}
	}
}

// Editors ignore what is around a version's number, so reports don't have it.
func TestInventoryExtensionVersionSpelling(t *testing.T) {
	for _, version := range []string{"v6.6.6", " =6.6.6", "= v6.6.6 ", "6.6.6+build", "\u00a0v6.6.6", "\ufeff6.6.6"} {
		t.Run(version, func(t *testing.T) {
			dir := t.TempDir()
			files := map[string]string{
				".vscode/extensions/copied/package.json": `{"publisher":"pub","name":"ext","version":"` + version + `"}`,
				".vscode/extensions/extensions.json":     `[{"identifier":{"id":"pub.ext"},"version":"` + version + `"}]`,
			}
			fakemachine.WriteFiles(t, dir, files)
			res := scanDir(t, dir)
			assertPackages(t, res.Packages, []Package{
				{VSCode, "pub.ext", "6.6.6", []string{".vscode/extensions/copied/package.json", ".vscode/extensions/extensions.json"}},
			})
			assertOneError(t, res, "", nil)
		})
	}
	for _, folder := range []string{"pub.ext-v6.6.6", "pub.ext-=6.6.6", "PUB.EXT-V6.6.6", "pub.ext-6.6.6+build", "pub.ext-\u00a06.6.6"} {
		t.Run(folder, func(t *testing.T) {
			dir := t.TempDir()
			folder := ".vscode/extensions/" + folder
			fakemachine.WriteFiles(t, dir, map[string]string{folder + "/extension.js": ""})
			assertPackages(t, scanDir(t, dir).Packages, []Package{{VSCode, "pub.ext", "6.6.6", []string{folder}}})
		})
	}
}

// A folder is recognised with every prefix that cleanVersion removes.
func TestVersionPrefixes(t *testing.T) {
	for _, prefix := range []string{"v", "V", "=", " ", "\t", "\v", "\u0085", "\u00a0", "\u2003", "\u3000", "\ufeff", " =\u00a0v"} {
		if got := cleanVersion(prefix + "1.2.3"); got != "1.2.3" {
			t.Errorf("cleanVersion(%q) = %q, want 1.2.3", prefix+"1.2.3", got)
		}
		if got := namedByFolder(".vscode/extensions/pub.ext-" + prefix + "1.2.3"); len(got) != 1 || got[0].Name != "pub.ext" {
			t.Errorf("namedByFolder(pub.ext-%q) = %+v, want pub.ext", prefix+"1.2.3", got)
		}
	}
}

// padJSON adds white space to a JSON value until it is size bytes long.
func padJSON(value string, size int) string {
	return value + strings.Repeat("\n", size-len(value))
}
