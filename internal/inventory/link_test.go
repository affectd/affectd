package inventory

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/affectd/affectd/internal/fakemachine"
)

// writeLinks creates symlinks in dir, given as link: target. A target is
// relative to its link's folder, or absolute.
func writeLinks(t *testing.T, dir string, links map[string]string) {
	t.Helper()
	for link, target := range links {
		link = filepath.Join(dir, filepath.FromSlash(link))
		if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.FromSlash(target), link); err != nil {
			t.Fatal(err)
		}
	}
}

// A link isn't followed, and its target may have a name that the scan doesn't
// look for, so one that stands for a file the scan reads is reported.
func TestInventoryLinkNotFollowed(t *testing.T) {
	outside := t.TempDir()
	fakemachine.WriteFiles(t, outside, map[string]string{"pins.in": "evil==6.6.6\n"})
	const metadata = ".venv/lib/python3.12/site-packages/Foo_Bar-1.0.dist-info/METADATA"
	const manifest = "node_modules/@scope/pkg/package.json"
	for _, tt := range []struct {
		name, link, target string
		want               []Package
	}{
		{"npm lockfile", "package-lock.json", "shared/pins.in", nil},
		{"requirements file", "requirements.txt", "shared/pins.in", nil},
		{"name in another case", "Package-Lock.json", "shared/pins.in", nil},
		{"dangling", "uv.lock", "missing", nil},
		{"out of the root", "requirements.txt", filepath.Join(outside, "pins.in"), nil},
		{"to a folder", "yarn.lock", "shared", nil},
		{"to itself", "poetry.lock", "poetry.lock", nil},
		// The folder says which package it is.
		{"installed Python package", metadata, "missing", []Package{{PyPI, "foo-bar", "1.0", []string{metadata}}}},
		{"installed npm package", manifest, "missing", []Package{{NPM, "@scope/pkg", "", []string{"node_modules/@scope/pkg", manifest}}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			fakemachine.WriteFiles(t, dir, map[string]string{"shared/pins.in": "evil==6.6.6\n"})
			writeLinks(t, dir, map[string]string{tt.link: tt.target})
			res := scanDir(t, dir)
			assertPackages(t, res.Packages, tt.want)
			assertOneError(t, res, tt.link, ErrLinkNotFollowed)
		})
	}
}

// Links are normal in these places, and lead to folders that the walk reaches.
func TestInventoryOrdinaryLinks(t *testing.T) {
	const store = "node_modules/.pnpm/"
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		// pnpm keeps packages in its store, and links to their folders. One
		// package is even named package.json.
		"pnpm/" + store + "a@1.0.0/node_modules/a/package.json":                       `{"name":"a","version":"1.0.0"}`,
		"pnpm/" + store + "b@2.0.0/node_modules/b/package.json":                       `{"name":"b","version":"2.0.0"}`,
		"pnpm/" + store + "package.json@3.0.0/node_modules/package.json/package.json": `{"name":"package.json","version":"3.0.0"}`,
		// npm links to the folders of workspaces.
		"npm/package.json":            `{"workspaces":["packages/*"]}`,
		"npm/packages/w/package.json": `{"name":"w","version":"1.0.0"}`,
		"py/lib/x.py":                 "",
	})
	writeLinks(t, dir, map[string]string{
		"pnpm/node_modules/a":                      ".pnpm/a@1.0.0/node_modules/a",
		"pnpm/node_modules/package.json":           ".pnpm/package.json@3.0.0/node_modules/package.json",
		"pnpm/" + store + "a@1.0.0/node_modules/b": "../../b@2.0.0/node_modules/b",
		"pnpm/" + store + "node_modules/b":         "../b@2.0.0/node_modules/b",
		"pnpm/node_modules/.bin/a":                 "../a/cli.js",
		"npm/node_modules/w":                       "../packages/w",
		"npm/node_modules/@scope/w":                "../../packages/w",
		"py/lib64":                                 "lib",
		"py/bin/python":                            "/usr/bin/python3",
	})

	res := scanDir(t, dir)

	in := func(p string) []string { return []string{"pnpm/" + store + p + "/package.json"} }
	assertPackages(t, res.Packages, []Package{
		{NPM, "a", "1.0.0", in("a@1.0.0/node_modules/a")},
		{NPM, "b", "2.0.0", in("b@2.0.0/node_modules/b")},
		{NPM, "package.json", "3.0.0", in("package.json@3.0.0/node_modules/package.json")},
	})
	if len(res.Errors) != 0 {
		t.Errorf("Errors = %v, want none", res.Errors)
	}
}
