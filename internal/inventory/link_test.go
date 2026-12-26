package inventory

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

// Installed packages are recognised by the node_modules in their path. A link
// that leads to them under another name would hide them, so it is reported.
func TestInventoryNodeModulesLinked(t *testing.T) {
	const evil = `{"name":"evil","version":"6.6.6"}`
	outside := t.TempDir()
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"deps/evil/package.json":            evil,
		"main/node_modules/ok/package.json": `{"name":"ok","version":"1.0.0"}`,
	})
	hidden := map[string]string{
		"app/node_modules":          "../deps",
		"cased/Node_Modules":        "../deps",
		"scoped/node_modules/@evil": "../../deps",
		"absolute/node_modules":     filepath.Join(outside, "node_modules"),
		"outside/node_modules":      "../../node_modules",
		"dangling/node_modules":     "../missing",
		"itself/node_modules":       ".",
		"chain/node_modules":        "../deps-link",
		// The scan would report these packages under another name.
		"renamed/node_modules/@evil":  "../../main/node_modules/@fake",
		"unscoped/node_modules":       "../main/node_modules/@fake",
		"rescoped/node_modules/@evil": "../../main/node_modules",
		// "jump/.." is the folder that holds jump's target.
		"decoy/node_modules":  "../main/node_modules/jump/..",
		"beyond/node_modules": "../exit/node_modules",
	}
	links := map[string]string{
		"deps-link":              "deps",
		"exit":                   outside,
		"main/node_modules/jump": "../../deps/evil",
		// These lead to folders that the walk reads as node_modules.
		"worktree/node_modules":      "../main/node_modules",
		"slash/node_modules":         "../main/node_modules/",
		"twice/node_modules":         "../worktree/node_modules",
		"hoisted/node_modules/@fake": "../../main/node_modules/@fake",
	}
	wantErrs := map[string]error{}
	for link, target := range hidden {
		links[link] = target
		wantErrs[link] = ErrLinkNotFollowed
	}
	writeLinks(t, dir, links)

	res := scanDir(t, dir)

	assertPackages(t, res.Packages, []Package{{NPM, "ok", "1.0.0", []string{"main/node_modules/ok/package.json"}}})
	assertErrors(t, res, wantErrs)
}

// A link to a folder that the scan knows by its name hides what is in it.
func TestInventoryPythonFoldersLinked(t *testing.T) {
	outside := t.TempDir()
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"deps/evil-6.6.6-py3.12.egg":    "not opened",
		"deps/dev.txt":                  "evil==6.6.6\n",
		"main/site-packages/ok-1.0.egg": "not opened",
		"main/requirements/dev.txt":     "ok==1.0\n",
		"store/METADATA":                "Name: evil\nVersion: 6.6.6\n",
	})
	hidden := map[string]string{
		"a/site-packages":           "../deps",
		"b/Dist-Packages":           outside,
		"c/requirements":            "../deps",
		"lib/evil-6.6.6.dist-info":  "../store",
		"lib/evil2-6.6.6.dist-info": "missing",
	}
	links := map[string]string{
		// These lead to folders that the walk reads under the same name.
		"d/site-packages": "../main/site-packages",
		"d/requirements":  "../main/requirements",
	}
	wantErrs := map[string]error{}
	for link, target := range hidden {
		links[link] = target
		wantErrs[link] = ErrLinkNotFollowed
	}
	writeLinks(t, dir, links)

	res := scanDir(t, dir)

	assertPackages(t, res.Packages, []Package{
		{PyPI, "evil", "6.6.6", []string{"lib/evil-6.6.6.dist-info"}},
		{PyPI, "evil2", "6.6.6", []string{"lib/evil2-6.6.6.dist-info"}},
		{PyPI, "ok", "1.0", []string{"main/requirements/dev.txt", "main/site-packages/ok-1.0.egg"}},
	})
	assertErrors(t, res, wantErrs)
}

// The walk doesn't go through links, so it doesn't read a file that is included
// through one, whatever the file's name.
func TestInventoryIncludeThroughLink(t *testing.T) {
	outside := t.TempDir()
	fakemachine.WriteFiles(t, outside, map[string]string{"requirements.txt": "evil==6.6.6\n"})
	for _, tt := range []struct {
		name, line string
		wantErr    error
	}{
		{"folder", "-r sub/requirements.txt", ErrIncomplete},
		{"folder above", "-r sub/x/y/requirements.txt", ErrIncomplete},
		{"folder below", "-r ./libs/../libs/sub/requirements.txt", ErrIncomplete},
		// ".." is the folder that holds the link's target.
		{"through the target's parent", "-r sub/../requirements.txt", ErrIncomplete},
		{"constraints", "-c sub/requirements.txt\na", ErrIncomplete},
		{"no link", "-r ./libs/../libs/requirements.txt\n-r missing/requirements.txt", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			fakemachine.WriteFiles(t, dir, map[string]string{
				"requirements.txt":      tt.line + "\nsix==1.16.0\n",
				"libs/requirements.txt": "ok==1.0\n",
			})
			writeLinks(t, dir, map[string]string{"sub": outside, "libs/sub": outside})
			res := scanDir(t, dir)
			assertPackages(t, res.Packages, []Package{
				{PyPI, "ok", "1.0", []string{"libs/requirements.txt"}},
				{PyPI, "six", "1.16.0", []string{"requirements.txt"}},
			})
			assertOneError(t, res, "requirements.txt", tt.wantErr)
		})
	}
}

// Checking folders takes time, so a crafted file can't ask for any number of them
// or go back and forth between two.
func TestInventoryIncludeLimits(t *testing.T) {
	const file = "requirements.txt"
	folders := func(n int) string {
		var lines strings.Builder
		for i := range n {
			fmt.Fprintf(&lines, "-r d%d/requirements.txt\n-r d%d/dev-requirements.txt\n", i, i)
		}
		return lines.String()
	}
	long := func(n int) string { return "-r a" + strings.Repeat("/", n-len("a"+file)) + file }
	for _, tt := range []struct {
		name, content string
		wantErr       error
	}{
		// The folder that the file is in is checked too.
		{"folders", "-r dev-requirements.txt\n" + folders(maxIncludeFolders-1), nil},
		{"too many folders", "-r dev-requirements.txt\n" + folders(maxIncludeFolders), ErrIncomplete},
		{"long path", long(maxIncludeLen), nil},
		{"path too long", long(maxIncludeLen + 1), ErrIncomplete},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assertOneError(t, scanFile(t, file, tt.content), file, tt.wantErr)
		})
	}
}

// A virtual environment can be kept elsewhere and linked to.
func TestInventoryVirtualEnvironmentLinked(t *testing.T) {
	outside := t.TempDir()
	dir := t.TempDir()
	const metadata = "envs/x/lib/python3.12/site-packages/ok-1.0.dist-info/METADATA"
	fakemachine.WriteFiles(t, dir, map[string]string{metadata: "Name: ok\nVersion: 1.0\n"})
	writeLinks(t, dir, map[string]string{"a/.venv": outside, "b/venv": outside, "c/.venv": "../envs/x", "d/src": outside})

	res := scanDir(t, dir)

	assertPackages(t, res.Packages, []Package{{PyPI, "ok", "1.0", []string{metadata}}})
	assertErrors(t, res, map[string]error{"a/.venv": ErrLinkNotFollowed, "b/venv": ErrLinkNotFollowed})
}

// pnpm and npm link to the folders of single packages. Those are ordinary.
func TestInventoryPackagesLinked(t *testing.T) {
	const store = "node_modules/.pnpm/a@1.0.0/node_modules/a"
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		store + "/package.json":   `{"name":"a","version":"1.0.0"}`,
		"packages/w/package.json": `{"name":"w","version":"1.0.0"}`,
	})
	writeLinks(t, dir, map[string]string{
		"node_modules/a":        ".pnpm/a@1.0.0/node_modules/a",
		"node_modules/.bin/a":   "../a/cli.js",
		"node_modules/w":        "../packages/w",
		"node_modules/@scope/w": "../../packages/w",
	})

	res := scanDir(t, dir)

	assertPackages(t, res.Packages, []Package{{NPM, "a", "1.0.0", []string{store + "/package.json"}}})
	assertErrors(t, res, nil)
}
