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
