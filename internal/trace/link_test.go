//go:build unix

package trace

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/affectd/affectd/internal/campaign"
	"github.com/affectd/affectd/internal/fakemachine"
)

func TestSearchLinks(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"dotfiles/claude/settings.json": text,
		"same/.fake/settings.json":      text,
		"bin/tool":                      text,
	})
	for _, name := range []string{"web", "other"} {
		if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range map[string]string{
		"web/.fake":   "../dotfiles/claude",
		"other/.fake": "../same/.fake", // the walk finds this one too
		".fake":       "dotfiles/claude",
		".out":        t.TempDir(),
		".self":       ".",
		".chain":      ".fake",
		".gone":       "nowhere",
		"linked":      "bin/tool",
	} {
		if err := os.Symlink(target, filepath.Join(dir, filepath.FromSlash(name))); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		name          string
		trace         campaign.Trace
		found, failed []string
	}{
		{"project", campaign.Trace{In: campaign.Project, Path: ".fake/settings.json", Contains: []string{text}}, []string{"dotfiles/claude/settings.json", "same/.fake/settings.json"}, nil},
		{"home", campaign.Trace{In: campaign.Home, Path: ".fake/settings.json", Contains: []string{text}}, []string{"dotfiles/claude/settings.json"}, nil},
		{"out of the root", campaign.Trace{In: campaign.Home, Path: ".out/settings.json"}, nil, []string{".out"}},
		{"out of the root, in a project", campaign.Trace{In: campaign.Project, Path: ".out/settings.json"}, nil, []string{".out"}},
		{"to its own folder", campaign.Trace{In: campaign.Home, Path: ".self/.self/.self/bin/tool"}, []string{"bin/tool"}, nil},
		{"to another link", campaign.Trace{In: campaign.Home, Path: ".chain/settings.json"}, nil, []string{".chain"}},
		{"to nothing", campaign.Trace{In: campaign.Home, Path: ".gone/settings.json"}, nil, nil},
		{"the file itself", campaign.Trace{In: campaign.Home, Path: "linked", Contains: []string{text}}, []string{"linked"}, nil},
		{"the file itself, by name", campaign.Trace{In: campaign.Home, Path: "linked"}, []string{"linked"}, nil},
		{"the file itself, out of the root", campaign.Trace{In: campaign.Home, Path: ".out", Contains: []string{text}}, nil, []string{".out"}},
	} {
		found, failed := search(t, dir, campaign.Linux, pack(tt.trace))
		if !slices.Equal(found, tt.found) || !slices.Equal(failed, tt.failed) {
			t.Errorf("%s: found %q and errors for %q, want %q and %q", tt.name, found, failed, tt.found, tt.failed)
		}
	}
}

// Places and packages can be links too. The walk doesn't follow them.
func TestSearchLinkedPlaces(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"packages/mine/worm.js":                             text, // a workspace
		"packages/scope/a/worm.js":                          text,
		"web/node_modules/.pnpm/p@1/node_modules/p/worm.js": text,
		"web/node_modules/x/y":                              "",
		"other/x":                                           "",
		"py/lib/x":                                          "",
		"dot/vscode/extensions/x.y-1/worm.js":               text,
		"dot/ext/x.y-2/worm.js":                             text,
		".cursor/x":                                         "",
		"web/.dir-real/worm.js":                             text,
		"web/plain":                                         "a file",
	})
	out := t.TempDir()
	for name, target := range map[string]string{
		"web/node_modules/mine":   "../../packages/mine",
		"web/node_modules/@scope": "../../packages/scope",
		"web/node_modules/p":      ".pnpm/p@1/node_modules/p", // the walk finds this one
		"web/node_modules/out":    out,
		"web/node_modules/file":   "../plain",
		"web/node_modules/gone":   "../nowhere",
		"other/node_modules":      "../packages",
		"py/lib/site-packages":    out,
		".vscode":                 "dot/vscode",
		".cursor/extensions":      "../dot/ext",
		"web/.link-1":             ".dir-real",
	} {
		if err := os.Symlink(target, filepath.Join(dir, filepath.FromSlash(name))); err != nil {
			t.Fatal(err)
		}
	}
	has := []string{text}
	for _, tt := range []struct {
		name          string
		trace         campaign.Trace
		found, failed []string
	}{
		{"packages", campaign.Trace{In: campaign.NodeModules, Path: "*/worm.js", Contains: has}, []string{"packages/mine/worm.js", "web/node_modules/.pnpm/p@1/node_modules/p/worm.js"}, []string{"web/node_modules/out"}},
		{"a scope", campaign.Trace{In: campaign.NodeModules, Path: "@*/*/worm.js", Contains: has}, []string{"packages/scope/a/worm.js"}, nil},
		{"Python packages out of the root", campaign.Trace{In: campaign.SitePackages, Path: "*/worm.js", Contains: has}, nil, []string{"py/lib/site-packages"}},
		{"extensions", campaign.Trace{In: campaign.Extensions, Path: "x.y-*/worm.js", Contains: has}, []string{"dot/ext/x.y-2/worm.js", "dot/vscode/extensions/x.y-1/worm.js"}, nil},
		{"a folder with a *", campaign.Trace{In: campaign.Project, Path: ".link-*/worm.js", Contains: has}, []string{"web/.dir-real/worm.js"}, nil},
		{"a folder", campaign.Trace{In: campaign.Project, Path: ".link-1/"}, []string{"web/.link-1"}, nil},
		{"a folder that is a file", campaign.Trace{In: campaign.NodeModules, Path: "file/"}, nil, nil},
		{"a folder in the home folder", campaign.Trace{In: campaign.Home, Path: ".vscode/"}, []string{".vscode"}, nil},
	} {
		found, failed := search(t, dir, campaign.Linux, pack(tt.trace))
		if !slices.Equal(found, tt.found) || !slices.Equal(failed, tt.failed) {
			t.Errorf("%s: found %q and errors for %q, want %q and %q", tt.name, found, failed, tt.found, tt.failed)
		}
	}
}

// Each of these links leads back to the folder that it is in, so there are 100
// to the power of 4 ways through them.
func TestSearchLinkLoops(t *testing.T) {
	dir := t.TempDir()
	for i := range 100 {
		if err := os.Symlink(".", filepath.Join(dir, fmt.Sprint(".a", i))); err != nil {
			t.Fatal(err)
		}
	}
	fakemachine.WriteFiles(t, dir, map[string]string{"worm.js": text})
	found, _ := search(t, dir, campaign.Linux, pack(campaign.Trace{In: campaign.Home, Path: ".a*/.a*/.a*/.a*/worm.js", Contains: []string{text}}))
	if !slices.Equal(found, []string{"worm.js"}) {
		t.Errorf("found %q", found)
	}
}

func TestSearchUnreadable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read any folder")
	}
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{"locked/a.js": text, "file.js": text})
	for _, name := range []string{"locked", "file.js"} {
		if err := os.Chmod(filepath.Join(dir, name), 0); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "locked"), 0o700) }) //nolint:gosec // a folder needs it
	for p, want := range map[string]string{"locked/a.js": "locked/a.js", "locked/*.js": "locked", "file.js": "file.js"} {
		found, failed := search(t, dir, campaign.Linux, pack(campaign.Trace{In: campaign.Home, Path: p, Contains: []string{text}}))
		if found != nil || !slices.Equal(failed, []string{want}) {
			t.Errorf("%s: found %q and errors for %q, want an error for %q", p, found, failed, want)
		}
	}
}

// The walk finds the project behind a link, but not in a folder of packages.
func TestSearchLinkedProject(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		".c/node_modules/site/.fake/a.json": text,
		"real/.fake/a.json":                 text,
		".c/node_modules/tool.js":           "",
	})
	for name, target := range map[string]string{
		"site": ".c/node_modules/site", "all": ".c/node_modules", "ok": "real", "tool.js": ".c/node_modules/tool.js", "gone": ".c/node_modules/gone", "out": t.TempDir(),
	} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	found, failed := search(t, dir, campaign.Linux, pack(campaign.Trace{In: campaign.Project, Path: ".fake/a.json", Contains: []string{text}}))
	if !slices.Equal(found, []string{"real/.fake/a.json"}) || !slices.Equal(failed, []string{"all", "site"}) {
		t.Errorf("found %q and errors for %q", found, failed)
	}
}

// Links can spell one folder in many ways. It is looked in once for each rule, but
// folders that differ in more than their names are never taken for one.
func TestSearchLinkSpellings(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{"abc/x/worm.js": text, "other/y": ""})
	_, err := os.Stat(filepath.Join(dir, "ABC"))
	sameFolder := err == nil // as on most Macs
	if !sameFolder {
		fakemachine.WriteFiles(t, dir, map[string]string{"ABC/z/worm.js": text})
	}
	for name, target := range map[string]string{".a1": "abc", ".a2": "ABC"} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	root := openRoot(t, dir)
	s := New([]*campaign.Pack{pack(campaign.Trace{In: campaign.Home, Path: ".a*/*/worm.js", Contains: []string{text}})}, campaign.MacOS)
	if err := s.LookIn(t.Context(), campaign.Home, root); err != nil {
		t.Fatal(err)
	}
	want := 2
	if sameFolder {
		want = 1
	}
	if len(s.found) != want {
		t.Errorf("found %d files, want %d", len(s.found), want)
	}
}
