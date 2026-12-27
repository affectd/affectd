//go:build unix

package trace

import (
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
