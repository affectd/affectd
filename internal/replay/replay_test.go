package replay

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/affectd/affectd/internal/campaign"
	"github.com/affectd/affectd/internal/inventory"
	"github.com/affectd/affectd/internal/safeio"
	"github.com/affectd/affectd/internal/trace"
)

var systems = []campaign.OS{campaign.MacOS, campaign.Linux, campaign.Windows}

func openRoot(t *testing.T, dir ...string) *safeio.Root {
	t.Helper()
	root, err := safeio.OpenRoot(filepath.Join(append([]string{"..", ".."}, dir...)...))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

// packs returns every pack in campaigns/.
func packs(t *testing.T) []*campaign.Pack {
	t.Helper()
	dir := openRoot(t, "campaigns")
	names, err := filepath.Glob(filepath.Join(dir.Name(), "*.yaml"))
	if err != nil || len(names) == 0 {
		t.Fatalf("no packs in campaigns: %v", err)
	}
	var packs []*campaign.Pack
	for _, name := range names {
		name = filepath.Base(name)
		content, err := dir.ReadFile(t.Context(), name, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		p, err := campaign.Parse(name, content)
		if err != nil {
			t.Fatal(err)
		}
		packs = append(packs, p)
	}
	return packs
}

// replay looks for packs on a fake machine. Its home folder is in home, and what
// belongs in /tmp in tmp.
func replay(t *testing.T, fixture string, system campaign.OS, packs ...*campaign.Pack) []trace.Finding {
	t.Helper()
	machine := openRoot(t, "testdata", "fixtures", fixture)
	s := trace.New(packs, system)
	scanned, err := inventory.Scan(t.Context(), machine, s.Visitor(machine))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range scanned.Errors {
		t.Errorf("%s: %v", fixture, e)
	}
	for place, dir := range map[campaign.Place]string{campaign.Home: "home", campaign.Temp: "tmp"} {
		if _, err := os.Stat(filepath.Join(machine.Name(), dir)); err != nil {
			continue // not every attack leaves something in every place
		}
		if err := s.LookIn(t.Context(), place, openRoot(t, "testdata", "fixtures", fixture, dir)); err != nil {
			t.Fatal(err)
		}
	}
	res, err := s.Check(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range res.Errors {
		t.Errorf("%s on %s: %v", fixture, system, e)
	}
	return res.Findings
}

// TestReplay looks for each pack on the machine that it is about, and has to find
// every trace there. A fixture never holds real malware, so a hash can't match:
// the traces that have one are found by their path.
func TestReplay(t *testing.T) {
	for _, p := range packs(t) {
		t.Run(p.ID, func(t *testing.T) {
			for i := range p.Traces {
				p.Traces[i].SHA256 = nil
			}
			found := map[*campaign.Trace]bool{}
			for _, system := range systems {
				for _, f := range replay(t, p.ID, system, p) {
					found[f.Trace] = true
				}
			}
			for i := range p.Traces {
				if tr := &p.Traces[i]; !found[tr] {
					t.Errorf("trace %d, %s in %s, wasn't found", i+1, tr.Path, tr.In)
				}
			}
		})
	}
}

// TestCleanMachineIsQuiet looks for every pack on a machine that no attack was on.
func TestCleanMachineIsQuiet(t *testing.T) {
	all := packs(t)
	for _, system := range systems {
		for _, f := range replay(t, "clean", system, all...) {
			t.Errorf("%s: %s was found in %s", system, f.Pack.ID, f.Path)
		}
	}
	// The near misses only prove something if they are there: files with the
	// names of traces, but harmless content.
	for _, near := range []string{
		"home/.claude/package/index.js", "home/.local/share/kitty/cat.py", "home/code/site/.claude/settings.json",
		"home/code/site/.claude/setup.mjs", "home/code/site/.vscode/tasks.json", "home/code/site/.github/workflows/codeql.yml",
		"home/code/site/node_modules/fake-tool/setup.mjs", "home/code/site/node_modules/@fakescope/fake-tool/router_init.js",
	} {
		if _, err := os.Stat(filepath.Join("..", "..", "testdata", "fixtures", "clean", filepath.FromSlash(near))); err != nil {
			t.Error(strings.TrimSpace(err.Error()))
		}
	}
}
