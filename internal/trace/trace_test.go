package trace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf8"

	"github.com/affectd/affectd/internal/campaign"
	"github.com/affectd/affectd/internal/fakemachine"
	"github.com/affectd/affectd/internal/safeio"
)

const text = "node .fake/setup.mjs"

func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func pack(traces ...campaign.Trace) *campaign.Pack {
	return &campaign.Pack{ID: "fake-worm", Traces: traces}
}

func openRoot(tb testing.TB, dir string) *safeio.Root {
	tb.Helper()
	root, err := safeio.OpenRoot(dir)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = root.Close() })
	return root
}

// search looks for p in dir, both as a scan root and as each place with a known
// path, and returns the paths of its findings and errors.
func search(tb testing.TB, dir string, system campaign.OS, p *campaign.Pack) (found, failed []string) {
	tb.Helper()
	root := openRoot(tb, dir)
	s := New([]*campaign.Pack{p}, system)
	visit := s.Visitor(root)
	if err := root.WalkDir(tb.Context(), func(p string, d fs.DirEntry, err error) error {
		if err == nil {
			visit(p, d)
		}
		return nil
	}); err != nil {
		tb.Fatal(err)
	}
	for _, place := range []campaign.Place{campaign.Home, campaign.Temp, campaign.Library} {
		if err := s.LookIn(tb.Context(), place, root); err != nil {
			tb.Fatal(err)
		}
	}
	res, err := s.Check(tb.Context())
	if err != nil {
		tb.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Pack != p || f.Root != dir {
			tb.Errorf("finding %q is for pack %q in %q", f.Path, f.Pack.ID, f.Root)
		}
		found = append(found, f.Path)
	}
	for _, e := range res.Errors {
		failed = append(failed, e.Path)
	}
	return found, failed
}

func TestSearch(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"startup.plist":                          "",
		"web/startup.plist":                      "",
		".hidden/evil-1.js":                      text,
		".hidden/evil-2.js":                      "something else",
		"web/.fake/settings.json":                "{" + text + "}",
		"api/.fake/settings.json":                "{}",
		"web/deep/er/.fake/settings.json":        text,
		"web/loader/any.txt":                     "",
		"api/loader":                             "a file",
		"web/node_modules/a/.fake/settings.json": text,
		"web/node_modules/a/worm.js":             "worm",
		"web/node_modules/b/worm.js":             "not it",
		"web/node_modules/@s/c/worm.js":          "worm",
		"web/node_modules/a/lib/worm.js":         "worm",
		"web/worm.js":                            "worm",
		"py/lib/site-packages/a/worm.py":         "worm",
		"py/lib/dist-packages/a/worm.py":         "worm",
		"py/lib/other/a/worm.py":                 "worm",
		".vscode/extensions/x.y-1/worm.js":       "worm",
		"web/extensions/x.y-1/worm.js":           "worm",
		"up/Node_Modules/z/worm.js":              "not it",
		"web/long/\u017fettings.js":              "",
		"web/Upper/Case.txt":                     "",
	})
	worm := []string{hash("worm")}
	for _, tt := range []struct {
		name   string
		trace  campaign.Trace
		system campaign.OS
		want   []string
	}{
		{"a place with a known path is only looked at there", campaign.Trace{In: campaign.Home, Path: "startup.plist"}, campaign.MacOS, []string{"startup.plist"}},
		{"a file isn't a folder", campaign.Trace{In: campaign.Home, Path: "startup.plist/"}, campaign.MacOS, nil},
		{"a folder isn't a file", campaign.Trace{In: campaign.Home, Path: "web"}, campaign.MacOS, nil},
		{"a folder in the home folder", campaign.Trace{In: campaign.Home, Path: "web/loader/"}, campaign.MacOS, []string{"web/loader"}},
		{"below a file", campaign.Trace{In: campaign.Home, Path: "startup.plist/x"}, campaign.MacOS, nil},
		{"a pattern in the home folder", campaign.Trace{In: campaign.Home, Path: ".hidden/evil-*.js", Contains: []string{text}}, campaign.Linux, []string{".hidden/evil-1.js"}},
		{"a pattern for a folder in the home folder", campaign.Trace{In: campaign.Home, Path: ".hid*/evil-1.js", Contains: []string{text}}, campaign.Linux, []string{".hidden/evil-1.js"}},
		{"a pattern in a folder that isn't there", campaign.Trace{In: campaign.Home, Path: "nowhere/*.js", Contains: []string{text}}, campaign.Linux, nil},
		{"any project, but no installed package", campaign.Trace{In: campaign.Project, Path: ".fake/settings.json", Contains: []string{text}}, campaign.Linux, []string{"web/.fake/settings.json", "web/deep/er/.fake/settings.json"}},
		{"a text that isn't in it", campaign.Trace{In: campaign.Project, Path: ".fake/settings.json", Contains: []string{text, "missing"}}, campaign.Linux, nil},
		{"a folder in a project", campaign.Trace{In: campaign.Project, Path: "loader/"}, campaign.Linux, []string{"web/loader"}},
		{"a pattern in a project", campaign.Trace{In: campaign.Project, Path: "Upper/C*.txt"}, campaign.Linux, []string{"web/Upper/Case.txt"}},
		{"a package", campaign.Trace{In: campaign.NodeModules, Path: "*/worm.js", SHA256: worm}, campaign.Linux, []string{"web/node_modules/a/worm.js"}},
		{"a package with a scope", campaign.Trace{In: campaign.NodeModules, Path: "@*/*/worm.js", SHA256: worm}, campaign.Linux, []string{"web/node_modules/@s/c/worm.js"}},
		{"a hash and a text that isn't in it", campaign.Trace{In: campaign.NodeModules, Path: "*/worm.js", SHA256: worm, Contains: []string{"x"}}, campaign.Linux, nil},
		{"a Python package", campaign.Trace{In: campaign.SitePackages, Path: "a/worm.py"}, campaign.Linux, []string{"py/lib/dist-packages/a/worm.py", "py/lib/site-packages/a/worm.py"}},
		{"an editor extension", campaign.Trace{In: campaign.Extensions, Path: "x.y-1/worm.js"}, campaign.Linux, []string{".vscode/extensions/x.y-1/worm.js", "web/extensions/x.y-1/worm.js"}},
		{"a file that only a project has, in Python packages", campaign.Trace{In: campaign.Project, Path: "a/worm.py"}, campaign.Linux, []string{"py/lib/other/a/worm.py"}},
		{"a place in another case", campaign.Trace{In: campaign.NodeModules, Path: "z/worm.js"}, campaign.Linux, []string{"up/Node_Modules/z/worm.js"}},
		{"no project in a place in another case", campaign.Trace{In: campaign.Project, Path: "z/worm.js"}, campaign.Linux, nil},
		{"a name that macOS takes for another", campaign.Trace{In: campaign.Project, Path: "long/settings.js"}, campaign.MacOS, []string{"web/long/\u017fettings.js"}},
		{"another case on Windows", campaign.Trace{In: campaign.Project, Path: "upper/case.TXT"}, campaign.Windows, []string{"web/Upper/Case.txt"}},
		{"another case on macOS", campaign.Trace{In: campaign.Project, Path: "upper/case.TXT"}, campaign.MacOS, []string{"web/Upper/Case.txt"}},
		{"another case on Linux", campaign.Trace{In: campaign.Project, Path: "upper/case.TXT"}, campaign.Linux, nil},
		{"another system", campaign.Trace{In: campaign.Home, OS: []campaign.OS{campaign.Linux}, Path: "startup.plist"}, campaign.MacOS, nil},
		{"one of its systems", campaign.Trace{In: campaign.Home, OS: []campaign.OS{campaign.Linux, campaign.MacOS}, Path: "startup.plist"}, campaign.MacOS, []string{"startup.plist"}},
	} {
		found, failed := search(t, dir, tt.system, pack(tt.trace))
		if !slices.Equal(found, tt.want) || failed != nil {
			t.Errorf("%s: found %q and errors for %q, want %q", tt.name, found, failed, tt.want)
		}
	}
}

// Several traces can be about one file, and only some of them true.
func TestSearchSameFile(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{"web/a.json": text})
	root := openRoot(t, dir)
	p := pack(
		campaign.Trace{In: campaign.Project, Path: "a.json", Contains: []string{"missing"}},
		campaign.Trace{In: campaign.Project, Path: "a.json", Contains: []string{text}},
		campaign.Trace{In: campaign.Project, Path: "a.json"},
	)
	s := New([]*campaign.Pack{p}, campaign.Linux)
	if err := root.WalkDir(t.Context(), func(p string, d fs.DirEntry, _ error) error { s.Visitor(root)(p, d); return nil }); err != nil {
		t.Fatal(err)
	}
	res, err := s.Check(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 2 || res.Findings[0].Trace != &p.Traces[1] || res.Findings[1].Trace != &p.Traces[2] {
		t.Errorf("got %+v, want the second and third trace", res.Findings)
	}
}

// sparse writes a file that is large but takes no space.
func sparse(t *testing.T, name string, size int64) {
	t.Helper()
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(f.Truncate(size), f.Close()); err != nil {
		t.Fatal(err)
	}
}

// A file that can't be checked is never taken for a clean one.
func TestSearchTooLarge(t *testing.T) {
	dir := t.TempDir()
	sparse(t, filepath.Join(dir, "big.js"), maxSize+1)
	p := pack(campaign.Trace{In: campaign.Home, Path: "big.js", SHA256: []string{hash("")}}, campaign.Trace{In: campaign.Home, Path: "big.js"})
	found, failed := search(t, dir, campaign.Linux, p)
	if !slices.Equal(found, []string{"big.js"}) || !slices.Equal(failed, []string{"big.js"}) {
		t.Errorf("found %q and errors for %q, want the one that only needs the name, and an error", found, failed)
	}
}

// What is over the budget is reported, and the smallest files are checked first.
func TestSearchBudget(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{"d.js": "worm"})
	for _, name := range []string{"a.js", "b.js", "c.js"} {
		sparse(t, filepath.Join(dir, name), 1000)
	}
	root := openRoot(t, dir)
	s := New([]*campaign.Pack{pack(campaign.Trace{In: campaign.Home, Path: "*.js", SHA256: []string{hash("worm")}})}, campaign.Linux)
	s.budget = 1000 // enough for d.js, or for one of the others
	if err := s.LookIn(t.Context(), campaign.Home, root); err != nil {
		t.Fatal(err)
	}
	res, err := s.Check(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Path != "d.js" {
		t.Errorf("findings: %+v, want d.js", res.Findings)
	}
	if len(res.Errors) != 3 || res.Errors[0].Path != "a.js" || !errors.Is(res.Errors[0], errBudget) {
		t.Errorf("errors: %v, want a.js, b.js and c.js", res.Errors)
	}
}

func TestSearchErrorsSorted(t *testing.T) {
	dir := t.TempDir()
	var traces []campaign.Trace
	for i := range 10 {
		name := fmt.Sprintf("%d.js", i)
		sparse(t, filepath.Join(dir, name), maxSize+1)
		traces = append(traces, campaign.Trace{In: campaign.Home, Path: name, Contains: []string{text}})
	}
	if _, failed := search(t, dir, campaign.Linux, pack(traces...)); len(failed) != 10 || !slices.IsSorted(failed) {
		t.Errorf("errors for %q, want ten in order", failed)
	}
}

// A running attack can move a file after the walk listed it.
func TestSearchFileGone(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{"a.js": text, "b.js": text})
	root := openRoot(t, dir)
	s := New([]*campaign.Pack{pack(
		campaign.Trace{In: campaign.Home, Path: "a.js", Contains: []string{text}},
		campaign.Trace{In: campaign.Home, Path: "b.js"},
	)}, campaign.Linux)
	if err := s.LookIn(t.Context(), campaign.Home, root); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Remove(filepath.Join(dir, "a.js")), os.Remove(filepath.Join(dir, "b.js"))); err != nil {
		t.Fatal(err)
	}
	res, err := s.Check(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Path != "b.js" || len(res.Errors) != 2 {
		t.Errorf("got %+v, want a finding for b.js, which only needs the name, and two errors", res)
	}
}

func TestSearchCancelled(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{"a.js": text})
	root := openRoot(t, dir)
	s := New([]*campaign.Pack{pack(campaign.Trace{In: campaign.Home, Path: "a.js", Contains: []string{text}})}, campaign.Linux)
	if err := s.LookIn(t.Context(), campaign.Home, root); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.LookIn(ctx, campaign.Home, root); !errors.Is(err, context.Canceled) {
		t.Errorf("LookIn: %v", err)
	}
	if res, err := s.Check(ctx); res != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("Check: %v, %v", res, err)
	}
}

// A text is found wherever it is, also across the parts that are read at a time.
func TestReadFindsTextAnywhere(t *testing.T) {
	texts := []string{text, "another text", "missing"}
	for _, at := range []int{0, 1, chunk - 1, chunk, chunk + 5, 2*chunk - 3, 2 * chunk, 3*chunk + 100} {
		in := strings.Repeat("x", at) + text + strings.Repeat("y", chunk-7) + "another text"
		c, n, err := readContent(strings.NewReader(in), texts)
		if err != nil || n != int64(len(in)) || c.sum != hash(in) || len(c.missing) != 1 || !c.missing["missing"] {
			t.Errorf("at %d: %+v after %d of %d bytes, error %v", at, c, n, len(in), err)
		}
	}
}

func TestReadError(t *testing.T) {
	in := io.MultiReader(strings.NewReader(text), iotest.ErrReader(fs.ErrPermission))
	if c, _, err := readContent(in, nil); c != nil || !errors.Is(err, fs.ErrPermission) {
		t.Errorf("got %+v, %v", c, err)
	}
}

// Names that macOS takes for the same file have the same form.
func TestFold(t *testing.T) {
	for _, names := range [][]string{
		{"settings.json", "SETTINGS.json", "\u017fettings.json", "\u017fetting\u017f.json"},
		{"st.js", "\ufb06.js", "\ufb05.js"},
		{"caf\u00e9.js", "cafe\u0301.js", "CAF\u00c9.js"},
		{"k", "\u212a"},
	} {
		for _, n := range names {
			if got := fold(n); got != fold(names[0]) {
				t.Errorf("fold(%q) = %q, want %q", n, got, fold(names[0]))
			}
		}
	}
	if fold("a") == fold("\u0430") { // Cyrillic
		t.Error("different letters that look the same are the same")
	}
}

func TestMatch(t *testing.T) {
	for _, tt := range []struct {
		pattern, name string
		want          bool
	}{
		{"a", "a", true}, {"a", "ab", false}, {"*", "", true}, {"*", ".x", true},
		{"a*", "a", true}, {"a*a", "a", false}, {"a*a", "aa", true}, {"*.js", "x.js.txt", false},
		{"a*b*c", "a1b2c", true}, {"a*b*c", "a1c2b", false}, {"a*b*b", "ab", false}, {"[a]*", "a", false}, {"?*", "a", false},
	} {
		if got := match(tt.pattern, tt.name); got != tt.want {
			t.Errorf("match(%q, %q) = %v", tt.pattern, tt.name, got)
		}
	}
}

// FuzzMatch compares match with a regular expression, which is slower.
func FuzzMatch(f *testing.F) {
	f.Add("a*b*c", "a1b2c")
	f.Add("*", "")
	f.Add("a*a", "a")
	f.Fuzz(func(t *testing.T, pattern, name string) {
		if !utf8.ValidString(pattern) || !utf8.ValidString(name) || strings.Count(pattern, "*") > 4 {
			return // packs are valid text with few *, and a regular expression needs it
		}
		re := regexp.MustCompile(`(?s)\A` + strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, `.*`) + `\z`)
		if got, want := match(pattern, name), re.MatchString(name); got != want {
			t.Errorf("match(%q, %q) = %v, want %v", pattern, name, got, want)
		}
	})
}

// BenchmarkVisitor passes 250,000 files, as many as a developer's disk can have,
// to a search for 2,500 traces. A name that is in none of them costs a table
// lookup. One that is in 100 of them is the worst case: it is compared with each.
func BenchmarkVisitor(b *testing.B) {
	dir := b.TempDir()
	fakemachine.WriteFiles(b, dir, map[string]string{"index.js": "", "other.js": ""})
	entries, err := os.ReadDir(dir)
	if err != nil {
		b.Fatal(err)
	}
	var packs []*campaign.Pack
	for i := range 100 {
		p := &campaign.Pack{ID: fmt.Sprint("fake-", i), Traces: []campaign.Trace{{In: campaign.Project, Path: ".fake/index.js"}}}
		for j := range 24 {
			p.Traces = append(p.Traces, campaign.Trace{In: campaign.Project, Path: fmt.Sprintf(".fake/worm-%d-%d.js", i, j)})
		}
		packs = append(packs, p)
	}
	visit := New(packs, campaign.MacOS).Visitor(openRoot(b, dir))
	for i, name := range []string{"in 100 traces", "in no trace"} {
		b.Run(name, func(b *testing.B) {
			p := "web/node_modules/a/lib/" + entries[i].Name()
			b.ReportAllocs()
			for b.Loop() {
				for range 250_000 {
					visit(p, entries[i])
				}
			}
		})
	}
}
