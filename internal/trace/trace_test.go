package trace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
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
		{"an editor extension", campaign.Trace{In: campaign.Extensions, Path: "x.y-1/worm.js"}, campaign.Linux, []string{".vscode/extensions/x.y-1/worm.js"}},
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

// A file that can't be checked is never taken for a clean one.
func TestSearchTooLarge(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "big.js"))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(f.Truncate(maxSize+1), f.Close()); err != nil {
		t.Fatal(err)
	}
	p := pack(campaign.Trace{In: campaign.Home, Path: "big.js", SHA256: []string{hash("")}}, campaign.Trace{In: campaign.Home, Path: "big.js"})
	found, failed := search(t, dir, campaign.Linux, p)
	if !slices.Equal(found, []string{"big.js"}) || !slices.Equal(failed, []string{"big.js"}) {
		t.Errorf("found %q and errors for %q, want the one that only needs the name, and an error", found, failed)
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
	texts := [][]byte{[]byte(text), []byte("another text"), []byte("missing")}
	for _, at := range []int{0, 1, chunk - 1, chunk, chunk + 5, 2*chunk - 3, 2 * chunk, 3*chunk + 100} {
		content := strings.Repeat("x", at) + text + strings.Repeat("y", chunk-7) + "another text"
		sum, missing, err := read(strings.NewReader(content), texts)
		if err != nil || sum != hash(content) || len(missing) != 1 || !missing["missing"] {
			t.Errorf("at %d: missing %v, right hash %v, error %v", at, missing, sum == hash(content), err)
		}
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

// BenchmarkVisitor passes the files of a large disk to a search for 100 packs.
func BenchmarkVisitor(b *testing.B) {
	dir := b.TempDir()
	fakemachine.WriteFiles(b, dir, map[string]string{"index.js": ""})
	entries, err := os.ReadDir(dir)
	if err != nil {
		b.Fatal(err)
	}
	var packs []*campaign.Pack
	for i := range 100 {
		p := &campaign.Pack{ID: fmt.Sprint("fake-", i)}
		for j := range 25 {
			p.Traces = append(p.Traces, campaign.Trace{In: campaign.Project, Path: fmt.Sprintf(".fake/worm-%d-%d.js", i, j)})
		}
		packs = append(packs, p)
	}
	visit := New(packs, campaign.MacOS).Visitor(openRoot(b, dir))
	b.ReportAllocs()
	for b.Loop() {
		for range 250_000 {
			visit("web/node_modules/a/lib/index.js", entries[0])
		}
	}
}
