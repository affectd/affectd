package inventory

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/affectd/affectd/internal/fakemachine"
	"github.com/affectd/affectd/internal/safeio"
)

// fuzzNames are the files the npm extractors read, so every one of them
// meets the fuzzed bytes.
var fuzzNames = []string{
	"package-lock.json",
	"npm-shrinkwrap.json",
	"pnpm-lock.yaml",
	"yarn.lock",
	"bun.lock",
	"node_modules/x/package.json",
}

// fuzzName returns the fuzz input that selects name from fuzzNames.
func fuzzName(tb testing.TB, name string) uint8 {
	tb.Helper()
	i := slices.Index(fuzzNames, name)
	if i < 0 {
		tb.Fatalf("%q isn't in fuzzNames", name)
	}
	return uint8(i)
}

// FuzzExtractNpm feeds attacker-written bytes to each npm extractor through
// the scanner. Whatever the bytes, the scan must finish; every package must
// carry a name and the file it came from; and every failure must be exactly
// one of the scanner's own errors, so none of them quotes the file.
func FuzzExtractNpm(f *testing.F) {
	addFuzzSeeds(f)

	exs, err := npmExtractors()
	if err != nil {
		f.Fatal(err)
	}
	allowed := map[string]bool{}
	for _, ex := range exs {
		for _, sentinel := range []error{ErrUnparsable, ErrIncomplete, ErrExtractorPanic} {
			allowed[ex.Name()+": "+sentinel.Error()] = true
		}
	}

	f.Fuzz(func(t *testing.T, which uint8, data []byte) {
		name := fuzzNames[int(which)%len(fuzzNames)]
		dir := t.TempDir()
		fakemachine.WriteFiles(t, dir, map[string]string{name: string(data)})

		res, err := scan(t.Context(), openRoot(t, dir), exs)
		if err != nil {
			t.Fatalf("scan error = %v", err)
		}
		for _, p := range res.Packages {
			if p.Ecosystem != NPM || p.Name == "" || !slices.Equal(p.Locations, []string{name}) {
				t.Errorf("package %+v, want an npm package with a name, found in %q", p, name)
			}
		}
		for _, e := range res.Errors {
			// A file over its limit is refused by safeio before any
			// extractor sees it.
			if !allowed[e.Err.Error()] && !errors.Is(e.Err, safeio.ErrTooLarge) {
				t.Errorf("error %q is not exactly one of the scanner's own", e.Err)
			}
		}
	})
}

// addFuzzSeeds seeds the fuzzer with each fixture file, with unusual entries and
// with a file over its size limit.
func addFuzzSeeds(f *testing.F) {
	fixture := filepath.Join("..", "..", "testdata", "fixtures", "npm-project")
	for _, seed := range []struct{ name, path string }{
		{"package-lock.json", "package-lock.json"},
		{"npm-shrinkwrap.json", "shrinkwrap-app/npm-shrinkwrap.json"},
		{"pnpm-lock.yaml", "pnpm-app/pnpm-lock.yaml"},
		{"yarn.lock", "yarn-app/yarn.lock"},
		{"bun.lock", "bun-app/bun.lock"},
		{"node_modules/x/package.json", "node_modules/left-pad/package.json"},
	} {
		b, err := os.ReadFile(filepath.Join(fixture, filepath.FromSlash(seed.path)))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(fuzzName(f, seed.name), b)
	}
	f.Add(fuzzName(f, "package-lock.json"), []byte(`{"packages":{"node_modules/a":null}}`))
	f.Add(fuzzName(f, "bun.lock"), []byte(`{"packages":{"a":[]}}`))
	// A lockfile v1 alias without a version.
	f.Add(fuzzName(f, "package-lock.json"), []byte(`{"lockfileVersion":1,"dependencies":{"x":{"version":"npm:foo"}}}`))
	f.Add(fuzzName(f, "yarn.lock"), []byte("? \"a@npm:b, a@npm:c@1, @s/a@npm:\"\n:\n  version: 1\n  resolution: \"d@npm:1\"\n"))
	f.Add(fuzzName(f, "package-lock.json"), []byte(`{"packages":{"node_modules/a":{"version":"1"}},"dependencies":{"a":{"version":"npm:@b/c@1"},"d":{"version":"file:e"}}}`))
	f.Add(fuzzName(f, "pnpm-lock.yaml"), []byte("---\npackages:\n  /@a/b/1_c@1:\n    name: d\n  ? 'e@file:f(g)'\n  : version: \"1\"\nsnapshots:\n  h@1(i@1): {}\n"))
	// Over package-lock.json's limit, so safeio refuses it.
	f.Add(fuzzName(f, "package-lock.json"), make([]byte, maxPackageLockSize+1))
}
