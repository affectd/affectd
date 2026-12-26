package inventory

import (
	"bytes"
	"errors"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/poetrylock"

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

// pypiFuzzFiles maps each file name the PyPI extractors read to the fixture
// file that seeds it.
var pypiFuzzFiles = []struct{ name, seed string }{
	{"poetry.lock", "poetry-app/poetry.lock"},
	{"pdm.lock", "pdm-app/pdm.lock"},
	{"uv.lock", "uv-app/uv.lock"},
	{"pylock.toml", "pylock-app/pylock.dev.toml"},
	{"Pipfile.lock", "pipenv-app/Pipfile.lock"},
	{"requirements.txt", "requirements.txt"},
	{"x-1.0.dist-info/METADATA", venv + "claims_other_name-6.6.6.dist-info/METADATA"},
	{"x.egg-info", venv + "distutils_file-0.8-py3.12.egg-info"},
	{"x-1.0.dist-info/PKG-INFO", venv + "claims_other_name-6.6.6.dist-info/METADATA"},
}

func readSeed(f *testing.F, name string) []byte {
	f.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "fixtures", "python-project", filepath.FromSlash(name)))
	if err != nil {
		f.Fatal(err)
	}
	return b
}

// FuzzExtractPyPI does for the PyPI extractors what FuzzExtractNpm does for
// npm's. It also checks that names come out normalised and that an installed
// package is found under its directory's name whatever its metadata holds.
func FuzzExtractPyPI(f *testing.F) {
	for i, file := range pypiFuzzFiles {
		f.Add(uint8(i), readSeed(f, file.seed))
	}
	f.Add(uint8(5), []byte("\xff\xfes\x00i\x00x\x00=\x00=\x001\x00"))
	f.Add(uint8(4), []byte(`{"docs":{"a":{"version":"===1"},"b":{"version":1}},"x":[]}`))
	f.Add(uint8(5), []byte("# coding: latin-1\n\x85a (==1,<2)\r--requirement=b.txt"))
	f.Add(uint8(5), []byte("# coding: cp1252\n-e git+https://x/a.git\n-r ../x/./requirements.txt\na@b.whl[x]\nc===${X}"))
	f.Add(uint8(2), []byte("[[ \"distribution\" ]]\nname = \"a\"\ndistribution = 1"))
	f.Add(uint8(5), []byte("-r other.txt\nsix==1.0 \\\n --hash=x"))

	exs, err := pypiExtractors()
	if err != nil {
		f.Fatal(err)
	}
	// ErrExtractorPanic is a finding here, even though a scan survives it.
	allowed := map[string]bool{}
	for _, ex := range exs {
		allowed[ex.Name()+": "+ErrUnparsable.Error()] = true
		allowed[ex.Name()+": "+ErrIncomplete.Error()] = true
	}

	f.Fuzz(func(t *testing.T, which uint8, data []byte) {
		name := pypiFuzzFiles[int(which)%len(pypiFuzzFiles)].name
		dir := t.TempDir()
		fakemachine.WriteFiles(t, dir, map[string]string{name: string(data)})

		res, err := scan(t.Context(), openRoot(t, dir), exs)
		if err != nil {
			t.Fatalf("scan error = %v", err)
		}
		for _, p := range res.Packages {
			if p.Ecosystem != PyPI || p.Name == "" || p.Name != PyPI.normalize(p.Name) || !slices.Equal(p.Locations, []string{name}) {
				t.Errorf("package %+v, want a PyPI package with a normalised name, found in %q", p, name)
			}
		}
		for _, e := range res.Errors {
			if !allowed[e.Err.Error()] && !errors.Is(e, safeio.ErrTooLarge) {
				t.Errorf("error %q is not exactly one of the scanner's own", e.Err)
			}
		}
		if strings.HasPrefix(name, "x-1.0.dist-info/") {
			assertInstalledX(t, res.Packages)
		}
	})
}

// extensionFuzzFiles are the files the extension extractors read.
var extensionFuzzFiles = []string{
	".vscode/extensions/extensions.json",
	".vscode/extensions/x.y-1.0.0-linux-x64/package.json",
}

// FuzzExtractExtensions does for the extension extractors what FuzzExtractNpm
// does for npm's. It also checks that an extension is found under its folder's
// name whatever its manifest holds.
func FuzzExtractExtensions(f *testing.F) {
	addExtensionSeeds(f)

	exs := extensionExtractors()
	// No size-limit error is expected: the fuzzer's inputs stay far below it.
	allowed := map[string]bool{exs[0].Name() + ": " + ErrIncomplete.Error(): true}
	for _, ex := range exs {
		allowed[ex.Name()+": "+ErrUnparsable.Error()] = true
	}

	f.Fuzz(func(t *testing.T, which uint8, data []byte) {
		name := extensionFuzzFiles[int(which)%len(extensionFuzzFiles)]
		dir := t.TempDir()
		fakemachine.WriteFiles(t, dir, map[string]string{name: string(data)})

		res, err := scan(t.Context(), openRoot(t, dir), exs)
		if err != nil {
			t.Fatalf("scan error = %v", err)
		}
		for _, p := range res.Packages {
			if p.Ecosystem != VSCode || p.Name == "" || p.Name != VSCode.normalize(p.Name) || slices.ContainsFunc(p.Locations, func(l string) bool { return l != name && l != path.Dir(name) }) {
				t.Errorf("package %+v, want an extension with a normalised name, found in %q or its folder", p, name)
			}
		}
		for _, e := range res.Errors {
			if !allowed[e.Err.Error()] {
				t.Errorf("error %q is not exactly one of the scanner's own", e.Err)
			}
		}
		if name == extensionFuzzFiles[1] && !slices.ContainsFunc(res.Packages, func(p Package) bool { return p.Name == "x.y" && p.Version == "1.0.0" }) {
			t.Errorf("packages %+v don't include x.y 1.0.0, which the folder names", res.Packages)
		}
	})
}

// addExtensionSeeds seeds the fuzzer with a list and a manifest from the
// fixture, and with broken ones.
func addExtensionSeeds(f *testing.F) {
	f.Helper()
	editors := filepath.Join("..", "..", "testdata", "fixtures", "editors", ".vscode", "extensions")
	for i, name := range []string{"extensions.json", "fakepub.formatter-1.2.3/package.json"} {
		b, err := os.ReadFile(filepath.Join(editors, filepath.FromSlash(name)))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(i), b)
	}
	for _, list := range []string{"", "[", "[]]", "[1,{}]", `[{"identifier":{"id":"A.b"},"version":"1"},`, `{"a":1}`} {
		f.Add(uint8(0), []byte(list))
	}
	for _, manifest := range []string{"", "null", `{"name":1}`, `{"name":"İ","version":"1"}`} {
		f.Add(uint8(1), []byte(manifest))
	}
}

func assertInstalledX(t *testing.T, pkgs []Package) {
	t.Helper()
	if !slices.ContainsFunc(pkgs, func(p Package) bool { return p.Name == "x" && p.Version == "1.0" }) {
		t.Errorf("packages %+v don't include x 1.0, which the directory names", pkgs)
	}
}

// FuzzCheckTOML looks for a valid file that checkTOML misreads, such as by
// missing the end of a string. Whatever came before, it must refuse the nested
// value appended here.
func FuzzCheckTOML(f *testing.F) {
	for _, file := range pypiFuzzFiles[:4] {
		f.Add(readSeed(f, file.seed))
	}
	for _, seed := range []string{
		`a = """x"""""`, `a = '''x'''''`, `a = "\\"`, `a = '\'`, `a = """\""""`, `a = ""`, "a = 1 # it's", "\ufeffa = 1",
		`"a#b" = {"c]" = [1, "]"]}`, `["a.b".'c"']`, "a = [ # [\n]", "a = 1979-05-27 07:32:00",
	} {
		f.Add([]byte(seed))
	}
	parser, err := poetrylock.New(nil)
	if err != nil {
		f.Fatal(err)
	}
	nested := "\nzz = " + strings.Repeat("[", maxTOMLDepth+1)

	f.Fuzz(func(t *testing.T, data []byte) {
		if checkTOML(data) != nil {
			return // refused, so it is never parsed
		}
		if _, err := parser.Extract(t.Context(), &filesystem.ScanInput{Path: "poetry.lock", Reader: bytes.NewReader(data)}); err != nil {
			return
		}
		if checkTOML(append(slices.Clip(data), nested...)) == nil {
			t.Errorf("checkTOML misses a nested value after %q", data)
		}
	})
}
