package inventory

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/poetrylock"

	"github.com/affectd/affectd/internal/fakemachine"
	"github.com/affectd/affectd/internal/safeio"

	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pypipurl"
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
			if p.Ecosystem != PyPI || p.Name == "" || p.Name != PyPI.Normalize(p.Name) || !slices.Equal(p.Locations, []string{name}) {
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
			if p.Ecosystem != VSCode || p.Name == "" || p.Name != VSCode.Normalize(p.Name) || slices.ContainsFunc(p.Locations, func(l string) bool { return l != name && l != path.Dir(name) }) {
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

// FuzzNormalizePyPI checks the names that Normalize takes as they are against the
// rule itself.
func FuzzNormalizePyPI(f *testing.F) {
	for _, name := range []string{"requests", "foo-bar", "foo--bar", "-foo-", "foo-", "Foo.Bar", "foo_bar", "foo-_bar", "é", "K", ""} {
		f.Add(name)
	}
	f.Fuzz(func(t *testing.T, name string) {
		if got, want := PyPI.Normalize(name), pypipurl.MakePackageURL(name, "").Name; got != want {
			t.Errorf("Normalize(%q) = %q, want %q", name, got, want)
		}
	})
}

// mcpFuzzFiles are files that the MCP extractor reads, one of each kind that
// it treats differently.
var mcpFuzzFiles = []string{".cursor/mcp.json", ".claude.json", ".mcp.json"}

// extractMCP runs the MCP extractor on data as the scanner does, but without
// writing a file, which would leave the fuzzer time for little else.
func extractMCP(t *testing.T, name string, data []byte) (mcpServers, error) {
	t.Helper()
	info, err := fs.Stat(fstest.MapFS{name: {Data: data}}, name)
	if err != nil {
		t.Fatal(err)
	}
	found := mcpServers{}
	_, err = runExtract(t.Context(), mcpConfig{found: found}, &filesystem.ScanInput{Path: name, Info: info, Reader: bytes.NewReader(data)})
	return found, err
}

var (
	keptCommand = regexp.MustCompile(`^([A-Za-z]:)?[^\s=:"'<>()\[\],;|&]*$`)
	keptAddress = regexp.MustCompile(`^((https?|wss?)://[^/\\?#@\s]+|\$\{(env:)?\w+\}|…)?$`)
	// keptSpecial is what a kept command may hold besides that.
	keptSpecial = strings.NewReplacer("Program Files (x86)", "", "Program Files", "", "Application Support", "", "${env:", "")
)

// keepsTooMuch reports whether what is kept of a server's command and URL holds
// anything that isn't known to be safe.
func keepsTooMuch(command, url string) bool {
	return !keptCommand.MatchString(keptSpecial.Replace(command)) || !keptAddress.MatchString(url)
}

// plainServerNames returns the names in the last "mcpServers" of data, or none
// if data isn't plain JSON or can hold more servers than are read.
func plainServerNames(data []byte) []string {
	if len(data) >= maxMCPServers*len(`"":1,`) {
		return nil
	}
	var config, servers map[string]json.RawMessage
	if json.Unmarshal(data, &config) != nil || json.Unmarshal(config["mcpServers"], &servers) != nil {
		return nil
	}
	return slices.Collect(maps.Keys(servers))
}

// FuzzExtractMCP feeds attacker-written bytes to the MCP extractor. Whatever
// the bytes, it must finish, keep nothing of a command or a URL but what is
// known to be safe, and fail only with the scanner's own errors. If the file is
// plain JSON, a simple reader of it must find no name that is missing here.
func FuzzExtractMCP(f *testing.F) {
	for i, file := range []string{".cursor/mcp.json", ".claude.json", "projects/shop/.mcp.json"} {
		b, err := os.ReadFile(filepath.Join(mcpFixture, filepath.FromSlash(file)))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(i), b)
	}
	for _, config := range []string{
		"", "[", "{//\r\n}", "{/*", `{"a":[1,],}`, `{"mcpServers":{"a":1,"a":{"url":"https:\\\\b@c:1/d"},"":{"command":"a b"}}}`,
		"{\"mcpServers\":{\"\xff\":{\"command\":\"\\ud800\"}}}", `{"mcpServers":{},"mcpServers":[]}`,
	} {
		f.Add(uint8(0), []byte(config))
	}
	// ErrExtractorPanic isn't here, so a panic is a finding.
	allowed := map[string]bool{}
	for _, sentinel := range []error{ErrUnparsable, ErrIncomplete} {
		allowed[mcpConfig{}.Name()+": "+sentinel.Error()] = true
	}

	f.Fuzz(func(t *testing.T, which uint8, data []byte) {
		name := mcpFuzzFiles[int(which)%len(mcpFuzzFiles)]
		servers, err := extractMCP(t, name, data)
		names := map[string]bool{}
		for s := range servers {
			names[s.Name] = true
			if s.Source != name || keepsTooMuch(s.Command, s.URL) {
				t.Errorf("server %+q isn't from %q or keeps too much", s, name)
			}
		}
		if err != nil && !allowed[err.Error()] {
			t.Errorf("error %q is not exactly one of the scanner's own", err)
		}
		for _, server := range plainServerNames(data) {
			if !names[mcpName(server)] {
				t.Errorf("no server is called %q", server)
			}
		}
	})
}

// FuzzMCPSecret puts a secret, with anything around it, everywhere that a
// configuration can hold one. It must never get into the result or an error.
func FuzzMCPSecret(f *testing.F) {
	// With capital letters, in hexadecimal, and with neither.
	secrets := []string{"FAKE-npm-token-0000", "fa4e0000fa4e0000fa4e0000fa4e0000", "0fake0token0with0thirty0chars0"}
	for _, around := range [][2]string{
		{"", ""}, {"Bearer ", ""}, {"--api-key=", ""}, {"--token ", " -y"}, {"-e KEY=", " image"},
		{"postgres://user:", "@db.example.com/x"}, {"@", "@"}, {"/", "/"}, {"?key=", "#"}, {"\"", "\\"},
		{"Program Files/", ""}, {"Application Support/", ""}, {"${A:-", ""}, {"\u00a0", "\u200b"}, {"\n", "\n"}, {"*/", "//"},
		{"server@1.0.0-", ""}, {"server:", ""}, {"1.0.0-", ""}, {"server==1.0,", ""},
	} {
		f.Add(around[0], around[1])
	}

	f.Fuzz(func(t *testing.T, before, after string) {
		for _, secret := range secrets {
			value := before + secret + after
			servers := serversWithSecret(before, secret, after)
			config, err := json.Marshal(map[string]any{
				"mcpServers": servers,
				"projects":   map[string]any{"/p": map[string]any{"mcpServers": servers, "history": []string{value}}},
				value:        value,
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, file := range mcpFuzzFiles {
				for _, data := range [][]byte{config, append([]byte("// "+value+"\n"), config...), config[:len(config)*2/3]} {
					found, err := extractMCP(t, file, data)
					if out := fmt.Sprintf("%+v %v", found, err); strings.Contains(out, secret) {
						t.Errorf("%s: the secret got out: %s", file, out)
					}
				}
			}
		}
	})
}

// serversWithSecret returns the entries of servers that hold the secret, in
// every place that an entry has.
func serversWithSecret(before, secret, after string) map[string]any {
	value := before + secret + after
	server := map[string]any{
		"command":       "npx " + value,
		"args":          []string{value, "--key=" + value, "--key", value},
		"env":           map[string]string{"KEY": value, value: "x"},
		"envFile":       value,
		"headers":       map[string]string{"Authorization": value, value: "x"},
		"headersHelper": value,
		"auth":          map[string]string{"CLIENT_SECRET": value},
		"url":           "https://mcp.example.com/" + value,
		"serverUrl":     "https://mcp.example.com?key=" + value,
		value:           value,
	}
	servers := map[string]any{
		"every field":      server,
		"value in command": map[string]string{"command": "KEY=" + value + " npx"},
		"https://user:x@mcp.example.com/?key=" + secret: map[string]string{"command": "npx"},
		"command is a list": map[string]any{
			"command": []string{"npx", value},
		},
	}
	// A launcher's package is recorded, and the secret can be in its place.
	for program, start := range map[string][]string{"npx": {"-y"}, "uvx": {"-q"}, "docker": {"run", "--rm"}, "cmd": {"/c", "npx"}} {
		servers[program] = map[string]any{"command": program, "args": append(slices.Clone(start), value)}
		servers[program+" with a version"] = map[string]any{"command": program, "args": append(slices.Clone(start), "server@"+value)}
	}
	for option, program := range map[string]string{"-p": "npx", "--package": "npx", "--from": "uvx"} {
		servers[option] = map[string]any{"command": program, "args": []string{option, "server", option, value, value}}
		servers[option+" with a version"] = map[string]any{"command": program, "args": []string{option + "=server@" + value, option, "server==" + value}}
	}
	servers["--with"] = map[string]any{"command": "uv", "args": []string{"run", "--with", value, "--with=server==" + value, value}}
	// These end the user name and password, or the default value, so what
	// follows isn't in the same place any more.
	if !strings.ContainsAny(value, `/\?#`) {
		servers["password"] = map[string]string{"url": "https://user:" + value + "@mcp.example.com/"}
		// An "@" makes what is before it the user, and the secret the host.
		if !strings.Contains(before, "@") {
			servers["port"] = map[string]string{"url": "https://mcp.example.com:" + value + "/"}
		}
	}
	if !strings.Contains(value, "}") {
		servers["default"] = map[string]string{"command": "./x${KEY:-" + value + "}", "url": "https://a${KEY:-" + value + "}.example.com"}
		servers["nested default"] = map[string]string{"command": "./x${A:-${B}" + value + "}", "url": "https://a${A:-${B}" + value + "}.example.com"}
		servers["leading nested default"] = map[string]string{"command": "${A:-${B}" + value + "}", "url": "${A:-https://${B}" + value + "}.example.com"}
	}
	return servers
}
