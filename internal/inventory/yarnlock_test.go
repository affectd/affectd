package inventory

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/affectd/affectd/internal/fakemachine"
)

// Every package that an entry can stand for is reported.
func TestInventoryYarnNames(t *testing.T) {
	const lock = "yarn.lock"
	pkgs := func(names ...string) []Package {
		var ps []Package
		for _, name := range names {
			ps = append(ps, Package{Ecosystem: NPM, Name: name, Version: "6.6.6"})
		}
		return ps
	}
	const (
		v1    = "  version \"6.6.6\"\n  resolved \"https://registry.yarnpkg.com/evil/-/evil-6.6.6.tgz#0000\"\n"
		berry = "  version: 6.6.6\n  resolution: \"evil@npm:6.6.6\"\n"
	)
	runNpmFileTests(t, []npmFileTest{
		{"several ranges", lock, "evil@^6.0.0, evil@^6.6.0, \"evil@>=6 <7\":\n" + v1, pkgs("evil"), nil},
		{"several names", lock, "safe@^1.0.0, evil@^6.0.0:\n" + v1, pkgs("evil", "safe"), nil},
		{"several names in one string", lock, "\"safe@npm:^1.0.0, evil@npm:^6.0.0\":\n" + berry, pkgs("evil", "safe"), nil},
		{"scope", lock, "\"@scope/evil@^6.0.0\":\n" + v1, pkgs("@scope/evil"), nil},
		{"name alone", lock, "evil:\n" + v1, pkgs("evil"), nil},
		{"alias", lock, "\"safe@npm:evil@^6.0.0\":\n" + v1, pkgs("evil"), nil},
		{"scoped alias", lock, "\"safe@npm:@scope/evil@^6.0.0\":\n" + v1, pkgs("@scope/evil"), nil},
		{"aliases side by side", lock, "\"a@npm:evil@^6.0.0, b@npm:evil@^6.0.0, c@npm:evil@^6.0.0\":\n" + v1, pkgs("evil"), nil},
		{"alias with its own name", lock, "\"safe@npm:evil@^6.0.0\":\n  name safe\n" + v1, pkgs("evil"), nil},
		{"tag", lock, "\"evil@npm:latest\":\n" + berry, pkgs("evil"), nil},
		{"range", lock, "\"evil@npm:^6.0.0 || 7\":\n" + berry, pkgs("evil"), nil},
		// yarn 1 takes the text as a package, and yarn 2 as a tag.
		{"alias without a range", lock, "\"safe@npm:evil\":\n" + v1, pkgs("evil", "safe"), nil},
		{"scoped alias without a range", lock, "\"safe@npm:@scope/evil\":\n" + v1, pkgs("@scope/evil", "safe"), nil},
		{"alias of a name that starts with a digit", lock, "\"safe@npm:7zip-evil\":\n" + v1, pkgs("7zip-evil", "safe"), nil},
		{"alias of a name like a version", lock, "\"safe@npm:1.0.0-evil\":\n" + v1, pkgs("1.0.0-evil", "safe"), nil},
		{"alias with an empty range", lock, "\"safe@npm:evil@\":\n" + v1, pkgs("evil", "safe"), nil},
		{"tag without a resolution", lock, "\"evil@npm:latest\":\n  version: 6.6.6\n", pkgs("evil", "latest"), nil},
		// yarn 1 ignores a resolution, but can't read a version without quotes.
		{"alias without a range but with a resolution", lock, "\"safe@npm:evil\":\n  version \"6.6.6\"\n  resolution \"safe@npm:6.6.6\"\n", pkgs("evil", "safe"), nil},
		{"word as the version", lock, "\"safe@npm:evil\":\n  version: v6\n  resolution: \"safe@npm:v6\"\n",
			[]Package{{Ecosystem: NPM, Name: "evil", Version: "6"}, {Ecosystem: NPM, Name: "safe", Version: "6"}}, nil},
		{"alias in yarn's own registry", lock, "\"safe@yarn:evil@^6.0.0\":\n" + v1, pkgs("evil"), nil},
		{"alias in yarn's own registry without a range", lock, "\"safe@yarn:evil\":\n" + v1, pkgs("evil", "safe"), nil},
		{"range without a resolution", lock, "\"evil@npm:^6.0.0\":\n" + v1, pkgs("evil"), nil},
		{"resolution of another package", lock, "\"safe@npm:^1.0.0\":\n" + berry, pkgs("evil", "safe"), nil},
		{"name of another package", lock, "safe@^1.0.0:\n  name evil\n" + v1, pkgs("evil", "safe"), nil},
		{"address with a name", lock, "\"https://git.example.com/evil.tgz\":\n  name evil\n" + v1, pkgs("evil"), nil},
		{"escape", lock, "\"\\u0065vil@^6.0.0\":\n" + v1, pkgs("evil"), nil},
		{"patch", lock, "\"evil@patch:evil@npm%3A^6.0.0#~/fix.patch\":\n  version: 6.6.6\n  resolution: \"evil@patch:evil@npm%3A6.6.6#~/fix.patch::version=6.6.6&hash=0000\"\n", pkgs("evil"), nil},
		{"key too long for one line", lock, "? \"evil@npm:^6.0.0, evil@npm:^6.6.0\"\n:\n" + berry, pkgs("evil"), nil},
		{"CRLF", lock, "# yarn lockfile v1\r\n\r\nevil@^6.0.0:\r\n  version \"6.6.6\"\r\n", pkgs("evil"), nil},
		{"no line end", lock, "evil@^6.0.0:\n  version \"6.6.6\"", pkgs("evil"), nil},
		{"long line", lock, "# " + strings.Repeat("x", 70<<10) + "\nevil@^6.0.0:\n" + v1, pkgs("evil"), nil},
		{"project itself", lock, "__metadata:\n  version: 8\n  cacheKey: 10\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n  dependencies:\n    evil: \"npm:^6.0.0\"\n  languageName: unknown\n  linkType: soft\n\n" +
			"\"evil@npm:^6.0.0\":\n" + berry + "  bin:\n    evil: ./bin.js\n  conditions: (os=linux | os=darwin) & cpu=x64\n  checksum: 10/0000\n  languageName: node\n  linkType: hard\n", pkgs("evil"), nil},
		// yarn 1 takes any range that the package.json has too.
		{"range that is the project's in yarn 2", lock, "\"evil@workspace:.\":\n" + v1, pkgs("evil"), nil},
		{"project's range and resolution in yarn 1", lock, "\"evil@workspace:.\":\n  resolution \"evil@workspace:.\"\n" + v1, pkgs("evil"), nil},
		{"project's range with another resolution", lock, "\"safe@workspace:.\":\n" + berry, pkgs("evil", "safe"), nil},
		{"patch of another package", lock, "\"safe@patch:evil@npm%3A6.6.6#./p.patch\":\n  version: 6.6.6\n  resolution: \"safe@patch:evil@npm%3A6.6.6#./p.patch::version=6.6.6&hash=0000\"\n", pkgs("evil", "safe"), nil},
		{"patch of a scoped package", lock, "\"safe@patch:@s/evil@npm%3A6.6.6#./p.patch\":\n  version: 6.6.6\n  resolution: \"safe@patch:%40s%2Fevil@npm%3A6.6.6#./p.patch::version=6.6.6\"\n", pkgs("@s/evil", "safe"), nil},
		{"address of the archive", lock, "\"evil@npm:^6.0.0\":\n  version: 6.6.6\n  resolution: \"evil@npm:6.6.6::__archiveUrl=https%3A%2F%2Fexample.com%2Fevil.tgz\"\n", pkgs("evil"), nil},
		{"package that claims to be the project", lock, "\"evil@npm:^6.0.0\":\n  version: 6.6.6\n  resolution: \"app@workspace:.\"\n", pkgs("evil"), nil},
	})
}

// yarn writes its lockfile in one form. What the scan can't read as yarn does
// is reported, along with everything it could read.
func TestInventoryYarnForm(t *testing.T) {
	const (
		lock = "yarn.lock"
		ok   = "ok@^1.0.0:\n  version \"1.0.0\"\n"
	)
	okPkg := Package{Ecosystem: NPM, Name: "ok", Version: "1.0.0"}
	evil := func(version string) []Package {
		return []Package{{Ecosystem: NPM, Name: "evil", Version: version}, okPkg}
	}
	runNpmFileTests(t, []npmFileTest{
		{"no version", lock, "evil@^6.0.0:\n  resolved \"https://registry.yarnpkg.com/evil.tgz\"\n\n" + ok, evil(""), ErrIncomplete},
		{"no fields", lock, ok + "evil@^6.0.0:\n", evil(""), ErrIncomplete},
		{"two spaces", lock, "evil@^6.0.0:\n  version  \"6.6.6\"\n\n" + ok, evil(""), ErrIncomplete},
		{"deeper indentation", lock, "evil@^6.0.0:\n    version \"6.6.6\"\n\n" + ok, evil(""), ErrIncomplete},
		{"quoted field", lock, "evil@^6.0.0:\n  version \"1.0.0\"\n  \"version\" \"6.6.6\"\n\n" + ok, evil("1.0.0"), ErrIncomplete},
		{"two versions", lock, "evil@^6.0.0:\n  version \"1.0.0\"\n  version \"6.6.6\"\n\n" + ok, evil("6.6.6"), ErrIncomplete},
		{"two resolutions", lock, "\"safe@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"safe@npm:1.0.0\"\n  resolution: \"evil@npm:1.0.0\"\n",
			[]Package{{Ecosystem: NPM, Name: "evil", Version: "1.0.0"}, {Ecosystem: NPM, Name: "safe", Version: "1.0.0"}}, ErrIncomplete},
		// yarn 1 takes the name that follows the last colon.
		{"alias with two colons", lock, "\"safe@npm:x:evil@^6.0.0\":\n  version \"6.6.6\"\n", nil, ErrIncomplete},
		{"alias with a colon in its range", lock, "\"safe@npm:x@y:evil@6\":\n  version \"6.6.6\"\n", []Package{{Ecosystem: NPM, Name: "x", Version: "6.6.6"}}, ErrIncomplete},
		// yarn 1 reads several fields on one line.
		{"fields after a quoted value", lock, ok + "  resolved \"https://registry.yarnpkg.com/x.tgz\" name evil version \"6.6.6\"\n", []Package{okPkg}, ErrIncomplete},
		{"fields after a plain value", lock, ok + "  integrity sha512-FAKE name evil\n", []Package{okPkg}, ErrIncomplete},
		{"field after a colon", lock, ok + "  conditions: x name evil\n", []Package{okPkg}, ErrIncomplete},
		{"field after a number", lock, ok + "  integrity 1name:evil\n", []Package{okPkg}, ErrIncomplete},
		{"quoted field after a number", lock, ok + "  integrity 1name\"evil\"\n", []Package{okPkg}, ErrIncomplete},
		{"project indented further", lock, ok + "\"evil@workspace:.\":\n    version: 6.6.6\n    resolution: \"evil@npm:6.6.6\"\n", evil(""), ErrIncomplete},
		// yarn 2 and later install the version in the resolution.
		{"another version in the resolution", lock, "\"evil@npm:*\":\n  version: 1.0.0\n  resolution: \"evil@npm:6.6.6\"\n",
			[]Package{{Ecosystem: NPM, Name: "evil", Version: "1.0.0"}, {Ecosystem: NPM, Name: "evil", Version: "6.6.6"}}, nil},
		{"bare carriage return", lock, "# x\revil@^6.0.0:\r  version \"6.6.6\"\n" + ok, nil, ErrUnparsable},
		{"text after the version", lock, ok + "evil@^6.0.0:\n  version \"6.6.6\" x\n", evil(""), ErrIncomplete},
		{"version that isn't one", lock, ok + "evil@^6.0.0:\n  version \"6.6.6 x\"\n", evil(""), ErrIncomplete},
		{"flow mapping", lock, ok + "\"evil@npm:^6.0.0\": {version: 6.6.6}\n", evil(""), ErrIncomplete},
		{"single quotes", lock, ok + "'evil@npm:^6.0.0':\n  version: 6.6.6\n", []Package{okPkg}, ErrIncomplete},
		{"escape that isn't JSON", lock, ok + "\"\\x65vil@npm:^6.0.0\":\n  version: 6.6.6\n", []Package{okPkg}, ErrIncomplete},
		{"open string", lock, ok + "\"evil@npm:^6.0.0:\n  version: 6.6.6\n", []Package{okPkg}, ErrIncomplete},
		{"block text", lock, ok + "evil@^6.0.0:\n  version: |\n    6.6.6\n", evil(""), ErrIncomplete},
		{"text across lines", lock, ok + "evil@^6.0.0:\n  version: 6.6.6\n  x: \"\n  resolution: \"\n", evil("6.6.6"), ErrIncomplete},
		{"anchor", lock, ok + "evil@^6.0.0: &a\n  version: 6.6.6\n", evil("6.6.6"), ErrIncomplete},
		{"indented file", lock, " evil@^6.0.0:\n   version: 6.6.6\n", nil, ErrIncomplete},
		{"fields before any entry", lock, "  version \"6.6.6\"\n" + ok, []Package{okPkg}, ErrIncomplete},
		{"npm: and nothing else", lock, "\"evil@npm:\":\n  version: 6.6.6\n" + ok, evil("6.6.6"), nil},
		{"alias chain", lock, "\"" + strings.Repeat("a@npm:", 9000) + "a@1.0.0\":\n  version \"1.0.0\"\n", []Package{{Ecosystem: NPM, Name: "a", Version: "1.0.0"}}, ErrIncomplete},
	})
}

// The packages of a yarn.lock are limited by number, not only by the file's
// size, whether they have an entry each or share one.
func TestInventoryYarnEntries(t *testing.T) {
	for _, tt := range []struct{ name, entry, end string }{
		{"entries", "a%d:\n  version \"1\"\n", ""},
		{"names", "a%d, ", "a0:\n  version \"1\"\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			file := func(n int) string {
				var b strings.Builder
				for i := range n {
					fmt.Fprintf(&b, tt.entry, i)
				}
				return b.String() + tt.end
			}
			dir := t.TempDir()
			fakemachine.WriteFiles(t, dir, map[string]string{
				"at/yarn.lock":   file(maxLockEntries - 1),
				"over/yarn.lock": file(maxLockEntries + 1),
			})
			res := scanDir(t, dir)
			if len(res.Packages) != maxLockEntries-1 {
				t.Errorf("got %d packages, want the %d within the limit", len(res.Packages), maxLockEntries-1)
			}
			if len(res.Errors) != 1 || res.Errors[0].Path != "over/yarn.lock" || !errors.Is(res.Errors[0], ErrUnparsable) {
				t.Errorf("Errors = %v, want one for over/yarn.lock", res.Errors)
			}
		})
	}
}

// npm takes the address of a package from yarn.lock if there is no
// package-lock.json or that one has none, and installs another package if it isn't
// an address.
func TestInventoryYarnResolved(t *testing.T) {
	evil := []Package{{Ecosystem: NPM, Name: "evil", Version: "1.0.0"}}
	entry := func(resolved string) string {
		return "evil@^1.0.0:\n  version \"1.0.0\"\n  resolved " + resolved + "\n"
	}
	var tests []npmFileTest
	for _, resolved := range []string{
		`"https://registry.yarnpkg.com/evil/-/evil-1.0.0.tgz#0000"`, `"http://example.com/evil.tgz"`, `"git+ssh://git@example.com/evil.git#0000"`,
		`"git://example.com/evil.git#0000"`, `"ssh://git@example.com/evil.git#0000"`, `"file:evil.tgz#0000"`, `"file:..\\evil.tgz"`, `""`,
		`evil-1.0.0.tgz`, `"evil-1.0.0.tgz#0000"`, `"@scope-evil-1.0.0.tar.gz#0000"`, `"./evil.tgz#0000"`, `"../evil.tgz"`, `"/mirror/evil.tgz"`,
	} {
		tests = append(tests, npmFileTest{"address " + resolved, "yarn.lock", entry(resolved), evil, nil})
	}
	for _, resolved := range []string{
		`"npm:evil@6.6.6"`, `"NPM:evil@6.6.6"`, `"x@npm:evil@6.6.6"`, `"6.6.6"`, `6.6.6`, `latest`, `"^6.0.0"`, `"u/evil"`, `"u/evil.tgz"`, `"github:u/evil"`,
		`"x@6.6.6.tgz"`, `"6.6.6#evil.tgz"`, `"npm:evil.tgz"`, `"\u0068ttps://x@npm:evil@6.6.6"`, `" https://example.com/evil.tgz"`, `"git+?||6.6.6"`, `git+?||6.6.6`,
	} {
		tests = append(tests, npmFileTest{"another package " + resolved, "yarn.lock", entry(resolved), evil, ErrIncomplete})
	}
	tests = append(tests,
		npmFileTest{"deeper lines", "yarn.lock", "evil@^1.0.0:\n  version \"1.0.0\"\n  resolved:\n    raw \"npm:evil@6.6.6\"\n", evil, ErrIncomplete},
		npmFileTest{"last of two", "yarn.lock", entry(`"https://example.com/evil.tgz"`) + "  resolved \"npm:evil@6.6.6\"\n", evil, ErrIncomplete})
	runNpmFileTests(t, tests)
}
