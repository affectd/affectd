package campaign

import (
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"unicode"

	"github.com/affectd/affectd/internal/safeio"
)

const (
	zeros = "0000000000000000000000000000000000000000000000000000000000000000"
	ones  = "1111111111111111111111111111111111111111111111111111111111111111"
)

func read(tb testing.TB, dir, name string) []byte {
	tb.Helper()
	root, err := safeio.OpenRoot(dir)
	if err != nil {
		tb.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	content, err := root.ReadFile(tb.Context(), name, 1<<20)
	if err != nil {
		tb.Fatal(err)
	}
	return content
}

// example returns the pack in campaigns/README.md, so that the documentation
// can't differ from what is accepted.
func example(tb testing.TB) string {
	tb.Helper()
	_, rest, ok := strings.Cut(string(read(tb, "../../campaigns", "README.md")), "```yaml\n")
	pack, _, ok2 := strings.Cut(rest, "```\n")
	if !ok || !ok2 {
		tb.Fatal("campaigns/README.md has no example")
	}
	return pack
}

func TestParse(t *testing.T) {
	got, err := Parse("fake-worm.yaml", []byte(example(t)))
	if err != nil {
		t.Fatal(err)
	}
	want := &Pack{
		ID:   "fake-worm",
		Name: "Fake Worm",
		References: map[string]string{
			"advisory": "https://example.com/advisories/fake-worm",
			"research": "https://example.com/blog/fake-worm-analysis",
		},
		Traces: []Trace{
			{In: Home, OS: []OS{MacOS}, Path: "Library/LaunchAgents/com.example.fake-worm.plist", Change: Created, Persistence: true, Sources: []string{"advisory", "research"}},
			{In: Home, OS: []OS{MacOS, Linux}, Path: ".zshrc", Contains: []string{"node ~/.fake-worm/run.js"}, Change: Edited, Persistence: true, Sources: []string{"research"}},
			{In: NodeModules, Path: "*/fake_worm.js", Change: Created, SHA256: []string{zeros, ones}, Sources: []string{"advisory"}},
			{In: NodeModules, Path: "@*/*/fake_worm.js", Change: Created, SHA256: []string{zeros, ones}, Sources: []string{"advisory"}},
			{In: NodeModules, Path: "fake-worm-loader/", Change: Created, Sources: []string{"advisory"}},
		},
		Response: Response{
			RemovePersistence: []string{"Unload and delete com.example.fake-worm.plist, and remove the added line from .zshrc."},
			RevokeCredentials: []string{"Revoke your npm and GitHub tokens, all at once."},
			LookForAbuse:      []string{"Look for repositories and npm releases that you didn't make."},
			CleanUp:           []string{"Delete node_modules and install again from a clean lockfile."},
			Verify:            []string{"Scan again. There should be no findings."},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

// TestPacks checks every pack that users are going to get.
func TestPacks(t *testing.T) {
	const dir = "../../campaigns"
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.Name() == "README.md" {
			continue
		}
		if _, err := Parse(f.Name(), read(t, dir, f.Name())); err != nil {
			t.Errorf("%s: %v", f.Name(), err)
		}
	}
}

const minimal = `id: fake
name: Fake
references: {a: "https://example.com/a"}
traces:
  - in: home
    path: .fake/run.js
    change: created
    sources: [a]
response:
  clean_up: [Delete it.]
  verify: [Scan again.]
`

func TestParseAccepts(t *testing.T) {
	for _, tt := range []struct{ name, old, with string }{
		{"the least that a pack needs", "", ""},
		{"a place that only one system has", "in: home", "in: appdata\n    os: [windows]"},
		{"the same without the system", "in: home", "in: library"},
		{"brackets, which are only text", ".fake/run.js", "app/[id].js"},
		{"text in another alphabet", "Delete it.", "Löschen 削除"},
		{"an edited file", "change: created", "change: edited\n    contains: [a text of the attack]"},
		{"a second trace that is found by its hash", "traces:\n", "traces:\n  - {in: temp, path: a.js, change: created, sha256: [" + ones + "], sources: [a]}\n"},
		{"a text of exactly the least length", "sources: [a]", "sources: [a]\n    contains: [1234567890123456]"},
		{"a short text with a long one", "sources: [a]", "sources: [a]\n    contains: [run, 1234567890123456]"},
		{"a * at the start of a name", ".fake/run.js", "'*.fake'\n    contains: [1234567890123456]"},
		{"a comment on its own line", "name: Fake", "# made up\nname: Fake"},
	} {
		if _, err := Parse("fake.yaml", []byte(strings.Replace(minimal, tt.old, tt.with, 1))); err != nil {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}

func TestParseRejects(t *testing.T) {
	const sources = "sources: [a]"
	for _, tt := range []struct{ name, old, with, want string }{
		{"an unknown field", "in: home", "in: home\n    contain: [something]", "field contain not found"},
		{"a field twice", "name: Fake", "name: Fake\nname: Other", "already defined"},
		{"something after the pack", "verify: [Scan again.]", "verify: [Scan again.]\n---\nid: other", "more after the pack"},
		{"not YAML", "id: fake", "id: [", "yaml"},
		{"another name than the file", "id: fake", "id: other", `"fake.yaml" isn't named after the id "other"`},
		{"no id", "id: fake", "", `id ""`},
		{"an id that is a path", "id: fake", "id: ../fake", `id "../fake"`},
		{"an id that is a device on Windows", "id: fake", "id: nul", `id "nul" can't be`},
		{"the id of the clean fixture", "id: fake", "id: clean", `id "clean" can't be`},
		{"a long id", "id: fake", "id: " + strings.Repeat("a", 101), "id "},
		{"no name", "name: Fake", "", "name: empty"},
		{"a long name", "name: Fake", "name: " + strings.Repeat("a", 101), "name: 101 bytes"},
		{"a reference with an odd name", "{a: ", "{A b: ", `reference "A b" isn't`},
		{"a reference without https", "https://example.com/a", "http://example.com/a", "isn't an https URL"},
		{"a reference with a password", "https://example.com/a", "https://a:b@example.com/a", "isn't an https URL"},
		{"an empty reference", `"https://example.com/a"`, `""`, `reference "a": empty`},
		{"no traces", "traces:\n  - in: home\n    path: .fake/run.js\n    change: created\n    sources: [a]\n", "", "there are no traces"},
		{"an unknown place", "in: home", "in: registry", `unknown place "registry"`},
		{"an unknown system", "in: home", "in: home\n    os: [darwin]", `"darwin" isn't a system with the place "home"`},
		{"a system without the place", "in: home", "in: appdata\n    os: [windows, linux]", `"linux" isn't a system with the place "appdata"`},
		{"no path", "path: .fake/run.js", "", "path: empty"},
		{"a long path", ".fake/run.js", strings.Repeat("a", 513), "path: 513 bytes"},
		{"a path above the place", ".fake/run.js", "a/../../b", `needless part ".."`},
		{"an absolute path", ".fake/run.js", "/etc/passwd", `needless part ""`},
		{"a path with a tilde", ".fake/run.js", "~/.fake", `needless part "~"`},
		{"only a slash", ".fake/run.js", "/", `needless part ""`},
		{"backslashes", ".fake/run.js", `.fake\run.js`, `has a \`},
		{"any depth", ".fake/run.js", "a/**/run.js", "stays within one name"},
		{"two * in a name", ".fake/run.js", "a/b**c.js", "stays within one name"},
		{"many *", ".fake/run.js", "a*b*c*d*e*", "more than 4 *"},
		{"every file of the home folder", ".fake/run.js", "'*/run.js'\n    contains: [a text of the attack]", "every folder"},
		{"a * alone", ".fake/run.js", ".fake/*.js", "needs sha256 or contains"},
		{"no change", "change: created", "", `change ""`},
		{"an unknown change", "change: created", "change: deleted", `change "deleted"`},
		{"edited alone", "change: created", "change: edited", "edited needs"},
		{"a folder with a hash", ".fake/run.js", ".fake/\n    sha256: [" + ones + "]", "a folder can only"},
		{"an edited folder", ".fake/run.js\n    change: created", ".fake/\n    change: edited", "a folder can only"},
		{"a parent folder on Windows", ".fake/run.js", "a/.. /b", "Windows"},
		{"a name that ends with a dot", ".fake/run.js", "a./b", "Windows"},
		{"a drive", ".fake/run.js", "C:/b", "Windows"},
		{"a hidden stream", ".fake/run.js", "a:b", "Windows"},
		{"a device", ".fake/run.js", "a/nul", "Windows"},
		{"a device with an ending", ".fake/run.js", "Com1.txt", "Windows"},
		{"nothing in contains", sources, sources + "\n    contains:", "line 9: empty"},
		{"an empty list", sources, sources + "\n    contains: []", "line 9: empty"},
		{"nothing in a list", sources, sources + "\n    contains: [~, a text of the attack]", "line 9: empty"},
		{"no hash after sha256", sources, sources + "\n    sha256:", "line 9: empty"},
		{"no system after os", sources, sources + "\n    os:", "line 9: empty"},
		{"an anchor", sources, "sources: &s [a]", "line 8: anchors"},
		{"an alias", "clean_up: [Delete it.]\n  verify: [Scan again.]", "clean_up: &s [Delete it.]\n  verify: *s", "line 10: anchors"},
		{"a tag", sources, "sources: [!!str a]", "line 8: anchors"},
		{"a text that a comment cuts off", "[Delete it.]", "\n    - Delete it #but only after a backup", "line 11: a comment"},
		{"reversed text in a comment", "name: Fake", "# \u202e\nname: Fake", "line 2: has a character"},
		{"bytes that aren't text", "name: Fake", "# \xff\nname: Fake", "isn't UTF-8"},
		{"a Windows line break", "name: Fake\n", "name: Fake\r\n", "line 2: has a character"},
		{"only a hash", sources, sources + "\n    sha256: [" + ones + "]", "every trace has sha256"},
		{"the hash of an empty file", sources, sources + "\n    sha256: [e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855]", "empty file"},
		{"many hashes", sources, sources + "\n    sha256: [" + strings.Repeat(ones+", ", 65) + "]", "sha256: 65 entries"},
		{"many traces", "traces:\n", "traces:\n" + strings.Repeat("  - {in: home, path: a, change: created, sources: [a]}\n", 64), "traces: 65 entries"},
		{"a link in a step", "Delete it.", "See https://example.com/a", "belong in references"},
		{"a reference with letters that look alike", "https://example.com/a", "https://ex\u0430mple.com/a", "isn't an https URL"},
		{"a reference without a host", "https://example.com/a", "https://:443", "isn't an https URL"},
		{"a short hash", sources, sources + "\n    sha256: [abc]", `sha256 "abc"`},
		{"an upper-case hash", sources, sources + "\n    sha256: [" + strings.Repeat("A", 64) + "]", "lower-case hex"},
		{"a short text", sources, sources + "\n    contains: [node, function]", "at least 16"},
		{"an empty text", sources, sources + "\n    contains: ['']", "contains: empty"},
		{"a text on two lines", sources, sources + "\n    contains: [\"one line\\ntwo\"]", "line break"},
		{"no sources", sources, "", "there are no sources"},
		{"an unknown source", sources, "sources: [b]", `source "b" isn't in references`},
		{"persistence without a step for it", sources, sources + "\n    persistence: true", "remove_persistence has no steps"},
		{"no clean-up", "clean_up: [Delete it.]", "", "clean_up has no steps"},
		{"no check at the end", "verify: [Scan again.]", "", "verify has no steps"},
		{"an invisible character in a step", "Delete it.", "\"Delete\\u200b it.\"", "can't be seen"},
		{"reversed text in a step", "Delete it.", "\"Delete\\u202e it.\"", "can't be seen"},
		{"spaces around a step", "Delete it.", "' Delete it.'", "spaces around"},
		{"a long step", "Delete it.", strings.Repeat("a", 501), "clean_up: 501 bytes"},
	} {
		if !strings.Contains(minimal, tt.old) {
			t.Fatalf("%s: the pack has no %q", tt.name, tt.old)
		}
		_, err := Parse("fake.yaml", []byte(strings.Replace(minimal, tt.old, tt.with, 1)))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error %v, want %q", tt.name, err, tt.want)
		}
	}
}

func TestParseNamesEveryMistake(t *testing.T) {
	_, err := Parse("bad.yaml", []byte("id: Bad\ntraces: [{in: home}, {in: nowhere}]"))
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{`id "Bad"`, "name: empty", `trace 1, "": path: empty`, `trace 2, "": unknown place "nowhere"`, `trace 2, "": path: empty`, `trace 2, "": there are no sources`, "clean_up has no steps", "verify has no steps"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q isn't in the error:\n%v", want, err)
		}
	}
}

func TestParseSizeLimit(t *testing.T) {
	pad := func(n int) []byte { return []byte(minimal + "#" + strings.Repeat("a", n-len(minimal)-1)) }
	if _, err := Parse("fake.yaml", pad(maxSize)); err != nil {
		t.Errorf("a pack of the limit: %v", err)
	}
	if _, err := Parse("fake.yaml", pad(maxSize+1)); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("a pack over the limit: %v", err)
	}
}

// Characters that Go counts as printable, though nothing shows.
func TestParseRejectsInvisible(t *testing.T) {
	for _, r := range "\u00ad\u034f\u115f\u1160\u17b4\u180b\u200b\u202e\u2060\u2066\u2800\u3164\ufe0f\ufeff\uffa0\U000e0041\U000e0101" {
		for _, text := range []string{string(r), fmt.Sprintf(`\U%08x`, r)} { // as it is, and escaped
			_, err := Parse("fake.yaml", []byte(strings.Replace(minimal, "Delete it.", `"Delete`+text+` it."`, 1)))
			if err == nil || !strings.Contains(err.Error(), "can't be seen") {
				t.Errorf("%U as %q: %v", r, text, err)
			}
			if err != nil && strings.ContainsRune(err.Error(), r) {
				t.Errorf("%U is in the error", r)
			}
		}
	}
}

// FuzzParse checks what users of a pack rely on: no path leaves its place, no
// trace is without a source or a change, and no text hides anything.
func FuzzParse(f *testing.F) {
	f.Add("fake-worm.yaml", example(f))
	f.Add("fake.yaml", minimal)
	f.Add("a.yaml", "a: &a [x, x]\nb: [*a, *a]")
	f.Fuzz(func(t *testing.T, name, file string) {
		p, err := Parse(name, []byte(file))
		if err != nil {
			if strings.ContainsFunc(strings.ReplaceAll(err.Error(), "\n", ""), func(r rune) bool { return !unicode.IsPrint(r) }) {
				t.Errorf("the error has a character that can't be seen: %q", err)
			}
			return
		}
		if name != p.ID+".yaml" {
			t.Errorf("file %q has the id %q", name, p.ID)
		}
		for i := range p.Traces {
			checkTrace(t, &p.Traces[i])
		}
	})
}

func checkTrace(t *testing.T, tr *Trace) {
	t.Helper()
	for part := range strings.SplitSeq(strings.TrimSuffix(tr.Path, "/"), "/") {
		// Windows drops spaces and dots at the end of a name.
		if strings.TrimRight(part, " .") == "" || strings.ContainsAny(part, `\:`) {
			t.Errorf("path %q can leave its place", tr.Path)
		}
	}
	if len(tr.Sources) == 0 || tr.Change == "" {
		t.Errorf("trace %q has %d sources and the change %q", tr.Path, len(tr.Sources), tr.Change)
	}
	if tr.Change == Edited && len(tr.SHA256)+len(tr.Contains) == 0 {
		t.Errorf("trace %q takes any file for an edited one", tr.Path)
	}
}
