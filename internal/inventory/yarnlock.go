package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	scalibrinv "github.com/google/osv-scalibr/inventory"
)

// maxYarnPackages is how many names a yarn.lock may list. Each keeps a package
// in memory, and maxYarnLockSize alone would allow hundreds of thousands.
const maxYarnPackages = 20000

// yarnLockfile reads a yarn.lock. SCALIBR's extractor chooses the files but
// doesn't read them: it takes an entry's name from the first range alone, and a
// tag ("evil@npm:latest") for an alias.
type yarnLockfile struct{ fileExtractor }

// Extract reads the form that yarn writes. yarn 2 and later read any YAML, so
// what isn't in that form is reported with ErrIncomplete, and the rest is kept.
func (yarnLockfile) Extract(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	if hasOddLineBreak(b) {
		return scalibrinv.Inventory{}, errLockfileForm
	}
	var r yarnReader
	for line := range bytes.Lines(b) {
		r.read(string(bytes.TrimRight(line, "\r\n")))
		if r.names > maxYarnPackages {
			return scalibrinv.Inventory{}, errLockfileEntries
		}
	}
	r.endEntry()
	if r.incomplete {
		err = ErrIncomplete
	}
	return scalibrinv.Inventory{Packages: r.pkgs}, err
}

// hasOddLineBreak reports whether b has a line break other than "\n" and
// "\r\n". Package managers write no other, but some parsers end a line there, so
// they would see lines that a reader of "\n" doesn't.
func hasOddLineBreak(b []byte) bool {
	return bytes.Count(b, []byte("\r")) != bytes.Count(b, []byte("\r\n")) ||
		bytes.Contains(b, []byte("\u0085")) || bytes.Contains(b, []byte("\u2028")) || bytes.Contains(b, []byte("\u2029"))
}

// yarnReader collects the packages of a yarn.lock from its lines.
type yarnReader struct {
	pkgs       []*extractor.Package
	names      int // how many names the entries have, some of them repeated
	entry      *yarnEntry
	incomplete bool // whether something wasn't in the form yarn writes
}

// yarnEntry is one entry of a yarn.lock: the ranges it resolves, as in
// "a@^1.0.0, a@^1.2.0", and what they resolve to.
type yarnEntry struct {
	names   []string // the packages that the ranges ask for
	aliases []string // other names that they are installed under
	// tags are what follows "npm:" where that isn't a name with a range. yarn 1
	// takes it as a name and later versions as a range or a tag of the package
	// before it. Only those write a resolution.
	tags                      []string
	name, version, resolution string // fields
}

func (r *yarnReader) read(line string) {
	switch trimmed := strings.TrimLeft(line, " "); {
	case trimmed == "" || trimmed[0] == '#':
	case line == ":" && r.entry != nil:
		// Ends a key over 1,024 characters long, which is written as "? key".
	case line[0] != ' ':
		r.endEntry()
		r.startEntry(line)
	case r.entry == nil || !strings.HasPrefix(line, "  "):
		r.incomplete = true
	case line[2] != ' ': // deeper lines hold the entry's dependencies
		r.readField(line[2:])
	}
}

// startEntry reads the line that holds an entry's ranges. In version 1 each one
// is quoted if it needs to be, and later versions quote them together.
func (r *yarnReader) startEntry(line string) {
	line, long := strings.CutPrefix(line, "? ")
	if !long {
		line = strings.TrimSuffix(line, ":")
	}
	e := &yarnEntry{}
	for more := true; more; {
		var text string
		var ok bool
		if text, line, ok = yarnText(line); !ok {
			r.incomplete = true
			break
		}
		for spec := range strings.SplitSeq(text, ",") {
			r.names++
			if !e.addRange(strings.Trim(spec, " ")) {
				r.incomplete = true
			}
		}
		line, more = strings.CutPrefix(line, ", ")
		if !more && line != "" {
			r.incomplete = true
		}
	}
	r.entry = e
}

// plainYarnText matches the ranges that yarn writes without quotes.
var plainYarnText = regexp.MustCompile(`^[a-zA-Z_][^:\s"\\,\[\]]*`)

// yarnText returns the text that s starts with, quoted or not, and the rest of s.
func yarnText(s string) (text, rest string, ok bool) {
	if !strings.HasPrefix(s, `"`) {
		text = plainYarnText.FindString(s)
		return text, s[len(text):], text != ""
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++ // the next byte is escaped, so it can't end the string
		case '"':
			err := json.Unmarshal([]byte(s[:i+1]), &text)
			return text, s[i+1:], err == nil
		}
	}
	return "", "", false
}

// addRange adds the package that spec, such as "evil@^6.0.0" or
// "safe@npm:evil@^6.0.0", asks for. It reports whether spec is one that yarn
// writes.
func (e *yarnEntry) addRange(spec string) bool {
	if spec == "__metadata" {
		return true // the lockfile's own version
	}
	name, wanted := splitSpec(spec)
	if name == "" {
		return false
	}
	target, ok := strings.CutPrefix(wanted, "npm:")
	if !ok {
		if wanted != "workspace:." { // the project itself
			e.names = appendNew(e.names, name)
		}
		return true
	}
	installed, wanted := splitSpec(target)
	if wanted == "" {
		e.names = appendNew(e.names, name)
		e.tags = appendNew(e.tags, target)
		return true
	}
	e.names = appendNew(e.names, installed)
	e.aliases = appendNew(e.aliases, name)
	return !strings.HasPrefix(wanted, "npm:") // yarn doesn't write an alias of an alias
}

// splitSpec splits "name@range". The name can be scoped, and the range missing.
func splitSpec(spec string) (name, wanted string) {
	unscoped := strings.TrimPrefix(spec, "@")
	name, wanted, _ = strings.Cut(unscoped, "@")
	return spec[:len(spec)-len(unscoped)] + name, wanted
}

// appendNew appends s unless it is the last element: an entry's ranges mostly
// ask for the same package.
func appendNew(list []string, s string) []string {
	if len(list) > 0 && list[len(list)-1] == s {
		return list
	}
	return append(list, s)
}

// plainYarnValue matches the versions that yarn writes, and the other values that
// it writes without quotes.
var plainYarnValue = regexp.MustCompile(`^[\w.+-]+$`)

// readField reads a field of the entry, such as `version "1.0.0"`, or
// "version: 1.0.0" in later versions.
func (r *yarnReader) readField(line string) {
	key, value, _ := strings.Cut(line, " ")
	key = strings.TrimSuffix(key, ":")
	var field *string
	switch key {
	case "name":
		field = &r.entry.name
	case "version":
		field = &r.entry.version
	case "resolution":
		field = &r.entry.resolution
	default:
		// Every other key is a word too. If it isn't, it may be one of these
		// in a form that yarn reads but doesn't write, such as in quotes.
		if strings.ContainsFunc(key, func(c rune) bool { return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') }) {
			r.incomplete = true
		}
		return
	}
	text, rest, ok := value, "", true
	if strings.HasPrefix(value, `"`) {
		text, rest, ok = yarnText(value)
	}
	if !ok || rest != "" || (text == value || key == "version") && !plainYarnValue.MatchString(text) {
		r.incomplete = true
		return
	}
	if *field != "" {
		r.incomplete = true // yarn uses the last one
	}
	*field = text
}

// endEntry adds the packages of the entry read last.
func (r *yarnReader) endEntry() {
	e := r.entry
	r.entry = nil
	if e == nil {
		return
	}
	names := e.names
	if name, wanted := splitSpec(e.resolution); name != "" && wanted != "workspace:." {
		names = append(names, name)
	}
	if e.resolution == "" {
		for _, tag := range e.tags {
			if startsName(tag) {
				names = append(names, tag)
			}
		}
	}
	if e.name != "" {
		// A range that is only an address has no name of its own.
		names = slices.DeleteFunc(names, func(name string) bool { return strings.Contains(name, ":") })
		if !slices.Contains(e.aliases, e.name) {
			names = append(names, e.name)
		}
	}
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		r.pkgs = append(r.pkgs, &extractor.Package{Name: name, Version: e.version})
		if e.version == "" {
			r.incomplete = true
		}
	}
}

// startsName reports whether s starts as a package's name does, not as a range
// such as "^1.0.0" or "2".
func startsName(s string) bool {
	return s != "" && (s[0] == '@' || 'a' <= s[0] && s[0] <= 'z' || 'A' <= s[0] && s[0] <= 'Z')
}
