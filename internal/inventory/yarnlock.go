package inventory

import (
	"context"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	scalibrinv "github.com/google/osv-scalibr/inventory"
)

// yarnLockfile reads a yarn.lock. SCALIBR's extractor chooses the files but
// doesn't read them: it takes an entry's name from the first range alone, and a
// tag ("evil@npm:latest") for an alias.
type yarnLockfile struct{ fileExtractor }

// Extract reads the form that yarn writes. What isn't in that form is reported
// with ErrIncomplete, and the rest is kept.
func (yarnLockfile) Extract(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	var r yarnReader
	if err := readLines(input.Reader, r.read); err != nil {
		return scalibrinv.Inventory{}, err
	}
	r.endEntry()
	inv := scalibrinv.Inventory{Packages: r.pkgs}
	if r.incomplete {
		return inv, ErrIncomplete
	}
	return inv, nil
}

// yarnReader collects the packages of a yarn.lock from its lines.
type yarnReader struct {
	pkgs       []*extractor.Package
	names      int // how many ranges the entries have
	entry      *yarnEntry
	incomplete bool // whether something wasn't in the form yarn writes
}

// yarnEntry is one entry of a yarn.lock: the ranges it resolves, as in
// "a@^1.0.0, a@^1.2.0", and what they resolve to.
type yarnEntry struct {
	names   []string // the packages that the ranges ask for
	aliases []string // other names that they are installed under
	project []string // names with the range that later versions give the project
	// tags are what follows "npm:" where that isn't a name with a range. yarn 1
	// takes it as a name and later versions as a range or a tag of the package
	// before it.
	tags                      []string
	name, version, resolution string // fields
	notYarn1                  bool   // whether yarn 1 can't read the entry
}

func (r *yarnReader) read(line string) error {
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
	if r.names > maxLockEntries {
		return errLockfileEntries
	}
	return nil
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
	return quotedText(s)
}

// projectRange is the range of the project itself.
const projectRange = "workspace:."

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
	registry, target, ok := strings.Cut(wanted, ":")
	if !ok || registry != "npm" && registry != "yarn" { // yarn 1 has both
		if wanted == projectRange {
			e.project = appendNew(e.project, name)
		} else {
			e.names = appendNew(e.names, name)
		}
		return true
	}
	// yarn doesn't write another colon, and yarn 1 takes the name after the last.
	written := !strings.Contains(target, ":")
	installed, wanted := splitSpec(target)
	if wanted == "" {
		e.names = appendNew(e.names, name)
		e.tags = appendNew(e.tags, installed)
		return written
	}
	e.names = appendNew(e.names, installed)
	e.aliases = appendNew(e.aliases, name)
	return written
}

// appendNew appends s unless it is the last element: an entry's ranges mostly
// ask for the same package.
func appendNew(list []string, s string) []string {
	if len(list) > 0 && list[len(list)-1] == s {
		return list
	}
	return append(list, s)
}

// yarnValue matches the values that yarn writes for the fields that aren't used,
// such as "(os=linux | os=darwin) & cpu=x64". yarn 1 would read more fields after
// any other space, and after a number, if a quote or a colon follows.
var yarnValue = regexp.MustCompile(`^([^\s":,]+( [&|] [^\s":,]+)*)?$`)

// digitsAndMore matches a version that yarn 1 can't read without quotes, because
// it takes the digits for a number.
var digitsAndMore = regexp.MustCompile(`^[0-9]+[^0-9]`)

// localTarball matches the paths that yarn 1 can write in "resolved". npm ignores
// what follows a "#".
var localTarball = regexp.MustCompile(`^(\.{0,2}/.*|@?[^/@:#]+\.(tgz|tar\.gz)(#.*)?)$`)

// isYarnAddress reports whether the value of a "resolved" field is empty quotes or
// where yarn 1 downloads a package from. npm reads it too, if there is no
// package-lock.json or that one has no address for the package, and takes anything
// else for another package, such as "npm:evil@6.6.6" or fields on deeper lines. It
// doesn't decode the text.
func isYarnAddress(value string) bool {
	resolved := strings.Trim(value, `"`)
	return value != "" && (isAddress(resolved) || strings.HasPrefix(resolved, "ssh://") || localTarball.MatchString(resolved))
}

// readField reads a field of the entry, such as `version "1.0.0"`, or
// "version: 1.0.0" in later versions.
func (r *yarnReader) readField(line string) {
	key, value, _ := strings.Cut(line, " ")
	key = strings.TrimSuffix(key, ":")
	text, rest, ok := value, "", true
	if strings.HasPrefix(value, `"`) {
		text, rest, ok = quotedText(value)
	}
	quoted := text != value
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
		if strings.ContainsFunc(key, func(c rune) bool { return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') }) ||
			!ok || rest != "" || !quoted && !yarnValue.MatchString(value) ||
			key == "resolved" && !isYarnAddress(value) {
			r.incomplete = true
		}
		return
	}
	if !ok || rest != "" || (!quoted || key == "version") && !plainValue.MatchString(text) {
		r.incomplete = true
		return
	}
	if *field != "" {
		r.incomplete = true // yarn uses the last one
	}
	*field = text
	if key == "version" {
		r.entry.notYarn1 = !quoted && digitsAndMore.MatchString(text)
	}
}

// endEntry adds the packages of the entry read last.
func (r *yarnReader) endEntry() {
	e := r.entry
	r.entry = nil
	if e == nil {
		return
	}
	names := slices.Concat(e.names, r.readResolution(e))
	if e.resolution == "" || !e.notYarn1 {
		for _, tag := range e.tags {
			if npmName.MatchString(tag) {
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

// readResolution returns the names that e's resolution adds to those in its
// ranges. If it gives another version than the field does, it adds that package.
func (r *yarnReader) readResolution(e *yarnEntry) (names []string) {
	name, resolved := splitSpec(e.resolution)
	if resolved != projectRange || !e.notYarn1 { // yarn 1 ignores a resolution
		names = append(names, e.project...)
	}
	if name != "" && resolved != projectRange {
		names = append(names, name)
	}
	if patched, ok := strings.CutPrefix(resolved, "patch:"); ok {
		source, _ := splitSpec(patched)
		source, err := url.PathUnescape(source)
		if err != nil {
			r.incomplete = true
		}
		names = append(names, source)
	}
	if version, ok := strings.CutPrefix(resolved, "npm:"); ok {
		// yarn 2 and later install this version, whatever the field says.
		version, _, _ = strings.Cut(version, "::")
		if version != e.version {
			r.pkgs = append(r.pkgs, &extractor.Package{Name: name, Version: version})
		}
	}
	return names
}
