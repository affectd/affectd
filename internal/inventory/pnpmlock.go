package inventory

import (
	"cmp"
	"context"
	"regexp"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	scalibrinv "github.com/google/osv-scalibr/inventory"
)

// pnpmLockfile reads a pnpm-lock.yaml. SCALIBR's extractor chooses the files but
// doesn't read them: its YAML parser takes time with the square of the number of
// keys, and it leaves out packages without a version and those only in
// "snapshots".
type pnpmLockfile struct{ fileExtractor }

// Extract reads the form that pnpm writes. What isn't in that form is reported
// with ErrIncomplete, and the rest is kept.
func (pnpmLockfile) Extract(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	r := pnpmReader{listed: map[string]bool{}}
	if err := readLines(input.Reader, r.read); err != nil {
		return scalibrinv.Inventory{}, err
	}
	return r.result()
}

// pnpmReader collects the packages of a pnpm-lock.yaml from its lines.
type pnpmReader struct {
	section    pnpmSection
	entry      *pnpmEntry
	entries    int  // how many were kept
	incomplete bool // whether something wasn't in the form pnpm writes
	pkgs       []*extractor.Package
	listed     map[string]bool // the entries of "packages", by their IDs
	snapshots  []*pnpmEntry

	// Whether the document has an entry that only its key names, without a "/"
	// in front, and whether it has "snapshots".
	hasPlainKey, hasSnapshots bool
}

// pnpmSection is the part of the file that a line belongs to.
type pnpmSection int

const (
	pnpmStart pnpmSection = iota // before the first key of a document
	pnpmOther
	pnpmPackages
	// pnpmSnapshots is where pnpm 9 and later keep how each package was
	// resolved. They install from it, with the fields that "packages" adds.
	pnpmSnapshots
)

// pnpmEntry is an entry of "packages" or "snapshots".
type pnpmEntry struct {
	id            string // the key without the peers it was resolved with
	name, version string // the fields, which not every entry has
	hasFields     bool
}

// read reads a line. The sections' names aren't indented, the packages in them are
// indented by two spaces, and their fields by four.
func (r *pnpmReader) read(line string) error {
	line = strings.TrimRight(line, " ")
	text := strings.TrimLeft(line, " ")
	indent := len(line) - len(text)
	switch {
	case text == "" || text[0] == '#':
	case indent == 0:
		r.endEntry()
		r.startSection(text)
	case r.section == pnpmOther:
	case r.section == pnpmStart:
		r.incomplete = true
	case indent == 2 && strings.HasPrefix(text, ": ") && r.entry != nil:
		// The first field of a key over 1,024 characters long, which is
		// written as "? key".
		r.readField(text[2:])
	case indent == 2:
		r.endEntry()
		r.startEntry(text)
	case indent == 4 && r.entry != nil:
		r.readField(text)
	case indent < 4 || r.entry == nil || !r.entry.hasFields:
		r.incomplete = true
	}
	if r.entries > maxLockEntries {
		return errLockfileEntries
	}
	return nil
}

// pnpmField matches a key that is a word, and its value. Any other key may be one
// that pnpm reads but doesn't write, such as "packages" in quotes.
var pnpmField = regexp.MustCompile(`^([a-zA-Z]+):(?: (.*))?$`)

func (r *pnpmReader) startSection(line string) {
	if line == "---" {
		r.endDocument()
		r.section = pnpmStart
		return
	}
	r.section = pnpmOther
	m := pnpmField.FindStringSubmatch(line)
	switch {
	case m == nil:
		r.incomplete = true
	case m[1] != "packages" && m[1] != "snapshots" || m[2] == "{}":
		r.hasSnapshots = r.hasSnapshots || m[1] == "snapshots"
	case m[2] != "":
		r.incomplete = true
	case m[1] == "packages":
		r.section = pnpmPackages
	default:
		r.section = pnpmSnapshots
	}
}

// startEntry reads the line that holds an entry's key.
func (r *pnpmReader) startEntry(line string) {
	line, long := strings.CutPrefix(line, "? ")
	if long {
		line += ":"
	}
	key, rest, ok := pnpmKey(line)
	if !ok || rest != ":" && rest != ": {}" {
		r.incomplete = true
	}
	if ok {
		id, _, _ := strings.Cut(key, "(")
		r.entry = &pnpmEntry{id: id}
	}
}

// pnpmKey returns the key that line starts with, quoted or not, and the rest of
// line from the colon on.
func pnpmKey(line string) (key, rest string, ok bool) {
	if isQuoted(line) {
		return pnpmQuoted(line)
	}
	// These start something else in YAML, so pnpm quotes a key with one.
	if strings.ContainsRune("&*!|>%@`{}[],#<-?:", rune(line[0])) {
		return "", "", false
	}
	if key, _, ok = strings.Cut(line, ": "); !ok {
		key, ok = strings.CutSuffix(line, ":")
	}
	return key, line[len(key):], ok
}

// isQuoted reports whether s starts with a quoted string.
func isQuoted(s string) bool {
	return strings.HasPrefix(s, "'") || strings.HasPrefix(s, `"`)
}

// pnpmQuoted returns the text of the quoted string that s starts with, and the
// rest of s. No name or version has a single quote, which would be doubled.
func pnpmQuoted(s string) (text, rest string, ok bool) {
	if s[0] == '"' {
		return quotedText(s)
	}
	return strings.Cut(s[1:], "'")
}

// readField reads a field of the entry, such as "version: 1.0.0".
func (r *pnpmReader) readField(line string) {
	r.entry.hasFields = true
	m := pnpmField.FindStringSubmatch(line)
	if m == nil {
		r.incomplete = true
		return
	}
	var field *string
	switch m[1] {
	case "name":
		field = &r.entry.name
	case "version":
		field = &r.entry.version
	default:
		return
	}
	value, rest, ok := m[2], "", plainValue.MatchString(m[2])
	if isQuoted(value) {
		value, rest, ok = pnpmQuoted(value)
	}
	if !ok || rest != "" {
		r.incomplete = true
		return
	}
	*field = value
}

// endEntry adds the package of the entry read last. One in "snapshots" waits until
// all of "packages" has been read, unless it says nothing that "packages" doesn't.
func (r *pnpmReader) endEntry() {
	e := r.entry
	r.entry = nil
	r.hasSnapshots = r.hasSnapshots || e != nil && r.section == pnpmSnapshots
	if e == nil || r.section == pnpmSnapshots && r.listed[e.id] && e.name == "" && e.version == "" {
		return
	}
	r.entries++
	if r.section == pnpmSnapshots {
		r.snapshots = append(r.snapshots, e)
	} else {
		r.hasPlainKey = r.hasPlainKey || e.name == "" && !strings.HasPrefix(e.id, "/")
		r.listed[e.id] = true
		r.add(e)
	}
}

// endDocument checks that pnpm reads the document's keys as they are. Without
// "snapshots", pnpm 9 takes it for an older version and drops the first character
// of each key, which is a "/" there.
func (r *pnpmReader) endDocument() {
	if r.hasPlainKey && !r.hasSnapshots {
		r.incomplete = true
	}
	r.hasPlainKey, r.hasSnapshots = false, false
}

func (r *pnpmReader) result() (scalibrinv.Inventory, error) {
	r.endEntry()
	r.endDocument()
	if r.entries > maxLockEntries {
		return scalibrinv.Inventory{}, errLockfileEntries
	}
	for _, e := range r.snapshots {
		if !r.listed[e.id] || e.name != "" || e.version != "" {
			r.add(e)
		}
	}
	inv := scalibrinv.Inventory{Packages: r.pkgs}
	if r.incomplete {
		return inv, ErrIncomplete
	}
	return inv, nil
}

// add adds the package that e stands for. pnpm gives it a name or version field
// only if its key has none. If the two differ, both are reported, because which
// one is installed depends on pnpm's version.
func (r *pnpmReader) add(e *pnpmEntry) {
	name, version, address := pnpmPackage(e.id)
	if name != "" && version == "" && !address || name == "" && e.name == "" {
		r.incomplete = true
	}
	p := extractor.Package{Name: cmp.Or(e.name, name), Version: cmp.Or(e.version, version)}
	if p.Name != "" {
		r.pkgs = append(r.pkgs, &p)
	}
	if name != "" && (name != p.Name || version != p.Version && !address) {
		r.pkgs = append(r.pkgs, &extractor.Package{Name: name, Version: version})
	}
}

// pnpmPackage returns the package that an entry's ID names: "/evil/6.6.6" in
// version 5 of the lockfile, "/evil@6.6.6" in version 6 and "evil@6.6.6" since. If
// the package isn't from the registry, the ID holds its address instead of its
// version, and before version 9 no name either.
func pnpmPackage(id string) (name, version string, address bool) {
	path, ok := strings.CutPrefix(id, "/")
	if !ok {
		name, version = splitSpec(id)
		switch {
		case !pnpmName.MatchString(name):
			return "", "", true
		case strings.Contains(version, ":"):
			return name, "", true
		case pnpmSSH.MatchString(id):
			return "", "", true
		case strings.Contains(version, "/"):
			return name, "", true
		}
		return name, version, false
	}
	scope := ""
	if strings.HasPrefix(path, "@") {
		scope, path, _ = strings.Cut(path, "/")
		scope += "/"
	}
	i := strings.IndexAny(path, "/@")
	if i < 0 {
		return scope + path, "", false
	}
	name, version = scope+path[:i], path[i+1:]
	if path[i] == '/' {
		version, _, _ = strings.Cut(version, "_") // the peers follow
	}
	return name, version, false
}

// pnpmName matches a name, as opposed to an address such as
// "github.com/user/repo" or "file:folder".
var pnpmName = regexp.MustCompile(`^(@[^/:]+/)?[^/:]+$`)

// pnpmSSH matches the address of a Git repository in version 5, such as
// "git@github.com+user/repo/commit".
var pnpmSSH = regexp.MustCompile(`^git@[^/+]+\+`)
