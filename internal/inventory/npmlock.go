package inventory

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	scalibrinv "github.com/google/osv-scalibr/inventory"
)

// maxLockEntries is how many entries a package-lock.json, yarn.lock or
// pnpm-lock.yaml may have. Each keeps a package in memory, and the size limits
// alone would allow hundreds of thousands.
const maxLockEntries = 20000

// maxBunLockEntries is how many packages a bun.lock may list. SCALIBR takes
// longer for each package the more there are.
const maxBunLockEntries = 3000

// maxLockNesting is how deep packages may be nested in each other. npm nests a
// package only to keep a second version of it, so real lockfiles stay far below
// this.
const maxLockNesting = 100

var (
	// errLockfileForm means a lockfile isn't in the form its package manager
	// writes, such as a key that npm or bun doesn't read, a value of the wrong
	// type, a path or an alias that they would write another way, packages
	// nested deeper than maxLockNesting, or an unusual line break.
	errLockfileForm = errors.New("lockfile isn't in the form its package manager writes")
	// errLockfileEntries means a lockfile lists more than maxLockEntries, or
	// maxBunLockEntries for bun.lock.
	errLockfileEntries = errors.New("lockfile lists too many packages")
)

// packageLockfile reads a package-lock.json or npm-shrinkwrap.json. SCALIBR's
// extractor chooses the files but doesn't read them: it searches the file for the
// line of each package, which takes over a second for 6,000 packages.
type packageLockfile struct{ fileExtractor }

// Extract reads the form that npm writes, and refuses any other.
func (packageLockfile) Extract(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	dir, base := path.Split(input.Path)
	if base == "package-lock.json" {
		// npm 11 and older read an npm-shrinkwrap.json instead of this file, and
		// npm 12 doesn't read one at all, so the scan reads both. Opening it here
		// makes the scan report one that is a link to a file it scans, as it
		// doesn't follow links.
		if f, err := input.FS.Open(dir + "npm-shrinkwrap.json"); err == nil {
			if err := f.Close(); err != nil {
				return scalibrinv.Inventory{}, err
			}
		}
	}
	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	pkgs, err := readPackageLock(b)
	return scalibrinv.Inventory{Packages: pkgs}, err
}

// lockPackage is a package that a lockfile lists. If all it gives is a name and
// the address to install from, the package's own version isn't known, and
// version is the address.
type lockPackage struct {
	name, version string
	address       bool
}

// readPackageLock returns the packages that npm 7 and later install from a
// lockfile: those in "packages" or, without it, in "dependencies". npm 6 always
// reads the second, so a package that is only there gives ErrIncomplete.
func readPackageLock(b []byte) ([]*extractor.Package, error) {
	c := newLockChecker(b, maxLockEntries)
	c.packages, c.dependencies, c.installs, c.folders = map[lockPackage]bool{}, map[lockPackage]bool{}, map[lockPackage]bool{}, map[lockPackage]bool{}
	hasPackages, lockfileVersion := false, 0.0
	err := c.object([]string{"lockfileVersion", "packages", "dependencies"}, func(key string) error {
		switch key {
		case "packages":
			hasPackages = c.dec.PeekKind() != 'n'
			return c.npmEntries(c.packagesEntry)
		case "dependencies":
			return c.npmEntries(c.dependenciesEntry)
		case "lockfileVersion":
			return c.number(&lockfileVersion)
		default:
			return c.dec.SkipValue()
		}
	})
	if err != nil {
		return nil, err
	}
	if err := c.end(); err != nil {
		return nil, err
	}
	installed := c.dependencies
	if hasPackages {
		installed = c.packages
	}
	if !(lockfileVersion >= 2) {
		maps.Copy(installed, c.folders)
	}
	names := make(map[string]bool, len(installed))
	pkgs := make([]*extractor.Package, 0, len(installed))
	for p := range installed {
		names[p.name] = true
		if !exactVersion.MatchString(p.version) {
			p.version = "" // a range, a tag or an address, so npm chooses
		}
		pkgs = append(pkgs, &extractor.Package{Name: p.name, Version: p.version})
	}
	for p := range c.dependencies {
		found := installed[p] || p.address && (c.installs[p] || names[p.name])
		if !found {
			return pkgs, ErrIncomplete
		}
	}
	return pkgs, nil
}

// exactVersion matches a version that npm can't take for another one, as it takes
// "01.0.0" for "1.0.0", or for a tag, as it does if a number is over 2^53. The
// limit of 15 digits is just below that.
var exactVersion = regexp.MustCompile(`^[v= \t\r\n]*` + number + `\.` + number + `\.` + number +
	`(-` + prerelease + `(\.` + prerelease + `)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?[ \t\r\n]*$`)

const (
	number     = `(0|[1-9]\d{0,14})`
	prerelease = `(0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)`
)

// bunLockfile gives a bun.lock to SCALIBR's extractor only if it is in the form
// that bun writes.
type bunLockfile struct{ fileExtractor }

func (l bunLockfile) Extract(ctx context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	if err := checkBunLock(b); err != nil {
		return scalibrinv.Inventory{}, err
	}
	in := *input
	in.Reader = bytes.NewReader(b)
	return l.fileExtractor.Extract(ctx, &in)
}

// checkBunLock checks a bun.lock. bun leaves a comma after the last item of a
// list, which JSON doesn't allow, so it blanks those in b.
func checkBunLock(b []byte) error {
	blankTrailingCommas(b)
	c := newLockChecker(b, maxBunLockEntries)
	err := c.object([]string{"lockfileVersion", "packages"}, func(key string) error {
		if key != "packages" {
			return c.dec.SkipValue()
		}
		if c.dec.PeekKind() != '{' {
			return c.dec.SkipValue() // the extractor decides whether that is allowed
		}
		return c.object(nil, func(string) error { return c.entry(c.dec.SkipValue) })
	})
	if err != nil {
		return err
	}
	return c.end()
}

// lockChecker walks a lockfile one token at a time. Its decoder refuses
// repeated keys, invalid UTF-8 and anything that isn't JSON.
type lockChecker struct {
	dec                 *jsontext.Decoder
	entries, maxEntries int
	// packages and dependencies are what the two lists of a package-lock.json
	// hold. installs are the folders that "packages" installs into, by name, and
	// the address of each. The package in one can have another name, which is the
	// one in packages.
	packages, dependencies, installs map[lockPackage]bool
	// folders are the packages without an address whose folder has another name.
	// If lockfileVersion is below 2, npm 7 and later install the package that the
	// folder is named after.
	folders map[lockPackage]bool
}

func newLockChecker(b []byte, maxEntries int) *lockChecker {
	return &lockChecker{dec: jsontext.NewDecoder(bytes.NewReader(b)), maxEntries: maxEntries}
}

// object calls member at the value of each key of the next value, which must be
// an object, and refuses any other spelling of a key in known.
func (c *lockChecker) object(known []string, member func(key string) error) error {
	tok, err := c.dec.ReadToken()
	if err != nil {
		return err
	}
	if tok.Kind() != '{' {
		return errLockfileForm
	}
	for c.dec.PeekKind() != '}' {
		tok, err := c.dec.ReadToken()
		if err != nil {
			return err
		}
		key := tok.String()
		for _, k := range known {
			if key != k && strings.EqualFold(key, k) {
				return errLockfileForm
			}
		}
		if err := member(key); err != nil {
			return err
		}
	}
	_, err = c.dec.ReadToken()
	return err
}

// npmEntries checks an object of packages, or null, reading each with read. A
// version 1 lockfile nests such an object in each package that has dependencies
// of its own.
func (c *lockChecker) npmEntries(read func(key string) error) error {
	// Each package is two objects: itself and its dependencies.
	if c.dec.StackDepth()/2 > maxLockNesting {
		return errLockfileForm
	}
	if c.dec.PeekKind() == 'n' {
		return c.dec.SkipValue()
	}
	return c.object(nil, func(key string) error {
		// npm resolves the key as a path, and "" is the project itself.
		if key != "" && (path.Clean(key) != key || strings.Contains(key, `\`)) {
			return errLockfileForm
		}
		return c.entry(func() error { return read(key) })
	})
}

// packagesEntry reads the entry of "packages" for the folder key, and adds it to
// c.installs and, unless it is a link, to c.packages. Its own "dependencies" are
// version ranges, not packages.
func (c *lockChecker) packagesEntry(key string) error {
	e, err := c.readEntry(c.dec.SkipValue)
	if err != nil || key == "" {
		return err
	}
	folder := nameFromFolder(key)
	if e.link {
		// As "dependencies" has it.
		c.installs[lockPackage{name: folder, version: "file:" + e.resolved, address: true}] = true
		return nil
	}
	c.installs[lockPackage{name: folder, version: e.resolved, address: true}] = true
	name := e.name
	if name == "" {
		name = folder
	}
	if !isAddress(e.resolved) || isAlias(e.version) {
		return errLockfileForm // npm writes an alias's name in a field
	}
	// A folder of the project itself can have any name. npm doesn't fetch it.
	if strings.Contains(key, "node_modules/") {
		if !npmName.MatchString(name) || !npmName.MatchString(folder) {
			return errLockfileForm
		}
		if name != folder && e.resolved == "" {
			c.folders[lockPackage{name: folder, version: e.version}] = true
		}
	}
	c.packages[lockPackage{name: name, version: e.version}] = true
	return nil
}

// dependenciesEntry reads the entry of "dependencies" for the name key, and adds
// it and the packages nested in it to c.dependencies.
func (c *lockChecker) dependenciesEntry(key string) error {
	e, err := c.readEntry(func() error { return c.npmEntries(c.dependenciesEntry) })
	if err != nil {
		return err
	}
	if !isAddress(e.resolved) || strings.HasPrefix(e.resolved, "git") { // npm writes a Git address as the version
		return errLockfileForm
	}
	p, err := dependency(key, e.version)
	if err != nil || p.name == "" {
		return err
	}
	if !npmName.MatchString(p.name) || key != "" && !npmName.MatchString(key) {
		return errLockfileForm
	}
	if key != "" && p.name != key && e.resolved == "" {
		c.folders[lockPackage{name: key, version: p.version}] = true
	}
	if e.from != "" && e.resolved == "" && e.integrity == "" && !p.address {
		c.dependencies[lockPackage{name: p.name}] = true // npm may install from there instead
	}
	c.dependencies[p] = true
	return nil
}

// npmEntry holds the fields of a package that decide what npm installs.
type npmEntry struct {
	name, version, resolved, from, integrity string
	link                                     bool // whether it is a link to a folder
}

// readEntry reads one package, or null. It calls dependencies at the value of that
// field.
func (c *lockChecker) readEntry(dependencies func() error) (e npmEntry, err error) {
	if c.dec.PeekKind() == 'n' {
		return e, c.dec.SkipValue()
	}
	known := []string{"name", "version", "resolved", "_resolved", "from", "integrity", "link", "dependencies"}
	err = c.object(known, func(key string) error {
		switch key {
		case "name":
			return c.text(&e.name)
		case "version":
			return c.text(&e.version)
		case "resolved":
			if c.dec.PeekKind() == 'f' { // older versions of npm write false for a bundled package
				return c.dec.SkipValue()
			}
			return c.text(&e.resolved)
		case "_resolved":
			return errLockfileForm // npm reads it in place of "resolved", but doesn't write it
		case "from":
			return c.text(&e.from)
		case "integrity":
			return c.text(&e.integrity)
		case "link":
			tok, err := c.dec.ReadToken()
			if err != nil {
				return err
			}
			e.link = tok.Kind() == 't'
			if !e.link && tok.Kind() != 'f' && tok.Kind() != 'n' {
				return errLockfileForm
			}
			return nil
		case "dependencies":
			return dependencies()
		default:
			return c.dec.SkipValue()
		}
	})
	return e, err
}

// text reads a string into s. It leaves s as it is for null, which is the same as
// nothing, and refuses any other value.
func (c *lockChecker) text(s *string) error {
	tok, err := c.dec.ReadToken()
	if err != nil {
		return err
	}
	switch tok.Kind() {
	case '"':
		*s = tok.String()
	case 'n':
	default:
		return errLockfileForm
	}
	return nil
}

// number reads a number into f, as text does a string.
func (c *lockChecker) number(f *float64) error {
	tok, err := c.dec.ReadToken()
	if err != nil {
		return err
	}
	switch tok.Kind() {
	case '0':
		*f, err = tok.Float()
		return err
	case 'n':
		return nil
	default:
		return errLockfileForm
	}
}

// dependency returns the package that an entry of "dependencies" installs: the
// one that its key names, or that its version is an alias of.
func dependency(key, version string) (lockPackage, error) {
	alias, ok := strings.CutPrefix(version, "npm:")
	if !ok {
		if isAlias(version) {
			return lockPackage{}, errLockfileForm // npm writes it in lower case, without spaces
		}
		if strings.ContainsAny(version, ":/") {
			return lockPackage{name: key, version: version, address: true}, nil
		}
		return lockPackage{name: key, version: version}, nil
	}
	name, version := splitSpec(alias)
	if version == "" {
		return lockPackage{}, errLockfileForm
	}
	return lockPackage{name: name, version: version}, nil
}

// isAlias reports whether npm takes version as the name and version of another
// package.
func isAlias(version string) bool {
	const prefix = "npm:"
	version = strings.TrimSpace(version)
	return len(version) >= len(prefix) && strings.EqualFold(version[:len(prefix)], prefix)
}

// npmName matches the names that npm allows. npm takes others for a name with a
// version, or for a repository on GitHub.
var npmName = regexp.MustCompile(`^(@[\w.~!*'()-]+/)?[\w.~!*'()-]+$`)

// addressPrefixes are how the addresses start that npm writes in "resolved".
var addressPrefixes = []string{"https://", "http://", "file:", "git+", "git://"}

// isAddress reports whether resolved is an address, or empty. npm takes anything
// else for a version, a tag or an alias, and installs that.
func isAddress(resolved string) bool {
	return resolved == "" || slices.ContainsFunc(addressPrefixes, func(prefix string) bool { return strings.HasPrefix(resolved, prefix) })
}

// nameFromFolder returns the name of the package at the lockfile's path p, as
// npm takes it from the folder.
func nameFromFolder(p string) string {
	dir, name := path.Split(p)
	if scope := path.Base(dir); strings.HasPrefix(scope, "@") {
		return scope + "/" + name
	}
	return name
}

// entry counts a package and calls read for its value.
func (c *lockChecker) entry(read func() error) error {
	if c.entries++; c.entries > c.maxEntries {
		return errLockfileEntries
	}
	return read()
}

// end returns an error unless the whole file has been read.
func (c *lockChecker) end() error {
	if _, err := c.dec.ReadToken(); err != io.EOF { //nolint:errorlint // ReadToken returns io.EOF itself, never wrapped
		return errLockfileForm
	}
	return nil
}

// blankTrailingCommas overwrites each comma that only space separates from a
// closing bracket.
func blankTrailingCommas(b []byte) {
	comma := -1 // the last comma, if only space has followed it
	inString := false
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case inString && c == '\\':
			i++ // the next byte is escaped, so it can't end the string
		case c == '"':
			inString = !inString
			comma = -1
		case inString, c == ' ', c == '\t', c == '\n', c == '\r':
		case c == ',':
			comma = i
		case (c == ']' || c == '}') && comma >= 0:
			b[comma] = ' '
			comma = -1
		default:
			comma = -1
		}
	}
}
