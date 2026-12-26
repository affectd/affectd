package inventory

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"io"
	"path"
	"strings"

	"github.com/google/osv-scalibr/extractor/filesystem"
	scalibrinv "github.com/google/osv-scalibr/inventory"
)

// maxLockEntries is how many packages a JSON lockfile may list. Real entries
// are long enough that the size limits are reached first.
const maxLockEntries = 3000

// maxLockNesting is how deep packages may be nested in each other. npm nests a
// package only to keep a second version of it, so real lockfiles stay far below
// this.
const maxLockNesting = 100

var (
	// errLockfileForm means a lockfile isn't in the form its package manager
	// writes, such as a key that npm or bun doesn't read, a path or an alias
	// that they would write another way, packages nested deeper than
	// maxLockNesting, or an unusual line break.
	errLockfileForm = errors.New("lockfile isn't in the form its package manager writes")
	// errLockfileEntries means a lockfile lists more than maxLockEntries, or
	// maxTextLockEntries for yarn.lock and pnpm-lock.yaml.
	errLockfileEntries = errors.New("lockfile lists too many packages")
)

// strictLockfile gives a JSON lockfile to its extractor only if check accepts
// it, and then checks that every package it lists was found.
type strictLockfile struct {
	fileExtractor
	check lockfileCheck
}

// lockfileCheck checks a lockfile and returns the contents to pass on, and the
// packages that must then be found, if the check can tell.
type lockfileCheck func([]byte) (contents []byte, listed map[lockPackage]bool, err error)

// lockPackage is a package that a lockfile lists. If all it gives is a name and
// the address to install from, the package's own version isn't known, and
// version is the address or empty.
type lockPackage struct {
	name, version string
	address       bool
}

func (s strictLockfile) Extract(ctx context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	r := &checkedReader{src: input.Reader, check: s.check}
	in := *input
	in.Reader = r
	inv, err := s.fileExtractor.Extract(ctx, &in)
	if err != nil {
		return inv, err
	}
	for _, p := range inv.Packages {
		delete(r.listed, lockPackage{name: p.Name, version: p.Version})
		delete(r.listed, lockPackage{name: p.Name, address: true})
	}
	if len(r.listed) > 0 {
		return inv, ErrIncomplete
	}
	return inv, nil
}

// checkedReader reads what check makes of src. It waits for the first Read,
// because a package-lock.json isn't read when an npm-shrinkwrap.json takes
// precedence, and then what it holds doesn't matter.
type checkedReader struct {
	src     io.Reader
	check   lockfileCheck
	checked io.Reader
	listed  map[lockPackage]bool
}

func (c *checkedReader) Read(p []byte) (int, error) {
	if c.checked == nil {
		b, err := io.ReadAll(c.src)
		if err != nil {
			return 0, err
		}
		if b, c.listed, err = c.check(b); err != nil {
			return 0, err
		}
		c.checked = bytes.NewReader(b)
	}
	return c.checked.Read(p)
}

// checkPackageLock checks a package-lock.json or npm-shrinkwrap.json.
func checkPackageLock(b []byte) ([]byte, map[lockPackage]bool, error) {
	c := newLockChecker(b)
	c.listed, c.installs = map[lockPackage]bool{}, map[lockPackage]bool{}
	err := c.object([]string{"lockfileVersion", "packages", "dependencies"}, func(key string) error {
		switch key {
		case "packages":
			return c.npmEntries(c.packagesEntry)
		case "dependencies":
			return c.npmEntries(c.dependenciesEntry)
		default:
			return c.dec.SkipValue()
		}
	})
	if err != nil {
		return nil, nil, err
	}
	listed := map[lockPackage]bool{}
	for p := range c.listed {
		switch {
		case !p.address:
			listed[p] = true
		case !c.installs[p]:
			listed[lockPackage{name: p.name, address: true}] = true
		}
	}
	return b, listed, c.end()
}

// checkBunLock checks a bun.lock. bun leaves a comma after the last item of a
// list, which JSON doesn't allow.
func checkBunLock(b []byte) ([]byte, map[lockPackage]bool, error) {
	blankTrailingCommas(b)
	c := newLockChecker(b)
	err := c.object([]string{"lockfileVersion", "packages"}, func(key string) error {
		if key != "packages" {
			return c.dec.SkipValue()
		}
		return c.object(nil, func(string) error { return c.entry(c.dec.SkipValue) })
	})
	if err != nil {
		return nil, nil, err
	}
	return b, nil, c.end()
}

// lockChecker walks a lockfile one token at a time. Its decoder refuses
// repeated keys, invalid UTF-8 and anything that isn't JSON.
type lockChecker struct {
	dec     *jsontext.Decoder
	entries int
	// listed are the packages in a package-lock.json. installs are the folders
	// that its "packages" installs into, by name, and the address of each. The
	// package in one can have another name, which is the one that is listed.
	listed, installs map[lockPackage]bool
}

func newLockChecker(b []byte) *lockChecker {
	return &lockChecker{dec: jsontext.NewDecoder(bytes.NewReader(b))}
}

// object calls member at the value of each key of the next value, and refuses
// any other spelling of a key in known. A value that isn't an object is skipped:
// whether that is allowed is up to the extractor.
func (c *lockChecker) object(known []string, member func(key string) error) error {
	if c.dec.PeekKind() != '{' {
		return c.dec.SkipValue()
	}
	if _, err := c.dec.ReadToken(); err != nil {
		return err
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
	_, err := c.dec.ReadToken()
	return err
}

// npmEntries checks an object of packages, reading each with read. A version 1
// lockfile nests such an object in each package that has dependencies of its
// own; in later versions that object holds version ranges, which are strings and
// aren't packages.
func (c *lockChecker) npmEntries(read func(key string) error) error {
	// Each package is two objects: itself and its dependencies.
	if c.dec.StackDepth()/2 > maxLockNesting {
		return errLockfileForm
	}
	return c.object(nil, func(key string) error {
		if c.dec.PeekKind() == '"' {
			return c.dec.SkipValue()
		}
		// npm resolves the key as a path, and "" is the project itself.
		if key != "" && (path.Clean(key) != key || strings.Contains(key, `\`)) {
			return errLockfileForm
		}
		return c.entry(func() error { return read(key) })
	})
}

// packagesEntry reads the entry of "packages" for the folder key, and adds it to
// c.installs and, unless it is a link, to c.listed.
func (c *lockChecker) packagesEntry(key string) error {
	p, resolved, link, err := c.npmEntry()
	if err != nil || key == "" {
		return err
	}
	if link {
		resolved = "file:" + resolved // as "dependencies" has it
	}
	name := nameFromFolder(key)
	c.installs[lockPackage{name: name, version: resolved, address: true}] = true
	if link {
		return nil
	}
	if isAlias(p.version) {
		return errLockfileForm // "packages" has the name in a field
	}
	if p.name == "" {
		p.name = name
	}
	c.listed[p] = true
	return nil
}

// dependenciesEntry reads the entry of "dependencies" for the name key, and adds
// it to c.listed.
func (c *lockChecker) dependenciesEntry(key string) error {
	p, _, link, err := c.npmEntry()
	if err != nil || key == "" || link {
		return err
	}
	if p, err = dependency(key, p.version); err != nil {
		return err
	}
	c.listed[p] = true
	return nil
}

// npmEntry checks one package and returns what it says it is, where it comes
// from, and whether it is a link to a folder. Only the fields that say what a
// package is matter. The packages nested in it are added to c.listed.
func (c *lockChecker) npmEntry() (p lockPackage, resolved string, link bool, err error) {
	err = c.object([]string{"name", "version", "resolved", "link", "dependencies"}, func(key string) error {
		if key == "dependencies" {
			return c.npmEntries(c.dependenciesEntry)
		}
		if key != "name" && key != "version" && key != "resolved" && key != "link" {
			return c.dec.SkipValue()
		}
		if kind := c.dec.PeekKind(); kind == '{' || kind == '[' {
			return errLockfileForm
		}
		tok, err := c.dec.ReadToken()
		if err != nil || tok.Kind() == 'n' {
			return err // null is the same as nothing
		}
		switch key {
		case "name":
			p.name = tok.String()
		case "version":
			p.version = tok.String()
		case "resolved":
			resolved = tok.String()
			if isAlias(resolved) {
				return errLockfileForm // npm installs it, but writes an address
			}
		case "link":
			link = tok.Kind() == 't'
		}
		return nil
	})
	return p, resolved, link, err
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
	if c.entries++; c.entries > maxLockEntries {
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
