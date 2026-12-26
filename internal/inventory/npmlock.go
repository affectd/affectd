package inventory

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"io"
	"path"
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
		// npm ignores this file if there is an npm-shrinkwrap.json beside it.
		if f, err := input.FS.Open(dir + "npm-shrinkwrap.json"); err == nil {
			return scalibrinv.Inventory{}, f.Close()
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
	c.packages, c.dependencies, c.installs = map[lockPackage]bool{}, map[lockPackage]bool{}, map[lockPackage]bool{}
	hasPackages := false
	err := c.object([]string{"lockfileVersion", "packages", "dependencies"}, func(key string) error {
		switch key {
		case "packages":
			hasPackages = c.dec.PeekKind() != 'n'
			return c.npmEntries(c.packagesEntry)
		case "dependencies":
			return c.npmEntries(c.dependenciesEntry)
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
	names := make(map[string]bool, len(installed))
	pkgs := make([]*extractor.Package, 0, len(installed))
	for p := range installed {
		names[p.name] = true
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
	p, resolved, link, err := c.npmEntry(c.dec.SkipValue)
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
	c.packages[p] = true
	return nil
}

// dependenciesEntry reads the entry of "dependencies" for the name key, and adds
// it and the packages nested in it to c.dependencies.
func (c *lockChecker) dependenciesEntry(key string) error {
	p, resolved, _, err := c.npmEntry(func() error { return c.npmEntries(c.dependenciesEntry) })
	if err != nil {
		return err
	}
	if strings.HasPrefix(resolved, "git") {
		return errLockfileForm // npm writes a Git address as the version
	}
	if p, err = dependency(key, p.version); err != nil {
		return err
	}
	if p.name != "" {
		c.dependencies[p] = true
	}
	return nil
}

// npmEntry checks one package, or null, and returns what it says it is, where it
// comes from, and whether it is a link to a folder. Only the fields that say what
// a package is matter. It calls dependencies at the value of that field.
func (c *lockChecker) npmEntry(dependencies func() error) (p lockPackage, resolved string, link bool, err error) {
	if c.dec.PeekKind() == 'n' {
		return p, "", false, c.dec.SkipValue()
	}
	err = c.object([]string{"name", "version", "resolved", "link", "dependencies"}, func(key string) error {
		switch key {
		case "name":
			return c.text(&p.name)
		case "version":
			return c.text(&p.version)
		case "resolved":
			if err := c.text(&resolved); err != nil {
				return err
			}
			if isAlias(resolved) {
				return errLockfileForm // npm installs it, but writes an address
			}
			return nil
		case "link":
			tok, err := c.dec.ReadToken()
			if err != nil {
				return err
			}
			link = tok.Kind() == 't'
			if !link && tok.Kind() != 'f' && tok.Kind() != 'n' {
				return errLockfileForm
			}
			return nil
		case "dependencies":
			return dependencies()
		default:
			return c.dec.SkipValue()
		}
	})
	return p, resolved, link, err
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
