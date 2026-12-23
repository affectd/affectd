// Package inventory lists what is installed under a scan root: packages from
// lockfiles and from installed package directories. It parses with
// OSV-SCALIBR's extractors and reads every file through internal/safeio.
// Each new ecosystem is another set of extractors here, never a special case
// in matching.
//
// Everything it returns is attacker-written: names, versions and paths come
// from scanned files. Strip control and invisible characters before display.
// A package can also ship anything under its own node_modules, as bundled
// dependencies do, or copy another Python package's metadata, so it can make
// the scan report packages that aren't really installed. It writes its own
// package.json too, so the version found there can be false.
package inventory

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	pathpkg "path"
	"slices"
	"strings"

	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pypipurl"

	"github.com/affectd/affectd/internal/safeio"
)

// Ecosystem is the package ecosystem a package belongs to. Matching keys on
// it, so the same name in two ecosystems stays two packages.
type Ecosystem string

const (
	// NPM is the npm registry's ecosystem, which yarn, pnpm and bun also
	// install from.
	NPM Ecosystem = "npm"
	// PyPI is the Python Package Index's ecosystem.
	PyPI Ecosystem = "PyPI"
)

// normalize returns the one spelling of a package's name that the ecosystem's
// registry treats as equal to name. PyPI ignores case and doesn't tell "-",
// "_" and "." apart; npm names are exact.
func (e Ecosystem) normalize(name string) string {
	if e == PyPI {
		return pypipurl.MakePackageURL(name, "").Name
	}
	return name
}

// Package is one installed version of a package.
type Package struct {
	Ecosystem Ecosystem
	// Name is normalised, so that every spelling the registry treats as one
	// package is one Name: PyPI's Foo_Bar is foo-bar here.
	Name string
	// Version is empty if it isn't known, as for a dependency installed from a
	// Git repository or a URL, or a package whose package.json is missing or
	// broken. Such a package can be any version, so matching mustn't take it as
	// unaffected. It isn't always a semantic version: yarn gives the packages of
	// a workspace "0.0.0-use.local". It is spelled as the file has it, and one
	// version can have several spellings: to PyPI, v1.0 and 1.0 are the same.
	Version string
	// Locations are the files that list this version, and the folders of
	// installed packages that have no package.json, relative to the scan root
	// with forward slashes, sorted. There is at least one.
	Locations []string
}

// FileError is a file the scan couldn't read or parse, or a link it didn't
// follow. The scan carries on without it.
type FileError struct {
	Path string // relative to the scan root, with forward slashes
	Err  error
}

// Error describes the failure with the file's path quoted, because the path
// is attacker-written.
func (e FileError) Error() string { return fmt.Sprintf("%q: %v", e.Path, e.Err) }

// Unwrap returns the cause, so errors.Is sees safeio's and this package's
// sentinel errors.
func (e FileError) Unwrap() error { return e.Err }

// Result is what a scan found.
type Result struct {
	// Packages are sorted by ecosystem, name and version, one per version.
	Packages []Package
	// Errors are the files that were skipped, in the order the walk met them.
	Errors []FileError
}

var (
	// ErrUnparsable means a file's contents were rejected. It says no more, so
	// that it can't quote the file.
	ErrUnparsable = errors.New("file could not be parsed")
	// ErrIncomplete means a file was read, but it lists or includes packages
	// in a way the scan can't follow. Those it could follow are reported.
	ErrIncomplete = errors.New("file lists packages that the scan can't identify")
	// ErrLinkNotFollowed means a link has a name that the scan looks for. Its
	// target is scanned only if the walk finds it under such a name too.
	ErrLinkNotFollowed = errors.New("link was not followed, so what it leads to may not have been scanned")
	// ErrExtractorPanic means an extractor panicked on a file. The scan
	// recovers and goes on.
	ErrExtractorPanic = errors.New("extractor crashed on this file")
)

// Scan walks root and returns every package its lockfiles and installed
// package directories list. Files it can't read or parse are reported in
// Result.Errors and skipped. It returns an error only if the walk itself
// fails, such as when ctx is done or root can't be read.
func Scan(ctx context.Context, root *safeio.Root) (*Result, error) {
	npm, err := npmExtractors()
	if err != nil {
		return nil, err
	}
	pypi, err := pypiExtractors()
	if err != nil {
		return nil, err
	}
	return scan(ctx, root, append(npm, pypi...))
}

func scan(ctx context.Context, root *safeio.Root, exs []ecosystemExtractor) (*Result, error) {
	s := scanner{root: root, extractors: exs, found: map[key]map[string]bool{}, folders: map[string]bool{}}
	err := root.WalkDir(ctx, func(path string, d fs.DirEntry, err error) error {
		if err != nil && path == "." {
			return err // nothing was scanned, which isn't an empty inventory
		}
		if err != nil {
			// Recorded, and the walk goes on past the directory it couldn't
			// read: one unreadable directory mustn't end the scan.
			s.errors = append(s.errors, FileError{path, err})
			if _, ok := s.folders[path]; ok {
				s.folders[path] = true // unread, so it may hold anything
			}
			return nil //nolint:nilerr // the error is kept in s.errors
		}
		s.trackFolder(path, d)
		// Links aren't followed: whatever they point to inside the root is
		// reached by the walk itself, though maybe under a name that no
		// extractor wants. Directories, FIFOs, sockets and devices hold no
		// packages.
		switch {
		case d.Type().IsRegular():
			s.scanFile(ctx, path, d)
		case isLink(d.Type()):
			s.skipLink(path, d)
		}
		return nil
	})
	// WalkDir reports a cancellation even when it lands while the last file
	// is read, so an incomplete inventory is never returned as whole.
	if err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}
	return s.result(), nil
}

// key identifies one installed version.
type key struct {
	ecosystem     Ecosystem
	name, version string
}

type scanner struct {
	root       *safeio.Root
	extractors []ecosystemExtractor
	found      map[key]map[string]bool // version → the files that list it
	errors     []FileError
	// folders are the npm package folders in which no package.json has been
	// met, and whether they hold anything but other packages.
	folders map[string]bool
}

// trackFolder keeps s.folders up to date for the entry at path. The walk
// reaches a folder before anything in it.
func (s *scanner) trackFolder(path string, d fs.DirEntry) {
	dir, base := pathpkg.Split(path)
	dir = strings.TrimSuffix(dir, "/")
	if _, ok := s.folders[dir]; ok {
		switch {
		case d.Type().IsRegular() && strings.EqualFold(base, "package.json"):
			delete(s.folders, dir)
		case !strings.EqualFold(base, "node_modules"):
			s.folders[dir] = true
		}
	}
	if d.IsDir() {
		if _, ok := packageFolder(path); ok {
			s.folders[path] = false
		}
	}
}

// isLink reports whether a directory entry of this type is a link. Go calls a
// Windows junction irregular, not a symlink.
func isLink(mode fs.FileMode) bool {
	return mode&(fs.ModeSymlink|fs.ModeIrregular) != 0
}

// skipLink reports the link at path if an extractor wants a file of that name,
// and the package that the path itself names.
func (s *scanner) skipLink(path string, d fs.DirEntry) {
	api := newFileAPI(path, d)
	reported := false
	for _, ex := range s.extractors {
		if wanted, err := fileRequired(ex, api); !wanted && err == nil {
			continue
		}
		if !reported {
			s.errors = append(s.errors, FileError{path, ErrLinkNotFollowed})
			reported = true
		}
		for _, p := range ex.namedBy(path) {
			s.add(p, path)
		}
	}
}

// scanFile runs every extractor that wants the file at path.
func (s *scanner) scanFile(ctx context.Context, path string, d fs.DirEntry) {
	api := newFileAPI(path, d)
	for _, ex := range s.extractors {
		wanted, err := fileRequired(ex, api)
		if err != nil {
			s.errors = append(s.errors, FileError{path, err})
			continue
		}
		if !wanted {
			continue
		}
		pkgs, err := extract(ctx, s.root, ex, path)
		if err != nil {
			s.errors = append(s.errors, FileError{path, err})
		}
		for _, p := range pkgs {
			s.add(p, path)
		}
	}
}

func (s *scanner) add(p Package, path string) {
	k := key{p.Ecosystem, p.Name, p.Version}
	if s.found[k] == nil {
		s.found[k] = map[string]bool{}
	}
	s.found[k][path] = true
}

func (s *scanner) result() *Result {
	for folder, used := range s.folders {
		if name, _ := packageFolder(folder); used {
			s.add(Package{Ecosystem: NPM, Name: name}, folder)
		}
	}
	pkgs := make([]Package, 0, len(s.found))
	for k, paths := range s.found {
		pkgs = append(pkgs, Package{
			Ecosystem: k.ecosystem,
			Name:      k.name,
			Version:   k.version,
			Locations: slices.Sorted(maps.Keys(paths)),
		})
	}
	slices.SortFunc(pkgs, func(a, b Package) int {
		return cmp.Or(
			cmp.Compare(a.Ecosystem, b.Ecosystem),
			cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Version, b.Version),
		)
	})
	return &Result{Packages: pkgs, Errors: s.errors}
}
