// Package inventory lists what is installed under a scan root: packages from
// lockfiles and from installed package directories. It parses most lockfiles and
// the metadata of Python packages with OSV-SCALIBR's extractors, and the rest
// itself: npm's lockfiles except bun.lock (docs/decisions/0016), Pipfile.lock,
// requirements files and the package.json of installed packages. It reads every
// file through internal/safeio.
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
	"path"
	"path/filepath"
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

// Normalize returns the one spelling of a package's name that the ecosystem's
// registry treats as equal to name. PyPI ignores case and doesn't tell "-",
// "_" and "." apart; npm names are exact.
func (e Ecosystem) Normalize(name string) string {
	if e == PyPI && !normalizedPyPI(name) {
		return pypipurl.MakePackageURL(name, "").Name
	}
	return name
}

// normalizedPyPI reports whether name is surely normalised already. Most names in
// the threat data are, and normalising one takes a regular expression, which is
// most of the time that matching takes otherwise.
func normalizedPyPI(name string) bool {
	for i := range len(name) {
		switch c := name[i]; {
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9':
		case c == '-' && i > 0 && name[i-1] != '-':
		default:
			return false
		}
	}
	return true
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
	// installed packages that have no package.json or Python metadata file,
	// relative to the scan root with forward slashes, sorted. There is at least
	// one.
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
	// Errors are the files that weren't read or not fully, and the links that may
	// hide packages, in the order the walk met them.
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
	// ErrPackagesRoot means the scan root is a node_modules, site-packages or
	// dist-packages folder, or is anywhere in one, or is a Python package's egg
	// or metadata folder.
	ErrPackagesRoot = errors.New("scan root is an installed package, in one, or a folder of them; scan the project that it is in")
	// ErrExtractorPanic means an extractor panicked on a file. The scan
	// recovers and goes on.
	ErrExtractorPanic = errors.New("extractor crashed on this file")
)

// Scan walks root and returns every package its lockfiles and installed
// package directories list. Files that it can't read whole and links that may
// hide packages are reported in Result.Errors. It returns an error only if root
// is an installed package or a folder of them, or the walk itself fails, such as
// when ctx is done or root can't be read.
//
// Scan calls visit, unless it is nil, for root itself and each file, folder and
// link in it that it could list, with its path as [safeio.Root.WalkDir] gives it. Going
// through a disk takes far longer than looking at names, so whatever else needs
// every name shares this walk.
func Scan(ctx context.Context, root *safeio.Root, visit func(path string, d fs.DirEntry)) (*Result, error) {
	inPackage, err := inInstalledPackage(root.Name())
	if err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}
	if inPackage {
		return nil, fmt.Errorf("inventory: scan %q: %w", root.Name(), ErrPackagesRoot)
	}
	npm, err := npmExtractors()
	if err != nil {
		return nil, err
	}
	pypi, err := pypiExtractors()
	if err != nil {
		return nil, err
	}
	return scan(ctx, root, append(npm, pypi...), visit)
}

// inInstalledPackage reports whether the folder dir is an installed package, or is
// in one, or holds them. Installed packages are recognised by their path below the
// root, so the scan wouldn't find some of those in such a root, and would take
// what they ship for the user's own.
func inInstalledPackage(dir string) (bool, error) {
	clean, err := filepath.Abs(dir)
	if err != nil {
		return false, err
	}
	// The path's text doesn't say where it leads: "link/.." is the folder that
	// holds the link's target, and Abs drops both. So links are resolved in the
	// path as it was given.
	if !filepath.IsAbs(dir) {
		wd, err := filepath.Abs(".")
		if err != nil {
			return false, err
		}
		dir = wd + string(filepath.Separator) + dir
	}
	target, err := filepath.EvalSymlinks(dir)
	if err != nil {
		target = clean // Windows can open some folders that this can't resolve
	}
	for _, p := range []string{filepath.ToSlash(clean), filepath.ToSlash(target)} {
		_, _, dist := distFolder(p)
		_, _, egg := distFolder(p + "/EGG-INFO")
		if dist || egg || insideInstalled(p+"/any") {
			return true, nil
		}
	}
	return false, nil
}

func scan(ctx context.Context, root *safeio.Root, exs []ecosystemExtractor, visit func(path string, d fs.DirEntry)) (*Result, error) {
	s := scanner{root: root, extractors: exs, found: map[key]map[string]bool{}, npm: npmFolders{}, dists: distFolders{}}
	err := root.WalkDir(ctx, func(path string, d fs.DirEntry, err error) error {
		if err != nil && path == "." {
			return err // nothing was scanned, which isn't an empty inventory
		}
		if err != nil {
			// Recorded, and the walk goes on past the directory it couldn't
			// read: one unreadable directory mustn't end the scan.
			s.errors = append(s.errors, FileError{path, err})
			s.npm.unreadable(path)
			return nil //nolint:nilerr // the error is kept in s.errors
		}
		if visit != nil {
			visit(path, d)
		}
		s.npm.visit(path, d)
		s.dists.visit(path, d)
		// Links aren't followed: whatever they point to inside the root is
		// reached by the walk itself, though maybe under a name that hides what
		// it is. Directories, FIFOs, sockets and devices hold no packages.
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
	npm        npmFolders
	dists      distFolders
}

// isLink reports whether a directory entry of this type is a link. Go calls a
// Windows junction irregular, not a symlink.
func isLink(mode fs.FileMode) bool {
	return mode&(fs.ModeSymlink|fs.ModeIrregular) != 0
}

// skipLink reports the link at path if an extractor wants a file of that name or
// it hides installed packages, and the package that the path itself names.
func (s *scanner) skipLink(path string, d fs.DirEntry) {
	api := newFileAPI(path, d)
	hides := hidesPackages(s.root, path)
	for _, ex := range s.extractors {
		if wanted, err := fileRequired(ex, api); !wanted && err == nil {
			continue
		}
		hides = true
		for _, p := range ex.namedBy(path) {
			s.add(p, path)
		}
	}
	if hides {
		s.errors = append(s.errors, FileError{path, ErrLinkNotFollowed})
	}
}

// hidesPackages reports whether the link at path p has a name by which the scan
// knows what is in a folder, but leads to one where the scan doesn't look for
// that, or gives the packages another scope. The links that npm and pnpm make are
// to the folders of single packages. A virtual environment can have any name, so
// one is hidden only if the link leads to where the walk may not get.
func hidesPackages(root *safeio.Root, p string) bool {
	venv := isVirtualEnv(path.Base(p))
	if !venv && !knownFolder(p) {
		return false
	}
	target, err := root.LinkTarget(p)
	if err != nil || venv {
		return err != nil
	}
	return !knownFolder(target) || !strings.EqualFold(path.Base(target), path.Base(p))
}

// knownFolder reports whether the scan reads files in the folder at path p
// because of its name.
func knownFolder(p string) bool {
	return holdsPackages(p) || isSitePackages(path.Base(p)) || isRequirements(p+"/any.txt")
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
	for folder, used := range s.npm {
		if name, _ := packageFolder(folder); used {
			s.add(Package{Ecosystem: NPM, Name: name}, folder)
		}
	}
	dist := ecosystemExtractor{fileExtractor: installedMetadata{}, ecosystem: PyPI}
	for folder := range s.dists {
		for _, p := range dist.namedBy(folder) {
			s.add(p, folder)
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
