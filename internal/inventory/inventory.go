// Package inventory lists what is installed under a scan root: packages from
// lockfiles and from installed package directories, editor extensions, and the
// MCP servers that AI tools are configured to use. It parses with OSV-SCALIBR's
// extractors, or its own where those cover more places or misread a file, and
// reads every file through internal/safeio. Each new ecosystem is another set of
// extractors here, never a special case in matching.
//
// Everything it returns is attacker-written: names, versions and paths come
// from scanned files. Strip control and invisible characters before display.
// A package can also ship anything under its own node_modules, as bundled
// dependencies do, copy another Python package's metadata, or claim another
// extension's name, so it can make the scan report packages that aren't really
// installed. It writes its own package.json too, so the version found there can
// be false.
package inventory

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	pathpkg "path"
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
	// VSCode is the ecosystem of extensions for VS Code and the editors built
	// on it. It covers both the Visual Studio Marketplace and Open VSX, which
	// OSV calls "VSCode:https://open-vsx.org", because nothing on disk records
	// which of the two an extension came from.
	VSCode Ecosystem = "VSCode"
	// Docker is the ecosystem of container images, from Docker Hub or, if the
	// name starts with a host, from another registry. Only an [MCPPackage] is in it.
	Docker Ecosystem = "Docker"
)

// normalize returns the one spelling of a package's name that the ecosystem's
// registry treats as equal to name. PyPI ignores case and doesn't tell "-",
// "_" and "." apart; editors ignore the case of an extension's ID; npm names
// are exact.
func (e Ecosystem) normalize(name string) string {
	switch e {
	case PyPI:
		return pypipurl.MakePackageURL(name, "").Name
	case VSCode:
		return strings.ToLower(name)
	default:
		return name
	}
}

// Package is one installed version of a package.
type Package struct {
	Ecosystem Ecosystem
	// Name is normalised, so that every spelling the registry treats as one
	// package is one Name: PyPI's Foo_Bar is foo-bar here. An extension's
	// is its ID, publisher.name.
	Name string
	// Version is empty if it isn't known, as for a dependency installed from a
	// Git repository or a URL, or a package whose package.json is missing or
	// broken. Such a package can be any version, so matching mustn't take it as
	// unaffected. It isn't always a semantic version: yarn gives the packages of
	// a workspace "0.0.0-use.local". It is spelled as the file has it, and one
	// version can have several spellings: to PyPI, v1.0 and 1.0 are the same.
	Version string
	// Locations are the files that list this version, the folders of installed
	// packages that have no package.json, and the extension folders named after
	// it, relative to the scan root with forward slashes, sorted. There is at
	// least one.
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
	// MCPServers are sorted by name, then by the other fields in order.
	MCPServers []MCPServer
	// Errors are the files that weren't read or not fully, and the links that may
	// hide packages, in the order the walk met them.
	Errors []FileError
}

var (
	// ErrUnparsable means a file's contents were rejected. It says no more, so
	// that it can't quote the file.
	ErrUnparsable = errors.New("file could not be parsed")
	// ErrIncomplete means a file was read, but it lists or includes packages
	// or MCP servers in a way the scan can't follow, or more servers than it
	// reads. Those it could follow are reported.
	ErrIncomplete = errors.New("file lists packages or MCP servers that the scan can't identify, or more than it reads")
	// ErrLinkNotFollowed means a link has a name that the scan looks for, or
	// stands where an editor keeps its extensions. Its target is scanned only
	// if the walk finds it under such a name too.
	ErrLinkNotFollowed = errors.New("link was not followed, so what it leads to may not have been scanned")
	// ErrPackagesRoot means the scan root is a node_modules folder, a scope's
	// folder in one, or the folder of a package in one.
	ErrPackagesRoot = errors.New("scan root is an installed package or a folder of them; scan the project that it is in")
	// ErrExtractorPanic means an extractor panicked on a file. The scan
	// recovers and goes on.
	ErrExtractorPanic = errors.New("extractor crashed on this file")
)

// Scan walks root and returns every package its lockfiles, installed package
// directories and editors list, and every MCP server its AI tools do. Files that
// it can't read whole and links that may hide packages are reported in
// Result.Errors. It returns an error only if root is an installed package or a
// folder of them, or the walk itself fails, such as when ctx is done or root
// can't be read.
func Scan(ctx context.Context, root *safeio.Root) (*Result, error) {
	// Installed packages are recognised by their path below the root, so these
	// wouldn't be found.
	dir, err := filepath.Abs(root.Name())
	if err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}
	target, err := filepath.EvalSymlinks(dir)
	if err != nil {
		target = dir // Windows can open some folders that this can't resolve
	}
	for _, p := range []string{filepath.ToSlash(dir), filepath.ToSlash(target)} {
		if _, ok := packageFolder(p); ok || holdsPackages(p) {
			return nil, fmt.Errorf("inventory: scan %q: %w", dir, ErrPackagesRoot)
		}
	}
	npm, err := npmExtractors()
	if err != nil {
		return nil, err
	}
	pypi, err := pypiExtractors()
	if err != nil {
		return nil, err
	}
	servers := mcpServers{}
	res, err := scan(ctx, root, slices.Concat(npm, pypi, extensionExtractors(), mcpExtractors(servers)))
	if err != nil {
		return nil, err
	}
	res.MCPServers = servers.sorted()
	return res, nil
}

func scan(ctx context.Context, root *safeio.Root, exs []ecosystemExtractor) (*Result, error) {
	s := scanner{root: root, extractors: exs, found: map[key]map[string]bool{}, npm: npmFolders{}}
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
		s.npm.visit(path, d)
		// Links aren't followed: whatever they point to inside the root is
		// reached by the walk itself, though maybe under a name that hides what
		// it is. Only those to MCP configurations are, because people keep these
		// elsewhere. Directories, FIFOs, sockets and devices hold no packages,
		// but the name of an extension's folder says what it is.
		switch {
		case d.Type().IsRegular():
			s.scanFile(ctx, path, d)
		case isLink(d.Type()):
			s.nameExtension(path)
			if configs, more := linkedMCPConfigs(path); len(configs) > 0 || more {
				s.scanLinked(ctx, path, d, configs, more)
			} else {
				s.skipLink(path, d)
			}
		default:
			s.nameExtension(path)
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
	linked     int // how many paths through links were tried
	npm        npmFolders
}

// nameExtension records the extension that the folder at path, or a link to
// one, is named after.
func (s *scanner) nameExtension(path string) {
	for _, p := range namedByFolder(path) {
		s.add(p, path)
	}
}

// isLink reports whether a directory entry of this type is a link. Go calls a
// Windows junction irregular, not a symlink.
func isLink(mode fs.FileMode) bool {
	return mode&(fs.ModeSymlink|fs.ModeIrregular) != 0
}

// skipLink reports the link at path if an extractor wants a file of that name or
// the link can hide packages or extensions, and the package that the path itself
// names.
func (s *scanner) skipLink(path string, d fs.DirEntry) {
	api := newFileAPI(path, d)
	hides := hidesPackages(s.root, path) || linkHidesExtensions(path)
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

// scanFile runs every extractor that wants the file at path.
func (s *scanner) scanFile(ctx context.Context, path string, d fs.DirEntry) {
	api := newFileAPI(path, d)
	for _, ex := range s.extractors {
		// ex itself would be copied to the heap for every file.
		wanted, err := fileRequired(ex.fileExtractor, api)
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

// scanLinked reads configs, the MCP configurations that can be behind the link at
// path. more is whether there can be others, which aren't looked for. A link that
// wasn't followed gives one error, however many it can hide.
func (s *scanner) scanLinked(ctx context.Context, path string, d fs.DirEntry, configs []string, more bool) {
	missed := more || linkHidesExtensions(path)
	s.linked += 1 + len(configs)
	toFile, err := s.resolveLink(ctx, path)
	switch {
	case err != nil:
		missed, configs = true, nil
	case toFile && !slices.Contains(configs, path):
		configs = nil // they would be in a folder
	}
	for _, config := range configs {
		before := len(s.errors)
		s.scanFile(ctx, config, d)
		if len(s.errors) == before || !errors.Is(s.errors[before], fs.ErrNotExist) {
			continue
		}
		s.errors = s.errors[:before]
		// The folder doesn't hold it, or holds a link that leads nowhere.
		for p := config; p != path; p = pathpkg.Dir(p) {
			if link, err := s.root.IsSymlink(p); err == nil && link {
				s.errors = append(s.errors, FileError{p, ErrLinkNotFollowed})
				break
			}
		}
	}
	if missed {
		s.errors = append(s.errors, FileError{path, ErrLinkNotFollowed})
	}
}

// resolveLink reports whether the link at path leads to a file, and returns an
// error if it can't be followed or too many were.
func (s *scanner) resolveLink(ctx context.Context, path string) (toFile bool, err error) {
	if s.linked > maxMCPLinks {
		return false, ErrLinkNotFollowed
	}
	f, err := s.root.Open(ctx, path, maxMCPConfigSize)
	switch {
	case errors.Is(err, safeio.ErrTooLarge):
		return true, nil
	case errors.Is(err, safeio.ErrNotRegular):
		return false, nil
	case err != nil:
		return false, err
	}
	_ = f.Close() // read-only, so closing can't lose data
	return true, nil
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
