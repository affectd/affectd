package inventory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	scalibrinv "github.com/google/osv-scalibr/inventory"

	"github.com/affectd/affectd/internal/safeio"
)

// fileExtractor is the part of a SCALIBR filesystem extractor the scanner
// uses. SCALIBR's extractors satisfy it, and so do affectd's own.
type fileExtractor interface {
	Name() string
	FileRequired(api filesystem.FileAPI) bool
	Extract(ctx context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error)
}

// ecosystemExtractor is an extractor, the ecosystem of the packages it finds,
// and the largest file it may read. The ecosystem comes from the extractor
// rather than from the package URL type, which is "git" for an npm package
// installed from a Git repository.
type ecosystemExtractor struct {
	fileExtractor
	ecosystem Ecosystem
	maxSize   int64
}

// pathNamer is an extractor for files whose path names the installed package
// they belong to. The version is empty if the path doesn't hold it.
type pathNamer interface {
	nameFromPath(path string) (name, version string)
}

// namedBy returns the package that path itself names, for a file that can't
// be read: making a file unreadable mustn't hide the package it belongs to.
func (ex ecosystemExtractor) namedBy(path string) []Package {
	namer, ok := ex.fileExtractor.(pathNamer)
	if !ok {
		return nil
	}
	name, version := namer.nameFromPath(path)
	name, version, _ = identity(&extractor.Package{Name: name, Version: version})
	if name == "" {
		return nil
	}
	return []Package{{Ecosystem: ex.ecosystem, Name: ex.ecosystem.normalize(name), Version: version}}
}

// fileAPI describes a walked file to an extractor's FileRequired. All the
// extractors share one, so that the lower-case path is made once for each file.
type fileAPI struct {
	path, lowerPath string
	d               fs.DirEntry
}

func newFileAPI(path string, d fs.DirEntry) *fileAPI {
	return &fileAPI{path: path, lowerPath: toLower(path), d: d}
}

// toLower returns the lower-case form of a path as macOS compares names. The
// long s ("ſ") is an s there, and a ligature such as "ﬁ" is its letters, but
// strings.ToLower keeps them.
func toLower(path string) string {
	return plainLetters.Replace(strings.ToLower(path))
}

var plainLetters = strings.NewReplacer("ſ", "s", "ß", "ss", "ﬀ", "ff", "ﬁ", "fi", "ﬂ", "fl", "ﬃ", "ffi", "ﬄ", "ffl", "ﬅ", "st", "ﬆ", "st")

func (a *fileAPI) Path() string { return a.path }

func (a *fileAPI) Stat() (fs.FileInfo, error) { return a.d.Info() }

// lowerCaseFile is a file under the lower-case form of its path.
type lowerCaseFile struct{ *fileAPI }

func (f lowerCaseFile) Path() string { return f.lowerPath }

// fileRequired asks ex whether it wants the file, turning a panic into
// ErrExtractorPanic.
func fileRequired(ex fileExtractor, api filesystem.FileAPI) (wanted bool, err error) {
	defer func() {
		if recover() != nil {
			wanted, err = false, fmt.Errorf("%s: %w", ex.Name(), ErrExtractorPanic)
		}
	}()
	return ex.FileRequired(api), nil
}

// A scan keeps every name and version until it ends, so their length is
// limited. Registries allow far less: npm names have at most 214 characters.
const (
	maxNameLen    = 512
	maxVersionLen = 256
)

// extract runs ex on the file at path. Packages without a name are dropped.
// Local ones, such as workspace packages and dependencies installed from a
// tarball path, are kept, because a local package can be someone else's code.
//
// It can return packages together with an error: an extractor that rejects
// one entry still reports the others, and they are kept so that one bad
// entry can't hide the rest of the file.
func extract(ctx context.Context, root *safeio.Root, ex ecosystemExtractor, path string) ([]Package, error) {
	f, err := root.Open(ctx, path, ex.maxSize)
	if err != nil {
		return ex.namedBy(path), err
	}
	defer f.Close() //nolint:errcheck // read-only, so closing can't lose data
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	fsys := &scanFS{ctx: ctx, root: root, maxSize: ex.maxSize}
	defer fsys.closeAll()
	r := &errReader{r: f}

	found, err := runExtract(ctx, ex, &filesystem.ScanInput{FS: fsys, Path: path, Root: ".", Info: info, Reader: r})
	// A read error is the real cause: the file grew past the limit, the scan
	// was cancelled, or the disk failed. Whatever the extractor made of the
	// truncated input is discarded.
	if r.err != nil {
		return ex.namedBy(path), r.err
	}
	// A file counts as read only if it was read to its end, or not at all, as
	// when an npm-shrinkwrap.json takes precedence over the package-lock.json
	// beside it.
	if err == nil && r.n > 0 && !r.eof {
		err = fmt.Errorf("%s: %w", ex.Name(), ErrUnparsable)
	}
	pkgs := make([]Package, 0, len(found))
	for _, p := range found {
		name, version, ok := identity(p)
		if !ok && err == nil {
			err = fmt.Errorf("%s: %w", ex.Name(), ErrUnparsable)
		}
		if ex.ecosystem == NPM {
			version = cleanVersion(version)
		}
		if name != "" {
			pkgs = append(pkgs, Package{Ecosystem: ex.ecosystem, Name: ex.ecosystem.normalize(name), Version: version})
		}
	}
	return pkgs, err
}

// identity returns the name and version to record for p, each empty if it
// isn't known, and whether p was usable as it is.
//
// A dependency installed from a URL can have the address as its version, or as
// its name when the lockfile gives none. The address can hold a credential, so
// none of it is kept.
func identity(p *extractor.Package) (name, version string, ok bool) {
	if strings.Contains(p.Name, ":") || len(p.Name) > maxNameLen {
		return "", "", false
	}
	if strings.ContainsAny(p.Version, ":/") {
		return p.Name, "", true
	}
	if len(p.Version) > maxVersionLen {
		return p.Name, "", false
	}
	return p.Name, p.Version, true
}

// runExtract calls ex.Extract, turning a panic into ErrExtractorPanic and any
// error but ErrIncomplete into ErrUnparsable. Either comes with whatever
// packages the extractor returned. The extractor's own message is dropped, so
// that no error quotes the file.
func runExtract(ctx context.Context, ex fileExtractor, input *filesystem.ScanInput) (pkgs []*extractor.Package, err error) {
	defer func() {
		if recover() != nil {
			pkgs, err = nil, fmt.Errorf("%s: %w", ex.Name(), ErrExtractorPanic)
		}
	}()
	inv, err := ex.Extract(ctx, input)
	switch {
	case errors.Is(err, ErrIncomplete):
		err = fmt.Errorf("%s: %w", ex.Name(), ErrIncomplete)
	case err != nil:
		err = fmt.Errorf("%s: %w", ex.Name(), ErrUnparsable)
	}
	return inv.Packages, err
}

// byteOrderMark is the UTF-8 byte order mark. Package managers ignore one at the
// start of a file.
var byteOrderMark = []byte("\ufeff")

// errReader records how an extractor read its file: the first error other
// than io.EOF, how many bytes it read, and whether it reached the end. It
// leaves out a byte order mark at the start of the file.
type errReader struct {
	r   io.Reader
	err error
	n   int64
	eof bool
	// marked is whether the file started with a byte order mark.
	marked bool
}

func (e *errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	// Every extractor starts with a buffer that holds the whole mark.
	if e.n == 0 && bytes.HasPrefix(p[:n], byteOrderMark) {
		e.marked = true
		e.n = int64(len(byteOrderMark))
		n = copy(p, p[len(byteOrderMark):n])
	}
	e.n += int64(n)
	switch {
	case err == io.EOF: //nolint:errorlint // io.Reader returns io.EOF itself, never wrapped
		e.eof = true
	case err != nil && e.err == nil:
		e.err = err
	}
	return n, err
}

// scanFS gives an extractor the scan root as SCALIBR's filesystem, so that a
// file it opens beside the one it was given goes through safeio too, as when
// the package-lock.json extractor checks for an npm-shrinkwrap.json. scanFS
// owns the files it opened and closes them once the extraction ends. Listing
// directories and statting by name aren't needed by any extractor in use, so
// they report errors.ErrUnsupported, as SCALIBR's filesystem interface allows.
type scanFS struct {
	ctx     context.Context
	root    *safeio.Root
	maxSize int64
	opened  []*safeio.File
	folders map[string]bool // those that walks has checked, and whether each is a link
}

func (s *scanFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	f, err := s.root.Open(s.ctx, name, s.maxSize)
	if err != nil {
		return nil, err
	}
	s.opened = append(s.opened, f)
	// The scan doesn't read files through links, so an extractor mustn't take
	// it that this one is read elsewhere. The walk reports the link.
	if link, err := s.root.IsSymlink(name); err != nil || link {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return f, nil
}

// These bound the disk checks and the time that walks spends on one crafted file.
// Past either, a file that is included counts as one that the walk doesn't read.
// Projects include files from a few folders.
const (
	maxIncludeFolders = 256
	maxIncludeLen     = 1024
)

// walks reports whether the walk goes the way that name takes from the folder dir,
// which it has reached: down and up real folders, but through no link. A folder
// that doesn't exist hides nothing.
func (s *scanFS) walks(dir, name string) bool {
	if len(name) > maxIncludeLen {
		return false
	}
	folders, _ := path.Split(name)
	for folder := range strings.SplitSeq(folders, "/") {
		dir = path.Join(dir, folder)
		link, ok := s.folders[dir]
		if !ok {
			if len(s.folders) == maxIncludeFolders {
				return false
			}
			var err error
			link, err = s.root.IsSymlink(dir)
			link = link || err != nil && !errors.Is(err, fs.ErrNotExist)
			if s.folders == nil {
				s.folders = map[string]bool{}
			}
			s.folders[dir] = link
		}
		if link {
			return false
		}
	}
	return true
}

func (*scanFS) ReadDir(name string) ([]fs.DirEntry, error) {
	return nil, &fs.PathError{Op: "readdir", Path: name, Err: errors.ErrUnsupported}
}

func (*scanFS) Stat(name string) (fs.FileInfo, error) {
	return nil, &fs.PathError{Op: "stat", Path: name, Err: errors.ErrUnsupported}
}

// closeAll closes every file the extractor opened. An extractor that closed
// one itself makes the second close fail, which is harmless for a read-only
// file.
func (s *scanFS) closeAll() {
	for _, f := range s.opened {
		_ = f.Close()
	}
}
