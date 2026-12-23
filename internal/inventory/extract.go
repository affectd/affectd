package inventory

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"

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
// rather than from the package URL type SCALIBR reports, which says "git"
// for an npm package installed from a Git repository.
type ecosystemExtractor struct {
	fileExtractor
	ecosystem Ecosystem
	maxSize   int64
}

// pathNamer is an extractor for files whose path holds the name and version
// of the installed package they belong to. The version is empty if a path
// doesn't.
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
	if version == "" {
		return nil
	}
	return []Package{{Ecosystem: ex.ecosystem, Name: ex.ecosystem.normalize(name), Version: version}}
}

// fileAPI describes a walked file to an extractor's FileRequired.
type fileAPI struct {
	path string
	d    fs.DirEntry
}

func (a fileAPI) Path() string { return a.path }

func (a fileAPI) Stat() (fs.FileInfo, error) { return a.d.Info() }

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

// extract runs ex on the file at path. Packages without a name are dropped.
// Those SCALIBR marks as local, such as workspace packages and dependencies
// installed from a tarball path, are kept: the marking can't tell the user's
// own code from a vendored package.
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
	// Every extractor in use reads to the end of the file when it succeeds,
	// except package-lock.json's, which reads nothing when an
	// npm-shrinkwrap.json beside it takes precedence. One that read part of
	// the file and stopped has missed whatever came after.
	if err == nil && r.n > 0 && !r.eof {
		err = fmt.Errorf("%s: %w", ex.Name(), ErrUnparsable)
	}
	pkgs := make([]Package, 0, len(found))
	for _, p := range found {
		if p.Name == "" {
			continue
		}
		pkgs = append(pkgs, Package{Ecosystem: ex.ecosystem, Name: ex.ecosystem.normalize(p.Name), Version: p.Version})
	}
	return pkgs, err
}

// runExtract calls ex.Extract, turning a panic into ErrExtractorPanic and any
// error but ErrIncomplete into ErrUnparsable. Either comes with whatever
// packages the extractor returned. The extractor's own error is dropped
// because it can quote the file.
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

// errReader records how an extractor read its file: the first error other
// than io.EOF, which extractors wrap in messages of their own or ignore, how
// many bytes it read, and whether it reached the end.
type errReader struct {
	r   io.Reader
	err error
	n   int64
	eof bool
}

func (e *errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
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
// file it opens beside the one it was given goes through safeio too. The
// package-lock.json extractor opens npm-shrinkwrap.json to check whether it
// exists and never closes it, so scanFS closes everything it opened once the
// extraction ends. Listing directories and statting by name aren't needed by
// any extractor in use, so they report errors.ErrUnsupported, as SCALIBR's
// filesystem interface allows.
type scanFS struct {
	ctx     context.Context
	root    *safeio.Root
	maxSize int64
	opened  []*safeio.File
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
	return f, nil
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
