// Package safeio reads files on the user's machine so that a crafted file
// can't exhaust memory, hang the scan, or lead it outside its scan roots.
// Everything that reads scanned files goes through it; the linter forbids
// os.Open and os.ReadFile elsewhere.
//
// Paths are resolved by [os.Root], one component at a time relative to an
// open directory handle, so a symlink swapped in between a check and the open
// can't redirect a read. Symlinks are followed only while they stay inside
// the root. Absolute symlinks are refused even when their target is inside
// the root; the scan reaches that target by walking the root itself.
package safeio

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

var (
	// ErrTooLarge means a file holds more bytes than the caller's limit.
	ErrTooLarge = errors.New("file exceeds the size limit")
	// ErrNotRegular means the name refers to a directory, FIFO, device or
	// other file that isn't a regular file.
	ErrNotRegular = errors.New("not a regular file")
)

// Root is a scan root: a directory that names are resolved within. It is safe
// for concurrent use.
type Root struct {
	root *os.Root
}

// OpenRoot opens dir as a scan root. dir comes from affectd's own
// configuration rather than from scanned content, so symlinks in dir itself
// are followed.
func OpenRoot(dir string) (*Root, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("safeio: %w", err)
	}
	return &Root{root: r}, nil
}

// Close releases the root's directory handle. Files already opened from the
// root stay usable.
func (r *Root) Close() error {
	return r.root.Close()
}

// Open opens the regular file name, relative to the root, for streaming. It
// returns [ErrTooLarge] if the file's size exceeds limit, and the returned
// File's reads fail with ErrTooLarge once more than limit bytes have been
// read, which catches a file that grows after it is opened. Reads fail with
// ctx's error once ctx is done. limit must not be negative.
func (r *Root) Open(ctx context.Context, name string, limit int64) (*File, error) {
	if limit < 0 {
		return nil, fmt.Errorf("safeio: open %q: negative limit %d", name, limit)
	}
	if err := ctx.Err(); err != nil {
		return nil, pathError("open", name, err)
	}
	f, err := r.root.OpenFile(name, openFlags, 0)
	if err != nil {
		return nil, pathError("open", name, err)
	}
	size, err := checkOpened(f, limit)
	if err != nil {
		_ = f.Close() // read-only, so closing can't lose data
		return nil, pathError("open", name, err)
	}
	return &File{ctx: ctx, f: f, name: name, size: size, remaining: limit}, nil
}

// checkOpened returns the size of f, or an error if f isn't a regular file
// or is larger than limit. It inspects the open handle, not the name, so the
// answer describes the file that will actually be read.
func checkOpened(f *os.File, limit int64) (int64, error) {
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() {
		return 0, ErrNotRegular
	}
	if info.Size() > limit {
		return 0, ErrTooLarge
	}
	return info.Size(), nil
}

// ReadFile reads the regular file name, relative to the root, in full. It
// returns [ErrTooLarge] and no data if the file holds more than limit bytes.
// limit must not be negative, and it bounds the memory ReadFile allocates, so
// choose one the scan can afford for each file.
func (r *Root) ReadFile(ctx context.Context, name string, limit int64) ([]byte, error) {
	f, err := r.Open(ctx, name, limit)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only, so closing can't lose data

	// Open checked that size is at most limit. The extra MinRead leaves room
	// for the read that sees EOF, so a file that doesn't change while it is
	// read costs one allocation.
	var buf bytes.Buffer
	buf.Grow(int(f.size) + bytes.MinRead)
	if _, err := buf.ReadFrom(f); err != nil {
		return nil, err // File.Read already names the file
	}
	return buf.Bytes(), nil
}

// File is a regular file opened by [Root.Open]. It is not safe for
// concurrent use.
type File struct {
	// ctx is held so that a long streaming read stops when the scan is
	// cancelled; io.Reader has no other way to receive it.
	ctx       context.Context
	f         *os.File
	name      string
	size      int64 // at open; a preallocation hint, not a bound
	remaining int64 // bytes that may still be read before ErrTooLarge
	err       error // sticky once the limit is exceeded
}

// Read implements [io.Reader]. Once the file yields more bytes than the
// limit, Read returns the bytes up to the limit and then [ErrTooLarge].
func (f *File) Read(p []byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	if err := f.ctx.Err(); err != nil {
		return 0, pathError("read", f.name, err)
	}
	if len(p) == 0 {
		return 0, nil
	}
	// Ask for one byte past the limit, so a file of exactly limit bytes ends
	// with io.EOF and a longer one with ErrTooLarge. Written as len(p)-1 so
	// that remaining+1 can't overflow.
	if int64(len(p))-1 > f.remaining {
		p = p[:f.remaining+1]
	}
	n, err := f.f.Read(p)
	if int64(n) <= f.remaining {
		f.remaining -= int64(n)
		if err != nil && err != io.EOF { //nolint:errorlint // io.Reader returns io.EOF itself, never wrapped
			err = pathError("read", f.name, err)
		}
		return n, err
	}
	n = int(f.remaining) // less than n, so it fits in an int
	f.remaining = 0
	f.err = pathError("read", f.name, ErrTooLarge)
	return n, f.err
}

// Close closes the file.
func (f *File) Close() error {
	return f.f.Close()
}

// pathError describes a failed op on name. name is attacker-written, so it is
// quoted, and an *fs.PathError's own unquoted copy of the name is dropped;
// errors.Is still sees the underlying cause.
func pathError(op, name string, err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return fmt.Errorf("safeio: %s %q: %w", op, name, err)
}
