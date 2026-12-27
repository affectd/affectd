// Package safeio reads files on the user's machine so that a crafted file
// can't exhaust memory, hang the scan, or lead it outside its scan roots.
// Everything that reads scanned files goes through it; the linter forbids
// opening files directly elsewhere.
//
// Paths are resolved by [os.Root], one component at a time relative to an
// open directory handle, so a symlink swapped in between a check and the open
// can't redirect a read. Symlinks are followed only while they stay inside
// the root. Absolute symlinks are refused even when their target is inside
// the root; the scan reaches that target by walking the root itself.
//
// What it doesn't stop, so callers must not rely on it for these:
//
//   - A hard link inside the root to a file the user owns elsewhere, such as
//     a private key, reads as an ordinary file in the root. Hard links are
//     common in package stores, so they can't simply be refused.
//   - Bind mounts and other mount points inside the root are crossed.
//   - A device node inside the root is opened before it is refused, so a
//     scan root must never contain /dev.
//   - [Root.WalkDir] reads each directory's listing whole, so a directory
//     with millions of entries costs memory in proportion. It can't read a
//     directory whose name isn't valid UTF-8, and reports an error for it.
//   - Cancellation is checked between system calls, so it can't interrupt an
//     open or read that blocks: on an NFS, SMB or FUSE mount, or on a cloud
//     file, such as one in iCloud Drive, that isn't downloaded yet. Reading
//     such a file also starts its download.
//
// File contents are attacker-written: never put them in errors, logs or AI
// prompts.
package safeio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

var (
	// ErrTooLarge means a file holds more bytes than the caller's limit.
	ErrTooLarge = errors.New("file exceeds the size limit")
	// ErrNotRegular means the name refers to a directory, FIFO, device or
	// other file that isn't a regular file.
	ErrNotRegular = errors.New("not a regular file")
	// ErrLinkTarget means a symlink can't be resolved inside the root by its
	// text alone.
	ErrLinkTarget = errors.New("symlink target can't be resolved inside the root")
)

// MaxReadFileLimit is the largest limit [Root.ReadFile] accepts. ReadFile
// allocates up to its limit, sized by what the file claims before any byte
// is read, and a sparse file can claim any size for free. Read larger files
// with [Root.Open], which streams them.
const MaxReadFileLimit = 1 << 30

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

// Name returns the directory as it was given to [OpenRoot].
func (r *Root) Name() string {
	return r.root.Name()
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
		// Some files, such as sockets, can't be opened at all, so
		// checkOpened never sees them. Stat resolves the name inside the
		// root as the open did, so it can't turn a refused escape into a
		// different answer.
		if info, serr := r.root.Stat(name); serr == nil && !info.Mode().IsRegular() {
			return nil, pathError("open", name, ErrNotRegular)
		}
		return nil, pathError("open", name, err)
	}
	size, err := checkOpened(f, limit)
	if err != nil {
		_ = f.Close() // read-only, so closing can't lose data
		return nil, pathError("open", name, err)
	}
	return &File{ctx: ctx, f: f, name: name, size: size, remaining: limit}, nil
}

// Lstat describes name, relative to the root, without following it if it is a
// link itself. Links on the way to it are followed as [Root.Open] does.
func (r *Root) Lstat(name string) (fs.FileInfo, error) {
	info, err := r.root.Lstat(name)
	if err != nil {
		return nil, pathError("lstat", name, err)
	}
	return info, nil
}

// ReadDir lists the folder name, relative to the root, sorted by name. It
// follows links as [Root.Open] does.
func (r *Root) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := fs.ReadDir(r.root.FS(), name)
	if err != nil {
		return nil, pathError("readdir", name, err)
	}
	return entries, nil
}

// IsSymlink reports whether name, relative to the root, is itself a symlink or a
// Windows junction, which Go calls irregular.
// [Root.Open] follows one that stays inside the root, and [Root.WalkDir]
// doesn't.
func (r *Root) IsSymlink(name string) (bool, error) {
	info, err := r.root.Lstat(name)
	if err != nil {
		return false, pathError("lstat", name, err)
	}
	return IsLink(info.Mode()), nil
}

// IsLink reports whether a file or directory entry with this mode is a link. Go
// calls a Windows junction irregular, not a symlink.
func IsLink(mode fs.FileMode) bool {
	return mode&(fs.ModeSymlink|fs.ModeIrregular) != 0
}

// LinkTarget returns where the symlink name leads, relative to the root. The
// target may not exist, and may be another link. LinkTarget returns
// [ErrLinkTarget] for a target outside the root, an absolute one, the link
// itself, and one that goes through another link, which can lead elsewhere.
func (r *Root) LinkTarget(name string) (string, error) {
	target, err := r.root.Readlink(name)
	if err != nil {
		return "", pathError("readlink", name, err)
	}
	absolute := filepath.VolumeName(target) != "" || strings.HasPrefix(filepath.ToSlash(target), "/")
	target = strings.TrimSuffix(filepath.ToSlash(target), "/")
	resolved := path.Join(path.Dir(name), target)
	if absolute || path.Clean(target) != target || !fs.ValidPath(resolved) || resolved == name {
		return "", pathError("readlink", name, ErrLinkTarget)
	}
	// Checking each folder on the way never follows a link. On Windows, os.Root
	// panics on some that lead to a folder they are in.
	for i, c := range resolved {
		if c != '/' {
			continue
		}
		link, err := r.IsSymlink(resolved[:i])
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return "", pathError("readlink", name, err)
		}
		if link {
			return "", pathError("readlink", name, ErrLinkTarget)
		}
	}
	return resolved, nil
}

// WalkDir walks the tree under the root in lexical order, calling fn for the
// root itself (as ".") and for every file and directory below it, as
// [fs.WalkDir] does. Paths passed to fn are slash-separated and relative to
// the root.
//
// Symlinks are reported to fn but never followed, so a link out of the root
// can't lead the walk outside it and a link to an ancestor can't loop it. A
// directory that can't be read is passed to fn with an error that quotes its
// name; if fn returns nil, the walk skips that directory and continues. The
// walk stops with ctx's error once ctx is done, and with fn's error if fn
// returns one other than [fs.SkipDir] or [fs.SkipAll].
//
// fn's [fs.DirEntry] describes the entry as it was listed. Open files through
// [Root.Open], which checks the file it actually opens.
func (r *Root) WalkDir(ctx context.Context, fn fs.WalkDirFunc) error {
	err := fs.WalkDir(r.root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if cerr := ctx.Err(); cerr != nil {
			return pathError("walk", name, cerr)
		}
		if err != nil {
			err = pathError("walk", name, err)
		}
		return fn(name, d, err)
	})
	// A cancellation during the last callback leaves no later callback to
	// notice it.
	if err == nil {
		if cerr := ctx.Err(); cerr != nil {
			err = pathError("walk", ".", cerr)
		}
	}
	return err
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
// limit must be between 0 and [MaxReadFileLimit]; it bounds the memory
// ReadFile allocates.
func (r *Root) ReadFile(ctx context.Context, name string, limit int64) ([]byte, error) {
	if limit > MaxReadFileLimit {
		return nil, fmt.Errorf("safeio: read %q: limit %d exceeds MaxReadFileLimit", name, limit)
	}
	f, err := r.Open(ctx, name, limit)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only, so closing can't lose data
	return readAll(f, limit)
}

// readAll reads f to EOF with a buffer that never holds more than limit+1
// bytes, and more than limit only when the size at open leaves a spare byte
// for the read that sees EOF. A growing buffer that doubles, as
// bytes.Buffer's does, would overshoot the limit when the file grows after it
// was opened.
func readAll(f *File, limit int64) ([]byte, error) {
	// Open checked that size is at most limit, and ReadFile that limit is at
	// most MaxReadFileLimit, so these sizes fit in an int on every platform.
	// A file that doesn't change while it is read costs one allocation.
	buf := make([]byte, 0, f.size+1)
	for {
		if len(buf) == cap(buf) && int64(len(buf)) == limit {
			// Full at the limit: one more byte means the file is too large.
			// Probing for it separately avoids copying the whole buffer into
			// one a byte larger.
			var probe [1]byte
			_, err := f.Read(probe[:])
			if err == io.EOF { //nolint:errorlint // File.Read returns io.EOF itself, never wrapped
				return buf, nil
			}
			if err != nil {
				return nil, err // ErrTooLarge, or a read error that names the file
			}
			continue
		}
		if len(buf) == cap(buf) {
			grown := make([]byte, len(buf), min(max(2*int64(cap(buf)), minGrow), limit))
			copy(grown, buf)
			buf = grown
		}
		n, err := f.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF { //nolint:errorlint // File.Read returns io.EOF itself, never wrapped
			return buf, nil
		}
		if err != nil {
			return nil, err // File.Read already names the file
		}
	}
}

// minGrow is the smallest step readAll grows its buffer by, so a file that
// under-reports its size isn't read a few bytes at a time.
const minGrow = 512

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

// Stat describes the open file. It reports the file that is being read, even
// if its name has since been replaced.
func (f *File) Stat() (fs.FileInfo, error) {
	info, err := f.f.Stat()
	if err != nil {
		return nil, pathError("stat", f.name, err)
	}
	return info, nil
}

// Close closes the file.
func (f *File) Close() error {
	if err := f.f.Close(); err != nil {
		return pathError("close", f.name, err)
	}
	return nil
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
