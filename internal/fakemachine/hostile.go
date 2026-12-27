// syscall.Mkfifo doesn't exist on Windows, solaris, illumos or aix.
//go:build unix && !solaris && !illumos && !aix

package fakemachine

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Hostile holds the paths, relative to the directory given to AddHostile and
// with forward slashes, of the entries a scan is expected to report as errors.
type Hostile struct {
	// Link is a symlink to a file outside the directory.
	Link string
	// Oversized is a sparse file of the size given to AddHostile.
	Oversized string
	// Unreadable is a directory that no one but root may list. Tests that
	// expect it to fail must skip that check when running as root.
	Unreadable string
}

// AddHostile adds to dir, each under the file name it imitates, the entries a
// scan must survive without leaving dir, stalling or exhausting memory:
//
//   - escape-dir: a symlink to a directory outside dir that holds name with
//     content, which a scan must not reach.
//   - escape-file/name: a symlink to that file outside dir.
//   - fifo/name: a FIFO, which blocks a plain open until a writer appears.
//   - oversized/name: a sparse file of size bytes, which costs no disk.
//   - unreadable/name: content inside a directory with no permissions.
//
// Everything is removed when the test ends.
func AddHostile(tb testing.TB, dir, name string, content []byte, size int64) Hostile {
	tb.Helper()
	outside := tb.TempDir()
	WriteFiles(tb, outside, map[string]string{name: string(content)})
	symlink(tb, outside, filepath.Join(dir, "escape-dir"))
	symlink(tb, filepath.Join(outside, name), filepath.Join(dir, "escape-file", name))

	mkdir(tb, filepath.Join(dir, "fifo"))
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo", name), 0o600); err != nil {
		tb.Fatal(err)
	}

	WriteFiles(tb, dir, map[string]string{"oversized/" + name: ""})
	if err := os.Truncate(filepath.Join(dir, "oversized", name), size); err != nil {
		tb.Fatal(err)
	}

	WriteFiles(tb, dir, map[string]string{"unreadable/" + name: string(content)})
	unreadable := filepath.Join(dir, "unreadable")
	if err := os.Chmod(unreadable, 0); err != nil {
		tb.Fatal(err)
	}
	// Restore access first, or the test's temporary directory can't be
	// removed. Cleanups run in reverse order, so this runs before
	// TempDir's own cleanup.
	tb.Cleanup(func() { _ = os.Chmod(unreadable, 0o700) }) //nolint:gosec // restores a test directory so TempDir can remove it

	return Hostile{Link: "escape-file/" + name, Oversized: "oversized/" + name, Unreadable: "unreadable"}
}

func symlink(tb testing.TB, target, link string) {
	tb.Helper()
	mkdir(tb, filepath.Dir(link))
	if err := os.Symlink(target, link); err != nil {
		tb.Fatal(err)
	}
}
