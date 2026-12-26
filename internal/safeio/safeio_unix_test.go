// syscall.Mkfifo doesn't exist on solaris, illumos or aix.
//go:build unix && !solaris && !illumos && !aix

package safeio

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// Scanned trees hold sockets, such as .git/fsmonitor--daemon.ipc. Opening one
// fails before the opened handle can be checked, and the caller must still
// see ErrNotRegular rather than a scan failure.
func TestSafeIOSocket(t *testing.T) {
	// A socket path must fit in about 100 bytes, which a test's own temporary
	// directory can exceed on macOS.
	dir, err := os.MkdirTemp("", "safeio")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	l, err := new(net.ListenConfig).Listen(t.Context(), "unix", filepath.Join(dir, "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })

	r := openRoot(t, dir)
	if _, err := r.ReadFile(t.Context(), "package.json", 1<<20); !errors.Is(err, ErrNotRegular) {
		t.Errorf("ReadFile(socket) error = %v, want ErrNotRegular", err)
	}
}

// A FIFO in a scanned directory would block a plain open until a writer
// appears, stalling the scan; if the fix regresses, this test hangs until go
// test's own timeout fails it.
func TestSafeIOFIFO(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := openRoot(t, dir)
	if _, err := r.ReadFile(t.Context(), "fifo", 1<<20); !errors.Is(err, ErrNotRegular) {
		t.Errorf("ReadFile(fifo) error = %v, want ErrNotRegular", err)
	}
}

// A symlink swapped between inside and outside targets while reads run must
// never yield the outside file: checking a path and then opening it would.
func TestSafeIOSymlinkSwap(t *testing.T) {
	base := t.TempDir()
	writeFile(t, filepath.Join(base, "outside", "secret.txt"), secret)
	dir := filepath.Join(base, "root")
	writeFile(t, filepath.Join(dir, "inside.txt"), "inside")
	link := filepath.Join(dir, "link")
	symlink(t, "inside.txt", link)
	r := openRoot(t, dir)

	// Before any swap, the link must resolve, or the refusals below prove
	// nothing. Checking it during the swaps instead would depend on
	// scheduling.
	if got, err := r.ReadFile(t.Context(), "link", 1<<20); err != nil || string(got) != "inside" {
		t.Fatalf("ReadFile(link) before swaps = %q, %v; want %q, nil", got, err, "inside")
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	defer wg.Wait()
	defer close(stop)
	wg.Go(func() {
		targets := []string{"../outside/secret.txt", "inside.txt"}
		tmp := filepath.Join(dir, "link.tmp")
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			// Rename replaces the link atomically, so it always exists.
			if err := os.Symlink(targets[i%2], tmp); err != nil {
				t.Error(err)
				return
			}
			if err := os.Rename(tmp, link); err != nil {
				t.Error(err)
				return
			}
		}
	})

	for range 2000 {
		got, err := r.ReadFile(t.Context(), "link", 1<<20)
		if err == nil && string(got) != "inside" {
			t.Fatalf("ReadFile(link) during swaps = %q, want %q or a refusal", got, "inside")
		}
	}
}

// A directory that can't be read is reported to the callback rather than
// ending the walk, and the error quotes its attacker-written name. Removing
// the directory once the walk has reached it makes the read fail even when
// the tests run as root, which permissions alone wouldn't.
func TestSafeIOWalkDirErrorQuotesName(t *testing.T) {
	dir := t.TempDir()
	name := "gone\x1b[31m\nlevel=ERROR"
	writeFile(t, filepath.Join(dir, name, "a.txt"), "a")
	writeFile(t, filepath.Join(dir, "z.txt"), "z")

	var failed, after bool
	err := openRoot(t, dir).WalkDir(t.Context(), func(path string, _ fs.DirEntry, err error) error {
		switch {
		case err != nil:
			failed = true
			msg := err.Error()
			if strings.ContainsAny(msg, "\x1b\n") || !strings.Contains(msg, strconv.Quote(name)) {
				t.Errorf("error = %q, want it to name the directory as %s", msg, strconv.Quote(name))
			}
		case path == name:
			if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		case path == "z.txt":
			after = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir error = %v, want the walk to continue past the failure", err)
	}
	if !failed || !after {
		t.Errorf("failure reported = %v, walk continued = %v; want both", failed, after)
	}
}
