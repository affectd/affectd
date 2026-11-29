//go:build unix

package safeio

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

// A FIFO in a scanned directory would block a plain open until a writer
// appears, stalling the scan forever.
func TestSafeIOFIFO(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := openRoot(t, dir)

	done := make(chan error, 1)
	go func() {
		_, err := r.ReadFile(t.Context(), "fifo", 1<<20)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Errorf("ReadFile(fifo) error = %v, want ErrNotRegular", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ReadFile(fifo) blocked")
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

	var inside int
	for range 2000 {
		got, err := r.ReadFile(t.Context(), "link", 1<<20)
		if err != nil {
			continue
		}
		if string(got) != "inside" {
			t.Fatalf("ReadFile(link) during swaps = %q, want %q or a refusal", got, "inside")
		}
		inside++
	}
	if inside == 0 {
		t.Error("no read reached the inside target, so the swap test proved nothing")
	}
}
