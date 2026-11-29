package safeio

import (
	"errors"
	"strings"
	"testing"
)

// Procfs files report size 0 at open yet yield content, so they reach the
// paths that a file honest about its size never does: the size check passes,
// the buffer must grow past its preallocation, and the limit is crossed
// mid-read.
func TestSafeIOUnderreportedSize(t *testing.T) {
	r := openRoot(t, "/proc/self")

	got, err := r.ReadFile(t.Context(), "status", 10)
	if !errors.Is(err, ErrTooLarge) || got != nil {
		t.Fatalf("ReadFile(status, 10) = %d bytes, %v; want no data and ErrTooLarge", len(got), err)
	}

	got, err = r.ReadFile(t.Context(), "status", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(got), "Name:") {
		t.Errorf("ReadFile(status) = %.40q..., want the process status starting with %q", got, "Name:")
	}
}
