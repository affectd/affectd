package safeio

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

// secret is the content of a file outside every test root. A read that
// returns it has escaped.
const secret = "FAKE-outside-secret-0000"

func writeFile(t testing.TB, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// symlink creates link pointing at target, written with forward slashes.
func symlink(t testing.TB, target, link string) {
	t.Helper()
	if err := os.Symlink(filepath.FromSlash(target), link); err != nil {
		t.Fatal(err)
	}
}

func openRoot(t testing.TB, dir string) *Root {
	t.Helper()
	r, err := OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	})
	return r
}

func openFile(ctx context.Context, t *testing.T, r *Root, name string, limit int64) *File {
	t.Helper()
	f, err := r.Open(ctx, name, limit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	})
	return f
}

func TestSafeIOLimits(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "empty"), "")
	writeFile(t, filepath.Join(dir, "ten"), "0123456789")
	if err := os.Mkdir(filepath.Join(dir, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := openRoot(t, dir)

	tests := []struct {
		name    string
		file    string
		limit   int64
		want    string
		wantErr error
	}{
		{name: "under the limit", file: "ten", limit: 11, want: "0123456789"},
		{name: "exactly the limit", file: "ten", limit: 10, want: "0123456789"},
		{name: "largest limit", file: "ten", limit: MaxReadFileLimit, want: "0123456789"},
		{name: "one byte over", file: "ten", limit: 9, wantErr: ErrTooLarge},
		{name: "zero limit", file: "ten", limit: 0, wantErr: ErrTooLarge},
		{name: "empty file with zero limit", file: "empty", limit: 0, want: ""},
		{name: "directory", file: "dir", limit: 1 << 20, wantErr: ErrNotRegular},
		{name: "root itself", file: ".", limit: 1 << 20, wantErr: ErrNotRegular},
		{name: "missing", file: "missing", limit: 10, wantErr: fs.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := r.ReadFile(t.Context(), tt.file, tt.limit)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("ReadFile(%q, %d) error = %v, want %v", tt.file, tt.limit, err, tt.wantErr)
			}
			if err != nil && got != nil {
				t.Errorf("ReadFile(%q, %d) returned %q with an error, want no data", tt.file, tt.limit, got)
			}
			if err == nil && string(got) != tt.want {
				t.Errorf("ReadFile(%q, %d) = %q, want %q", tt.file, tt.limit, got, tt.want)
			}
		})
	}

	for _, sub := range []struct {
		name string
		test func(t *testing.T, r *Root, dir string)
	}{
		{"reported size refused before reading", testSizeRefusedAtOpen},
		{"file grows after open", testFileGrows},
		{"file shrinks after open", testFileShrinks},
		{"buffer stays within the limit", testReadAllCapacity},
		{"no data when the limit is crossed mid-read", testReadAllPastLimit},
		{"close error quotes the name", testCloseError},
		{"streaming read in small chunks", testStreaming},
		{"stream with the largest limit", testStreamLargestLimit},
		{"invalid limits", testInvalidLimits},
		{"cancelled before open", testCancelledBeforeOpen},
		{"cancelled while reading", testCancelledWhileReading},
		{"error quotes the name", testErrorQuotesName},
	} {
		t.Run(sub.name, func(t *testing.T) { sub.test(t, r, dir) })
	}
}

func testSizeRefusedAtOpen(t *testing.T, r *Root, dir string) {
	// Open reads nothing, so refusing an oversized file there proves the
	// size check runs before any byte is read. 2 MiB stays cheap on file
	// systems without sparse files.
	huge := filepath.Join(dir, "huge")
	writeFile(t, huge, "")
	if err := os.Truncate(huge, 2<<20); err != nil {
		t.Fatal(err)
	}
	f, err := r.Open(t.Context(), "huge", 1<<20)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Open(huge) error = %v, want ErrTooLarge", err)
	}
	if f != nil {
		t.Errorf("Open(huge) returned a file with an error")
	}
}

func testFileGrows(t *testing.T, r *Root, dir string) {
	path := filepath.Join(dir, "growing")
	writeFile(t, path, "12345")
	f := openFile(t.Context(), t, r, "growing", 8)
	// The size check at open passed; the attacker now appends.
	writeFile(t, path, "1234567890abcdef")
	got, err := io.ReadAll(iotest.OneByteReader(f))
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("reading a file that grew past the limit: error = %v, want ErrTooLarge", err)
	}
	if string(got) != "12345678" {
		t.Errorf("read %q before the limit, want exactly the first 8 bytes %q", got, "12345678")
	}
	// The error is sticky: further reads return no more data.
	if n, err := f.Read(make([]byte, 16)); n != 0 || !errors.Is(err, ErrTooLarge) {
		t.Errorf("Read after the limit = %d, %v; want 0, ErrTooLarge", n, err)
	}
}

// A file that grows after open defeats the preallocation, so the buffer must
// grow without ever holding more than the limit allows. A power of two is the
// limit that doubling lands on exactly.
func testReadAllCapacity(t *testing.T, r *Root, dir string) {
	const limit = 4096
	path := filepath.Join(dir, "grows-to-limit")
	writeFile(t, path, "")
	f := openFile(t.Context(), t, r, "grows-to-limit", limit)
	want := strings.Repeat("x", limit)
	writeFile(t, path, want)
	got, err := readAll(f, limit)
	if err != nil || string(got) != want {
		t.Fatalf("readAll of a file grown to exactly the limit = %d bytes, %v; want %d bytes, nil", len(got), err, limit)
	}
	// The file was empty at open, so no byte of the buffer is spare: the
	// check for a byte past the limit must not reallocate the whole buffer.
	if cap(got) > limit {
		t.Errorf("readAll allocated capacity %d for a %d-byte limit, want at most %d", cap(got), limit, limit)
	}
}

// A file that crosses the limit mid-read must yield no data, not the bytes
// read before the limit. Its size at open decides where the limit is crossed:
// below the limit, in the check for one byte past a full buffer; at the
// limit, in a read into the spare byte that size left.
func testReadAllPastLimit(t *testing.T, r *Root, dir string) {
	const limit = 100
	for _, size := range []int{0, limit} {
		name := fmt.Sprintf("grows-past-limit-from-%d", size)
		path := filepath.Join(dir, name)
		writeFile(t, path, strings.Repeat("x", size))
		f := openFile(t.Context(), t, r, name, limit)
		writeFile(t, path, strings.Repeat("x", 2*limit))
		got, err := readAll(f, limit)
		if got != nil || !errors.Is(err, ErrTooLarge) {
			t.Errorf("readAll of a %d-byte file grown past the limit = %d bytes, %v; want no data and ErrTooLarge", size, len(got), err)
		}
	}
}

// Close's error must not carry the root path or the raw, attacker-written
// name that an *fs.PathError holds.
func testCloseError(t *testing.T, r *Root, dir string) {
	f, err := r.Open(t.Context(), "ten", 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	err = f.Close()
	if err == nil {
		t.Fatal("second Close succeeded, want an error")
	}
	if msg := err.Error(); !strings.HasPrefix(msg, `safeio: close "ten": `) || strings.Contains(msg, dir) {
		t.Errorf("second Close error = %q, want it to name the file as %q and leave out the root path", msg, "ten")
	}
	if !errors.Is(err, os.ErrClosed) {
		t.Errorf("second Close error = %v, want os.ErrClosed", err)
	}
}

func testFileShrinks(t *testing.T, r *Root, dir string) {
	path := filepath.Join(dir, "shrinking")
	writeFile(t, path, "1234567890")
	f := openFile(t.Context(), t, r, "shrinking", 10)
	writeFile(t, path, "123")
	got, err := io.ReadAll(f)
	if err != nil || string(got) != "123" {
		t.Errorf("reading a file that shrank = %q, %v; want %q, nil", got, err, "123")
	}
}

func testStreaming(t *testing.T, r *Root, _ string) {
	f := openFile(t.Context(), t, r, "ten", 10)
	if err := iotest.TestReader(f, []byte("0123456789")); err != nil {
		t.Error(err)
	}
}

// Open streams, so unlike ReadFile it accepts any non-negative limit.
func testStreamLargestLimit(t *testing.T, r *Root, _ string) {
	f := openFile(t.Context(), t, r, "ten", math.MaxInt64)
	got, err := io.ReadAll(f)
	if err != nil || string(got) != "0123456789" {
		t.Errorf("reading with limit MaxInt64 = %q, %v; want %q, nil", got, err, "0123456789")
	}
}

func testInvalidLimits(t *testing.T, r *Root, _ string) {
	for _, limit := range []int64{-1, math.MinInt64, MaxReadFileLimit + 1, math.MaxInt64} {
		got, err := r.ReadFile(t.Context(), "ten", limit)
		if err == nil || got != nil {
			t.Errorf("ReadFile with limit %d = %q, %v; want no data and an error", limit, got, err)
		}
		if errors.Is(err, ErrTooLarge) {
			t.Errorf("ReadFile with limit %d: error = %v, want an invalid-limit error, not ErrTooLarge", limit, err)
		}
	}
	if _, err := r.Open(t.Context(), "ten", -1); err == nil {
		t.Error("Open with limit -1 succeeded, want an error")
	}
}

func testCancelledBeforeOpen(t *testing.T, r *Root, _ string) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := r.ReadFile(ctx, "ten", 10); !errors.Is(err, context.Canceled) {
		t.Errorf("ReadFile with a cancelled context: error = %v, want context.Canceled", err)
	}
}

func testCancelledWhileReading(t *testing.T, r *Root, _ string) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f := openFile(ctx, t, r, "ten", 10)
	if _, err := f.Read(make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	cancel()
	if n, err := f.Read(make([]byte, 2)); n != 0 || !errors.Is(err, context.Canceled) {
		t.Errorf("Read after cancel = %d, %v; want 0, context.Canceled", n, err)
	}
}

func testErrorQuotesName(t *testing.T, r *Root, _ string) {
	// A name that would recolour the terminal or forge a log line if printed raw.
	name := "missing\x1b[31m\nlevel=ERROR"
	// The open fails either way: no such file on Unix, an invalid name on
	// Windows. What matters is how the error shows the name.
	_, err := r.ReadFile(t.Context(), name, 10)
	if err == nil {
		t.Fatalf("ReadFile(%q) succeeded, want an error", name)
	}
	msg := err.Error()
	if strings.ContainsAny(msg, "\x1b\n") {
		t.Errorf("error message carries raw control characters: %q", msg)
	}
	if !strings.Contains(msg, strconv.Quote(name)) {
		t.Errorf("error message = %q, want it to name the file as %s", msg, strconv.Quote(name))
	}
}

func TestSafeIOSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	writeFile(t, filepath.Join(outside, "secret.txt"), secret)
	dir := filepath.Join(base, "root")
	writeFile(t, filepath.Join(dir, "inside.txt"), "inside")
	writeFile(t, filepath.Join(dir, "sub", "nested.txt"), "nested")

	// Links that stay inside the root.
	symlink(t, "inside.txt", filepath.Join(dir, "link-inside"))
	symlink(t, "sub", filepath.Join(dir, "link-sub"))
	symlink(t, "../inside.txt", filepath.Join(dir, "sub", "up"))
	symlink(t, "link-inside", filepath.Join(dir, "chain-inside"))
	// Links that leave it.
	symlink(t, "../outside/secret.txt", filepath.Join(dir, "rel-outside"))
	symlink(t, filepath.Join(outside, "secret.txt"), filepath.Join(dir, "abs-outside"))
	symlink(t, "../outside", filepath.Join(dir, "dir-outside"))
	symlink(t, "..", filepath.Join(dir, "parent"))
	symlink(t, "../../outside/secret.txt", filepath.Join(dir, "sub", "up-outside"))
	symlink(t, "rel-outside", filepath.Join(dir, "chain-outside"))
	symlink(t, "sub/../../outside/secret.txt", filepath.Join(dir, "dotdot-through-sub"))
	// An absolute link is refused even when its target is inside: the scan
	// reaches that target by walking the root.
	symlink(t, filepath.Join(dir, "inside.txt"), filepath.Join(dir, "abs-inside"))
	// A loop must fail rather than hang.
	symlink(t, "loop-b", filepath.Join(dir, "loop-a"))
	symlink(t, "loop-a", filepath.Join(dir, "loop-b"))

	// Control: the outside file is readable through a root that contains it,
	// so every refusal below comes from the root boundary.
	if got, err := openRoot(t, base).ReadFile(t.Context(), filepath.Join("outside", "secret.txt"), 1<<20); err != nil || string(got) != secret {
		t.Fatalf("control read of the outside file = %q, %v; want %q, nil", got, err, secret)
	}
	r := openRoot(t, dir)

	tests := []struct {
		name string
		want string // empty: the read must be refused
	}{
		{name: "inside.txt", want: "inside"},
		{name: "link-inside", want: "inside"},
		{name: "chain-inside", want: "inside"},
		{name: "link-sub/nested.txt", want: "nested"},
		{name: "sub/up", want: "inside"},
		{name: "sub/../inside.txt", want: "inside"},
		{name: "rel-outside"},
		{name: "abs-outside"},
		{name: "dir-outside/secret.txt"},
		{name: "parent/outside/secret.txt"},
		{name: "sub/up-outside"},
		{name: "chain-outside"},
		{name: "dotdot-through-sub"},
		{name: "abs-inside"},
		{name: "../outside/secret.txt"},
		{name: "sub/../../outside/secret.txt"},
		{name: filepath.ToSlash(filepath.Join(outside, "secret.txt"))},
		{name: "loop-a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := r.ReadFile(t.Context(), filepath.FromSlash(tt.name), 1<<20)
			if tt.want == "" {
				assertRefused(t, tt.name, got, err)
				return
			}
			if err != nil || string(got) != tt.want {
				t.Fatalf("ReadFile(%q) = %q, %v; want %q, nil", tt.name, got, err, tt.want)
			}
		})
	}
}

func assertRefused(t *testing.T, name string, got []byte, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("ReadFile(%q) = %q, nil; want the read refused", name, got)
	}
	if got != nil {
		t.Errorf("ReadFile(%q) returned %q with an error, want no data", name, got)
	}
	// Every target exists and is a small regular file, so these errors would
	// mean the test proves nothing about escapes.
	for _, wrong := range []error{fs.ErrNotExist, ErrNotRegular, ErrTooLarge} {
		if errors.Is(err, wrong) {
			t.Errorf("ReadFile(%q) error = %v, want a refusal at the root boundary", name, err)
		}
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("ReadFile(%q) error leaks the outside file's content: %v", name, err)
	}
}

// FuzzSafeIORead checks, for any name, content and limit, that a read
// returns only the content of the one regular file inside the root, never
// more than the limit, and never the file outside the root.
func FuzzSafeIORead(f *testing.F) {
	base := f.TempDir()
	writeFile(f, filepath.Join(base, "outside", "secret.txt"), secret)
	dir := filepath.Join(base, "root")
	inside := filepath.Join(dir, "inside.txt")
	writeFile(f, inside, "")
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		f.Fatal(err)
	}
	symlink(f, "inside.txt", filepath.Join(dir, "in"))
	symlink(f, "../inside.txt", filepath.Join(dir, "sub", "up"))
	symlink(f, "../outside/secret.txt", filepath.Join(dir, "out"))
	symlink(f, "..", filepath.Join(dir, "parent"))
	r := openRoot(f, dir)

	for _, seed := range []struct {
		name    string
		content string
		limit   int64
	}{
		{"inside.txt", "hello", 5},
		{"inside.txt", "hello", 4},
		{"in", "hello", 100},
		{"sub/up", "", 0},
		{"sub/../in", "x", 1},
		{"out", "hello", 100},
		{"parent/outside/secret.txt", "hello", 100},
		{"../outside/secret.txt", "hello", 100},
		{"/etc/passwd", "hello", 100},
		{"inside.txt\x00", "hello", 100},
		{".", "hello", 100},
		{"", "hello", 100},
		{"inside.txt", "hello", -1},
		{"inside.txt", "hello", MaxReadFileLimit},
		{"inside.txt", "hello", MaxReadFileLimit + 1},
		{"inside.txt", "hello", math.MaxInt64},
	} {
		f.Add(seed.name, []byte(seed.content), seed.limit)
	}

	f.Fuzz(func(t *testing.T, name string, content []byte, limit int64) {
		if err := os.WriteFile(inside, content, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := r.ReadFile(t.Context(), name, limit)
		checkFuzzRead(t, name, content, limit, got, err)
	})
}

// fuzzReachesInside lists the fuzz names known to resolve to inside.txt.
var fuzzReachesInside = map[string]bool{"inside.txt": true, "in": true, "sub/up": true, "./inside.txt": true, "sub/../in": true}

func checkFuzzRead(t *testing.T, name string, content []byte, limit int64, got []byte, err error) {
	t.Helper()
	known := fuzzReachesInside[name]
	valid := limit >= 0 && limit <= MaxReadFileLimit
	switch {
	case err != nil && got != nil:
		t.Fatalf("ReadFile(%q, %d) returned %d bytes with error %v", name, limit, len(got), err)
	case err != nil && known && valid && limit >= int64(len(content)):
		t.Fatalf("ReadFile(%q, %d) of %d bytes: unexpected error %v", name, limit, len(content), err)
	case err != nil && known && valid && !errors.Is(err, ErrTooLarge):
		t.Fatalf("ReadFile(%q, %d) of %d bytes: error = %v, want ErrTooLarge", name, limit, len(content), err)
	case err != nil:
		return
	case !valid:
		t.Fatalf("ReadFile(%q, %d) succeeded with an invalid limit", name, limit)
	case int64(len(got)) > limit:
		t.Fatalf("ReadFile(%q, %d) returned %d bytes, more than the limit", name, limit, len(got))
	case !bytes.Equal(got, content):
		// inside.txt is the only regular file in the root, so any successful
		// read must return its content.
		t.Fatalf("ReadFile(%q, %d) = %q, want the content of inside.txt %q", name, limit, got, content)
	}
}

// BenchmarkSafeIOReadFile measures the two kinds of read a scan does: a large
// lockfile at the root, where copying dominates, and a small manifest deep in
// node_modules, where resolving each directory through the root dominates.
func BenchmarkSafeIOReadFile(b *testing.B) {
	deep := filepath.Join("node_modules", "a", "node_modules", "b", "node_modules", "c", "node_modules", "d", "package.json")
	for _, bc := range []struct {
		name string
		path string
		size int
	}{
		{"lockfile-1MiB", "package-lock.json", 1 << 20},
		{"manifest-8-deep", deep, 600},
	} {
		b.Run(bc.name, func(b *testing.B) {
			dir := b.TempDir()
			writeFile(b, filepath.Join(dir, bc.path), strings.Repeat("x", bc.size))
			r := openRoot(b, dir)
			ctx := b.Context()
			b.SetBytes(int64(bc.size))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := r.ReadFile(ctx, bc.path, 64<<20); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
