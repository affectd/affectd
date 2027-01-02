package safeio

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// walked records what WalkDir passed to its callback.
type walked struct {
	path    string
	symlink bool
}

func walkAll(t *testing.T, r *Root) []walked {
	t.Helper()
	var got []walked
	err := r.WalkDir(t.Context(), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Errorf("walk %q: %v", path, err)
			return nil
		}
		got = append(got, walked{path, d.Type()&fs.ModeSymlink != 0})
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir error = %v", err)
	}
	return got
}

// A walk must report symlinks without following them: a link out of the
// root would lead the scan outside it, and a link to an ancestor would loop
// until the scan ran out of memory.
func TestSafeIOWalkDir(t *testing.T) {
	base := t.TempDir()
	writeFile(t, filepath.Join(base, "outside", "secret.txt"), secret)
	dir := filepath.Join(base, "root")
	writeFile(t, filepath.Join(dir, "a.txt"), "a")
	writeFile(t, filepath.Join(dir, "sub", "b.txt"), "b")
	writeFile(t, filepath.Join(dir, "sub", "deeper", "c.txt"), "c")
	symlink(t, "../outside", filepath.Join(dir, "link-outside"))
	symlink(t, ".", filepath.Join(dir, "loop"))
	symlink(t, "a.txt", filepath.Join(dir, "link-file"))

	got := walkAll(t, openRoot(t, dir))
	want := []walked{
		{".", false},
		{"a.txt", false},
		{"link-file", true},
		{"link-outside", true},
		{"loop", true},
		{"sub", false},
		{"sub/b.txt", false},
		{"sub/deeper", false},
		{"sub/deeper/c.txt", false},
	}
	if !slices.Equal(got, want) {
		t.Errorf("WalkDir visited\n%v\nwant\n%v", got, want)
	}
}

func TestSafeIOWalkDirCancelled(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), "a")
	writeFile(t, filepath.Join(dir, "b.txt"), "b")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var calls int
	err := openRoot(t, dir).WalkDir(ctx, func(string, fs.DirEntry, error) error {
		calls++
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("WalkDir error = %v, want context.Canceled", err)
	}
	if calls != 1 {
		t.Errorf("callback ran %d times after cancellation, want it to stop after 1", calls)
	}
}

// A cancellation during the last callback must still be reported: no later
// callback is left to notice it.
func TestSafeIOWalkDirCancelledInLastCallback(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), "a")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	err := openRoot(t, dir).WalkDir(ctx, func(name string, _ fs.DirEntry, _ error) error {
		if name == "a.txt" {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("WalkDir error = %v, want context.Canceled", err)
	}
}

func TestSafeIOWalkDirCallbackError(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), "a")
	stop := errors.New("stop")
	err := openRoot(t, dir).WalkDir(t.Context(), func(string, fs.DirEntry, error) error { return stop })
	if !errors.Is(err, stop) {
		t.Errorf("WalkDir error = %v, want the callback's error", err)
	}
}

func TestSafeIOFileStat(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), "12345")
	f := openFile(t.Context(), t, openRoot(t, dir), "a.txt", 10)
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 5 || !info.Mode().IsRegular() {
		t.Errorf("Stat() = size %d, mode %v; want a regular file of 5 bytes", info.Size(), info.Mode())
	}
}

func TestSafeIOLinkTarget(t *testing.T) {
	outside := t.TempDir()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a", "b", "file"), "")
	symlink(t, "..", filepath.Join(dir, "a", "b", "back"))
	r := openRoot(t, dir)
	for _, tt := range []struct {
		name, target, want string
		wantErr            bool
	}{
		{"a/sibling", "b", "a/b", false},
		{"a/up", "../a/b/", "a/b", false},
		{"a/root", "..", ".", false},
		{"a/missing", "../x/y", "x/y", false},
		{"a/link", "up", "a/up", false},
		{"a/dots", "b/../b", "", true},
		{"a/escape", "../../x", "", true},
		{"a/absolute", filepath.Join(dir, "a"), "", true},
		{"exit", outside, "", true},
		{"a/beyond", "../exit/x", "", true},
		{"a/loop", "loop", "", true},
		// Go's os.Root crashes on Windows when it follows these.
		{"a/dot", ".", "a", false},
		{"a/to-dot", "dot", "a/dot", false},
		{"a/through", "b/back/b", "", true},
	} {
		symlink(t, filepath.FromSlash(tt.target), filepath.Join(dir, filepath.FromSlash(tt.name)))
		got, err := r.LinkTarget(tt.name)
		if got != tt.want || (err != nil) != tt.wantErr {
			t.Errorf("LinkTarget(%q → %q) = %q, %v; want %q, error %t", tt.name, tt.target, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestSafeIOLstatAndReadDir(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"b", "a"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("four"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close() //nolint:errcheck // read-only

	if info, err := root.Lstat("a"); err != nil || info.Size() != 4 || IsLink(info.Mode()) {
		t.Errorf("Lstat(a) = %v, %v", info, err)
	}
	entries, err := root.ReadDir(".")
	if err != nil || len(entries) != 2 || entries[0].Name() != "a" || entries[1].Name() != "b" {
		t.Errorf("ReadDir(.) = %v, %v; want a and b", entries, err)
	}
	for _, name := range []string{"missing", "../" + filepath.Base(dir)} {
		if _, err := root.Lstat(name); err == nil {
			t.Errorf("Lstat(%q) succeeded", name)
		}
		if _, err := root.ReadDir(name); err == nil {
			t.Errorf("ReadDir(%q) succeeded", name)
		}
	}
	if !IsLink(fs.ModeSymlink) || !IsLink(fs.ModeIrregular) || IsLink(fs.ModeDir) {
		t.Error("IsLink is wrong about a symlink, a junction or a folder")
	}
}
