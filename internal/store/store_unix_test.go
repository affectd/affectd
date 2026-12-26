//go:build unix

package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// setUmask changes the process's umask until the test ends, so tests that
// use it can't run in parallel with others.
func setUmask(t *testing.T, mask int) {
	t.Helper()
	old := syscall.Umask(mask)
	t.Cleanup(func() { syscall.Umask(old) })
}

// assertPrivate checks that dir and everything in it are the user's alone
// and that every one of the files named in want is there.
func assertPrivate(t *testing.T, dir string, want ...string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			t.Errorf("%s has mode %v, which lets other users in", filepath.Base(path), perm)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range want {
		if _, err := os.Lstat(filepath.Join(dir, name)); err != nil {
			t.Error(err)
		}
	}
}

func assertMode(t *testing.T, path string, want fs.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("%s has mode %v, want %v", filepath.Base(path), got, want)
	}
}

// inUse are the files of a database that is open.
var inUse = []string{fileName, fileName + "-wal", fileName + "-shm"}

func TestStorePermissions(t *testing.T) {
	for _, umask := range []int{0, 0o022, 0o777} {
		dir := filepath.Join(t.TempDir(), "affectd")
		setUmask(t, umask)
		s := openStore(t, dir)
		replaceInventory(t, s, testPackages, testServers)
		assertPrivate(t, dir, inUse...)
		assertMode(t, dir, 0o700)
		assertMode(t, filepath.Join(dir, fileName), 0o600)
	}
}

// SQLite itself must create the files private, because correcting them
// afterwards leaves a moment in which another user can open one.
func TestStorePermissionsFromTheStart(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	setUmask(t, 0)
	db, err := openDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), "PRAGMA journal_mode = WAL; CREATE TABLE t (a)"); err != nil {
		t.Fatal(err)
	}
	assertPrivate(t, dir, inUse...)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

// A folder and files that are already there lose other users' access.
func TestStorePermissionsTakenAway(t *testing.T) {
	dir := t.TempDir()
	first := openStore(t, dir) // keeps -wal and -shm in place
	replaceInventory(t, first, testPackages, testServers)
	if err := os.WriteFile(filepath.Join(dir, fileName+"-journal"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range fileSuffixes {
		if err := os.Chmod(filepath.Join(dir, fileName+suffix), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	s := openStore(t, dir)
	assertPrivate(t, dir, inUse...)
	assertStored(t, s, testPackages, testServers, nil)
}

// The folder comes from affectd's own configuration, so a link to it is
// followed, and it is the real folder that is made private.
func TestStoreFolderLink(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "folder")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(folder, link); err != nil {
		t.Fatal(err)
	}
	replaceInventory(t, openStore(t, link), testPackages, testServers)
	assertPrivate(t, folder, inUse...)
}

// A hard link under one of the database's names is refused, and the file that
// it shares keeps its content and mode. SQLite would overwrite that file.
func TestStoreHardLink(t *testing.T) {
	for _, suffix := range fileSuffixes {
		dir := t.TempDir()
		writeStore(t, dir, testPackages)
		path := filepath.Join(dir, fileName+suffix)
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		const content = "another file of the user's"
		other := filepath.Join(t.TempDir(), "other")
		if err := os.WriteFile(other, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(other, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(other, path); err != nil {
			t.Fatal(err)
		}
		if s, err := Open(t.Context(), dir); !errors.Is(err, errOtherNames) {
			t.Errorf("Open with a hard link at %s = %v, %v; want errOtherNames", fileName+suffix, s, err)
		}
		assertMode(t, other, 0o644)
		if got, err := os.ReadFile(other); err != nil || string(got) != content {
			t.Errorf("the file linked at %s holds %q, %v; want it unchanged", fileName+suffix, got, err)
		}
	}
}

// A link or a FIFO under one of the database's names is refused, without
// waiting on it and without touching what a link points to.
func TestStoreSpecialFiles(t *testing.T) {
	outside := t.TempDir()
	target := filepath.Join(outside, "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	for kind, create := range map[string]func(path string) error{
		"link":          func(path string) error { return os.Symlink(target, path) },
		"dangling link": func(path string) error { return os.Symlink(filepath.Join(outside, "missing"), path) },
		"FIFO":          func(path string) error { return syscall.Mkfifo(path, 0o600) },
	} {
		for _, suffix := range fileSuffixes {
			dir := t.TempDir()
			if err := create(filepath.Join(dir, fileName+suffix)); err != nil {
				t.Fatal(err)
			}
			if s, err := Open(t.Context(), dir); !errors.Is(err, errNotRegular) {
				t.Errorf("Open with a %s at %s = %v, %v; want errNotRegular", kind, fileName+suffix, s, err)
			}
		}
	}
	assertMode(t, target, 0o644)
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 1 {
		t.Errorf("the links' folder holds %v, %v; want only the target", entries, err)
	}
}
