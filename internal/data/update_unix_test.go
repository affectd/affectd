//go:build unix

package data

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/affectd/affectd/internal/data/datatest"
)

// The installed file and the data directory are readable only by the user,
// whether Update creates the directory or finds it open to others, so
// another account on the machine can't swap the data.
func TestDataPermissions(t *testing.T) {
	s, v := newSigner(t)
	f := datatest.File(t, time.Now().Add(-time.Hour).Unix())
	srv := newServer(t, serveRelease(release{f, s.Bundle(t, signerIdentity, oidcIssuer, f)}))
	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Join(t.TempDir(), "new", "data"), shared} {
		if ok, err := newTestUpdater(t, srv, v, dir).Update(t.Context()); err != nil || !ok {
			t.Fatalf("Update into %s = %v, %v; want installed", filepath.Base(dir), ok, err)
		}
		for path, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, FileName): 0o600} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != want {
				t.Errorf("%s mode = %v, want %v", path, got, want)
			}
		}
	}
}

// A directory Update can't write to fails the update and keeps the copy.
func TestDataUnwritableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write to any directory")
	}
	s, v := newSigner(t)
	current := datatest.File(t, time.Now().Add(-2*time.Hour).Unix())
	newer := datatest.File(t, time.Now().Add(-time.Hour).Unix())
	srv := newServer(t, serveRelease(release{newer, s.Bundle(t, signerIdentity, oidcIssuer, newer)}))
	dir := installed(t, current)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if ok, err := newTestUpdater(t, srv, v, dir).Update(t.Context()); ok || err == nil {
		t.Errorf("Update = %v, %v; want an error", ok, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	checkInstalled(t, dir, current)
}

// An installed copy that can't be read isn't treated as damaged: replacing
// it would skip the check that refuses older files, so the update fails and
// the copy stays.
func TestDataUnreadableInstalledCopy(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read any file")
	}
	s, v := newSigner(t)
	current := datatest.File(t, time.Now().Add(-time.Hour).Unix())
	older := datatest.File(t, time.Now().Add(-2*time.Hour).Unix())
	srv := newServer(t, serveRelease(release{older, s.Bundle(t, signerIdentity, oidcIssuer, older)}))
	dir := installed(t, current)
	path := filepath.Join(dir, FileName)
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	ok, err := newTestUpdater(t, srv, v, dir).Update(t.Context())
	if ok || err == nil || errors.Is(err, ErrUntrusted) || errors.Is(err, ErrInvalid) || errors.Is(err, ErrOlder) {
		t.Errorf("Update = %v, %v; want a failure that isn't a refusal", ok, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	checkInstalled(t, dir, current)
}
