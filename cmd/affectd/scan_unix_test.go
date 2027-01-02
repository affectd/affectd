//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/affectd/affectd/internal/data/datatest"
)

// link/.. is the folder above the one that the link leads to.
func TestAbsolute(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"real/sub", "other"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "real", "sub"), filepath.Join(dir, "other", "link")); err != nil {
		t.Fatal(err)
	}
	if got, err := absolute(dir + "/other/link/.."); err != nil || got != filepath.Join(dir, "real") {
		t.Errorf("got %q, %v", got, err)
	}
}

// Another account mustn't be able to replace the threat data, even if it is so new
// that nothing is downloaded.
func TestScanStateIsPrivate(t *testing.T) {
	m := fakeMachine(t, "")
	installData(t, m, scanTime)
	if err := os.Chmod(m.state, 0o777); err != nil { //nolint:gosec // what the scan has to correct
		t.Fatal(err)
	}
	if code, _, stderr := scanWith(t, m, t.TempDir()); code != 0 {
		t.Errorf("exit code %d, stderr %q", code, stderr)
	}
	if info, err := os.Stat(m.state); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("mode %v, %v", info.Mode(), err)
	}
}

// Temporary files that can't be removed don't take the result with them.
func TestScanCleanupFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can remove anything")
	}
	m := fakeMachine(t, "", datatest.Malicious("MAL-1", "fake-stealer"))
	folder := t.TempDir()
	if err := os.CopyFS(folder, os.DirFS(filepath.Join("..", "..", "testdata", "fixtures", "infected-npm"))); err != nil {
		t.Fatal(err)
	}
	var stuck string
	m.now = func() time.Time { // called during the scan, once its folder is there
		if dirs, _ := filepath.Glob(filepath.Join(m.state, "scan-*")); len(dirs) == 1 && stuck == "" {
			stuck = filepath.Join(dirs[0], "stuck")
			if err := os.MkdirAll(filepath.Join(stuck, "file"), 0o700); err != nil {
				t.Error(err)
			}
			if err := os.Chmod(stuck, 0o500); err != nil { //nolint:gosec // can't be emptied
				t.Error(err)
			}
		}
		return time.Unix(scanTime, 0)
	}
	code, stdout, stderr := scanWith(t, m, "--fail-on=compromised", folder)
	if err := os.Chmod(stuck, 0o700); err != nil { //nolint:gosec // so that the test's folder can be removed
		t.Error(err)
	}
	if code != 3 || !strings.Contains(stdout, "fake-stealer") || !strings.HasPrefix(stderr, "affectd: remove the scan's temporary files: ") {
		t.Errorf("exit code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}
