// fakemachine needs syscall.Mkfifo, which these systems lack.
//go:build unix && !solaris && !illumos && !aix

package inventory

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/affectd/affectd/internal/fakemachine"
	"github.com/affectd/affectd/internal/safeio"
)

// outsideLock lists a package that is only reachable by leaving the scan root,
// so finding it anywhere but the unreadable directory means the scan escaped.
const outsideLock = `{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/outside-root": {
      "version": "6.6.6",
      "resolved": "https://registry.npmjs.org/outside-root/-/outside-root-6.6.6.tgz"
    }
  }
}
`

// A crafted tree must not lead the scan out of its root, hang it on a FIFO
// or make it load an oversized lockfile, and each refusal is reported
// without stopping the scan.
func TestInventoryNpmHostile(t *testing.T) {
	dir := t.TempDir()
	h := fakemachine.AddHostile(t, dir, "package-lock.json", []byte(outsideLock), maxPackageLockSize+1)
	asRoot := os.Geteuid() == 0

	res := scanDir(t, dir)

	var want []Package
	if asRoot {
		// Root reads the unreadable directory anyway.
		want = []Package{{NPM, "outside-root", "6.6.6", []string{"unreadable/package-lock.json"}}}
	}
	assertPackages(t, res.Packages, want)

	wantErrs := map[string]error{h.Oversized: safeio.ErrTooLarge}
	if !asRoot {
		wantErrs[h.Unreadable] = fs.ErrPermission
	}
	for _, e := range res.Errors {
		want, ok := wantErrs[e.Path]
		if !ok || !errors.Is(e, want) {
			t.Errorf("unexpected error %v", e)
		}
		delete(wantErrs, e.Path)
	}
	for path, err := range wantErrs {
		t.Errorf("missing error for %q: %v", path, err)
	}
	if asRoot {
		t.Log("running as root, so the unreadable directory was read; CI checks the refusal")
	}
}

// A package whose folder or package.json can't be read is still installed. The
// folder names it.
func TestInventoryUnreadablePackage(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"node_modules/evil/package.json": `{"name":"evil","version":"6.6.6"}`,
		"node_modules/@s/b/package.json": `{"name":"@s/b","version":"6.6.6"}`,
	})
	folder, manifest := filepath.Join(dir, "node_modules", "evil"), filepath.Join(dir, "node_modules", "@s", "b", "package.json")
	for _, name := range []string{folder, manifest} {
		if err := os.Chmod(name, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(name, 0o700) }) //nolint:gosec // restores a test folder so TempDir can remove it
	}
	want := []Package{
		{NPM, "@s/b", "", []string{"node_modules/@s/b/package.json"}},
		{NPM, "evil", "", []string{"node_modules/evil"}},
	}
	wantErrs := map[string]error{"node_modules/@s/b/package.json": fs.ErrPermission, "node_modules/evil": fs.ErrPermission}
	if os.Geteuid() == 0 { // root reads both
		want[0].Version = "6.6.6"
		want[1] = Package{NPM, "evil", "6.6.6", []string{"node_modules/evil/package.json"}}
		wantErrs = nil
	}

	res := scanDir(t, dir)

	assertPackages(t, res.Packages, want)
	assertErrors(t, res, wantErrs)
}
