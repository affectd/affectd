// fakemachine needs syscall.Mkfifo, which these systems lack.
//go:build unix && !solaris && !illumos && !aix

package inventory

import (
	"errors"
	"io/fs"
	"os"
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

	wantErrs := map[string]error{h.Link: ErrLinkNotFollowed, h.Oversized: safeio.ErrTooLarge}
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

// The same tree must not lead the PyPI extractors astray either.
func TestInventoryPyPIHostile(t *testing.T) {
	const lock = "[[package]]\nname = \"outside-root\"\nversion = \"6.6.6\"\n"
	dir := t.TempDir()
	h := fakemachine.AddHostile(t, dir, "uv.lock", []byte(lock), maxTOMLLockSize+1)
	// A requirements file can name any path to include.
	fakemachine.WriteFiles(t, dir, map[string]string{
		"requirements.txt": "-r escape-dir/uv.lock\n-r fifo/uv.lock\n-r /etc/passwd\nsix==1.16.0\n",
	})

	res := scanDir(t, dir)

	want := []Package{{PyPI, "six", "1.16.0", []string{"requirements.txt"}}}
	wantErrs := map[string]error{h.Link: ErrLinkNotFollowed, h.Oversized: safeio.ErrTooLarge, "requirements.txt": ErrIncomplete}
	if os.Geteuid() == 0 {
		// Root reads the unreadable directory anyway.
		want = append([]Package{{PyPI, "outside-root", "6.6.6", []string{"unreadable/uv.lock"}}}, want...)
	} else {
		wantErrs[h.Unreadable] = fs.ErrPermission
	}
	assertPackages(t, res.Packages, want)
	if len(res.Errors) != len(wantErrs) {
		t.Errorf("Errors = %v, want %v", res.Errors, wantErrs)
	}
	for _, e := range res.Errors {
		if want := wantErrs[e.Path]; want == nil || !errors.Is(e, want) {
			t.Errorf("unexpected error %v", e)
		}
	}
}
