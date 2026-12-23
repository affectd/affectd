package inventory

import (
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/affectd/affectd/internal/fakemachine"
)

// Go calls a junction irregular, not a symlink. It is reported all the same.
func TestInventoryJunctionNotFollowed(t *testing.T) {
	const egg = "Lib/site-packages/six-1.0-py3.12.egg"
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{"shared/x": "", "Lib/site-packages/x": ""})
	for _, link := range []string{egg, "Lib/site-packages/other"} {
		out, err := exec.CommandContext(t.Context(), "cmd", "/c", "mklink", "/J",
			filepath.Join(dir, filepath.FromSlash(link)), filepath.Join(dir, "shared")).CombinedOutput()
		if err != nil {
			t.Fatalf("mklink: %v: %s", err, out)
		}
	}

	res := scanDir(t, dir)

	assertPackages(t, res.Packages, []Package{{PyPI, "six", "1.0", []string{egg}}})
	assertOneError(t, res, egg, ErrLinkNotFollowed)
}
