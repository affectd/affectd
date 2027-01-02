// fakemachine needs syscall.Mkfifo, which these systems lack.
//go:build unix && !solaris && !illumos && !aix

package inventory

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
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

// The same tree inside an extension's folder must not lead the extension
// extractors astray, and a folder still names its extension when its manifest
// is refused or is a symlink, or when the folder itself is one.
func TestInventoryExtensionsHostile(t *testing.T) {
	const folder = ".vscode/extensions/fakepub.crafted-1.0.0"
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		".vscode/extensions/extensions.json": `[{"identifier":{"id":"fakepub.linked"},"version":"2.0.0","relativeLocation":"../../../../etc"}]`,
	})
	// AddHostile puts each trap one level down, as an extension's folder is.
	h := fakemachine.AddHostile(t, filepath.Join(dir, ".vscode", "extensions"), "package.json",
		[]byte(`{"publisher":"outside","name":"root","version":"6.6.6"}`), maxExtensionManifestSize+1)
	if err := os.Rename(filepath.Join(dir, ".vscode", "extensions", filepath.Dir(h.Oversized)), filepath.Join(dir, folder)); err != nil {
		t.Fatal(err)
	}

	for link, target := range map[string]string{
		"escape-file": "fakepub.link-inside-1.0.0",
		"escape-dir":  "fakepub.link-1.0.0",
	} {
		extensions := filepath.Join(dir, ".vscode", "extensions")
		if err := os.Rename(filepath.Join(extensions, link), filepath.Join(extensions, target)); err != nil {
			t.Fatal(err)
		}
	}

	res := scanDir(t, dir)

	want := []Package{
		{VSCode, "fakepub.crafted", "1.0.0", []string{folder}},
		{VSCode, "fakepub.link", "1.0.0", []string{".vscode/extensions/fakepub.link-1.0.0"}},
		{VSCode, "fakepub.link-inside", "1.0.0", []string{".vscode/extensions/fakepub.link-inside-1.0.0"}},
		{VSCode, "fakepub.linked", "2.0.0", []string{".vscode/extensions/extensions.json"}},
	}
	wantErrs := map[string]error{
		".vscode/extensions/extensions.json":                        ErrIncomplete, // it leads to /etc
		folder + "/package.json":                                    safeio.ErrTooLarge,
		".vscode/extensions/fakepub.link-inside-1.0.0/package.json": ErrLinkNotFollowed,
		".vscode/extensions/fakepub.link-1.0.0":                     ErrLinkNotFollowed,
	}
	if os.Geteuid() == 0 {
		// Root reads the unreadable directory anyway.
		want = append(want, Package{VSCode, "outside.root", "6.6.6", []string{".vscode/extensions/" + h.Unreadable + "/package.json"}})
	} else {
		wantErrs[".vscode/extensions/"+h.Unreadable] = fs.ErrPermission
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

// Extensions are recognised by the editor's path to them, which the target of a
// link doesn't have. A link that can hide some is reported, wherever it leads.
func TestInventoryExtensionsLinked(t *testing.T) {
	const manifest = `{"publisher":"pub","name":"ext","version":"1.0.0"}`
	outside := t.TempDir()
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"dotfiles/extensions/pub.ext-1.0.0/package.json": manifest,
		"dev/ext/package.json":                           manifest,
		"dev/list.json":                                  `[{"identifier":{"id":"pub.ext"},"version":"1.0.0"}]`,
	})
	reported := map[string]string{
		".vscode/extensions":                     "../dotfiles/extensions",
		".vscode-insiders":                       "dotfiles",
		".windsurf/extensions":                   outside,
		".cursor/extensions/ext":                 "../../dev/ext",
		".cursor/extensions/extensions.json":     "../../dev/list.json",
		".cursor/extensions/copied/package.json": "../../../dev/ext/package.json",
		// The editor runs what is in the folder, whatever the link is named.
		".cursor/extensions/pub.named-1.0.0": "../../dev/ext",
	}
	links := map[string]string{
		// Nothing here is where an editor installs extensions.
		"extensions":    "dotfiles/extensions",
		".cursor/rules": "../dev",
		"project/.idea": "../dev",
		".cursor/extensions/pub.named-2.0.0/readme": "../../../dev/list.json",
	}
	maps.Copy(links, reported)
	writeLinks(t, dir, links)

	res := scanDir(t, dir)

	assertPackages(t, res.Packages, []Package{
		{VSCode, "pub.named", "1.0.0", []string{".cursor/extensions/pub.named-1.0.0"}},
		{VSCode, "pub.named", "2.0.0", []string{".cursor/extensions/pub.named-2.0.0"}},
	})
	if len(res.Errors) != len(reported) {
		t.Errorf("Errors = %v, want one for each of %v", res.Errors, slices.Sorted(maps.Keys(reported)))
	}
	for _, e := range res.Errors {
		if _, ok := reported[e.Path]; !ok || !errors.Is(e, ErrLinkNotFollowed) {
			t.Errorf("unexpected error %v", e)
		}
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

// The same tree must not lead the MCP extractor astray. Unlike the others it
// reads links, so one that leaves the root is reported.
func TestInventoryMCPHostile(t *testing.T) {
	dir := t.TempDir()
	h := fakemachine.AddHostile(t, dir, ".mcp.json",
		[]byte(`{"mcpServers":{"outside-root":{"command":"npx"}}}`), maxMCPConfigSize+1)
	if err := os.Symlink(filepath.Join("..", "fifo", ".mcp.json"), filepath.Join(dir, "escape-file", ".claude.json")); err != nil {
		t.Fatal(err)
	}

	res := scanDir(t, dir)

	var want []MCPServer
	wantErrs := map[string]error{
		h.Oversized:                safeio.ErrTooLarge,
		h.Link:                     ErrLinkNotFollowed,
		"escape-file/.claude.json": safeio.ErrNotRegular,
	}
	if os.Geteuid() == 0 {
		// Root reads the unreadable directory anyway.
		want = []MCPServer{{Name: "outside-root", Command: "npx", Package: unknownNPM, Source: h.Unreadable + "/.mcp.json"}}
	} else {
		wantErrs[h.Unreadable] = fs.ErrPermission
	}
	assertServers(t, res.MCPServers, want)
	if len(res.Errors) != len(wantErrs) {
		t.Errorf("Errors = %v, want %v", res.Errors, wantErrs)
	}
	for _, e := range res.Errors {
		if want, ok := wantErrs[e.Path]; !ok || !errors.Is(e, want) {
			t.Errorf("unexpected error %v", e)
		}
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

// The parent of a link is the folder that holds its target, so the path's text
// doesn't say which folder is scanned.
func TestInventoryPackagesRootBehindLink(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{"node_modules/evil/package.json": `{"name":"evil","version":"6.6.6"}`})
	writeLinks(t, dir, map[string]string{"link": "node_modules/evil", "here": "."})
	t.Chdir(filepath.Join(dir, "here"))
	for _, name := range []string{dir + "/link/..", "link/..", "link/../evil", "./link"} {
		if res, err := Scan(t.Context(), openRoot(t, name), nil); !errors.Is(err, ErrPackagesRoot) || res != nil {
			t.Errorf("Scan(%s) = %v, %v; want no result and ErrPackagesRoot", name, res, err)
		}
	}
}
