// fakemachine needs syscall.Mkfifo, which these systems lack.
//go:build unix && !solaris && !illumos && !aix

package inventory

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	wantErrs := map[string]error{folder + "/package.json": safeio.ErrTooLarge}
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
	wantErrs := map[string]error{h.Oversized: safeio.ErrTooLarge, "requirements.txt": ErrIncomplete}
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
		"escape-file/.mcp.json":    nil, // os.Root's error for this has no name
		"escape-file/.claude.json": safeio.ErrNotRegular,
	}
	if os.Geteuid() == 0 {
		// Root reads the unreadable directory anyway.
		want = []MCPServer{{Name: "outside-root", Command: "npx", Source: h.Unreadable + "/.mcp.json"}}
	} else {
		wantErrs[h.Unreadable] = fs.ErrPermission
	}
	assertServers(t, res.MCPServers, want)
	if len(res.Errors) != len(wantErrs) {
		t.Errorf("Errors = %v, want %v", res.Errors, wantErrs)
	}
	for _, e := range res.Errors {
		if want, ok := wantErrs[e.Path]; !ok || want != nil && !errors.Is(e, want) {
			t.Errorf("unexpected error %v", e)
		}
	}
}

// Links to one file cost nothing to make, so all of them together may have only
// what one file may.
func TestInventoryMCPLinkLimits(t *testing.T) {
	dir := t.TempDir()
	var servers strings.Builder
	servers.WriteString(`{"mcpServers":{"0":{"command":"npx"}`)
	for i := 1; i < maxMCPServers/2; i++ {
		fmt.Fprintf(&servers, `,"%d":{"command":"npx"}`, i)
	}
	servers.WriteString("}}")
	big := `{"mcpServers":{}}` + strings.Repeat(" ", maxMCPConfigSize/2)
	fakemachine.WriteFiles(t, dir, map[string]string{"servers": servers.String(), "big": big, "z/.mcp.json": servers.String()})
	link := func(target, dirName string) {
		if err := os.Mkdir(filepath.Join(dir, dirName), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..", target), filepath.Join(dir, dirName, ".mcp.json")); err != nil {
			t.Fatal(err)
		}
	}
	link("servers", "a1")
	link("servers", "a2")
	link("servers", "a3") // no servers are left for it
	link("big", "b1")
	link("big", "b2") // no size is left for it

	res := scanDir(t, dir)

	// A file that isn't a link has limits of its own.
	if want := maxMCPServers + maxMCPServers/2; len(res.MCPServers) != want {
		t.Errorf("got %d servers, want %d", len(res.MCPServers), want)
	}
	var paths []string
	for _, e := range res.Errors {
		if !errors.Is(e, ErrIncomplete) {
			t.Errorf("unexpected error %v", e)
		}
		paths = append(paths, e.Path)
	}
	if want := []string{"a3/.mcp.json", "b2/.mcp.json"}; !slices.Equal(paths, want) {
		t.Errorf("errors are for %q, want %q", paths, want)
	}
}

// The walk doesn't follow links, but a config is often one into a dotfiles
// folder, where nothing about the file's own name says what it is.
func TestInventoryMCPLinks(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"dotfiles/cursor.json":              `{"mcpServers":{"file":{"command":"npx"}}}`,
		"dotfiles/windsurf/mcp_config.json": `{"mcpServers":{"folder":{"command":"npx"}}}`,
		"home/.codeium/x":                   "",
		"home/a/.cursor/x":                  "",
		"home/b/x":                          "",
		"home/c/x":                          "",
	})
	for link, target := range map[string]string{
		"home/a/.cursor/mcp.json": "../../../dotfiles/cursor.json",
		"home/.codeium/windsurf":  "../../dotfiles/windsurf",
		"home/b/.cursor":          "../../dotfiles", // holds no mcp.json
		"home/c/.mcp.json":        "gone",
		"home/c/.claude.json":     "../../../outside",
	} {
		if err := os.Symlink(filepath.FromSlash(target), filepath.Join(dir, filepath.FromSlash(link))); err != nil {
			t.Fatal(err)
		}
	}

	res := scanDir(t, dir)

	assertServers(t, res.MCPServers, []MCPServer{
		{Name: "file", Command: "npx", Source: "home/a/.cursor/mcp.json"},
		{Name: "folder", Command: "npx", Source: "home/.codeium/windsurf/mcp_config.json"},
	})
	// A link out of the root isn't followed, and that is reported.
	if len(res.Errors) != 1 || res.Errors[0].Path != "home/c/.claude.json" {
		t.Errorf("Errors = %v, want one for home/c/.claude.json", res.Errors)
	}
}
