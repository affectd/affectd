package inventory

import (
	"os/exec"
	"path"
	"path/filepath"
	"testing"

	"github.com/affectd/affectd/internal/fakemachine"
)

// A junction always holds an absolute path, and safeio follows none. It gives one
// error, however many configurations it can hide.
func TestInventoryMCPJunction(t *testing.T) {
	for _, link := range []string{".codeium/windsurf", ".codeium", ".cursor"} {
		dir := t.TempDir()
		fakemachine.WriteFiles(t, dir, map[string]string{
			"dotfiles/mcp_config.json": `{"mcpServers":{"s":{"command":"npx"}}}`,
			path.Dir(link) + "/x":      "",
		})
		out, err := exec.CommandContext(t.Context(), "cmd", "/c", "mklink", "/J",
			filepath.Join(dir, filepath.FromSlash(link)), filepath.Join(dir, "dotfiles")).CombinedOutput()
		if err != nil {
			t.Fatalf("mklink: %v: %s", err, out)
		}

		res := scanDir(t, dir)

		assertServers(t, res.MCPServers, nil)
		assertOneError(t, res, link, ErrLinkNotFollowed)
	}
}
