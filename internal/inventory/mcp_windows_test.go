package inventory

import (
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/affectd/affectd/internal/fakemachine"
)

// A junction always holds an absolute path, and safeio follows none. The
// configuration behind it is reported, so it isn't missing without a word.
func TestInventoryMCPJunction(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"dotfiles/windsurf/mcp_config.json": `{"mcpServers":{"s":{"command":"npx"}}}`,
		".codeium/x":                        "",
	})
	link := filepath.Join(dir, ".codeium", "windsurf")
	out, err := exec.CommandContext(t.Context(), "cmd", "/c", "mklink", "/J", link, filepath.Join(dir, "dotfiles", "windsurf")).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}

	res := scanDir(t, dir)

	assertServers(t, res.MCPServers, nil)
	if len(res.Errors) != 1 || res.Errors[0].Path != ".codeium/windsurf/mcp_config.json" {
		t.Errorf("Errors = %v, want one for .codeium/windsurf/mcp_config.json", res.Errors)
	}
}
