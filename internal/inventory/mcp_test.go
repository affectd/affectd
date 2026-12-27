package inventory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/google/osv-scalibr/extractor/filesystem"

	"github.com/affectd/affectd/internal/fakemachine"
	"github.com/affectd/affectd/internal/safeio"
)

var mcpFixture = filepath.Join("..", "..", "testdata", "fixtures", "mcp-configs")

// unknownNPM is the package of an npx whose arguments don't say what it runs.
var unknownNPM = MCPPackage{Ecosystem: NPM}

// mcpFixtureServers is every server in testdata/fixtures/mcp-configs/, a fake
// home directory. The fixture's .vscode/mcp.json isn't here: it belongs to
// VS Code, whose servers aren't read.
var mcpFixtureServers = []MCPServer{
	{Name: "My Notes", Command: "/Users/fake-user/Library/Application Support/FakeNotes/server", Source: "Library/Application Support/Claude/claude_desktop_config.json"},
	{Name: "browser", Command: "node", Source: ".cursor/mcp.json"},
	// One name in two projects is two servers.
	{Name: "database", Command: "/opt/fake-tools/bin/db-server", Source: ".claude.json", Project: "/home/fake-user/projects/api"},
	{Name: "database", Command: "uvx", Package: MCPPackage{Ecosystem: PyPI, Name: "fake-db-server"}, Source: ".claude.json", Project: "/home/fake-user/projects/shop"},
	{Name: "disabled-one", Command: "docker", Package: MCPPackage{Ecosystem: Docker, Name: "fake-image"}, Source: ".codeium/windsurf/mcp_config.json"},
	{Name: "docs", URL: "http://localhost:3000", Source: "projects/shop/.cursor/mcp.json"},
	{Name: "files", Command: "/opt/fake-tools/bin/files-server", Source: ".config/Claude/claude_desktop_config.json"},
	{Name: "files", Command: `C:\Program Files\nodejs\npx.cmd`, Package: MCPPackage{Ecosystem: NPM, Name: "fake-files-server"}, Source: "AppData/Roaming/Claude/claude_desktop_config.json"},
	{Name: "github", URL: "https://mcp.example.com", Source: ".claude.json"},
	{Name: "notes", URL: "https://notes.example.com", Source: ".config/devin/mcp_config.json"},
	// It has an option that isn't known, so its package isn't either.
	{Name: "old-name", Command: "npx", Package: unknownNPM, Source: ".claude/.config.json"},
	{Name: "one-line", Command: "API_KEY…", Source: "projects/shop/.mcp.json"},
	// The start of these two is a variable or, if that isn't set, its default.
	{Name: "payments", URL: "${PAYMENTS_URL}", Source: "projects/shop/.mcp.json"},
	{Name: "payments", URL: "https://payments.example.com", Source: "projects/shop/.mcp.json"},
	// A plugin may leave out the "mcpServers" around its servers.
	{Name: "plugin-db", Command: "${CLAUDE_PLUGIN_ROOT}/servers/db-server", Source: ".claude/plugins/cache/fake-market/fake-plugin/1.0.0/.mcp.json"},
	{Name: "plugin-search", Command: "npx", Package: MCPPackage{Ecosystem: NPM, Name: "@fake-scope/search-server", Version: "1.2.3"}, Source: ".cursor/plugins/cache/fake-market/fake-plugin/0123456789abcdef0123456789abcdef01234567/mcp.json"},
	{Name: "scripts", Command: "${CLAUDE_PROJECT_DIR}/tools/mcp.sh", Source: "projects/shop/.mcp.json"},
	{Name: "scripts", Command: "./tools/mcp.sh", Source: "projects/shop/.mcp.json"},
	{Name: "search", URL: "https://search.example.com", Source: ".codeium/windsurf/mcp_config.json"},
	{Name: "tickets", Command: "npx", Package: MCPPackage{Ecosystem: NPM, Name: "fake-tickets-server"}, Source: ".claude.json"},
	{Name: "tools", Command: "python", Source: "projects/shop/.devin/mcp_config.json"},
	{Name: "tools", Command: "python", Source: "projects/shop/.devin/mcp_config.local.json"},
	{Name: "windows-files", Command: "cmd", Package: MCPPackage{Ecosystem: NPM, Name: "fake-files-server", Version: "2.0.0"}, Source: "AppData/Local/Claude-3p/claude_desktop_config.json"},
	{Name: "zap", URL: "https://hooks.example.com:8443", Source: ".cursor/mcp.json"},
}

func TestInventoryMCP(t *testing.T) {
	res := scanDir(t, mcpFixture)
	assertServers(t, res.MCPServers, mcpFixtureServers)
	assertPackages(t, res.Packages, nil)
	if len(res.Errors) != 0 {
		t.Errorf("Errors = %v, want none", res.Errors)
	}
	// Every fake secret in the fixture starts with this.
	if out := fmt.Sprintf("%+v", res); strings.Contains(out, "FAKE-") {
		t.Errorf("the result holds a secret: %s", out)
	}
}

func assertServers(t *testing.T, got, want []MCPServer) {
	t.Helper()
	if slices.Equal(got, want) {
		return
	}
	t.Errorf("got %d servers, want %d in this order", len(got), len(want))
	for i := range got {
		if !slices.Contains(want, got[i]) {
			t.Errorf("unexpected %+v", got[i])
		}
	}
	for i := range want {
		if !slices.Contains(got, want[i]) {
			t.Errorf("missing %+v", want[i])
		}
	}
}

// Each tool's files are read wherever they are under the root, and files that
// only resemble one aren't.
func TestInventoryMCPPlaces(t *testing.T) {
	const config = `{"mcpServers":{"s":{"command":"npx"}}}`
	read := []string{
		".mcp.json",
		"a/b/.mcp.json",
		"home/me/.claude.json",
		".claude/.claude.json", // where CLAUDE_CONFIG_DIR can put it
		".claude/.config.json", // an older name, which is used first
		"Library/Application Support/Claude/claude_desktop_config.json",
		"AppData/Roaming/Claude/claude_desktop_config.json",
		".config/Claude/claude_desktop_config.json",
		"Library/Application Support/Claude-3p/claude_desktop_config.json",
		"AppData/Local/Claude-3p/claude_desktop_config.json",
		".config/Claude-3p/claude_desktop_config.json",
		".cursor/mcp.json",
		".cursor/plugins/local/my-plugin/mcp.json",
		".cursor/plugins/local/my-plugin/.mcp.json",
		".cursor/plugins/cache/market/plugin/0123abc/mcp.json",
		"a/.cursor/mcp.json",
		".codeium/mcp_config.json",
		".codeium/windsurf/mcp_config.json",
		".codeium/windsurf-next/mcp_config.json",
		".codeium/windsurf-insiders/mcp_config.json",
		".config/devin/mcp_config.json",
		"xdg/devin/mcp_config.json",
		"AppData/Roaming/devin/mcp_config.json",
		"a/.devin/mcp_config.json",
		"a/.devin/mcp_config.local.json",
		// Where versions before 3000.3 kept them. Later ones move them out.
		".config/devin/config.json",
		"AppData/Roaming/devin/config.json",
		"a/.devin/config.json",
		"a/.devin/config.local.json",
		// Windows and macOS open these too when a tool asks for its file.
		"cased/.MCP.json",
		"cased/a/.mcp.JSON",
		"cased/.Cursor/Mcp.json",
		"cased/.claude/.con\ufb01g.json",
		"cased/.Cursor/Plugins/Local/x/MCP.json",
		"cased/.codeium/mcp_con\ufb01g.json", // macOS takes the ligature "\ufb01" for "fi"
	}
	dir := t.TempDir()
	files := map[string]string{}
	var want []MCPServer
	for _, name := range read {
		files[name] = config
		want = append(want, MCPServer{Name: "s", Command: "npx", Package: unknownNPM, Source: name})
	}
	slices.SortFunc(want, func(a, b MCPServer) int { return strings.Compare(a.Source, b.Source) })
	for _, name := range []string{
		"mcp.json",
		"a/mcp.json",
		".vscode/mcp.json",
		"cursor/mcp.json",
		".cursor/a/mcp.json",
		".cursor/plugins/mcp.json",
		".cursor/plugins/local/mcp.json",
		".cursor/plugins/local/a/b/mcp.json",
		".cursor/plugins/cache/market/plugin/mcp.json",
		"plugins/local/a/mcp.json",
		".config.json",
		"claude/.config.json",
		".cursor/mcp.json.bak",
		"x.mcp.json",
		"claude_desktop_config.json",
		"mcp_config.json",
		".gemini/antigravity/mcp_config.json",
		"windsurf/mcp_config.json",
		"devin/config.json",
		"config.json",
	} {
		files[name] = config
	}
	fakemachine.WriteFiles(t, dir, files)

	res := scanDir(t, dir)

	assertServers(t, res.MCPServers, want)
	if len(res.Errors) != 0 {
		t.Errorf("Errors = %v, want none", res.Errors)
	}
}

// A file is read as the tool that owns it would, or more leniently, so that a
// server it would start is never missed. One bad entry doesn't hide the rest.
func TestInventoryMCPConfig(t *testing.T) {
	const file = ".cursor/mcp.json"
	good := MCPServer{Name: "good", Command: "npx", Package: unknownNPM, Source: file}
	bad := MCPServer{Name: "bad", Source: file}
	tests := []struct {
		name    string
		config  string
		want    []MCPServer
		wantErr error
	}{
		{"one", `{"mcpServers":{"good":{"command":"npx"}}}`, []MCPServer{good}, nil},
		{"none", `{"mcpServers":{}}`, nil, nil},
		{"null", `{"mcpServers":null}`, nil, nil},
		{"no servers", `{"other":[{"mcpServers":{"nested":{"command":"npx"}}}]}`, nil, nil},
		{"only a plugin's file may leave out mcpServers", `{"good":{"command":"npx"}}`, nil, nil},
		{"empty file", "", nil, nil},
		{"only white space", " \r\n\t", nil, nil},
		{"byte order mark", "\ufeff" + `{"mcpServers":{"good":{"command":"npx"}}}`, []MCPServer{good}, nil},
		{"invalid UTF-8", "{\"x\":\"\xff\",\"mcpServers\":{\"good\":{\"command\":\"npx\"}}}", []MCPServer{good}, nil},

		{"entry not an object", `{"mcpServers":{"bad":1,"good":{"command":"npx"}}}`, []MCPServer{bad, good}, ErrIncomplete},
		{"entry is null", `{"mcpServers":{"bad":null,"good":{"command":"npx"}}}`, []MCPServer{bad, good}, ErrIncomplete},
		{"entry is empty", `{"mcpServers":{"bad":{},"good":{"command":"npx"}}}`, []MCPServer{bad, good}, ErrIncomplete},
		{"command not a string", `{"mcpServers":{"bad":{"command":["npx"]},"good":{"command":"npx"}}}`, []MCPServer{bad, good}, ErrIncomplete},
		{"blank command", `{"mcpServers":{"bad":{"command":" "},"good":{"command":"npx"}}}`, []MCPServer{bad, good}, ErrIncomplete},
		{"no name", `{"mcpServers":{"":{"command":"npx"}}}`, []MCPServer{{Command: "npx", Package: unknownNPM, Source: file}}, nil},
		{"mcpServers not an object", `{"mcpServers":[{"command":"npx"}]}`, nil, ErrIncomplete},
		{"not an object", `["npx"]`, nil, ErrIncomplete},

		// Tools differ in which of these they use, so each is reported.
		{"command and address", `{"mcpServers":{"good":{"command":"npx","url":"https://a.example","serverUrl":"https://b.example"}}}`, []MCPServer{
			{Name: "good", URL: "https://a.example", Source: file},
			{Name: "good", URL: "https://b.example", Source: file},
			good,
		}, nil},
		{"one address twice", `{"mcpServers":{"good":{"url":"https://a.example","serverUrl":"https://a.example/"}}}`,
			[]MCPServer{{Name: "good", URL: "https://a.example", Source: file}}, nil},
		{"disabled", `{"mcpServers":{"good":{"disabled":true,"command":"npx"}}}`, []MCPServer{good}, nil},

		// Some parsers, such as Go's, read these too, and others don't.
		{"other-case keys", `{"mcpServers":{"good":{"command":"npx","Command":"node","URL":"https://a.example"}},"MCPServers":{"x":{"command":"node"}}}`, []MCPServer{good}, ErrIncomplete},
		{"other-case mcpServers", `{"mcpservers":{"x":{"command":"node"}}}`, nil, ErrIncomplete},
		{"other-case command", `{"mcpServers":{"good":{"command":"npx","COMMAND":"node"}}}`, []MCPServer{good}, ErrIncomplete},
		{"other-case args", `{"mcpServers":{"good":{"command":"npx","args":["a"],"Args":["b"]}}}`, []MCPServer{good}, ErrIncomplete},
		{"other-case url", `{"mcpServers":{"good":{"command":"npx","Url":"https://a.example"}}}`, []MCPServer{good}, ErrIncomplete},
		{"other-case serverUrl", `{"mcpServers":{"good":{"command":"npx","serverURL":"https://a.example"}}}`, []MCPServer{good}, ErrIncomplete},
		{"long s in a key", `{"mcpServers":{"good":{"command":"npx"}},"mcp\u017fervers":{}}`, []MCPServer{good}, ErrIncomplete},
		{"other-case keys elsewhere", `{"Command":1,"mcpServers":{"good":{"command":"npx","env":{"URL":"x","COMMAND":"y"},"x":{"Url":1}}}}`, []MCPServer{good}, nil},
		{"duplicate field", `{"mcpServers":{"good":{"command":"node","command":"npx"}}}`, []MCPServer{good}, nil},
		{"duplicate field without a value", `{"mcpServers":{"bad":{"command":"npx","command":null}}}`, []MCPServer{bad}, ErrIncomplete},
		{"duplicate server", `{"mcpServers":{"good":{"command":"node"},"good":{"command":"npx"}}}`,
			[]MCPServer{{Name: "good", Command: "node", Source: file}, good}, nil},
		{"duplicate mcpServers", `{"mcpServers":{"x":{"command":"node"}},"mcpServers":{"good":{"command":"npx"}}}`,
			[]MCPServer{good, {Name: "x", Command: "node", Source: file}}, nil},
		{"duplicate server cut short", `{"mcpServers":{"good":{"command":"npx"},"good":{"command":`, []MCPServer{good}, ErrUnparsable},
		{"duplicate mcpServers cut short", `{"mcpServers":{"good":{"command":"npx"}},"mcpServers":{`, []MCPServer{good}, ErrUnparsable},
		{"prototype", `{"__proto__":{"mcpServers":{"x":{"command":"node"}}},"mcpServers":{"good":{"command":"npx"}}}`, []MCPServer{good}, ErrIncomplete},
		{"name is a URL", `{"mcpServers":{"https://a.example/?key=FAKE-npm-token-0000":{"command":"npx"}}}`,
			[]MCPServer{{Name: "https://a.example", Command: "npx", Package: unknownNPM, Source: file}}, nil},
		{"name is a URL with characters that are ignored", `{"mcpServers":{"\u0001ht\ntps:a.example/?key=FAKE-npm-token-0000":{"command":"npx"}}}`,
			[]MCPServer{{Name: "https://a.example", Command: "npx", Package: unknownNPM, Source: file}}, nil},
		{"name in two lines", `{"mcpServers":{"a\nb":{"command":"npx"}}}`, []MCPServer{{Name: "a\nb", Command: "npx", Package: unknownNPM, Source: file}}, nil},
		{"name is a URL without slashes", `{"mcpServers":{"https:a.example/?key=FAKE-npm-token-0000":{"command":"npx"}}}`,
			[]MCPServer{{Name: "https://a.example", Command: "npx", Package: unknownNPM, Source: file}}, nil},
		{"long name", `{"mcpServers":{"` + strings.Repeat("a", maxMCPValueSize) + `":{"command":"npx"}}}`,
			[]MCPServer{{Name: strings.Repeat("a", maxMCPValueSize), Command: "npx", Package: unknownNPM, Source: file}}, nil},
		{"huge name", `{"mcpServers":{"` + strings.Repeat("a", maxMCPValueSize+1) + `":{"command":"npx"}}}`,
			[]MCPServer{{Name: "…", Command: "npx", Package: unknownNPM, Source: file}}, nil},
		{"escaped keys", `{"mcp\u0053ervers":{"g\u006fod":{"c\u006fmmand":"npx"}}}`, []MCPServer{good}, nil},

		{"comments", "// a\n{/* b */\"mcpServers\"/**/:{//c\r\n\"good\":{\"command\":\"npx\"}}}// d", []MCPServer{good}, nil},
		{"trailing commas", `{"x":[1,2,],"mcpServers":{"good":{"command":"npx",},/* a */} , // b` + "\n}", []MCPServer{good}, nil},
		{"comment marks in a string", `{"x":"/*","y":"\"//,}","mcpServers":{"good":{"command":"npx"}},"z":"*/"}`, []MCPServer{good}, nil},
		{"commented out", `{"mcpServers":{/* "x":{"command":"node"}, */"good":{"command":"npx"}}}`, []MCPServer{good}, nil},
		// Where such a comment ends depends on the tool, so what is in it
		// can't be told.
		{"comment with a line separator", "{// \u2028\"mcpServers\":{\"x\":{\"command\":\"npx\"}},\n}", nil, ErrUnparsable},
		{"comment with a carriage return", "{// \r\"mcpServers\":{\"x\":{\"command\":\"npx\"}},\n}", nil, ErrUnparsable},

		// What came before it is as clear as before any other mistake.
		{"unclear comment after the servers", "{\"mcpServers\":{\"good\":{\"command\":\"npx\"}} // x\ry\n}", []MCPServer{good}, ErrUnparsable},
		{"unclear comment between servers", "{\"mcpServers\":{\"good\":{\"command\":\"npx\"}, // x\u2029\n\"x\":{\"command\":\"node\"}}}", []MCPServer{good}, ErrUnparsable},
		{"unclear comment at the end", `{"mcpServers":{"good":{"command":"npx"}}}` + "// x\ry", []MCPServer{good}, ErrUnparsable},
		{"only an unclear comment", "// x\ry", nil, ErrUnparsable},

		{"cut short", `{"mcpServers":{"good":{"command":"npx"},`, []MCPServer{good}, ErrUnparsable},
		{"cut short in an entry", `{"mcpServers":{"good":{"command":"npx","args":[`, []MCPServer{good}, ErrUnparsable},
		{"broken after an entry", `{"mcpServers":{"good":{"command":"npx"} x}}`, []MCPServer{good}, ErrUnparsable},
		{"trailing data", `{"mcpServers":{"good":{"command":"npx"}}} {}`, []MCPServer{good}, ErrUnparsable},
		{"key not a string", `{1:{}}`, nil, ErrUnparsable},
		{"not JSON", "x", nil, ErrUnparsable},
		{"lone slash", "/", nil, ErrUnparsable},
		{"unfinished string", `{"`, nil, ErrUnparsable},
		{"too deep", `{"mcpServers":{"good":{"command":"npx"}},"x":` + strings.Repeat("[", 20000), []MCPServer{good}, ErrUnparsable},

		{"at the limit", padJSON(`{"mcpServers":{"good":{"command":"npx"}}}`, maxMCPConfigSize), []MCPServer{good}, nil},
		{"too large", padJSON(`{"mcpServers":{"good":{"command":"npx"}}}`, maxMCPConfigSize+1), nil, safeio.ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, file, tt.config)
			assertServers(t, res.MCPServers, tt.want)
			assertOneError(t, res, file, tt.wantErr)
		})
	}
}

// Claude Code keeps the servers of every project in one file.
func TestInventoryMCPClaudeState(t *testing.T) {
	const file = ".claude.json"
	good := MCPServer{Name: "good", Command: "npx", Package: unknownNPM, Source: file, Project: "/p"}
	other := MCPServer{Name: "x", Command: "node", Source: file, Project: "/p"}
	tests := []struct {
		name    string
		config  string
		want    []MCPServer
		wantErr error
	}{
		{"project", `{"projects":{"/p":{"mcpServers":{"good":{"command":"npx"}}}}}`, []MCPServer{good}, nil},
		{"project and user", `{"projects":{"/p":{"mcpServers":{"good":{"command":"npx"}}}},"mcpServers":{"good":{"command":"npx"}}}`,
			[]MCPServer{{Name: "good", Command: "npx", Package: unknownNPM, Source: file}, good}, nil},
		{"project not an object", `{"projects":{"/q":1,"/p":{"mcpServers":{"good":{"command":"npx"}}}}}`, []MCPServer{good}, ErrIncomplete},
		{"projects not an object", `{"projects":[]}`, nil, ErrIncomplete},
		{"duplicate project", `{"projects":{"/p":{"mcpServers":{"x":{"command":"node"}}},"/p":{"mcpServers":{"good":{"command":"npx"}}}}}`, []MCPServer{good, other}, nil},
		{"duplicate project without servers", `{"projects":{"/p":{"mcpServers":{"x":{"command":"node"}}},"/p":{}}}`, []MCPServer{other}, nil},
		{"duplicate projects", `{"projects":{"/q":{"mcpServers":{"x":{"command":"node"}}}},"projects":{"/p":{"mcpServers":{"good":{"command":"npx"}}}}}`,
			[]MCPServer{good, {Name: "x", Command: "node", Source: file, Project: "/q"}}, nil},
		{"long folder", `{"projects":{"` + strings.Repeat("a", maxMCPValueSize) + `":{"mcpServers":{"good":{"command":"npx"}}}}}`,
			[]MCPServer{{Name: "good", Command: "npx", Package: unknownNPM, Source: file, Project: strings.Repeat("a", maxMCPValueSize)}}, nil},
		{"huge folder", `{"projects":{"` + strings.Repeat("a", maxMCPValueSize+1) + `":{"mcpServers":{"good":{"command":"npx"}}}}}`,
			[]MCPServer{{Name: "good", Command: "npx", Package: unknownNPM, Source: file, Project: "…"}}, nil},
		{"cut short", `{"projects":{"/p":{"mcpServers":{"good":{"command":"npx"}`, []MCPServer{good}, ErrUnparsable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, file, tt.config)
			assertServers(t, res.MCPServers, tt.want)
			assertOneError(t, res, file, tt.wantErr)
		})
	}
	// Its older name is read the same way.
	res := scanFile(t, ".claude/.config.json", tests[0].config)
	assertServers(t, res.MCPServers, []MCPServer{{Name: "good", Command: "npx", Package: unknownNPM, Source: ".claude/.config.json", Project: "/p"}})
	for _, config := range []string{`{"Projects":{}}`, `{"projects":{"/p":{"MCPServers":{}}}}`} {
		assertOneError(t, scanFile(t, file, config), file, ErrIncomplete)
	}
	// No other tool's file has projects.
	res = scanFile(t, ".cursor/mcp.json", tests[0].config)
	assertServers(t, res.MCPServers, nil)
}

// A plugin's .mcp.json may hold its servers without "mcpServers" around them.
func TestInventoryMCPUnwrapped(t *testing.T) {
	const file = "plugin/.mcp.json"
	good := MCPServer{Name: "good", Command: "npx", Package: unknownNPM, Source: file}
	tests := []struct {
		name    string
		config  string
		want    []MCPServer
		wantErr error
	}{
		{"servers", `{"good":{"command":"npx"},"web":{"url":"https://a.example"}}`,
			[]MCPServer{good, {Name: "web", URL: "https://a.example", Source: file}}, nil},
		{"not all servers", `{"$schema":"x","meta":{"a":1},"good":{"command":"npx"}}`, []MCPServer{good}, nil},
		{"mcpServers wins", `{"x":{"command":"node"},"mcpServers":{"good":{"command":"npx"}},"y":{"command":"node"}}`, []MCPServer{good}, nil},
		// It has no program only if the variable isn't set.
		{"blank default", `{"sh":{"command":"${SHELL:-}"},"web":{"url":"${WEB_URL:- }"}}`, []MCPServer{
			{Name: "sh", Command: "${SHELL}", Source: file},
			{Name: "web", URL: "${WEB_URL}", Source: file},
		}, nil},
		// Claude Code takes these for no mcpServers, wherever they are.
		{"mcpServers is null", `{"mcpServers":null,"good":{"command":"npx"}}`, []MCPServer{good}, nil},
		{"mcpServers is null at the end", `{"good":{"command":"npx"},"mcpServers":null}`, []MCPServer{good}, nil},
		{"last mcpServers is null", `{"mcpServers":{},"good":{"command":"npx"},"mcpServers":null}`, []MCPServer{good}, nil},
		{"mcpServers is false", `{"mcpServers":false,"good":{"command":"npx"}}`, []MCPServer{good}, ErrIncomplete},
		{"mcpServers is 0", `{"good":{"command":"npx"},"mcpServers":0}`, []MCPServer{good}, ErrIncomplete},
		{"mcpServers is blank", `{"mcpServers":"","good":{"command":"npx"}}`, []MCPServer{good}, ErrIncomplete},
		{"mcpServers is empty", `{"x":{"command":"node"},"mcpServers":{}}`, nil, nil},
		{"cut short", `{"good":{"command":"npx"},`, []MCPServer{good}, ErrUnparsable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, file, tt.config)
			assertServers(t, res.MCPServers, tt.want)
			assertOneError(t, res, file, tt.wantErr)
		})
	}
}

// A crafted file can't make the result grow without bound.
func TestInventoryMCPTooManyServers(t *testing.T) {
	const file = ".cursor/mcp.json"
	config := func(n int) string {
		var b strings.Builder
		b.WriteString(`{"mcpServers":{"0":{"command":"npx"}`)
		for i := 1; i < n; i++ {
			fmt.Fprintf(&b, `,"%d":{"command":"npx"}`, i)
		}
		return b.String() + "}}"
	}
	res := scanFile(t, file, config(maxMCPServers))
	if len(res.MCPServers) != maxMCPServers {
		t.Errorf("got %d servers, want %d", len(res.MCPServers), maxMCPServers)
	}
	assertOneError(t, res, file, nil)

	res = scanFile(t, file, config(maxMCPServers+1))
	if len(res.MCPServers) != maxMCPServers {
		t.Errorf("got %d servers, want the first %d", len(res.MCPServers), maxMCPServers)
	}
	assertOneError(t, res, file, ErrIncomplete)
}

// Looking at a value takes time, so long ones use up a file's limit sooner.
func TestParseMCPConfigTooMuchText(t *testing.T) {
	long := strings.Repeat("a", maxMCPValueSize-1)
	// The last value isn't looked at, so it takes nothing.
	config := fmt.Sprintf(`{"mcpServers":{"1":{"command":%q},"2":{"url":%q},"":{"url":%q}}}`, long, long, long+"aa")
	want := []MCPServer{{Name: "1", Command: long}, {Name: "2", URL: "…"}, {URL: "…"}}

	limits := mcpLimits{servers: 3, text: 2 * maxMCPValueSize}
	servers, err := parseMCPConfig(t.Context(), []byte(config), "mcp.json", &limits)
	assertServers(t, servers, want)
	if err != nil {
		t.Errorf("got error %v, want none", err)
	}
	if limits != (mcpLimits{}) {
		t.Errorf("%+v is left, want nothing", limits)
	}

	limits = mcpLimits{servers: 3, text: 2*maxMCPValueSize - 1}
	servers, err = parseMCPConfig(t.Context(), []byte(config), "mcp.json", &limits)
	assertServers(t, servers, want[:1])
	if !errors.Is(err, ErrIncomplete) {
		t.Errorf("got error %v, want ErrIncomplete", err)
	}
}

// The names in a server's environment are looked at too, and there can be
// millions.
func TestParseMCPConfigTooMuchEnvironment(t *testing.T) {
	const name = `"0123456789"`
	config := `{"mcpServers":{"a":{"command":"x","args":["12345"],"env":{` + name + `:1,` + name + `:1}}}}`
	for _, tt := range []struct {
		text    int
		wantErr error
	}{{29, nil}, {28, ErrIncomplete}, {17, ErrIncomplete}, {4, ErrIncomplete}} {
		limits := mcpLimits{servers: 1, text: tt.text}
		_, err := parseMCPConfig(t.Context(), []byte(config), "mcp.json", &limits)
		if !errors.Is(err, tt.wantErr) {
			t.Errorf("with %d bytes: got error %v, want %v", tt.text, err, tt.wantErr)
		}
	}
}

func TestMCPPrograms(t *testing.T) {
	tests := []struct{ command, want string }{
		{"npx", "npx"},
		{" npx\n", "npx"},
		{"/usr/local/bin/my-server_1.2", "/usr/local/bin/my-server_1.2"},
		{"../node_modules/@scope/x/bin.js", "../node_modules/@scope/x/bin.js"},
		{`C:\Users\José\npx.cmd`, `C:\Users\José\npx.cmd`},
		{"c:/tools/npx.cmd", "c:/tools/npx.cmd"},
		{`"C:\tools\x.exe"`, `C:\tools\x.exe`},
		{"~/bin/x", "~/bin/x"},
		{"$HOME/bin/x", "$HOME/bin/x"},
		{`%APPDATA%\npm\x.cmd`, `%APPDATA%\npm\x.cmd`},
		// Folders whose name is known to hold a space.
		{`C:\Program Files\nodejs\npx.cmd`, `C:\Program Files\nodejs\npx.cmd`},
		{`C:\Program Files (x86)\x\y.exe`, `C:\Program Files (x86)\x\y.exe`},
		{"/Users/me/Library/Application Support/x/y", "/Users/me/Library/Application Support/x/y"},
		// Any other space can be where the arguments start.
		{`C:\Users\Jo Doe\npx.cmd`, `C:\Users\Jo…`},
		{"npx -y pkg --token FAKE-npm-token-0000", "npx…"},
		{"npx\t--token\tFAKE-npm-token-0000", "npx…"},
		{"npx\u00a0FAKE-npm-token-0000", "npx…"},
		{`"C:\tools\x.exe" --token FAKE-npm-token-0000`, `C:\tools\x.exe…`},
		{`C:\Program Files\x.exe FAKE-npm-token-0000`, `C:\Program Files\x.exe…`},
		{"TOKEN=FAKE-npm-token-0000 npx", "TOKEN…"},
		{"--token=FAKE-npm-token-0000", "--token…"},
		{"npx:FAKE-npm-token-0000", "npx…"},
		{"npx;FAKE-npm-token-0000", "npx…"},
		{"npx,FAKE-npm-token-0000", "npx…"},
		{"$(echo FAKE-npm-token-0000)", "$…"},
		{"https://user:FAKE-npm-token-0000@example.com", "https…"},
		{"(FAKE-npm-token-0000)", "…"},
		{"n\u200bpx", "n…"},
		{"npx\x1b[2J", "npx…"},
		// Variables, whose default value can be a secret.
		{"${CLAUDE_PLUGIN_ROOT}/x", "${CLAUDE_PLUGIN_ROOT}/x"},
		{"${env:HOME}/x", "${env:HOME}/x"},
		{"${CLAUDE_PROJECT_DIR:-.}/x", "${CLAUDE_PROJECT_DIR}/x or ./x"},
		{"${BIN:-npx --token FAKE-npm-token-0000}", "${BIN} or npx…"},
		{"${SHELL:-}", "${SHELL}"},
		{"${BIN:- 'npx'}", "${BIN} or npx"},
		{"${A:-npx} ${B:-FAKE-npm-token-0000}", "${A}… or npx…"},
		{"./x-${TOKEN:-FAKE-npm-token-0000}/y", "./x-${TOKEN}/y"},
		{"${A:-${B:-npx}}", "…"}, // where the default ends depends on the reader
		{"./x${A:-${B}FAKE-npm-token-0000}", "…"},
		{"${A:-${B}FAKE-npm-token-0000}", "…"},
		{"./x${A:-{}FAKE-npm-token-0000}", "…"},
		{"${TOKEN", "$…"},
		{"", ""},
		{" \t", ""},
		{strings.Repeat("a", maxMCPValueSize), strings.Repeat("a", maxMCPValueSize)},
		{strings.Repeat("a", maxMCPValueSize+1), "…"},
	}
	for _, tt := range tests {
		var programs []string
		for _, line := range mcpPrograms(tt.command) {
			programs = append(programs, line.program)
		}
		if got := strings.Join(programs, " or "); got != tt.want {
			t.Errorf("mcpPrograms(%q) = %q, want %q", tt.command, got, tt.want)
		}
	}
}

func TestMCPAddresses(t *testing.T) {
	tests := []struct{ url, want string }{
		{"https://mcp.example.com/mcp", "https://mcp.example.com"},
		{"https://mcp.example.com", "https://mcp.example.com"},
		{"HTTP://localhost:3000/sse", "http://localhost:3000"},
		{"wss://mcp.example.com?x#y", "wss://mcp.example.com"},
		{"https://mcp.example.com#x", "https://mcp.example.com"},
		{"http://127.0.0.1:80/", "http://127.0.0.1:80"},
		{"http://[::1]:3000/", "http://[::1]:3000"},
		{"https://münchen.example/", "https://münchen.example"},
		{"https://user:FAKE-npm-token-0000@mcp.example.com/", "https://mcp.example.com"},
		{"https://FAKE-npm-token-0000@mcp.example.com/", "https://mcp.example.com"},
		{"https://a@FAKE-npm-token-0000@mcp.example.com/", "https://mcp.example.com"},
		{"https://mcp.example.com/s/FAKE-npm-token-0000/mcp", "https://mcp.example.com"},
		{"https://mcp.example.com/?key=FAKE-npm-token-0000", "https://mcp.example.com"},
		// Spellings that a browser's URL parser accepts, as the tools' does.
		{"https:mcp.example.com/x", "https://mcp.example.com"},
		{`https:\\mcp.example.com\x`, "https://mcp.example.com"},
		{"https:///mcp.example.com/x", "https://mcp.example.com"},
		{`https://mcp.example.com\@other.example/`, "https://mcp.example.com"},
		{" ht\ntps://mcp.exa\tmple.com/ ", "https://mcp.example.com"},
		// Variables, whose default value can be a secret.
		{"${BASE_URL}/mcp", "${BASE_URL}"},
		{"https://a${A:-${B}FAKE-npm-token-0000}.example.com", "…"},
		{"${env:BASE_URL}", "${env:BASE_URL}"},
		{"${BASE_URL:-https://mcp.example.com/x}/mcp", "${BASE_URL} or https://mcp.example.com"},
		{"${BASE_URL:-https://user:FAKE-npm-token-0000@mcp.example.com}/", "${BASE_URL} or https://mcp.example.com"},
		{"https://${HOST}:${PORT}/mcp", "https://${HOST}:${PORT}"},
		{"https://${TENANT:-FAKE-npm-token-0000}.example.com/", "https://${TENANT}.example.com"},
		// Nothing here is known to be a host.
		{"FAKE-npm-token-0000", "…"},
		{"mcp.example.com/mcp", "…"},
		{"ftp://mcp.example.com", "…"},
		// Letters that Go takes for an "s" and a "k" if it ignores case.
		{"http\u017f://mcp.example.com", "…"},
		{"https://${\u212aEY}.example.com", "…"},
		{"FAKE-npm-token-0000://mcp.example.com", "…"},
		{"https://user:FAKE-npm-token-0000", "…"},
		{"https://user:123456@", "…"},
		{"https://FAKE-npm-token-0000@", "…"},
		{"https://mcp.example.com:FAKE-npm-token-0000/", "…"},
		{"https://mcp.example.com FAKE-npm-token-0000", "…"},
		{"https://mcp%2eexample.com/", "…"},
		{"${BASE}FAKE-npm-token-0000", "…"},
		{"https://", "…"},
		{"", ""},
		{" \n", ""},
		{"https://a.example/" + strings.Repeat("a", maxMCPValueSize-18), "https://a.example"},
		{"https://" + strings.Repeat("a", maxMCPValueSize) + "@a.example", "…"},
	}
	for _, tt := range tests {
		if got := strings.Join(mcpAddresses(tt.url), " or "); got != tt.want {
			t.Errorf("mcpAddresses(%q) = %q, want %q", tt.url, got, tt.want)
		}
	}
}

// Links to one file cost nothing to make, so all of them together may have only
// what one file may. They don't take that from links to other files.
func TestInventoryMCPLinkLimits(t *testing.T) {
	dir := t.TempDir()
	var servers strings.Builder
	servers.WriteString(`{"mcpServers":{"0":{"command":"npx"}`)
	for i := 1; i < maxMCPServers/2; i++ {
		fmt.Fprintf(&servers, `,"%d":{"command":"npx"}`, i)
	}
	servers.WriteString("}}")
	big := `{"mcpServers":{}}` + strings.Repeat(" ", maxMCPConfigSize/2)
	fakemachine.WriteFiles(t, dir, map[string]string{"servers": servers.String(), "big": big, "other": `{"mcpServers":{"other":{"command":"npx"}}}`, "z/.mcp.json": servers.String()})
	writeLinks(t, dir, map[string]string{
		"a1/.mcp.json": "../servers",
		"a2/.mcp.json": "../servers",
		"a3/.mcp.json": "../servers", // no servers are left for it
		"b1/.mcp.json": "../big",
		"b2/.mcp.json": "../big", // no size is left for it
		"c1/.mcp.json": "../other",
	})

	res := scanDir(t, dir)

	// A file that isn't a link has limits of its own.
	if want := maxMCPServers + maxMCPServers/2 + 1; len(res.MCPServers) != want {
		t.Errorf("got %d servers, want %d", len(res.MCPServers), want)
	}
	if other := (MCPServer{Name: "other", Command: "npx", Package: unknownNPM, Source: "c1/.mcp.json"}); !slices.Contains(res.MCPServers, other) {
		t.Errorf("missing %+v", other)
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

// Other links aren't followed, but a configuration is often one into a dotfiles
// folder, where nothing about the file's own name says what it is. It is read or
// gives one error, and a link to an editor's folder gives one for the extensions
// that it can hide.
func TestInventoryMCPLinks(t *testing.T) {
	outside := t.TempDir()
	const config = `{"mcpServers":{"s":{"command":"npx"}}}`
	fakemachine.WriteFiles(t, outside, map[string]string{"mcp.json": config})
	server := func(source string) []MCPServer {
		return []MCPServer{{Name: "s", Command: "npx", Package: unknownNPM, Source: source}}
	}
	type errs map[string]error
	for _, tt := range []struct {
		name, link, target string
		want               []MCPServer
		wantErrs           errs
	}{
		{"file", ".cursor/mcp.json", "../dotfiles/renamed", server(".cursor/mcp.json"), nil},
		{"broken file", ".mcp.json", "dotfiles/broken", nil, errs{".mcp.json": ErrUnparsable}},
		{"file over the limit", ".mcp.json", "dotfiles/large", nil, errs{".mcp.json": safeio.ErrTooLarge}},
		{"dangling", ".mcp.json", "gone", nil, errs{".mcp.json": ErrLinkNotFollowed}},
		{"to itself", ".mcp.json", ".mcp.json", nil, errs{".mcp.json": ErrLinkNotFollowed}},
		{"out of the root", ".claude.json", "../outside", nil, errs{".claude.json": ErrLinkNotFollowed}},
		{"absolute", ".mcp.json", filepath.Join(outside, "mcp.json"), nil, errs{".mcp.json": ErrLinkNotFollowed}},
		{"file that is a folder", ".mcp.json", "dotfiles", nil, errs{".mcp.json": safeio.ErrNotRegular}},

		{"folder", ".codeium/windsurf", "../dotfiles/full", server(".codeium/windsurf/mcp_config.json"), nil},
		{"folder without one", ".codeium", "dotfiles/empty", nil, nil},
		{"folder that is a file", ".codeium", "dotfiles/renamed", nil, nil},
		{"dangling folder", ".codeium", "gone", nil, errs{".codeium": ErrLinkNotFollowed}},
		{"absolute folder", ".codeium", outside, nil, errs{".codeium": ErrLinkNotFollowed}},
		{"folder with a dangling link", ".codeium", "dotfiles/links", nil, errs{".codeium/mcp_config.json": ErrLinkNotFollowed}},
		{"folder with a dangling folder", ".codeium", "dotfiles/nested", nil, errs{".codeium/windsurf": ErrLinkNotFollowed}},

		{"editor's folder", ".cursor", "dotfiles/full", server(".cursor/mcp.json"), errs{".cursor": ErrLinkNotFollowed}},
		{"editor's folder without one", ".cursor", "dotfiles/empty", nil, errs{".cursor": ErrLinkNotFollowed}},
		{"dangling editor's folder", ".cursor", "gone", nil, errs{".cursor": ErrLinkNotFollowed}},
		{"absolute editor's folder", ".devin", outside, nil, errs{".devin": ErrLinkNotFollowed}},

		{"Cursor plugin", ".cursor/plugins/local/x", "../../../dotfiles/full", server(".cursor/plugins/local/x/mcp.json"), nil},
		{"Cursor plugin outside", ".cursor/plugins/local/x", outside, nil, errs{".cursor/plugins/local/x": ErrLinkNotFollowed}},
		// The plugins in these would have to be listed, and links only opened.
		{"Cursor's plugins", ".cursor/plugins", "../dotfiles/empty", nil, errs{".cursor/plugins": ErrLinkNotFollowed}},
		{"Cursor's local plugins", ".cursor/plugins/local", "../../dotfiles/empty", nil, errs{".cursor/plugins/local": ErrLinkNotFollowed}},
		{"versions of a Cursor plugin", ".cursor/plugins/cache/m/p", "../../../../dotfiles/empty", nil, errs{".cursor/plugins/cache/m/p": ErrLinkNotFollowed}},
		{"Cursor plugin in bin", ".cursor/plugins/cache/m/bin/v", "../../../../../dotfiles/full", server(".cursor/plugins/cache/m/bin/v/mcp.json"), nil},
		{"versions of a Cursor plugin in bin", ".cursor/plugins/cache/bin/claude", "../../../../dotfiles/empty", nil, errs{".cursor/plugins/cache/bin/claude": ErrLinkNotFollowed}},
		// The scan doesn't look for packages behind these.
		{"packages beside Cursor plugins", ".cursor/plugins/cache/m/p/node_modules", "../../../../../dotfiles/full", server(".cursor/plugins/cache/m/p/node_modules/mcp.json"), errs{".cursor/plugins/cache/m/p/node_modules": ErrLinkNotFollowed}},
		{"requirements beside Cursor plugins", ".cursor/plugins/cache/m/p/requirements.txt", "../../../../../dotfiles/renamed", nil, errs{".cursor/plugins/cache/m/p/requirements.txt": ErrLinkNotFollowed}},
		{"folder in bin", "bin/.codeium", "../dotfiles/full", server("bin/.codeium/mcp_config.json"), nil},
		{"Claude Code's folder", ".claude", "dotfiles/empty", nil, nil},
		{"Claude Code's folder outside", ".claude", outside, nil, errs{".claude": ErrLinkNotFollowed}},

		{"program", ".local/bin/claude", filepath.Join(outside, "mcp.json"), nil, nil},
		{"other program", ".local/bin/devin", filepath.Join(outside, "mcp.json"), nil, nil},
		{"configuration in bin", "bin/.mcp.json", "../dotfiles/renamed", server("bin/.mcp.json"), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			fakemachine.WriteFiles(t, dir, map[string]string{
				"dotfiles/renamed":              config,
				"dotfiles/broken":               "{",
				"dotfiles/full/mcp.json":        config,
				"dotfiles/full/mcp_config.json": config,
				"dotfiles/empty/x":              "",
			})
			if err := os.WriteFile(filepath.Join(dir, "dotfiles", "large"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(filepath.Join(dir, "dotfiles", "large"), maxMCPConfigSize+1); err != nil {
				t.Fatal(err)
			}
			writeLinks(t, dir, map[string]string{
				tt.link:                          tt.target,
				"dotfiles/links/mcp_config.json": "gone",
				"dotfiles/nested/windsurf":       "gone",
			})

			res := scanDir(t, dir)

			assertServers(t, res.MCPServers, tt.want)
			if len(res.Errors) != len(tt.wantErrs) {
				t.Errorf("Errors = %v, want %v", res.Errors, tt.wantErrs)
			}
			for _, e := range res.Errors {
				if want := tt.wantErrs[e.Path]; want == nil || !errors.Is(e, want) {
					t.Errorf("unexpected error %v", e)
				}
			}
		})
	}
}

// Following a link takes time even if it leads to no configuration, so only so
// many are tried. The rest are reported, one error for each link.
func TestInventoryMCPTooManyLinks(t *testing.T) {
	// Each is tried itself, and then for the four configurations it could hold.
	const allowed = maxMCPLinks / 5
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{"empty/x": ""})
	links := map[string]string{"q/.cursor": "../empty"} // could also hide extensions
	for i := range allowed + 1 {
		links[fmt.Sprintf("p%03d/.codeium", i)] = "../empty"
	}
	writeLinks(t, dir, links)

	res := scanDir(t, dir)

	want := []string{fmt.Sprintf("p%03d/.codeium", allowed), "q/.cursor"}
	if len(res.Errors) != len(want) {
		t.Fatalf("got %d errors, want %d: %v", len(res.Errors), len(want), res.Errors)
	}
	for i, e := range res.Errors {
		if e.Path != want[i] || !errors.Is(e, ErrLinkNotFollowed) {
			t.Errorf("got error %v, want ErrLinkNotFollowed for %s", e, want[i])
		}
	}
}

// sizedInfo describes a file that has another size by the time it is read.
type sizedInfo struct {
	fs.FileInfo
	size int64
}

func (i sizedInfo) Size() int64 { return i.size }

// A file can grow after its size was checked. That must not decide how much
// memory is taken for it.
func TestMCPConfigGrown(t *testing.T) {
	file := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	const config = `{"mcpServers":{"s":{"command":"npx"}}}`
	found := mcpServers{}
	_, err = runExtract(t.Context(), mcpConfig{found: found}, &filesystem.ScanInput{
		Path: "mcp.json", Info: sizedInfo{info, math.MaxInt64 - bytes.MinRead}, Reader: strings.NewReader(config)})
	if len(found) != 1 || err != nil {
		t.Errorf("got %v and error %v, want one server and none", found, err)
	}

	// What is read through links counts, not the size from before.
	links := &mcpLinks{targets: []*mcpLinkTarget{{info: info, size: int64(len(config)) - 1, limits: fullMCPLimits}}}
	for _, want := range []error{nil, ErrIncomplete} {
		_, err := runExtract(t.Context(), mcpConfig{found: found, links: links}, &filesystem.ScanInput{
			Path: "mcp.json", Info: info, Reader: strings.NewReader(config)})
		if !errors.Is(err, want) {
			t.Errorf("got error %v, want %v", err, want)
		}
	}
}

// A scan that is cancelled doesn't wait for the rest of a large file.
func TestParseMCPConfigCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	limits := fullMCPLimits
	servers, err := parseMCPConfig(ctx, []byte(`{"mcpServers":{"a":{"command":"npx"}}}`), ".mcp.json", &limits)
	if len(servers) != 0 || !errors.Is(err, context.Canceled) {
		t.Errorf("got %v and error %v, want none and context.Canceled", servers, err)
	}
}

// However long a file's strings are and however deep they are, reading it takes
// only a few times its size. The parser's copies of them would add up to between
// 14 and 67 times that.
func TestParseMCPConfigMemory(t *testing.T) {
	const size = 4 << 20
	long := strings.Repeat("\xff", size) // each byte becomes three
	open := `{"` + strings.Repeat("\xff", 6*maxMCPValueSize) + `":`
	deep := strings.Repeat(open, size/len(open))
	for _, tt := range []struct {
		name, config string
		want         []MCPServer
	}{
		{"command", `{"mcpServers":{"a":{"command":"` + long + `"}}}`, []MCPServer{{Name: "a", Command: "…"}}},
		{"url", `{"mcpServers":{"a":{"url":"` + long + `"}}}`, []MCPServer{{Name: "a", URL: "…"}}},
		{"argument", `{"mcpServers":{"a":{"command":"npx","args":["` + long + `"]}}}`, []MCPServer{{Name: "a", Command: "npx", Package: unknownNPM}}},
		{"name", `{"mcpServers":{"` + long + `":{"command":"x"}}}`, []MCPServer{{Name: "…", Command: "x"}}},
		{"other key", `{"` + long + `":1}`, nil},
		{"name in a file that is cut short", `{"mcpServers":{"` + long + `":{"command":"x"`, []MCPServer{{Name: "…", Command: "x"}}},
		{"folder in a broken file", `{"projects":{"` + long + `":{"mcpServers":{"a":{"command":"x"}x`, []MCPServer{{Name: "a", Command: "x", Project: "…"}}},
		{"deep keys in a file that is cut short", deep, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := []byte(tt.config)
			limits := fullMCPLimits
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			servers, _ := parseMCPConfig(t.Context(), config, ".claude.json", &limits)
			runtime.ReadMemStats(&after)
			assertServers(t, servers, tt.want)
			if got := after.TotalAlloc - before.TotalAlloc; got > 4*size {
				t.Errorf("parsing %d bytes allocated %d", len(config), got)
			}
		})
	}
}

// The walk asks this about every file on the disk.
func TestMCPConfigFileRequiredAllocations(t *testing.T) {
	for _, p := range []string{"src/README.md", "node_modules/a/package.json", ".cursor/plugins/cache/x/package.json"} {
		api := newFileAPI(p, nil)
		if n := testing.AllocsPerRun(100, func() {
			if (mcpConfig{}).FileRequired(api) {
				t.Errorf("%s is wanted", p)
			}
		}); n != 0 {
			t.Errorf("FileRequired(%s) allocates %v times, want 0", p, n)
		}
	}
}
