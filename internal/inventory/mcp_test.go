package inventory

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/affectd/affectd/internal/fakemachine"
	"github.com/affectd/affectd/internal/safeio"
)

var mcpFixture = filepath.Join("..", "..", "testdata", "fixtures", "mcp-configs")

// mcpFixtureServers is every server in testdata/fixtures/mcp-configs/, a fake
// home directory. The fixture's .vscode/mcp.json isn't here: it belongs to
// VS Code, whose servers aren't read.
var mcpFixtureServers = []MCPServer{
	{Name: "My Notes", Command: "/Users/fake-user/Library/Application Support/FakeNotes/server", Source: "Library/Application Support/Claude/claude_desktop_config.json"},
	{Name: "browser", Command: "node", Source: ".cursor/mcp.json"},
	// One name in two projects is two servers.
	{Name: "database", Command: "/opt/fake-tools/bin/db-server", Source: ".claude.json", Project: "/home/fake-user/projects/api"},
	{Name: "database", Command: "uvx", Source: ".claude.json", Project: "/home/fake-user/projects/shop"},
	{Name: "disabled-one", Command: "docker", Source: ".codeium/windsurf/mcp_config.json"},
	{Name: "docs", URL: "http://localhost:3000", Source: "projects/shop/.cursor/mcp.json"},
	{Name: "files", Command: "/opt/fake-tools/bin/files-server", Source: ".config/Claude/claude_desktop_config.json"},
	{Name: "files", Command: `C:\Program Files\nodejs\npx.cmd`, Source: "AppData/Roaming/Claude/claude_desktop_config.json"},
	{Name: "github", URL: "https://mcp.example.com", Source: ".claude.json"},
	{Name: "notes", URL: "https://notes.example.com", Source: ".config/devin/mcp_config.json"},
	{Name: "one-line", Command: "API_KEY…", Source: "projects/shop/.mcp.json"},
	{Name: "payments", URL: "https://payments.example.com", Source: "projects/shop/.mcp.json"},
	// A plugin may leave out the "mcpServers" around its servers.
	{Name: "plugin-db", Command: "${CLAUDE_PLUGIN_ROOT}/servers/db-server", Source: ".claude/plugins/cache/fake-market/fake-plugin/1.0.0/.mcp.json"},
	{Name: "scripts", Command: "./tools/mcp.sh", Source: "projects/shop/.mcp.json"},
	{Name: "search", URL: "https://search.example.com", Source: ".codeium/windsurf/mcp_config.json"},
	{Name: "tickets", Command: "npx", Source: ".claude.json"},
	{Name: "tools", Command: "python", Source: "projects/shop/.devin/mcp_config.json"},
	{Name: "tools", Command: "python", Source: "projects/shop/.devin/mcp_config.local.json"},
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
	for _, s := range got {
		if !slices.Contains(want, s) {
			t.Errorf("unexpected %+v", s)
		}
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("missing %+v", w)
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
		"Library/Application Support/Claude/claude_desktop_config.json",
		"AppData/Roaming/Claude/claude_desktop_config.json",
		".config/Claude/claude_desktop_config.json",
		".cursor/mcp.json",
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
		"cased/.Cursor/Mcp.json",
	}
	dir := t.TempDir()
	files := map[string]string{}
	var want []MCPServer
	for _, name := range read {
		files[name] = config
		want = append(want, MCPServer{Name: "s", Command: "npx", Source: name})
	}
	slices.SortFunc(want, func(a, b MCPServer) int { return strings.Compare(a.Source, b.Source) })
	for _, name := range []string{
		"mcp.json",
		"a/mcp.json",
		".vscode/mcp.json",
		"cursor/mcp.json",
		".cursor/a/mcp.json",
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
	good := MCPServer{Name: "good", Command: "npx", Source: file}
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
		{"no name", `{"mcpServers":{"":{"command":"npx"}}}`, []MCPServer{{Command: "npx", Source: file}}, nil},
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

		// The tools read keys exactly as written.
		{"other-case keys", `{"mcpServers":{"good":{"command":"npx","Command":"node","URL":"https://a.example"}},"MCPServers":{"x":{"command":"node"}}}`, []MCPServer{good}, nil},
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
			[]MCPServer{{Name: "https://a.example", Command: "npx", Source: file}}, nil},
		{"huge name", `{"mcpServers":{"` + strings.Repeat("a", maxMCPValueSize+1) + `":{"command":"npx"}}}`,
			[]MCPServer{{Name: "…", Command: "npx", Source: file}}, nil},
		{"escaped keys", `{"mcp\u0053ervers":{"g\u006fod":{"c\u006fmmand":"npx"}}}`, []MCPServer{good}, nil},

		{"comments", "// a\n{/* b */\"mcpServers\"/**/:{//c\r\n\"good\":{\"command\":\"npx\"}}}// d", []MCPServer{good}, nil},
		{"trailing commas", `{"x":[1,2,],"mcpServers":{"good":{"command":"npx",},/* a */} , // b` + "\n}", []MCPServer{good}, nil},
		{"comment marks in a string", `{"x":"/*","y":"\"//,}","mcpServers":{"good":{"command":"npx"}},"z":"*/"}`, []MCPServer{good}, nil},
		{"commented out", `{"mcpServers":{/* "x":{"command":"node"}, */"good":{"command":"npx"}}}`, []MCPServer{good}, nil},
		// Where such a comment ends depends on the tool, so what is in it
		// can't be told.
		{"comment with a line separator", "{// \u2028\"mcpServers\":{\"x\":{\"command\":\"npx\"}},\n}", nil, ErrUnparsable},
		{"comment with a carriage return", "{// \r\"mcpServers\":{\"x\":{\"command\":\"npx\"}},\n}", nil, ErrUnparsable},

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
	good := MCPServer{Name: "good", Command: "npx", Source: file, Project: "/p"}
	other := MCPServer{Name: "x", Command: "node", Source: file, Project: "/p"}
	tests := []struct {
		name    string
		config  string
		want    []MCPServer
		wantErr error
	}{
		{"project", `{"projects":{"/p":{"mcpServers":{"good":{"command":"npx"}}}}}`, []MCPServer{good}, nil},
		{"project and user", `{"projects":{"/p":{"mcpServers":{"good":{"command":"npx"}}}},"mcpServers":{"good":{"command":"npx"}}}`,
			[]MCPServer{{Name: "good", Command: "npx", Source: file}, good}, nil},
		{"project not an object", `{"projects":{"/q":1,"/p":{"mcpServers":{"good":{"command":"npx"}}}}}`, []MCPServer{good}, ErrIncomplete},
		{"projects not an object", `{"projects":[]}`, nil, ErrIncomplete},
		{"duplicate project", `{"projects":{"/p":{"mcpServers":{"x":{"command":"node"}}},"/p":{"mcpServers":{"good":{"command":"npx"}}}}}`, []MCPServer{good, other}, nil},
		{"duplicate project without servers", `{"projects":{"/p":{"mcpServers":{"x":{"command":"node"}}},"/p":{}}}`, []MCPServer{other}, nil},
		{"duplicate projects", `{"projects":{"/q":{"mcpServers":{"x":{"command":"node"}}}},"projects":{"/p":{"mcpServers":{"good":{"command":"npx"}}}}}`,
			[]MCPServer{good, {Name: "x", Command: "node", Source: file, Project: "/q"}}, nil},
		{"huge folder", `{"projects":{"` + strings.Repeat("a", maxMCPValueSize+1) + `":{"mcpServers":{"good":{"command":"npx"}}}}}`,
			[]MCPServer{{Name: "good", Command: "npx", Source: file, Project: "…"}}, nil},
		{"cut short", `{"projects":{"/p":{"mcpServers":{"good":{"command":"npx"}`, []MCPServer{good}, ErrUnparsable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, file, tt.config)
			assertServers(t, res.MCPServers, tt.want)
			assertOneError(t, res, file, tt.wantErr)
		})
	}
	// No other tool's file has projects.
	res := scanFile(t, ".cursor/mcp.json", tests[0].config)
	assertServers(t, res.MCPServers, nil)
}

// A plugin's .mcp.json may hold its servers without "mcpServers" around them.
func TestInventoryMCPUnwrapped(t *testing.T) {
	const file = "plugin/.mcp.json"
	good := MCPServer{Name: "good", Command: "npx", Source: file}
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

func TestMCPProgram(t *testing.T) {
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
		{"${CLAUDE_PROJECT_DIR:-.}/x", "./x"},
		{"${BIN:-npx --token FAKE-npm-token-0000}", "npx…"},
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
		if got := mcpProgram(tt.command); got != tt.want {
			t.Errorf("mcpProgram(%q) = %q, want %q", tt.command, got, tt.want)
		}
	}
}

func TestMCPAddress(t *testing.T) {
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
		{"${BASE_URL:-https://mcp.example.com/x}/mcp", "https://mcp.example.com"},
		{"https://${HOST}:${PORT}/mcp", "https://${HOST}:${PORT}"},
		{"https://${TENANT:-FAKE-npm-token-0000}.example.com/", "https://${TENANT}.example.com"},
		// Nothing here is known to be a host.
		{"FAKE-npm-token-0000", "…"},
		{"mcp.example.com/mcp", "…"},
		{"ftp://mcp.example.com", "…"},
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
		if got := mcpAddress(tt.url); got != tt.want {
			t.Errorf("mcpAddress(%q) = %q, want %q", tt.url, got, tt.want)
		}
	}
}
