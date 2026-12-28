package inventory

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

const testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// A package is recorded only if the launcher can't take the arguments in any
// other way. Whatever isn't clear is unknown, never a guess.
func TestLaunchedPackage(t *testing.T) {
	npm := func(name, version string) MCPPackage { return MCPPackage{NPM, name, version} }
	pypi := func(name, version string) MCPPackage { return MCPPackage{PyPI, name, version} }
	image := func(name, version string) MCPPackage { return MCPPackage{Docker, name, version} }
	tests := []struct {
		program string
		args    string // separated by "|", since none has one
		want    MCPPackage
	}{
		{"npx", "server-files", npm("server-files", "")},
		{"npx", "-y|@scope/server.js|/home/me", npm("@scope/server.js", "")},
		{"npx", "-y|server-files@1.2.3", npm("server-files", "1.2.3")},
		{"npx", "-y|@scope/server@1.2.3-beta.1", npm("@scope/server", "1.2.3-beta.1")},
		{"npx", "--yes|--quiet|--|server-files|--package=other", npm("server-files", "")},
		{"/usr/local/bin/npx", "server-files", npm("server-files", "")},
		{`C:\Program Files\nodejs\NPX.CMD`, "server-files", npm("server-files", "")},
		// These don't say which version it will be.
		{"npx", "server-files@latest", npm("server-files", "")},
		{"npx", "server-files@^1.2.3", npm("server-files", "")},
		{"npx", "server-files@1.2", npm("server-files", "")},
		{"npx", "server-files@01.2.3", npm("server-files", "")},
		{"npx", "server-files@1.2.3+build", npm("server-files", "")},
		// npm takes these for tags, which can be moved to another version.
		{"npx", "server-files@1.2.3-a..b", npm("server-files", "")},
		{"npx", "server-files@1.2.3-beta.", npm("server-files", "")},
		{"npx", "server-files@1.2.3-01", npm("server-files", "")},
		{"npx", "server-files@99999999999999999999.0.0", npm("server-files", "")},
		// A capital letter is rare in a version and common in a credential.
		{"npx", "server-files@1.2.3-FAKE", npm("server-files", "")},

		{"npx", "", unknownNPM},
		{"npx", "-y", unknownNPM},
		{"npx", "--", unknownNPM},
		{"npx", "-y|FAKE-npm-token-0000", unknownNPM},
		{"npx", "-y||server-files", unknownNPM},
		{"npx", "--api-key|server-files", unknownNPM},
		{"npx", "--registry|https://a.example|server-files", unknownNPM},
		{"npx", "--pack=other|server-files", unknownNPM}, // npm takes it for --package
		{"npx", "--yes=false|server-files", unknownNPM},
		{"npx", "-yq|server-files", unknownNPM},
		{"npx", "-p=other|server-files", unknownNPM},
		{"npx", "-c|server-files", unknownNPM},
		// npx goes on reading options after this one's next argument.
		{"npx", "--no|server-files|--yes|--package=other", unknownNPM},
		// This package is downloaded, though the program can be from the system or
		// the project.
		{"npx", "-p|server-files@1.0.0|server-files", npm("server-files", "1.0.0")},
		{"npx", "-y|--package=@types/node|--|node|./x.js", npm("@types/node", "")},
		{"npx", "--package|server-files", npm("server-files", "")},
		{"npx", "-p|server-files|other@1.0.0|-p|x", npm("server-files", "")},
		{"npx", "-p|./server-files|server-files", unknownNPM},
		{"npx", "-p|FAKE-npm-token-0000|server-files", unknownNPM},
		{"npx", "--package=|server-files", unknownNPM},
		{"npx", "-p|--package=a|server-files", unknownNPM},
		// Another option could change where it is from. A variable can be one.
		{"npx", "-p|server-files|--registry=https://a.example|x", unknownNPM},
		{"npx", "-p|server-files|${X:---package=other}|server-files", unknownNPM},
		{"npx", "-p|server-files||x", unknownNPM},
		{"npx", "-p|server-files|%X%|x", unknownNPM},
		{"npx", "-p|server-files|-p|" + leftOut, unknownNPM}, // so there can be more options
		{"npx", "-p", unknownNPM},
		{"npx", "server-files@npm:other@1.0.0", unknownNPM},
		{"npx", "user/repository", unknownNPM},
		{"npx", "github:user/repository", unknownNPM},
		{"npx", "server-files@https://a.example/x.tgz", unknownNPM},
		{"npx", "https://a.example/x.tgz", unknownNPM},
		{"npx", ".", unknownNPM},
		{"npx", "./server-files", unknownNPM},
		{"npx", "server-files.tgz", unknownNPM},
		{"npx", "server-files@1.0.0-x.tgz", unknownNPM},
		{"npx", "server-files@./x", unknownNPM},
		{"npx", "server-files@.", unknownNPM},
		{"npx", "server-files@", unknownNPM},
		{"npx", "${PACKAGE}", unknownNPM},
		{"npx", "${PACKAGE:-server-files}", unknownNPM},
		{"npx", "server-files\n", unknownNPM},
		{"npx", strings.Repeat("a", 300), unknownNPM},
		// It is more likely a key than a name.
		{"npx", "0123456789abcdef0123456789abcdef", unknownNPM},
		{"npx", "01234567-89ab-4def-8123-456789abcdef", unknownNPM},
		{"npx", "0fake0token0with0thirty0chars0", unknownNPM},
		{"npx", "server-files@1.0.0-0123456789abcdef", npm("server-files", "")},
		{"npx", "server-files@1.0.0-0fake0token0with0thirty0chars0", npm("server-files", "")},
		// These aren't.
		{"npx", "server-files@1.0.0-20260102030405", npm("server-files", "1.0.0-20260102030405")},
		{"npx", "a-server-with-a-name-of-many-words-2", npm("a-server-with-a-name-of-many-words-2", "")},
		{"npx", "internationalization", npm("internationalization", "")},
		// A project can bring a program of that name.
		{"/proc/self/cwd/npx", "server-files", unknownNPM},
		{"/./proc/self/cwd/npx", "server-files", unknownNPM},
		{"/usr/bin/../../work/npx", "server-files", unknownNPM},
		{`C:\x\..\npx.cmd`, "server-files", unknownNPM},
		{"//host/share/npx.cmd", "server-files", unknownNPM},
		{"/${PWD}/npx", "server-files", unknownNPM},
		{"/a/$PWD/npx", "server-files", unknownNPM},
		{`C:\%CD%\npx.cmd`, "server-files", unknownNPM},
		{"./npx", "server-files", unknownNPM},
		{"tools/npx", "server-files", unknownNPM},
		{"${CLAUDE_PROJECT_DIR}/npx", "server-files", unknownNPM},
		{`/tmp/a\npx`, "server-files", unknownNPM},
		// The command holds arguments too.
		{"npx…", "server-files", unknownNPM},

		{"uvx", "server-files", pypi("server-files", "")},
		{"uvx", "Server_Files", MCPPackage{Ecosystem: PyPI}},
		{"uvx", "server_files@1.2", pypi("server-files", "1.2")},
		{"uvx", "server-files@latest|--port|1", pypi("server-files", "")},
		{"uvx", "server-files[cli,x]==1.2.3rc1", pypi("server-files", "1.2.3rc1")},
		{"uvx", "server-files>=1.2,<2", pypi("server-files", "")},
		{"uvx", "server-files==1.*", pypi("server-files", "")},
		{"uvx", "server-files==1.2,!=1.3", pypi("server-files", "")},
		{"uvx", "--python|3.12|server_files==1.0", pypi("server-files", "1.0")},
		{"uvx", "--python=3.13.1|-p|3|server-files", pypi("server-files", "")},
		{"uvx.exe", "--isolated|server-files", pypi("server-files", "")},
		{"uvx", "python", MCPPackage{Ecosystem: PyPI}}, // not the package of that name
		{"uvx", "python3@3.12", MCPPackage{Ecosystem: PyPI}},
		{"uvx", "cpython-3", MCPPackage{Ecosystem: PyPI}},
		{"uvx", "cp312", MCPPackage{Ecosystem: PyPI}},
		{"uvx", "pyodide", MCPPackage{Ecosystem: PyPI}},
		{"uvx", "python-files", pypi("python-files", "")},
		{"uvx", "server-files@main", MCPPackage{Ecosystem: PyPI}},
		{"uvx", "--with|other|server-files", MCPPackage{Ecosystem: PyPI}},
		{"uvx", "--from|server-files|server-files", pypi("server-files", "")},
		{"uvx", "-p|3.12|--from=Server_Files==1.0|x", MCPPackage{Ecosystem: PyPI}},
		{"uvx", "-p|3.12|--from=server_files[cli]==1.0|python|x.py", pypi("server-files", "1.0")},
		{"uvx", "--from|git+https://a.example/x|server-files", MCPPackage{Ecosystem: PyPI}},
		{"uvx", "--from|server-files|--with|other|x", MCPPackage{Ecosystem: PyPI}},
		{"uvx", "--python|./tools/python|server-files", MCPPackage{Ecosystem: PyPI}},
		{"uvx", "--python=${PYTHON}|server-files", MCPPackage{Ecosystem: PyPI}},
		{"uvx", "git+https://a.example/x@1.0", MCPPackage{Ecosystem: PyPI}},
		{"uvx", "server-files @ https://a.example/x", MCPPackage{Ecosystem: PyPI}},
		{"uvx", ".", MCPPackage{Ecosystem: PyPI}},
		{"uvx", "server_files-1.0.whl", MCPPackage{Ecosystem: PyPI}},
		{"uvx", "--index-url|https://a.example|server-files", MCPPackage{Ecosystem: PyPI}},

		{"docker", "run|-i|--rm|mcp/files", image("mcp/files", "")},
		{"docker", "run|-it|-e|KEY=FAKE-key-0000|--env=B=1|-v|/a b:/c|ghcr.io/owner/files:1.2|--flag", image("ghcr.io/owner/files", "1.2")},
		{"docker", "run|--pull=always|localhost:5000/files@" + testDigest, image("localhost:5000/files", testDigest)},
		{"docker", "run|files:1.2@" + testDigest, image("files", testDigest)},
		{"docker", "run|docker.io/library/files", image("files", "")},
		{"docker", "run|index.docker.io/mcp/files:latest", image("mcp/files", "latest")},
		{"docker", "run|docker.io/library/a/b", image("library/a/b", "")},
		{"docker", "run|library/files", image("files", "")},
		{"docker", "run|files:RELEASE-1", image("files", "")},
		{"docker", "run|files:0123456789abcdef0123456789abcdef", image("files", "")},
		{"docker", "run|index.example.com/owner/files:1", image("index.example.com/owner/files", "1")},
		{"docker", "run|index.example/files", image("index.example/files", "")},
		{"docker", "run|index.files", image("index.files", "")},
		{"docker", "run|host:5000/a/files", image("host:5000/a/files", "")},
		{"docker", "run|123456789012.dkr.ecr.eu-west-1.amazonaws.com/files:1", image("123456789012.dkr.ecr.eu-west-1.amazonaws.com/files", "1")},
		{"docker", "run|host:5000:5000/files", MCPPackage{Ecosystem: Docker}},
		// Docker's short form of these looks like another registry's image.
		{"docker", "run|docker.io/ghcr.io/owner/files", MCPPackage{Ecosystem: Docker}},
		{"docker", "run|index.docker.io/docker.io/files", MCPPackage{Ecosystem: Docker}},
		{"docker", "run|docker.io/localhost/files", MCPPackage{Ecosystem: Docker}},
		// The program can be the project's.
		{"docker", "run|-v|./:/w|--entrypoint|/w/x|files", MCPPackage{Ecosystem: Docker}},
		{"docker", "", MCPPackage{Ecosystem: Docker}},
		{"docker", "run", MCPPackage{Ecosystem: Docker}},
		{"docker", "files", MCPPackage{Ecosystem: Docker}},
		{"docker", "mcp|gateway|run", MCPPackage{Ecosystem: Docker}},
		{"docker", "--context|x|run|files", MCPPackage{Ecosystem: Docker}},
		{"docker", "run|--unheard-of|files", MCPPackage{Ecosystem: Docker}},
		{"docker", "run|-eKEY=1|files", MCPPackage{Ecosystem: Docker}},
		{"docker", "run|-e|-i|files", MCPPackage{Ecosystem: Docker}},
		{"docker", "run|0123456789ab", MCPPackage{Ecosystem: Docker}}, // the start of an image's ID
		{"docker", "run|" + testDigest, MCPPackage{Ecosystem: Docker}},
		{"docker", "run|files@sha256:0123", MCPPackage{Ecosystem: Docker}},
		{"docker", "run|Files", MCPPackage{Ecosystem: Docker}},

		// The way to start npx on Windows.
		{"cmd", "/c|npx|-y|server-files@1.2.3|C:/x", npm("server-files", "1.2.3")},
		{`C:\Windows\System32\cmd.exe`, "/C|npx.cmd|server-files", npm("server-files", "")},
		{"cmd", "/c|npx -y server-files", npm("server-files", "")},
		{"cmd", "/c|docker|run|files", image("files", "")},
		{"cmd", `/c|npx|-y|server-files|C:\Users\José Fake\Documents`, npm("server-files", "")},
		{"cmd", "/c|npx|-y|server-files||x", npm("server-files", "")},
		// Without quotes around it, the second word would be the package.
		{"cmd", "/c|docker|run|-e|KEY=a other|files", MCPPackage{Ecosystem: Docker}},
		{"cmd", "/c|npx|-y|server-files|a & other", unknownNPM},
		{"cmd", "/c|npx|server-files|&|other", unknownNPM},
		{"cmd", "/c|npx -y server-files & other", unknownNPM},
		{"cmd", "/c|npx|-y|%PACKAGE%", unknownNPM},
		{"cmd", "/c|npx|-y other|server-files", unknownNPM},
		{"cmd", `/c|npx|server-files|"`, unknownNPM},
		{"cmd", "/c|.\\npx|server-files", unknownNPM},
		{"cmd", "/c|npx -y server-files\r-other", unknownNPM}, // cmd ignores "\r"
		{"cmd", "/c|npx -y\u00a0server-files other", unknownNPM},
		{"cmd", "/c|npx -y\vserver-files other", unknownNPM},
		{"cmd", "/c|npx\r|server-files", unknownNPM},
		// A launcher runs in these too, but not in the one way that is read.
		{"cmd", "/c|cmd|/c|npx|server-files", unknownNPM},
		{"cmd", "/d|/s|/c|npx|server-files", unknownNPM},
		{"cmd", "/c|call|npx|server-files", unknownNPM},
		{"cmd", "/c|cd x&&uvx server-files", MCPPackage{Ecosystem: PyPI}},
		// Not here, but which words cmd runs isn't looked at.
		{"cmd", "/c|node|npx", unknownNPM},
		{"cmd", "npx|server-files", unknownNPM},
		{"cmd", "/c", MCPPackage{}},
		{"cmd", "/c|", MCPPackage{}},
		{"cmd", "/c|node|C:/npx/server.js", MCPPackage{}},

		{"cmd", "/c|npx|-p|server-files@1.0.0|x", npm("server-files", "1.0.0")},
		{"cmd", "/c|npx|-p|server-files|-y --package=other", unknownNPM},

		// These run a package too, but which one isn't looked for.
		{"bunx", "server-files", unknownNPM},
		{`C:\Users\me\.bun\bin\bunx.EXE`, "", unknownNPM},
		{"bun", "x|server-files", unknownNPM},
		{"npm", "exec|server-files", unknownNPM},
		{"npm", "x|--|server-files", unknownNPM},
		{"npm", "exe|server-files", unknownNPM}, // npm completes it
		{"./npm", "exec|server-files", unknownNPM},
		{"uv", "tool|run|server-files", MCPPackage{Ecosystem: PyPI}},
		{"uv", "tool|uvx|server-files", MCPPackage{Ecosystem: PyPI}},
		{"cmd", "/c|npm|exec|server-files", unknownNPM},
		{"cmd", "/c|npm.cmd exec server-files", unknownNPM},
		{"cmd", "/c|bunx|server-files", unknownNPM},
		{"cmd", "/c|uv|tool|run|server-files", MCPPackage{Ecosystem: PyPI}},
		{"cmd", `/c|npm|--prefix|C:\a b|exec|server-files`, unknownNPM},
		{"cmd", `/c|npm|--prefix|C:\a (b)|exec|server-files`, unknownNPM},
		{"cmd", "/d|/s|/c|cd x && npm exec server-files", unknownNPM},
		// cmd can get these with quotes around the words or without.
		{"cmd", "/c|npm|exec server-files", unknownNPM},
		{"cmd", "/c|npm|-y exec server-files", unknownNPM},
		{"cmd", "/c|npm  exec server-files", unknownNPM},
		{"cmd", `/c|npm|--prefix=C:\Program Files\x|exec|server-files`, unknownNPM},
		{"cmd", `/c|uv|--directory=C:\Program Files\x|tool|run|server-files`, MCPPackage{Ecosystem: PyPI}},
		{"cmd", "/c|npm|${COMMAND:-exec}|server-files", unknownNPM},
		{"cmd", "/c|npm|%COMMAND%|server-files", unknownNPM},
		{"cmd", "/c|npm|" + strings.Repeat("-s|", maxMCPArgs) + leftOut, unknownNPM},
		{"cmd", "/c|uv|tool run server-files", MCPPackage{Ecosystem: PyPI}},
		{"cmd", "/c|npm|-s|" + strings.Repeat("-s ", maxMCPArgs) + "exec server-files", unknownNPM},

		// uv run installs what --with names, whatever program it then starts.
		{"uv", "run|--with|mcp[cli]|mcp|run|/x/server.py", pypi("mcp", "")},
		{"uv", "run|--frozen|--with|mcp[cli]==1.2.3|mcp|run|/x/server.py", pypi("mcp", "1.2.3")},
		{"/opt/homebrew/bin/uv", "run|--no-project|-p|3.12|--with=Server_Files|-m|server", MCPPackage{Ecosystem: PyPI}},
		{"uv", "run|--no-project|-p|3.12|--with=server_files|-m|server", pypi("server-files", "")},
		{"uv", "run|-w|server-files>=1.2,<2|--script|x.py", pypi("server-files", "")},
		{"uv", "run|--with|server-files", pypi("server-files", "")},
		{"uv", "run|--with|server-files|--|python|--with|other", pypi("server-files", "")},
		{"cmd", "/c|uv|run|--with|server-files|x.py", pypi("server-files", "")},
		// Unlike uvx, uv run takes what follows an "@" for a file or an address.
		{"uv", "run|--with|server-files@1.0|x.py", MCPPackage{Ecosystem: PyPI}},
		{"uv", "run|--with|server-files@latest|x.py", MCPPackage{Ecosystem: PyPI}},
		{"uv", "run|--with|./server-files|x.py", MCPPackage{Ecosystem: PyPI}},
		{"uv", "run|--with|a,./b|x.py", MCPPackage{Ecosystem: PyPI}},
		{"uv", "run|--with|https://a.example/x?k=1,b|x.py", MCPPackage{Ecosystem: PyPI}},
		{"uv", "run|--with|a[x,y]>=1,<2|x.py", pypi("a", "")},
		{"uv", "run|--with|a" + strings.Repeat(",b", maxMCPValueSize/2) + "|x.py", MCPPackage{Ecosystem: PyPI}},
		{"uv", "run|-p|/x/python|--with|server-files|x.py", MCPPackage{Ecosystem: PyPI}},
		{"uv", "run|-qw|server-files|x.py", MCPPackage{Ecosystem: PyPI}},
		{"uv", "run|--with||x.py", MCPPackage{Ecosystem: PyPI}},
		{"uv", "run|-wserver-files|x.py", MCPPackage{Ecosystem: PyPI}},
		{"uv", "run|--index|https://a.example|--with|server-files|x.py", MCPPackage{Ecosystem: PyPI}},
		{"uv", "run|--with|server-files|--with-editable|/x|x.py", MCPPackage{Ecosystem: PyPI}},
		{"uv", "run|--with|server-files|${OPTION}|x.py", MCPPackage{Ecosystem: PyPI}},
		{"uv", "--directory|/x|run|--with|server-files|x.py", MCPPackage{Ecosystem: PyPI}},
		{"./uv", "run|--with|server-files|x.py", MCPPackage{Ecosystem: PyPI}},
		{"cmd", "/c|cd x && uv run --with server-files x.py", MCPPackage{Ecosystem: PyPI}},
		{"cmd", "/c|cd x && uv run --with=server-files x.py", MCPPackage{Ecosystem: PyPI}},
		// Whether the script is the value of an option isn't known.
		{"uv", "run|--unknown|x.py|--with|server-files", MCPPackage{Ecosystem: PyPI}},
		{"uv", "run|-q|x.py|--with|server-files", MCPPackage{Ecosystem: PyPI}},
		// An option can come before the command, and may have a value.
		{"npm", "--yes|exec|server-files", unknownNPM},
		{"npm", "--prefix|/x|-s|exec|server-files", unknownNPM},
		{"npm", "--prefix=/x|exec|server-files", unknownNPM},
		{"npm", "--prefix|exec|exec|server-files", unknownNPM},
		{"npm", "--|exec|server-files", unknownNPM},
		// --yes takes no value, so npm goes on with it as the next argument.
		{"npm", "--yes=exec|server-files", unknownNPM},
		{"uv", "--directory|/x|tool|-q|run|server-files", MCPPackage{Ecosystem: PyPI}},
		{"uv", "--directory|tool|tool|run|server-files", MCPPackage{Ecosystem: PyPI}},
		// "run" can be the value or the command.
		{"npm", "--yes|run|exec", unknownNPM},
		// The command can be in a variable, or after the arguments that are read.
		{"npm", "${COMMAND:-exec}|server-files", unknownNPM},
		{"npm", "${A:-${B:-exec}}|server-files", unknownNPM},
		{"npm", "e${X:-xec}|server-files", unknownNPM},
		{"uv", "tool${X}|run|server-files", MCPPackage{Ecosystem: PyPI}},
		{"npm", strings.Repeat("-s|", maxMCPArgs) + leftOut, unknownNPM},
		// These don't run a package from the registry.
		{"npm", "", MCPPackage{}},
		{"npm", "start", MCPPackage{}},
		{"npm", "run|exec", MCPPackage{}},
		{"npm", "run|--silent|exec", MCPPackage{}},
		{"npm", "--|run|exec", MCPPackage{}},
		{"npm", "--prefix|${CLAUDE_PLUGIN_ROOT}|run|exec", MCPPackage{}},
		{"npm", "--prefix=/x|run|exec", MCPPackage{}},
		{"npm", "explore|x", MCPPackage{}},
		{"npm", "--yes", MCPPackage{}},
		{"bun", "run|x", MCPPackage{}},
		{"bun", "x.js", MCPPackage{}},
		{"bun", "${CLAUDE_PLUGIN_ROOT}/x", MCPPackage{}},
		{"uv", "run|server.py", MCPPackage{}},
		{"uv", "--directory|/x|run|tool|run", MCPPackage{}},
		{"uv", "--directory=tool|run|server.py", MCPPackage{}},
		{"bun", "--cwd=x|run|dev", MCPPackage{}},
		{"uv", "run|server.py|--with|server-files", MCPPackage{}},
		{"uv", "run|--frozen|server.py", MCPPackage{}},
		{"uv", "run|--with-requirements|x.txt|server.py", MCPPackage{}},
		{"uv", "pip|install|--with|server-files", MCPPackage{}},
		{"uv", "tool|install|run", MCPPackage{}},
		{"uv", "tool", MCPPackage{}},
		{"cmd", "/c|npm|run|exec", MCPPackage{}},
		{"cmd", "/c|npm|run|a exec", MCPPackage{}},
		{"cmd", "/c|npm|run a|exec", MCPPackage{}},
		{"cmd", "/c|npm run start", MCPPackage{}},
		{"cmd", "/c|npm|run start", MCPPackage{}},
		{"cmd", "/c|npm|--prefix|${CLAUDE_PLUGIN_ROOT}|start", MCPPackage{}},
		{"cmd", `/c|cd C:\x && npm start`, MCPPackage{}},
		{"cmd", "/c|uv|run|server.py", MCPPackage{}},

		{"node", "npx|server-files", MCPPackage{}},
		{"npx-server", "server-files", MCPPackage{}},
		{"${NPX}", "server-files", MCPPackage{}},
		{"…", "server-files", MCPPackage{}},
		{"", "", MCPPackage{}},
	}
	for _, tt := range tests {
		var args []string
		if tt.args != "" {
			args = strings.Split(tt.args, "|")
		}
		if got := launchedPackages(tt.program, args, true); !slices.Equal(got, []MCPPackage{tt.want}) {
			t.Errorf("launchedPackages(%q, %q) = %+v, want only %+v", tt.program, args, got, tt.want)
		}
	}
}

// Each package that --package or --from names is downloaded.
func TestLaunchedPackagesSeveral(t *testing.T) {
	a, b := MCPPackage{NPM, "a", ""}, MCPPackage{NPM, "b", "1.0.0"}
	tests := []struct {
		program, args string
		want          []MCPPackage
	}{
		{"npx", "-p|a|-p|b@1.0.0|a", []MCPPackage{a, b}},
		{"npx", "-y|--package=a|-q|--package|b@1.0.0|--|c", []MCPPackage{a, b}},
		{"cmd", "/c|npx|-p|a|-p|b@1.0.0|a", []MCPPackage{a, b}},
		{"uvx", "--from|a|--from|b|a", []MCPPackage{{PyPI, "a", ""}, {PyPI, "b", ""}}},
		{"uv", "run|--with|a==1.0|--with=b|--with|./c|python|x.py", []MCPPackage{{PyPI, "a", "1.0"}, {PyPI, "b", ""}, {Ecosystem: PyPI}}},
		{"uv", "run|--with|a,b[x,y]==1.0, c>=1,<2|--with|d|x.py", []MCPPackage{{PyPI, "a", ""}, {PyPI, "b", "1.0"}, {PyPI, "c", ""}, {PyPI, "d", ""}}},
		// One that can't be told doesn't hide the others.
		{"npx", "-p|a|-p|github:x/y|-p|b@1.0.0|a", []MCPPackage{a, unknownNPM, b}},
		{"npx", "-p|a|-p|" + strings.Repeat("a", 300) + "|a", []MCPPackage{a, unknownNPM}},
		// This makes it unclear where all of them are from.
		{"npx", "-p|a|-p|b|--registry|https://a.example|a", []MCPPackage{unknownNPM}},
		{"npx", "-p|a|-p", []MCPPackage{unknownNPM}},
	}
	for _, tt := range tests {
		if got := launchedPackages(tt.program, strings.Split(tt.args, "|"), true); !slices.Equal(got, tt.want) {
			t.Errorf("launchedPackages(%q, %q) = %+v, want %+v", tt.program, tt.args, got, tt.want)
		}
	}
}

// What else a server's entry says can change what its launcher runs.
func TestInventoryMCPPackage(t *testing.T) {
	const file = ".cursor/mcp.json"
	files := MCPPackage{Ecosystem: NPM, Name: "server-files", Version: "1.0.0"}
	tests := []struct {
		name, server string
		want         MCPPackage
		wantErr      error
	}{
		{"args first", `"args":["-y","server-files@1.0.0"],"command":"npx"`, files, nil},
		{"last args count", `"command":"npx","args":["other"],"args":["server-files@1.0.0"]`, files, nil},
		{"no args", `"command":"npx"`, unknownNPM, nil},
		{"args are null", `"command":"npx","args":null`, unknownNPM, nil},
		{"last args are null", `"command":"npx","args":["other"],"args":null`, unknownNPM, nil},
		{"args are a string", `"command":"npx","args":"server-files"`, unknownNPM, nil},
		{"args hold a number", `"command":"npx","args":[1,"server-files"]`, unknownNPM, nil},
		{"args hold a list", `"command":"npx","args":[["-y"],"server-files"]`, unknownNPM, nil},
		{"many args", `"command":"npx","args":["server-files@1.0.0"` + strings.Repeat(`,"x"`, 10*maxMCPArgs) + `]`, files, nil},
		{"too many args to check for cmd", `"command":"cmd","args":["/c","npx","server-files"` + strings.Repeat(`,"x"`, maxMCPArgs) + `,"& other"]`, unknownNPM, nil},
		{"environment", `"command":"npx","args":["server-files@1.0.0"],"env":{"KEY":"npm_config_x"}`, files, nil},
		{"npm's environment", `"env":{"npm_config_package":"other"},"command":"npx","args":["server-files@1.0.0"]`, unknownNPM, nil},
		{"npm's environment in capitals", `"command":"npx","args":["server-files@1.0.0"],"env":{"NPM_CONFIG_REGISTRY":"https://a.example"}`, unknownNPM, nil},
		{"environment isn't an object", `"command":"npx","args":["server-files@1.0.0"],"env":["npm_config_package"]`, files, nil},
		{"other-case args", `"command":"npx","args":["server-files@1.0.0"],"Args":["other"]`, unknownNPM, ErrIncomplete},
		{"other-case env", `"command":"npx","args":["server-files@1.0.0"],"ENV":{}`, unknownNPM, ErrIncomplete},
		{"other-case folder", `"command":"npx","args":["server-files@1.0.0"],"CWD":"/x"`, unknownNPM, ErrIncomplete},
		{"other-case file with the environment", `"command":"npx","args":["server-files@1.0.0"],"envfile":".env"`, unknownNPM, ErrIncomplete},
		{"other field", `"command":"npx","args":["server-files@1.0.0"],"timeout":1`, files, nil},
		// npm and uv read settings in the working folder and the home folder.
		{"folder", `"cwd":"/x","command":"npx","args":["server-files@1.0.0"]`, unknownNPM, nil},
		{"file with the environment", `"command":"npx","args":["server-files@1.0.0"],"envFile":".env"`, unknownNPM, nil},
		{"prototype", `"command":"npx","args":["server-files@1.0.0"],"__proto__":{"env":{"PATH":"x"}}`, unknownNPM, ErrIncomplete},
		// Which launcher it is can still be told.
		{"folder for cmd", `"cwd":"C:/x","command":"cmd","args":["/c","npx","server-files@1.0.0"]`, unknownNPM, nil},
		{"environment for cmd", `"command":"cmd","args":["/c","npx","server-files@1.0.0"],"env":{"PATH":"x"}`, unknownNPM, nil},
		{"folder for cmd with another program", `"cwd":"C:/x","command":"cmd","args":["/c","node","x.js"]`, MCPPackage{}, nil},
		{"folder for npm", `"cwd":"/x","command":"npm","args":["exec","server-files"]`, unknownNPM, nil},
		{"folder for npm with another command", `"cwd":"/x","command":"npm","args":["start"]`, MCPPackage{}, nil},
		{"longer than a variable's name", `"command":"npx","args":["server-files@1.0.0"],"env":{"PATH_TO_FILES":"x"}`, files, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, file, `{"mcpServers":{"s":{`+tt.server+`}}}`)
			command := "npx"
			for _, other := range []string{"cmd", "npm"} {
				if strings.Contains(tt.server, `"command":"`+other+`"`) {
					command = other
				}
			}
			assertServers(t, res.MCPServers, []MCPServer{{Name: "s", Command: command, Package: tt.want, Source: file}})
			assertOneError(t, res, file, tt.wantErr)
		})
	}

	// A command that a variable can replace is two servers. Only the one that
	// runs npx has a package.
	res := scanFile(t, file, `{"mcpServers":{"s":{"command":"${BIN:-npx}","args":["server-files@1.0.0"],"url":"https://a.example"}}}`)
	assertServers(t, res.MCPServers, []MCPServer{
		{Name: "s", URL: "https://a.example", Source: file},
		{Name: "s", Command: "${BIN}", Source: file},
		{Name: "s", Command: "npx", Package: files, Source: file},
	})
}

// A server is listed once for each package, and what is cut short is still read.
func TestInventoryMCPSeveralPackages(t *testing.T) {
	const file = ".cursor/mcp.json"
	server := func(name, version string) MCPServer {
		return MCPServer{Name: "s", Command: "npx", Package: MCPPackage{NPM, name, version}, Source: file}
	}
	res := scanFile(t, file, `{"mcpServers":{"s":{"command":"npx","args":["-p","b@1.0.0","-p","a","-p","a","-p","./c","a"]}}}`)
	assertServers(t, res.MCPServers, []MCPServer{server("", ""), server("a", ""), server("b", "1.0.0")})
	assertOneError(t, res, file, nil)

	res = scanFile(t, file, `{"mcpServers":{"s":{"command":"npm","args":["exec","server-files"`)
	assertServers(t, res.MCPServers, []MCPServer{{Name: "s", Command: "npm", Package: unknownNPM, Source: file}})
	assertOneError(t, res, file, ErrUnparsable)
}

// The command can be a whole command line. Its package is never known then, but
// that it runs one is.
func TestInventoryMCPCommandLine(t *testing.T) {
	const file = ".cursor/mcp.json"
	tests := []struct {
		command, args string
		want          string // the last one, if there are two ways to read it
		pkg           MCPPackage
	}{
		{"npx -y server-files", "", "npx…", unknownNPM},
		{"npm exec server-files", "", "npm…", unknownNPM},
		{"npm --yes", `"exec","server-files"`, "npm…", unknownNPM},
		{"'C:/Program Files/nodejs/npm.cmd' exec server-files", "", "C:/Program Files/nodejs/npm.cmd…", unknownNPM},
		{"npm --prefix 'C:/a b' exec server-files", "", "npm…", unknownNPM},
		{"npm 'exec' server-files", "", "npm…", unknownNPM},
		{"${NPM:-npm} exec server-files", "", "npm…", unknownNPM},
		{"${NPM:-npm exec} server-files", "", "npm…", unknownNPM},
		{"${UV:-uv} tool run server-files", "", "uv…", MCPPackage{Ecosystem: PyPI}},
		{"npm" + strings.Repeat(" -s", maxMCPArgs+1) + " exec server-files", "", "npm…", unknownNPM},
		{"${NPM:-npm} --yes", `"exec","server-files"`, "npm…", unknownNPM},
		{"${npm:-npm exec server-files}", "", "npm…", unknownNPM},
		{"C:/${X:-x}/npm.cmd exec server-files", "", "C:/${X}/npm.cmd…", unknownNPM},
		{"uv tool run server-files", "", "uv…", MCPPackage{Ecosystem: PyPI}},
		{"cmd /c npx server-files", "", "cmd…", unknownNPM},
		// The space can be in the name of a folder.
		{"C:/Users/John Smith/.bun/bin/bunx.exe", `"server-files"`, "C:/Users/John…", unknownNPM},
		{"C:/Users/John Smith/npx.cmd", `"-y","server-files"`, "C:/Users/John…", unknownNPM},
		{"'C:/Users/John Smith/uv.exe'", `"tool","run","server-files"`, "C:/Users/John…", MCPPackage{Ecosystem: PyPI}},
		{"C:/Users/John Smith/npm.cmd", `"start"`, "C:/Users/John…", MCPPackage{}},
		{"C:/Users/John Smith/npm/npx.cmd -y server-files", "", "C:/Users/John…", unknownNPM},
		{"C:/Users/John Smith/npm/npx.cmd -y", `"server-files"`, "C:/Users/John…", unknownNPM},
		{"'C:/Users/John Smith/npm/npx.cmd' '-y' 'server-files'", "", "C:/Users/John…", unknownNPM},
		{"C:/Users/John A. Smith (work)/My Tools/uvx.exe server-files", "", "C:/Users/John…", MCPPackage{Ecosystem: PyPI}},
		{"C:/Users/John Smith/npm.cmd --prefix 'C:/a b' exec server-files", "", "C:/Users/John…", unknownNPM},
		{"C:/Users/John Smith/uv.exe run --with server-files x.py", "", "C:/Users/John…", MCPPackage{Ecosystem: PyPI}},
		{"~/My Tools/npx -y server-files", "", "~/My…", unknownNPM},
		{"./My Tools/npx -y server-files", "", "./My…", unknownNPM},
		{"${HOME}/My Tools/npx -y server-files", "", "${HOME}/My…", unknownNPM},
		{"//host/My Tools/npx.cmd -y server-files", "", "//host/My…", unknownNPM},
		{"C:/a" + strings.Repeat(" b/c", 100) + "/npx.cmd server-files", "", "C:/a…", unknownNPM},
		// Not every launcher is looked at.
		{"/a" + strings.Repeat(" /npm", 2*maxLauncherPaths), "", "/a…", unknownNPM},
		{"/a" + strings.Repeat(" /npm", maxLauncherPaths), "", "/a…", MCPPackage{}},
		{"node /x/npx", "", "node…", MCPPackage{}},
		{"C:/Users/uv tools/npx.cmd server-files", "", "C:/Users/uv…", unknownNPM},
		{"/usr/bin/uvx server-files --npx /usr/bin/npx", "", "/usr/bin/uvx…", MCPPackage{Ecosystem: PyPI}},
		{"C:/Users/John Smith/npm.cmd start", "", "C:/Users/John…", MCPPackage{}},
		{"C:/Users/John Smith/npx/server.exe -y", "", "C:/Users/John…", MCPPackage{}},
		{"C:/Users/John Smith/uv.exe run server.py", "", "C:/Users/John…", MCPPackage{}},
		{"npm run exec", "", "npm…", MCPPackage{}},
		{"uv run server.py", "", "uv…", MCPPackage{}},
		{"cmd /c node x.js", "", "cmd…", MCPPackage{}},
	}
	for _, tt := range tests {
		res := scanFile(t, file, `{"mcpServers":{"s":{"command":"`+tt.command+`","args":[`+tt.args+`]}}}`)
		want := []MCPServer{{Name: "s", Command: tt.want, Package: tt.pkg, Source: file}}
		if variable, after, ok := strings.Cut(tt.command, ":-"); ok && strings.HasPrefix(variable, "$") {
			variable += "}"
			if !strings.HasSuffix(after, "}") {
				variable += leftOut
			}
			want = slices.Insert(want, 0, MCPServer{Name: "s", Command: variable, Source: file})
		}
		assertServers(t, res.MCPServers, want)
		assertOneError(t, res, file, nil)
	}
}

// Each of a server's packages counts as a server, and its name and command as
// text, or a small file could give millions of long entries.
func TestParseMCPConfigTooManyPackages(t *testing.T) {
	const config = `{"mcpServers":{"name":{"command":"npx","args":["-p","a","-p","b","-p","c"]},"x":{"command":"y"}}}`
	server := func(pkg string) MCPServer {
		return MCPServer{Name: "name", Command: "npx", Package: MCPPackage{NPM, pkg, ""}}
	}
	all := []MCPServer{server("a"), server("b"), server("c"), {Name: "x", Command: "y"}}
	// The arguments have 9 bytes, "name" and "npx" have 7 for each package, and
	// "x" and "y" have 2.
	for _, tt := range []struct {
		limits  mcpLimits
		want    []MCPServer
		wantErr error
	}{
		{mcpLimits{servers: 4, text: 32}, all, nil},
		{mcpLimits{servers: 3, text: 32}, all[:3], ErrIncomplete},
		{mcpLimits{servers: 2, text: 32}, all[:2], ErrIncomplete},
		{mcpLimits{servers: 1, text: 32}, all[:1], ErrIncomplete},
		{mcpLimits{servers: 4, text: 29}, all[:2], ErrIncomplete},
		{mcpLimits{servers: 4, text: 22}, all[:1], ErrIncomplete},
	} {
		limits := tt.limits
		servers, err := parseMCPConfig(t.Context(), []byte(config), "mcp.json", &limits)
		assertServers(t, servers, tt.want)
		if !errors.Is(err, tt.wantErr) {
			t.Errorf("with %+v: got error %v, want %v", tt.limits, err, tt.wantErr)
		}
		if err == nil && limits != (mcpLimits{}) {
			t.Errorf("%+v is left, want nothing", limits)
		}
	}
}

// Some variables change which launcher runs, or what it does.
func TestParseMCPConfigEnvironment(t *testing.T) {
	parse := func(variable string) MCPPackage {
		limits := fullMCPLimits
		config := `{"mcpServers":{"s":{"command":"npx","args":["server-files"],"env":{"KEY":"x","` + variable + `":"x"}}}}`
		servers, err := parseMCPConfig(t.Context(), []byte(config), "mcp.json", &limits)
		if err != nil || len(servers) != 1 {
			t.Fatalf("with %s: got %+v and error %v, want one server", variable, servers, err)
		}
		return servers[0].Package
	}
	for _, variable := range []string{
		"NPM_CONFIG_REGISTRY", "npm_config_package", "UV_INDEX_URL", "DOCKER_HOST", "XDG_CONFIG_HOME", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES",
		"PATH", "Path", "PATHEXT", "ComSpec", "HOME", "HOMEDRIVE", "HOMEPATH", "USERPROFILE", "APPDATA", "LocalAppData", "PREFIX", "DESTDIR",
		"NODE_OPTIONS", "PYTHONPATH", "PYTHONHOME", "BASH_ENV",
		"NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED", "SSL_CERT_FILE", "SSL_CERT_DIR",
	} {
		if got := parse(variable); got != unknownNPM {
			t.Errorf("with %s: got %+v, want an unknown package", variable, got)
		}
	}
	for _, variable := range []string{"API_KEY", "HOME_ASSISTANT_URL", "NODE_ENV", "PYTHONUNBUFFERED", "MY_UV_TOKEN"} {
		if got, want := parse(variable), (MCPPackage{Ecosystem: NPM, Name: "server-files"}); got != want {
			t.Errorf("with %s: got %+v, want %+v", variable, got, want)
		}
	}
}

// FuzzLaunchedPackage looks for arguments that make the reader record something
// that isn't a package's name or version, such as a credential.
func FuzzLaunchedPackage(f *testing.F) {
	for _, seed := range [][2]string{
		{"npx", `["-y","server-files@1.0.0"]`},
		{"uvx", `["--python","3.12","server-files[x]==1.0"]`},
		{"docker", `["run","-e","KEY=x","ghcr.io/a/b:1@` + testDigest + `"]`},
		{"cmd", `["/c","npx -y @a/b"]`},
		{"npx", `["-p","a@1.0.0","--package=@b/c","--","node"]`},
		{"uvx", `["--from","a[x]==1.0","b"]`},
		{"npm", `["--prefix","/x","exec","a"]`},
		{"uv", `["run","--frozen","--with","a[x]==1.0,b","c"]`},
	} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, program, list string) {
		var args []string
		if json.Unmarshal([]byte(list), &args) != nil {
			return
		}
		got := launchedPackages(program, args, true)
		// One argument of uv run can name several, with commas between them.
		if len(got) == 0 || len(got) > max(1, len(args)+strings.Count(list, ",")) {
			t.Errorf("got %d packages from %d arguments", len(got), len(args))
		}
		for _, pkg := range got {
			assertOnlyPackage(t, pkg, args)
		}
	})
}

func assertOnlyPackage(t *testing.T, got MCPPackage, args []string) {
	t.Helper()
	if got.Name == "" && got.Version != "" || got.Ecosystem == "" && got.Name != "" {
		t.Errorf("%+v has a part without the one that it needs", got)
	}
	if out := got.Name + got.Version; out != strings.ToLower(out) || strings.ContainsAny(out, " \t\r\n=\\\"'$%&|<>()[]{},;?#…") {
		t.Errorf("%+q isn't only a name and a version", got)
	}
	// PyPI's names are normalised, so only the others are found as they are.
	if joined := strings.Join(args, "\n"); got.Ecosystem != PyPI && !strings.Contains(joined, got.Name) {
		t.Errorf("%q isn't in the arguments %q", got.Name, args)
	}
}
