package inventory

import (
	"encoding/json"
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
		// The program to run can be from the system or the project, whatever the
		// package is called.
		{"npx", "-p|server-files@1.0.0|server-files", unknownNPM},
		{"npx", "-y|--package=@types/node|--|node|./x.js", unknownNPM},
		{"npx", "-p|server-files|${X:---package=other}|server-files", unknownNPM},
		{"npx", "-p|a|-p|b|a", unknownNPM},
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
		{"uvx", "--from|server-files|server-files", MCPPackage{Ecosystem: PyPI}},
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
		if got := launchedPackage(tt.program, args); got != tt.want {
			t.Errorf("launchedPackage(%q, %q) = %+v, want %+v", tt.program, args, got, tt.want)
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
		{"longer than a variable's name", `"command":"npx","args":["server-files@1.0.0"],"env":{"PATH_TO_FILES":"x"}`, files, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, file, `{"mcpServers":{"s":{`+tt.server+`}}}`)
			command := "npx"
			if strings.Contains(tt.server, `"cmd"`) {
				command = "cmd"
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
	} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, program, list string) {
		var args []string
		if json.Unmarshal([]byte(list), &args) != nil {
			return
		}
		got := launchedPackage(program, args)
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
	})
}
