package inventory

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json/jsontext"
	"errors"
	"io"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/google/osv-scalibr/extractor/filesystem"
	scalibrinv "github.com/google/osv-scalibr/inventory"
)

// MCPServer is an MCP server that an AI tool is configured to start or to
// connect to. Disabled servers are included.
//
// A configuration can hold a credential almost anywhere: in the environment,
// the headers, the arguments, or any part of a URL. So an MCPServer keeps only
// parts that are known not to be one, and says where the rest is.
type MCPServer struct {
	// Name is what the configuration calls the server.
	Name string
	// Command is the program that the tool starts, without its arguments. It
	// is empty for a server that the tool connects to. It ends in "…" if the
	// configuration has more in the same place, such as arguments.
	Command string
	// URL is the scheme, host and port that the tool connects to, without the
	// rest of the address. It is empty for a server that the tool starts, and
	// "…" if the host can't be told. If Command is empty too, the
	// configuration has neither.
	URL string
	// Source is the configuration file, relative to the scan root with
	// forward slashes.
	Source string
	// Project is the folder of the only project that the server is for, as
	// Claude Code records it in .claude.json. It is empty for every server
	// from another file, whose own place says what it is for.
	Project string
}

const (
	// maxMCPConfigSize is large because Claude Code keeps more than servers in
	// .claude.json. It is usually under a megabyte, but versions that also kept
	// the prompt history there left files of 65 MB and more. The worst case
	// measured on crafted files takes 2 seconds and twice the file's size in
	// memory.
	maxMCPConfigSize = 64 << 20
	// maxMCPServers is how many servers are read from one file. The file's
	// size alone would allow millions.
	maxMCPServers = 10_000
	// maxMCPValueSize bounds the commands and URLs that are looked at. Paths
	// and hosts are shorter. A longer value isn't cut to size, because the
	// host in what is left could be the start of a password.
	maxMCPValueSize = 2 << 10
)

// mcpConfigFiles are the ends of the paths that the tools read MCP servers
// from. Each is in a home directory or a project, and is matched anywhere
// under the scan root, which can hold several of both.
var mcpConfigFiles = []string{
	// Claude Code: a project's or a plugin's servers, then the user's own.
	".mcp.json",
	".claude.json",
	// The folder is in ~/Library/Application Support, %APPDATA% or ~/.config.
	"Claude/claude_desktop_config.json",
	".cursor/mcp.json",
	// Windsurf, and its JetBrains plugin.
	".codeium/windsurf/mcp_config.json",
	".codeium/windsurf-next/mcp_config.json",
	".codeium/windsurf-insiders/mcp_config.json",
	".codeium/mcp_config.json",
	// Windsurf is now called Devin Desktop. "devin" is in ~/.config,
	// $XDG_CONFIG_HOME or %APPDATA%, and ".devin" is in a project.
	"devin/mcp_config.json",
	".devin/mcp_config.json",
	".devin/mcp_config.local.json",
	// Where it kept them before version 3000.3. Later versions move servers
	// that they find here to the files above.
	".config/devin/config.json",
	"Roaming/devin/config.json",
	".devin/config.json",
	".devin/config.local.json",
}

// endsInPath reports whether the last elements of the slash-separated path p
// are those of end. It ignores case, because Windows and macOS do when a tool
// opens its file.
func endsInPath(p, end string) bool {
	for ; end != "."; p, end = path.Dir(p), path.Dir(end) {
		if !strings.EqualFold(path.Base(p), path.Base(end)) {
			return false
		}
	}
	return true
}

// linkedMCPConfigs returns the MCP configurations that can be read through a
// link at p, which is either to one or to a folder that holds some. The walk
// can't find those by itself: it reaches what the link points to, but under a
// name that doesn't say what it is.
func linkedMCPConfigs(p string, d fs.DirEntry) []string {
	// Windows junctions are irregular files.
	if d.Type()&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
		return nil
	}
	var configs []string
	for _, file := range mcpConfigFiles {
		for end := file; end != "."; end = path.Dir(end) {
			if endsInPath(p, end) {
				configs = append(configs, p+file[len(end):])
			}
		}
	}
	return configs
}

// mcpServers is the set of servers found in one scan.
type mcpServers map[MCPServer]bool

func (s mcpServers) sorted() []MCPServer {
	return slices.SortedFunc(maps.Keys(s), func(a, b MCPServer) int {
		return cmp.Or(
			cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Command, b.Command),
			cmp.Compare(a.URL, b.URL),
			cmp.Compare(a.Source, b.Source),
			cmp.Compare(a.Project, b.Project),
		)
	})
}

// mcpExtractor returns the extractor for MCP servers. It adds them to found
// and never returns a package, because a server has no version or ecosystem.
//
// SCALIBR has no extractor for them.
func mcpExtractor(found mcpServers) ecosystemExtractor {
	return ecosystemExtractor{fileExtractor: mcpConfig{found}, maxSize: maxMCPConfigSize}
}

type mcpConfig struct{ found mcpServers }

func (mcpConfig) Name() string { return "affectd/mcp-config" }

func (mcpConfig) FileRequired(api filesystem.FileAPI) bool {
	p := api.Path()
	return slices.ContainsFunc(mcpConfigFiles, func(file string) bool { return endsInPath(p, file) })
}

func (m mcpConfig) Extract(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	// At its full size from the start, so that a large file isn't copied each
	// time the buffer grows.
	buf := bytes.NewBuffer(make([]byte, 0, input.Info.Size()+bytes.MinRead))
	if _, err := buf.ReadFrom(input.Reader); err != nil {
		return scalibrinv.Inventory{}, err
	}
	servers, err := parseMCPConfig(buf.Bytes(), path.Base(input.Path))
	for _, s := range servers {
		s.Source = input.Path
		m.found[s] = true
	}
	return scalibrinv.Inventory{}, err
}

var errTrailingData = errors.New("data after the JSON value")

// parseMCPConfig returns the servers in b, the contents of a file with this
// base name. It changes b. The servers come without their Source, and those
// before an error are returned with it.
func parseMCPConfig(b []byte, base string) ([]MCPServer, error) {
	b = bytes.TrimPrefix(b, []byte("\ufeff"))
	if err := blankJSONExtras(b); err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, nil // the tools take an empty file for no servers
	}
	p := mcpParser{dec: jsontext.NewDecoder(bytes.NewBuffer(b),
		// As JavaScript's JSON.parse does.
		jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))}
	servers, err := p.file(base)
	if err != nil {
		return servers, err
	}
	if _, err := p.dec.ReadToken(); !errors.Is(err, io.EOF) {
		return servers, errTrailingData
	}
	if p.incomplete {
		return servers, ErrIncomplete
	}
	return servers, nil
}

// mcpParser reads a configuration one token at a time and keeps nothing but
// the servers, so that a crafted file costs no more memory than its size. Keys
// count only as they are written, and the last of two wins, as in the tools.
type mcpParser struct {
	dec *jsontext.Decoder
	// entries is how many servers were read.
	entries int
	// incomplete is whether something isn't what it has to be to hold a
	// server.
	incomplete bool
}

// serversByName are the servers of one object. An entry is several if it has
// both a command and an address, since the tools differ in which they use.
type serversByName map[string][]MCPServer

// appendTo appends the servers, which are for project, to list.
func (s serversByName) appendTo(list []MCPServer, project string) []MCPServer {
	for _, servers := range s {
		for _, server := range servers {
			server.Project = project
			list = append(list, server)
		}
	}
	return list
}

// file reads the whole configuration.
func (p *mcpParser) file(base string) ([]MCPServer, error) {
	isState := strings.EqualFold(base, ".claude.json")
	mayUnwrap := strings.EqualFold(base, ".mcp.json")
	var wrapped serversByName
	unwrapped := serversByName{}
	projects := map[string]serversByName{}
	err := p.members(func(key string) (err error) {
		switch {
		case key == "mcpServers":
			mayUnwrap = false
			wrapped, err = p.servers()
		case key == "projects" && isState:
			clear(projects)
			err = p.projects(projects)
		case mayUnwrap && p.dec.PeekKind() == jsontext.KindBeginObject:
			// A plugin may leave out "mcpServers" and have its servers here.
			// Anything else here isn't a broken server.
			unwrapped[key], err = p.server(key)
		default:
			err = p.dec.SkipValue()
		}
		return err
	})
	if mayUnwrap {
		wrapped = unwrapped
	}
	servers := wrapped.appendTo(nil, "")
	for project, byName := range projects {
		servers = byName.appendTo(servers, project)
	}
	return servers, err
}

// projects reads .claude.json's "projects" object into byProject.
func (p *mcpParser) projects(byProject map[string]serversByName) error {
	return p.members(func(project string) error {
		delete(byProject, project)
		return p.members(func(key string) error {
			if key != "mcpServers" {
				return p.dec.SkipValue()
			}
			servers, err := p.servers()
			byProject[project] = servers
			if len(servers) == 0 {
				delete(byProject, project) // or a file could hold millions
			}
			return err
		})
	})
}

// servers reads an "mcpServers" object. An entry that can't be a server is
// returned too, by its name alone.
func (p *mcpParser) servers() (serversByName, error) {
	found := serversByName{}
	err := p.members(func(name string) error {
		servers, err := p.server(name)
		if len(servers) == 0 && err == nil {
			p.incomplete = true
			servers = []MCPServer{{Name: name}}
		}
		found[name] = servers
		return err
	})
	return found, err
}

// server reads the entry called name.
func (p *mcpParser) server(name string) ([]MCPServer, error) {
	if p.entries == maxMCPServers {
		return nil, ErrIncomplete
	}
	p.entries++
	var command, url, serverURL string
	err := p.members(func(key string) (err error) {
		switch key {
		case "command":
			command, err = p.text()
		case "url":
			url, err = p.text()
		case "serverUrl": // Windsurf's name for it
			serverURL, err = p.text()
		default:
			err = p.dec.SkipValue()
		}
		return err
	})
	var servers []MCPServer
	if program := mcpProgram(command); program != "" {
		servers = append(servers, MCPServer{Name: name, Command: program})
	}
	for _, u := range []string{url, serverURL} {
		if address := mcpAddress(u); address != "" {
			servers = append(servers, MCPServer{Name: name, URL: address})
		}
	}
	return servers, err
}

// members calls read for each member of the object that comes next. read must
// read the member's value. If what comes next isn't an object, it is skipped.
func (p *mcpParser) members(read func(key string) error) error {
	if kind := p.dec.PeekKind(); kind != jsontext.KindBeginObject {
		if kind != jsontext.KindNull {
			p.incomplete = true
		}
		return p.dec.SkipValue()
	}
	if _, err := p.dec.ReadToken(); err != nil {
		return err
	}
	for p.dec.PeekKind() == jsontext.KindString {
		key, err := p.text()
		if err != nil {
			return err
		}
		if err := read(key); err != nil {
			return err
		}
	}
	_, err := p.dec.ReadToken() // the closing brace, or what is wrong
	return err
}

// text reads the value that comes next, and returns "" if it isn't a string.
func (p *mcpParser) text() (string, error) {
	if p.dec.PeekKind() != jsontext.KindString {
		return "", p.dec.SkipValue()
	}
	token, err := p.dec.ReadToken()
	if err != nil {
		return "", err
	}
	return token.String(), nil
}

// What is kept of a command and of a URL. Both patterns list what is allowed
// and stop at anything else, because a credential can follow any character
// that they don't know: a space, "=", ":", a quote, or one that only looks
// like a space.
var (
	// programPattern matches a program's name or path. Of the spaces in it, it
	// knows only those in the names of common system folders: any other could
	// be where the arguments start.
	programPattern = regexp.MustCompile(`^(?:[A-Za-z]:[\\/])?(?:Program Files(?: \(x86\))?[\\/]|Application Support/|` + mcpVariable + `|[\pL\pM\pN/\\._+@~$%-])*`)
	// addressPattern matches a URL, or a variable that holds the start of one.
	// It accepts the spellings that JavaScript's URL parser does, such as "\"
	// for "/". Its groups are the scheme, the host with the port, and the
	// variable.
	addressPattern = regexp.MustCompile(`(?i)^(?:(https?|wss?):[/\\]*(?:[^/\\?#]*@)?` +
		`((?:(?:` + mcpVariable + `|[\pL\pM\pN._-])+|\[[0-9a-f:.]+\])(?::(?:\d{1,5}|` + mcpVariable + `))?)` +
		`|(` + mcpVariable + `))(?:[/\\?#]|$)`)
	// leadingDefault and otherDefault match ${NAME:-default}, which is default
	// if the variable isn't set.
	leadingDefault = regexp.MustCompile(`^\$\{\w+:-([^}]*)\}`)
	otherDefault   = regexp.MustCompile(`\$\{(\w+):-[^}]*\}`)
)

// mcpVariable matches the name of an environment variable in a value, as
// ${NAME} or ${env:NAME}.
const mcpVariable = `\$\{(?:env:)?\w+\}`

// leftOut stands for the part of a value that isn't recorded.
const leftOut = "…"

// dropDefaults replaces a variable at the start of s with its default value,
// which is then the start of the program or URL. It removes the default value
// of every other variable, since that can be a credential.
func dropDefaults(s string) string {
	return otherDefault.ReplaceAllString(leadingDefault.ReplaceAllString(s, "$1"), "$${$1}")
}

// mcpProgram returns the program in a configuration's command, or "" if the
// command is blank. The command is normally only a program, but it can be a
// whole command line.
func mcpProgram(command string) string {
	if len(command) > maxMCPValueSize {
		return leftOut
	}
	const around = " \t\r\n\"'"
	command = dropDefaults(strings.TrimLeft(command, around))
	program := programPattern.FindString(command)
	if strings.Trim(command[len(program):], around) != "" {
		program += leftOut
	}
	return program
}

// mcpAddress returns the scheme, host and port of a configuration's URL, or ""
// if the URL is blank. The path is left out because hosted servers put keys
// there.
func mcpAddress(url string) string {
	if len(url) > maxMCPValueSize {
		return leftOut
	}
	// JavaScript's URL parser ignores these, wherever they are.
	url = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(url)
	url = dropDefaults(strings.TrimFunc(url, func(r rune) bool { return r <= ' ' }))
	if url == "" {
		return ""
	}
	m := addressPattern.FindStringSubmatch(url)
	switch {
	case m == nil:
		return leftOut
	case m[1] == "":
		return m[3]
	default:
		return strings.ToLower(m[1]) + "://" + m[2]
	}
}
