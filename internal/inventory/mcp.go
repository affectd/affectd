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
	// Name is what the configuration calls the server. If that is a URL, only
	// the part that URL would hold is kept.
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
	// measured on crafted files takes 2 seconds and four times the file's size
	// in memory.
	maxMCPConfigSize = 64 << 20
	// maxMCPServers is how many servers are read from one file, or through all
	// links together. The file's
	// size alone would allow millions.
	maxMCPServers = 10_000
	// maxMCPValueSize bounds the names, folders, commands and URLs that are
	// looked at. Real ones are shorter. A longer value isn't cut to size, because the
	// host in what is left could be the start of a password.
	maxMCPValueSize = 2 << 10
)

// mcpConfigFiles are the ends of the paths that the tools read MCP servers
// from. Each is in a home directory or a project, and is matched anywhere
// under the scan root, which can hold several of both.
//
// Claude Code also starts servers from places that aren't read: a plugin's
// plugin.json and bundles, and the front matter of an agent's Markdown file.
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
	if !isLink(d.Type()) {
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

// isLink reports whether a file of this mode is a link. Windows junctions are
// irregular files.
func isLink(mode fs.FileMode) bool {
	return mode&(fs.ModeSymlink|fs.ModeIrregular) != 0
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

// mcpExtractors returns the extractors for MCP servers: one for the files that
// the walk finds, and one for those behind links. They add the servers to found
// and never return a package, because a server has no version or ecosystem.
//
// SCALIBR has no extractor for them.
func mcpExtractors(found mcpServers) []ecosystemExtractor {
	return []ecosystemExtractor{
		{fileExtractor: mcpConfig{found: found}, maxSize: maxMCPConfigSize},
		{fileExtractor: mcpConfig{found: found, links: &mcpLinkLimits{size: maxMCPConfigSize, servers: maxMCPServers}}, maxSize: maxMCPConfigSize},
	}
}

type mcpConfig struct {
	found mcpServers
	// links is what may still be read through links, or nil for the extractor
	// that reads no links.
	links *mcpLinkLimits
}

// mcpLinkLimits are for all the links of a scan together, and start at what one
// file may have. A link takes no space, so thousands of them to one large file
// could otherwise keep the scan busy for hours.
type mcpLinkLimits struct {
	size    int64
	servers int
}

func (mcpConfig) Name() string { return "affectd/mcp-config" }

func (m mcpConfig) FileRequired(api filesystem.FileAPI) bool {
	p := api.Path()
	// The walk asks this about every file, and few get past the first check.
	if !strings.EqualFold(path.Ext(p), ".json") ||
		!slices.ContainsFunc(mcpConfigFiles, func(file string) bool { return endsInPath(p, file) }) {
		return false
	}
	info, err := api.Stat()
	return (err == nil && isLink(info.Mode())) == (m.links != nil)
}

func (m mcpConfig) Extract(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	size, limit := input.Info.Size(), maxMCPServers
	if m.links != nil {
		if size > m.links.size {
			return scalibrinv.Inventory{}, ErrIncomplete
		}
		m.links.size -= size
		limit = m.links.servers
	}
	// At its full size from the start, so that a large file isn't copied each
	// time the buffer grows.
	buf := bytes.NewBuffer(make([]byte, 0, size+bytes.MinRead))
	if _, err := buf.ReadFrom(input.Reader); err != nil {
		return scalibrinv.Inventory{}, err
	}
	servers, left, err := parseMCPConfig(buf.Bytes(), path.Base(input.Path), limit)
	if m.links != nil {
		m.links.servers = left
	}
	for _, s := range servers {
		s.Source = input.Path
		m.found[s] = true
	}
	return scalibrinv.Inventory{}, err
}

var errTrailingData = errors.New("data after the JSON value")

// parseMCPConfig returns the servers in b, the contents of a file with this
// base name, and how many more it could have read before the limit. It changes
// b. The servers come without their Source, and those before an error are
// returned with it.
func parseMCPConfig(b []byte, base string, limit int) (servers []MCPServer, left int, err error) {
	b = bytes.TrimPrefix(b, []byte("\ufeff"))
	if err := blankJSONExtras(b); err != nil {
		return nil, limit, err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, limit, nil // the tools take an empty file for no servers
	}
	p := mcpParser{left: limit, dec: jsontext.NewDecoder(bytes.NewBuffer(b),
		// As JavaScript's JSON.parse does.
		jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))}
	err = p.file(base)
	if err == nil {
		if _, end := p.dec.ReadToken(); !errors.Is(end, io.EOF) {
			err = errTrailingData
		} else if p.incomplete {
			err = ErrIncomplete
		}
	}
	return p.found, p.left, err
}

// mcpParser reads a configuration one token at a time and keeps nothing but
// the servers, so that a crafted file can't multiply the memory it takes. Keys
// count only as they are written, as in the tools. If an object has two members
// of the same name, the servers of both are found: most parsers use the last,
// but some merge them.
type mcpParser struct {
	dec   *jsontext.Decoder
	found []MCPServer
	// left is how many more servers may be read.
	left int
	// incomplete is whether something isn't what it has to be to hold a
	// server.
	incomplete bool
}

// file reads the whole configuration.
func (p *mcpParser) file(base string) error {
	isState := strings.EqualFold(base, ".claude.json")
	mayUnwrap := strings.EqualFold(base, ".mcp.json")
	wrapped := false
	var unwrapped []MCPServer
	err := p.members(func(key string) error {
		switch {
		case key == "mcpServers":
			// Claude Code takes null, false, 0 and "" for no "mcpServers".
			wrapped = p.dec.PeekKind() == jsontext.KindBeginObject
			return p.servers("")
		case key == "projects" && isState:
			return p.members(p.project)
		case mayUnwrap && p.dec.PeekKind() == jsontext.KindBeginObject:
			// A plugin may leave out "mcpServers" and have its servers here.
			// Anything else here isn't a broken server.
			servers, err := p.server(key, "")
			unwrapped = append(unwrapped, servers...)
			return err
		default:
			return p.dec.SkipValue()
		}
	})
	if !wrapped {
		p.found = append(p.found, unwrapped...)
	}
	return err
}

// project reads the entry of one project in .claude.json.
func (p *mcpParser) project(folder string) error {
	if len(folder) > maxMCPValueSize {
		folder = leftOut // or each of its servers could come with megabytes
	}
	return p.members(func(key string) error {
		if key != "mcpServers" {
			return p.dec.SkipValue()
		}
		return p.servers(folder)
	})
}

// servers reads an "mcpServers" object. An entry that can't be a server is
// found too, by its name alone.
func (p *mcpParser) servers(project string) error {
	return p.members(func(name string) error {
		servers, err := p.server(name, project)
		if len(servers) == 0 && err == nil {
			p.incomplete = true
			servers = []MCPServer{{Name: mcpName(name), Project: project}}
		}
		p.found = append(p.found, servers...)
		return err
	})
}

// server reads the entry called name. It is several servers if it has both a
// command and an address, since the tools differ in which they use.
func (p *mcpParser) server(name, project string) ([]MCPServer, error) {
	if p.left == 0 {
		return nil, ErrIncomplete
	}
	p.left--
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
	server := MCPServer{Name: mcpName(name), Project: project}
	var servers []MCPServer
	if program := mcpProgram(command); program != "" {
		s := server
		s.Command = program
		servers = append(servers, s)
	}
	for _, u := range []string{url, serverURL} {
		if address := mcpAddress(u); address != "" {
			s := server
			s.URL = address
			servers = append(servers, s)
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
		if key == "__proto__" {
			// In some JavaScript parsers its members become the object's own.
			p.incomplete = true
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
	// unclearDefault matches the start of a default value that holds a "{", so
	// that the first "}" may not be its end.
	unclearDefault = regexp.MustCompile(`\$\{\w+:-[^}]*\{`)
)

// mcpVariable matches the name of an environment variable in a value, as
// ${NAME} or ${env:NAME}.
const mcpVariable = `\$\{(?:env:)?\w+\}`

// leftOut stands for the part of a value that isn't recorded.
const leftOut = "…"

// dropDefaults replaces a variable at the start of s with its default value,
// which is then the start of the program or URL. It removes the default value
// of every other variable, since that can be a credential. If it can't tell
// where a default value ends, nothing of s is left.
func dropDefaults(s string) string {
	if unclearDefault.MatchString(s) {
		return leftOut
	}
	return otherDefault.ReplaceAllString(leadingDefault.ReplaceAllString(s, "$1"), "$${$1}")
}

// mcpName returns the name of a server as it is recorded. A name that is a URL
// can hold a credential like any other.
func mcpName(name string) string {
	switch {
	case len(name) > maxMCPValueSize:
		return leftOut
	case strings.Contains(name, "://"):
		return mcpAddress(name)
	default:
		return name
	}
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
