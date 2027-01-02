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
	"os"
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
// parts that are known not to be one, and says where the rest is. Name and
// Project are kept because they are a label and a folder, though nothing stops
// a user from putting a credential there. One in lower case that is where a
// launcher's package should be can't always be told from a package either.
type MCPServer struct {
	// Name is what the configuration calls the server. If there is a URL in
	// it, only what the URL field would hold is kept. It is "…" if it is very
	// long.
	Name string
	// Command is the program that the tool starts, without its arguments. It
	// is empty for a server that the tool connects to. It ends in "…" if the
	// configuration has more in the same place, such as arguments.
	Command string
	// Package is what Command is asked for if it is a launcher: npx, uvx, docker,
	// "uv run --with", or Windows' cmd with one of them. A server with more than
	// one package is listed once for each. For bunx, npm exec and uv tool run,
	// the package is always unknown. Package is empty for any other program, even
	// one that also runs a package, such as pnpm, npm create or a script.
	Package MCPPackage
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
	// from another file, whose own place says what it is for, and "…" if it is
	// very long.
	Project string
}

const (
	// maxMCPConfigSize is large because Claude Code keeps more than servers in
	// .claude.json. It is usually under a megabyte, but versions that also kept
	// the prompt history there left files of 65 MB and more.
	maxMCPConfigSize = 64 << 20
	// maxMCPServers is how many servers are read from one file. The file's
	// size alone would allow millions.
	maxMCPServers = 10_000
	// maxMCPTextSize bounds the text in one file that is looked at: names,
	// commands, arguments, URLs and names in the environment. 10,000 of the
	// longest names, commands and URLs would take 16 seconds.
	maxMCPTextSize = 4 << 20
	// maxMCPLinks is how many paths are tried in one scan, counting each link
	// and what can be behind it. Most of them don't exist. One can take 40 ms if
	// a crafted link leads through a thousand folders.
	maxMCPLinks = 1_000
	// maxMCPValueSize bounds the names, folders, commands and URLs that are
	// looked at. Real ones are shorter. A longer value isn't cut to size,
	// because the host in what is left could be the start of a password.
	maxMCPValueSize = 2 << 10
	// maxMCPArgs is how many of a server's arguments are looked at. The package
	// that a launcher runs is among the first.
	maxMCPArgs = 100
)

// mcpConfigFiles are the ends of the paths that the tools read MCP servers
// from. Each is in a home directory or a project, and is matched anywhere
// under the scan root, which can hold several of both. A "*" is a folder with any
// name.
//
// Claude Code and Cursor also start servers from places that aren't read: a
// plugin's plugin.json, which can name another file too. So does Claude Code from
// a plugin's bundles and the front matter of an agent's Markdown file.
var mcpConfigFiles = []string{
	// Claude Code: a project's or a plugin's servers, then the user's own.
	".mcp.json",
	".claude.json",
	// An older name for .claude.json. Claude Code uses this file if both exist.
	// Which one it will use tomorrow can't be told, so servers come from both.
	".claude/.config.json",
	// The folder is in ~/Library/Application Support, %APPDATA% or ~/.config.
	"Claude/claude_desktop_config.json",
	// The same app with another company's model. On Windows it is in
	// %LOCALAPPDATA%.
	"Claude-3p/claude_desktop_config.json",
	".cursor/mcp.json",
	// Cursor's plugins: the user's own, then those from a marketplace, whose last
	// folder is a commit. Some have a .mcp.json instead.
	".cursor/plugins/local/*/mcp.json",
	".cursor/plugins/cache/*/*/*/mcp.json",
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

// endsInPath reports whether the last elements of p, a slash-separated path
// from toLower, are those of end, where "*" stands for any. It ignores case,
// because Windows and macOS do when a tool opens its file.
func endsInPath(p, end string) bool {
	for ; end != "."; p, end = path.Dir(p), path.Dir(end) {
		if base := path.Base(end); base != "*" && !strings.EqualFold(path.Base(p), base) {
			return false
		}
	}
	return true
}

// linkedMCPConfigs returns the MCP configurations that can be read through a
// link at p, which is either to one or to a folder that can hold some. The walk
// can't find those by itself: it reaches what the link points to, but under a
// name that doesn't say what it is. more is whether the link can also lead to
// some in folders whose names aren't known.
//
// Only relative links can be read. safeio refuses absolute ones, which every
// Windows junction is, and the scan reports those.
func linkedMCPConfigs(p string) (configs []string, more bool) {
	// In bin, these two names are programs. Claude Code's installer makes an
	// absolute link, bin/claude, on every machine.
	inBin := strings.EqualFold(path.Base(path.Dir(p)), "bin")
	lower := toLower(p)
	for _, file := range mcpConfigFiles {
		for end := file; end != "."; end = path.Dir(end) {
			if !endsInPath(lower, end) || inBin && (end == "Claude" || end == "devin") {
				continue
			}
			if rest := file[len(end):]; strings.Contains(rest, "*") {
				more = true
			} else {
				configs = append(configs, p+rest)
			}
		}
	}
	return configs, more
}

// mcpServers is the set of servers found in one scan.
type mcpServers map[MCPServer]bool

func (s mcpServers) sorted() []MCPServer {
	return slices.SortedFunc(maps.Keys(s), func(a, b MCPServer) int {
		return cmp.Or(
			cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Command, b.Command),
			cmp.Compare(a.Package.Ecosystem, b.Package.Ecosystem),
			cmp.Compare(a.Package.Name, b.Package.Name),
			cmp.Compare(a.Package.Version, b.Package.Version),
			cmp.Compare(a.URL, b.URL),
			cmp.Compare(a.Source, b.Source),
			cmp.Compare(a.Project, b.Project),
		)
	})
}

// mcpExtractors returns the extractors for MCP servers: one for the files that
// the walk finds, and one for those behind links. They add the servers to found
// and never return a package, because a server's package isn't an installed one.
//
// SCALIBR has no extractor for them.
func mcpExtractors(found mcpServers) []ecosystemExtractor {
	return []ecosystemExtractor{
		{fileExtractor: mcpConfig{found: found}, maxSize: maxMCPConfigSize},
		{fileExtractor: mcpConfig{found: found, links: &mcpLinks{}}, maxSize: maxMCPConfigSize},
	}
}

type mcpConfig struct {
	found mcpServers
	// links is nil for the extractor that reads no links.
	links *mcpLinks
}

// mcpLinks are the files that a scan has read through links. All the links to
// one file together get what one file may have. A link takes no space, so
// thousands of them to one large file could otherwise keep the scan busy for
// hours. The limits aren't for the whole scan, or one project could use them up
// before the user's own links are read.
type mcpLinks struct {
	targets []*mcpLinkTarget // at most maxMCPLinks
}

// mcpLinkTarget is a file and what may still be read of it. Links to it share that.
type mcpLinkTarget struct {
	info   fs.FileInfo
	size   int64
	limits mcpLimits
}

// mcpLimits are how many servers may still be read, and how much text looked at.
type mcpLimits struct{ servers, text int }

var fullMCPLimits = mcpLimits{servers: maxMCPServers, text: maxMCPTextSize}

// target returns the entry for the file that info describes.
func (l *mcpLinks) target(info fs.FileInfo) *mcpLinkTarget {
	for _, t := range l.targets {
		if os.SameFile(t.info, info) {
			return t
		}
	}
	t := &mcpLinkTarget{info: info, size: maxMCPConfigSize, limits: fullMCPLimits}
	l.targets = append(l.targets, t)
	return t
}

func (mcpConfig) Name() string { return "affectd/mcp-config" }

func (m mcpConfig) FileRequired(api filesystem.FileAPI) bool {
	p := api.(*fileAPI).lowerPath
	// The walk asks this about every file, and few get past the first check.
	if !strings.HasSuffix(p, ".json") ||
		!slices.ContainsFunc(mcpConfigFiles, func(file string) bool { return endsInPath(p, file) }) {
		return false
	}
	info, err := api.Stat()
	return (err == nil && isLink(info.Mode())) == (m.links != nil)
}

func (m mcpConfig) Extract(ctx context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	target := &mcpLinkTarget{size: maxMCPConfigSize, limits: fullMCPLimits}
	if m.links != nil {
		target = m.links.target(input.Info)
		if input.Info.Size() > target.size {
			return scalibrinv.Inventory{}, ErrIncomplete
		}
	}
	// At its full size from the start, so that a large file isn't copied each
	// time the buffer grows. The file may have grown past the limit since it was
	// opened, and then reading it fails.
	buf := bytes.NewBuffer(make([]byte, 0, min(input.Info.Size(), maxMCPConfigSize)+bytes.MinRead))
	n, err := buf.ReadFrom(input.Reader)
	target.size -= n
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	servers, err := parseMCPConfig(ctx, buf.Bytes(), path.Base(input.Path), &target.limits)
	for i := range servers {
		servers[i].Source = input.Path
		m.found[servers[i]] = true
	}
	return scalibrinv.Inventory{}, err
}

var errTrailingData = errors.New("data after the JSON value")

// parseMCPConfig returns the servers in b, the contents of a file with this
// base name. It changes b, and takes what it reads from limits. The servers come
// without their Source, and those before an error are returned with it.
func parseMCPConfig(ctx context.Context, b []byte, base string, limits *mcpLimits) ([]MCPServer, error) {
	prepareJSON(b)
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, nil // the tools take an empty file for no servers
	}
	// The decoder uses the bytes of a *bytes.Buffer where they are. It would
	// copy those of any other reader.
	p := mcpParser{ctx: ctx, limits: limits, dec: jsontext.NewDecoder(bytes.NewBuffer(b),
		// As JavaScript's JSON.parse does.
		jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))}
	err := p.file(base)
	if err == nil {
		if _, end := p.dec.ReadToken(); !errors.Is(end, io.EOF) {
			err = errTrailingData
		} else if p.incomplete {
			err = ErrIncomplete
		}
	}
	return p.found, err
}

// mcpParser reads a configuration one token at a time and keeps nothing but
// the servers, so that a crafted file can't multiply the memory it takes. If two
// servers, projects or lists of servers have the same name, both are read: most
// parsers use the last, but some merge them. Of two commands, lists of arguments
// or URLs in one server, the last counts.
type mcpParser struct {
	// ctx is held so that a cancelled scan doesn't wait for a large file.
	ctx    context.Context
	dec    *jsontext.Decoder
	limits *mcpLimits
	found  []MCPServer
	// incomplete is whether something isn't what it has to be to hold a
	// server.
	incomplete bool
}

// file reads the whole configuration.
func (p *mcpParser) file(base string) error {
	base = toLower(base)
	isState := base == ".claude.json" || base == ".config.json"
	mayUnwrap := base == ".mcp.json"
	wrapped := false
	var unwrapped []MCPServer
	err := p.members(func(key string) error {
		p.checkCase(key, "mcpServers")
		if isState {
			p.checkCase(key, "projects")
		}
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
		p.checkCase(key, "mcpServers")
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
// command and an address, since the tools differ in which they use, if either
// starts with a variable that has a default value, or if the command is a launcher
// that is asked for more than one package.
func (p *mcpParser) server(name, project string) ([]MCPServer, error) {
	if err := p.ctx.Err(); err != nil {
		return nil, err
	}
	if err := p.countServer(); err != nil {
		return nil, err
	}
	e, err := p.entry()
	for _, s := range []string{name, e.command, e.url, e.serverURL} {
		if len(s) > maxMCPValueSize {
			continue
		}
		if err := p.countText(len(s)); err != nil {
			return nil, err
		}
	}
	server := MCPServer{Name: mcpName(name), Project: project}
	servers, commandErr := p.commandServers(&server, &e)
	if commandErr != nil {
		return servers, commandErr
	}
	for _, address := range append(mcpAddresses(e.url), mcpAddresses(e.serverURL)...) {
		s := server
		s.URL = address
		servers = append(servers, s)
	}
	return servers, err
}

// commandServers returns server once for each program that e's command can be, and
// for each package of that program.
func (p *mcpParser) commandServers(server *MCPServer, e *mcpEntry) ([]MCPServer, error) {
	var servers []MCPServer
	for _, line := range mcpPrograms(e.command) {
		s := *server
		s.Command = line.program
		program, args := line.launcher(e.args)
		for i, pkg := range launchedPackages(program, args, e.known) {
			if i > 0 {
				// Without this, a small file could give millions of long entries.
				if err := cmp.Or(p.countServer(), p.countText(len(s.Name)+len(s.Command))); err != nil {
					return servers, err
				}
			}
			s.Package = pkg
			servers = append(servers, s)
		}
	}
	return servers, nil
}

// mcpEntry is what is looked at in a server's entry.
type mcpEntry struct {
	command, url, serverURL string
	args                    []string
	// known is whether nothing else in the entry can change what the arguments
	// mean to a launcher. If something can, its package is unknown.
	known bool
}

func (p *mcpParser) entry() (mcpEntry, error) {
	e := mcpEntry{known: true}
	err := p.members(func(key string) (err error) {
		switch key {
		case "command":
			e.command, err = p.text()
		case "args":
			e.args, err = p.arguments()
		case "env":
			var changes bool
			changes, err = p.changesLauncher()
			e.known = e.known && !changes
		case "cwd", "envFile", "__proto__":
			// The settings that a launcher reads can be there, or any other field.
			e.known = false
			err = p.dec.SkipValue()
		case "url":
			e.url, err = p.text()
		case "serverUrl": // Windsurf's name for it
			e.serverURL, err = p.text()
		default:
			if p.checkCase(key, "command", "args", "env", "cwd", "envFile", "url", "serverUrl") {
				e.known = false
			}
			err = p.dec.SkipValue()
		}
		return err
	})
	e.known = e.known && err == nil
	return e, err
}

// arguments reads the list of strings that comes next. Anything else in it is
// "", and anything else than a list has none. If there are more than maxMCPArgs,
// leftOut stands for the rest. Those before an error are returned with it.
func (p *mcpParser) arguments() ([]string, error) {
	if p.dec.PeekKind() != jsontext.KindBeginArray {
		return nil, p.dec.SkipValue()
	}
	if _, err := p.dec.ReadToken(); err != nil {
		return nil, err
	}
	var args []string
	for p.dec.PeekKind() != jsontext.KindEndArray {
		if len(args) > maxMCPArgs {
			if err := p.dec.SkipValue(); err != nil {
				return args, err
			}
			continue
		}
		arg, err := p.text()
		if err == nil {
			err = p.countText(len(arg))
		}
		if err != nil {
			return args, err
		}
		if len(args) == maxMCPArgs {
			arg = leftOut
		}
		args = append(args, arg)
	}
	_, err := p.dec.ReadToken()
	return args, err
}

// countServer counts one server towards the limit.
func (p *mcpParser) countServer() error {
	if p.limits.servers == 0 {
		return ErrIncomplete
	}
	p.limits.servers--
	return nil
}

// countText counts n bytes towards the limit for the text that is looked at.
func (p *mcpParser) countText(n int) error {
	if p.limits.text -= n; p.limits.text < 0 {
		return ErrIncomplete
	}
	return nil
}

// The environment variables, in lower case, that are known to change which
// launcher runs or what it does: by its options, by where it finds itself, its
// settings and its cache, by code that is loaded into it, or by which registry it
// trusts.
var (
	launcherPrefixes  = []string{"npm_config_", "uv_", "docker_", "xdg_", "ld_", "dyld_"}
	launcherVariables = map[string]bool{
		"path": true, "pathext": true, "comspec": true,
		"home": true, "homedrive": true, "homepath": true, "userprofile": true, "appdata": true, "localappdata": true,
		"prefix": true, "destdir": true, // npm's own folder, and what is before it
		"node_options": true, "pythonpath": true, "pythonhome": true, "bash_env": true,
		"node_extra_ca_certs": true, "node_tls_reject_unauthorized": true, "ssl_cert_file": true, "ssl_cert_dir": true,
	}
)

// changesLauncher reads the environment that comes next, and reports whether any
// of it can change what a launcher runs. Only the names are looked at.
func (p *mcpParser) changesLauncher() (changes bool, err error) {
	if p.dec.PeekKind() != jsontext.KindBeginObject {
		return false, p.dec.SkipValue()
	}
	err = p.members(func(name string) error {
		if err := p.countText(len(name) + 1); err != nil {
			return err
		}
		name = strings.ToLower(name)
		if launcherVariables[name] || slices.ContainsFunc(launcherPrefixes, func(prefix string) bool { return strings.HasPrefix(name, prefix) }) {
			changes = true
		}
		return p.dec.SkipValue()
	})
	return changes, err
}

// checkCase reports whether key is one of names but for its case. JavaScript's
// parser ignores such a key, and others, such as Go's, take it for the name. So
// what it holds isn't read, and the file is incomplete.
func (p *mcpParser) checkCase(key string, names ...string) bool {
	for _, name := range names {
		if key != name && strings.EqualFold(key, name) {
			p.incomplete = true
			return true
		}
	}
	return false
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
	// variable. (?i) would also accept "ſ" for "s" and the Kelvin sign for "k".
	addressPattern = regexp.MustCompile(`^(?:([hH][tT][tT][pP][sS]?|[wW][sS][sS]?):[/\\]*(?:[^/\\?#]*@)?` +
		`((?:(?:` + mcpVariable + `|[\pL\pM\pN._-])+|\[[0-9A-Fa-f:.]+\])(?::(?:\d{1,5}|` + mcpVariable + `))?)` +
		`|(` + mcpVariable + `))(?:[/\\?#]|$)`)
	// leadingDefault and otherDefault match ${NAME:-default}, which is default
	// if the variable isn't set.
	leadingDefault = regexp.MustCompile(`^\$\{\w+:-([^}]*)\}`)
	otherDefault   = regexp.MustCompile(`\$\{(\w+):-[^}]*\}`)
	// unclearDefault matches the start of a default value that holds a "{", so
	// that the first "}" may not be its end.
	unclearDefault = regexp.MustCompile(`\$\{\w+:-[^}]*\{`)
	// urlInName matches a name that is a URL or may have one in it, once
	// trimURL has been applied.
	urlInName = regexp.MustCompile(`^(?i:https?|wss?):|://`)
	// ignoredInURL removes what JavaScript's URL parser ignores anywhere.
	ignoredInURL = strings.NewReplacer("\t", "", "\r", "", "\n", "")
)

// mcpVariable matches the name of an environment variable in a value, as
// ${NAME} or ${env:NAME}.
const mcpVariable = `\$\{(?:env:)?\w+\}`

// leftOut stands for the part of a value that isn't recorded.
const leftOut = "…"

// readings returns the ways to read s. If it starts with a variable that has a
// default value, that is the variable, and then the default. Which one a tool
// uses depends on its environment, and only the default says what is likely. The
// default value of every other variable is removed, since that can be a
// credential. If the end of a default value can't be told, nothing of s is left.
func readings(s string) []string {
	if !strings.Contains(s, ":-") {
		return []string{s}
	}
	if unclearDefault.MatchString(s) {
		return []string{leftOut}
	}
	withoutDefaults := func(s string) string { return otherDefault.ReplaceAllString(s, "$${$1}") }
	all := []string{withoutDefaults(s)}
	if leadingDefault.MatchString(s) {
		all = append(all, withoutDefaults(leadingDefault.ReplaceAllString(s, "$1")))
	}
	return all
}

// mcpName returns the name of a server as it is recorded. A URL in it can hold
// a credential like any other.
func mcpName(name string) string {
	switch {
	case len(name) > maxMCPValueSize:
		return leftOut
	case urlInName.MatchString(trimURL(name)):
		return mcpAddresses(name)[0] // a name that matches isn't blank
	default:
		return name
	}
}

// trimURL removes what JavaScript's URL parser ignores in a URL.
func trimURL(s string) string {
	return strings.TrimFunc(ignoredInURL.Replace(s), ignoredAroundURL)
}

func ignoredAroundURL(r rune) bool { return r <= ' ' }

// mcpProgram is the program in a configuration's command, as it is recorded, and
// what comes after it, which isn't.
type mcpProgram struct{ program, rest string }

// maxLauncherPaths is how many paths to a launcher are looked at in a command.
// Each can take as long as reading all the arguments.
const maxLauncherPaths = 20

// pathWord matches a word of a command with a slash or backslash in it.
var pathWord = regexp.MustCompile(`[^\s"']*[\\/][^\s"']*`)

// launcher returns the program and arguments to look for a launcher in. If the
// program is in a folder, a space after it can be in a folder's name or be where
// the arguments start. In both cases, program ends in leftOut, so the launcher's
// package is unknown.
func (p mcpProgram) launcher(args []string) (program string, all []string) {
	all = joinArgs(commandWords(p.rest), args)
	name, _ := launcherName(p.program)
	if findLauncher(name, all) != nil || !strings.ContainsAny(p.program, `/\`) {
		return p.program, all
	}
	paths := 0
	for _, at := range pathWord.FindAllStringIndex(p.rest, -1) {
		word := p.rest[at[0]:at[1]]
		name, _ := launcherName(word)
		if launchers[name] == nil {
			continue
		}
		paths++
		if paths > maxLauncherPaths {
			return word + leftOut, []string{leftOut} // it may be this one
		}
		if after := joinArgs(commandWords(p.rest[at[1]:]), args); findLauncher(name, after) != nil {
			return word + leftOut, after
		}
	}
	return p.program, all
}

// joinArgs returns the words of a command and the arguments that follow it.
func joinArgs(words, args []string) []string {
	if len(words) == 0 {
		return args
	}
	all := slices.Concat(words, args)
	if len(all) > maxMCPArgs {
		all = append(all[:maxMCPArgs], leftOut)
	}
	return all
}

// mcpPrograms returns the program in a configuration's command, once for each
// way to read it, or nothing if the command is blank. The command is normally
// only a program, but it can be a whole command line.
func mcpPrograms(command string) []mcpProgram {
	if len(command) > maxMCPValueSize {
		return []mcpProgram{{program: leftOut}}
	}
	const around = " \t\r\n\"'"
	var programs []mcpProgram
	for _, reading := range readings(strings.TrimLeft(command, around)) {
		reading = strings.TrimLeft(reading, around) // a default may start with these too
		program := programPattern.FindString(reading)
		rest := reading[len(program):]
		if strings.Trim(rest, around) != "" {
			program += leftOut
		}
		if program != "" {
			programs = append(programs, mcpProgram{program, rest})
		}
	}
	return programs
}

// mcpAddresses returns the scheme, host and port of a configuration's URL, once
// for each way to read it, or nothing if the URL is blank. The path is left out
// because hosted servers put keys there.
func mcpAddresses(url string) []string {
	if len(url) > maxMCPValueSize {
		return []string{leftOut}
	}
	var addresses []string
	for _, reading := range readings(trimURL(url)) {
		reading = strings.TrimFunc(reading, ignoredAroundURL) // a default may start with some too
		if reading == "" {
			continue
		}
		m := addressPattern.FindStringSubmatch(reading)
		switch {
		case m == nil:
			addresses = append(addresses, leftOut)
		case m[1] == "":
			addresses = append(addresses, m[3])
		default:
			addresses = append(addresses, strings.ToLower(m[1])+"://"+m[2])
		}
	}
	return addresses
}
