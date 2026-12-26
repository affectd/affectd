package inventory

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// MCPPackage is the package that a launcher such as npx downloads and runs as an
// MCP server, if the server's entry leaves no doubt about it. It says what to look
// up, and is never proof that a server is safe: a package can start any program,
// and a project can have its own .npmrc, or an npx.cmd that Windows prefers.
type MCPPackage struct {
	// Ecosystem is where the launcher gets its packages. It is empty if the
	// command isn't a launcher that affectd knows. If Ecosystem is set and Name
	// is empty, it is unknown which package runs.
	Ecosystem Ecosystem
	// Name is normalised like [Package.Name]. A Docker image's name is the short
	// form that Docker prints, without "docker.io/" and "library/".
	Name string
	// Version is empty if the arguments don't name an exact one, as with a range
	// or "latest" for npx. An image's is its digest, or else its tag, though a
	// tag can be moved to another image. One that has a capital letter or a long
	// hexadecimal number is left out, because it could be a credential.
	Version string
}

// launcher describes the arguments of a program that runs a package. Its options
// are the ones known not to change which package that is. After any other, the
// package is unknown, because the option could, or could take the next argument
// as its value.
type launcher struct {
	ecosystem  Ecosystem
	subcommand string   // what has to come first, if anything
	flags      []string // options without a value
	options    []string // options with a value
	from       []string // options whose value is the package; the first argument is then its program
	// parse splits the argument that names the package. The name is empty if
	// the argument is anything else, such as a URL or a folder.
	parse func(spec string) (name, version string)
}

var launchers = map[string]*launcher{
	"npx": {
		ecosystem: NPM,
		flags:     []string{"-y", "--yes", "--no-install", "-q", "--quiet", "--offline", "--prefer-offline", "--prefer-online"},
		from:      []string{"-p", "--package"},
		parse:     parseNpmSpec,
	},
	"uvx": {
		ecosystem: PyPI,
		flags:     []string{"-q", "--quiet", "-v", "--verbose", "--isolated", "--offline", "-n", "--no-cache", "--refresh"},
		options:   []string{"-p", "--python"},
		from:      []string{"--from"},
		parse:     parsePythonSpec,
	},
	"docker": {
		ecosystem:  Docker,
		subcommand: "run",
		flags:      []string{"-i", "--interactive", "-t", "--tty", "-it", "-ti", "--rm", "--init", "--privileged", "--read-only", "-q", "--quiet"},
		options: []string{
			"-e", "--env", "--env-file", "-v", "--volume", "--mount", "--tmpfs", "-w", "--workdir", "-u", "--user",
			"--network", "--net", "--add-host", "-p", "--publish", "--name", "-h", "--hostname", "-l", "--label",
			"--pull", "--platform", "--entrypoint", "-m", "--memory", "--cpus", "--gpus", "--shm-size",
			"--cap-add", "--cap-drop", "--security-opt",
		},
		parse: parseImage,
	},
}

// maxSpecLen bounds the argument that names a package. A longer one is unknown.
const maxSpecLen = 256

// launchedPackage returns the package that program runs with these arguments.
// program is a command as mcpPrograms returns it.
func launchedPackage(program string, args []string) MCPPackage {
	name, sure := launcherName(program)
	if name == "cmd" {
		inner, innerArgs, innerSure := cmdLauncher(args)
		name, args, sure = inner, innerArgs, sure && innerSure
	}
	l, ok := launchers[name]
	if !ok {
		return MCPPackage{}
	}
	unknown := MCPPackage{Ecosystem: l.ecosystem}
	spec, command := l.spec(args)
	if !sure || len(spec) > maxSpecLen {
		return unknown
	}
	pkg, version := l.parse(spec)
	if longHex.MatchString(pkg) {
		return unknown
	}
	pkg = l.ecosystem.normalize(pkg)
	// Any other program could be from the system or the project, such as node with
	// one of the project's files.
	if command != "" && l.ecosystem.normalize(command) != path.Base(pkg) {
		return unknown
	}
	isDigest := strings.HasPrefix(version, digestPrefix)
	if version != strings.ToLower(version) || longHex.MatchString(version) && !isDigest {
		version = ""
	}
	return MCPPackage{Ecosystem: l.ecosystem, Name: pkg, Version: version}
}

// longHex finds a number that is more likely a key or a UUID than part of a
// name. The parsers also take no name with a capital letter. Few packages have
// either, but many credentials do, and one could be in the wrong place. Others,
// such as a short password, can't be told from a name.
var longHex = regexp.MustCompile(`[0-9a-f]{12}`)

// absoluteProgram matches a program in a folder that doesn't depend on the
// project. A backslash isn't a separator after a "/", so there it is part of a
// name. dependentFolder finds what makes such a path depend on it after all, or
// on another computer.
var (
	absoluteProgram = regexp.MustCompile(`^(?:/[^\\]*|[A-Za-z]:[\\/].*)$`)
	dependentFolder = regexp.MustCompile(`^//|^/+proc/|[\\/]\.\.?[\\/]`)
)

// launcherName returns the name of a program without its folder and Windows
// extension, in lower case. sure is false if the program may not be the one that
// has this name: a project can bring its own npx, or the command can hold
// arguments too.
func launcherName(program string) (name string, sure bool) {
	program, cut := strings.CutSuffix(program, leftOut)
	base := program[strings.LastIndexAny(program, `/\`)+1:]
	name = strings.ToLower(base)
	for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		name = strings.TrimSuffix(name, ext)
	}
	return name, !cut && (base == program || absoluteProgram.MatchString(program) && !dependentFolder.MatchString(program))
}

// specialToCmd reports whether Windows' cmd may not pass r on as it is.
func specialToCmd(r rune) bool {
	switch {
	case '0' <= r && r <= '9', 'A' <= r && r <= 'Z', 'a' <= r && r <= 'z':
		return false
	default:
		return !strings.ContainsRune(`@/\._:=+~-`, r)
	}
}

// cmdLauncher returns the launcher that Windows' cmd starts with these arguments,
// as in "cmd /c npx -y server", which is how npx is started there, and the
// launcher's own arguments. If cmd could read them in any other way, such as more
// than one command, sure is false, and name is the first launcher among them.
func cmdLauncher(args []string) (name string, rest []string, sure bool) {
	if len(args) > 1 && strings.EqualFold(args[0], "/c") {
		words := args[1:]
		if len(words) == 1 {
			words = strings.Split(words[0], " ")
		}
		name, sure = launcherName(words[0])
		_, known := launchers[name]
		if known && !slices.ContainsFunc(words, func(w string) bool { return w == "" || strings.ContainsFunc(w, specialToCmd) }) {
			return name, words[1:], sure
		}
	}
	for _, arg := range args {
		for word := range strings.FieldsFuncSeq(arg, specialToCmd) {
			name, _ = launcherName(word)
			if _, ok := launchers[name]; ok {
				return name, nil, false
			}
		}
	}
	return "", nil, false
}

// spec returns the argument that names the package, or "" if that isn't clear.
// command is the program to run from it, if that has an argument of its own.
func (l *launcher) spec(args []string) (spec, command string) {
	if l.subcommand != "" {
		if len(args) == 0 || args[0] != l.subcommand {
			return "", ""
		}
		args = args[1:]
	}
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if args[0] == "--" {
			args = args[1:]
			break
		}
		if slices.Contains(l.flags, args[0]) {
			args = args[1:]
			continue
		}
		option, value, rest := cutOption(args)
		args = rest
		switch {
		case value == "":
			return "", ""
		case slices.Contains(l.options, option):
		case slices.Contains(l.from, option) && spec == "":
			spec = value
		default:
			return "", "" // unknown, or a second package
		}
	}
	switch {
	case len(args) == 0 || args[0] == "":
		return "", ""
	case spec != "":
		return spec, args[0]
	default:
		return args[0], ""
	}
}

// cutOption splits the option and its value off args. The value is empty if there
// is none, or if it looks like another option.
func cutOption(args []string) (option, value string, rest []string) {
	option, value, inline := strings.Cut(args[0], "=")
	switch {
	case inline && strings.HasPrefix(option, "--"):
		return option, value, args[1:]
	case inline || len(args) == 1 || strings.HasPrefix(args[1], "-"):
		return option, "", args[1:]
	default:
		return option, args[1], args[2:]
	}
}

// The parsers below accept less than the tools do. Capital letters are left out
// of every name, and a dot out of a Python one, because it could be a file's.
var (
	npmSpec    = regexp.MustCompile(`^((?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*)(?:@([0-9A-Za-z^~<>=*][0-9A-Za-z.^~<>=*| +_-]*))?$`)
	npmVersion = regexp.MustCompile(`^` + npmNumber + `\.` + npmNumber + `\.` + npmNumber + `(?:-` + npmPrerelease + `(?:\.` + npmPrerelease + `)*)?$`)
	// npmFile matches what npm takes for a file wherever it is in an argument.
	npmFile = regexp.MustCompile(`(?i)\.(?:tgz|tar|tar\.gz|tar\.zst|tzst)$`)

	pythonSpec = regexp.MustCompile(`^([a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)(?:\[[a-z0-9,_-]*\])?(?:(@|==)(` + pythonVersion + `|latest)|(?:[<>=!~]=?[0-9a-z.*!]+,?)+)?$`)
	// interpreter matches the names that uvx takes for Python itself.
	interpreter = regexp.MustCompile(`^(?:c?python|pypy|graalpy)[0-9tw]*$`)

	// imageSpec's groups are the name, the tag and the digest.
	imageSpec = regexp.MustCompile(`^((?:(?:localhost|[a-z0-9-]+(?:\.[a-z0-9-]+)+|[a-z0-9-]+:\d+|[a-z0-9-]+(?:\.[a-z0-9-]+)+:\d+)/)?` +
		imageFolder + `(?:/` + imageFolder + `)*)(?::([0-9A-Za-z_][0-9A-Za-z_.-]*))?(?:@(` + digestPrefix + `[0-9a-f]{64}))?$`)
	// imageID matches the ID of an image, or the start of one, which Docker
	// accepts in place of a name.
	imageID = regexp.MustCompile(`^(?:` + digestPrefix + `)?[0-9a-f]+$`)
)

const (
	digestPrefix = "sha256:"
	// npm takes anything else for a tag, also a number over 2^53.
	npmNumber     = `(?:0|[1-9]\d{0,14})`
	npmPrerelease = `(?:` + npmNumber + `|\d*[A-Za-z-][0-9A-Za-z-]*)`
	pythonVersion = `(?:\d+!)?\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)*`
	imageFolder   = `[a-z0-9]+(?:(?:\.|__?|-+)[a-z0-9]+)*`
)

func parseNpmSpec(spec string) (name, version string) {
	m := npmSpec.FindStringSubmatch(spec)
	if m == nil || npmFile.MatchString(spec) {
		return "", ""
	}
	if !npmVersion.MatchString(m[2]) {
		return m[1], "" // a range or a tag
	}
	return m[1], m[2]
}

func parsePythonSpec(spec string) (name, version string) {
	m := pythonSpec.FindStringSubmatch(spec)
	switch {
	case m == nil:
		return "", ""
	case interpreter.MatchString(m[1]):
		return "", ""
	case m[3] == "latest":
		return m[1], ""
	default:
		return m[1], m[3]
	}
}

func parseImage(spec string) (name, version string) {
	m := imageSpec.FindStringSubmatch(spec)
	if m == nil || imageID.MatchString(spec) {
		return "", ""
	}
	name = strings.TrimPrefix(strings.TrimPrefix(m[1], "index.docker.io/"), "docker.io/")
	if short := strings.TrimPrefix(name, "library/"); !strings.Contains(short, "/") {
		name = short
	}
	if m[3] != "" {
		return name, m[3]
	}
	return name, m[2]
}
