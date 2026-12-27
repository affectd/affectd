package inventory

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// MCPPackage is the package that a launcher such as npx is asked to run as an MCP
// server, if nothing known in the server's entry can make it another one. It says
// what to look up, and is never proof that a server is safe. What the entry
// doesn't show can still change what runs: a program of the same name that is
// already installed or in the project's own package.json, a project's .npmrc, a
// launcher that the project brings, a folder mounted into a container, or an
// environment variable that affectd doesn't know.
type MCPPackage struct {
	// Ecosystem is where the launcher gets its packages. It is empty if the
	// command isn't a launcher that affectd knows. If Ecosystem is set and Name
	// is empty, it is unknown which package runs. For Windows' cmd, a launcher's
	// name anywhere in its arguments is enough for that.
	Ecosystem Ecosystem
	// Name is normalised like [Package.Name]. A Docker image's name is the short
	// form that Docker prints, without "docker.io/" and "library/".
	Name string
	// Version is empty if the arguments don't name an exact one, as with a range
	// or "latest" for npx. An image's is its digest, or else its tag, though a
	// tag can be moved to another image. A version or tag that looks like a
	// credential is left out.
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
	// value matches the values that the options may have. Any will do if it is nil.
	value *regexp.Regexp
	// parse splits the argument that names the package. The name is empty if
	// the argument is anything else, such as a URL or a folder.
	parse func(spec string) (name, version string)
}

// "--package" and "--from" aren't here, because the program to run then has an
// argument of its own, and can be from the system or the project.
var launchers = map[string]*launcher{
	"npx": {
		ecosystem: NPM,
		flags:     []string{"-y", "--yes", "--no-install", "-q", "--quiet", "--offline", "--prefer-offline", "--prefer-online"},
		parse:     parseNpmSpec,
	},
	"uvx": {
		ecosystem: PyPI,
		flags:     []string{"-q", "--quiet", "-v", "--verbose", "--isolated", "--offline", "-n", "--no-cache", "--refresh"},
		options:   []string{"-p", "--python"},
		value:     regexp.MustCompile(`^\d+(?:\.\d+)*$`), // a path would be to a program
		parse:     parsePythonSpec,
	},
	"docker": {
		ecosystem:  Docker,
		subcommand: "run",
		flags:      []string{"-i", "--interactive", "-t", "--tty", "-it", "-ti", "--rm", "--init", "--privileged", "--read-only", "-q", "--quiet"},
		options: []string{
			"-e", "--env", "--env-file", "-v", "--volume", "--mount", "--tmpfs", "-w", "--workdir", "-u", "--user",
			"--network", "--net", "--add-host", "-p", "--publish", "--name", "-h", "--hostname", "-l", "--label",
			"--pull", "--platform", "-m", "--memory", "--cpus", "--gpus", "--shm-size",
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
	spec := l.spec(args)
	if !sure || len(spec) > maxSpecLen {
		return unknown
	}
	pkg, version := l.parse(spec)
	if likeCredential(pkg) {
		return unknown
	}
	if likeCredential(version) && !strings.HasPrefix(version, digestPrefix) {
		version = ""
	}
	return MCPPackage{Ecosystem: l.ecosystem, Name: l.ecosystem.normalize(pkg), Version: version}
}

// likeCredential reports whether s has a capital letter, or a long run of
// letters and digits, as in a key or a UUID. Few packages have either, but most
// credentials do, and one could be in the wrong place. Others, such as a
// password in lower case, can't be told from a name.
func likeCredential(s string) bool {
	if s != strings.ToLower(s) {
		return true
	}
	other := func(r rune) bool { return !strings.ContainsRune(lowerAlphanumeric, r) }
	for run := range strings.FieldsFuncSeq(s, other) {
		mixed := strings.ContainsAny(run, decimalDigits) && strings.Trim(run, decimalDigits) != ""
		if mixed && (len(run) >= 20 || len(run) >= 12 && strings.Trim(run, hexDigits) == "") {
			return true
		}
	}
	return false
}

// absoluteProgram matches a program in a folder that doesn't depend on the
// project. A backslash isn't a separator after a "/", so there it is part of a
// name. dependentFolder finds what makes such a path depend on it after all, or
// on a variable or another computer.
var (
	absoluteProgram = regexp.MustCompile(`^(?:/[^\\]*|[A-Za-z]:[\\/].*)$`)
	dependentFolder = regexp.MustCompile(`^//|^/+proc/|[\\/]\.\.?[\\/]|[$%]`)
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

// specialToCmd reports whether Windows' cmd may not pass r on as it is. It
// splits arguments at a space, unless there are quotes around them.
func specialToCmd(r rune) bool {
	return !unicode.IsLetter(r) && !strings.ContainsRune(decimalDigits+`@/\._:=+~-`, r)
}

// cmdLauncher returns the launcher that Windows' cmd starts with these arguments,
// as in "cmd /c npx -y server", which is how npx is started there, and the
// launcher's own arguments. If cmd could read them in any other way, such as more
// than one command, sure is false, and name is the first launcher among them.
func cmdLauncher(args []string) (name string, rest []string, sure bool) {
	if len(args) > 1 && strings.EqualFold(args[0], "/c") {
		words := slices.Clone(args[1:])
		if len(words) == 1 {
			words = strings.Split(words[0], " ")
		}
		plain := true
		for i, word := range words {
			plain = plain && !strings.ContainsFunc(strings.ReplaceAll(word, " ", ""), specialToCmd)
			if strings.Contains(word, " ") {
				// Whether it has quotes around it depends on the tool. That only
				// matters before the package, where "" makes it unknown.
				words[i] = ""
			}
		}
		name, sure = launcherName(words[0])
		if _, known := launchers[name]; known && plain {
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
func (l *launcher) spec(args []string) string {
	if l.subcommand != "" {
		if len(args) == 0 || args[0] != l.subcommand {
			return ""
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
		if value == "" || !slices.Contains(l.options, option) || l.value != nil && !l.value.MatchString(value) {
			return ""
		}
		args = rest
	}
	if len(args) == 0 {
		return ""
	}
	return args[0]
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
	interpreter = regexp.MustCompile(`^(?:c?python|cp|pypy|pp|graalpy|gp|pyodide)[0-9tw-]*$`)

	// imageSpec's groups are the name, the tag and the digest.
	imageSpec = regexp.MustCompile(`^((?:(?:localhost|[a-z0-9-]+(?:\.[a-z0-9-]+)+|[a-z0-9-]+:\d+|[a-z0-9-]+(?:\.[a-z0-9-]+)+:\d+)/)?` +
		imageFolder + `(?:/` + imageFolder + `)*)(?::([0-9A-Za-z_][0-9A-Za-z_.-]*))?(?:@(` + digestPrefix + `[0-9a-f]{64}))?$`)
	// imageID matches the ID of an image, or the start of one, which Docker
	// accepts in place of a name.
	imageID = regexp.MustCompile(`^(?:` + digestPrefix + `)?[0-9a-f]+$`)
)

const (
	decimalDigits     = "0123456789"
	hexDigits         = decimalDigits + "abcdef"
	lowerAlphanumeric = hexDigits + "ghijklmnopqrstuvwxyz"

	digestPrefix = "sha256:"
	// npm takes a number over 2^53 for a tag, so these have at most 15 digits.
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
	name, version = m[1], cmp.Or(m[3], m[2])
	for _, hub := range []string{"index.docker.io/", "docker.io/"} {
		short, ok := strings.CutPrefix(name, hub)
		if !ok {
			continue
		}
		if folder, _, ok := strings.Cut(short, "/"); ok && (folder == "localhost" || strings.Contains(folder, ".")) {
			return "", "" // it would look like an image of another registry
		}
		name = short
		break
	}
	if short := strings.TrimPrefix(name, "library/"); !strings.Contains(short, "/") {
		name = short
	}
	return name, version
}
