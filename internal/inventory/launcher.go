package inventory

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// MCPPackage is a package that a server's entry asks a launcher such as npx for,
// if nothing known in the entry can make it another one. It says what to look up.
// It is what the configuration asks for, not proof of what runs, and never means
// that a server is safe:
//
//   - A package named by --package, --from or --with is downloaded, but the
//     program that runs can be any other, such as node with a file of the project.
//   - What the entry doesn't show can change what runs: a program of the same name
//     that is already installed or in the project's own package.json, a project's
//     .npmrc, a launcher that the project brings, a folder mounted into a
//     container, or an environment variable that affectd doesn't know.
type MCPPackage struct {
	// Ecosystem is where the launcher gets its packages. It is empty if the
	// command isn't a launcher that affectd knows. If Ecosystem is set and Name
	// is empty, a package runs or may run, but it is unknown which. For Windows'
	// cmd, a launcher's name anywhere in its arguments is enough for that, and so
	// is a path to one in a command that holds the arguments too.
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
	ecosystem Ecosystem
	// runWords are what the arguments have to start with to run a package, if the
	// program does other things too: the ways to write each word. A word can be an
	// option, whose value may follow a "=".
	runWords [][]string
	// splitsValues is whether the program reads "--yes=exec" as two arguments if
	// the option has no value.
	splitsValues bool
	// named are the options whose value is a package to download. The program to
	// run then has an argument of its own.
	named []string
	// namesSeveral is whether such a value can be several packages with commas
	// between them, and the first other argument is never a package.
	namesSeveral bool
	subcommand   string   // what has to come first for the package to be known, if anything
	flags        []string // options without a value
	options      []string // options with a value
	// value matches the values that the options may have. Any will do if it is nil.
	value *regexp.Regexp
	// parse splits the argument that names the package. The name is empty if
	// the argument is anything else, such as a URL or a folder. If parse is nil,
	// the package is always unknown.
	parse func(spec string) (name, version string)
}

// launchers has more than one for a program that can run packages in several ways.
var launchers = map[string][]*launcher{
	"npx": {{
		ecosystem: NPM,
		named:     []string{"-p", "--package"},
		flags:     []string{"-y", "--yes", "--no-install", "-q", "--quiet", "--offline", "--prefer-offline", "--prefer-online"},
		parse:     parseNpmSpec,
	}},
	"uvx": {{
		ecosystem: PyPI,
		named:     []string{"--from"},
		flags:     []string{"-q", "--quiet", "-v", "--verbose", "--isolated", "--offline", "-n", "--no-cache", "--refresh"},
		options:   []string{"-p", "--python"},
		value:     pythonNumber,
		parse:     parsePythonSpec,
	}},
	"docker": {{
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
	}},
	// npm completes "exe", because no other command starts with it.
	"npm":  {{ecosystem: NPM, runWords: [][]string{{"exec", "exe", "x"}}, splitsValues: true}},
	"bunx": {{ecosystem: NPM}},
	"bun":  {{ecosystem: NPM, runWords: [][]string{{"x"}}}},
	"uv": {
		{ecosystem: PyPI, runWords: [][]string{{"tool"}, {"run", "uvx"}}},
		// Without --with, it runs a program of the project.
		{
			ecosystem:    PyPI,
			runWords:     [][]string{{"run"}, uvWith},
			subcommand:   "run",
			named:        uvWith,
			namesSeveral: true,
			flags: []string{
				"-q", "--quiet", "-v", "--verbose", "--isolated", "--offline", "-n", "--no-cache", "--refresh",
				"--frozen", "--locked", "--no-sync", "--exact", "--active", "--no-project", "--no-dev",
				"-m", "--module", "-s", "--script", "--gui-script", // say what the program is
			},
			options: []string{"-p", "--python"},
			value:   pythonNumber,
			parse:   parseRequirement,
		},
	},
}

var (
	uvWith = []string{"-w", "--with"}
	// pythonNumber matches a version of Python. A path would be to a program.
	pythonNumber = regexp.MustCompile(`^\d+(?:\.\d+)*$`)
)

// maxSpecLen bounds the argument that names a package. A longer one is unknown.
const maxSpecLen = 256

// launchedPackages returns the packages that program is asked for with these
// arguments. There is always at least one, which is empty if program isn't a
// launcher. program is a command as mcpPrograms returns it. known is whether
// nothing else in the server's entry can change which packages those are.
func launchedPackages(program string, args []string, known bool) []MCPPackage {
	name, sure := launcherName(program)
	l := findLauncher(name, args)
	if name == "cmd" {
		var innerSure bool
		l, args, innerSure = cmdLauncher(args)
		sure = sure && innerSure
	}
	if l == nil {
		return []MCPPackage{{}}
	}
	var specs []string
	if known && sure && l.parse != nil {
		specs = l.specs(args)
	}
	if len(specs) == 0 {
		return []MCPPackage{{Ecosystem: l.ecosystem}}
	}
	packages := make([]MCPPackage, len(specs))
	for i, spec := range specs {
		packages[i] = l.pkg(spec)
	}
	return packages
}

// pkg returns the package that spec names.
func (l *launcher) pkg(spec string) MCPPackage {
	unknown := MCPPackage{Ecosystem: l.ecosystem}
	if len(spec) > maxSpecLen {
		return unknown
	}
	name, version := l.parse(spec)
	if likeCredential(name) {
		return unknown
	}
	if likeCredential(version) && !strings.HasPrefix(version, digestPrefix) {
		version = ""
	}
	return MCPPackage{Ecosystem: l.ecosystem, Name: l.ecosystem.Normalize(name), Version: version}
}

// findLauncher returns the launcher with this name, or nil if there is none or it
// does something else with these arguments.
func findLauncher(name string, args []string) *launcher {
	for _, l := range launchers[name] {
		if l.mayStart(args, l.runWords) {
			return l
		}
	}
	return nil
}

// isWord reports whether arg is one of words, or can hold an option among them, as
// "--with=x", "-wx" and "-qw" do.
func isWord(words []string, arg string) bool {
	return slices.ContainsFunc(words, func(word string) bool {
		switch {
		case arg == word:
			return true
		case strings.HasPrefix(word, "--"):
			return strings.HasPrefix(arg, word+"=")
		case strings.HasPrefix(word, "-"):
			return strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.Contains(arg, word[1:])
		default:
			return false
		}
	})
}

// variableWord matches an argument that can be a command, depending on a variable
// in it. With a "/", it would be a file.
var variableWord = regexp.MustCompile(`^[a-z]*(?:\$\{[^/\\]*\}|%[^/\\]*%)[a-z]*$`)

// mayStart reports whether args can start with words, some of l's. Options can come before each
// of them. Which options take a value isn't known, so a word after one can be its
// value or not. A variable there is taken for a value, as in "npm --prefix
// ${CLAUDE_PLUGIN_ROOT} start", which plugins often have.
func (l *launcher) mayStart(args []string, words [][]string) bool {
	if len(words) == 0 {
		return true
	}
	mayBeValue := false
	for i, arg := range args {
		option, value, inline := strings.Cut(arg, "=")
		switch {
		case arg == leftOut:
			return true
		case arg == "":
			// More than one space between two words.
		case isWord(words[0], arg) && l.mayStart(args[i+1:], words[1:]):
			return true
		case strings.HasPrefix(option, "-"):
			if inline && l.splitsValues && slices.Contains(words[0], value) && l.mayStart(args[i+1:], words[1:]) {
				return true
			}
			mayBeValue = !inline && arg != "--"
		case mayBeValue:
			mayBeValue = false
		default:
			return variableWord.MatchString(arg)
		}
	}
	return false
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
// than one command, sure is false, and l is the first launcher among them. l is
// nil if there is none.
func cmdLauncher(args []string) (l *launcher, rest []string, sure bool) {
	if len(args) < 2 || !strings.EqualFold(args[0], "/c") {
		return anyLauncher(args), nil, false
	}
	words := args[1:]
	if len(words) == 1 {
		words = splitAtSpaces(words[0])
	}
	plain := !slices.ContainsFunc(words, func(word string) bool {
		return strings.ContainsFunc(strings.ReplaceAll(word, " ", ""), specialToCmd)
	})
	name, sure := launcherName(words[0])
	l = findLauncher(name, words[1:])
	switch {
	case l != nil && plain:
		rest = slices.Clone(words[1:])
		for i, word := range rest {
			if strings.Contains(word, " ") {
				// Whether it has quotes around it depends on the tool. That only
				// matters before the package, where "" makes it unknown.
				rest[i] = ""
			}
		}
		return l, rest, sure && !strings.Contains(words[0], " ")
	case l != nil:
		return l, nil, false
	case launchers[name] != nil && plain:
		// Without quotes, each word of an argument is one itself.
		return findLauncher(name, splitAtSpaces(strings.Join(words[1:], " "))), nil, false
	default:
		return anyLauncher(args), nil, false
	}
}

// startedLauncher is a launcher that a command line may start, and what is still
// missing of its words.
type startedLauncher struct {
	l       *launcher
	missing [][]string
}

// next takes the next word and reports whether nothing is missing any more.
func (s *startedLauncher) next(word string) bool {
	if isWord(s.missing[0], word) {
		s.missing = s.missing[1:]
	}
	return len(s.missing) == 0
}

// anyLauncher returns the first launcher that Windows' cmd could start with these
// arguments, or nil if there is none.
func anyLauncher(args []string) *launcher {
	// Where an option's value ends can't be told, so the words of a launcher may
	// be anywhere after its name.
	var all []*startedLauncher
	for word := range strings.FieldsFuncSeq(strings.Join(args, " "), specialToCmd) {
		for _, s := range all {
			if s.next(word) {
				return s.l
			}
		}
		name, _ := launcherName(word)
		for _, l := range launchers[name] {
			if l.runWords == nil {
				return l
			}
			if !slices.ContainsFunc(all, func(s *startedLauncher) bool { return s.l == l }) {
				all = append(all, &startedLauncher{l, l.runWords})
			}
		}
	}
	return nil
}

// splitAtSpaces returns the words of a command line without quotes. leftOut stands
// for those after the first maxMCPArgs.
func splitAtSpaces(line string) []string {
	words := strings.SplitN(line, " ", maxMCPArgs+1)
	if len(words) > maxMCPArgs {
		words[maxMCPArgs] = leftOut
	}
	return words
}

var (
	commandWord = regexp.MustCompile(`(?:[^\s"']|"[^"]*"|'[^']*')+`)
	quotes      = strings.NewReplacer(`"`, "", "'", "")
)

// commandWords returns the arguments in rest, which follows the program in a
// command line. leftOut stands for those after the first maxMCPArgs.
func commandWords(rest string) []string {
	// A quote here ends the program's name.
	words := commandWord.FindAllString(strings.TrimLeft(rest, `"'`), maxMCPArgs+1)
	for i, word := range words {
		words[i] = quotes.Replace(word)
	}
	if len(words) > maxMCPArgs {
		words[maxMCPArgs] = leftOut
	}
	return words
}

// specs returns the arguments that name a package, or none if that isn't clear.
func (l *launcher) specs(args []string) []string {
	if l.subcommand != "" {
		if len(args) == 0 || args[0] != l.subcommand {
			return nil
		}
		args = args[1:]
	}
	var named []string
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
		switch {
		case value == "" || value == leftOut:
			return nil
		case slices.Contains(l.named, option):
			named = append(named, value)
		case !slices.Contains(l.options, option) || l.value != nil && !l.value.MatchString(value):
			return nil
		}
		args = rest
	}
	if len(named) == 0 && !l.namesSeveral {
		return args[:min(1, len(args))]
	}
	if len(args) > 0 && (args[0] == "" || args[0] == leftOut || strings.IndexAny(args[0], "$%") == 0) {
		return nil // it could be another option
	}
	return l.splitSpecs(named)
}

// splitSpecs splits the values that name several packages, if l allows that. A
// value that has anything else in it, such as a URL, stays whole, because the comma
// could be part of that.
func (l *launcher) splitSpecs(values []string) []string {
	if !l.namesSeveral {
		return values
	}
	var specs []string
	for _, value := range values {
		// Without a limit, a small file could give millions of packages.
		if len(value) > maxMCPValueSize {
			specs = append(specs, value)
			continue
		}
		parts := splitAtCommas(value)
		if slices.ContainsFunc(parts, func(part string) bool { return l.pkg(part).Name == "" }) {
			parts = []string{value}
		}
		specs = append(specs, parts...)
	}
	return specs
}

// splitAtCommas splits a list of Python requirements as uv does. A comma can also
// be between a package's extras, as in "a[x,y]", or its versions, as in "a>1,<2".
func splitAtCommas(list string) []string {
	var parts []string
	start, inExtras := 0, false
	for i := range len(list) {
		switch list[i] {
		case '[':
			inExtras = true
		case ']':
			inExtras = false
		case ',':
			if next := strings.TrimLeft(list[i+1:], " "); inExtras || next != "" && strings.IndexByte("<>=!~", next[0]) >= 0 {
				continue
			}
			parts = append(parts, strings.TrimSpace(list[start:i]))
			start = i + 1
		}
	}
	return append(parts, strings.TrimSpace(list[start:]))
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

// parseRequirement parses what pip and uv take for a package to install. Unlike
// for uvx, what follows an "@" is a file or an address.
func parseRequirement(spec string) (name, version string) {
	if strings.Contains(spec, "@") {
		return "", ""
	}
	return parsePythonSpec(spec)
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
