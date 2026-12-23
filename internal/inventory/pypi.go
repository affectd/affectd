package inventory

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"math"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pdmlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/poetrylock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pylock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/requirements"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/uvlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/wheelegg"
	scalibrinv "github.com/google/osv-scalibr/inventory"
)

// The limits keep what one file can take to a few seconds of CPU and about
// 175 MB of memory, measured on generated files packed with the smallest
// possible entries.
const (
	// maxTOMLLockSize applies to poetry.lock, pdm.lock, uv.lock and
	// pylock.toml, and holds a few thousand packages with their hashes.
	// checkTOML bounds the memory.
	maxTOMLLockSize = 4 << 20
	// maxPipfileLockSize holds about 1,000 packages with their hashes.
	maxPipfileLockSize = 2 << 20
	// maxRequirementsSize holds over 10,000 pinned lines.
	maxRequirementsSize = 1 << 20
	// maxMetadataSize bounds an installed package's metadata, which includes
	// its whole README. Real ones are rarely over 200 KB.
	maxMetadataSize = 4 << 20
)

// pypiExtractors returns the extractors for Python packages: the lockfiles of
// Poetry, PDM, uv, Pipenv and PEP 751, pinned requirements files, and the
// metadata of each installed package.
//
// Other files are left out because they don't say what is installed:
// pyproject.toml, setup.py, setup.cfg and notebooks declare what a project asks
// for, and wheels are downloaded archives. Conda's own packages aren't PyPI
// packages; the Python ones among them are found by their metadata.
func pypiExtractors() ([]ecosystemExtractor, error) {
	var errs []error
	load := func(newExtractor func(*cpb.PluginConfig) (filesystem.Extractor, error)) filesystem.Extractor {
		// A nil configuration leaves the lockfile extractors' own size
		// limits off, as in npmExtractors.
		ex, err := newExtractor(nil)
		errs = append(errs, err)
		return ex
	}
	poetry, pdm, uv, pep751 := load(poetrylock.New), load(pdmlock.New), load(uvlock.New), load(pylock.New)
	reqs, metadata := load(requirements.New), load(wheelegg.New)
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}

	exs := []ecosystemExtractor{
		{fileExtractor: anyCase{tomlLockfile{poetry, poetry, false}}, maxSize: maxTOMLLockSize},
		{fileExtractor: anyCase{tomlLockfile{pdm, pdm, false}}, maxSize: maxTOMLLockSize},
		// uv.lock has the fields that Poetry's extractor reads, and that one
		// also reports the project itself.
		{fileExtractor: anyCase{tomlLockfile{uv, poetry, true}}, maxSize: maxTOMLLockSize},
		{fileExtractor: anyCase{tomlLockfile{pep751, pep751, true}}, maxSize: maxTOMLLockSize},
		{fileExtractor: anyCase{pipfileLock{}}, maxSize: maxPipfileLockSize},
		{fileExtractor: requirementsFile{reqs}, maxSize: maxRequirementsSize},
		{fileExtractor: installedMetadata{metadata}, maxSize: maxMetadataSize},
		// Nothing is read from an egg, so its size doesn't matter.
		{fileExtractor: zippedEgg{}, maxSize: math.MaxInt64},
	}
	for i := range exs {
		exs[i].ecosystem = PyPI
	}
	return exs, nil
}

// tomlLockfile reads a project's TOML lockfile with a SCALIBR extractor, if
// checkTOML accepts it.
type tomlLockfile struct {
	fileExtractor // names the format and chooses its files
	parser        fileExtractor
	// versionless is whether the format lets a package leave its version out:
	// uv does for the user's own projects, and PEP 751 for any package.
	versionless bool
}

// FileRequired skips a lockfile inside an installed package: it lists what
// the package's author installed, not what is installed here.
func (l tomlLockfile) FileRequired(api filesystem.FileAPI) bool {
	return l.fileExtractor.FileRequired(api) && !insideInstalled(api.Path())
}

func (l tomlLockfile) Extract(ctx context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	if err := checkTOML(b); err != nil {
		return scalibrinv.Inventory{}, err
	}
	inv, err := l.parser.Extract(ctx, withContents(input, b))
	if err != nil {
		return inv, err
	}
	unversioned := func(p *extractor.Package) bool { return p.Version == "" }
	if !l.versionless && slices.ContainsFunc(inv.Packages, unversioned) {
		return inv, ErrIncomplete
	}
	return inv, nil
}

// withContents returns input with b in place of the file's contents.
func withContents(input *filesystem.ScanInput, b []byte) *filesystem.ScanInput {
	in := *input
	in.Reader = bytes.NewReader(b)
	return &in
}

// insideInstalled reports whether the slash-separated path p is in a
// directory that package managers install into.
func insideInstalled(p string) bool {
	for dir := range strings.SplitSeq(path.Dir(p), "/") {
		if isSitePackages(dir) || strings.EqualFold(dir, "node_modules") {
			return true
		}
	}
	return false
}

// isSitePackages reports whether Python packages are installed into directories
// of this name.
func isSitePackages(dir string) bool {
	return strings.EqualFold(dir, "site-packages") || strings.EqualFold(dir, "dist-packages")
}

// exactPin matches a constraint that allows one version, and captures it. In
// "==1.*" the "*" allows many.
var exactPin = regexp.MustCompile(`===?\s*([^\s,=*]+)(?:[\s,]|$)`)

// exactVersion returns the version that the constraints in spec pin, or "" if
// they allow more than one. Other constraints can stand beside the exact one.
func exactVersion(spec string) string {
	if m := exactPin.FindStringSubmatch(spec); m != nil {
		return m[1]
	}
	return ""
}

var (
	// pipfileName and pipfileSpec match what Pipenv writes.
	pipfileName = regexp.MustCompile(`^[\w.-]+$`)
	pipfileSpec = regexp.MustCompile(`^[\w.!+*,<=>~ -]*$`)
)

// pipfileLock reads Pipenv's Pipfile.lock. It covers every category, because a
// Pipfile can define others beside default and develop, and takes keys only as
// Pipenv spells them.
type pipfileLock struct{}

func (pipfileLock) Name() string { return "affectd/pipfile-lock" }

// FileRequired expects the lower-case name that anyCase gives.
func (pipfileLock) FileRequired(api filesystem.FileAPI) bool {
	return path.Base(api.Path()) == "pipfile.lock" && !insideInstalled(api.Path())
}

func (pipfileLock) Extract(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	// Maps keep keys exactly as written, as in installedManifest.
	var categories map[string]json.RawMessage
	if err := json.Unmarshal(b, &categories); err != nil {
		return scalibrinv.Inventory{}, err
	}
	delete(categories, "_meta")
	var inv scalibrinv.Inventory
	for _, category := range categories {
		var entries map[string]json.RawMessage
		if json.Unmarshal(category, &entries) != nil {
			err = ErrIncomplete
			continue
		}
		for name, entry := range entries {
			if !pipfileName.MatchString(name) {
				err = ErrIncomplete
				continue
			}
			version, ok := pipfileVersion(entry)
			if !ok {
				err = ErrIncomplete
			}
			inv.Packages = append(inv.Packages, &extractor.Package{Name: name, Version: version})
		}
	}
	return inv, err
}

// pipfileVersion returns the version that a package's entry pins, or "" if it
// isn't known, and whether the entry is as Pipenv writes it. A package installed
// from a directory, a repository or a URL has no version there.
func pipfileVersion(entry json.RawMessage) (version string, ok bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(entry, &fields) != nil {
		return "", false
	}
	if fields["version"] == nil {
		return "", true
	}
	var spec string
	if json.Unmarshal(fields["version"], &spec) != nil || !pipfileSpec.MatchString(spec) {
		return "", false
	}
	version = exactVersion(spec)
	return version, fields["file"] == nil && (version != "" || spec == "")
}

var dropBrackets = strings.NewReplacer("(", " ", ")", " ")

var (
	// directReference matches "name @ URL", and captures the name.
	directReference = regexp.MustCompile(`^([A-Za-z0-9][\w.-]*)\s*(?:\[[^\[\]]*\]\s*)?@`)
	// namedRequirement matches a package's name, its extras and the start of
	// its constraints. A URL and a path don't match.
	namedRequirement = regexp.MustCompile(`^[A-Za-z0-9][\w.-]*\s*(?:\[[^\[\]]*\]\s*)?(?:[<=>!~,]|$)`)
	// archiveName matches a file that pip installs if it exists.
	archiveName = regexp.MustCompile(`(?i)\.(?:whl|zip|tar|tar\.\w+|tgz|tbz|txz|tlz)$`)
)

// requirementsFile reads the exact pins of a requirements file. A package
// that isn't pinned is left out, because the file doesn't say which version is
// installed. SCALIBR's extractor is given only the pins, one on each line, and
// each must come back as a package. Includes are never passed on to it.
type requirementsFile struct {
	parser fileExtractor
}

func (requirementsFile) Name() string { return "affectd/requirements" }

// FileRequired accepts the common layouts: a file with "requirements" in its
// name, or a requirements directory with files such as dev.txt in it.
func (requirementsFile) FileRequired(api filesystem.FileAPI) bool {
	return isRequirements(api.Path())
}

func isRequirements(p string) bool {
	// On a disk that ignores case, pip opens Requirements.txt when it is asked
	// for requirements.txt.
	lower := strings.ToLower(p)
	return path.Ext(lower) == ".txt" && !insideInstalled(p) &&
		(strings.Contains(path.Base(lower), "requirements") || path.Base(path.Dir(lower)) == "requirements")
}

func (r requirementsFile) Extract(ctx context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	text, err := decodeRequirements(b)
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	var (
		pins        bytes.Buffer // one requirement on each line
		versions    []string     // the version each pins
		direct      []*extractor.Package
		missed      bool // whether packages are listed that can't be followed
		unpinned    bool
		constrained bool // whether an unread file can pin what isn't pinned here
	)
	for line := range requirementLines(text) {
		if strings.HasPrefix(line, "-") {
			included, constraints := unreadFiles(input.Path, line)
			missed = missed || included
			constrained = constrained || constraints
			continue
		}
		line = strings.Map(plainSpace, line)
		// pip reads options from the first word that starts with "-", and
		// an environment marker after ";". Brackets around the constraints
		// are allowed and mean nothing.
		line, _, _ = strings.Cut(line, " -")
		line, _, _ = strings.Cut(line, ";")
		line = strings.TrimSpace(dropBrackets.Replace(line))
		if m := directReference.FindStringSubmatch(line); m != nil {
			// Installed from a URL, so the version isn't known.
			direct = append(direct, &extractor.Package{Name: m[1]})
		} else if !namedRequirement.MatchString(line) || archiveName.MatchString(line) {
			missed = true
		} else if version := exactVersion(line); version != "" {
			pins.WriteString(line + "\n")
			versions = append(versions, version)
		} else {
			unpinned = true
		}
	}

	inv, err := r.parser.Extract(ctx, withContents(input, pins.Bytes()))
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	for _, p := range inv.Packages {
		// The exact version, also when other constraints stand beside it.
		p.Version = versions[p.Location.Descriptor.File.LineNumber-1]
	}
	if missed || unpinned && constrained || len(inv.Packages) < len(versions) {
		err = ErrIncomplete
	}
	inv.Packages = append(inv.Packages, direct...)
	return inv, err
}

var (
	// requirementsCoding matches the comment that sets a file's encoding.
	// Python's \s includes "\v", unlike Go's.
	requirementsCoding = regexp.MustCompile(`^#.*?coding[:=][\s\v]*([-\w.]+)`)
	// asciiCompatible matches encodings in which ASCII text means itself.
	asciiCompatible = regexp.MustCompile(`(?i)^(utf[-_]?8([-_]sig)?|(us[-_])?ascii|latin[-_]?1|iso[-_]8859[-_]\d+|(cp|windows[-_])125\d)$`)
	errEncoding     = errors.New("unsupported encoding")
)

// decodeRequirements returns the text of a requirements file as pip reads it,
// with "\n" for every line break. Windows PowerShell writes UTF-16, so
// "pip freeze > requirements.txt" makes such a file there. An encoding that
// hides text from a reader who expects ASCII, such as UTF-7, is refused.
func decodeRequirements(b []byte) (string, error) {
	var text string
	switch {
	case bytes.HasPrefix(b, []byte("\xef\xbb\xbf")):
		text = string(b[3:])
	case bytes.HasPrefix(b, []byte("\xff\xfe")):
		text = decodeUTF16(b[2:], binary.LittleEndian)
	case bytes.HasPrefix(b, []byte("\xfe\xff")):
		text = decodeUTF16(b[2:], binary.BigEndian)
	default:
		first, rest, _ := bytes.Cut(b, []byte("\n"))
		second, _, _ := bytes.Cut(rest, []byte("\n"))
		for _, line := range [][]byte{first, second} {
			if m := requirementsCoding.FindSubmatch(line); len(m) > 1 && !asciiCompatible.Match(m[1]) {
				return "", errEncoding
			}
		}
		text = string(b)
		if !utf8.Valid(b) {
			// Some 8-bit encoding. They differ only in letters that no
			// package name has, so Latin-1 will do, in which each byte is
			// the character of that number.
			runes := make([]rune, len(b))
			for i, c := range b {
				runes[i] = rune(c)
			}
			text = string(runes)
		}
	}
	// UTF-32 and UTF-16 without a byte-order mark are full of zeros.
	if strings.Contains(text, "\x00") {
		return "", errEncoding
	}
	// Python drops a second mark from UTF-16.
	text = strings.TrimLeft(text, "\ufeff")
	return strings.Map(plainNewline, strings.ReplaceAll(text, "\r\n", "\n")), nil
}

// plainNewline maps what ends a line for Python's str.splitlines to "\n".
func plainNewline(r rune) rune {
	switch r {
	case '\r', '\v', '\f', '\x1c', '\x1d', '\x1e', '\u0085', '\u2028', '\u2029':
		return '\n'
	}
	return r
}

// isPythonSpace reports whether r, which isn't a line break, is white space to
// Python.
func isPythonSpace(r rune) bool { return r == '\x1f' || unicode.IsSpace(r) }

// plainSpace maps white space to " ".
func plainSpace(r rune) rune {
	if isPythonSpace(r) {
		return ' '
	}
	return r
}

func decodeUTF16(b []byte, order binary.ByteOrder) string {
	units := make([]uint16, 0, len(b)/2)
	for pair := range slices.Chunk(b, 2) {
		if len(pair) == 2 {
			units = append(units, order.Uint16(pair))
		}
	}
	return string(utf16.Decode(units))
}

// requirementsComment matches a comment and what isPythonSpace holds for
// before it.
var requirementsComment = regexp.MustCompile(`(^|[\s\x1f\p{Zs}]+)#.*$`)

// requirementLines yields the lines of a requirements file as pip sees them:
// a line that ends in "\" is joined to the next one, then comments go.
func requirementLines(text string) iter.Seq[string] {
	return func(yield func(string) bool) {
		var joined strings.Builder
		for line := range strings.SplitSeq(text+"\n", "\n") {
			comment := strings.HasPrefix(strings.TrimLeftFunc(line, isPythonSpace), "#")
			if strings.HasSuffix(line, `\`) && !comment {
				joined.WriteString(strings.Trim(line, `\`))
				continue
			}
			if comment {
				line = " " + line // so that it is one after joining, too
			}
			joined.WriteString(line)
			line = strings.TrimFunc(requirementsComment.ReplaceAllString(joined.String(), ""), isPythonSpace)
			joined.Reset()
			if line != "" && !yield(line) {
				return
			}
		}
	}
}

// requirementsOption matches an option that names another requirements file, in
// the spellings that pip's option parser takes, and captures the option if it
// is an include and not a constraints file, and then the file.
var requirementsOption = regexp.MustCompile(`(?:^|\s)(?:(-r\s*|--requirem\w*(?:=|\s+))|-c\s*|--cons\w*(?:=|\s+))(\S*)`)

// unreadFiles reports whether the options in line, from the requirements file
// at the path from, include a file that the scan doesn't read, and whether
// they name such a file for constraints, which installs nothing but can say
// which versions are. The walk reads those with a usual name itself, so they
// aren't followed from here: that would let a crafted tree of n files cost n²
// reads.
func unreadFiles(from, line string) (included, constraints bool) {
	// pip splits the options as a shell does, so quotes and escapes can hide
	// one, and only plain white space separates them. Without them every
	// option is in plain sight, but where a file's name ends isn't, so none is
	// taken for one that the walk reads.
	plain := strings.Map(func(r rune) rune {
		if strings.ContainsRune(`"'\`, r) || isPythonSpace(r) && r != ' ' && r != '\t' {
			return -1
		}
		return r
	}, line)
	for _, m := range requirementsOption.FindAllStringSubmatch(plain, -1) {
		name := path.Join(path.Dir(from), m[2])
		// Beyond a plain relative path there are URLs, drive letters and
		// variables.
		if plain == line && !path.IsAbs(m[2]) && !strings.ContainsAny(m[2], ":$") && fs.ValidPath(name) && isRequirements(name) {
			continue
		}
		if m[1] != "" {
			included = true
		} else {
			constraints = true
		}
	}
	return included, constraints
}

// installedMetadata reads the metadata of an installed package with SCALIBR's
// extractor for it.
type installedMetadata struct {
	parser fileExtractor
}

func (installedMetadata) Name() string { return "affectd/pypi-installed-metadata" }

// FileRequired accepts metadata of any size, so that extract reports what is
// too large, and leaves out wheels, which are downloads.
func (installedMetadata) FileRequired(api filesystem.FileAPI) bool {
	_, _, ok := installedDist(api.Path())
	return ok
}

// Extract reports the package under the name and version of the directory it
// is installed in, whose name pip checked against the one it was asked for.
// It doesn't check the version there, and either can differ from the
// metadata's, so what the metadata says is reported too, as installedManifest
// does for npm. A package can't hide by changing its metadata or breaking it.
func (m installedMetadata) Extract(ctx context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	// Python also ends a header at a lone "\r". Most files have none, and
	// needn't be copied.
	if bytes.IndexByte(b, '\r') >= 0 {
		b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
		b = bytes.ReplaceAll(b, []byte("\r"), []byte("\n"))
	}
	inv, err := m.parser.Extract(ctx, withContents(input, b))
	name, version := m.nameFromPath(input.Path)
	listed := slices.ContainsFunc(inv.Packages, func(p *extractor.Package) bool {
		// Directory names have "_" where the version has "-", and some have no
		// version.
		return PyPI.normalize(p.Name) == PyPI.normalize(name) &&
			(version == "" || strings.ReplaceAll(p.Version, "-", "_") == strings.ReplaceAll(version, "-", "_"))
	})
	if !listed {
		inv.Packages = append(inv.Packages, &extractor.Package{Name: name, Version: version})
	}
	return inv, err
}

func (installedMetadata) nameFromPath(p string) (name, version string) {
	name, version, _ = installedDist(p)
	return name, version
}

// installedDist returns the name and version in the path of an installed
// package's metadata, and whether the slash-separated path p is one:
//
//   - name-version.dist-info/METADATA, which pip and uv write.
//   - name-version-py3.12.egg-info/PKG-INFO, or that name as a single file,
//     which older tools write. A project installed in place has a
//     name.egg-info without a version.
//   - name-version-py3.12.egg/EGG-INFO/PKG-INFO, which setup.py install wrote.
//
// Case is ignored, as Python does on a disk that ignores it: there a wheel can
// make pip create name-version.DIST-INFO, which works like any other.
func installedDist(p string) (name, version string, ok bool) {
	dir, base := path.Split(p)
	dir = path.Clean(dir)
	var dist string
	switch {
	case strings.EqualFold(base, "METADATA"):
		dist, ok = cutSuffixFold(path.Base(dir), ".dist-info")
	case strings.EqualFold(base, "PKG-INFO") && strings.EqualFold(path.Base(dir), "EGG-INFO"):
		dist, ok = cutSuffixFold(path.Base(path.Dir(dir)), ".egg")
	case strings.EqualFold(base, "PKG-INFO"):
		dist, ok = cutSuffixFold(path.Base(dir), ".egg-info")
	default:
		dist, ok = cutSuffixFold(base, ".egg-info")
	}
	if !ok {
		return "", "", false
	}
	name, version = splitDist(dist)
	return name, version, true
}

// cutSuffixFold is strings.CutSuffix ignoring case.
func cutSuffixFold(s, suffix string) (before string, found bool) {
	i := len(s) - len(suffix)
	if i < 0 || !strings.EqualFold(s[i:], suffix) {
		return s, false
	}
	return s[:i], true
}

// distVersion splits name-version or name-version-py3.12. Tools write "_" for a
// "-" in the name, but pip also installs a wheel that doesn't, so the version
// starts at the first digit after a "-".
var distVersion = regexp.MustCompile(`^(.+?)-([vV]?\d.*?)(?:-py\d.*)?$`)

// splitDist returns the parts of dist, or all of it as the name if it has no
// version.
func splitDist(dist string) (name, version string) {
	if m := distVersion.FindStringSubmatch(dist); m != nil {
		return m[1], m[2]
	}
	return dist, ""
}

// zippedEgg reports a package that setup.py install left as one zip file,
// such as site-packages/name-1.0-py3.12.egg, from which Python imports it. The
// file's name says what it is, so the archive isn't opened.
type zippedEgg struct{}

func (zippedEgg) Name() string { return "affectd/pypi-zipped-egg" }

// FileRequired leaves out eggs elsewhere, which are downloads, as wheels are.
func (zippedEgg) FileRequired(api filesystem.FileAPI) bool {
	p := api.Path()
	if !strings.EqualFold(path.Ext(p), ".egg") {
		return false
	}
	return isSitePackages(path.Base(path.Dir(p)))
}

func (zippedEgg) nameFromPath(p string) (name, version string) {
	dist, _ := cutSuffixFold(path.Base(p), ".egg")
	return splitDist(dist)
}

func (e zippedEgg) Extract(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	name, version := e.nameFromPath(input.Path)
	inv := scalibrinv.Inventory{Packages: []*extractor.Package{{Name: name, Version: version}}}
	if version == "" {
		return inv, ErrIncomplete
	}
	return inv, nil
}
