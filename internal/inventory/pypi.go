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

// The limits keep the worst case of one crafted file to a few seconds of CPU
// and 128 MB of memory. Unlike npm's, these extractors take time in
// proportion to the file's size, given what is done to their input first. The worst cases were measured on generated files packed with the
// smallest possible entries.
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
// SCALIBR's other Python extractors are left out because they don't say what
// is installed: pyproject.toml, setup.py, setup.cfg and notebooks declare
// what a project asks for, and wheels are downloaded archives. Its Conda
// extractor reports Conda packages, such as openssl, as PyPI packages of the
// same name; the Python ones among them are found by their metadata.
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
		{fileExtractor: tomlLockfile{poetry, poetry}, maxSize: maxTOMLLockSize},
		{fileExtractor: tomlLockfile{pdm, pdm}, maxSize: maxTOMLLockSize},
		// SCALIBR's uv extractor compares every package with every optional
		// dependency and can keep a string for each pair: 128 KiB takes
		// 300 MB. Poetry's reads the same fields without doing that. It
		// also reports the project itself, which uv's leaves out only when
		// the project isn't installed.
		{fileExtractor: tomlLockfile{uv, poetry}, maxSize: maxTOMLLockSize},
		{fileExtractor: tomlLockfile{pep751, pep751}, maxSize: maxTOMLLockSize},
		{fileExtractor: pipfileLock{}, maxSize: maxPipfileLockSize},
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
// checkTOML finds it safe to parse.
type tomlLockfile struct {
	fileExtractor // names the format and chooses its files
	parser        fileExtractor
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
	return l.parser.Extract(ctx, withContents(input, b))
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
		switch dir {
		case "site-packages", "dist-packages", "node_modules":
			return true
		}
	}
	return false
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

// pipfileLock reads Pipenv's Pipfile.lock. It doesn't use SCALIBR's extractor,
// which misses packages without an error: it reads only the default and
// develop categories, though a Pipfile can define others, and it takes
// "Version" for "version", which Pipenv doesn't. It also searches the file
// from the start for each package, so 256 KiB takes six seconds.
type pipfileLock struct{}

func (pipfileLock) Name() string { return "affectd/pipfile-lock" }

func (pipfileLock) FileRequired(api filesystem.FileAPI) bool {
	return path.Base(api.Path()) == "Pipfile.lock" && !insideInstalled(api.Path())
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
			// A package installed from a path or a repository has no version.
			var fields map[string]json.RawMessage
			var spec string
			if json.Unmarshal(entry, &fields) != nil ||
				fields["version"] != nil && json.Unmarshal(fields["version"], &spec) != nil {
				err = ErrIncomplete
				continue
			}
			version := exactVersion(spec)
			if version != "" {
				inv.Packages = append(inv.Packages, &extractor.Package{Name: name, Version: version})
			} else if spec != "" {
				err = ErrIncomplete
			}
		}
	}
	return inv, err
}

var dropBrackets = strings.NewReplacer("(", " ", ")", " ")

// requirementsFile reads the exact pins of a requirements file. A package
// that isn't pinned is left out, because the file doesn't say which version is
// installed. SCALIBR's extractor reports it under the lowest version allowed,
// and drops without an error what it can't parse, so it is given only the
// pins, and each must come back as a package.
type requirementsFile struct {
	parser fileExtractor
}

func (requirementsFile) Name() string { return "affectd/requirements" }

// FileRequired accepts more than SCALIBR does: the common layout is a
// requirements directory with files such as dev.txt in it.
func (requirementsFile) FileRequired(api filesystem.FileAPI) bool {
	return isRequirements(api.Path())
}

func isRequirements(p string) bool {
	return path.Ext(p) == ".txt" && !insideInstalled(p) &&
		(strings.Contains(path.Base(p), "requirements") || path.Base(path.Dir(p)) == "requirements")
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
		pins     bytes.Buffer // one requirement on each line
		versions []string     // the version each pins
		missed   bool
	)
	for line := range requirementLines(text) {
		if strings.HasPrefix(line, "-") {
			missed = missed || includesUnread(input.Path, line)
			continue
		}
		// pip reads options from the first word that starts with "-", and
		// an environment marker after ";". Brackets around the constraints
		// are allowed, but SCALIBR doesn't know them.
		line, _, _ = strings.Cut(line, " -")
		line, _, _ = strings.Cut(line, ";")
		line = dropBrackets.Replace(line)
		if version := exactVersion(line); version != "" {
			pins.WriteString(line + "\n")
			versions = append(versions, version)
		}
	}

	inv, err := r.parser.Extract(ctx, withContents(input, pins.Bytes()))
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	for _, p := range inv.Packages {
		// SCALIBR gives no version for "==1.0,<2".
		p.Version = versions[p.Location.Descriptor.File.LineNumber-1]
	}
	if missed || len(inv.Packages) < len(versions) {
		err = ErrIncomplete
	}
	return inv, err
}

var (
	// requirementsCoding matches the comment that sets a file's encoding.
	requirementsCoding = regexp.MustCompile(`^#.*?coding[:=]\s*([-\w.]+)`)
	// asciiCompatible matches encodings in which ASCII text means itself.
	asciiCompatible = regexp.MustCompile(`(?i)^(utf[-_]?8([-_]sig)?|(us[-_])?ascii|latin[-_]?1|iso[-_]8859[-_]\d+|(cp|windows[-_])125\d)$`)
	errEncoding     = errors.New("unsupported encoding")
)

// decodeRequirements returns the text of a requirements file as pip reads it,
// with "\n" for every line break and a space for other white space. Windows
// PowerShell writes UTF-16, so "pip freeze > requirements.txt" makes such a
// file there. An encoding that hides text from a reader who expects ASCII,
// such as UTF-7, is refused.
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
	text = strings.TrimLeft(text, "\ufeff")
	return strings.Map(plainSpace, strings.ReplaceAll(text, "\r\n", "\n")), nil
}

// plainSpace maps what ends a line for Python's str.splitlines to "\n", and
// what else it counts as white space to " ".
func plainSpace(r rune) rune {
	switch r {
	case '\n', '\r', '\v', '\f', '\x1c', '\x1d', '\x1e', '\u0085', '\u2028', '\u2029':
		return '\n'
	case '\x1f':
		return ' '
	}
	if unicode.IsSpace(r) {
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

var requirementsComment = regexp.MustCompile(`(^|\s+)#.*$`)

// requirementLines yields the lines of a requirements file as pip sees them:
// a line that ends in "\" is joined to the next one, then comments go.
func requirementLines(text string) iter.Seq[string] {
	return func(yield func(string) bool) {
		var joined strings.Builder
		for line := range strings.SplitSeq(text+"\n", "\n") {
			comment := strings.HasPrefix(strings.TrimSpace(line), "#")
			if strings.HasSuffix(line, `\`) && !comment {
				joined.WriteString(strings.Trim(line, `\`))
				continue
			}
			if comment {
				line = " " + line // so that it is one after joining, too
			}
			joined.WriteString(line)
			line = strings.TrimSpace(requirementsComment.ReplaceAllString(joined.String(), ""))
			joined.Reset()
			if line != "" && !yield(line) {
				return
			}
		}
	}
}

// requirementsInclude matches an option that includes another requirements
// file, in the spellings that pip's option parser takes, and captures the
// file. A constraints file ("-c") installs nothing, so it isn't one.
var requirementsInclude = regexp.MustCompile(`(?:^|\s)(?:-r|--requirem\w*)[\s=]*("[^"]*"|'[^']*'|\S+)`)

// includesUnread reports whether the options in line, from the requirements
// file at the path from, include a file that the scan doesn't read. The walk
// reads those with a usual name itself, so they aren't followed from here:
// that would let a crafted tree of n files cost n² reads.
func includesUnread(from, line string) bool {
	for _, m := range requirementsInclude.FindAllStringSubmatch(line, -1) {
		name := strings.Trim(m[1], `"'`)
		// Beyond a plain relative path there are URLs, drive letters,
		// variables, and quotes and escapes in the middle.
		if path.IsAbs(name) || strings.ContainsAny(name, `:$\"'`) {
			return true
		}
		name = path.Join(path.Dir(from), name)
		if !fs.ValidPath(name) || !isRequirements(name) {
			return true
		}
	}
	return false
}

// installedMetadata reads the metadata of an installed package with SCALIBR's
// extractor for it.
type installedMetadata struct {
	parser fileExtractor
}

func (installedMetadata) Name() string { return "affectd/pypi-installed-metadata" }

// FileRequired doesn't ask SCALIBR's extractor, which also reads wheels and
// skips oversized metadata without an error.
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
	// Python also ends a header at a lone "\r", so one could hide a header
	// from a parser that doesn't. Most files have none, and needn't be copied.
	if bytes.IndexByte(b, '\r') >= 0 {
		b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
		b = bytes.ReplaceAll(b, []byte("\r"), []byte("\n"))
	}
	inv, err := m.parser.Extract(ctx, withContents(input, b))
	name, version := m.nameFromPath(input.Path)
	listed := slices.ContainsFunc(inv.Packages, func(p *extractor.Package) bool {
		// Directory names have "_" where the version has "-".
		return PyPI.normalize(p.Name) == PyPI.normalize(name) && strings.ReplaceAll(p.Version, "-", "_") == version
	})
	if version != "" && !listed {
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
func installedDist(p string) (name, version string, ok bool) {
	dir, base := path.Split(p)
	dir = path.Clean(dir)
	var dist string
	switch {
	case base == "METADATA":
		dist, ok = strings.CutSuffix(path.Base(dir), ".dist-info")
	case base == "PKG-INFO" && path.Base(dir) == "EGG-INFO":
		dist, ok = strings.CutSuffix(path.Base(path.Dir(dir)), ".egg")
	case base == "PKG-INFO":
		dist, ok = strings.CutSuffix(path.Base(dir), ".egg-info")
	default:
		dist, ok = strings.CutSuffix(base, ".egg-info")
	}
	if !ok {
		return "", "", false
	}
	name, version = splitDist(dist)
	return name, version, true
}

// splitDist splits name-version or name-version-py3.12. Neither part can
// contain "-": tools write "_" instead.
func splitDist(dist string) (name, version string) {
	name, rest, _ := strings.Cut(dist, "-")
	version, _, _ = strings.Cut(rest, "-")
	return name, version
}

// zippedEgg reports a package that setup.py install left as one zip file,
// such as site-packages/name-1.0-py3.12.egg, from which Python imports it. The
// file's name says what it is, so the archive isn't opened.
type zippedEgg struct{}

func (zippedEgg) Name() string { return "affectd/pypi-zipped-egg" }

// FileRequired leaves out eggs elsewhere, which are downloads, as wheels are.
func (zippedEgg) FileRequired(api filesystem.FileAPI) bool {
	p := api.Path()
	if path.Ext(p) != ".egg" {
		return false
	}
	dir := path.Base(path.Dir(p))
	return dir == "site-packages" || dir == "dist-packages"
}

func (zippedEgg) nameFromPath(p string) (name, version string) {
	return splitDist(strings.TrimSuffix(path.Base(p), ".egg"))
}

func (e zippedEgg) Extract(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	name, version := e.nameFromPath(input.Path)
	if version == "" {
		return scalibrinv.Inventory{}, ErrIncomplete
	}
	return scalibrinv.Inventory{Packages: []*extractor.Package{{Name: name, Version: version}}}, nil
}
