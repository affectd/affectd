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
	"path"
	"slices"
	"strings"
	"unicode/utf16"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pdmlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pipfilelock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/poetrylock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pylock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/requirements"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/uvlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/wheelegg"
	scalibrfs "github.com/google/osv-scalibr/fs"
	scalibrinv "github.com/google/osv-scalibr/inventory"
)

// The limits keep the worst case of one crafted file to about five seconds of
// CPU and 128 MB of memory. Unlike npm's, these extractors take time in
// proportion to the file's size, given what projectLockfile does to their
// input. The worst cases were measured on generated files packed with the
// smallest possible entries.
const (
	// maxTOMLLockSize applies to poetry.lock, pdm.lock, uv.lock and
	// pylock.toml, and holds a few thousand packages with their hashes.
	// checkTOML bounds the memory.
	maxTOMLLockSize = 4 << 20
	// maxPipfileLockSize holds about 500 packages with their hashes.
	maxPipfileLockSize = 1 << 20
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
	pipfile, metadata := load(pipfilelock.New), load(wheelegg.New)
	reqs := requirementsFile{load(requirements.New)}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("inventory: %w", err)
	}

	exs := []ecosystemExtractor{
		{fileExtractor: projectLockfile{poetry, poetry, checkedTOML}, maxSize: maxTOMLLockSize},
		{fileExtractor: projectLockfile{pdm, pdm, checkedTOML}, maxSize: maxTOMLLockSize},
		// SCALIBR's uv extractor compares every package with every optional
		// dependency and can keep a string for each pair: 128 KiB takes
		// 300 MB. Poetry's reads the same fields without doing that. It
		// also reports the project itself, which uv's leaves out only when
		// the project isn't installed.
		{fileExtractor: projectLockfile{uv, poetry, checkedTOML}, maxSize: maxTOMLLockSize},
		{fileExtractor: projectLockfile{pep751, pep751, checkedTOML}, maxSize: maxTOMLLockSize},
		{fileExtractor: projectLockfile{pipfile, pipfile, compactJSON}, maxSize: maxPipfileLockSize},
		{fileExtractor: projectLockfile{reqs, reqs, decodeText}, maxSize: maxRequirementsSize},
		{fileExtractor: installedMetadata{metadata}, maxSize: maxMetadataSize},
	}
	for i := range exs {
		exs[i].ecosystem = PyPI
	}
	return exs, nil
}

// projectLockfile reads a project's lockfile with a SCALIBR extractor, after
// making the contents safe or cheap for it to parse.
type projectLockfile struct {
	fileExtractor // names the format and chooses its files
	parser        fileExtractor
	prepare       func([]byte) ([]byte, error)
}

// FileRequired skips a lockfile inside an installed package: it lists what
// the package's author installed, not what is installed here.
func (l projectLockfile) FileRequired(api filesystem.FileAPI) bool {
	return l.fileExtractor.FileRequired(api) && !insideInstalled(api.Path())
}

func (l projectLockfile) Extract(ctx context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	b, err = l.prepare(b)
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	prepared := *input
	prepared.Reader = bytes.NewReader(b)
	return l.parser.Extract(ctx, &prepared)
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

func checkedTOML(b []byte) ([]byte, error) { return b, checkTOML(b) }

// compactJSON puts the file on one line. SCALIBR's Pipfile.lock extractor
// finds each package's line number by searching from the start of the file,
// so its time grows with the square of the number of lines: 256 KiB takes six
// seconds. The scan doesn't use the line numbers.
func compactJSON(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	buf.Grow(len(b))
	err := json.Compact(&buf, b)
	return buf.Bytes(), err
}

// decodeText converts a file that starts with a byte-order mark to plain
// UTF-8, as pip does. Windows PowerShell writes UTF-16, so
// "pip freeze > requirements.txt" makes such a file there, and SCALIBR would
// find nothing in it without reporting an error.
func decodeText(b []byte) ([]byte, error) {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(b, []byte("\xef\xbb\xbf")):
		return b[3:], nil
	case bytes.HasPrefix(b, []byte("\xff\xfe")):
		order = binary.LittleEndian
	case bytes.HasPrefix(b, []byte("\xfe\xff")):
		order = binary.BigEndian
	default:
		return b, nil
	}
	units := make([]uint16, 0, len(b)/2)
	for pair := range slices.Chunk(b[2:], 2) {
		if len(pair) == 2 {
			units = append(units, order.Uint16(pair))
		}
	}
	return []byte(string(utf16.Decode(units))), nil
}

// errUnreadInclude means a requirements file includes one the scan misses.
var errUnreadInclude = errors.New("requirements file includes a file the scan doesn't read")

// requirementsFile reads the exact pins of a requirements file. SCALIBR also
// reports a package that isn't pinned, under the lowest version it allows,
// which needn't be the installed one.
type requirementsFile struct {
	fileExtractor
}

// FileRequired accepts more than SCALIBR does: the common layout is a
// requirements directory with files such as dev.txt in it.
func (requirementsFile) FileRequired(api filesystem.FileAPI) bool {
	return isRequirements(api.Path())
}

func isRequirements(p string) bool {
	return path.Ext(p) == ".txt" &&
		(strings.Contains(path.Base(p), "requirements") || path.Base(path.Dir(p)) == "requirements")
}

func (r requirementsFile) Extract(ctx context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	includes := &includeFS{FS: input.FS}
	own := *input
	own.FS = includes
	inv, err := r.fileExtractor.Extract(ctx, &own)
	inv.Packages = slices.DeleteFunc(inv.Packages, func(p *extractor.Package) bool {
		m, ok := p.Metadata.(*requirements.Metadata)
		return !ok || m.VersionComparator != "==" && m.VersionComparator != "==="
	})
	if err == nil && includes.unread {
		err = errUnreadInclude
	}
	return inv, err
}

// includeFS refuses to open the files that a requirements file includes. The
// walk reads those with a usual name itself, and following them from every
// file that includes them would let a crafted tree of n files cost n² reads.
// It records whether any other file was included, so that the scan can say
// that it missed one.
type includeFS struct {
	scalibrfs.FS
	unread bool
}

func (i *includeFS) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) || !isRequirements(name) {
		i.unread = true
	}
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
}

// installedMetadata reads the metadata of an installed package with SCALIBR's
// extractor for it.
type installedMetadata struct {
	parser fileExtractor
}

func (installedMetadata) Name() string { return "affectd/pypi-installed-metadata" }

// FileRequired doesn't ask SCALIBR's extractor, which also reads wheels and
// zipped eggs and skips oversized metadata without an error.
func (installedMetadata) FileRequired(api filesystem.FileAPI) bool {
	_, _, ok := installedDist(api.Path())
	return ok
}

// Extract reports the package under the name and version of the directory it
// is installed in, whose name pip checked against the one it was asked for.
// When the metadata names another package or version, that is reported too,
// as installedManifest does for npm. So a package can't hide by changing its
// metadata or breaking it.
func (m installedMetadata) Extract(ctx context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	inv, err := m.parser.Extract(ctx, input)
	if err == nil {
		// The parser stops at the end of the headers. What follows is the
		// package's README, which it hasn't missed.
		_, err = io.Copy(io.Discard, input.Reader)
	}
	name, version, _ := installedDist(input.Path) // FileRequired accepted the path
	listed := slices.ContainsFunc(inv.Packages, func(p *extractor.Package) bool {
		// Directory names have "_" where the version has "-".
		return PyPI.normalize(p.Name) == PyPI.normalize(name) && strings.ReplaceAll(p.Version, "-", "_") == version
	})
	if version != "" && !listed {
		inv.Packages = append(inv.Packages, &extractor.Package{Name: name, Version: version})
	}
	return inv, err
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
	// Neither part can contain "-": tools write "_" instead.
	name, rest, _ := strings.Cut(dist, "-")
	version, _, _ = strings.Cut(rest, "-")
	return name, version, true
}
