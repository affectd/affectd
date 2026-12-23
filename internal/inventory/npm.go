package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/bunlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagelockjson"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/pnpmlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/yarnlock"
	scalibrinv "github.com/google/osv-scalibr/inventory"
)

// npmExtractors returns the extractors for npm packages: the lockfiles of
// npm, pnpm, yarn and bun, and the package.json of each installed package.
// Lockfiles inside node_modules are skipped by the extractors themselves:
// they list what a dependency's author installed, not what is installed here.
func npmExtractors() ([]ecosystemExtractor, error) {
	lockfiles := []struct {
		newExtractor func(*cpb.PluginConfig) (filesystem.Extractor, error)
		guard        func(fileExtractor) fileExtractor
		maxSize      int64
	}{
		{packagelockjson.New, func(ex fileExtractor) fileExtractor { return strictLockfile{ex, checkPackageLock} }, maxPackageLockSize},
		{pnpmlock.New, func(ex fileExtractor) fileExtractor { return pnpmLockfile{ex} }, maxPnpmLockSize},
		{yarnlock.New, func(ex fileExtractor) fileExtractor { return yarnLockfile{ex} }, maxYarnLockSize},
		{bunlock.New, func(ex fileExtractor) fileExtractor { return strictLockfile{ex, checkBunLock} }, maxBunLockSize},
	}
	exs := make([]ecosystemExtractor, 0, len(lockfiles)+1)
	for _, l := range lockfiles {
		// A nil configuration sets no size limit here: safeio applies
		// maxSize and reports a file over it.
		ex, err := l.newExtractor(nil)
		if err != nil {
			return nil, fmt.Errorf("inventory: %w", err)
		}
		exs = append(exs, ecosystemExtractor{fileExtractor: anyCase{l.guard(ex)}, ecosystem: NPM, maxSize: l.maxSize})
	}
	exs = append(exs, ecosystemExtractor{fileExtractor: installedManifest{}, ecosystem: NPM, maxSize: maxManifestSize})
	return exs, nil
}

// The lockfile limits bound what one file can cost a scan. A lockfile over its
// limit is reported as too large; those of its packages that are installed are
// still found through node_modules.
const (
	// maxPackageLockSize holds roughly 1,000 packages as npm writes them.
	maxPackageLockSize = 512 << 10
	// maxPnpmLockSize holds a few thousand packages.
	maxPnpmLockSize = 1 << 20
	// maxYarnLockSize holds over 10,000 packages.
	maxYarnLockSize = 4 << 20
	// maxBunLockSize holds a few thousand packages.
	maxBunLockSize = 512 << 10
)

// maxManifestSize bounds an installed package's package.json. Real ones are a
// few kilobytes; the largest published ones are tens of kilobytes.
const maxManifestSize = 1 << 20

// anyCase offers a lockfile to its extractor under the lower-case form of its
// name. On macOS and Windows, npm opens the file whatever case its name is in.
type anyCase struct{ fileExtractor }

// FileRequired ignores the case of folders too, because lockfiles inside
// node_modules are skipped.
func (a anyCase) FileRequired(api filesystem.FileAPI) bool {
	return a.fileExtractor.FileRequired(lowerCaseFile{api.(*fileAPI)})
}

func (a anyCase) Extract(ctx context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	in := *input
	dir, base := path.Split(input.Path)
	in.Path = dir + strings.ToLower(base)
	return a.fileExtractor.Extract(ctx, &in)
}

// pnpmLockfile reads a pnpm-lock.yaml and checks that every package it lists
// was found. pnpm gives a dependency on a local folder no version, so one may
// not be.
type pnpmLockfile struct{ fileExtractor }

func (p pnpmLockfile) Extract(ctx context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	listed := preparePnpmLock(b)
	in := *input
	in.Reader = bytes.NewReader(b)
	inv, err := p.fileExtractor.Extract(ctx, &in)
	if err == nil && len(inv.Packages) != listed {
		err = errLockfileIncomplete
	}
	return inv, err
}

// preparePnpmLock returns how many packages a pnpm-lock.yaml lists, and leaves
// only the package's own name and version readable in each one's key. In lockfile
// version 6, a key ends with the peers the package was resolved with, as in
// "/ok@1.0.0(@types/react@18.2.0)", and those hold names and versions too.
//
// pnpm writes each package on a line of its own under "packages:", indented by
// two spaces, with its fields indented further. A file written another way gives
// a different number than its packages, or -1.
func preparePnpmLock(b []byte) int {
	n := 0
	inPackages := false
	for line := range bytes.Lines(b) {
		line = bytes.TrimRight(line, " \r\n")
		if len(line) == 0 || bytes.HasPrefix(bytes.TrimLeft(line, " "), []byte("#")) {
			continue
		}
		if line[0] != ' ' {
			value, ok := bytes.CutPrefix(line, []byte("packages:"))
			if ok && len(value) > 0 && string(value) != " {}" {
				return -1
			}
			inPackages = ok
			continue
		}
		// A very long key is written as "? key", and its value after ": ".
		if inPackages && bytes.HasPrefix(line, []byte("  ")) && line[2] != ' ' && line[2] != ':' {
			n++
			if i := bytes.IndexByte(line, '('); i >= 0 {
				blankSeparators(line[i:])
			}
		}
	}
	return n
}

// blankSeparators overwrites the characters that separate names and versions.
func blankSeparators(b []byte) {
	for i, c := range b {
		if c == '/' || c == '@' {
			b[i] = '_'
		}
	}
}

// errAliasChain means a yarn.lock names a package through a chain of aliases,
// which yarn never writes.
var errAliasChain = errors.New("yarn.lock has a chain of aliases")

// maxAliases is how many aliases one yarn.lock name may go through. Real ones
// go through at most one.
const maxAliases = 3

// errYarnIncomplete means a yarn.lock wasn't read to its end, or an entry has
// no version. yarn always writes one.
var errYarnIncomplete = errors.New("yarn.lock was only partly read")

// yarnLockfile reads a yarn.lock with two checks: that no name goes through a
// chain of aliases, and that every entry was read whole.
type yarnLockfile struct{ fileExtractor }

func (y yarnLockfile) Extract(ctx context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	for line := range bytes.Lines(b) {
		// An entry is named by what comes before the first comma.
		first, _, _ := bytes.Cut(line, []byte(","))
		if bytes.Count(first, []byte("@npm:")) > maxAliases {
			return scalibrinv.Inventory{}, errAliasChain
		}
	}
	r := &errReader{r: bytes.NewReader(b)}
	in := *input
	in.Reader = r
	inv, err := y.fileExtractor.Extract(ctx, &in)
	if err != nil {
		return inv, err
	}
	unknown := func(p *extractor.Package) bool { return p.Version == "" }
	if !r.eof || slices.ContainsFunc(inv.Packages, unknown) {
		return inv, errYarnIncomplete
	}
	return inv, nil
}

// errNoVersion means an installed package's package.json has no usable
// version. npm doesn't need one there: it installs by the registry's data.
var errNoVersion = errors.New("package.json has no version")

// installedManifest reads the package.json of an installed package. It reads
// only what identifies the package, whatever other fields the file has.
type installedManifest struct{}

func (installedManifest) Name() string { return "affectd/npm-installed-manifest" }

func (installedManifest) FileRequired(api filesystem.FileAPI) bool {
	_, ok := installedName(api.Path())
	return ok
}

// Extract reports the package under the name of the directory it is
// installed in, which is the name npm resolved it by. When the manifest
// names a different package, that name is reported too. An alias
// ("x": "npm:real@1.0.0") installs real under x, and only the manifest knows
// the real name; a malicious package's manifest can also claim another name,
// and then only the directory tells the truth. Nothing in the directory tells
// the two apart, so both are reported: the cost is an extra entry under the
// alias's name, which matches nothing unless a malicious package of that
// name and version exists.
//
// If the manifest gives no version, the names are reported without one, together
// with an error.
func (m installedManifest) Extract(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	dirName, _ := m.nameFromPath(input.Path)
	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return scalibrinv.Inventory{}, err // the scanner reports nameFromPath
	}
	// A map keeps keys exactly as written, which is how npm reads them.
	// RawMessage defers each value's type, so a name that isn't a string
	// can't make the manifest unreadable.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return scalibrinv.Inventory{Packages: []*extractor.Package{{Name: dirName}}}, err
	}
	version := cleanVersion(stringField(fields, "version"))
	if version == "" {
		err = errNoVersion
	}
	pkgs := []*extractor.Package{{Name: dirName, Version: version}}
	if name := stringField(fields, "name"); name != "" && name != dirName {
		pkgs = append(pkgs, &extractor.Package{Name: name, Version: version})
	}
	return scalibrinv.Inventory{Packages: pkgs}, err
}

// nameFromPath returns the name of the package whose manifest is at path. The
// path doesn't hold its version.
func (installedManifest) nameFromPath(path string) (name, version string) {
	name, _ = installedName(path)
	return name, ""
}

// cleanVersion returns version as npm publishes it: without spaces or a "v" or
// "=" in front, and without build metadata.
func cleanVersion(version string) string {
	version, _, _ = strings.Cut(strings.TrimLeft(version, "v= \t\r\n"), "+")
	return strings.TrimSpace(version)
}

// stringField returns the string at key in a JSON object, or "" if there is
// none or it isn't a string.
func stringField(object map[string]json.RawMessage, key string) string {
	var s string
	if json.Unmarshal(object[key], &s) != nil {
		return ""
	}
	return s
}

// installedName returns the name of the installed package whose package.json
// is at the slash-separated path p, and whether p is one: a package.json in a
// directory directly inside node_modules, or inside a scope directory there.
// That covers npm's nested layout and pnpm's store under node_modules/.pnpm.
// A package.json anywhere else is a project's own manifest, or a file inside
// a package, such as a test fixture or a module-type marker. Case is ignored,
// because npm and Node open the file in any case on macOS and Windows.
func installedName(p string) (string, bool) {
	if !strings.EqualFold(path.Base(p), "package.json") {
		return "", false
	}
	return packageFolder(path.Dir(p))
}

// packageFolder returns the name of the package installed in the
// slash-separated directory dir, and whether dir is where one is installed.
func packageFolder(dir string) (string, bool) {
	name, parent := path.Base(dir), path.Dir(dir)
	// npm names can't start with a dot or be node_modules, so these are
	// npm's and pnpm's own directories, such as .bin and .pnpm. A scope
	// directory holds packages but isn't one.
	if strings.EqualFold(name, "node_modules") || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "@") {
		return "", false
	}
	if scope := path.Base(parent); strings.HasPrefix(scope, "@") {
		name = scope + "/" + name
		parent = path.Dir(parent)
	}
	if !strings.EqualFold(path.Base(parent), "node_modules") {
		return "", false
	}
	return name, true
}
