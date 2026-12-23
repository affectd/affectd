package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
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
		maxSize      int64
	}{
		{packagelockjson.New, maxPackageLockSize},
		{pnpmlock.New, maxPnpmLockSize},
		{yarnlock.New, maxYarnLockSize},
		{bunlock.New, maxBunLockSize},
	}
	exs := make([]ecosystemExtractor, 0, len(lockfiles)+1)
	for _, l := range lockfiles {
		// A nil configuration leaves the extractors' own size limits off,
		// so an oversized file is reported by safeio instead of being
		// skipped without a word.
		ex, err := l.newExtractor(nil)
		if err != nil {
			return nil, fmt.Errorf("inventory: %w", err)
		}
		exs = append(exs, ecosystemExtractor{fileExtractor: ex, ecosystem: NPM, maxSize: l.maxSize})
	}
	exs = append(exs, ecosystemExtractor{fileExtractor: installedManifest{}, ecosystem: NPM, maxSize: maxManifestSize})
	return exs, nil
}

// The lockfile limits keep the worst case of one crafted lockfile to about
// ten seconds of CPU and 128 MB of memory. The extractors hold the whole file
// and its parse tree in memory, and the package-lock, pnpm and bun ones look
// up each package's line number by searching the file from the start, so
// their time grows with the square of the file's size. The worst cases were
// measured on generated files packed with the smallest possible entries. A
// lockfile over its limit is reported as too large; those of its packages
// that are installed are still found through node_modules.
const (
	// maxPackageLockSize holds roughly 1,000 packages as npm writes them.
	// The worst case takes 8 seconds and 40 MB.
	maxPackageLockSize = 512 << 10
	// maxPnpmLockSize holds a few thousand packages. The worst cases take
	// 11 seconds, or 120 MB for a parse tree 100 times the file's size.
	maxPnpmLockSize = 1 << 20
	// maxYarnLockSize holds over 10,000 packages. Its parser is linear;
	// the worst case takes 115 MB.
	maxYarnLockSize = 4 << 20
	// maxBunLockSize holds a few thousand packages. The worst case takes
	// 8 seconds and 30 MB.
	maxBunLockSize = 512 << 10
)

// maxManifestSize bounds an installed package's package.json. Real ones are a
// few kilobytes; the largest published ones are tens of kilobytes.
const maxManifestSize = 1 << 20

// errNoVersion means an installed package's package.json has no usable
// version. npm can't install a package without one, so the file was altered
// after installation.
var errNoVersion = errors.New("package.json has no version")

// installedManifest reads the package.json of an installed package. It
// doesn't use SCALIBR's package.json extractor, which skips without an error
// any manifest that has a field such as "contributes" or
// "engines": {"vscode": ...}, or no name: one added field would hide a
// malicious package. It reads only what identifies the package.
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
func (installedManifest) Extract(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	dirName, _ := installedName(input.Path) // FileRequired accepted the path
	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return scalibrinv.Inventory{}, err
	}
	// A map keeps keys exactly as written. Struct fields would also match
	// "Version" or "VERSION", which npm ignores, so a manifest could show
	// npm one version and affectd another. RawMessage defers each value's
	// type, so a name that isn't a string can't make the manifest unreadable.
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return scalibrinv.Inventory{}, err
	}
	version := stringField(m, "version")
	if version == "" {
		return scalibrinv.Inventory{}, errNoVersion
	}
	pkgs := []*extractor.Package{{Name: dirName, Version: version}}
	if name := stringField(m, "name"); name != "" && name != dirName {
		pkgs = append(pkgs, &extractor.Package{Name: name, Version: version})
	}
	return scalibrinv.Inventory{Packages: pkgs}, nil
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
// a package, such as a test fixture or a module-type marker.
func installedName(p string) (string, bool) {
	if path.Base(p) != "package.json" {
		return "", false
	}
	dir := path.Dir(p)
	name, parent := path.Base(dir), path.Dir(dir)
	// npm names can't start with a dot or be node_modules, so these are
	// npm's and pnpm's own directories, such as .bin and .pnpm. A scope
	// directory holds packages but isn't one.
	if name == "node_modules" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "@") {
		return "", false
	}
	if scope := path.Base(parent); strings.HasPrefix(scope, "@") {
		name = scope + "/" + name
		parent = path.Dir(parent)
	}
	if path.Base(parent) != "node_modules" {
		return "", false
	}
	return name, true
}
