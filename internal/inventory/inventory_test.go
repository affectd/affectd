package inventory

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/affectd/affectd/internal/fakemachine"
	"github.com/affectd/affectd/internal/safeio"
)

func openRoot(t testing.TB, dir string) *safeio.Root {
	t.Helper()
	r, err := safeio.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func scanDir(t testing.TB, dir string) *Result {
	t.Helper()
	res, err := Scan(t.Context(), openRoot(t, dir), nil)
	if err != nil {
		t.Fatalf("Scan(%s) error = %v", dir, err)
	}
	return res
}

// npmProject is everything installed in testdata/fixtures/npm-project/. What
// the fixture holds that isn't here is deliberately left out: the projects'
// own package.json files, the workspace's link in node_modules, a
// package.json that sits inside a package without being one, npm's hidden
// lockfile in node_modules, and a lockfile that a dependency shipped.
var npmProject = []Package{
	{NPM, "@fakescope/pnpm-only", "1.0.0", []string{"pnpm-app/pnpm-lock.yaml"}},
	{NPM, "@fakescope/util", "2.1.0", []string{"node_modules/@fakescope/util/package.json", "package-lock.json"}},
	// npm ignores a "Version" key, so the version is the one in "version".
	{NPM, "cased-version", "6.6.6", []string{"node_modules/cased-version/package.json"}},
	{NPM, "chalk", "4.1.2", []string{"node_modules/@fakescope/util/node_modules/chalk/package.json", "package-lock.json"}},
	{NPM, "chalk", "5.3.0", []string{"node_modules/chalk/package.json", "package-lock.json"}},
	// Installed in a directory whose manifest claims another name: reported
	// under both, because the directory is the name npm resolved.
	{NPM, "claims-other-name", "6.6.6", []string{"node_modules/claims-other-name/package.json"}},
	// Manifests with fields that editor extensions and Unity packages have.
	{NPM, "contributes-field", "2.0.0", []string{"node_modules/contributes-field/package.json"}},
	{NPM, "debug", "4.3.4", []string{"yarn-app/yarn.lock"}},
	{NPM, "harmless-name", "6.6.6", []string{"node_modules/claims-other-name/package.json"}},
	{NPM, "is-number", "7.0.0", []string{"pnpm-app/pnpm-lock.yaml"}},
	{NPM, "is-odd", "3.0.1", []string{"node_modules/is-odd/package.json"}},
	{NPM, "left-pad", "1.3.0", []string{"node_modules/left-pad/package.json", "package-lock.json"}},
	// The workspace package. Local packages are kept.
	{NPM, "local-lib", "0.1.0", []string{"package-lock.json"}},
	{NPM, "ms", "2.1.3", []string{"yarn-app/yarn.lock"}},
	{NPM, "nameless", "0.0.1", []string{"node_modules/nameless/package.json"}},
	{NPM, "once", "1.4.0", []string{"shrinkwrap-app/npm-shrinkwrap.json"}},
	{NPM, "picocolors", "1.1.1", []string{"bun-app/bun.lock"}},
	// Installed under the alias str-alias. Matching needs the real name; the
	// alias is reported too, as for claims-other-name.
	{NPM, "str-alias", "4.2.3", []string{"node_modules/str-alias/package.json"}},
	{NPM, "string-width", "4.2.3", []string{"node_modules/str-alias/package.json", "package-lock.json"}},
	{NPM, "unity-field", "3.0.0", []string{"node_modules/unity-field/package.json"}},
	// Resolved from a tarball path and not installed yet: only the lockfile
	// lists it.
	{NPM, "vendored", "1.0.0", []string{"package-lock.json"}},
	{NPM, "vscode-engine", "1.0.0", []string{"node_modules/vscode-engine/package.json"}},
	// Beside an npm-shrinkwrap.json, which npm 12 no longer reads.
	{NPM, "wrappy", "1.0.2", []string{"shrinkwrap-app/package-lock.json"}},
}

func TestInventoryNpm(t *testing.T) {
	res := scanDir(t, filepath.Join("..", "..", "testdata", "fixtures", "npm-project"))
	assertPackages(t, res.Packages, npmProject)
	if len(res.Errors) != 0 {
		t.Errorf("Errors = %v, want none", res.Errors)
	}
}

// Files crafted to hide a package either give its name or an error.
func TestInventoryNpmCrafted(t *testing.T) {
	const (
		npm1, npm2   = "npm-lock-1/package-lock.json", "npm-lock-2/package-lock.json"
		npm3, npm3r  = "npm-lock-3/package-lock.json", "npm-lock-3-resolved/package-lock.json"
		npm12        = "npm-12/package-lock.json"
		npmYarn      = "npm-yarn/yarn.lock"
		pnpm, merge  = "pnpm-9/pnpm-lock.yaml", "pnpm-9-merge/pnpm-lock.yaml"
		yarn1, yarn4 = "yarn-1/yarn.lock", "yarn-4/yarn.lock"
	)
	res := scanDir(t, filepath.Join("..", "..", "testdata", "fixtures", "npm-crafted"))
	assertPackages(t, res.Packages, []Package{
		{NPM, "evil-behind-shrinkwrap", "6.6.6", []string{npm12}},
		{NPM, "evil-escaped", "6.6.6", []string{yarn1}},
		{NPM, "evil-range", "", []string{npm3}},
		{NPM, "evil-renamed", "6.6.6", []string{pnpm}},
		{NPM, "evil-resolution", "6.6.6", []string{yarn4}},
		{NPM, "evil-second-name", "6.6.6", []string{yarn1}},
		{NPM, "evil-snapshot", "6.6.6", []string{pnpm}},
		{NPM, "evil-tag", "6.6.6", []string{yarn4}},
		{NPM, "evil-two-versions", "6.6.6", []string{yarn1}},
		{NPM, "local-folder", "", []string{pnpm}},
		{NPM, "safe", "1.0.0", []string{merge, pnpm}},
		{NPM, "safe", "6.6.6", []string{yarn1, yarn4}},
		{NPM, "safe-beside-yarn", "1.0.0", []string{"npm-yarn/package-lock.json", npmYarn}},
		{NPM, "safe-in-packages", "1.0.0", []string{npm2}},
	})
	assertErrors(t, res, map[string]error{
		npm1:    ErrUnparsable, // an alias written as "NPM:"
		npm2:    ErrIncomplete, // a package that only npm 6 sees
		npmYarn: ErrIncomplete, // an alias in place of an address
		npm3r:   ErrUnparsable, // an alias in place of an address
		merge:   ErrIncomplete, // a package that YAML merges in
		yarn1:   ErrIncomplete, // an entry with two versions
	})
}

// assertErrors checks that res has exactly one error for each path in want.
func assertErrors(t *testing.T, res *Result, want map[string]error) {
	t.Helper()
	if len(res.Errors) != len(want) {
		t.Errorf("Errors = %v, want %v", res.Errors, want)
	}
	for _, e := range res.Errors {
		if err := want[e.Path]; err == nil || !errors.Is(e, err) {
			t.Errorf("unexpected error %v", e)
		}
	}
}

func assertPackages(t *testing.T, got, want []Package) {
	t.Helper()
	if slices.EqualFunc(got, want, equalPackage) {
		return
	}
	t.Errorf("got %d packages, want %d", len(got), len(want))
	for _, p := range got {
		if !slices.ContainsFunc(want, func(w Package) bool { return equalPackage(p, w) }) {
			t.Errorf("unexpected %+v", p)
		}
	}
	for _, w := range want {
		if !slices.ContainsFunc(got, func(p Package) bool { return equalPackage(p, w) }) {
			t.Errorf("missing %+v", w)
		}
	}
}

func equalPackage(a, b Package) bool {
	return a.Ecosystem == b.Ecosystem && a.Name == b.Name && a.Version == b.Version &&
		slices.Equal(a.Locations, b.Locations)
}

// Each lockfile is read up to its format's limit, and one over it is reported.
func TestInventoryNpmLockfileLimits(t *testing.T) {
	for _, tc := range []struct {
		name, content string
		limit         int
	}{
		{"package-lock.json", `{"lockfileVersion":3}`, maxPackageLockSize},
		{"npm-shrinkwrap.json", `{"lockfileVersion":3}`, maxPackageLockSize},
		{"pnpm-lock.yaml", "lockfileVersion: '9.0'\n", maxPnpmLockSize},
		{"yarn.lock", "# yarn lockfile v1\n", maxYarnLockSize},
		{"bun.lock", `{"lockfileVersion":0}`, maxBunLockSize},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pad := func(n int) string { return tc.content + strings.Repeat("\n", n-len(tc.content)) }
			dir := t.TempDir()
			fakemachine.WriteFiles(t, dir, map[string]string{
				"at/" + tc.name:   pad(tc.limit),
				"over/" + tc.name: pad(tc.limit + 1),
			})

			res := scanDir(t, dir)

			assertPackages(t, res.Packages, nil)
			if len(res.Errors) != 1 || res.Errors[0].Path != "over/"+tc.name || !errors.Is(res.Errors[0], safeio.ErrTooLarge) {
				t.Errorf("got errors %v, want only %q too large", res.Errors, "over/"+tc.name)
			}
		})
	}
}

func TestInventoryNpmCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := Scan(ctx, openRoot(t, filepath.Join("..", "..", "testdata", "fixtures", "npm-project")), nil)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Scan(cancelled) error = %v, want context.Canceled", err)
	}
}

func TestInstalledName(t *testing.T) {
	tests := []struct {
		path string
		want string // "" when path isn't an installed package's manifest
	}{
		{"node_modules/left-pad/package.json", "left-pad"},
		{"node_modules/@scope/util/package.json", "@scope/util"},
		{"node_modules/@scope/util/node_modules/chalk/package.json", "chalk"},
		{"app/node_modules/.pnpm/is-odd@3.0.1/node_modules/is-odd/package.json", "is-odd"},
		{"app/node_modules/.pnpm/@scope+x@1.0.0/node_modules/@scope/x/package.json", "@scope/x"},
		{"package.json", ""},
		{"app/package.json", ""},
		{"node_modules/package.json", ""},
		{"node_modules/@scope/package.json", ""},
		{"node_modules/left-pad/test/package.json", ""},
		{"node_modules/left-pad/lib/esm/package.json", ""},
		{"not_node_modules/left-pad/package.json", ""},
		{"node_modules/left-pad/package.json.bak", ""},
		// npm's and pnpm's own directories hold no package of that name.
		{"node_modules/.pnpm/package.json", ""},
		{"node_modules/.bin/package.json", ""},
		{"node_modules/node_modules/package.json", ""},
		{"node_modules/@scope/.cache/package.json", ""},
	}
	for _, tt := range tests {
		got, ok := installedName(tt.path)
		if got != tt.want || ok != (tt.want != "") {
			t.Errorf("installedName(%q) = %q, %v; want %q", tt.path, got, ok, tt.want)
		}
	}
}

// An installed manifest is read for its name and version alone, so neither an
// unexpected field nor a malformed one can hide the package. npm installs a
// package whatever its manifest holds, so one that gives no version is reported
// under its folder's name, with the version unknown.
func TestInventoryInstalledManifest(t *testing.T) {
	unknown := []Package{{NPM, "pkg", "", []string{"node_modules/pkg/package.json"}}}
	tests := []struct {
		name     string
		manifest string
		want     []Package
		wantErr  error
	}{
		{"name not a string", `{"name":1,"version":"1.0.0"}`,
			[]Package{{NPM, "pkg", "1.0.0", []string{"node_modules/pkg/package.json"}}}, nil},
		// JSON.parse, which npm uses, keeps the last of duplicate keys.
		{"duplicate keys", `{"version":"1.0.0","version":"6.6.6"}`,
			[]Package{{NPM, "pkg", "6.6.6", []string{"node_modules/pkg/package.json"}}}, nil},
		// npm reads keys exactly as written, so other spellings are ignored.
		{"other-case version", `{"name":"pkg","version":"6.6.6","Version":"1.0.0"}`,
			[]Package{{NPM, "pkg", "6.6.6", []string{"node_modules/pkg/package.json"}}}, nil},
		{"other-case null version", `{"name":"pkg","version":"6.6.6","VERSION":null}`,
			[]Package{{NPM, "pkg", "6.6.6", []string{"node_modules/pkg/package.json"}}}, nil},
		{"other-case name", `{"name":"pkg","NAME":"other","version":"6.6.6"}`,
			[]Package{{NPM, "pkg", "6.6.6", []string{"node_modules/pkg/package.json"}}}, nil},
		{"only other-case version", `{"name":"pkg","Version":"1.0.0"}`, unknown, ErrUnparsable},
		{"no version", `{"name":"pkg"}`, unknown, ErrUnparsable},
		{"empty version", `{"name":"pkg","version":""}`, unknown, ErrUnparsable},
		{"version not a string", `{"name":"pkg","version":1}`, unknown, ErrUnparsable},
		{"not an object", `["pkg","1.0.0"]`, unknown, ErrUnparsable},
		{"trailing data", `{"name":"pkg","version":"1.0.0"} {}`, unknown, ErrUnparsable},
		{"too large", `{"version":"1.0.0","pad":"` + strings.Repeat("x", maxManifestSize) + `"}`, unknown, safeio.ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			fakemachine.WriteFiles(t, dir, map[string]string{"node_modules/pkg/package.json": tt.manifest})
			res := scanDir(t, dir)
			assertPackages(t, res.Packages, tt.want)
			switch {
			case tt.wantErr == nil && len(res.Errors) != 0:
				t.Errorf("Errors = %v, want none", res.Errors)
			case tt.wantErr != nil && (len(res.Errors) != 1 || !errors.Is(res.Errors[0], tt.wantErr)):
				t.Errorf("Errors = %v, want one %v", res.Errors, tt.wantErr)
			}
		})
	}
}

// Deep inside a package, too, nothing says that the root is in one.
func TestInventoryRootInsidePackage(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{
		"node_modules/evil/lib", "node_modules/.pnpm/evil@6.6.6", "Node_Modules/@scope/evil/a/b",
		"lib/site-packages/evil/lib", "lib/dist-packages/evil/a/b",
	} {
		fakemachine.WriteFiles(t, dir, map[string]string{name + "/requirements.txt": "six==1.16.0\n"})
		if res, err := Scan(t.Context(), openRoot(t, filepath.Join(dir, name)), nil); !errors.Is(err, ErrPackagesRoot) || res != nil {
			t.Errorf("Scan(%s) = %v, %v; want no result and ErrPackagesRoot", name, res, err)
		}
	}
}
