package inventory

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/affectd/affectd/internal/fakemachine"
)

// npmFileTest scans one file and says what it must report.
type npmFileTest struct {
	name, path, content string
	want                []Package // without Locations, which are always path
	wantErr             error
}

func runNpmFileTests(t *testing.T, tests []npmFileTest) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			fakemachine.WriteFiles(t, dir, map[string]string{tt.path: tt.content})
			var want []Package
			for _, p := range tt.want {
				p.Locations = []string{tt.path}
				want = append(want, p)
			}

			res := scanDir(t, dir)

			assertPackages(t, res.Packages, want)
			switch {
			case tt.wantErr == nil && len(res.Errors) != 0:
				t.Errorf("Errors = %v, want none", res.Errors)
			case tt.wantErr != nil && (len(res.Errors) != 1 || !errors.Is(res.Errors[0], tt.wantErr)):
				t.Errorf("Errors = %v, want one %v", res.Errors, tt.wantErr)
			}
		})
	}
}

// npm and Node read past a UTF-8 byte order mark, and so does a scan.
func TestInventoryNpmByteOrderMark(t *testing.T) {
	const bom = "\ufeff"
	evil := []Package{{Ecosystem: NPM, Name: "evil", Version: "6.6.6"}}
	runNpmFileTests(t, []npmFileTest{
		{"installed manifest", "node_modules/evil/package.json", bom + `{"name":"evil","version":"6.6.6"}`, evil, nil},
		{"package-lock", "package-lock.json", bom + `{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"6.6.6"}}}`, evil, nil},
		{"pnpm", "pnpm-lock.yaml", bom + "lockfileVersion: '9.0'\nsnapshots: {}\npackages:\n  evil@6.6.6: {}\n", evil, nil},
		{"yarn", "yarn.lock", bom + "# yarn lockfile v1\n\nevil@^6.0.0:\n  version \"6.6.6\"\n", evil, nil},
		{"yarn without a comment", "yarn.lock", bom + "evil@^6.0.0:\n  version \"6.6.6\"\n", evil, nil},
		{"bun", "bun.lock", bom + `{"lockfileVersion":1,"packages":{"evil":["evil@6.6.6"]}}`, evil, nil},
		{"nothing else", "yarn.lock", bom, nil, nil},
	})
}

// macOS and Windows ignore the case of file names, so npm opens these files
// there whatever case they are in.
func TestInventoryNpmFileNameCase(t *testing.T) {
	evil := []Package{{Ecosystem: NPM, Name: "evil", Version: "6.6.6"}}
	runNpmFileTests(t, []npmFileTest{
		{"installed manifest", "node_modules/evil/Package.JSON", `{"name":"evil","version":"6.6.6"}`, evil, nil},
		{"node_modules", "Node_Modules/evil/package.json", `{"name":"evil","version":"6.6.6"}`, evil, nil},
		{"package-lock", "Package-Lock.json", `{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"6.6.6"}}}`, evil, nil},
		{"npm-shrinkwrap", "NPM-shrinkwrap.json", `{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"6.6.6"}}}`, evil, nil},
		{"pnpm", "PNPM-lock.yaml", "lockfileVersion: '9.0'\nsnapshots: {}\npackages:\n  evil@6.6.6: {}\n", evil, nil},
		{"yarn", "Yarn.lock", "evil@^6.0.0:\n  version \"6.6.6\"\n", evil, nil},
		{"bun", "Bun.lock", `{"lockfileVersion":1,"packages":{"evil":["evil@6.6.6"]}}`, evil, nil},
		// macOS also takes the long s for an s, and the Kelvin sign for a k.
		{"long s", "package-lock.j\u017fon", `{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"6.6.6"}}}`, evil, nil},
		{"long s in npm-shrinkwrap", "npm-\u017fhrinkwrap.json", `{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"6.6.6"}}}`, evil, nil},
		{"Kelvin sign", "yarn.loc\u212a", "evil@^6.0.0:\n  version \"6.6.6\"\n", evil, nil},
		{"long s in node_modules", "node_module\u017f/evil/package.j\u017fon", `{"name":"evil","version":"6.6.6"}`, evil, nil},
	})
}

// A lockfile that a dependency shipped isn't what is installed here, whatever
// case node_modules is in.
func TestInventoryNpmDependencyLockfile(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"Node_Modules/host/package.json":            `{"name":"host","version":"1.0.0"}`,
		"Node_Modules/host/package-lock.json":       `{"lockfileVersion":3,"packages":{"node_modules/other":{"version":"6.6.6"}}}`,
		"Node_Modules/host/pnpm-lock.yaml":          "lockfileVersion: '9.0'\nsnapshots: {}\npackages:\n  other@6.6.6: {}\n",
		"Node_Modules/host/yarn.lock":               "other@^6.0.0:\n  version \"6.6.6\"\n",
		"Node_Modules/host/bun.lock":                `{"lockfileVersion":1,"packages":{"other":["other@6.6.6"]}}`,
		"other/node_module\u017f/host/package.json": `{"name":"host","version":"1.0.0"}`,
		"other/node_module\u017f/host/bun.lock":     `{"lockfileVersion":1,"packages":{"other":["other@6.6.6"]}}`,
	})
	res := scanDir(t, dir)
	assertPackages(t, res.Packages, []Package{{NPM, "host", "1.0.0", []string{"Node_Modules/host/package.json", "other/node_module\u017f/host/package.json"}}})
	if len(res.Errors) != 0 {
		t.Errorf("Errors = %v, want none", res.Errors)
	}
}

// npm cleans a version before it publishes or resolves it, so threat data
// holds the clean one.
func TestInventoryInstalledVersionCleaned(t *testing.T) {
	var tests []npmFileTest
	for written, want := range map[string]string{
		"v6.6.6":           "6.6.6",
		" =6.6.6 ":         "6.6.6",
		"= v6.6.6":         "6.6.6",
		"6.6.6-beta.1":     "6.6.6-beta.1",
		"6.6.6-rc.1+build": "6.6.6-rc.1",
	} {
		tests = append(tests, npmFileTest{written, "node_modules/evil/package.json",
			fmt.Sprintf(`{"name":"evil","version":%q}`, written), []Package{{Ecosystem: NPM, Name: "evil", Version: want}}, nil})
	}
	tests = append(tests, npmFileTest{"nothing left", "node_modules/evil/package.json", `{"version":" v"}`, []Package{{Ecosystem: NPM, Name: "evil"}}, ErrUnparsable})
	runNpmFileTests(t, tests)
}

// A dependency can come from a URL that holds a credential. Only the package
// itself may be recorded.
func TestInventoryNpmURLCredentials(t *testing.T) {
	const url = "https://user:FAKE-token-0000@git.example.com/priv"
	priv := []Package{{Ecosystem: NPM, Name: "priv"}}
	tests := []npmFileTest{
		{"package-lock v1", "package-lock.json", `{"lockfileVersion":1,"dependencies":{"priv":{"version":"` + url + `.tgz"}}}`, priv, nil},
		{"package-lock v3", "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/priv":{"version":"1.0.0","resolved":"` + url + `.tgz"}}}`,
			[]Package{{Ecosystem: NPM, Name: "priv", Version: "1.0.0"}}, nil},
		{"pnpm", "pnpm-lock.yaml", "lockfileVersion: '9.0'\nsnapshots: {}\npackages:\n  priv@git+" + url + ".git#abc:\n    resolution: {type: git}\n", priv, nil},
		{"yarn named", "yarn.lock", "\"priv@" + url + ".tgz\":\n  version \"1.0.0\"\n  resolved \"" + url + ".tgz\"\n",
			[]Package{{Ecosystem: NPM, Name: "priv", Version: "1.0.0"}}, nil},
		{"yarn without a name", "yarn.lock", "\"" + url + ".tgz\":\n  version \"1.0.0\"\n\nok@^1.0.0:\n  version \"1.0.0\"\n",
			[]Package{{Ecosystem: NPM, Name: "ok", Version: "1.0.0"}}, ErrUnparsable},
		{"bun", "bun.lock", `{"lockfileVersion":1,"packages":{"priv":["priv@git+` + url + `.git"]}}`, priv, nil},
		{"bun path", "bun.lock", `{"lockfileVersion":1,"packages":{"priv":["priv@FAKE-token/priv.tgz"]}}`, priv, nil},
		{"installed manifest", "node_modules/priv/package.json", `{"name":"priv","version":"` + url + `.tgz"}`, priv, nil},
	}
	runNpmFileTests(t, tests)
	for _, tt := range tests {
		dir := t.TempDir()
		fakemachine.WriteFiles(t, dir, map[string]string{tt.path: tt.content})
		if out := fmt.Sprint(*scanDir(t, dir)); strings.Contains(out, "FAKE-token") {
			t.Errorf("%s: the result holds the credential: %s", tt.name, out)
		}
	}
}

// A scan keeps every name and version until it ends, so their length is limited.
func TestInventoryNpmTextLimits(t *testing.T) {
	name, version := strings.Repeat("n", maxNameLen), strings.Repeat("1", maxVersionLen)
	pkg := func(name, version string) string { return fmt.Sprintf(`{"name":%q,"version":%q}`, name, version) }
	runNpmFileTests(t, []npmFileTest{
		{"at the limits", "node_modules/pkg/package.json", pkg(name, version),
			[]Package{{Ecosystem: NPM, Name: name, Version: version}, {Ecosystem: NPM, Name: "pkg", Version: version}}, nil},
		{"long name", "node_modules/pkg/package.json", pkg(name+"n", "1.0.0"), []Package{{Ecosystem: NPM, Name: "pkg", Version: "1.0.0"}}, ErrUnparsable},
		{"long version", "node_modules/pkg/package.json", pkg("pkg", version+"1"), []Package{{Ecosystem: NPM, Name: "pkg"}}, ErrUnparsable},
	})
}

// If the root itself can't be read there is no inventory, and a caller that
// stored an empty one would lose what it knew.
func TestInventoryUnreadableRoot(t *testing.T) {
	root := openRoot(t, t.TempDir())
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	if res, err := Scan(t.Context(), root); !errors.Is(err, fs.ErrClosed) || res != nil {
		t.Errorf("Scan(closed root) = %v, %v; want no result and fs.ErrClosed", res, err)
	}
}

// Below a node_modules, nothing says that a folder is an installed package.
func TestInventoryPackagesRoot(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"node_modules/evil/package.json":        `{"name":"evil","version":"6.6.6"}`,
		"node_modules/@scope/evil/package.json": `{"name":"@scope/evil","version":"6.6.6"}`,
	})
	for _, name := range []string{"node_modules", "node_modules/@scope", "node_modules/evil", "node_modules/@scope/evil"} {
		if res, err := Scan(t.Context(), openRoot(t, filepath.Join(dir, name))); !errors.Is(err, ErrPackagesRoot) || res != nil {
			t.Errorf("Scan(%s) = %v, %v; want no result and ErrPackagesRoot", name, res, err)
		}
	}
	if err := os.Symlink("node_modules", filepath.Join(dir, "deps")); err != nil {
		t.Fatal(err)
	}
	if _, err := Scan(t.Context(), openRoot(t, filepath.Join(dir, "deps"))); !errors.Is(err, ErrPackagesRoot) {
		t.Errorf("Scan(link to node_modules) = %v, want ErrPackagesRoot", err)
	}
	t.Chdir(filepath.Join(dir, "node_modules"))
	if _, err := Scan(t.Context(), openRoot(t, ".")); !errors.Is(err, ErrPackagesRoot) {
		t.Errorf("Scan(.) in node_modules = %v, want ErrPackagesRoot", err)
	}
}

// nestedLock returns a lockfile with n packages, each nested in the one before.
func nestedLock(n int) string {
	return `{"dependencies":` + strings.Repeat(`{"a":{"version":"1.0.0","dependencies":`, n) + `{}` + strings.Repeat(`}}`, n) + `}`
}

// A lockfile is only read if it is in the form its package manager writes.
func TestInventoryNpmLockfileForm(t *testing.T) {
	const (
		lock   = "package-lock.json"
		v3     = `{"lockfileVersion":3,"packages":{"node_modules/evil":{"version":"6.6.6"`
		v1     = `{"lockfileVersion":1,"dependencies":{"evil":{"version":"6.6.6"`
		v1Deep = `{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"evil":{"version":"6.6.6"`
		bun    = `{"lockfileVersion":1,"packages":{"evil":["evil@6.6.6"]}`
	)
	evil := []Package{{Ecosystem: NPM, Name: "evil", Version: "6.6.6"}}
	runNpmFileTests(t, []npmFileTest{
		{"v3", lock, v3 + `}}}`, evil, nil},
		{"v3 unread key at the top", lock, v3 + `}},"Packages":null}`, nil, ErrUnparsable},
		{"v3 unread key in an entry", lock, v3 + `,"Link":true}}}`, nil, ErrUnparsable},
		{"v3 unread key that isn't ASCII", lock, v3 + `,"lin` + "\u212a" + `":true}}}`, nil, ErrUnparsable},
		{"v3 repeated key at the top", lock, v3 + `}},"packages":null}`, nil, ErrUnparsable},
		{"v3 repeated key in an entry", lock, v3 + `,"link":true,"link":null}}}`, nil, ErrUnparsable},
		{"v3 path with a dot", lock, `{"packages":{"node_modules/evil/.":{"version":"6.6.6"}}}`, nil, ErrUnparsable},
		{"v3 path with a backslash", lock, `{"packages":{"node_modules\\evil":{"version":"6.6.6"}}}`, nil, ErrUnparsable},
		{"v3 key of an unused field", lock, v3 + `,"engines":{"Version":"1"},"Funding":"x"}}}`, evil, nil},
		{"v3 dependency named like a field", lock, v3 + `,"dependencies":{"Link":"1.0.0"}}}}`, evil, nil},
		{"v1 nested as deeply as allowed", lock, nestedLock(maxLockNesting), []Package{{Ecosystem: NPM, Name: "a", Version: "1.0.0"}}, nil},
		{"v1 nested too deeply", lock, nestedLock(maxLockNesting + 1), nil, ErrUnparsable},
		{"v3 trailing data", lock, v3 + `}}} {}`, nil, ErrUnparsable},
		{"v3 two versions from one address", lock, `{"packages":{
			"node_modules/evil":{"version":"6.6.6","resolved":"https://github.com/u/r/e.tgz#x"},
			"node_modules/a/node_modules/evil":{"version":"6.6.6","resolved":"https://github.com/u/r/e.tgz#x"}}}`, evil, nil},
		{"v3 names", lock, `{"lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0"},
			"node_modules/@scope/evil":{"version":"6.6.6"},
			"node_modules/alias":{"name":"real","version":"1.0.0"},
			"node_modules/local":{"link":true,"resolved":"packages/local"},
			"node_modules/no-version":{}}}`, []Package{
			{Ecosystem: NPM, Name: "@scope/evil", Version: "6.6.6"},
			{Ecosystem: NPM, Name: "no-version"},
			{Ecosystem: NPM, Name: "real", Version: "1.0.0"}}, nil},
		{"v1", lock, v1 + `}}}`, evil, nil},
		{"v1 package named like a field", lock, `{"dependencies":{"Link":{"version":"1.0.0"}}}`,
			[]Package{{Ecosystem: NPM, Name: "Link", Version: "1.0.0"}}, nil},
		{"v1 unread key at the top", lock, v1 + `}},"DEPENDENCIES":null}`, nil, ErrUnparsable},
		{"v1 unread key in an entry", lock, v1 + `,"Version":"1.0.0"}}}`, nil, ErrUnparsable},
		{"v1 unread key in a nested entry", lock, v1Deep + `,"Version":"1.0.0"}}}}}`, nil, ErrUnparsable},
		{"shrinkwrap unread key", "npm-shrinkwrap.json", v3 + `}},"Packages":null}`, nil, ErrUnparsable},
		{"bun", "bun.lock", bun + `}`, evil, nil},
		{"bun trailing commas", "bun.lock", `{"packages":{"evil":["evil@6.6.6", "a,]\",}", {}, ],},}`, evil, nil},
		{"bun unread key at the top", "bun.lock", bun + `,"Packages":null}`, nil, ErrUnparsable},
		{"bun repeated key", "bun.lock", bun + `,"packages":null}`, nil, ErrUnparsable},
		{"bun comment", "bun.lock", bun + ` /* x */ }`, nil, ErrUnparsable},
	})
}

// A version can be an alias for another package. npm takes "NPM:" for "npm:", but
// writes only the second, and always with a version.
func TestInventoryNpmLockfileAlias(t *testing.T) {
	const lock = "package-lock.json"
	v1 := func(version string) string {
		return `{"lockfileVersion":1,"dependencies":{"safe":{"version":"` + version + `"}}}`
	}
	safe := Package{Ecosystem: NPM, Name: "safe", Version: "6.6.6"} // npm 7 and later install this one from version 1
	runNpmFileTests(t, []npmFileTest{
		{"alias", lock, v1("npm:evil@6.6.6"), []Package{{Ecosystem: NPM, Name: "evil", Version: "6.6.6"}, safe}, nil},
		{"scoped alias", lock, v1("npm:@scope/evil@6.6.6"), []Package{{Ecosystem: NPM, Name: "@scope/evil", Version: "6.6.6"}, safe}, nil},
		{"capitals", lock, v1("NPM:evil@6.6.6"), nil, ErrUnparsable},
		{"without a version", lock, v1("npm:evil"), nil, ErrUnparsable},
		{"scope without a version", lock, v1("npm:@evil"), nil, ErrUnparsable},
		{"scoped name without a version", lock, v1("npm:@evil/x"), nil, ErrUnparsable},
		{"empty version", lock, v1("npm:evil@"), nil, ErrUnparsable},
		{"nested", lock, `{"dependencies":{"a":{"version":"1.0.0","dependencies":{"safe":{"version":"Npm:evil@6.6.6"}}}}}`, nil, ErrUnparsable},
		{"v3", lock, `{"packages":{"node_modules/safe":{"version":"npm:evil@6.6.6"}}}`, nil, ErrUnparsable},
		{"space in front", lock, v1(" npm:evil@6.6.6"), nil, ErrUnparsable},
		{"in resolved", lock, `{"packages":{"node_modules/safe":{"version":"1.0.0","resolved":"npm:evil@6.6.6"}}}`, nil, ErrUnparsable},
		{"in resolved in v1", lock, `{"dependencies":{"safe":{"version":"1.0.0","resolved":"npm:evil@6.6.6"}}}`, nil, ErrUnparsable},
		{"address with a path", lock, `{"packages":{"node_modules/priv":{"version":"FAKE-user/priv"}}}`, []Package{{Ecosystem: NPM, Name: "priv"}}, nil},
	})
}

// npm installs the clean form of a version, whatever the lockfile has.
func TestInventoryNpmLockfileVersionCleaned(t *testing.T) {
	for _, version := range []string{"v6.6.6", " 6.6.6", "=6.6.6", "6.6.6+x"} {
		runNpmFileTests(t, []npmFileTest{
			{"v1 " + version, "package-lock.json", `{"dependencies":{"evil":{"version":"` + version + `"}}}`, []Package{{Ecosystem: NPM, Name: "evil", Version: "6.6.6"}}, nil},
			{"v3 " + version, "package-lock.json", `{"packages":{"node_modules/evil":{"version":"` + version + `"}}}`, []Package{{Ecosystem: NPM, Name: "evil", Version: "6.6.6"}}, nil},
		})
	}
}

// A version 2 lockfile lists every package twice: npm 7 and later read
// "packages", and npm 6 reads "dependencies".
func TestInventoryNpmLockfileBothLists(t *testing.T) {
	const (
		lock     = "package-lock.json"
		packages = `{"lockfileVersion":2,"packages":{"node_modules/ok":{"version":"1.0.0"},"node_modules/alias":{"name":"real","version":"2.0.0"},` +
			`"node_modules/git":{"version":"3.0.0","resolved":"git+ssh://git@example.com/git.git#0000"},"node_modules/local":{"link":true,"resolved":"local"},"local":{"version":"4.0.0"},` +
			`"node_modules/tarball":{"name":"inside","version":"5.0.0","resolved":"https://example.com/inside.tgz"}},"dependencies":{`
		same = `"ok":{"version":"1.0.0"},"alias":{"version":"npm:real@2.0.0"},"git":{"version":"git+ssh://git@example.com/git.git#0000"},"local":{"version":"file:local"},"tarball":{"version":"https://example.com/inside.tgz"}`
	)
	found := []Package{{Ecosystem: NPM, Name: "git", Version: "3.0.0"}, {Ecosystem: NPM, Name: "inside", Version: "5.0.0"}, {Ecosystem: NPM, Name: "local", Version: "4.0.0"},
		{Ecosystem: NPM, Name: "ok", Version: "1.0.0"}, {Ecosystem: NPM, Name: "real", Version: "2.0.0"}}
	runNpmFileTests(t, []npmFileTest{
		{"same", lock, packages + same + `}}`, found, nil},
		{"another package", lock, packages + same + `,"evil":{"version":"6.6.6"}}}`, found, ErrIncomplete},
		{"another version", lock, packages + `"ok":{"version":"6.6.6"}}}`, found, ErrIncomplete},
		{"another alias", lock, packages + `"ok":{"version":"npm:evil@1.0.0"}}}`, found, ErrIncomplete},
		{"another address", lock, packages + `"evil":{"version":"https://example.com/evil.tgz"}}}`, found, ErrIncomplete},
		{"address of a linked folder", lock, packages + `"local":{"version":"https://example.com/evil.tgz"}}}`, found, nil},
		{"address of a link to another name", lock, `{"packages":{"node_modules/evil":{"link":true,"resolved":"x"},"x":{"name":"ok","version":"1.0.0"}},"dependencies":{"evil":{"version":"file:x"}}}`,
			[]Package{{Ecosystem: NPM, Name: "ok", Version: "1.0.0"}}, nil},
		{"another address in place of a link", lock, `{"packages":{"node_modules/evil":{"link":true,"resolved":"x"}},"dependencies":{"evil":{"version":"https://example.com/evil.tgz"}}}`, nil, ErrIncomplete},
		{"local tarball in place of a link", lock, `{"packages":{"node_modules/evil":{"link":true,"resolved":"x"}},"dependencies":{"evil":{"version":"file:evil.tgz"}}}`, nil, ErrIncomplete},
		{"another address for a folder", lock, packages + `"tarball":{"version":"https://example.com/evil.tgz"}}}`, found, ErrIncomplete},
		{"nested package", lock, packages + `"ok":{"version":"1.0.0","dependencies":{"evil":{"version":"6.6.6"}}}}}`, found, ErrIncomplete},
		{"before packages", lock, `{"dependencies":{"evil":{"version":"6.6.6"}},"packages":{"node_modules/ok":{"version":"1.0.0"}}}`, []Package{{Ecosystem: NPM, Name: "ok", Version: "1.0.0"}}, ErrIncomplete},
		{"from of a Git address", lock, `{"packages":{"node_modules/git":{"name":"inside","version":"3.0.0","resolved":"git+ssh://git@example.com/git.git#0000"}},` +
			`"dependencies":{"git":{"version":"git+ssh://git@example.com/git.git#0000","from":"git@github:u/git"}}}`, []Package{{Ecosystem: NPM, Name: "inside", Version: "3.0.0"}}, nil},
		{"no packages", lock, `{"packages":{},"dependencies":{"evil":{"version":"6.6.6"}}}`, nil, ErrIncomplete},
	})
}

// Every package a lockfile lists is reported, even if two versions of it come
// from one address.
func TestInventoryNpmLockfileComplete(t *testing.T) {
	runNpmFileTests(t, []npmFileTest{{"one address", "package-lock.json", `{"packages":{
		"node_modules/evil":{"version":"6.6.6","resolved":"https://github.com/u/r/e.tgz#x"},
		"node_modules/a/node_modules/evil":{"version":"1.0.0","resolved":"https://github.com/u/r/e.tgz#x"}}}`,
		[]Package{{Ecosystem: NPM, Name: "evil", Version: "1.0.0"}, {Ecosystem: NPM, Name: "evil", Version: "6.6.6"}}, nil}})
}

// npm never writes a value of the wrong type, so the file is refused. Fields that
// npm doesn't write in "dependencies" don't hide a package.
func TestInventoryNpmLockfileTypes(t *testing.T) {
	const lock = "package-lock.json"
	entry := func(fields string) string { return `{"packages":{"node_modules/evil":{` + fields + `}}}` }
	evil := []Package{{Ecosystem: NPM, Name: "evil", Version: "6.6.6"}}
	runNpmFileTests(t, []npmFileTest{
		{"null file", lock, `null`, nil, ErrUnparsable},
		{"list file", lock, `[]`, nil, ErrUnparsable},
		{"empty file", lock, ``, nil, ErrUnparsable},
		{"packages is a list", lock, `{"packages":[{"name":"evil"}]}`, nil, ErrUnparsable},
		{"packages is a string", lock, `{"packages":"evil"}`, nil, ErrUnparsable},
		{"package is a string", lock, `{"packages":{"node_modules/evil":"6.6.6"}}`, nil, ErrUnparsable},
		{"dependency is a string", lock, `{"dependencies":{"evil":"6.6.6"}}`, nil, ErrUnparsable},
		{"nested dependency is a string", lock, `{"dependencies":{"a":{"version":"1.0.0","dependencies":{"evil":"6.6.6"}}}}`, nil, ErrUnparsable},
		{"version is a number", lock, entry(`"version":6`), nil, ErrUnparsable},
		{"name is a list", lock, entry(`"name":["evil"]`), nil, ErrUnparsable},
		{"resolved is an object", lock, entry(`"resolved":{}`), nil, ErrUnparsable},
		{"link is a string", lock, entry(`"version":"6.6.6","link":"false"`), nil, ErrUnparsable},
		{"link is false", lock, entry(`"version":"6.6.6","link":false`), evil, nil},
		{"null fields", lock, entry(`"name":null,"version":"6.6.6","resolved":null,"link":null,"dependencies":null`), evil, nil},
		{"null packages", lock, `{"packages":null,"dependencies":{"evil":{"version":"6.6.6"}}}`, evil, nil},
		{"linked dependency", lock, `{"dependencies":{"evil":{"version":"6.6.6","link":true}}}`, evil, nil},
		{"alias under an empty name", lock, `{"dependencies":{"":{"version":"npm:evil@6.6.6"}}}`, evil, nil},
		{"dependency from Git with a version", lock, `{"dependencies":{"evil":{"version":"1.0.0","resolved":"git+https://example.com/evil.git#0000"}}}`, nil, ErrUnparsable},
		{"cut short", lock, `{"packages":{"node_modules/evil":{"version":"6.6.6"}}`, nil, ErrUnparsable},
	})
}

// A lockfile's entries are limited by number, not only by the file's size.
func TestInventoryNpmLockfileEntries(t *testing.T) {
	entries := func(n int, format string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, format, i)
		}
		return strings.TrimSuffix(b.String(), ",")
	}
	for _, tt := range []struct {
		name, path, before, entry, after string
		most                             int
	}{
		{"v3", "package-lock.json", `{"packages":{`, `"a/%d":{},`, `}}`, maxLockEntries},
		{"v3 null", "package-lock.json", `{"packages":{`, `"a/%d":null,`, `}}`, maxLockEntries},
		{"v1", "package-lock.json", `{"dependencies":{`, `"a%d":{},`, `}}`, maxLockEntries},
		{"bun", "bun.lock", `{"packages":{`, `"%[1]d":["a%[1]d@1"],`, `}}`, maxBunLockEntries},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			fakemachine.WriteFiles(t, dir, map[string]string{
				"at/" + tt.path:   tt.before + entries(tt.most, tt.entry) + tt.after,
				"over/" + tt.path: tt.before + entries(tt.most+1, tt.entry) + tt.after,
			})
			res := scanDir(t, dir)
			if len(res.Packages) != tt.most {
				t.Errorf("got %d packages, want the %d at the limit", len(res.Packages), tt.most)
			}
			if len(res.Errors) != 1 || res.Errors[0].Path != "over/"+tt.path || !errors.Is(res.Errors[0], ErrUnparsable) {
				t.Errorf("Errors = %v, want one for over/%s", res.Errors, tt.path)
			}
		})
	}
}

// npm 11 and older read an npm-shrinkwrap.json in place of the package-lock.json
// beside it, and npm 12 ignores it, so both are read.
func TestInventoryNpmShrinkwrapBeside(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"npm-shrinkwrap.json": `{"packages":{"node_modules/old":{"version":"1.0.0"}}}`,
		"package-lock.json":   `{"packages":{"node_modules/new":{"version":"1.0.0"}}}`,
	})
	res := scanDir(t, dir)
	assertPackages(t, res.Packages, []Package{
		{NPM, "new", "1.0.0", []string{"package-lock.json"}},
		{NPM, "old", "1.0.0", []string{"npm-shrinkwrap.json"}},
	})
	assertErrors(t, res, nil)
}

// Each of these makes npm install something other than the name and version that
// the entry seems to have. The file is refused if npm never writes it that way.
// Otherwise the version is unknown, or listed as unknown as well.
func TestInventoryNpmLockfileMisleading(t *testing.T) {
	const lock = "package-lock.json"
	v3 := func(folder, fields string) string { return `{"packages":{"` + folder + `":{` + fields + `}}}` }
	v1 := func(name, fields string) string { return `{"dependencies":{"` + name + `":{` + fields + `}}}` }
	evil := func(version string) []Package { return []Package{{Ecosystem: NPM, Name: "evil", Version: version}} }
	either := func(version string) []Package { return append(evil(""), evil(version)...) } // "from" may win
	both := []Package{{Ecosystem: NPM, Name: "evil", Version: "6.6.6"}, {Ecosystem: NPM, Name: "safe", Version: "6.6.6"}}
	tests := []npmFileTest{
		{"bundled in older versions", lock, v1("evil", `"version":"6.6.6","resolved":false,"bundled":true`), evil("6.6.6"), nil},
		{"resolved is true", lock, v1("evil", `"version":"6.6.6","resolved":true`), nil, ErrUnparsable},
		{"_resolved", lock, v3("node_modules/safe", `"version":"1.0.0","_resolved":"npm:evil@6.6.6"`), nil, ErrUnparsable},
		{"link has a folder in resolved", lock, `{"packages":{"node_modules/evil":{"link":true,"resolved":"x"},"x":{"name":"evil","version":"6.6.6"}}}`, evil("6.6.6"), nil},
		{"link in dependencies", lock, v1("safe", `"version":"1.0.0","resolved":"6.6.6","link":true`), nil, ErrUnparsable},
		{"Git address with an exact version in from", lock, v1("evil", `"version":"git+https://example.com/evil.git#0000","from":"6.6.6"`), evil(""), nil},
		{"from alone", lock, v1("evil", `"version":"1.0.0","from":"github:u/evil#abc"`), either("1.0.0"), nil},
		{"from the registry", lock, v1("evil", `"version":"6.6.6","from":"evil@^6.0.0"`), either("6.6.6"), nil},
		{"local folder with a slash in its name", lock, v3("lib", `"name":"my/lib","version":"1.0.0"`), []Package{{Ecosystem: NPM, Name: "my/lib", Version: "1.0.0"}}, nil},
		{"version in the name of a folder", lock, v3("node_modules/evil@6.6.6||", `"name":"safe","version":"1.0.0"`), nil, ErrUnparsable},
		{"repository in an alias", lock, v1("safe", `"version":"npm:u/evil@1.0.0"`), nil, ErrUnparsable},
		{"folder in version 1", lock, `{"packages":{"node_modules/evil":{"name":"safe","version":"6.6.6"}},"lockfileVersion":1}`, both, nil},
		{"folder without a version", lock, v3("node_modules/evil", `"name":"safe","version":"6.6.6"`), both, nil},
		{"folder in version 2", lock, `{"packages":{"node_modules/evil":{"name":"safe","version":"6.6.6"}},"lockfileVersion":2}`, both[1:], nil},
		{"folder with an address in version 1", lock, v3("node_modules/evil", `"name":"safe","version":"6.6.6","resolved":"https://example.com/safe.tgz"`), both[1:], nil},
		{"key of an alias", lock, v1("evil", `"version":"npm:safe@6.6.6","integrity":"sha512-FAKE"`), both, nil},
		{"key of an alias with an address", lock, v1("evil", `"version":"npm:safe@6.6.6","resolved":"https://example.com/safe.tgz"`), both[1:], nil},
		{"lockfileVersion is text", lock, `{"lockfileVersion":"3"}`, nil, ErrUnparsable},
		{"alias with from", lock, v1("safe", `"version":"npm:evil@1.0.0","from":"github:u/evil#abc"`), append(either("1.0.0"), Package{Ecosystem: NPM, Name: "safe", Version: "1.0.0"}), nil},
		{"from with integrity", lock, v1("evil", `"version":"6.6.6","from":"evil@^6.0.0","integrity":"sha512-FAKE"`), evil("6.6.6"), nil},
		{"from with resolved", lock, v1("evil", `"version":"6.6.6","from":"evil@^6.0.0","resolved":"https://example.com/evil.tgz"`), evil("6.6.6"), nil},
		{"folder of a workspace", lock, v3("packages/evil@next", `"version":"6.6.6"`), []Package{{Ecosystem: NPM, Name: "evil@next", Version: "6.6.6"}}, nil},
		{"alias of a range", lock, v1("safe", `"version":"npm:evil@~6.6.6"`), append(evil(""), Package{Ecosystem: NPM, Name: "safe"}), nil},
	}
	for _, resolved := range []string{"6.6.6", "x@6.6.6", "x@npm:evil@6.6.6", "latest", "u/evil", "evil.tgz", " https://example.com/evil.tgz", "git+?||6.6.6", "git+u/evil", "git+x:y@github.com/u/evil"} {
		tests = append(tests, npmFileTest{"resolved " + resolved, lock, v3("node_modules/safe", `"version":"1.0.0","resolved":"`+resolved+`"`), nil, ErrUnparsable})
	}
	for _, resolved := range []string{"https://example.com/evil.tgz", "http://example.com/evil.tgz", "file:evil.tgz", "git+ssh://git@example.com/evil.git#0000", "git+https://example.com/evil.git#0000", "git+file:///evil.git#0000", "git://example.com/evil.git#0000", ""} {
		tests = append(tests, npmFileTest{"address " + resolved, lock, v3("node_modules/evil", `"version":"6.6.6","resolved":"`+resolved+`"`), evil("6.6.6"), nil})
	}
	for _, version := range []string{"~6.6.6", "6.6.6 || 6.6.6", "6.6", "latest", "evil.tgz", "06.6.6", "6.6.6-01", "6.6.6-", "6.6.6-a..b", "6.6.6beta", "1.0.0+a || 6.6.6", "1.0.0+a >0", "1.0.0+", "1.0.9007199254740992"} {
		tests = append(tests,
			npmFileTest{"v3 version " + version, lock, v3("node_modules/evil", `"version":"`+version+`"`), evil(""), nil},
			npmFileTest{"v1 version " + version, lock, v1("evil", `"version":"`+version+`"`), evil(""), nil})
	}
	for _, version := range []string{"0.0.0", "10.20.30", "6.6.6-rc.1", "6.6.6-0", "6.6.6-0a", "6.6.6--x"} {
		tests = append(tests, npmFileTest{"exact version " + version, lock, v3("node_modules/evil", `"version":"`+version+`"`), evil(version), nil})
	}
	for _, name := range []string{"evil@6.6.6||", "u/evil#", "u/evil", "evil#x", "@s/evil@6.6.6||", "@s/evil/x", "@s"} {
		tests = append(tests,
			npmFileTest{"name " + name, lock, v3("node_modules/safe", `"name":"`+name+`","version":"1.0.0"`), nil, ErrUnparsable},
			npmFileTest{"v1 name " + name, lock, v1(name, `"version":"1.0.0"`), nil, ErrUnparsable})
	}
	tests = append(tests, npmFileTest{"name in the folder", lock, v3("node_modules/evil@6.6.6||", `"version":"1.0.0"`), nil, ErrUnparsable})
	runNpmFileTests(t, tests)
}

// npm 11 and older read an npm-shrinkwrap.json through a link, which the scan
// doesn't follow. The package-lock.json beside it is then reported, because it may
// not be what npm installs from.
func TestInventoryNpmLinkedShrinkwrap(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"package-lock.json": `{"packages":{"node_modules/evil":{"version":"6.6.6"}}}`,
		"locks/real.json":   `{"packages":{}}`,
	})
	if err := os.Symlink(filepath.Join("locks", "real.json"), filepath.Join(dir, "npm-shrinkwrap.json")); err != nil {
		t.Fatal(err)
	}
	res := scanDir(t, dir)
	assertPackages(t, res.Packages, []Package{{NPM, "evil", "6.6.6", []string{"package-lock.json"}}})
	if len(res.Errors) != 1 || res.Errors[0].Path != "package-lock.json" || !errors.Is(res.Errors[0], ErrUnparsable) {
		t.Errorf("Errors = %v, want one for package-lock.json", res.Errors)
	}
}

// npm installs a package by the registry's data, whatever its package.json
// holds and even without one, so the folder's name is reported.
func TestInventoryNpmWithoutManifest(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"node_modules/evil/index.js":                           "",
		"node_modules/@scope/evil/lib/index.js":                "",
		"node_modules/ok/package.json":                         `{"name":"ok","version":"1.0.0"}`,
		"node_modules/ok/node_modules/inner/index.js":          "",
		"node_modules/.bin/tool":                               "",
		"node_modules/only-nested/node_modules/x/package.json": `{"name":"x","version":"1.0.0"}`,
		"src/evil/index.js":                                    "",
	})
	if err := os.Mkdir(filepath.Join(dir, "node_modules", "empty"), 0o700); err != nil {
		t.Fatal(err)
	}
	res := scanDir(t, dir)
	assertPackages(t, res.Packages, []Package{
		{NPM, "@scope/evil", "", []string{"node_modules/@scope/evil"}},
		{NPM, "evil", "", []string{"node_modules/evil"}},
		{NPM, "inner", "", []string{"node_modules/ok/node_modules/inner"}},
		{NPM, "ok", "1.0.0", []string{"node_modules/ok/package.json"}},
		{NPM, "x", "1.0.0", []string{"node_modules/only-nested/node_modules/x/package.json"}},
	})
	if len(res.Errors) != 0 {
		t.Errorf("Errors = %v, want none", res.Errors)
	}
}

// A manifest that can't be read, or says less than it should, still belongs to
// the package its folder names.
func TestInventoryBrokenManifest(t *testing.T) {
	const manifest = "node_modules/evil/package.json"
	evil := []Package{{Ecosystem: NPM, Name: "evil"}}
	runNpmFileTests(t, []npmFileTest{
		{"nested too deeply", manifest, `{"name":"evil","version":"6.6.6","x":` + strings.Repeat("[", 10001) + strings.Repeat("]", 10001) + `}`, evil, ErrUnparsable},
		{"empty", manifest, "", evil, ErrUnparsable},
		{"another name without a version", manifest, `{"name":"real"}`,
			[]Package{{Ecosystem: NPM, Name: "evil"}, {Ecosystem: NPM, Name: "real"}}, ErrUnparsable},
	})
}
