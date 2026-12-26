package inventory

import (
	"fmt"
	"strings"
	"testing"

	"github.com/affectd/affectd/internal/fakemachine"
)

const (
	pnpmFile = "pnpm-lock.yaml"
	pnpmV9   = "lockfileVersion: '9.0'\n\nsnapshots: {}\n\npackages:\n\n" // pnpm 9 always writes "snapshots"
	pnpmV6   = "lockfileVersion: '6.0'\n\npackages:\n\n"
	pnpmV5   = "lockfileVersion: 5.4\n\npackages:\n\n"
	pnpmBody = "    resolution: {integrity: sha512-FAKE-integrity-0000}\n\n"
)

// Every package a pnpm-lock.yaml lists is reported, or an error says that one
// is missing. pnpm gives a dependency on a local folder no version.
func TestInventoryPnpmLockfileComplete(t *testing.T) {
	const (
		lock = pnpmFile
		v9   = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      ok:\n        specifier: ^1.0.0\n        version: 1.0.0\n\npackages:\n\n  ok@1.0.0:\n    resolution: {integrity: sha512-FAKE-integrity-0000}\n"
		tail = "\nsnapshots:\n\n  ok@1.0.0: {}\n"
	)
	ok := []Package{{Ecosystem: NPM, Name: "ok", Version: "1.0.0"}}
	local := Package{Ecosystem: NPM, Name: "local"}
	runNpmFileTests(t, []npmFileTest{
		{"registry package", lock, v9 + tail, ok, nil},
		{"no packages", lock, "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n", nil, nil},
		{"empty packages", lock, "lockfileVersion: '9.0'\npackages: {}\n", nil, nil},
		{"comment", lock, "# made by pnpm\n" + v9 + "  # a comment\n" + tail, ok, nil},
		{"local folder", lock, v9 + "\n  local@file:vendor/local:\n    resolution: {directory: vendor/local, type: directory}\n" + tail, []Package{local, ok[0]}, nil},
		{"local tarball", lock, v9 + "\n  '@scope/local@file:local.tgz':\n    resolution: {integrity: sha512-FAKE-integrity-0000, tarball: file:local.tgz}\n    version: 1.0.0\n" + tail,
			[]Package{{Ecosystem: NPM, Name: "@scope/local", Version: "1.0.0"}, ok[0]}, nil},
		{"v6 local folder", lock, "lockfileVersion: '6.0'\n\npackages:\n\n  /ok@1.0.0:\n    resolution: {integrity: sha512-FAKE-integrity-0000}\n\n  file:vendor/local:\n    resolution: {directory: vendor/local, type: directory}\n    name: local\n", []Package{local, ok[0]}, nil},
		{"v6 local folder with a version", lock, "lockfileVersion: '6.0'\n\npackages:\n\n  file:vendor/local:\n    resolution: {directory: vendor/local, type: directory}\n    name: local\n    version: 1.0.0\n",
			[]Package{{Ecosystem: NPM, Name: "local", Version: "1.0.0"}}, nil},
		{"v6 peers", lock, "lockfileVersion: '6.0'\n\npackages:\n\n" +
			"  /ok@1.0.0(@types/react@19.3.4)(react-dom@17.0.2)(react@17.0.2):\n    resolution: {integrity: sha512-FAKE-integrity-0000}\n\n" +
			"  /ok@1.0.0(@types/react@19.3.4)(react-dom@18.2.0(react@18.2.0)):\n    resolution: {integrity: sha512-FAKE-integrity-0000}\n\n" +
			"  /@scope/ok@2.0.0(@types/react@19.3.4):\n    resolution: {integrity: sha512-FAKE-integrity-0000}\n",
			[]Package{{Ecosystem: NPM, Name: "@scope/ok", Version: "2.0.0"}, {Ecosystem: NPM, Name: "ok", Version: "1.0.0"}}, nil},
		{"not as pnpm writes it", lock, "lockfileVersion: '9.0'\npackages: {ok@1.0.0: {}, local@file:local: {}}\n", nil, ErrIncomplete},
	})
}

// A key names its package differently in each version of the lockfile.
func TestInventoryPnpmKeys(t *testing.T) {
	evil := []Package{{Ecosystem: NPM, Name: "evil", Version: "6.6.6"}}
	scoped := []Package{{Ecosystem: NPM, Name: "@scope/evil", Version: "6.6.6"}}
	runNpmFileTests(t, []npmFileTest{
		{"v5", pnpmFile, pnpmV5 + "  /evil/6.6.6:\n" + pnpmBody, evil, nil},
		{"v5 scope", pnpmFile, pnpmV5 + "  /@scope/evil/6.6.6:\n" + pnpmBody, scoped, nil},
		{"v5 peers", pnpmFile, pnpmV5 + "  /@scope/evil/6.6.6_@babel+core@7.1.0_x@1:\n" + pnpmBody, scoped, nil},
		{"v5 underscore in the name", pnpmFile, pnpmV5 + "  /evil_name/6.6.6_react@17.0.2:\n" + pnpmBody, []Package{{Ecosystem: NPM, Name: "evil_name", Version: "6.6.6"}}, nil},
		{"v5 other registry", pnpmFile, pnpmV5 + "  npm.example.com/evil/6.6.6:\n" + pnpmBody + "    name: evil\n    version: 6.6.6\n", evil, nil},
		{"v5 Git", pnpmFile, pnpmV5 + "  github.com/u/r/0000:\n    resolution: {tarball: https://codeload.github.com/u/r/tar.gz/0000}\n    name: evil\n    version: 6.6.6\n", evil, nil},
		{"v5 Git over SSH", pnpmFile, pnpmV5 + "  git@github.com+u/r/0000:\n    resolution: {commit: '0000', repo: git@github.com:u/r.git, type: git}\n    name: evil\n    version: 6.6.6\n", evil, nil},
		{"v6", pnpmFile, pnpmV6 + "  /evil@6.6.6(react@17.0.2):\n" + pnpmBody, evil, nil},
		{"v6 scope", pnpmFile, pnpmV6 + "  /@scope/evil@6.6.6:\n" + pnpmBody, scoped, nil},
		{"v6 Git", pnpmFile, pnpmV6 + "  '@codeload.github.com/u/r/tar.gz/0000':\n    resolution: {tarball: https://codeload.github.com/u/r/tar.gz/0000}\n    name: evil\n    version: 6.6.6\n", evil, nil},
		{"v9", pnpmFile, pnpmV9 + "  evil@6.6.6:\n" + pnpmBody, evil, nil},
		{"v9 scope", pnpmFile, pnpmV9 + "  '@scope/evil@6.6.6':\n" + pnpmBody, scoped, nil},
		{"v9 address", pnpmFile, pnpmV9 + "  evil@https://codeload.github.com/u/r/tar.gz/0000:\n    resolution: {tarball: https://codeload.github.com/u/r/tar.gz/0000}\n    version: 6.6.6\n", evil, nil},
		{"double quotes", pnpmFile, pnpmV9 + "  \"\\x65vil@6.6.6\":\n" + pnpmBody + "  \"\\u0065vil@6.6.7\":\n" + pnpmBody, []Package{{Ecosystem: NPM, Name: "evil", Version: "6.6.7"}}, ErrIncomplete},
		{"key too long for one line", pnpmFile, pnpmV9 + "  ? evil@6.6.6(react@17.0.2)\n  : resolution: {integrity: sha512-FAKE-integrity-0000}\n    engines: {node: '>=8'}\n", evil, nil},
		{"field after a long key", pnpmFile, pnpmV9 + "  ? evil@file:x\n  : version: 6.6.6\n    engines: {node: '>=8'}\n", evil, nil},
		{"no name", pnpmFile, pnpmV6 + "  file:vendor/local:\n    resolution: {directory: vendor/local, type: directory}\n", nil, ErrIncomplete},
		{"no version", pnpmFile, pnpmV9 + "  evil:\n" + pnpmBody, []Package{{Ecosystem: NPM, Name: "evil"}}, ErrIncomplete},
		{"CRLF", pnpmFile, strings.ReplaceAll(pnpmV9+"  evil@6.6.6:\n"+pnpmBody, "\n", "\r\n"), evil, nil},
		{"two documents", pnpmFile, "---\n" + pnpmV9 + "  ok@1.0.0:\n" + pnpmBody + "---\n" + pnpmV9 + "  evil@6.6.6:\n" + pnpmBody,
			[]Package{evil[0], {Ecosystem: NPM, Name: "ok", Version: "1.0.0"}}, nil},
	})
}

// The name and version fields say what a package is only if its key doesn't.
// pnpm 9 also installs from "snapshots", where a package can be alone.
func TestInventoryPnpmFields(t *testing.T) {
	pkg := func(name, version string) Package { return Package{Ecosystem: NPM, Name: name, Version: version} }
	runNpmFileTests(t, []npmFileTest{
		{"another name", pnpmFile, pnpmV9 + "  evil@6.6.6:\n    name: safe\n" + pnpmBody, []Package{pkg("evil", "6.6.6"), pkg("safe", "6.6.6")}, nil},
		{"another name for an address", pnpmFile, pnpmV9 + "  evil@https://example.com/x.tgz:\n    name: safe\n    version: 6.6.6\n", []Package{pkg("evil", ""), pkg("safe", "6.6.6")}, nil},
		// Without "snapshots", pnpm 9 takes the first character of a key for a "/".
		{"no snapshots", pnpmFile, pnpmV6 + "  xevil@6.6.6:\n" + pnpmBody, []Package{pkg("xevil", "6.6.6")}, ErrIncomplete},
		{"empty snapshots", pnpmFile, pnpmV6 + "  xevil@6.6.6:\n" + pnpmBody + "snapshots:\n", []Package{pkg("xevil", "6.6.6")}, ErrIncomplete},
		{"snapshots of another document", pnpmFile, pnpmV9 + "  ok@1.0.0: {}\n---\n" + pnpmV6 + "  xevil@6.6.6:\n" + pnpmBody, []Package{pkg("ok", "1.0.0"), pkg("xevil", "6.6.6")}, ErrIncomplete},
		{"no snapshots in the first document", pnpmFile, pnpmV6 + "  xevil@6.6.6: {}\n---\n" + pnpmV9 + "  ok@1.0.0: {}\n", []Package{pkg("ok", "1.0.0"), pkg("xevil", "6.6.6")}, ErrIncomplete},
		{"space before the colon", pnpmFile, pnpmV9 + "  evil@6.6.6 :\n" + pnpmBody, []Package{pkg("evil", "6.6.6")}, nil},
		{"build metadata", pnpmFile, pnpmV9 + "  evil@6.6.6+x:\n" + pnpmBody, []Package{pkg("evil", "6.6.6")}, nil},
		{"another name for a path", pnpmFile, pnpmV9 + "  evil@user/repo:\n    name: safe\n    version: 1.0.0\n", []Package{pkg("evil", ""), pkg("safe", "1.0.0")}, nil},
		{"another version", pnpmFile, pnpmV9 + "  evil@6.6.6:\n    version: 1.0.0\n" + pnpmBody, []Package{pkg("evil", "1.0.0"), pkg("evil", "6.6.6")}, nil},
		{"quoted values", pnpmFile, pnpmV6 + "  file:x:\n    name: '@scope/evil'\n    version: \"6.6.6\"\n", []Package{pkg("@scope/evil", "6.6.6")}, nil},
		{"escaped value", pnpmFile, pnpmV6 + "  file:x:\n    name: \"\\u0065vil\"\n    version: 6.6.6\n", []Package{pkg("evil", "6.6.6")}, nil},
		{"name in snapshots", pnpmFile, pnpmV9 + "  ok@1.0.0:\n" + pnpmBody + "snapshots:\n\n  ok@1.0.0:\n    name: evil\n", []Package{pkg("evil", "1.0.0"), pkg("ok", "1.0.0")}, nil},
		{"only in snapshots", pnpmFile, pnpmV9 + "  ok@1.0.0:\n" + pnpmBody + "snapshots:\n\n  ok@1.0.0(x@1.0.0): {}\n\n  evil@6.6.6:\n" + pnpmBody, []Package{pkg("evil", "6.6.6"), pkg("ok", "1.0.0")}, nil},
		{"snapshots first", pnpmFile, "snapshots:\n  ok@1.0.0: {}\n  tar@file:x: {}\npackages:\n  ok@1.0.0:\n" + pnpmBody + "  tar@file:x:\n    version: 2.0.0\n", []Package{pkg("ok", "1.0.0"), pkg("tar", "2.0.0")}, nil},
		{"version in snapshots", pnpmFile, pnpmV9 + "  evil@file:x:\n" + pnpmBody + "snapshots:\n\n  evil@file:x:\n    version: 6.6.6\n", []Package{pkg("evil", ""), pkg("evil", "6.6.6")}, nil},
		{"field of another key", pnpmFile, pnpmV9 + "  ok@1.0.0:\n    peerDependencies:\n      name: '*'\n      version: '*'\n" + pnpmBody, []Package{pkg("ok", "1.0.0")}, nil},
		{"text over several lines", pnpmFile, pnpmV9 + "  ok@1.0.0:\n    deprecated: |-\n      Don't use this: it's old\n\n      name: x\n" + pnpmBody, []Package{pkg("ok", "1.0.0")}, nil},
	})
}

// pnpm writes its lockfile in one form, but reads any YAML. What the scan can't
// be sure to read as pnpm does is reported, with everything it could read.
func TestInventoryPnpmForm(t *testing.T) {
	ok := []Package{{Ecosystem: NPM, Name: "ok", Version: "1.0.0"}}
	const okEntry = "  ok@1.0.0:\n" + pnpmBody
	for name, content := range map[string]string{
		"merge":                     "x: &a\n  evil@6.6.6: {}\n" + pnpmV9 + "  <<: *a\n" + okEntry,
		"merge of the file":         pnpmV9 + okEntry + "<<: {packages: {evil@6.6.6: {}}}\n",
		"quoted section":            pnpmV9 + okEntry + "\"packages\":\n  evil@6.6.6: {}\n",
		"section with a space":      pnpmV9 + okEntry + "packages :\n  evil@6.6.6: {}\n",
		"section as a tagged value": pnpmV9 + okEntry + "---\npackages: !!map\n  evil@6.6.6: {}\n",
		"section on one line":       pnpmV9 + okEntry + "---\npackages: {evil@6.6.6: {}}\n",
		"file on one line":          pnpmV9 + okEntry + "--- {packages: {evil@6.6.6: {}}}\n",
		"indented file":             pnpmV9 + okEntry + "---\n lockfileVersion: '9.0'\n packages:\n   evil@6.6.6: {}\n",
		"one space":                 pnpmV9 + okEntry + "---\npackages:\n evil@6.6.6: {}\n",
		"four spaces":               pnpmV9 + okEntry + "---\npackages:\n    evil@6.6.6:\n        resolution: {}\n",
		"packages in braces":        pnpmV9 + okEntry + "---\npackages:\n  {evil@6.6.6: {}}\n",
		"list":                      pnpmV9 + okEntry + "---\npackages:\n  - evil@6.6.6\n",
		"tagged key":                pnpmV9 + okEntry + "  !!str evil@6.6.6: {}\n",
		"open string":               pnpmV9 + okEntry + "  'evil@6.6.6: {}\n",
		"tab":                       pnpmV9 + okEntry + "\tevil@6.6.6: {}\n",
		"fields on one line":        pnpmV9 + "  ok@1.0.0: {name: evil}\n",
		"quoted field":              pnpmV9 + "  ok@1.0.0:\n    \"name\": evil\n" + pnpmBody,
		"fields indented further":   pnpmV9 + "  ok@1.0.0:\n      name: evil\n",
		"text after a value":        pnpmV9 + "  ok@1.0.0:\n    name: 'evil' x\n" + pnpmBody,
		"tagged field":              pnpmV9 + "  ok@1.0.0:\n    name: !!str evil\n" + pnpmBody,
	} {
		runNpmFileTests(t, []npmFileTest{{name, pnpmFile, content, ok, ErrIncomplete}})
	}
	runNpmFileTests(t, []npmFileTest{
		{"bare carriage return", pnpmFile, pnpmV9 + okEntry + "  # x\r  evil@6.6.6: {}\n", nil, ErrUnparsable},
		{"line separator", pnpmFile, pnpmV9 + okEntry + "  # x\u2028  evil@6.6.6: {}\n", nil, ErrUnparsable},
		{"paragraph separator", pnpmFile, pnpmV9 + okEntry + "  # x\u2029  evil@6.6.6: {}\n", nil, ErrUnparsable},
		{"next line", pnpmFile, pnpmV9 + okEntry + "  # x\u0085  evil@6.6.6: {}\n", nil, ErrUnparsable},
	})
}

// The packages of a pnpm-lock.yaml are limited by number, not only by the
// file's size. pnpm 9 lists each one in "snapshots" too, which doesn't count.
func TestInventoryPnpmEntries(t *testing.T) {
	entries := func(prefix string, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "  %s%d@1: {}\n", prefix, i)
		}
		return b.String()
	}
	const most = maxTextLockEntries
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"at/" + pnpmFile:        pnpmV9 + entries("a", most) + "snapshots:\n" + entries("a", most),
		"over/" + pnpmFile:      pnpmV9 + entries("a", most+1),
		"snapshots/" + pnpmFile: pnpmV9 + entries("a", most) + "snapshots:\n" + entries("b", 1),
	})
	res := scanDir(t, dir)
	if len(res.Packages) != most {
		t.Errorf("got %d packages, want the %d at the limit", len(res.Packages), most)
	}
	assertErrors(t, res, map[string]error{"over/" + pnpmFile: ErrUnparsable, "snapshots/" + pnpmFile: ErrUnparsable})
}
