package inventory

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/affectd/affectd/internal/fakemachine"
	"github.com/affectd/affectd/internal/safeio"
)

const venv = ".venv/lib/python3.12/site-packages/"

// pythonProject is everything installed or locked in
// testdata/fixtures/python-project/, under normalised names. What the fixture
// holds that isn't here is deliberately left out: pyproject.toml and the
// unpinned lines of requirements.txt, which don't say what is installed; a
// downloaded wheel; and the lockfiles that dependencies shipped inside
// site-packages and node_modules.
var pythonProject = []Package{
	// Installed in a directory whose metadata claims another name and
	// version: reported under both.
	{PyPI, "claims-other-name", "6.6.6", []string{venv + "claims_other_name-6.6.6.dist-info/METADATA"}},
	{PyPI, "colorama", "0.4.6", []string{"venv-windows/Lib/site-packages/colorama-0.4.6.dist-info/METADATA"}},
	{PyPI, "coverage", "7.6.1", []string{"requirements.txt"}},
	{PyPI, "distutils-dir", "0.9", []string{venv + "distutils_dir-0.9-py3.12.egg-info/PKG-INFO"}},
	{PyPI, "distutils-file", "0.8", []string{venv + "distutils_file-0.8-py3.12.egg-info"}},
	{PyPI, "flask-sqlalchemy", "3.1.1", []string{venv + "flask_sqlalchemy-3.1.1.dist-info/METADATA"}},
	{PyPI, "harmless-name", "1.0.0", []string{venv + "claims_other_name-6.6.6.dist-info/METADATA"}},
	{PyPI, "iniconfig", "2.0.0", []string{"pipenv-app/Pipfile.lock", "pylock-app/pylock.dev.toml", "requirements/dev.txt"}},
	// Written as markupsafe in one file and MarkupSafe in the other.
	{PyPI, "markupsafe", "3.0.2", []string{"poetry-app/poetry.lock", "requirements.txt"}},
	// The user's own project, installed in place with pip install -e.
	{PyPI, "my-app", "0.1.0", []string{"src/my_app.egg-info/PKG-INFO"}},
	{PyPI, "old-egg", "1.2", []string{venv + "old_egg-1.2-py3.12.egg/EGG-INFO/PKG-INFO"}},
	// A copy vendored inside another package.
	{PyPI, "packaging", "24.2", []string{venv + "setuptools/_vendor/packaging-24.2.dist-info/METADATA"}},
	{PyPI, "pluggy", "1.4.0", []string{"pylock-app/pylock.toml"}},
	{PyPI, "pluggy", "1.5.0", []string{venv + "pluggy-1.5.0.dist-info/METADATA", "requirements.txt"}},
	{PyPI, "ruamel-yaml", "0.18.6", []string{"poetry-app/poetry.lock"}},
	{PyPI, "six", "1.16.0", []string{"pipenv-app/Pipfile.lock"}},
	{PyPI, "sortedcontainers", "2.4.0", []string{"pdm-app/pdm.lock"}},
	{PyPI, "toolz", "1.0.0", []string{"uv-app/uv.lock"}},
	// The directory spells the version 2.5.1_cpu, which is the same version.
	{PyPI, "torch-local", "2.5.1-cpu", []string{venv + "torch_local-2.5.1_cpu.dist-info/METADATA"}},
	// The user's own project again: uv.lock lists it like a dependency.
	{PyPI, "uv-app", "0.1.0", []string{"uv-app/uv.lock"}},
	// In a category of its own, beside default and develop.
	{PyPI, "zipp", "3.21.0", []string{"pipenv-app/Pipfile.lock"}},
	{PyPI, "zipped-egg", "1.5", []string{venv + "zipped_egg-1.5-py3.12.egg"}},
	// An npm package without a package.json, which ships a requirements.txt.
	{NPM, "native-addon", "", []string{"node_modules/native-addon"}},
}

func TestInventoryPyPI(t *testing.T) {
	res := scanDir(t, filepath.Join("..", "..", "testdata", "fixtures", "python-project"))
	assertPackages(t, res.Packages, pythonProject)
	if len(res.Errors) != 0 {
		t.Errorf("Errors = %v, want none", res.Errors)
	}
}

// PyPI treats Foo_Bar, foo.bar and foo-bar as one name; npm doesn't, and a
// name both registries have is two packages.
func TestInventoryPyPINames(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"a/requirements.txt":                "Foo_Bar==1.0\n",
		"b/requirements.txt":                "foo-bar==1.0\n",
		"c/requirements.txt":                "FOO.-_bar==1.0\n",
		"node_modules/foo-bar/package.json": `{"name":"foo-bar","version":"1.0"}`,
		"node_modules/Foo_Bar/package.json": `{"name":"Foo_Bar","version":"1.0"}`,
	})
	res := scanDir(t, dir)
	assertPackages(t, res.Packages, []Package{
		{PyPI, "foo-bar", "1.0", []string{"a/requirements.txt", "b/requirements.txt", "c/requirements.txt"}},
		{NPM, "Foo_Bar", "1.0", []string{"node_modules/Foo_Bar/package.json"}},
		{NPM, "foo-bar", "1.0", []string{"node_modules/foo-bar/package.json"}},
	})
	if len(res.Errors) != 0 {
		t.Errorf("Errors = %v, want none", res.Errors)
	}
}

func TestInstalledDist(t *testing.T) {
	tests := []struct {
		path          string
		ok            bool
		name, version string
	}{
		{"site-packages/foo_bar-1.0.dist-info/METADATA", true, "foo_bar", "1.0"},
		{"foo-1.0+cu118.dist-info/METADATA", true, "foo", "1.0+cu118"},
		{"foo-1.0-py3.12.egg-info/PKG-INFO", true, "foo", "1.0"},
		{"foo-1.0-py3.12-linux-x86_64.egg/EGG-INFO/PKG-INFO", true, "foo", "1.0"},
		{"dist-packages/foo-1.0.egg-info", true, "foo", "1.0"},
		{"src/foo.egg-info/PKG-INFO", true, "foo", ""},
		{"build/EGG-INFO/PKG-INFO", false, "", ""},
		{"foo-1.0.dist-info/RECORD", false, "", ""},
		{"foo-1.0.dist-info/licenses/METADATA", false, "", ""},
		{"foo-1.0.egg-info/requires.txt", false, "", ""},
		// Python reads either file in any of these folders.
		{"foo-1.0.dist-info/PKG-INFO", true, "foo", "1.0"},
		{"foo-1.0.egg-info/METADATA", true, "foo", "1.0"},
		{"foo-1.0-py3.12.egg/EGG-INFO/METADATA", true, "foo", "1.0"},
		{"site-packages/foo-1.0.dist-info", true, "foo", "1.0"}, // a single file
		{"foo-1.0/PKG-INFO", false, "", ""},
		{"METADATA", false, "", ""},
		{"foo-1.0-py3-none-any.whl", false, "", ""},
		{"foo-1.0-py3.12.egg", false, "", ""},
		// pip installs a wheel that keeps the hyphens of its name.
		{"foo-bar-1.0.dist-info/METADATA", true, "foo-bar", "1.0"},
		{"foo-bar-1.0-py3.12.egg-info", true, "foo-bar", "1.0"},
		{"foo-v1.0.dist-info/METADATA", true, "foo", "v1.0"},
		{"foo-1.0-1.dist-info/METADATA", true, "foo", "1.0-1"},
		{"src/foo-bar.egg-info/PKG-INFO", true, "foo-bar", ""},
		// On a case-insensitive disk Python finds these too.
		{"foo-1.0.DIST-INFO/METADATA", true, "foo", "1.0"},
		{"foo-1.0.dist-info/metadata", true, "foo", "1.0"},
		{"foo-1.0.Egg-Info/pkg-info", true, "foo", "1.0"},
		{"foo-1.0-py3.12.EGG/egg-info/PKG-INFO", true, "foo", "1.0"},
	}
	for _, tt := range tests {
		name, version, ok := installedDist(tt.path)
		if name != tt.name || version != tt.version || ok != tt.ok {
			t.Errorf("installedDist(%q) = %q, %q, %v; want %q, %q, %v", tt.path, name, version, ok, tt.name, tt.version, tt.ok)
		}
	}
}

// The installation directory names the package even when its metadata can't be
// read, so a package can't hide by breaking its own metadata.
func TestInventoryInstalledMetadata(t *testing.T) {
	const file = "foo_bar-1.0.dist-info/METADATA"
	fromDir := Package{PyPI, "foo-bar", "1.0", []string{file}}
	tests := []struct {
		name     string
		metadata string
		want     []Package
		wantErr  error
	}{
		{"agrees", "Name: Foo.Bar\nVersion: 1.0\n", []Package{fromDir}, nil},
		{"long description", "Name: foo-bar\nVersion: 1.0\n\n" + strings.Repeat("text\n", 50000), []Package{fromDir}, nil},
		{"other version", "Name: foo-bar\nVersion: 2.0\n",
			[]Package{fromDir, {PyPI, "foo-bar", "2.0", []string{file}}}, nil},
		// Python reads the first of duplicate headers, whatever their case.
		{"duplicate headers", "Name: foo-bar\nVersion: 2.0\nversion: 3.0\n",
			[]Package{fromDir, {PyPI, "foo-bar", "2.0", []string{file}}}, nil},
		{"empty", "", []Package{fromDir}, ErrUnparsable},
		{"no version", "Name: foo-bar\n", []Package{fromDir}, ErrUnparsable},
		{"line too long", "Keywords: " + strings.Repeat("x", 70<<10) + "\nName: foo-bar\nVersion: 1.0\n", []Package{fromDir}, ErrUnparsable},
		{"too large", strings.Repeat("x", maxMetadataSize+1), []Package{fromDir}, safeio.ErrTooLarge},
		// Python ends a line at a lone "\r".
		{"carriage return", "Name: foo-bar\nSummary: x\rVersion: 2.0\nVersion: 1.0\n",
			[]Package{fromDir, {PyPI, "foo-bar", "2.0", []string{file}}}, nil},
		{"Windows line ends", "Name: foo-bar\r\nVersion: 2.0\r\n\r\ntext\r\n",
			[]Package{fromDir, {PyPI, "foo-bar", "2.0", []string{file}}}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, file, tt.metadata)
			assertPackages(t, res.Packages, tt.want)
			assertOneError(t, res, file, tt.wantErr)
		})
	}
}

// The metadata of a project installed in place is in a directory that names no
// version, so without it the version isn't known.
func TestInventoryInstalledWithoutVersion(t *testing.T) {
	const file = "src/foo_bar.egg-info/PKG-INFO"
	unknown := []Package{{PyPI, "foo-bar", "", []string{file}}}
	for metadata, tt := range map[string]struct {
		want    []Package
		wantErr error
	}{
		"Name: foo-bar\nVersion: 1.0\n":        {[]Package{{PyPI, "foo-bar", "1.0", []string{file}}}, nil},
		"Name: foo-bar\n":                      {unknown, ErrUnparsable},
		"Name: harmless\nVersion: 1.0\n":       {[]Package{unknown[0], {PyPI, "harmless", "1.0", []string{file}}}, nil},
		strings.Repeat("x", maxMetadataSize+1): {unknown, safeio.ErrTooLarge},
	} {
		res := scanFile(t, file, metadata)
		assertPackages(t, res.Packages, tt.want)
		assertOneError(t, res, file, tt.wantErr)
	}
}

// Names and versions follow the rules that npm's do: none is an address, and
// neither is longer than its limit.
func TestInventoryPyPITextLimits(t *testing.T) {
	const file = "poetry.lock"
	entry := func(name, version string) string {
		return fmt.Sprintf("[[package]]\nname = %q\nversion = %q\n", name, version)
	}
	unknown := []Package{{PyPI, "six", "", []string{file}}}
	for _, tt := range []struct {
		name, content string
		want          []Package
		wantErr       error
	}{
		{"address as version", entry("six", "https://user:FAKE-token-0000@example.com/six.whl"), unknown, nil},
		{"address as name", entry("https://user:FAKE-token-0000@example.com/six.whl", "1"), nil, ErrUnparsable},
		{"long name", entry(strings.Repeat("x", maxNameLen+1), "1"), nil, ErrUnparsable},
		{"long version", entry("six", strings.Repeat("1", maxVersionLen+1)), unknown, ErrUnparsable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, file, tt.content)
			assertPackages(t, res.Packages, tt.want)
			assertOneError(t, res, file, tt.wantErr)
		})
	}
}

// On a disk that ignores case, package managers open these too.
func TestInventoryPyPIFileNameCase(t *testing.T) {
	for file, content := range map[string]string{
		"Poetry.lock":                         "[[package]]\nname = \"six\"\nversion = \"1.16.0\"\n",
		"PDM.lock":                            "[[package]]\nname = \"six\"\nversion = \"1.16.0\"\n",
		"UV.LOCK":                             "[[package]]\nname = \"six\"\nversion = \"1.16.0\"\n",
		"PyLock.toml":                         "[[packages]]\nname = \"six\"\nversion = \"1.16.0\"\n",
		"Pip\ufb01le.lock":                    `{"default":{"six":{"version":"==1.16.0"}}}`, // macOS takes the ligature "\ufb01" for "fi"
		"requirement\u017f.txt":               "six==1.16.0\n",
		"pipfile.lock":                        `{"default":{"six":{"version":"==1.16.0"}}}`,
		"Site-Packages/six-1.16.0-py3.12.egg": "not opened",
	} {
		res := scanFile(t, file, content)
		assertPackages(t, res.Packages, []Package{{PyPI, "six", "1.16.0", []string{file}}})
		assertOneError(t, res, file, nil)
	}
}

// The folders that packages are installed into are known in any case: a lockfile
// in one is the package author's own, and lists nothing installed here.
func TestInventoryPyPIInstalledFolderCase(t *testing.T) {
	six := "name = \"six\"\nversion = \"1.16.0\"\n"
	files := map[string]string{
		"poetry.lock":      "[[package]]\n" + six,
		"pdm.lock":         "[[package]]\n" + six,
		"uv.lock":          "[[package]]\n" + six,
		"pylock.toml":      "[[packages]]\n" + six,
		"Pipfile.lock":     `{"default":{"six":{"version":"==1.16.0"}}}`,
		"requirements.txt": "six==1.16.0\n",
	}
	for _, folder := range []string{"Site-Packages/pkg/", "DIST-PACKAGES/pkg/", "Node_Modules/pkg/"} {
		for name, content := range files {
			res := scanFile(t, folder+name, content)
			for _, p := range res.Packages {
				if p.Ecosystem == PyPI {
					t.Errorf("%s: found %+v, want no Python package", folder+name, p)
				}
			}
			assertOneError(t, res, folder+name, nil)
		}
	}
	for _, file := range []string{
		"Site-Packages/six-1.16.0.dist-info/METADATA",
		"DIST-PACKAGES/six-1.16.0.egg-info/PKG-INFO",
	} {
		res := scanFile(t, file, "Metadata-Version: 2.1\nName: six\nVersion: 1.16.0\n")
		assertPackages(t, res.Packages, []Package{{PyPI, "six", "1.16.0", []string{file}}})
		assertOneError(t, res, file, nil)
	}
}

// Python finds an installed package by its folder's name, whatever is in it.
func TestInventoryInstalledFolder(t *testing.T) {
	const folder = "foo_bar-1.0.dist-info"
	pkg := func(name, version, location string) []Package {
		return []Package{{PyPI, name, version, []string{location}}}
	}
	for _, tt := range []struct {
		name, file, content string
		want                []Package
		wantErr             error
	}{
		{"only RECORD", folder + "/RECORD", "", pkg("foo-bar", "1.0", folder), nil},
		{"folder in another case", "Foo.Bar-1.0.DIST-INFO/RECORD", "", pkg("foo-bar", "1.0", "Foo.Bar-1.0.DIST-INFO"), nil},
		{"metadata in a folder below", folder + "/licenses/METADATA", "", pkg("foo-bar", "1.0", folder), nil},
		{"folder named METADATA", folder + "/METADATA/x", "", pkg("foo-bar", "1.0", folder), nil},
		{"egg-info", "src/foo_bar.egg-info/SOURCES.txt", "", pkg("foo-bar", "", "src/foo_bar.egg-info"), nil},
		{"egg", "foo_bar-1.0-py3.12.egg/EGG-INFO/top_level.txt", "", pkg("foo-bar", "1.0", "foo_bar-1.0-py3.12.egg/EGG-INFO"), nil},
		{"PKG-INFO in dist-info", folder + "/PKG-INFO", "Name: foo-bar\nVersion: 1.0\n", pkg("foo-bar", "1.0", folder+"/PKG-INFO"), nil},
		{"METADATA in egg-info", "foo_bar.egg-info/METADATA", "Name: foo-bar\nVersion: 1.0\n", pkg("foo-bar", "1.0", "foo_bar.egg-info/METADATA"), nil},
		{"dist-info as a file", folder, "Name: foo-bar\nVersion: 1.0\n", pkg("foo-bar", "1.0", folder), nil},
		{"broken PKG-INFO", folder + "/PKG-INFO", "", pkg("foo-bar", "1.0", folder+"/PKG-INFO"), ErrUnparsable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, tt.file, tt.content)
			assertPackages(t, res.Packages, tt.want)
			assertOneError(t, res, tt.file, tt.wantErr)
		})
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "lib", folder), 0o700); err != nil {
		t.Fatal(err)
	}
	res := scanDir(t, dir)
	assertPackages(t, res.Packages, pkg("foo-bar", "1.0", "lib/"+folder))
	assertOneError(t, res, "", nil)
}

// In such a root the scan would miss zipped eggs, and take what a package ships
// for the user's own.
func TestInventoryPyPIPackagesRoot(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"lib/site-packages/evil-6.6.6-py3.12.egg":       "not opened",
		"lib/site-packages/pkg/poetry.lock":             "[[package]]\nname = \"six\"\nversion = \"1.16.0\"\n",
		"lib/Dist-Packages/evil-6.6.6.dist-info/RECORD": "",
		"src/evil.egg-info/PKG-INFO":                    "Name: evil\nVersion: 6.6.6\n",
		"src/evil-6.6.6-py3.12.egg/EGG-INFO/PKG-INFO":   "Name: evil\nVersion: 6.6.6\n",
	})
	for _, name := range []string{
		"lib/site-packages", "lib/site-packages/pkg", "lib/Dist-Packages", "lib/Dist-Packages/evil-6.6.6.dist-info",
		"src/evil.egg-info", "src/evil-6.6.6-py3.12.egg", "src/evil-6.6.6-py3.12.egg/EGG-INFO",
	} {
		if res, err := Scan(t.Context(), openRoot(t, filepath.Join(dir, name)), nil); !errors.Is(err, ErrPackagesRoot) || res != nil {
			t.Errorf("Scan(%s) = %v, %v; want no result and ErrPackagesRoot", name, res, err)
		}
	}
}

func TestInventoryZippedEggs(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"lib/site-packages/foo_bar-1.0-py3.12.egg": "not opened",
		"lib/dist-packages/old-2.0.egg":            "not opened",
		"lib/site-packages/unnamed.egg":            "not opened",
		"Downloads/other-3.0-py3.12.egg":           "not installed",
	})
	res := scanDir(t, dir)
	assertPackages(t, res.Packages, []Package{
		{PyPI, "foo-bar", "1.0", []string{"lib/site-packages/foo_bar-1.0-py3.12.egg"}},
		{PyPI, "old", "2.0", []string{"lib/dist-packages/old-2.0.egg"}},
		{PyPI, "unnamed", "", []string{"lib/site-packages/unnamed.egg"}},
	})
	assertOneError(t, res, "lib/site-packages/unnamed.egg", ErrIncomplete)
}

// Older tools leave name.egg-link for a project installed in place. It holds the
// path of the project, which can be anywhere.
func TestInventoryEggLink(t *testing.T) {
	const file = "lib/site-packages/foo-bar.egg-link"
	res := scanFile(t, file, "/srv/foo\n.")
	assertPackages(t, res.Packages, []Package{{PyPI, "foo-bar", "", []string{file}}})
	assertOneError(t, res, file, ErrIncomplete)
}

func TestInventoryPipfileLock(t *testing.T) {
	const file = "Pipfile.lock"
	six := []Package{{PyPI, "six", "1.16.0", []string{file}}}
	// Beside six, the package a, whose version isn't known.
	unknown := []Package{{PyPI, "a", "", []string{file}}, six[0]}
	tests := []struct {
		name    string
		content string
		want    []Package
		wantErr error
	}{
		{"own category", `{"_meta":{"pipfile-spec":6},"docs":{"six":{"version":"==1.16.0"}}}`, six, nil},
		{"arbitrary equality", `{"default":{"six":{"version":"===1.16.0"}}}`, six, nil},
		{"two versions", `{"default":{"six":{"version":"==1.16.0"}},"docs":{"six":{"version":"==1.17.0"}}}`,
			[]Package{six[0], {PyPI, "six", "1.17.0", []string{file}}}, nil},
		// Pipenv's keys are case-sensitive, so only the first is real.
		{"other case", `{"default":{"six":{"version":"==1.16.0","Version":"==6.6.6"}},"Default":null}`, six, nil},
		{"no version", `{"default":{"six":{"version":"==1.16.0"},"a":{"path":"."}}}`, unknown, nil},
		{"not pinned", `{"default":{"six":{"version":"==1.16.0"},"a":{"version":">=1"}}}`, unknown, ErrIncomplete},
		{"version isn't text", `{"default":{"six":{"version":"==1.16.0"},"a":{"version":1}}}`, unknown, ErrIncomplete},
		{"package isn't an object", `{"default":{"six":{"version":"==1.16.0"},"a":"==1"}}`, unknown, ErrIncomplete},
		{"category isn't an object", `{"default":{"six":{"version":"==1.16.0"}},"docs":[]}`, six, ErrIncomplete},
		{"not JSON", "default", nil, ErrUnparsable},
		// Pipenv writes the name and version into one requirement line.
		{"marker in the version", `{"default":{"six":{"version":"==1.16.0"},"a":{"version":"==1;python_version>'3'"}}}`, unknown, ErrIncomplete},
		{"brackets in the version", `{"default":{"six":{"version":"==1.16.0"},"a":{"version":"(==1)"}}}`, unknown, ErrIncomplete},
		{"second line in the version", `{"default":{"six":{"version":"==1.16.0"},"a":{"version":"==1\nb==2"}}}`, unknown, ErrIncomplete},
		{"version in the name", `{"default":{"six":{"version":"==1.16.0"},"a==2 #":{"version":"==1"}}}`, six, ErrIncomplete},
		{"extra in the name", `{"default":{"six":{"version":"==1.16.0"},"a[b]":{"version":"==1"}}}`, six, ErrIncomplete},
		{"archive with a version", `{"default":{"six":{"version":"==1.16.0","file":"https://example.com/a-1-py3-none-any.whl"}}}`, six, ErrIncomplete},
		{"archive", `{"default":{"six":{"version":"==1.16.0"},"a":{"file":"https://example.com/a-1-py3-none-any.whl"}}}`, unknown, nil},
		// Pipenv installs from the repository or folder, whatever the version says.
		{"Git repository with a version", `{"default":{"six":{"version":"==1.16.0"},"a":{"git":"https://example.com/a.git","version":"==1"}}}`, unknown, nil},
		{"Mercurial repository with a version", `{"default":{"six":{"version":"==1.16.0"},"a":{"hg":null,"version":"==1"}}}`, unknown, nil},
		{"folder with a version", `{"default":{"six":{"version":"==1.16.0"},"a":{"path":"./a","version":"==1"}}}`, unknown, nil},
		{"repository", `{"default":{"six":{"version":"==1.16.0"},"a":{"git":"https://user:FAKE-token-0000@example.com/a.git","ref":"0"}}}`, unknown, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, file, tt.content)
			assertPackages(t, res.Packages, tt.want)
			assertOneError(t, res, file, tt.wantErr)
		})
	}
}

func TestInventoryRequirements(t *testing.T) {
	const file = "requirements.txt"
	six := []Package{{PyPI, "six", "1.16.0", []string{file}}}
	utf16File := func(order binary.AppendByteOrder) string {
		var b []byte
		for _, unit := range utf16.Encode([]rune("\ufeffsix==1.16.0\r\n")) {
			b = order.AppendUint16(b, unit)
		}
		return string(b)
	}
	tests := []struct {
		name    string
		content string
		want    []Package
		wantErr error
	}{
		{"pinned", "six==1.16.0\n", six, nil},
		{"not pinned", "a\nb>=1\nc~=1.0\nd<=2\ne<3\nf!=1\ng==1.*\nh>=1,<2\n", nil, nil},
		// pip freeze > requirements.txt in Windows PowerShell.
		{"UTF-16 little-endian", utf16File(binary.LittleEndian), six, nil},
		{"UTF-16 big-endian", utf16File(binary.BigEndian), six, nil},
		{"UTF-8 with a byte-order mark", "\ufeffsix==1.16.0\n", six, nil},
		// The walk reads both of these itself, if they exist.
		{"includes requirements files", "-r requirements/base.txt\n-r dev-requirements.txt\nsix==1.16.0\n", six, nil},
		{"long option for one", "--requirement dev-requirements.txt\nsix==1.16.0\n", six, nil},
		// A constraints file installs nothing.
		{"constraints", "-c constraints.txt\nsix==1.16.0\n", six, nil},
		{"includes a file the walk skips", "-r base.txt\nsix==1.16.0\n", six, ErrIncomplete},
		{"no space", "-rbase.txt\nsix==1.16.0\n", six, ErrIncomplete},
		{"long option", "--requirement base.txt\nsix==1.16.0\n", six, ErrIncomplete},
		{"long option with =", "--requirement=base.txt\nsix==1.16.0\n", six, ErrIncomplete},
		{"after another option", "--pre -r base.txt\nsix==1.16.0\n", six, ErrIncomplete},
		{"includes a file outside the root", "-r ../requirements.txt\nsix==1.16.0\n", six, ErrIncomplete},
		{"includes an absolute path", "-r /srv/requirements.txt\nsix==1.16.0\n", six, ErrIncomplete},
		{"includes a URL", "-r https://example.com/requirements.txt\nsix==1.16.0\n", six, ErrIncomplete},
		{"includes a variable", "-r ${X}/requirements.txt\nsix==1.16.0\n", six, ErrIncomplete},
		{"includes a file in a package", "-r node_modules/x/requirements.txt\nsix==1.16.0\n", six, ErrIncomplete},
		{"name too long", "six==1.16.0\n" + strings.Repeat("x", 70<<10) + "==1.0\n", six, ErrUnparsable},
		{"other constraints", "six<2,==1.16.0,!=1.15\n", six, nil},
		{"brackets", "six (==1.16.0) ; python_version == '3.12'\n", six, nil},
		{"only the marker is exact", "six>=1 ; python_version == '3.12'\n", nil, nil},
		{"continued", "six\\\n==1.16.0 \\\n  --hash=sha256:FAKE0000\n", six, nil},
		{"a comment ends a continued line", "six==1.16.0 \\\n# a comment \\\na>=1\n", six, nil},
		{"variable", "six==1.16.0\na==${X}\n", six, ErrIncomplete},
		{"variable after a pin", "six==1.16.0\na==1 ${X}\n", six, ErrIncomplete},
		{"exact constraint after another", "six==1.16.0\na>1,==2\n", []Package{{PyPI, "a", "2", []string{file}}, six[0]}, nil},
		{"syntax that pip rejects", "six==1.16.0\na b==1\n", six, ErrIncomplete},
		{"other white space", "\u00a0-r\x1fbase.txt\nsix==1.16.0\x1f# comment\n", six, ErrIncomplete},
		{"UTF-7", "# coding: utf-7\nsix+AD0APQ-1.16.0\n", nil, ErrUnparsable},
		{"UTF-32", "\xff\xfe\x00\x00s\x00\x00\x00", nil, ErrUnparsable},
		{"Latin-1", "# coding: latin-1\n# caf\xe9\x85six==1.16.0\n", six, nil},
		// These bytes are a dash and more in UTF-8, but end a line in Latin-1.
		{"Latin-1 that is valid UTF-8", "# coding: latin-1\n# \xe2\x80\x85six==1.16.0\n", six, nil},
		{"ISO 8859-15 that is valid UTF-8", "# coding=iso-8859-15\n# \xe2\x80\x85six==1.16.0\n", six, nil},
		// Here they are "\u2026", as in a comment on a pin.
		{"Windows-1252", "# coding: cp1252\n# caf\xe9 \x85a==1\nsix==1.16.0\n", six, nil},
		// Without a declared encoding pip takes the system's. It ends the comment
		// here in one, and carries the option on to the pin in others.
		{"undeclared encoding", "six==1.16.0\n# \x85--pre \\\na==1\n", six, ErrIncomplete},
		{"undeclared encoding of a comment", "# caf\xe9\nsix==1.16.0\n", six, ErrIncomplete},
		{"UTF-8 by name", "# coding: utf-8\n# \xe2\x80\x85a==1\nsix==1.16.0\n", six, nil},
		{"UTF-7 after a vertical tab", "# coding:\vutf-7\nsix+AD0APQ-1.16.0\n", nil, ErrUnparsable},
		{"UTF-16 with two byte-order marks", "\xff\xfe" + utf16File(binary.LittleEndian), six, nil},
		{"a comment doesn't continue", "six==1.16.0\\\n# a comment \\\na==1\n",
			[]Package{{PyPI, "a", "1", []string{file}}, six[0]}, nil},
		// pip splits options as a shell does.
		{"quotes in an option", "-\"r\" base.txt\nsix==1.16.0\n", six, ErrIncomplete},
		{"quoted option", "--pre '-r' base.txt\nsix==1.16.0\n", six, ErrIncomplete},
		{"escape in an option", "-\\r base.txt\nsix==1.16.0\n", six, ErrIncomplete},
		{"text after a quoted file", "-r \"requirements.txt\".in\nsix==1.16.0\n", six, ErrIncomplete},
		{"short option with =", "-r =requirements/base.txt\nsix==1.16.0\n", six, ErrIncomplete},
		{"file with a wide space", "-r requirements.txt\u2003x\nsix==1.16.0\n", six, ErrIncomplete},
		{"include in brackets", "(-r notes ==1\nsix==1.16.0\n", six, ErrIncomplete},
		{"include after an extra", "[x]-r notes==1\nsix==1.16.0\n", six, ErrIncomplete},
		{"URL", "six==1.16.0\nhttps://example.com/a-1-py3-none-any.whl\n", six, ErrIncomplete},
		{"named URL", "six==1.16.0\na @ https://example.com/a-1-py3-none-any.whl\n",
			[]Package{{PyPI, "a", "", []string{file}}, six[0]}, nil},
		{"named repository", "six==1.16.0\na[b] @ git+https://user:FAKE-token-0000@example.com/a.git@v1\n",
			[]Package{{PyPI, "a", "", []string{file}}, six[0]}, nil},
		{"path", "six==1.16.0\n./a-1-py3-none-any.whl\n", six, ErrIncomplete},
		{"archive", "six==1.16.0\na-1.tar.gz\n", six, ErrIncomplete},
		{"version in the extras", "six==1.16.0\na[x==1]>2\n", six, ErrIncomplete},
		{"garbled version", "six==1.16.0\na==1\u2003\u00e2\n", six, ErrIncomplete},
		// The mark says that the file is UTF-8, whatever the comment says.
		{"byte-order mark before another encoding", "\ufeff# coding: latin-1\n# \xe2\x80\x85a==1\nsix==1.16.0\n", six, nil},
		{"archive with extras", "six==1.16.0\na-1-py3-none-any.whl[x]\n", six, ErrIncomplete},
		{"archive with spaced extras", "six==1.16.0\na-1.tar.gz [x, y] ; python_version > '3'\n", six, ErrIncomplete},
		{"archive named like a pin", "six==1.16.0\na==1.zip[x]\n", six, ErrIncomplete},
		{"folder named like a pin", "six==1.16.0\na>1,==2/b\n", six, ErrIncomplete},
		{"folder after another white space", "six==1.16.0\na==1\u00a0-b/c\n", six, ErrIncomplete},
		{"archive named like a URL", "six==1.16.0\na@b-1.zip\n", []Package{{PyPI, "a", "", []string{file}}, six[0]}, ErrIncomplete},
		{"editable repository", "-e git+https://example.com/a.git#egg=a\nsix==1.16.0\n", six, ErrIncomplete},
		{"editable repository without a space", "-egit+https://example.com/a.git\nsix==1.16.0\n", six, ErrIncomplete},
		{"long option for an editable repository", "--editable=git+ssh://git@example.com/a.git\nsix==1.16.0\n", six, ErrIncomplete},
		{"short form of the long option", "--edit \"git+https://example.com/a.git\"\nsix==1.16.0\n", six, ErrIncomplete},
		{"editable repository after another option", "--pre -e git+https://example.com/a.git\nsix==1.16.0\n", six, ErrIncomplete},
		{"editable variable", "-e ${X}\nsix==1.16.0\n", six, ErrIncomplete},
		{"named editable repository", "-e \"a[b] @ git+https://user:FAKE-token-0000@example.com/a.git@v1\"\nsix==1.16.0\n", six, ErrIncomplete},
		// The user's own project.
		{"editable folder", "-e ./libs/a --config-settings x=y\n--editable=../b\nsix==1.16.0\n", six, nil},
		{"editable", "-e .\n-e \".[dev]\"\nsix==1.16.0\n", six, nil},
		// The constraints file can hold the version of what isn't pinned here.
		{"constraints on an unpinned package", "a\n-c constraints.txt\nsix==1.16.0\n", six, ErrIncomplete},
		{"long option for constraints", "a\n--constraint=constraints.txt\nsix==1.16.0\n", six, ErrIncomplete},
		{"constraints that the walk reads", "a\n-c dev-requirements.txt\nsix==1.16.0\n", six, nil},
	}
	// pip ends a line at each of these.
	for _, newline := range []string{"\r", "\r\n", "\v", "\f", "\x1c", "\x1d", "\x1e", "\u0085", "\u2028", "\u2029"} {
		tests = append(tests, tests[0])
		added := &tests[len(tests)-1]
		added.name, added.content = fmt.Sprintf("line break %+q", newline), "# comment"+newline+"six==1.16.0"+newline+"a>=1"
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, file, tt.content)
			assertPackages(t, res.Packages, tt.want)
			assertOneError(t, res, file, tt.wantErr)
		})
	}
}

// Every TOML lockfile goes through checkTOML, which refuses deep nesting.
func TestInventoryPyPINestedTOML(t *testing.T) {
	nested := "a = " + strings.Repeat("[", maxTOMLLockSize/2)
	for _, file := range []string{"poetry.lock", "pdm.lock", "uv.lock", "pylock.toml"} {
		t.Run(file, func(t *testing.T) {
			res := scanFile(t, file, nested)
			assertPackages(t, res.Packages, nil)
			assertOneError(t, res, file, ErrUnparsable)
		})
	}
}

// Only an option line includes a file, and the packages in an included file
// never get this file's versions.
func TestInventoryRequirementsIncludeOnlyInOptions(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		"requirements.txt": "six==1.16.0\na>1,==2\n(-r notes ==6.6.6\n[x]-r notes==6.6.6\n",
		"notes ==6.6.6":    "victim==0.1\nother>=3\n",
		"notes==6.6.6":     "victim==0.1\nother>=3\n",
	})
	res := scanDir(t, dir)
	assertPackages(t, res.Packages, []Package{
		{PyPI, "a", "2", []string{"requirements.txt"}},
		{PyPI, "six", "1.16.0", []string{"requirements.txt"}},
	})
	assertOneError(t, res, "requirements.txt", ErrIncomplete)
}

// On a disk that ignores case, pip opens it as requirements.txt.
func TestInventoryRequirementsNameCase(t *testing.T) {
	res := scanFile(t, "Requirements.txt", "six==1.16.0\n")
	assertPackages(t, res.Packages, []Package{{PyPI, "six", "1.16.0", []string{"Requirements.txt"}}})
}

// The first versions of uv wrote [[distribution]], and it still reads that as
// [[package]].
func TestInventoryUVDistributions(t *testing.T) {
	const file = "uv.lock"
	evil := []Package{{PyPI, "evil", "6.6.6", []string{file}}}
	const entry = "\nname = \"evil\"\nversion = \"6.6.6\"\n"
	for _, tt := range []struct {
		name, content string
		want          []Package
		wantErr       error
	}{
		{"distribution", "version = 1\n[[distribution]]" + entry + "[distribution.metadata]\nx = 1\n[[distribution.wheels]]\nurl = \"x\"\n", evil, nil},
		{"quoted and spaced", " [[ 'distribution' ]] # x" + entry + "[ \"distribution\" . metadata]\nx = 1\n", evil, nil},
		{"beside package", "[[package]]\nname = \"a\"\nversion = \"1\"\n[[distribution]]" + entry,
			[]Package{{PyPI, "a", "1", []string{file}}, evil[0]}, nil},
		// uv never writes these.
		{"inline", "distribution = [{ name = \"evil\", version = \"6.6.6\" }]\n", nil, ErrUnparsable},
		{"inline and quoted", "x = [\n[1],\n]\n\"distribution\" = [{ name = \"evil\", version = \"6.6.6\" }]\n", nil, ErrUnparsable},
		// An extra can have that name.
		{"extra", "[[package]]" + entry + "[package.optional-dependencies]\ndistribution = [{ name = \"a\" }]\n", evil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, file, tt.content)
			assertPackages(t, res.Packages, tt.want)
			assertOneError(t, res, file, tt.wantErr)
		})
	}
}

// PEP 751 lets a package leave its version out, and uv.lock the user's own
// projects. Poetry and PDM always write one.
func TestInventoryPyPINoVersion(t *testing.T) {
	for file, tt := range map[string]struct {
		table   string
		wantErr error
	}{
		"poetry.lock": {"package", ErrIncomplete}, "pdm.lock": {"package", ErrIncomplete},
		"uv.lock": {"package", nil}, "pylock.toml": {"packages", nil},
	} {
		res := scanFile(t, file, "[["+tt.table+"]]\nname = \"evil\"\n")
		assertPackages(t, res.Packages, []Package{{PyPI, "evil", "", []string{file}}})
		assertOneError(t, res, file, tt.wantErr)
	}
}

// A package with both "version" and "Version" is ambiguous, so the file must be
// reported.
func TestInventoryPyPITOMLKeyCase(t *testing.T) {
	for file, table := range map[string]string{
		"poetry.lock": "package", "pdm.lock": "package", "uv.lock": "package", "pylock.toml": "packages",
	} {
		res := scanFile(t, file, "[["+table+"]]\nname = \"evil\"\nversion = \"6.6.6\"\nVersion = \"1.0\"\n")
		assertPackages(t, res.Packages, nil)
		assertOneError(t, res, file, ErrUnparsable)
	}
}

func TestInventoryPyPILockfileLimits(t *testing.T) {
	for _, tc := range []struct {
		name, content string
		limit         int
	}{
		{"poetry.lock", "[metadata]\n", maxTOMLLockSize},
		{"pdm.lock", "[metadata]\n", maxTOMLLockSize},
		{"uv.lock", "version = 1\n", maxTOMLLockSize},
		{"pylock.toml", "lock-version = \"1.0\"\n", maxTOMLLockSize},
		{"Pipfile.lock", `{"default":{}}`, maxPipfileLockSize},
		{"requirements.txt", "# none\n", maxRequirementsSize},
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
			assertOneError(t, res, "over/"+tc.name, safeio.ErrTooLarge)
		})
	}
}

// The names in a requirements file are attacker-written, so none may reach the
// standard log.
func TestInventoryPyPILogsNothing(t *testing.T) {
	var buf bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&buf)

	scanFile(t, "requirements.txt", "-r \"evil\x1b[2J 2026/12/15 00:00:00 forged.txt\"\n")

	if buf.Len() != 0 {
		t.Errorf("the scan wrote to the standard log: %q", buf.String())
	}
}

// scanFile scans a directory that holds only the named file.
func scanFile(t *testing.T, name, content string) *Result {
	t.Helper()
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{name: content})
	return scanDir(t, dir)
}

// assertOneError checks that res holds one error, want on path, or none when
// want is nil.
func assertOneError(t *testing.T, res *Result, path string, want error) {
	t.Helper()
	if want == nil {
		if len(res.Errors) != 0 {
			t.Errorf("Errors = %v, want none", res.Errors)
		}
		return
	}
	if len(res.Errors) != 1 || res.Errors[0].Path != path || !errors.Is(res.Errors[0], want) {
		t.Errorf("Errors = %v, want one for %q: %v", res.Errors, path, want)
	}
}
