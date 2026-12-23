package inventory

import (
	"bytes"
	"encoding/binary"
	"errors"
	"log"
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
		{"foo-1.0/PKG-INFO", false, "", ""},
		{"METADATA", false, "", ""},
		{"foo-1.0-py3-none-any.whl", false, "", ""},
		{"foo-1.0-py3.12.egg", false, "", ""},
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
		{"too large", strings.Repeat("x", maxMetadataSize+1), nil, safeio.ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, file, tt.metadata)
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
		{"includes a file the walk skips", "-r base.txt\nsix==1.16.0\n", six, ErrUnparsable},
		{"includes a file outside the root", "-r ../requirements.txt\nsix==1.16.0\n", six, ErrUnparsable},
		{"line too long", "six==1.16.0\n#" + strings.Repeat("x", 70<<10) + "\n", nil, ErrUnparsable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := scanFile(t, file, tt.content)
			assertPackages(t, res.Packages, tt.want)
			assertOneError(t, res, file, tt.wantErr)
		})
	}
}

// Every TOML lockfile goes through checkTOML. Without it, the parser runs out
// of stack on these, which ends the test process.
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

// SCALIBR logs each include it can't open by name, and the name is
// attacker-written.
func TestInventoryPyPILogsNothing(t *testing.T) {
	var buf bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&buf)

	scanFile(t, "requirements.txt", "-r \"evil\x1b[2J 2026/12/15 00:00:00 forged.txt\"\n")

	if buf.Len() != 0 {
		t.Errorf("SCALIBR wrote to the standard log: %q", buf.String())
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
