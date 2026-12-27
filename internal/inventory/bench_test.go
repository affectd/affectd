package inventory

import (
	"fmt"
	"strings"
	"testing"

	"github.com/affectd/affectd/internal/fakemachine"
)

// benchPackages is about the size of a large application's node_modules.
const benchPackages = 2000

// writeNpmProject writes a project with benchPackages installed packages,
// each listed in package-lock.json and installed in node_modules, a quarter
// of them scoped.
func writeNpmProject(b *testing.B, dir string) {
	b.Helper()
	const n = benchPackages
	files := make(map[string]string, n+1)
	var lock strings.Builder
	lock.WriteString(`{"name":"bench","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"bench","version":"1.0.0"}`)
	for i := range n {
		name := fmt.Sprintf("pkg-%d", i)
		if i%4 == 0 {
			name = "@scope/" + name
		}
		version := fmt.Sprintf("1.%d.0", i%50)
		fmt.Fprintf(&lock, `,"node_modules/%s":{"version":%q,"resolved":"https://registry.npmjs.org/%s/-/x-%s.tgz","integrity":"sha512-FAKE-integrity-0000"}`, name, version, name, version)
		files["node_modules/"+name+"/package.json"] = fmt.Sprintf(`{"name":%q,"version":%q,"description":"generated","main":"index.js"}`, name, version)
	}
	lock.WriteString("}}")
	files["package-lock.json"] = lock.String()
	fakemachine.WriteFiles(b, dir, files)
}

// BenchmarkInventoryNpm scans a project of benchPackages installed packages.
func BenchmarkInventoryNpm(b *testing.B) {
	dir := b.TempDir()
	writeNpmProject(b, dir)
	root := openRoot(b, dir)
	b.ReportAllocs()
	for b.Loop() {
		res, err := Scan(b.Context(), root, nil)
		if err != nil {
			b.Fatal(err)
		}
		// Check the work was done, so a change can't look faster by
		// finding less.
		if len(res.Packages) != benchPackages || len(res.Errors) != 0 {
			b.Fatalf("found %d packages and %d errors, want %d and none", len(res.Packages), len(res.Errors), benchPackages)
		}
	}
}

// writePythonProject writes a project with benchPackages installed packages,
// each listed in uv.lock and installed in a virtual environment.
func writePythonProject(b *testing.B, dir string) {
	b.Helper()
	files := make(map[string]string, benchPackages+1)
	var lock strings.Builder
	lock.WriteString("version = 1\nrequires-python = \">=3.12\"\n")
	readme := strings.Repeat("A line of the package's README.\n", 100)
	for i := range benchPackages {
		name, version := fmt.Sprintf("pkg-%d", i), fmt.Sprintf("1.%d.0", i%50)
		fmt.Fprintf(&lock, "\n[[package]]\nname = %q\nversion = %q\nsource = { registry = \"https://pypi.org/simple\" }\nwheels = [\n    { url = \"https://files.pythonhosted.org/packages/%s-%s-py3-none-any.whl\", hash = \"sha256:FAKE0000\", size = 1000 },\n]\n", name, version, name, version)
		files[fmt.Sprintf(".venv/lib/python3.12/site-packages/pkg_%d-%s.dist-info/METADATA", i, version)] = fmt.Sprintf("Metadata-Version: 2.1\nName: %s\nVersion: %s\nRequires-Dist: six\n\n%s", name, version, readme)
	}
	files["uv.lock"] = lock.String()
	fakemachine.WriteFiles(b, dir, files)
}

// BenchmarkInventoryPyPI scans a project of benchPackages installed packages.
func BenchmarkInventoryPyPI(b *testing.B) {
	dir := b.TempDir()
	writePythonProject(b, dir)
	root := openRoot(b, dir)
	b.ReportAllocs()
	for b.Loop() {
		res, err := Scan(b.Context(), root, nil)
		if err != nil {
			b.Fatal(err)
		}
		if len(res.Packages) != benchPackages || len(res.Errors) != 0 {
			b.Fatalf("found %d packages and %d errors, want %d and none", len(res.Packages), len(res.Errors), benchPackages)
		}
	}
}

// BenchmarkInventoryLock reads a yarn.lock, a pnpm-lock.yaml and a
// package-lock.json with many packages, each a few MiB long.
func BenchmarkInventoryLock(b *testing.B) {
	const (
		n         = 10000
		integrity = "sha512-FAKE-integrity-000000000000000000000000000000000000000000000000000000000000000000=="
	)
	var yarn, packages, snapshots, npm strings.Builder
	for i := range n {
		fmt.Fprintf(&yarn, "\"@scope/pkg-%d@^1.0.0\", \"@scope/pkg-%d@^1.2.0\":\n  version \"1.2.3\"\n  resolved \"https://registry.yarnpkg.com/@scope/pkg-%d/-/pkg-%d-1.2.3.tgz#0000\"\n  integrity %s\n  dependencies:\n    other \"^1.0.0\"\n\n", i, i, i, i, integrity)
		fmt.Fprintf(&packages, "  '@scope/pkg-%d@1.2.3':\n    resolution: {integrity: %s}\n    engines: {node: '>=18'}\n\n", i, integrity)
		fmt.Fprintf(&npm, `,"node_modules/@scope/pkg-%d":{"version":"1.2.3","resolved":"https://registry.npmjs.org/@scope/pkg-%d/-/pkg-%d-1.2.3.tgz","integrity":%q,"dependencies":{"other":"^1.0.0"}}`, i, i, i, integrity)
		fmt.Fprintf(&snapshots, "  '@scope/pkg-%d@1.2.3':\n    dependencies:\n      other: 1.0.0\n\n", i)
	}
	for name, content := range map[string]string{
		"yarn.lock":         yarn.String(),
		"package-lock.json": `{"lockfileVersion":3,"packages":{"":{"name":"bench"}` + npm.String() + "}}",
		"pnpm-lock.yaml":    "lockfileVersion: '9.0'\n\npackages:\n\n" + packages.String() + "snapshots:\n\n" + snapshots.String(),
	} {
		b.Run(name, func(b *testing.B) {
			dir := b.TempDir()
			fakemachine.WriteFiles(b, dir, map[string]string{name: content})
			root := openRoot(b, dir)
			b.SetBytes(int64(len(content)))
			b.ReportAllocs()
			for b.Loop() {
				res, err := Scan(b.Context(), root, nil)
				if err != nil {
					b.Fatal(err)
				}
				if len(res.Packages) != n || len(res.Errors) != 0 {
					b.Fatalf("found %d packages and errors %v, want %d and none", len(res.Packages), res.Errors, n)
				}
			}
		})
	}
}
