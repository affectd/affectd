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
		res, err := Scan(b.Context(), root)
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
