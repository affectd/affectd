package data

import (
	"os/exec"
	"strings"
	"testing"
)

// No package but datatest may depend, even indirectly, on datatest or on
// Sigstore's test CA: a binary that trusted a test signature would accept
// threat data anyone can sign. Tests may use them; .Deps leaves tests out.
func TestDataTestSignerNotInProduction(t *testing.T) {
	const datatest = "github.com/affectd/affectd/internal/data/datatest"
	out, err := exec.CommandContext(t.Context(), "go", "list", "-f", "{{.ImportPath}}{{range .Deps}} {{.}}{{end}}", "github.com/affectd/affectd/...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	checked := 0
	for line := range strings.Lines(string(out)) {
		pkg, deps, _ := strings.Cut(strings.TrimSpace(line), " ")
		checked++
		if pkg == datatest {
			continue
		}
		for dep := range strings.FieldsSeq(deps) {
			if dep == datatest || strings.HasPrefix(dep, "github.com/sigstore/sigstore-go/pkg/testing/") {
				t.Errorf("%s depends on %s, which only tests may use", pkg, dep)
			}
		}
	}
	if checked < 5 {
		t.Fatalf("go list listed %d packages, want the whole module", checked)
	}
}
