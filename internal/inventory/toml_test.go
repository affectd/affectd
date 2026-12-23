package inventory

import (
	"fmt"
	"strings"
	"testing"
)

func TestCheckTOML(t *testing.T) {
	deep := func(n int) string { return "a = " + strings.Repeat("[", n) + strings.Repeat("]", n) + "\n" }
	brackets := strings.Repeat("[", maxTOMLDepth+1)
	tests := []struct {
		name string
		toml string
		ok   bool
	}{
		{"empty", "", true},
		{"at the depth limit", deep(maxTOMLDepth), true},
		{"over the depth limit", deep(maxTOMLDepth + 1), false},
		{"depth is per value", strings.Repeat("a = [\n  [1],\n]\n", 100), true},
		{"mixed nesting", "a = " + strings.Repeat("[{b = ", maxTOMLDepth), false},
		{"brackets in a comment", "# " + brackets + "\n", true},
		{"brackets in strings", `a = "` + brackets + `"` + "\nb = '" + brackets + "'\n", true},
		{"brackets in multi-line strings", `a = """` + "\n" + brackets + "\n" + `"""` + "\nb = '''\n" + brackets + "'''\n", true},
		{"after an escaped quote", `a = "\"` + brackets + `"` + "\n", true},
		{"after an escaped backslash", `a = "\\"` + "\nb = " + brackets, false},
		{"a literal string has no escapes", `a = '\'` + "\nb = " + brackets, false},
		{"after a string ending in quotes", `a = """x"""""` + "\nb = " + brackets, false},
		{"after an empty string", `a = ""` + "\nb = " + brackets, false},
		{"after a comment with a quote", "# it's\nb = " + brackets, false},
		{"after a stray closing bracket", "]]]]\nb = " + brackets, false},
		{"unclosed string", `a = "` + brackets, true},
		{"unclosed multi-line string", `a = """` + brackets, true},
	}
	for _, tt := range tests {
		if err := checkTOML([]byte(tt.toml)); (err == nil) != tt.ok {
			t.Errorf("%s: checkTOML = %v, want accepted = %v", tt.name, err, tt.ok)
		}
	}
}

// The parser's memory grows with the length of each key's full path, so a
// small file can be costly. Files packed that way are refused, and real
// lockfiles of any size the limit allows are not.
func TestCheckTOMLCost(t *testing.T) {
	keys := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "k%d = 1\n", i)
		}
		return b.String()
	}
	uvPackage := `[[package]]
name = "example-package"
version = "1.2.3"
source = { registry = "https://pypi.org/simple" }
wheels = [
` + strings.Repeat(`    { url = "https://files.pythonhosted.org/packages/00/00/0000000000000000000000000000000000000000000000000000000000/example_package-1.2.3-cp312-cp312-manylinux_2_17_x86_64.whl", hash = "sha256:0000000000000000000000000000000000000000000000000000000000000000", size = 123456, upload-time = "2026-01-01T00:00:00Z" },
`, 20) + "]\n\n"
	tests := []struct {
		name string
		toml string
		ok   bool
	}{
		{"uv.lock at the size limit", strings.Repeat(uvPackage, maxTOMLLockSize/len(uvPackage)), true},
		{"dotted header", "[a" + strings.Repeat(".a", 20_000) + "]\n", false},
		{"dotted key", "a" + strings.Repeat(".a", 20_000) + " = 1\n", false},
		{"long header", "[" + strings.Repeat("a", 50_000) + "]\n" + keys(2_000), false},
		{"long header after a byte-order mark", "\ufeff[" + strings.Repeat("a", 50_000) + "]\n" + keys(2_000), false},
		{"long inline table key", strings.Repeat("a", 50_000) + " = {" + strings.ReplaceAll(keys(2_000), "\n", ",") + "}\n", false},
		{"long header, then a short one", "[" + strings.Repeat("a", 50_000) + "]\n[b]\n" + keys(2_000), true},
		{"one-key tables", "a = [" + strings.Repeat("{a=1},", 400_000) + "]\n", false},
		{"numbers", "a = [" + strings.Repeat("1,", 2_000_000) + "]\n", false},
	}
	for _, tt := range tests {
		if len(tt.toml) > maxTOMLLockSize {
			t.Errorf("%s: %d bytes is over the size limit, so the check never sees it", tt.name, len(tt.toml))
		}
		if err := checkTOML([]byte(tt.toml)); (err == nil) != tt.ok {
			t.Errorf("%s: checkTOML = %v, want accepted = %v", tt.name, err, tt.ok)
		}
	}
}
