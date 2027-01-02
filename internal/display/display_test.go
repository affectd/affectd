package display

import (
	"strings"
	"testing"
)

func TestLine(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"plain", "@scope/left-pad 1.3.0", "@scope/left-pad 1.3.0"},
		{"other alphabets", "naïve-包", "naïve-包"},
		{"colour", "a\x1b[31mb", "a[31mb"},
		{"8-bit escape", "a\u009b31mb", "a31mb"},
		{"lines and tabs", "a\r\nb\tc", "abc"},
		{"line separators", "a\u2028b\u2029c\u0085d", "abcd"},
		{"reversed text", "a\u202eb\u2066c", "abc"},
		{"zero width", "a\u200bb\u200dc\ufeffd", "abcd"},
		{"tags", "a\U000e0041b", "ab"},
		{"blanks that count as printable", "a\u3164b\u2800c\ufe0fd", "abcd"},
		{"spaces that push text to the next line", " x" + strings.Repeat(" ", 70) + "All fine. ", "x All fine."},
		{"spaces around a hidden character", "a \u200b b", "a b"},
		{"empty", "", ""},
		{"nothing to see", "\u200b \u202e", "(no visible text)"},
		{"longest", strings.Repeat("é", 300), strings.Repeat("é", 300)},
		{"too long", strings.Repeat("a", 300) + strings.Repeat("b", 300), strings.Repeat("a", 150) + "…" + strings.Repeat("b", 149)},
		{"invalid UTF-8", "a\xffb", "a\ufffdb"},
	}
	for _, tt := range tests {
		if got := Line(tt.in); got != tt.want {
			t.Errorf("%s: Line(%+q) = %+q, want %+q", tt.name, tt.in, got, tt.want)
		}
	}
}

func FuzzLine(f *testing.F) {
	f.Add("a\x1b[31m\u202e\u2800\xff")
	f.Fuzz(func(t *testing.T, s string) {
		got := Line(s)
		if strings.ContainsFunc(got, Hidden) {
			t.Errorf("Line(%+q) = %+q, which has a hidden character", s, got)
		}
		if again := Line(got); again != got {
			t.Errorf("Line(%+q) = %+q, and then %+q", s, got, again)
		}
	})
}
