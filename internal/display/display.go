// Package display makes attacker-written text safe to show. Names, paths and
// report IDs come from scanned files and from the threat data, so they can hold
// characters that control a terminal or that can't be seen.
package display

import (
	"strings"
	"unicode"
)

// Hidden reports whether r can't be seen, or does something else than show: control
// characters, such as those that start a terminal command, characters that change
// the direction of text, and blanks other than the space.
func Hidden(r rune) bool {
	// unicode.IsPrint takes these for visible, but they show nothing.
	const blankBraille = '\u2800'
	return !unicode.IsPrint(r) || r == blankBraille ||
		unicode.In(r, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

// maxLength is how many characters of a text are shown. Few real paths are longer.
const maxLength = 300

// Line returns s for showing on one line of a terminal: without its [Hidden]
// characters, with one space for several, which could move what follows them to a
// line that seems to be affectd's own, and without the middle if it is very long.
// If nothing is left, it says so. Every byte that isn't UTF-8 becomes U+FFFD.
//
// Two texts that differ can be the same afterwards, so only show the result, and
// never compare it. Accents and right-to-left letters stay, because real names have
// them, though many of them can still make a line hard to read.
func Line(s string) string {
	if s == "" {
		return ""
	}
	visible := strings.Map(func(r rune) rune {
		if Hidden(r) {
			return -1
		}
		return r
	}, s)
	line := strings.Join(strings.Fields(visible), " ")
	if line == "" {
		return "(no visible text)"
	}
	if runes := []rune(line); len(runes) > maxLength {
		const half = maxLength / 2
		return string(runes[:half]) + "…" + string(runes[len(runes)-half+1:])
	}
	return line
}
