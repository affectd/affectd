package inventory

import (
	"bytes"
	"errors"
	"strings"
	"unicode"
)

const (
	// maxTOMLDepth bounds how deeply arrays and inline tables nest. Real
	// lockfiles need five levels.
	maxTOMLDepth = 16
	// maxTOMLCost bounds the memory, in bytes, that parsing a file is
	// estimated to take. Real lockfiles cost 13 to 25 times their size;
	// crafted ones can cost 250 times theirs or, with long table headers,
	// thousands of times.
	maxTOMLCost = 96 << 20
)

var (
	errTOMLCost = errors.New("TOML is too deeply nested or too costly to parse")
	errTOMLKey  = errors.New("TOML has a key that parsers read differently")
	errTOMLText = errors.New("TOML has a string that SCALIBR would parse as TOML")
)

// checkTOML refuses a file that SCALIBR's TOML parser can't be trusted with.
// The parser recurses into each nested array and inline table, and Go can't
// recover from running out of stack: 4 MiB of "[" ends the process. It also
// keeps the full path of every key, so its memory grows with the square of
// the file's size: 64 KiB holding one long table header and many short keys
// takes 280 MB. No size limit that real lockfiles fit in prevents either.
//
// It also refuses two things that no real lockfile has. The parser takes
// "Version" for "version", and picks one at random when a package has both,
// so a crafted file could hide the version that gets installed. And SCALIBR
// looks for each package's line by parsing every line that starts with "name"
// on its own, even inside a multi-line string, where this check doesn't look.
//
// It reads b once, telling apart only strings, comments, brackets and keys,
// and accepts malformed files for the parser to reject. It must agree with
// the parser only up to the first syntax error, where the parser stops.
func checkTOML(b []byte) error {
	var (
		cost  int
		table int        // length of the current table's path
		path  int        // length of the path of the current table, inline table or key
		outer = []int{0} // for each open bracket, the path outside it, after one for the top level
		start int        // where the next key starts
		value bool       // whether the current top-level statement has reached its value
		err   error      // why the key or string just read is refused
	)
	// enter adds a key or table name to path.
	enter := func(name []byte) {
		parts := 1 + bytes.Count(name, []byte("."))
		path += len(name) + parts*tomlPartLen
		if bytes.ContainsAny(name, `"'`) {
			// The parser also keeps a copy with the quotes escaped.
			path += len(name)
		}
		cost += parts * tomlKeyCost(path)
		err = checkTOMLKey(name)
	}
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '"', '\'':
			end := tomlStringEnd(b, i)
			err = checkTOMLString(b[i:end])
			i = end
		case '#':
			i = lineEnd(b, i) - 1
		case '\n':
			start = i + 1
			if len(outer) == 1 {
				path, value = table, false
			}
		case ',':
			start = i + 1
			cost += tomlElementCost
			path = outer[len(outer)-1]
		case '=':
			enter(b[start:i])
			value = true
		case '[', '{':
			if len(outer) == 1 && !value {
				// A table header, which can't span lines.
				end := lineEnd(b, i)
				path = 0
				enter(b[i:end])
				table = path
				i = end - 1
				break
			}
			outer = append(outer, path)
			start = i + 1
			cost += tomlKeyCost(path)
		case ']', '}':
			if len(outer) > 1 {
				path = outer[len(outer)-1]
				outer = outer[:len(outer)-1]
			}
		}
		if cost > maxTOMLCost || len(outer)-1 > maxTOMLDepth {
			return errTOMLCost
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// These model the parser's memory use, fitted to measurements of files packed
// with one construct each.
const (
	// tomlPartLen is what the parser reserves for each part of a path.
	tomlPartLen = 25
	// tomlElementCost is an array element's.
	tomlElementCost = 60
)

// tomlKeyCost is what the parser keeps for one key, whose path it stores
// about twice, or for one table or array.
func tomlKeyCost(path int) int { return 400 + 2*path }

// checkTOMLKey refuses a key that the parser would take for one of those that
// identify a package, though it is spelled differently. An escape can spell
// any letter, and no lockfile needs one in a key.
func checkTOMLKey(key []byte) error {
	if bytes.IndexByte(key, '\\') >= 0 {
		return errTOMLKey
	}
	notInKey := func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(`."'[]{}`, r) }
	for part := range bytes.FieldsFuncSeq(key, notInKey) {
		for _, field := range []string{"name", "version", "package", "packages"} {
			if string(part) != field && strings.EqualFold(string(part), field) {
				return errTOMLKey
			}
		}
	}
	return nil
}

// checkTOMLString refuses a string if a line in it, other than the one it
// opens on, starts with "name".
func checkTOMLString(s []byte) error {
	for i := lineEnd(s, 0); i < len(s); i = lineEnd(s, i+1) {
		if bytes.HasPrefix(bytes.TrimSpace(s[i:lineEnd(s, i+1)]), []byte("name")) {
			return errTOMLText
		}
	}
	return nil
}

// lineEnd returns the index of the first newline at or after i, or len(b).
func lineEnd(b []byte, i int) int {
	if n := bytes.IndexByte(b[i:], '\n'); n >= 0 {
		return i + n
	}
	return len(b)
}

// tomlStringEnd returns the index of the last byte of the string that opens
// at b[i], or of b if it never closes.
func tomlStringEnd(b []byte, i int) int {
	quote := b[i : i+1]
	if triple := bytes.Repeat(quote, 3); bytes.HasPrefix(b[i:], triple) {
		quote = triple
	}
	for j := i + len(quote); j < len(b); j++ {
		switch {
		case b[j] == '\\' && quote[0] == '"':
			j++
		case bytes.HasPrefix(b[j:], quote):
			j += len(quote) - 1
			// A multi-line string can end in one or two quotes of its own.
			for len(quote) == 3 && j+1 < len(b) && b[j+1] == quote[0] {
				j++
			}
			return j
		}
	}
	return len(b) - 1
}
