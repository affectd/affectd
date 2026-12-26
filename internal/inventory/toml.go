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
	// maxTOMLCost bounds the memory, in bytes, that a parsed file is estimated
	// to take. Real lockfiles take 13 to 25 times their size, so the largest
	// that maxTOMLLockSize allows still fits.
	maxTOMLCost = 96 << 20
)

var (
	errTOMLCost = errors.New("TOML is nested too deeply or takes too much memory")
	errTOMLKey  = errors.New("TOML has an ambiguous key")
	errTOMLText = errors.New("TOML has a string that looks like a package's name line")
)

// checkTOML refuses a lockfile that is nested deeper than maxTOMLDepth or that
// would take more memory than maxTOMLCost. A limit on the file's size alone
// would have to be too low for real lockfiles.
//
// It also refuses three things that no real lockfile has and that leave it
// unclear which packages are listed: a key such as "Version", which differs
// from an identifying one only in its spelling, a top-level "distribution = ",
// and a multi-line string with a line that looks like a package's name.
//
// It reads b once, telling apart only strings, comments, brackets and keys.
// Malformed files are left for the parser to reject, so what follows the first
// syntax error doesn't matter.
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
		top := path == 0
		parts := 1 + bytes.Count(name, []byte("."))
		path += len(name) + parts*tomlPartLen
		if bytes.ContainsAny(name, `"'`) {
			// Quoted names are estimated at twice their length.
			path += len(name)
		}
		cost += parts * tomlKeyCost(path)
		err = checkTOMLKey(name, top)
	}
	b = trimTOMLMark(b)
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

// trimTOMLMark returns b without a byte-order mark, which isn't part of the
// first key.
func trimTOMLMark(b []byte) []byte {
	for _, mark := range []string{"\xef\xbb\xbf", "\xff\xfe", "\xfe\xff"} {
		if rest, ok := bytes.CutPrefix(b, []byte(mark)); ok {
			return rest
		}
	}
	return b
}

// These estimate the memory that a parsed file takes, in bytes. They are fitted
// to measurements.
const (
	// tomlPartLen is added to a path's length for each of its parts.
	tomlPartLen = 25
	// tomlElementCost is for one array element.
	tomlElementCost = 60
)

// tomlKeyCost is for one key, table or array whose path has the given length.
func tomlKeyCost(path int) int { return 400 + 2*path }

// checkTOMLKey refuses a key that differs only in case from one of those that
// say what a package is. An escape can spell any letter, and no lockfile needs
// one in a key.
//
// It also refuses the key "distribution" at the top level, which top says key is
// at. In a uv.lock that is another name for the list of packages, but uv only ever
// wrote it as tables, which uvPackages takes care of.
func checkTOMLKey(key []byte, top bool) error {
	if top && string(bytes.Trim(key, " \t\r\n\"'")) == "distribution" {
		return errTOMLKey
	}
	if bytes.IndexByte(key, '\\') >= 0 {
		return errTOMLKey
	}
	notInKey := func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(`."'[]{}`, r) }
	for part := range bytes.FieldsFuncSeq(key, notInKey) {
		for _, field := range []string{"name", "version", "package", "packages", "directory"} {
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
