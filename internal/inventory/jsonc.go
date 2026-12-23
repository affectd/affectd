package inventory

import (
	"bytes"
	"errors"
)

// errUnclearComment means that parsers differ in where a comment ends.
var errUnclearComment = errors.New("comment with a line break that isn't one everywhere")

// blankJSONExtras overwrites the comments in b with spaces, and the commas
// before a closing bracket, so that a JSON parser can read what is left. Plain
// JSON is unchanged, since neither can occur in it outside a string.
//
// github.com/tidwall/jsonc, which SCALIBR uses, does the same but accepts the
// comments that errUnclearComment is about, and so could hide a server.
func blankJSONExtras(b []byte) error {
	comma := -1 // a comma with nothing after it yet but space and comments
	for i := 0; i < len(b); {
		end := i + 1
		switch b[i] {
		case ' ', '\t', '\r', '\n':
		case ',':
			comma = i
		case ']', '}':
			if comma >= 0 {
				b[comma] = ' '
			}
			comma = -1
		case '"':
			end = jsonStringEnd(b, i)
			comma = -1
		case '/':
			n, err := commentLen(b[i:])
			if err != nil {
				return err
			}
			for j := range n {
				b[i+j] = ' '
			}
			end = i + max(n, 1) // a slash that starts no comment is left as it is
		default:
			comma = -1
		}
		i = end
	}
	return nil
}

// jsonStringEnd returns the index after the string that starts at b[i].
func jsonStringEnd(b []byte, i int) int {
	for i++; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return len(b)
}

// commentLen returns the length of the comment that b starts with, or 0 if it
// starts with none.
func commentLen(b []byte) (int, error) {
	switch {
	case bytes.HasPrefix(b, []byte("//")):
		line, _, _ := bytes.Cut(b, []byte("\n"))
		// Some parsers also end the comment at one of these, and others don't.
		// Text could then be a comment to one and a server to another.
		if text := bytes.TrimSuffix(line, []byte("\r")); bytes.ContainsAny(text, "\r\u2028\u2029") {
			return 0, errUnclearComment
		}
		return len(line), nil
	case bytes.HasPrefix(b, []byte("/*")):
		if end := bytes.Index(b[2:], []byte("*/")); end >= 0 {
			return end + 4, nil
		}
		return len(b), nil
	default:
		return 0, nil
	}
}
