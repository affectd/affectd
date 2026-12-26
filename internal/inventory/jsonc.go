package inventory

import "bytes"

const (
	// maxJSONStringSize bounds the strings that reach the parser as they are.
	// One byte takes six at most, so what a longer one stands for is over
	// maxMCPValueSize too.
	maxJSONStringSize = 6*maxMCPValueSize + 2
	// maxDeepJSONStringSize is the same for strings that are more than
	// jsonValueDepth deep, where no configuration has anything to look at. There
	// can be thousands inside one another.
	maxDeepJSONStringSize = 64
	jsonValueDepth        = 10
)

// prepareJSON changes b so that a JSON parser can read it, and without taking
// many times its size in memory. It overwrites comments with spaces, and the
// commas before a closing bracket. Plain JSON has neither outside a string. It
// also overwrites each string that is too long with leftOut and spaces. The
// parser copies some strings, and the names of all the objects that it is in when
// it finds a mistake, to buffers that grow to over 30 times the file's size.
//
// If parsers differ in where a comment ends, it is left as it is, with what
// follows. The parser stops there, as at any other mistake.
func prepareJSON(b []byte) {
	depth := 0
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
			depth--
		case '[', '{':
			comma = -1
			depth++
		case '"':
			end = jsonStringEnd(b, i)
			comma = -1
			shortenJSONString(b[i:end], depth)
		case '/':
			n := commentLen(b[i:])
			if n == 0 {
				return // no parser gets past it
			}
			end = i + n
			fillWithSpaces(b[i:end])
		default:
			comma = -1
		}
		i = end
	}
}

func fillWithSpaces(b []byte) {
	for i := range b {
		b[i] = ' '
	}
}

// shortenJSONString overwrites s, a string at this depth with its quotes, if it
// is too long. One without an end stays as it is, and the parser rejects it.
func shortenJSONString(s []byte, depth int) {
	limit := maxJSONStringSize
	if depth > jsonValueDepth {
		limit = maxDeepJSONStringSize
	}
	if len(s) <= limit || s[len(s)-1] != '"' {
		return
	}
	fillWithSpaces(s[copy(s, `"`+leftOut+`"`):])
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
// starts with none or with one whose end is unclear.
func commentLen(b []byte) int {
	switch {
	case bytes.HasPrefix(b, []byte("//")):
		line, _, _ := bytes.Cut(b, []byte("\n"))
		// Some parsers also end the comment at one of these, and others don't.
		// Text could then be a comment to one and a server to another.
		if text := bytes.TrimSuffix(line, []byte("\r")); bytes.ContainsAny(text, "\r\u2028\u2029") {
			return 0
		}
		return len(line)
	case bytes.HasPrefix(b, []byte("/*")):
		if end := bytes.Index(b[2:], []byte("*/")); end >= 0 {
			return end + 4
		}
		return len(b)
	default:
		return 0
	}
}
