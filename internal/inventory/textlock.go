package inventory

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"
)

// yarn and pnpm write their lockfiles in one regular form but read much more:
// yarn 2 and later and pnpm read any YAML. The scan reads only the form they
// write, line by line, which takes time in proportion to the file's size. Every
// entry that the package manager can see starts on a line that is either in that
// form or reported with ErrIncomplete.

// maxTextLockEntries is how many entries a yarn.lock or pnpm-lock.yaml may have.
// Each keeps a package in memory, and the size limits alone would allow hundreds
// of thousands.
const maxTextLockEntries = 20000

// readLines calls read for each line of r, without its line break, until read
// returns an error. It refuses line breaks other than "\n" and "\r\n". Package
// managers don't write them, but some end a line there, and would see lines that
// read isn't given.
func readLines(r io.Reader, read func(line string) error) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if bytes.Count(b, []byte("\r")) != bytes.Count(b, []byte("\r\n")) ||
		bytes.Contains(b, []byte("\u0085")) || bytes.Contains(b, []byte("\u2028")) || bytes.Contains(b, []byte("\u2029")) {
		return errLockfileForm
	}
	for line := range bytes.Lines(b) {
		if err := read(string(bytes.TrimRight(line, "\r\n"))); err != nil {
			return err
		}
	}
	return nil
}

// quotedText returns the text of the double-quoted string that s starts with, and
// the rest of s.
func quotedText(s string) (text, rest string, ok bool) {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++ // the next byte is escaped, so it can't end the string
		case '"':
			err := json.Unmarshal([]byte(s[:i+1]), &text)
			return text, s[i+1:], err == nil
		}
	}
	return "", "", false
}

// plainValue matches the names and versions that yarn and pnpm write without
// quotes.
var plainValue = regexp.MustCompile(`^[\w.+-]+$`)

// splitSpec splits "name@range". The name can be scoped, and the range missing.
func splitSpec(spec string) (name, wanted string) {
	unscoped := strings.TrimPrefix(spec, "@")
	name, wanted, _ = strings.Cut(unscoped, "@")
	return spec[:len(spec)-len(unscoped)] + name, wanted
}
