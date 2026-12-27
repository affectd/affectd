package trace

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"slices"
)

const (
	// maxSize is the largest file that is checked. The largest one in a pack so
	// far has 12 MB. A larger file is an error, not a clean file.
	maxSize = 64 << 20
	// chunk is how much of a file is in memory at a time.
	chunk = 64 << 10
)

// check returns the rules that f is a trace of. Rules that say nothing about the
// content need no more than the name, so they are returned with an error too.
func check(ctx context.Context, f file, rules []*rule) ([]*rule, error) {
	var matched, open []*rule
	var texts [][]byte
	for _, r := range rules {
		if len(r.trace.SHA256) == 0 && len(r.trace.Contains) == 0 {
			matched = append(matched, r)
			continue
		}
		open = append(open, r)
		for _, t := range r.trace.Contains {
			texts = append(texts, []byte(t))
		}
	}
	if len(open) == 0 {
		return matched, nil
	}
	target, err := resolve(f)
	if err != nil {
		return matched, err
	}
	c, err := f.root.Open(ctx, target, maxSize)
	if err != nil {
		return matched, err
	}
	defer c.Close() //nolint:errcheck // read-only, so closing can't lose data
	sum, missing, err := read(c, texts)
	if err != nil {
		return matched, err
	}
	for _, r := range open {
		if (len(r.trace.SHA256) == 0 || slices.Contains(r.trace.SHA256, sum)) &&
			!slices.ContainsFunc(r.trace.Contains, func(t string) bool { return missing[t] }) {
			matched = append(matched, r)
		}
	}
	return matched, nil
}

// read returns the SHA-256 of what r holds, and those of texts that aren't in it.
func read(r io.Reader, texts [][]byte) (sum string, missing map[string]bool, err error) {
	missing = make(map[string]bool, len(texts))
	keep := 0 // the end of a chunk that can be the start of a text
	for _, t := range texts {
		missing[string(t)] = true
		keep = max(keep, len(t)-1)
	}
	h := sha256.New()
	buf := make([]byte, keep+chunk)
	kept := 0
	for {
		n, err := io.ReadFull(r, buf[kept:])
		h.Write(buf[kept : kept+n])
		data := buf[:kept+n]
		for _, t := range texts {
			if missing[string(t)] && bytes.Contains(data, t) {
				delete(missing, string(t))
			}
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return hex.EncodeToString(h.Sum(nil)), missing, nil
		}
		if err != nil {
			return "", nil, err
		}
		kept = copy(buf, data[len(data)-keep:])
	}
}
