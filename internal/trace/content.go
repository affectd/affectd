package trace

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/affectd/affectd/internal/campaign"
	"github.com/affectd/affectd/internal/safeio"
)

const (
	// maxSize is the largest file that is checked. The largest one in a pack so
	// far has 12 MB. A larger file is an error, not a clean file.
	maxSize = 64 << 20
	// maxTotal is how much a search reads in all. Files with the names of traces
	// are small, so only someone who wants to keep the scan busy gets there: a
	// file full of holes can be large and take no space.
	maxTotal = 1 << 30
	// chunk is how much of a file is in memory at a time.
	chunk = 64 << 10
)

// errBudget means that a file wasn't read because of maxTotal.
var errBudget = errors.New("the files to check hold too much data together")

// content is what a search needs to know about what is in a file.
type content struct {
	sum     string          // SHA-256, in hex
	missing map[string]bool // the texts that aren't in it
}

// has reports whether the content is what t describes.
func (c *content) has(t *campaign.Trace) bool {
	return (len(t.SHA256) == 0 || slices.Contains(t.SHA256, c.sum)) &&
		!slices.ContainsFunc(t.Contains, func(text string) bool { return c.missing[text] })
}

// read reads f, which isn't a link, and looks for texts in it.
func (s *Search) read(ctx context.Context, f file, texts [][]byte) (*content, error) {
	limit := min(maxSize, s.budget)
	r, err := f.root.Open(ctx, f.path, limit)
	if errors.Is(err, safeio.ErrTooLarge) && limit < maxSize {
		return nil, fmt.Errorf("%w: %w", errBudget, err)
	}
	if err != nil {
		return nil, err
	}
	defer r.Close() //nolint:errcheck // read-only, so closing can't lose data
	c, n, err := readContent(r, texts)
	s.budget -= min(n, s.budget)
	return c, err
}

// readContent reads r to its end, and returns how many bytes that were.
func readContent(r io.Reader, texts [][]byte) (*content, int64, error) {
	missing := make(map[string]bool, len(texts))
	keep := 0 // the end of a chunk that can be the start of a text
	for _, t := range texts {
		missing[string(t)] = true
		keep = max(keep, len(t)-1)
	}
	h := sha256.New()
	buf := make([]byte, keep+chunk)
	kept, total := 0, int64(0)
	for {
		n, err := io.ReadFull(r, buf[kept:])
		total += int64(n)
		h.Write(buf[kept : kept+n])
		data := buf[:kept+n]
		for _, t := range texts {
			if missing[string(t)] && bytes.Contains(data, t) {
				delete(missing, string(t))
			}
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return &content{hex.EncodeToString(h.Sum(nil)), missing}, total, nil
		}
		if err != nil {
			return nil, total, err
		}
		kept = copy(buf, data[len(data)-keep:])
	}
}
