package data

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/proto"

	"github.com/affectd/affectd/internal/data/datapb"
)

// Encode returns a threat-data file: a header made from generatedAt and
// sources, and then recs in the order given. It reads the file back as a device
// does, so it returns an error rather than a file that devices would refuse.
func Encode(ctx context.Context, generatedAt time.Time, sources []*datapb.Source, recs []*datapb.Record) ([]byte, error) {
	var buf bytes.Buffer
	enc, err := zstd.NewWriter(&buf, zstd.WithWindowSize(maxWindow), zstd.WithEncoderConcurrency(1),
		zstd.WithEncoderLevel(zstd.SpeedBestCompression))
	if err != nil {
		return nil, err
	}
	h := &datapb.Header{
		FormatMajor: 1,
		GeneratedAt: generatedAt.Unix(),
		RecordCount: uint64(len(recs)),
		Sources:     sources,
	}
	if _, err := protodelim.MarshalTo(enc, h); err != nil {
		return nil, fmt.Errorf("write the header: %w", err)
	}
	for i, r := range recs {
		if _, err := protodelim.MarshalTo(enc, r); err != nil {
			return nil, fmt.Errorf("write record %d: %w", i+1, err)
		}
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("compress the file: %w", err)
	}
	if buf.Len() > maxDownload {
		return nil, fmt.Errorf("%w: %d bytes, over %d", ErrInvalid, buf.Len(), maxDownload)
	}
	if _, err := Decode(ctx, bytes.NewReader(buf.Bytes()), func(*datapb.Record) error { return nil }); err != nil {
		return nil, fmt.Errorf("read the file back: %w", err)
	}
	return buf.Bytes(), nil
}

// maxChunk is how much of a record's size Fit gives to versions and ranges. The
// rest of a message leaves room for the other fields at their limits.
const maxChunk = 48 << 10

// Fit makes r pass the checks devices do, because one record that fails them
// makes a device refuse the whole file. It returns the records to publish and how
// many versions and ranges had to be dropped.
//
// Whoever publishes a malicious package chooses its versions, so no version may
// keep the others out of the file. Fit drops only the versions and ranges that no
// device could read, and splits a list that is too long for one record over
// several with the same ID. It also cuts the summary.
//
// r has at most one Affected, and its strings are valid UTF-8. The error, for a
// record that can't be published at all, doesn't quote r.
func Fit(r *datapb.Record) (recs []*datapb.Record, dropped int, err error) {
	r.Summary = cut(r.GetSummary(), maxSummaryLen)
	all := r.GetAffected()
	r.Affected = nil
	if err := checkRecord(r); err != nil {
		return nil, 0, err
	}
	if len(all) == 0 {
		return []*datapb.Record{r}, 0, nil
	}
	size := 0
	// next returns the Affected to add n more bytes to.
	next := func(n int) *datapb.Affected {
		if len(recs) > 0 {
			a := recs[len(recs)-1].Affected[0]
			if size+n <= maxChunk && len(a.Versions) < maxVersions && len(a.Ranges) < maxRanges {
				size += n
				return a
			}
		}
		size = n
		rec := proto.CloneOf(r)
		rec.Affected = []*datapb.Affected{{Source: all[0].GetSource()}}
		recs = append(recs, rec)
		return rec.Affected[0]
	}
	for _, rng := range all[0].GetRanges() {
		n := proto.Size(rng) + 4 // the range, its tag and its length
		if len(rng.GetEvents()) == 0 || n > maxChunk || checkRange(rng) != nil {
			dropped++
			continue
		}
		a := next(n)
		a.Ranges = append(a.Ranges, rng)
	}
	for _, v := range all[0].GetVersions() {
		if len(v) > maxVersionLen {
			dropped++
			continue
		}
		a := next(len(v) + 3) // the version, its tag and its length
		a.Versions = append(a.Versions, v)
	}
	if len(recs) == 0 {
		return nil, dropped, errors.New("no affected versions that devices can read")
	}
	return recs, dropped, nil
}

// Aliases returns the aliases to publish for the report with the given ID: those
// in all that are within the limits, sorted, without duplicates or the ID itself.
func Aliases(id string, all []string) []string {
	all = slices.DeleteFunc(slices.Clone(all), func(a string) bool { return a == id || len(a) > maxIDLen })
	slices.Sort(all)
	all = slices.Compact(all)
	// A copy, so that a long list isn't kept in memory.
	return slices.Clone(all[:min(len(all), maxAliases)])
}

// Join appends the Affected entries of others, which report the same
// vulnerability as r with less authority, for as long as the record still fits in
// a message. It returns how many it added.
func Join(r *datapb.Record, others []*datapb.Record) int {
	n := len(r.Affected)
	for i, o := range others {
		r.Affected = append(r.Affected, o.GetAffected()...)
		if len(r.Affected) > maxAffected || proto.Size(r) > maxMessage {
			r.Affected = r.Affected[:n]
			return i
		}
		n = len(r.Affected)
	}
	return len(others)
}

// cut returns the longest start of s that is at most limit bytes and doesn't end
// inside a character. The copy doesn't keep a long s in memory.
func cut(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	for !utf8.RuneStart(s[limit]) {
		limit--
	}
	return strings.Clone(s[:limit])
}
