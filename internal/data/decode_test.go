package data

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/data/datatest"
	"github.com/affectd/affectd/internal/safeio"
)

var update = flag.Bool("update", false, "rewrite the binary test vectors in testdata/threatdata from their readable sources")

// header returns a valid header announcing n records.
func header(n uint64) *datapb.Header {
	return &datapb.Header{FormatMajor: 1, GeneratedAt: 1_780_000_000, RecordCount: n}
}

// withRecord returns a one-record stream whose record is changed by edit.
func withRecord(t *testing.T, edit func(*datapb.Record)) []byte {
	t.Helper()
	r := datatest.Record("npm", "evil")
	edit(r)
	return datatest.Stream(t, header(1), r)
}

// decodeAll decodes file and returns copies of the records passed to each.
func decodeAll(ctx context.Context, file []byte, limit int64) (*datapb.Header, []*datapb.Record, error) {
	var recs []*datapb.Record
	h, err := decode(ctx, bytes.NewReader(file), limit, func(r *datapb.Record) error {
		recs = append(recs, proto.Clone(r).(*datapb.Record))
		return nil
	})
	return h, recs, err
}

func TestDataDecode(t *testing.T) {
	valid := datatest.Stream(t, header(2), datatest.Record("npm", "a"), datatest.Record("PyPI", "b"))
	h, recs, err := decodeAll(t.Context(), datatest.Compress(t, valid), maxDecompressed)
	if err != nil {
		t.Fatalf("Decode(valid) error = %v", err)
	}
	if h.GetGeneratedAt() != 1_780_000_000 || h.GetRecordCount() != 2 {
		t.Errorf("header = %v, want generated_at 1780000000 and 2 records", h)
	}
	if len(recs) != 2 || recs[0].GetName() != "a" || recs[1].GetName() != "b" {
		t.Errorf("records = %v, want a and b in order", recs)
	}

	// A later minor version may shape a new kind differently, so a record of
	// an unknown kind isn't checked against what matching needs.
	t.Run("unknown and unspecified kinds are skipped", func(t *testing.T) {
		unknown := datatest.Record("npm", "future")
		unknown.Kind = 99
		unknown.Ecosystem = ""
		unknown.Affected[0].Ranges[0].Type = 7
		unspecified := datatest.Record("npm", "unset")
		unspecified.Kind = datapb.Kind_KIND_UNSPECIFIED
		file := datatest.Encode(t, header(3), unknown, datatest.Record("npm", "known"), unspecified)
		_, recs, err := decodeAll(t.Context(), file, maxDecompressed)
		if err != nil || len(recs) != 1 || recs[0].GetName() != "known" {
			t.Errorf("Decode = %v, %v; want only the known record", recs, err)
		}
	})

	// A caller may size its index by record_count, so a file that lies about
	// it never passes the callback more records than that.
	t.Run("records past record_count never reach the callback", func(t *testing.T) {
		file := datatest.Encode(t, header(1), datatest.Record("npm", "a"), datatest.Record("npm", "b"))
		if _, recs, err := decodeAll(t.Context(), file, maxDecompressed); !errors.Is(err, ErrInvalid) || len(recs) != 1 {
			t.Errorf("Decode = %d records, %v; want 1 record and ErrInvalid", len(recs), err)
		}
	})

	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, _, err := decodeAll(ctx, datatest.Compress(t, valid), maxDecompressed); !errors.Is(err, context.Canceled) {
			t.Errorf("Decode with a cancelled context error = %v, want context.Canceled", err)
		}
	})

	t.Run("a failing callback stops the decode", func(t *testing.T) {
		stop := errors.New("stop")
		_, err := Decode(t.Context(), bytes.NewReader(datatest.Compress(t, valid)), func(*datapb.Record) error { return stop })
		if !errors.Is(err, stop) {
			t.Errorf("Decode error = %v, want the callback's error", err)
		}
	})
}

// A read that fails says nothing about the file, wherever it happens. Taking it
// for damage would let an update replace the file without comparing the ages.
func TestDataReadFails(t *testing.T) {
	errDisk := errors.New("disk error")
	file := datatest.Compress(t, datatest.Stream(t, header(2), datatest.Record("npm", "a"), datatest.Record("PyPI", "b")))
	// Skipping a frame that isn't data is where zstd hides the error.
	skipped := append([]byte{0x50, 0x2a, 0x4d, 0x18, 4, 0, 0, 0, 1, 2, 3, 4}, file...)
	for name, file := range map[string][]byte{"data": file, "a skipped frame first": skipped} {
		if _, _, err := decodeAll(t.Context(), file, maxDecompressed); err != nil {
			t.Fatalf("%s: Decode error = %v", name, err)
		}
		for n := range file {
			r := io.MultiReader(bytes.NewReader(file[:n]), iotest.ErrReader(errDisk))
			h, err := Decode(t.Context(), r, func(*datapb.Record) error { return nil })
			if h != nil || !errors.Is(err, errDisk) || errors.Is(err, ErrInvalid) {
				t.Errorf("%s, failing after %d bytes: %v, %v; want only the read error", name, n, h, err)
			}
		}
	}
}

// A file that grows over its size limit while it is read is damaged.
func TestDataGrowsOverLimit(t *testing.T) {
	file := datatest.Compress(t, datatest.Stream(t, header(1), datatest.Record("npm", "a")))
	for n := range file {
		r := io.MultiReader(bytes.NewReader(file[:n]), iotest.ErrReader(safeio.ErrTooLarge))
		if _, err := Decode(t.Context(), r, func(*datapb.Record) error { return nil }); !errors.Is(err, ErrInvalid) {
			t.Errorf("too large after %d bytes: %v, want ErrInvalid", n, err)
		}
	}
}

// Every way a file can break the format or a limit is refused as ErrInvalid.
func TestDataDecodeInvalid(t *testing.T) {
	over := func(n int) string { return strings.Repeat("x", n) }
	tests := []struct {
		name string
		raw  []byte // decompressed stream, compressed before decoding
		file []byte // used as is when raw is nil
	}{
		{name: "empty file", file: []byte{}},
		{name: "not zstd", file: []byte("not a zstd stream at all")},
		{name: "truncated zstd", file: datatest.Encode(t, header(2), datatest.Record("npm", "a"), datatest.Record("npm", "b"))[:20]},
		{name: "window over 8 MiB", file: hugeWindowFrame(datatest.Stream(t, header(0)))},
		{name: "empty stream", raw: []byte{}},
		{name: "record first", raw: datatest.Stream(t, datatest.Record("npm", "a"))},
		{name: "format_major 2", raw: datatest.Stream(t, &datapb.Header{FormatMajor: 2})},
		{name: "format_major 0", raw: datatest.Stream(t, &datapb.Header{RecordCount: 0})},
		// 6,000 versions of 10 bytes are within every other limit.
		{name: "message over 64 KiB", raw: withRecord(t, func(r *datapb.Record) {
			r.Affected[0].Versions = slices.Repeat([]string{over(10)}, 6000)
		})},
		{name: "not protobuf", raw: append(datatest.Stream(t, header(1)), 3, 0xff, 0xff, 0xff)},
		{name: "invalid UTF-8", raw: append(datatest.Stream(t, header(1)), invalidUTF8Record()...)},
		{name: "truncated message", raw: datatest.Stream(t, header(1), datatest.Record("npm", "a"))[:30]},
		{name: "fewer records than record_count", raw: datatest.Stream(t, header(2), datatest.Record("npm", "a"))},
		{name: "more records than record_count", raw: datatest.Stream(t, header(1), datatest.Record("npm", "a"), datatest.Record("npm", "b"))},
		{name: "bytes after the last record", raw: append(datatest.Stream(t, header(1), datatest.Record("npm", "a")), 0x05)},
		{name: "no id", raw: withRecord(t, func(r *datapb.Record) { r.Id = "" })},
		{name: "no ecosystem", raw: withRecord(t, func(r *datapb.Record) { r.Ecosystem = "" })},
		{name: "no name", raw: withRecord(t, func(r *datapb.Record) { r.Name = "" })},
		{name: "unspecified range type", raw: withRecord(t, func(r *datapb.Record) { r.Affected[0].Ranges[0].Type = datapb.RangeType_RANGE_TYPE_UNSPECIFIED })},
		{name: "unknown range type", raw: withRecord(t, func(r *datapb.Record) { r.Affected[0].Ranges[0].Type = 7 })},
		{name: "event with no value", raw: withRecord(t, func(r *datapb.Record) {
			r.Affected[0].Ranges[0].Events = append(r.Affected[0].Ranges[0].Events, &datapb.Event{})
		})},
		{name: "event with an empty version", raw: withRecord(t, func(r *datapb.Record) {
			r.Affected[0].Ranges[0].Events = []*datapb.Event{{Event: &datapb.Event_Fixed{Fixed: ""}}}
		})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := tt.file
			if tt.raw != nil {
				file = datatest.Compress(t, tt.raw)
			}
			if _, _, err := decodeAll(t.Context(), file, maxDecompressed); !errors.Is(err, ErrInvalid) {
				t.Errorf("Decode error = %v, want ErrInvalid", err)
			}
		})
	}
}

// Each string and list limit accepts its maximum and refuses one more.
func TestDataDecodeLimits(t *testing.T) {
	str := func(n int) string { return strings.Repeat("x", n) }
	tests := []struct {
		name  string
		limit int
		set   func(r *datapb.Record, h *datapb.Header, n int)
	}{
		{"id length", maxIDLen, func(r *datapb.Record, _ *datapb.Header, n int) { r.Id = str(n) }},
		{"alias length", maxIDLen, func(r *datapb.Record, _ *datapb.Header, n int) { r.Aliases = []string{str(n)} }},
		{"ecosystem length", maxEcosystemLen, func(r *datapb.Record, _ *datapb.Header, n int) { r.Ecosystem = str(n) }},
		{"name length", maxNameLen, func(r *datapb.Record, _ *datapb.Header, n int) { r.Name = str(n) }},
		{"summary length", maxSummaryLen, func(r *datapb.Record, _ *datapb.Header, n int) { r.Summary = str(n) }},
		{"affected source length", maxSourceLen, func(r *datapb.Record, _ *datapb.Header, n int) { r.Affected[0].Source = str(n) }},
		{"exploitation source length", maxSourceLen, func(r *datapb.Record, _ *datapb.Header, n int) {
			r.Exploited = []*datapb.Exploitation{{Source: str(n)}}
		}},
		{"header source length", maxSourceLen, func(_ *datapb.Record, h *datapb.Header, n int) {
			h.Sources = []*datapb.Source{{Name: str(n)}}
		}},
		{"version length", maxVersionLen, func(r *datapb.Record, _ *datapb.Header, n int) { r.Affected[0].Versions = []string{str(n)} }},
		{"event version length", maxVersionLen, func(r *datapb.Record, _ *datapb.Header, n int) {
			r.Affected[0].Ranges[0].Events = []*datapb.Event{{Event: &datapb.Event_Fixed{Fixed: str(n)}}}
		}},
		{"aliases", maxAliases, func(r *datapb.Record, _ *datapb.Header, n int) { r.Aliases = slices.Repeat([]string{"CVE-1"}, n) }},
		{"affected entries", maxAffected, func(r *datapb.Record, _ *datapb.Header, n int) {
			r.Affected = make([]*datapb.Affected, n)
			for i := range r.Affected {
				r.Affected[i] = &datapb.Affected{Source: "osv"}
			}
		}},
		{"exploited entries", maxExploited, func(r *datapb.Record, _ *datapb.Header, n int) {
			r.Exploited = make([]*datapb.Exploitation, n)
			for i := range r.Exploited {
				r.Exploited[i] = &datapb.Exploitation{Source: "kev"}
			}
		}},
		{"ranges", maxRanges, func(r *datapb.Record, _ *datapb.Header, n int) {
			rng := r.Affected[0].Ranges[0]
			r.Affected[0].Ranges = make([]*datapb.Range, n)
			for i := range r.Affected[0].Ranges {
				r.Affected[0].Ranges[i] = rng
			}
		}},
		{"events per range", maxEvents, func(r *datapb.Record, _ *datapb.Header, n int) {
			ev := r.Affected[0].Ranges[0].Events[0]
			r.Affected[0].Ranges[0].Events = make([]*datapb.Event, n)
			for i := range r.Affected[0].Ranges[0].Events {
				r.Affected[0].Ranges[0].Events[i] = ev
			}
		}},
		{"versions", maxVersions, func(r *datapb.Record, _ *datapb.Header, n int) {
			r.Affected[0].Versions = slices.Repeat([]string{"1"}, n)
		}},
		{"header sources", maxSources, func(_ *datapb.Record, h *datapb.Header, n int) {
			h.Sources = make([]*datapb.Source, n)
			for i := range h.Sources {
				h.Sources[i] = &datapb.Source{Name: "osv"}
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if recs, err := decodeEdited(t, tt.set, tt.limit); err != nil || len(recs) != 1 {
				t.Errorf("at the limit (%d): Decode = %d records, %v; want the record", tt.limit, len(recs), err)
			}
			if _, err := decodeEdited(t, tt.set, tt.limit+1); !errors.Is(err, ErrInvalid) {
				t.Errorf("over the limit (%d): Decode error = %v, want ErrInvalid", tt.limit+1, err)
			}
		})
	}
}

// decodeEdited decodes a one-record file whose record and header set has
// changed with n.
func decodeEdited(t *testing.T, set func(*datapb.Record, *datapb.Header, int), n int) ([]*datapb.Record, error) {
	t.Helper()
	r, h := datatest.Record("npm", "evil"), header(1)
	set(r, h, n)
	_, recs, err := decodeAll(t.Context(), datatest.Encode(t, h, r), maxDecompressed)
	return recs, err
}

// A file that decompresses past the limit is refused, so a small download
// can't expand into gigabytes. The limit is lowered so the test stays small.
func TestDataDecodeBomb(t *testing.T) {
	recs := make([]*datapb.Record, 100)
	for i := range recs {
		recs[i] = datatest.Record("npm", "same-name-compresses-well")
	}
	msgs := []proto.Message{header(uint64(len(recs)))}
	for _, r := range recs {
		msgs = append(msgs, r)
	}
	raw := datatest.Stream(t, msgs...)
	file := datatest.Compress(t, raw)
	if _, _, err := decodeAll(t.Context(), file, int64(len(raw))); err != nil {
		t.Fatalf("Decode with the limit at the stream's size error = %v, want nil", err)
	}
	if _, _, err := decodeAll(t.Context(), file, int64(len(raw))-1); !errors.Is(err, ErrInvalid) {
		t.Errorf("Decode with the limit one byte short error = %v, want ErrInvalid", err)
	}
}

// hugeWindowFrame is a valid zstd frame holding raw in one uncompressed
// block, whose header asks for a 16 MiB window.
func hugeWindowFrame(raw []byte) []byte {
	block := 1 | len(raw)<<3 // last block, raw, len(raw) bytes
	frame := []byte{
		0x28, 0xb5, 0x2f, 0xfd, // magic number
		0x00,    // frame header: no single segment, checksum, dictionary or size
		14 << 3, // window descriptor: 2^(10+14) bytes = 16 MiB
		byte(block), byte(block >> 8), byte(block >> 16),
	}
	return append(frame, raw...)
}

// invalidUTF8Record is a length-delimited record whose name is not UTF-8.
func invalidUTF8Record() []byte {
	var msg []byte
	msg = protowire.AppendTag(msg, 1, protowire.BytesType)
	msg = protowire.AppendString(msg, "MAL-1")
	msg = protowire.AppendTag(msg, 4, protowire.BytesType)
	msg = protowire.AppendString(msg, "npm")
	msg = protowire.AppendTag(msg, 5, protowire.BytesType)
	msg = protowire.AppendBytes(msg, []byte{0xff, 0xfe})
	return protowire.AppendBytes(nil, msg)
}

// The committed vector of every format version keeps decoding to exactly its
// readable source, so a release never stops reading files it supports.
func TestDataVectors(t *testing.T) {
	sources, err := filepath.Glob(filepath.Join("..", "..", "testdata", "threatdata", "v*.json"))
	if err != nil || len(sources) == 0 {
		t.Fatalf("no test vectors found: %v", err)
	}
	for _, src := range sources {
		t.Run(filepath.Base(src), func(t *testing.T) {
			want := datatest.ReadVector(t, src)
			bin := filepath.Join(filepath.Dir(src), "affectd-data-"+strings.TrimSuffix(filepath.Base(src), ".json")+".pb.zst")
			if *update {
				if err := os.WriteFile(bin, datatest.Compress(t, datatest.Stream(t, want...)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			file, err := os.ReadFile(bin)
			if err != nil {
				t.Fatal(err)
			}
			h, recs, err := decodeAll(t.Context(), file, maxDecompressed)
			if err != nil {
				t.Fatalf("Decode(%s) error = %v", filepath.Base(bin), err)
			}
			checkDecoded(t, h, recs, want)
		})
	}
}

// checkDecoded checks that h and recs are exactly the header and the records
// of known kinds in want, in order.
func checkDecoded(t *testing.T, h *datapb.Header, recs []*datapb.Record, want []proto.Message) {
	t.Helper()
	if !proto.Equal(h, want[0]) {
		t.Errorf("header = %v, want %v", h, want[0])
	}
	var known []proto.Message
	for _, m := range want[1:] {
		if k := m.(*datapb.Record).GetKind(); k == datapb.Kind_KIND_MALICIOUS || k == datapb.Kind_KIND_EXPLOITED_VULNERABILITY {
			known = append(known, m)
		}
	}
	if len(recs) != len(known) {
		t.Fatalf("decoded %d records, want the %d of known kinds", len(recs), len(known))
	}
	for i := range recs {
		if !proto.Equal(recs[i], known[i]) {
			t.Errorf("record %d = %v, want %v", i, recs[i], known[i])
		}
	}
}

func TestDataStale(t *testing.T) {
	generated := time.Unix(1_780_000_000, 0)
	h := &datapb.Header{GeneratedAt: generated.Unix()}
	tests := []struct {
		name string
		now  time.Time
		want bool
	}{
		{"fresh", generated.Add(time.Hour), false},
		{"exactly 48 hours", generated.Add(StaleAfter), false},
		{"just over 48 hours", generated.Add(StaleAfter + time.Second), true},
		{"device clock behind", generated.Add(-24 * time.Hour), false},
	}
	for _, tt := range tests {
		if got := Stale(h, tt.now); got != tt.want {
			t.Errorf("%s: Stale = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestDataReadHeader(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadHeader(t.Context(), dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadHeader with nothing installed error = %v, want fs.ErrNotExist", err)
	}
	f := datatest.File(t, 1_780_000_000, datatest.Record("npm", "a"))
	if err := os.WriteFile(filepath.Join(dir, FileName), f, 0o600); err != nil {
		t.Fatal(err)
	}
	if h, err := ReadHeader(t.Context(), dir); err != nil || h.GetGeneratedAt() != 1_780_000_000 || h.GetRecordCount() != 1 {
		t.Errorf("ReadHeader = %v, %v; want generated_at 1780000000 and 1 record", h, err)
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadHeader(t.Context(), dir); !errors.Is(err, ErrInvalid) {
		t.Errorf("ReadHeader of a damaged file error = %v, want ErrInvalid", err)
	}
}

func TestReadWanted(t *testing.T) {
	recs := []*datapb.Record{datatest.Record("npm", "a"), datatest.Record("PyPI", "a"), datatest.Record("npm", "b"), datatest.Record("npm", "a")}
	recs[3].Id = "MAL-second"
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	write := func(file []byte) {
		t.Helper()
		if err := os.WriteFile(path, file, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(ecosystem, name string) (*datapb.Header, []string, error) {
		var ids []string
		h, err := ReadWanted(t.Context(), dir, func(e, n []byte) bool {
			return string(e) == ecosystem && string(n) == name
		}, func(r *datapb.Record) error {
			ids = append(ids, r.GetEcosystem()+" "+r.GetName()+" "+r.GetId())
			return nil
		})
		return h, ids, err
	}

	if _, _, err := read("npm", "a"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("without a file: %v, want fs.ErrNotExist", err)
	}
	file := datatest.Encode(t, header(4), recs...)
	write(file)
	h, ids, err := read("npm", "a")
	if want := []string{"npm a " + recs[0].GetId(), "npm a MAL-second"}; err != nil || h.GetRecordCount() != 4 || !slices.Equal(ids, want) {
		t.Errorf("npm a = %v, %q, %v; want %q", h, ids, err, want)
	}
	if h, ids, err := read("npm", "none"); err != nil || h.GetRecordCount() != 4 || ids != nil {
		t.Errorf("npm none = %v, %q, %v; want no records", h, ids, err)
	}

	invalid := datatest.Record("npm", "a")
	invalid.Id = ""
	nameless := datatest.Record("npm", "")
	for name, file := range map[string][]byte{
		"cut short":                    file[:len(file)-1],
		"fewer records than counted":   datatest.Compress(t, datatest.Stream(t, header(3), recs[1], recs[2])),
		"more records than counted":    datatest.Compress(t, datatest.Stream(t, header(1), recs[1], recs[2])),
		"a wanted record is invalid":   datatest.Compress(t, datatest.Stream(t, header(1), invalid)),
		"a record without a name":      datatest.Compress(t, datatest.Stream(t, header(1), nameless)),
		"a record that isn't one":      datatest.Compress(t, append(datatest.Stream(t, header(1)), 1, 0xff)),
		"a record that is cut short":   datatest.Compress(t, append(datatest.Stream(t, header(1)), 9, 0)),
		"a record over the size limit": datatest.Compress(t, append(datatest.Stream(t, header(1)), protowire.AppendVarint(nil, maxMessage+1)...)),
	} {
		write(file)
		if _, _, err := read("npm", "a"); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

// FuzzReadWanted checks that reading only some records gives what reading all of
// them and choosing afterwards does.
func FuzzReadWanted(f *testing.F) {
	twice := protowire.AppendString(protowire.AppendTag(nil, nameField, protowire.BytesType), "a")
	f.Add(datatest.Stream(f, header(3), datatest.Record("npm", "a"), datatest.Record("npm", "b"), datatest.Record("PyPI", "a")))
	rec, err := proto.Marshal(datatest.Record("npm", "b"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(append(datatest.Stream(f, header(1)), protowire.AppendBytes(nil, append(rec, twice...))...))
	f.Fuzz(func(t *testing.T, raw []byte) {
		read := func(wanted func(ecosystem, name []byte) bool) ([]string, error) {
			var recs []string
			_, err := decodeStream(t.Context(), bytes.NewReader(raw), wanted, func(r *datapb.Record) error {
				if r.GetName() == "a" {
					b, err := proto.MarshalOptions{Deterministic: true}.Marshal(r)
					recs = append(recs, string(b))
					return err
				}
				if wanted != nil {
					t.Errorf("got a record about %q", r.GetName())
				}
				return nil
			})
			return recs, err
		}
		want, err := read(nil)
		if err != nil {
			return // ReadWanted may accept it, because it checks less
		}
		got, err := read(func(_, name []byte) bool { return string(name) == "a" })
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("got %q, %v; want %q", got, err, want)
		}
	})
}

// FuzzDataDecode feeds compressed input. A refusal must be ErrInvalid with
// printable text; whatever is accepted must be a version 1 file whose records
// have the required fields, fit the message limit and are of known kinds.
func FuzzDataDecode(f *testing.F) {
	f.Add(datatest.Encode(f, header(1), datatest.Record("npm", "a")))
	f.Add(datatest.Encode(f, header(0)))
	f.Add(hugeWindowFrame(datatest.Stream(f, header(0))))
	f.Fuzz(func(t *testing.T, file []byte) {
		checkAccepted(t, func(ctx context.Context, each func(*datapb.Record) error) (*datapb.Header, error) {
			return decode(ctx, bytes.NewReader(file), 1<<20, each)
		})
	})
}

// FuzzDataStream feeds decompressed input, so the fuzzer reaches the
// validation code instead of failing in zstd.
func FuzzDataStream(f *testing.F) {
	full := datatest.Record("PyPI", "b")
	full.Aliases = []string{"CVE-2026-1"}
	full.Exploited = []*datapb.Exploitation{{Source: "cisa-kev", ReportedAt: 1}}
	full.Affected[0].Ranges[0].Events = append(full.Affected[0].Ranges[0].Events, &datapb.Event{Event: &datapb.Event_Fixed{Fixed: "2.0.0"}})
	f.Add(datatest.Stream(f, header(2), datatest.Record("npm", "a"), full))
	f.Add(datatest.Stream(f, &datapb.Header{FormatMajor: 1, Sources: []*datapb.Source{{Name: "osv"}}}))
	f.Fuzz(func(t *testing.T, raw []byte) {
		checkAccepted(t, func(ctx context.Context, each func(*datapb.Record) error) (*datapb.Header, error) {
			return decodeStream(ctx, bytes.NewReader(raw), nil, each)
		})
	})
}

// checkAccepted runs decodeFn and, if it accepts the input, checks the
// properties every accepted file has, independently of the decoder's checks.
func checkAccepted(t *testing.T, decodeFn func(context.Context, func(*datapb.Record) error) (*datapb.Header, error)) {
	t.Helper()
	var seen uint64
	h, err := decodeFn(t.Context(), func(r *datapb.Record) error {
		seen++
		if r.GetId() == "" || r.GetName() == "" || r.GetEcosystem() == "" {
			t.Errorf("accepted a record without an id, name or ecosystem: %v", r)
		}
		if proto.Size(r) > maxMessage {
			t.Errorf("accepted a %d-byte record, over the message limit", proto.Size(r))
		}
		if k := r.GetKind(); k != datapb.Kind_KIND_MALICIOUS && k != datapb.Kind_KIND_EXPLOITED_VULNERABILITY {
			t.Errorf("passed a record of kind %v to the callback", k)
		}
		return nil
	})
	if err != nil {
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("refusal error = %v, want ErrInvalid", err)
		}
		checkPrintable(t, err)
		return
	}
	if h.GetFormatMajor() != 1 {
		t.Errorf("accepted format_major %d", h.GetFormatMajor())
	}
	if seen > h.GetRecordCount() {
		t.Errorf("passed %d records, more than record_count %d", seen, h.GetRecordCount())
	}
}

// BenchmarkDataLoad decodes a file the size of today's malicious-package
// feed: about 250,000 records.
func BenchmarkDataLoad(b *testing.B) {
	const n = 250_000
	file := datatest.Synthetic(b, n)
	b.SetBytes(int64(len(file)))
	b.ReportAllocs()
	for b.Loop() {
		count := 0
		_, err := Decode(b.Context(), bytes.NewReader(file), func(*datapb.Record) error {
			count++
			return nil
		})
		if err != nil || count != n {
			b.Fatalf("Decode = %d records, %v; want %d", count, err, n)
		}
	}
}
