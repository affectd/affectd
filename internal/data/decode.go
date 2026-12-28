package data

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/safeio"
)

// Decode reads a threat-data file from r: a zstd stream holding a Header and
// then the Records. It checks the header and every record against the limits
// in decision 0015, and calls each for every record of a known kind; records
// of kinds this release doesn't know are checked and skipped. The record
// passed to each is reused for the next one, so each must copy anything it
// keeps. Decode returns the header once the whole file has been checked, and
// stops at the first error from each.
func Decode(ctx context.Context, r io.Reader, each func(*datapb.Record) error) (*datapb.Header, error) {
	return decode(ctx, r, maxDecompressed, each)
}

// ReadWanted is [Read] for the records of the packages that wanted reports true
// for, which is several times faster than reading them all. wanted gets the
// ecosystem and the name as the record has them, and must not keep either.
//
// The other records are counted but not checked: every file is checked as a whole
// before it is installed. Damage to the compressed file is still an error.
func ReadWanted(ctx context.Context, dir string, wanted func(ecosystem, name []byte) bool, each func(*datapb.Record) error) (*datapb.Header, error) {
	return readFile(ctx, dir, func(r io.Reader) (*datapb.Header, error) {
		return decodeWanted(ctx, r, maxDecompressed, wanted, each)
	})
}

// Read is [Decode] for the data file in dir. Its error wraps fs.ErrNotExist if
// there is none, and [ErrInvalid] if the file is damaged, but not if reading it
// fails.
func Read(ctx context.Context, dir string, each func(*datapb.Record) error) (*datapb.Header, error) {
	return readFile(ctx, dir, func(r io.Reader) (*datapb.Header, error) { return Decode(ctx, r, each) })
}

// ReadHeader is [Read] for the header alone.
func ReadHeader(ctx context.Context, dir string) (*datapb.Header, error) {
	return readFile(ctx, dir, func(r io.Reader) (*datapb.Header, error) {
		return decompress(r, func(r io.Reader) (*datapb.Header, error) {
			// Only one message of at most 64 KiB is read, so the decompressed
			// size needs no cap here.
			return readHeader(bufio.NewReaderSize(r, maxMessage))
		})
	})
}

// readFile opens the data file in dir for read.
func readFile(ctx context.Context, dir string, read func(io.Reader) (*datapb.Header, error)) (*datapb.Header, error) {
	root, err := safeio.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close() //nolint:errcheck // read-only, so closing can't lose data
	f, err := root.Open(ctx, FileName, maxDownload)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only, so closing can't lose data
	return read(f)
}

// decode is Decode with the decompressed-size limit as a parameter, so tests
// can lower it.
func decode(ctx context.Context, r io.Reader, limit int64, each func(*datapb.Record) error) (*datapb.Header, error) {
	return decodeWanted(ctx, r, limit, nil, each)
}

// decodeWanted is decode for the records that wanted reports true for, as in
// [ReadWanted], or for all if it is nil.
func decodeWanted(ctx context.Context, r io.Reader, limit int64, wanted func(ecosystem, name []byte) bool, each func(*datapb.Record) error) (*datapb.Header, error) {
	return decompress(r, func(r io.Reader) (*datapb.Header, error) {
		return decodeStream(ctx, &cappedReader{r: r, left: limit}, wanted, each)
	})
}

// decompress calls read with the decompressed stream of r. The decoder runs in
// the calling goroutine and refuses frames that ask for a window over 8 MiB. The
// 1 GiB limit on the decompressed stream is cappedReader's job.
//
// If r fails, the file can't be called damaged, so that error is returned
// instead of ErrInvalid. It comes from r itself, because the decoder reports
// some failed reads as the end of the file.
func decompress(r io.Reader, read func(io.Reader) (*datapb.Header, error)) (*datapb.Header, error) {
	src := &sourceReader{r: r}
	dec, err := zstd.NewReader(src, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(maxWindow))
	if err != nil {
		return nil, invalid("start decompressing", err)
	}
	defer dec.Close()
	h, err := read(dec)
	if src.err != nil && errors.Is(err, ErrInvalid) {
		return nil, fmt.Errorf("read threat data: %w", src.err)
	}
	return h, err
}

// sourceReader keeps the error of a failed read. The end of the file isn't one,
// and neither is its size limit, which only a damaged file exceeds.
type sourceReader struct {
	r   io.Reader
	err error
}

func (s *sourceReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, safeio.ErrTooLarge) {
		s.err = err
	}
	return n, err
}

// decodeStream checks a decompressed stream and passes the wanted records to each.
func decodeStream(ctx context.Context, r io.Reader, wanted func(ecosystem, name []byte) bool, each func(*datapb.Record) error) (*datapb.Header, error) {
	br := bufio.NewReaderSize(r, maxMessage)
	h, err := readHeader(br)
	if err != nil {
		return nil, err
	}
	var rec datapb.Record // unmarshalling resets it
	var n uint64
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		msg, err := readMessage(br)
		if errors.Is(err, io.EOF) {
			break
		}
		n++
		if err != nil {
			return nil, invalid(fmt.Sprintf("record %d", n), err)
		}
		if n > h.GetRecordCount() {
			return nil, fmt.Errorf("%w: more records than the header's %d", ErrInvalid, h.GetRecordCount())
		}
		ok, err := decodeRecord(msg, wanted, &rec)
		if err != nil {
			return nil, invalid(fmt.Sprintf("record %d", n), err)
		}
		if !ok {
			continue
		}
		if err := each(&rec); err != nil {
			return nil, err
		}
	}
	if n != h.GetRecordCount() {
		return nil, fmt.Errorf("%w: %d records, but the header says %d", ErrInvalid, n, h.GetRecordCount())
	}
	return h, nil
}

// decodeRecord decodes msg into rec and checks it. ok is false if the record is to
// be skipped.
func decodeRecord(msg []byte, wanted func(ecosystem, name []byte) bool, rec *datapb.Record) (ok bool, err error) {
	if wanted != nil {
		// A record without a package is either of a kind this release doesn't know
		// or invalid, which the code below tells.
		if ecosystem, name, ok := recordPackage(msg); ok && !wanted(ecosystem, name) {
			return false, nil
		}
	}
	if err := unmarshalOptions.Unmarshal(msg, rec); err != nil {
		return false, err
	}
	// A record of a kind this release doesn't know is skipped before it is
	// checked, so a later minor version can shape new kinds differently.
	// The message-size limit has already bounded it.
	if !knownKind(rec.GetKind()) {
		return false, nil
	}
	return true, checkRecord(rec)
}

// unmarshalOptions drop fields that a later minor version adds.
var unmarshalOptions = proto.UnmarshalOptions{DiscardUnknown: true}

// readMessage returns the next message in the stream, and io.EOF at its end. The
// message is valid until the next read. One over 64 KiB is refused before it is
// read, and br's buffer has to be that large.
func readMessage(br *bufio.Reader) ([]byte, error) {
	size, err := binary.ReadUvarint(br)
	if err != nil {
		return nil, err
	}
	if size > maxMessage {
		return nil, fmt.Errorf("message is %d bytes, over %d", size, maxMessage)
	}
	msg, err := br.Peek(int(size))
	if errors.Is(err, io.EOF) {
		return nil, io.ErrUnexpectedEOF
	}
	if err != nil {
		return nil, err
	}
	_, err = br.Discard(len(msg)) // it leaves the buffer as it is
	return msg, err
}

// The numbers of the fields in a Record that name its package.
var (
	ecosystemField = recordField("ecosystem")
	nameField      = recordField("name")
)

func recordField(name protoreflect.Name) protowire.Number {
	return new(datapb.Record).ProtoReflect().Descriptor().Fields().ByName(name).Number()
}

// recordPackage returns the package that the encoded record msg is about,
// without decoding the rest. ok is false if msg doesn't have both parts of it.
func recordPackage(msg []byte) (ecosystem, name []byte, ok bool) {
	for len(msg) > 0 {
		num, typ, n := protowire.ConsumeTag(msg)
		if n < 0 {
			return nil, nil, false
		}
		msg = msg[n:]
		if n = protowire.ConsumeFieldValue(num, typ, msg); n < 0 {
			return nil, nil, false
		}
		if typ == protowire.BytesType {
			// If a field is there twice, the last counts, as for proto.Unmarshal.
			switch num {
			case ecosystemField:
				ecosystem, _ = protowire.ConsumeBytes(msg)
			case nameField:
				name, _ = protowire.ConsumeBytes(msg)
			}
		}
		msg = msg[n:]
	}
	return ecosystem, name, len(ecosystem) > 0 && len(name) > 0
}

// readHeader reads and checks the first message of a decompressed stream.
func readHeader(br *bufio.Reader) (*datapb.Header, error) {
	msg, err := readMessage(br)
	if err != nil {
		return nil, invalid("header", err)
	}
	h := new(datapb.Header)
	if err := unmarshalOptions.Unmarshal(msg, h); err != nil {
		return nil, invalid("header", err)
	}
	if h.GetFormatMajor() != 1 {
		return nil, fmt.Errorf("%w: format version %d, want 1", ErrInvalid, h.GetFormatMajor())
	}
	if len(h.GetSources()) > maxSources {
		return nil, fmt.Errorf("%w: header lists %d sources, over %d", ErrInvalid, len(h.GetSources()), maxSources)
	}
	for _, s := range h.GetSources() {
		if err := checkLen("source name", s.GetName(), maxSourceLen); err != nil {
			return nil, fmt.Errorf("%w: header: %w", ErrInvalid, err)
		}
	}
	return h, nil
}

// knownKind reports whether this release knows what a record of kind k
// means. A later minor version may add kinds.
func knownKind(k datapb.Kind) bool {
	return k == datapb.Kind_KIND_MALICIOUS || k == datapb.Kind_KIND_EXPLOITED_VULNERABILITY
}

// checkRecord checks r against decision 0015's limits. Its error never
// quotes r's attacker-written strings.
func checkRecord(r *datapb.Record) error {
	if r.GetId() == "" || r.GetEcosystem() == "" || r.GetName() == "" {
		return errors.New("missing id, ecosystem or name")
	}
	if err := errors.Join(
		checkLen("id", r.GetId(), maxIDLen),
		checkLen("ecosystem", r.GetEcosystem(), maxEcosystemLen),
		checkLen("name", r.GetName(), maxNameLen),
		checkLen("summary", r.GetSummary(), maxSummaryLen),
		checkCount("aliases", len(r.GetAliases()), maxAliases),
		checkCount("affected entries", len(r.GetAffected()), maxAffected),
		checkCount("exploited entries", len(r.GetExploited()), maxExploited),
	); err != nil {
		return err
	}
	for _, a := range r.GetAliases() {
		if err := checkLen("alias", a, maxIDLen); err != nil {
			return err
		}
	}
	for _, e := range r.GetExploited() {
		if err := checkLen("exploitation source", e.GetSource(), maxSourceLen); err != nil {
			return err
		}
	}
	for _, a := range r.GetAffected() {
		if err := checkAffected(a); err != nil {
			return err
		}
	}
	return nil
}

// checkAffected checks one source's affected versions and ranges. A range
// this release can't evaluate fails the file, because skipping it could miss
// a detection.
func checkAffected(a *datapb.Affected) error {
	if err := errors.Join(
		checkLen("affected source", a.GetSource(), maxSourceLen),
		checkCount("ranges", len(a.GetRanges()), maxRanges),
		checkCount("versions", len(a.GetVersions()), maxVersions),
	); err != nil {
		return err
	}
	for _, v := range a.GetVersions() {
		if err := checkLen("version", v, maxVersionLen); err != nil {
			return err
		}
	}
	for _, rng := range a.GetRanges() {
		if err := checkRange(rng); err != nil {
			return err
		}
	}
	return nil
}

// checkRange checks that this release can evaluate rng.
func checkRange(rng *datapb.Range) error {
	if t := rng.GetType(); t != datapb.RangeType_RANGE_TYPE_SEMVER && t != datapb.RangeType_RANGE_TYPE_ECOSYSTEM {
		return fmt.Errorf("range type %d isn't one this release evaluates", t)
	}
	if err := checkCount("events", len(rng.GetEvents()), maxEvents); err != nil {
		return err
	}
	for _, e := range rng.GetEvents() {
		if err := checkEvent(e); err != nil {
			return err
		}
	}
	return nil
}

// checkEvent checks that e holds a non-empty version within the limit.
func checkEvent(e *datapb.Event) error {
	var v string
	switch ev := e.GetEvent().(type) {
	case *datapb.Event_Introduced:
		v = ev.Introduced
	case *datapb.Event_Fixed:
		v = ev.Fixed
	case *datapb.Event_LastAffected:
		v = ev.LastAffected
	case *datapb.Event_Limit:
		v = ev.Limit
	}
	if v == "" {
		return errors.New("range event has no version")
	}
	return checkLen("event version", v, maxVersionLen)
}

// checkLen fails if s is longer than limit bytes, without quoting s.
func checkLen(field, s string, limit int) error {
	if len(s) > limit {
		return fmt.Errorf("%s is %d bytes, over %d", field, len(s), limit)
	}
	return nil
}

// checkCount fails if a list holds more than limit entries.
func checkCount(field string, n, limit int) error {
	if n > limit {
		return fmt.Errorf("%d %s, over %d", n, field, limit)
	}
	return nil
}

// invalid wraps err from decoding the file as ErrInvalid. [decompress] tells
// apart the errors that aren't the file's fault.
func invalid(what string, err error) error {
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("%w: %s: %w", ErrInvalid, what, err)
}

// errDecompressedTooLarge means a file decompresses past the limit.
var errDecompressedTooLarge = errors.New("decompresses to more than the limit")

// cappedReader fails once more than left bytes have been read, so a small
// download can't decompress into gigabytes.
type cappedReader struct {
	r    io.Reader
	left int64
}

func (c *cappedReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		return 0, errDecompressedTooLarge
	}
	return n, err
}
