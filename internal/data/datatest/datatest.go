// Package datatest builds threat-data files and signs them with a test
// Sigstore instance, so tests and benchmarks can produce valid, tampered and
// wrongly signed files without the real signing identity. Its signatures
// prove nothing, so only tests may import it, as
// TestDataTestSignerNotInProduction checks. Every helper takes the test and
// fails it on error.
package datatest

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/tlog"
	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/safeio"
)

// Stream encodes msgs as a decompressed threat-data stream: each message
// preceded by its length. Tests pass any sequence, including invalid ones.
func Stream(t testing.TB, msgs ...proto.Message) []byte {
	t.Helper()
	var buf bytes.Buffer
	for _, m := range msgs {
		if _, err := protodelim.MarshalTo(&buf, m); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

// Compress zstd-compresses raw with the window decision 0015 allows.
func Compress(t testing.TB, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc, err := zstd.NewWriter(&buf, zstd.WithWindowSize(8<<20), zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enc.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := enc.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Encode builds a complete threat-data file from h and recs.
func Encode(t testing.TB, h *datapb.Header, recs ...*datapb.Record) []byte {
	t.Helper()
	msgs := make([]proto.Message, 0, 1+len(recs))
	msgs = append(msgs, h)
	for _, r := range recs {
		msgs = append(msgs, r)
	}
	return Compress(t, Stream(t, msgs...))
}

// Record returns a valid malicious-package record for ecosystem and name.
func Record(ecosystem, name string) *datapb.Record {
	return &datapb.Record{
		Id:        "MAL-2026-" + name,
		Kind:      datapb.Kind_KIND_MALICIOUS,
		Ecosystem: ecosystem,
		Name:      name,
		Summary:   "Malicious code in " + name,
		Published: 1_780_000_000,
		Affected: []*datapb.Affected{{
			Source:   "osv",
			Versions: []string{"1.0.0"},
			Ranges: []*datapb.Range{{
				Type:   datapb.RangeType_RANGE_TYPE_SEMVER,
				Events: []*datapb.Event{{Event: &datapb.Event_Introduced{Introduced: "0"}}},
			}},
		}},
	}
}

// Malicious returns a record that says that these versions of an npm package are
// malicious, or every version if there are none.
func Malicious(id, name string, versions ...string) *datapb.Record {
	affected := &datapb.Affected{Source: "openssf", Versions: versions}
	if len(versions) == 0 {
		affected.Ranges = []*datapb.Range{{
			Type:   datapb.RangeType_RANGE_TYPE_SEMVER,
			Events: []*datapb.Event{{Event: &datapb.Event_Introduced{Introduced: "0"}}},
		}}
	}
	return &datapb.Record{Id: id, Kind: datapb.Kind_KIND_MALICIOUS, Ecosystem: "npm", Name: name, Affected: []*datapb.Affected{affected}}
}

// File builds a valid file generated at generatedAt (Unix seconds) holding
// recs, or two placeholder records if none are given.
func File(t testing.TB, generatedAt int64, recs ...*datapb.Record) []byte {
	t.Helper()
	if len(recs) == 0 {
		recs = []*datapb.Record{Record("PyPI", "requests-evil"), Record("npm", "left-pad-evil")}
	}
	h := &datapb.Header{
		FormatMajor: 1,
		GeneratedAt: generatedAt,
		RecordCount: uint64(len(recs)),
		Sources:     []*datapb.Source{{Name: "osv", RetrievedAt: generatedAt}},
	}
	return Encode(t, h, recs...)
}

// Synthetic builds a file of n malicious-package records shaped like real
// OpenSSF reports and sorted as the builder sorts them, from a fixed seed, so
// benchmarks measure the same data on every run.
func Synthetic(t testing.TB, n int) []byte {
	t.Helper()
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // reproducible benchmark data, not a secret
	ecosystems := []string{"npm", "PyPI", "crates.io", "Go"}
	recs := make([]*datapb.Record, n)
	for i := range recs {
		r := Record(ecosystems[i%len(ecosystems)], fmt.Sprintf("pkg-%016x", rng.Uint64()))
		r.Id = fmt.Sprintf("MAL-2025-%d", i)
		r.Affected[0].Versions = []string{"1.0.0", "1.0.1"}
		recs[i] = r
	}
	slices.SortFunc(recs, func(a, b *datapb.Record) int {
		return cmp.Or(strings.Compare(a.GetEcosystem(), b.GetEcosystem()),
			strings.Compare(a.GetName(), b.GetName()), strings.Compare(a.GetId(), b.GetId()))
	})
	return File(t, 1_780_000_000, recs...)
}

// ReadVector reads the readable source of a test vector in
// testdata/threatdata/: protojson lines, a Header and then Records.
func ReadVector(t testing.TB, path string) []proto.Message {
	t.Helper()
	dir, err := safeio.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close() //nolint:errcheck // read-only
	src, err := dir.ReadFile(t.Context(), filepath.Base(path), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var msgs []proto.Message
	for line := range bytes.Lines(src) {
		if line = bytes.TrimSpace(line); len(line) == 0 {
			continue
		}
		var m proto.Message = new(datapb.Record)
		if len(msgs) == 0 {
			m = new(datapb.Header)
		}
		if err := protojson.Unmarshal(line, m); err != nil {
			t.Fatalf("%s message %d: %v", filepath.Base(path), len(msgs)+1, err)
		}
		msgs = append(msgs, m)
	}
	if len(msgs) == 0 {
		t.Fatalf("%s has no header", filepath.Base(path))
	}
	return msgs
}

// Signer signs files with its own test Sigstore instance: a Fulcio CA, a
// Rekor log and a timestamp authority whose keys exist only in memory.
type Signer struct {
	vs *ca.VirtualSigstore
}

// NewSigner creates a signer with fresh keys.
func NewSigner(t testing.TB) *Signer {
	t.Helper()
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	return &Signer{vs: vs}
}

// TrustedMaterial is the trust root that accepts this signer's bundles.
func (s *Signer) TrustedMaterial() root.TrustedMaterial {
	return s.vs
}

// Bundle signs file with a certificate for identity and issuer, and returns
// the Sigstore bundle as JSON, as cosign sign-blob --bundle writes it. Its
// certificate carries no certificate-transparency timestamps, which the test
// CA can't produce. The test CA stamps the signature now and its log entry
// five minutes later.
func (s *Signer) Bundle(t testing.TB, identity, issuer string, file []byte) []byte {
	t.Helper()
	b, err := s.bundle(identity, issuer, file)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (s *Signer) bundle(identity, issuer string, file []byte) ([]byte, error) {
	entity, err := s.vs.Sign(identity, issuer, file)
	if err != nil {
		return nil, err
	}
	content, err := entity.VerificationContent()
	if err != nil {
		return nil, err
	}
	sig, err := entity.SignatureContent()
	if err != nil {
		return nil, err
	}
	stamps, err := entity.Timestamps()
	if err != nil {
		return nil, err
	}
	entries, err := entity.TlogEntries()
	if err != nil {
		return nil, err
	}
	entry, err := s.logEntry(entries[0].TransparencyLogEntry())
	if err != nil {
		return nil, err
	}
	rfc3161 := make([]*protocommon.RFC3161SignedTimestamp, len(stamps))
	for i, ts := range stamps {
		rfc3161[i] = &protocommon.RFC3161SignedTimestamp{SignedTimestamp: ts}
	}
	msg := sig.MessageSignatureContent()
	return protojson.Marshal(&protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_Certificate{
				Certificate: &protocommon.X509Certificate{RawBytes: content.Certificate().Raw},
			},
			TlogEntries:               []*protorekor.TransparencyLogEntry{entry},
			TimestampVerificationData: &protobundle.TimestampVerificationData{Rfc3161Timestamps: rfc3161},
		},
		Content: &protobundle.Bundle_MessageSignature{MessageSignature: &protocommon.MessageSignature{
			MessageDigest: &protocommon.HashOutput{Algorithm: protocommon.HashAlgorithm_SHA2_256, Digest: msg.Digest()},
			Signature:     msg.Signature(),
		}},
	})
}

// logEntry completes the log entry the test CA returns with what a real
// Rekor response carries: the entry's kind, a signed entry timestamp and an
// inclusion proof.
func (s *Signer) logEntry(e *protorekor.TransparencyLogEntry) (*protorekor.TransparencyLogEntry, error) {
	e.KindVersion = &protorekor.KindVersion{Kind: "hashedrekord", Version: "0.0.1"}
	logID, err := s.vs.RekorLogID()
	if err != nil {
		return nil, err
	}
	set, err := s.vs.RekorSignPayload(tlog.RekorPayload{
		Body:           base64.StdEncoding.EncodeToString(e.CanonicalizedBody),
		IntegratedTime: e.IntegratedTime,
		LogIndex:       e.LogIndex,
		LogID:          logID,
	})
	if err != nil {
		return nil, err
	}
	e.InclusionPromise = &protorekor.InclusionPromise{SignedEntryTimestamp: set}
	proof, err := s.vs.GetInclusionProof(e.CanonicalizedBody)
	if err != nil {
		return nil, err
	}
	rootHash, err := hex.DecodeString(*proof.RootHash)
	if err != nil {
		return nil, err
	}
	e.InclusionProof = &protorekor.InclusionProof{
		LogIndex:   *proof.LogIndex,
		RootHash:   rootHash,
		TreeSize:   *proof.TreeSize,
		Checkpoint: &protorekor.Checkpoint{Envelope: *proof.Checkpoint},
	}
	return e, nil
}
