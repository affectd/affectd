package data

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/data/datatest"
	"github.com/affectd/affectd/internal/safeio"
)

func TestDataInstalled(t *testing.T) {
	s, v := newSigner(t)
	gen := time.Now().Unix()
	file := datatest.File(t, gen)
	bundle := s.Bundle(t, signerIdentity, oidcIssuer, file)
	valid := sealed(bundle, file)
	other := datatest.File(t, gen+1)
	// Spaces after the JSON keep the bundle valid.
	padded := func(size int) []byte {
		return sealed(append(bytes.Clone(bundle), bytes.Repeat([]byte(" "), size-len(bundle))...), file)
	}
	otherFrame := bytes.Clone(valid)
	otherFrame[0] ^= 1 // also a skippable frame
	tooLong := bytes.Clone(valid)
	binary.LittleEndian.PutUint32(tooLong[4:], math.MaxUint32)
	broken := []byte("not a data file")
	for _, tt := range []struct {
		name string
		copy []byte
		want error
	}{
		{"valid", valid, nil},
		{"no signature", file, ErrUntrusted},
		{"another file's signature", sealed(bundle, other), ErrUntrusted},
		{"signed by someone else", sealed(s.Bundle(t, "https://example.com/build.yml", oidcIssuer, file), file), ErrUntrusted},
		{"a byte more", append(bytes.Clone(valid), 0), ErrUntrusted},
		{"a frame more", sealed(bundle, valid), ErrUntrusted},
		{"a bundle of 1 MiB", padded(maxBundle), nil},
		{"a bundle over 1 MiB", padded(maxBundle + 1), ErrUntrusted},
		{"a bundle longer than the file", tooLong, ErrUntrusted},
		{"another skippable frame", otherFrame, ErrUntrusted},
		{"cut in the bundle", valid[:len(bundle)/2], ErrUntrusted},
		{"cut in the frame's header", valid[:5], ErrUntrusted},
		{"empty", nil, ErrUntrusted},
		{"signed but malformed", sealed(s.Bundle(t, signerIdentity, oidcIssuer, broken), broken), ErrInvalid},
	} {
		h, err := readInstalled(t.Context(), v, installed(t, tt.copy))
		if !errors.Is(err, tt.want) || (h == nil) != (tt.want != nil) || h != nil && h.GetGeneratedAt() != gen {
			t.Errorf("%s: %v, %v; want %v", tt.name, h, err, tt.want)
		}
	}
	if _, err := readInstalled(t.Context(), v, t.TempDir()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("without a file: %v, want fs.ErrNotExist", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := readInstalled(ctx, v, installed(t, valid)); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	// Devices don't trust the test's signer.
	if _, err := Installed(t.Context(), installed(t, valid)); !errors.Is(err, ErrUntrusted) {
		t.Errorf("Installed = %v, want ErrUntrusted", err)
	}

	// The records are read as if the signature weren't there.
	records := 0
	h, err := Read(t.Context(), installed(t, valid), func(*datapb.Record) error { records++; return nil })
	if err != nil || h.GetGeneratedAt() != gen || records != 2 {
		t.Errorf("Read = %v, %v with %d records, want 2", h, err, records)
	}
}

// A bundle's text ends up in errors, so it may not fill a log.
func TestDataSignatureErrorLength(t *testing.T) {
	_, v := newSigner(t)
	bundle := []byte(`{"mediaType":"` + strings.Repeat("A", 100_000) + `"}`)
	if _, err := checkSignature(v, bundle, nil); !errors.Is(err, ErrUntrusted) || len(err.Error()) > 1000 {
		t.Errorf("error of %d bytes, want ErrUntrusted in at most 1000", len(err.Error()))
	}
}

// The largest file that can be downloaded can also be read.
func TestDataInstalledLimit(t *testing.T) {
	_, v := newSigner(t)
	path := filepath.Join(t.TempDir(), FileName)
	const largest = 8 + 1<<20 + 64<<20 // the frame's header, the bundle and the file
	for size, tooLarge := range map[int64]bool{largest: false, largest + 1: true} {
		f, err := os.Create(path) //nolint:gosec // a sparse file in the test's folder
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(f.Truncate(size), f.Close()); err != nil {
			t.Fatal(err)
		}
		if _, err := readInstalled(t.Context(), v, filepath.Dir(path)); errors.Is(err, safeio.ErrTooLarge) != tooLarge {
			t.Errorf("%d bytes: %v", size, err)
		}
	}
}

func BenchmarkInstalled(b *testing.B) {
	s, v := newSigner(b)
	file := datatest.Synthetic(b, 250_000)
	dir := b.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileName), sealed(s.Bundle(b, signerIdentity, oidcIssuer, file), file), 0o600); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(file)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := readInstalled(b.Context(), v, dir); err != nil {
			b.Fatal(err)
		}
	}
}
