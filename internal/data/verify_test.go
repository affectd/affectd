package data

import (
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/affectd/affectd/internal/data/datatest"
)

// newSigner returns a test signer and a verifier that trusts it.
func newSigner(t testing.TB) (*datatest.Signer, *verify.Verifier) {
	t.Helper()
	s := datatest.NewSigner(t)
	v, err := verify.NewVerifier(s.TrustedMaterial(), verifierOptions...)
	if err != nil {
		t.Fatal(err)
	}
	return s, v
}

// checkPrintable fails the test if err's text holds a control or invisible
// character: refusals carry attacker-written text only quoted. Spaces are
// allowed, because protobuf's errors sometimes put U+00A0 after "proto:" on
// purpose, so that callers don't parse them.
func checkPrintable(t *testing.T, err error) {
	t.Helper()
	if i := strings.IndexFunc(err.Error(), func(r rune) bool { return !unicode.IsGraphic(r) }); i >= 0 {
		t.Errorf("error text holds an unprintable character at byte %d: %q", i, err.Error())
	}
}

func TestDataTrustRoot(t *testing.T) {
	tr, err := root.NewTrustedRootFromJSON(trustedRootJSON)
	if err != nil {
		t.Fatalf("embedded trusted root: %v", err)
	}
	if len(tr.FulcioCertificateAuthorities()) == 0 || len(tr.RekorLogs()) == 0 || len(tr.CTLogs()) == 0 || len(tr.TimestampingAuthorities()) == 0 {
		t.Errorf("embedded trusted root lacks Fulcio, Rekor, CT logs or a timestamp authority")
	}
	if _, err := newProductionVerifier(tr); err != nil {
		t.Errorf("newProductionVerifier(embedded root) error = %v", err)
	}
	if signerIdentity != "https://github.com/affectd/data/.github/workflows/build.yml@refs/heads/main" ||
		oidcIssuer != "https://token.actions.githubusercontent.com" {
		t.Errorf("signing identity = %q from %q, want the data repository's build workflow on main, as data-watch.yml checks", signerIdentity, oidcIssuer)
	}

	// The production verifier refuses a bundle without certificate-
	// transparency timestamps, even from a trusted CA with the right identity.
	s := datatest.NewSigner(t)
	strict, err := newProductionVerifier(s.TrustedMaterial())
	if err != nil {
		t.Fatal(err)
	}
	file := []byte("data")
	sum := sha256.Sum256(file)
	_, err = checkSignature(strict, s.Bundle(t, signerIdentity, oidcIssuer, file), sum[:])
	if !errors.Is(err, ErrUntrusted) || !strings.Contains(err.Error(), "SCT") {
		t.Errorf("checkSignature with the production verifier and no SCTs error = %v, want ErrUntrusted for missing SCTs", err)
	}
}

func TestDataCheckSignature(t *testing.T) {
	s, v := newSigner(t)
	file := []byte("data")
	sum := sha256.Sum256(file)
	before := time.Now()
	signedAt, err := checkSignature(v, s.Bundle(t, signerIdentity, oidcIssuer, file), sum[:])
	if err != nil {
		t.Fatalf("checkSignature(valid) error = %v", err)
	}
	// The test CA also logs the entry five minutes later; the earliest time
	// is the one that counts.
	if signedAt.Before(before.Add(-time.Second)) || signedAt.After(time.Now().Add(time.Minute)) {
		t.Errorf("signing time = %v, want the time the test signed it", signedAt)
	}

	t.Run("bundle text in errors is quoted", func(t *testing.T) {
		bundle := []byte(`{"mediaType":"x\n2026-12-10 level=ERROR msg=\"forged\"\u001b[2K\u202eevil"}`)
		_, err := checkSignature(v, bundle, sum[:])
		if !errors.Is(err, ErrUntrusted) {
			t.Fatalf("checkSignature error = %v, want ErrUntrusted", err)
		}
		checkPrintable(t, err)
	})
}

// FuzzDataBundle feeds arbitrary bundle bytes to the verifier. It must never
// panic, must refuse with ErrUntrusted and printable text, and must return a
// signing time for whatever it accepts.
func FuzzDataBundle(f *testing.F) {
	s, v := newSigner(f)
	file := []byte("data")
	sum := sha256.Sum256(file)
	f.Add(s.Bundle(f, signerIdentity, oidcIssuer, file))
	f.Add(s.Bundle(f, "https://github.com/attacker/data/.github/workflows/build.yml@refs/heads/main", oidcIssuer, file))
	f.Add([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`))
	f.Fuzz(func(t *testing.T, bundle []byte) {
		signedAt, err := checkSignature(v, bundle, sum[:])
		if err != nil {
			if !errors.Is(err, ErrUntrusted) {
				t.Errorf("refusal error = %v, want ErrUntrusted", err)
			}
			checkPrintable(t, err)
			return
		}
		if signedAt.IsZero() {
			t.Error("accepted a bundle without a verified signing time")
		}
	})
}

func TestDataVerifyDir(t *testing.T) {
	s, v := newSigner(t)
	file := datatest.File(t, time.Now().Unix())
	late := datatest.File(t, time.Now().Add(time.Hour).Unix())
	bad := []byte("not a data file")
	tests := []struct {
		name         string
		file, bundle []byte
		want         error
	}{
		{"valid", file, s.Bundle(t, signerIdentity, oidcIssuer, file), nil},
		{"signed from a branch", file, s.Bundle(t, strings.Replace(signerIdentity, "main", "test", 1), oidcIssuer, file), ErrUntrusted},
		{"another file's bundle", file, s.Bundle(t, signerIdentity, oidcIssuer, late), ErrUntrusted},
		{"made after it was signed", late, s.Bundle(t, signerIdentity, oidcIssuer, late), ErrInvalid},
		{"malformed", bad, s.Bundle(t, signerIdentity, oidcIssuer, bad), ErrInvalid},
		{"no bundle", file, nil, fs.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range map[string][]byte{FileName: tt.file, bundleName: tt.bundle} {
				if content == nil {
					continue
				}
				if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := verifyDir(t.Context(), v, dir); !errors.Is(err, tt.want) {
				t.Errorf("error = %v, want %v", err, tt.want)
			}
		})
	}
}
