package data

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"io"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/safeio"
)

// trustedRootJSON is the Sigstore public-good trusted root: the Fulcio CAs,
// Rekor logs, certificate-transparency logs and timestamp authority that
// cosign uses when the data workflow signs. It is embedded rather than
// fetched through TUF, so verifying needs no network and keeps no state
// (decision 0015). Refresh it for each release with
// `gh attestation trusted-root`, keeping the public-good line.
//
//go:embed trusted_root.json
var trustedRootJSON []byte

// The only identity whose signature devices accept: the data repository's
// build workflow on main, as GitHub Actions' OIDC issuer vouches for it. It
// matches what .github/workflows/data-watch.yml checks.
const (
	signerIdentity = "https://github.com/affectd/data/.github/workflows/build.yml@refs/heads/main"
	oidcIssuer     = "https://token.actions.githubusercontent.com"
)

// verifierOptions require a transparency-log entry and a verified time for
// the signature. Tests verify with these alone.
var verifierOptions = []verify.VerifierOption{
	verify.WithTransparencyLog(1),
	verify.WithObserverTimestamps(1),
}

// productionOptions also require a certificate-transparency timestamp in the
// certificate, as every certificate from the public-good Fulcio carries.
// Sigstore's test CA can't issue one.
var productionOptions = append([]verify.VerifierOption{verify.WithSignedCertificateTimestamps(1)}, verifierOptions...)

// newProductionVerifier verifies against tm with every production check.
// Devices pass the embedded root; TestDataTrustRoot passes a test root to
// prove the checks include certificate-transparency timestamps.
func newProductionVerifier(tm root.TrustedMaterial) (*verify.Verifier, error) {
	return verify.NewVerifier(tm, productionOptions...)
}

// embeddedVerifier is what devices verify with.
func embeddedVerifier() (*verify.Verifier, error) {
	tr, err := root.NewTrustedRootFromJSON(trustedRootJSON)
	if err != nil {
		return nil, fmt.Errorf("load the embedded Sigstore trusted root: %w", err)
	}
	return newProductionVerifier(tr)
}

// checkSignature verifies that bundleJSON signs a file whose SHA-256 digest
// is sum, with a certificate for the data workflow, and returns the earliest
// verified signing time. Every failure wraps ErrUntrusted. sigstore-go's
// error text repeats parts of the bundle, so it is cut and quoted, never passed on.
func checkSignature(v *verify.Verifier, bundleJSON, sum []byte) (time.Time, error) {
	var b bundle.Bundle
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return time.Time{}, fmt.Errorf("%w: the signature bundle can't be read: %.300q", ErrUntrusted, err.Error())
	}
	id, err := verify.NewShortCertificateIdentity(oidcIssuer, "", signerIdentity, "")
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %w", ErrUntrusted, err)
	}
	res, err := v.Verify(&b, verify.NewPolicy(
		verify.WithArtifactDigest("sha256", sum),
		verify.WithCertificateIdentity(id),
	))
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: the signature doesn't verify: %.300q", ErrUntrusted, err.Error())
	}
	var earliest time.Time
	for _, ts := range res.VerifiedTimestamps {
		if earliest.IsZero() || ts.Timestamp.Before(earliest) {
			earliest = ts.Timestamp
		}
	}
	if earliest.IsZero() {
		return time.Time{}, fmt.Errorf("%w: no verified signing time", ErrUntrusted)
	}
	return earliest, nil
}

// Verify checks the data file in dir against the bundle next to it, as a device
// does before it installs a download. The data workflow runs it before it
// publishes, so that a file devices would refuse never becomes the latest.
func Verify(ctx context.Context, dir string) error {
	v, err := embeddedVerifier()
	if err != nil {
		return err
	}
	return verifyDir(ctx, v, dir)
}

func verifyDir(ctx context.Context, v *verify.Verifier, dir string) error {
	files, err := safeio.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer files.Close() //nolint:errcheck // read-only, so closing can't lose data
	bundleJSON, err := files.ReadFile(ctx, bundleName, maxBundle)
	if err != nil {
		return err
	}
	file, err := files.ReadFile(ctx, FileName, maxDownload)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(file)
	_, err = check(ctx, v, bytes.NewReader(file), sum[:], bundleJSON)
	return err
}

// check verifies that bundleJSON signs file, whose SHA-256 digest is sum, and
// that file is well formed and wasn't made after it was signed. It returns the
// file's header.
func check(ctx context.Context, v *verify.Verifier, file io.Reader, sum, bundleJSON []byte) (*datapb.Header, error) {
	signedAt, err := checkSignature(v, bundleJSON, sum)
	if err != nil {
		return nil, err
	}
	h, err := Decode(ctx, file, func(*datapb.Record) error { return nil })
	if err != nil {
		return nil, err
	}
	// Compared in seconds: time.Unix overflows on a huge generated_at, and a
	// file from far in the future would make every later one look older.
	if limit := signedAt.Add(maxClockSkew).Unix(); h.GetGeneratedAt() > limit {
		return nil, fmt.Errorf("%w: generated_at %d is more than %v after the signing time %s",
			ErrInvalid, h.GetGeneratedAt(), maxClockSkew, signedAt.UTC().Format(time.RFC3339))
	}
	return h, nil
}
