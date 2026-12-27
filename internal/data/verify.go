package data

import (
	_ "embed"
	"fmt"
	"strconv"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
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

// checkSignature verifies that bundleJSON signs a file whose SHA-256 digest
// is sum, with a certificate for the data workflow, and returns the earliest
// verified signing time. Every failure wraps ErrUntrusted. sigstore-go's
// error text repeats parts of the bundle, so it is quoted, never passed on.
func checkSignature(v *verify.Verifier, bundleJSON, sum []byte) (time.Time, error) {
	var b bundle.Bundle
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return time.Time{}, fmt.Errorf("%w: the signature bundle can't be read: %s", ErrUntrusted, strconv.Quote(err.Error()))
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
		return time.Time{}, fmt.Errorf("%w: the signature doesn't verify: %s", ErrUntrusted, strconv.Quote(err.Error()))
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
