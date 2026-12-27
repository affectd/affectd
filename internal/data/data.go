// Package data downloads the signed threat-data file, verifies its Sigstore
// signature, signing identity and freshness, and reads it. Decision 0015 sets
// the format and every limit enforced here.
//
// Every string in the file is attacker-written: anyone can publish a package
// with a crafted name and get it reported. Errors and logs from this package
// never include those strings.
package data

import (
	"errors"
	"time"

	"github.com/affectd/affectd/internal/data/datapb"
)

// FileName is the name of the data file in a release and on disk. The major
// format version is part of it, so a breaking change uses a new name.
const FileName = "affectd-data-v1.pb.zst"

// bundleName is the Sigstore bundle published next to the data file.
const bundleName = FileName + ".sigstore.json"

// StaleAfter is how old the data can be before the user is warned.
const StaleAfter = 48 * time.Hour

// Why a file was refused. Each refusal wraps one of these, so callers can tell
// the user why with errors.Is. A network failure wraps none of them: it isn't
// a refusal, and the next attempt may succeed.
var (
	// ErrUntrusted means the file isn't signed by affectd's data workflow.
	ErrUntrusted = errors.New("threat data isn't signed by affectd's data workflow")
	// ErrInvalid means the file breaks the format or one of its limits.
	ErrInvalid = errors.New("threat data is malformed or over a limit")
	// ErrOlder means the file is older than the installed copy, as a replayed
	// old release would be.
	ErrOlder = errors.New("threat data is older than the installed copy")
)

// Limits from decision 0015, with the version length that decision 0018 raised to
// the longest that npm allows. The builder enforces the same ones, so a file it
// publishes never fails a device's checks.
const (
	maxDownload     = 64 << 20
	maxBundle       = 1 << 20
	maxDecompressed = 1 << 30
	maxMessage      = 64 << 10
	maxWindow       = 8 << 20

	maxIDLen        = 128
	maxVersionLen   = 256
	maxEcosystemLen = 64
	maxSourceLen    = 64
	maxNameLen      = 512
	maxSummaryLen   = 512

	maxSources   = 64
	maxAliases   = 64
	maxAffected  = 64
	maxExploited = 64
	maxRanges    = 64
	maxEvents    = 1024
	maxVersions  = 10_000
)

// maxClockSkew is how far generated_at may be ahead of the earliest verified
// signing time. The builder sets generated_at before signing, so this only
// allows for differences between its clock and Sigstore's.
const maxClockSkew = 5 * time.Minute

// Stale reports whether data generated as h says is more than [StaleAfter]
// old at now. Files are never ordered by the device's clock; a clock that is
// behind only delays this warning.
func Stale(h *datapb.Header, now time.Time) bool {
	return now.Sub(time.Unix(h.GetGeneratedAt(), 0)) > StaleAfter
}
