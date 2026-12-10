package data

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/safeio"
)

// errTooLarge means a download is bigger than its limit.
var errTooLarge = errors.New("download exceeds its size limit")

// tempPattern names the file a download is written to before it is checked
// and renamed into place. An interrupted update leaves one behind.
const tempPattern = "affectd-data-v1-*.partial"

// tagPattern is what a release tag must look like before it goes into a
// download URL: one path segment that can't be "." or "..".
var tagPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// maxRedirects is how many redirects a download may follow. GitHub sends an
// asset download through one.
const maxRedirects = 5

// Updater installs the latest threat-data file from the data repository's
// GitHub releases into its directory. Run one Update at a time per
// directory: each checks freshness just before it installs, but two at once
// could still install their files in either order.
type Updater struct {
	dir      string
	base     *url.URL // the data repository, whose /releases paths are fetched
	client   *http.Client
	verifier *verify.Verifier
	now      func() time.Time
}

// NewUpdater returns an Updater that installs into dir, creating it if
// needed, from https://github.com/affectd/data.
func NewUpdater(dir string) (*Updater, error) {
	tr, err := root.NewTrustedRootFromJSON(trustedRootJSON)
	if err != nil {
		return nil, fmt.Errorf("load the embedded Sigstore trusted root: %w", err)
	}
	v, err := newProductionVerifier(tr)
	if err != nil {
		return nil, err
	}
	base := &url.URL{Scheme: "https", Host: "github.com", Path: "/affectd/data"}
	return &Updater{dir: dir, base: base, client: newClient(nil, base), verifier: v, now: time.Now}, nil
}

// Update downloads the latest data file and installs it if it is signed by
// the data workflow, well formed and newer than the installed copy, and
// reports whether it installed one. A file as old as the installed one is up
// to date: Update returns false and no error. A refusal wraps ErrUntrusted,
// ErrInvalid or ErrOlder; a network failure wraps none of them. Whatever
// happens, the installed copy stays in place unless a checked file replaces it.
func (u *Updater) Update(ctx context.Context) (bool, error) {
	if err := privateDir(u.dir); err != nil {
		return false, err
	}
	u.removeStaleTemps(ctx)
	tag, err := u.latestTag(ctx)
	if err != nil {
		return false, err
	}
	release := u.base.JoinPath("releases", "download", tag)
	var bundle bytes.Buffer
	if err := u.get(ctx, release.JoinPath(bundleName).String(), maxBundle, &bundle); err != nil {
		return false, downloadError("signature bundle", ErrUntrusted, err)
	}
	tmp, err := os.CreateTemp(u.dir, tempPattern)
	if err != nil {
		return false, fmt.Errorf("create a file to download the data into: %w", err)
	}
	installed, err := u.install(ctx, tmp, release.JoinPath(FileName), bundle.Bytes())
	if !installed {
		_ = tmp.Close()
		if rmErr := os.Remove(tmp.Name()); rmErr != nil {
			slog.Warn("remove a refused threat-data download", slog.String("file", tmp.Name()), slog.Any("err", rmErr))
		}
		return false, err
	}
	slog.Info("installed threat data", slog.String("release", tag))
	return true, nil
}

// install downloads the data file from fileURL into tmp, checks it against
// bundle, and renames it over the installed copy if it is newer.
func (u *Updater) install(ctx context.Context, tmp *os.File, fileURL *url.URL, bundle []byte) (bool, error) {
	sum := sha256.New()
	if err := u.get(ctx, fileURL.String(), maxDownload, io.MultiWriter(tmp, sum)); err != nil {
		return false, downloadError("data file", ErrInvalid, err)
	}
	signedAt, err := checkSignature(u.verifier, bundle, sum.Sum(nil))
	if err != nil {
		return false, err
	}
	// The file is read back from tmp, which this process created and other
	// accounts can't write, so what is decoded is what was verified.
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return false, fmt.Errorf("read back the downloaded data: %w", err)
	}
	h, err := Decode(ctx, tmp, func(*datapb.Record) error { return nil })
	if err != nil {
		return false, err
	}
	// Compared in seconds: time.Unix overflows on a huge generated_at, and a
	// file from far in the future would make every later one look older.
	if limit := signedAt.Add(maxClockSkew).Unix(); h.GetGeneratedAt() > limit {
		return false, fmt.Errorf("%w: generated_at %d is more than %v after the signing time %s",
			ErrInvalid, h.GetGeneratedAt(), maxClockSkew, signedAt.UTC().Format(time.RFC3339))
	}
	if err := tmp.Sync(); err != nil {
		return false, fmt.Errorf("save the downloaded data: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return false, fmt.Errorf("save the downloaded data: %w", err)
	}
	// Checked last, so another update has the least time to install a file
	// in between. A check that finds nothing new still costs a full decode.
	if newer, err := u.newerThanInstalled(ctx, h); !newer {
		return false, err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(u.dir, FileName)); err != nil {
		return false, fmt.Errorf("install the downloaded data: %w", err)
	}
	return true, nil
}

// newerThanInstalled reports whether h is newer than the installed copy's
// header. One as old is up to date, with no error; an older one is refused.
// A damaged installed copy is replaced: only a verified file replaces it,
// and anyone able to damage it could as easily delete it. Any other failure
// to read it fails the update, so a passing error can't let an older file
// in.
func (u *Updater) newerThanInstalled(ctx context.Context, h *datapb.Header) (bool, error) {
	cur, err := ReadHeader(ctx, u.dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return true, nil
	case errors.Is(err, ErrInvalid), errors.Is(err, safeio.ErrTooLarge):
		slog.Warn("replacing a damaged threat-data file", slog.Any("err", err))
		return true, nil
	case err != nil:
		return false, fmt.Errorf("read the installed data: %w", err)
	}
	got, have := h.GetGeneratedAt(), cur.GetGeneratedAt()
	if got < have {
		return false, fmt.Errorf("%w: generated at %s, the installed copy at %s", ErrOlder,
			time.Unix(got, 0).UTC().Format(time.RFC3339), time.Unix(have, 0).UTC().Format(time.RFC3339))
	}
	return got > have, nil
}

// latestTag asks GitHub which release is the latest. /releases/latest
// answers with a redirect to the release's tag page, which isn't followed:
// both assets are then downloaded from that one release, so a release
// published in between can't pair one release's file with another's bundle.
func (u *Updater) latestTag(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.base.JoinPath("releases", "latest").String(), nil)
	if err != nil {
		return "", err
	}
	client := *u.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("find the latest release: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 3 {
		return "", fmt.Errorf("find the latest release: status %d, want a redirect", resp.StatusCode)
	}
	loc, err := resp.Location()
	if err != nil {
		return "", fmt.Errorf("find the latest release: %w", err)
	}
	// Only the tag is used: the location itself is never fetched.
	tag, ok := strings.CutPrefix(loc.EscapedPath(), u.base.JoinPath("releases", "tag").EscapedPath()+"/")
	if !ok || loc.Host != u.base.Host || !tagPattern.MatchString(tag) {
		// The location came from the network, so it isn't quoted.
		return "", errors.New("find the latest release: the redirect doesn't name a release tag")
	}
	return tag, nil
}

// get downloads rawURL into w. A body over limit bytes fails with
// errTooLarge, after at most limit+1 bytes have been written.
func (u *Updater) get(ctx context.Context, rawURL string, limit int64, w io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := u.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close() //nolint:errcheck // read-only, so closing can't lose data
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	if resp.ContentLength > limit {
		return fmt.Errorf("%w: %d bytes, over %d", errTooLarge, resp.ContentLength, limit)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return fmt.Errorf("%w: over %d bytes", errTooLarge, limit)
	}
	return nil
}

// downloadError describes a failed download of what. A body over its limit
// is refused with the given category; anything else is a network failure,
// returned without one so callers can tell it from a refusal.
func downloadError(what string, tooLarge, err error) error {
	if errors.Is(err, errTooLarge) {
		return fmt.Errorf("%w: %s: %w", tooLarge, what, err)
	}
	return fmt.Errorf("download the %s: %w", what, err)
}

// newClient returns the client for downloads from base. roots is nil in
// production, for the system's certificate roots.
func newClient(roots *x509.CertPool, base *url.URL) *http.Client {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     true,
		// The file is already compressed, and a transparent gzip layer would
		// sit outside the size limits.
		DisableCompression: true,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   5 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return checkRedirect(base, req.URL, len(via))
		},
	}
}

// checkRedirect allows a redirect to target after the given number of
// requests, which is 1 at the first redirect. It allows at most maxRedirects,
// HTTPS only, to base's host or GitHub's asset hosts. The signature is what
// makes a file trusted; this keeps a download from wandering elsewhere.
func checkRedirect(base, target *url.URL, requests int) error {
	if requests > maxRedirects {
		return fmt.Errorf("more than %d redirects", maxRedirects)
	}
	if target.Scheme != "https" {
		return errors.New("redirect leaves HTTPS")
	}
	if target.Host != base.Host && !strings.HasSuffix(target.Hostname(), ".githubusercontent.com") {
		return errors.New("redirect to a host that doesn't serve GitHub release assets")
	}
	return nil
}

// privateDir creates dir if needed and takes away other accounts' access to
// it, which MkdirAll doesn't do for a directory that already exists.
// Installed data is used without being verified again, so no other account
// may be able to replace it.
func privateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create the data directory: %w", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("check the data directory: %w", err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		if err := os.Chmod(dir, perm&^0o077); err != nil {
			return fmt.Errorf("make the data directory private: %w", err)
		}
	}
	return nil
}

// removeStaleTemps deletes downloads an interrupted update left behind. One
// less than an hour old may belong to an update still running.
func (u *Updater) removeStaleTemps(ctx context.Context) {
	entries, err := os.ReadDir(u.dir)
	if err != nil {
		slog.Warn("list the data directory", slog.Any("err", err))
		return
	}
	cutoff := u.now().Add(-time.Hour)
	for _, e := range entries {
		if ctx.Err() != nil {
			return
		}
		if ok, _ := filepath.Match(tempPattern, e.Name()); !ok || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		if err := os.Remove(filepath.Join(u.dir, e.Name())); err != nil {
			slog.Warn("remove an interrupted threat-data download", slog.String("file", e.Name()), slog.Any("err", err))
		}
	}
}
