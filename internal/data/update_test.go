package data

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/data/datatest"
)

const (
	testTag     = "data-2026121009"
	releasePath = "/affectd/data"
)

// release is what the fake GitHub serves as the latest data release.
type release struct {
	file, bundle []byte
}

// serveRelease fakes GitHub's release pages for rel: /releases/latest
// redirects to the tag, and each asset download redirects once, as GitHub's
// do, before serving the bytes.
func serveRelease(rel release) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+releasePath+"/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, releasePath+"/releases/tag/"+testTag, http.StatusFound)
	})
	mux.HandleFunc("GET "+releasePath+"/releases/download/"+testTag+"/{name}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/assets/"+r.PathValue("name"), http.StatusFound)
	})
	mux.HandleFunc("GET /assets/{name}", func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("name") {
		case FileName:
			_, _ = w.Write(rel.file)
		case bundleName:
			_, _ = w.Write(rel.bundle)
		default:
			http.NotFound(w, r)
		}
	})
	return mux
}

// newServer starts a TLS server for h, closed when the test ends.
func newServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return srv
}

// newTestUpdater returns an Updater for dir that downloads from srv and
// trusts the test signer behind v.
func newTestUpdater(t *testing.T, srv *httptest.Server, v *verify.Verifier, dir string) *Updater {
	t.Helper()
	base, err := url.Parse(srv.URL + releasePath)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return &Updater{dir: dir, base: base, client: newClient(roots, base), verifier: v, now: time.Now}
}

// installed returns a data directory holding f as the installed copy.
func installed(t *testing.T, f []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileName), f, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// checkInstalled fails the test unless dir holds exactly want as the
// installed copy and nothing else, so no update leaves a temp file behind.
func checkInstalled(t *testing.T, dir string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatalf("installed copy: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Error("the installed copy changed")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Errorf("data directory holds %v, want only %s", names, FileName)
	}
}

// editBundle changes a bundle's protobuf form and returns the new JSON.
func editBundle(t *testing.T, b []byte, edit func(*protobundle.Bundle)) []byte {
	t.Helper()
	var pb protobundle.Bundle
	if err := protojson.Unmarshal(b, &pb); err != nil {
		t.Fatal(err)
	}
	edit(&pb)
	out, err := protojson.Marshal(&pb)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestDataVerify is F08's acceptance test: Update installs a validly signed,
// newer file, and refuses tampered, wrongly signed and older ones while
// keeping the installed copy.
func TestDataVerify(t *testing.T) {
	s, v := newSigner(t)
	now := time.Now()
	gen := now.Add(-time.Hour).Unix()
	current := datatest.File(t, gen)
	newer := datatest.File(t, gen+60)
	newerBundle := s.Bundle(t, signerIdentity, oidcIssuer, newer)
	vector, err := os.ReadFile(filepath.Join("..", "..", "testdata", "threatdata", "affectd-data-v1.0.pb.zst"))
	if err != nil {
		t.Fatal(err)
	}
	// The test CA times the signature now, so generated_at may be up to 5
	// minutes later.
	skewed := datatest.File(t, now.Add(4*time.Minute).Unix())

	accepted := []struct {
		name          string
		installed     []byte // nil for a directory that doesn't exist yet
		file, bundle  []byte
		wantInstalled bool
	}{
		{"the test vector into a new directory", nil, vector, s.Bundle(t, signerIdentity, oidcIssuer, vector), true},
		{"valid file into a new directory", nil, current, s.Bundle(t, signerIdentity, oidcIssuer, current), true},
		{"generated just before the signing time plus 5 minutes", current, skewed, s.Bundle(t, signerIdentity, oidcIssuer, skewed), true},
		{"newer file replaces the installed one", current, newer, newerBundle, true},
		{"the installed file again is up to date", newer, newer, newerBundle, false},
		{"a damaged installed copy is replaced", []byte("damaged"), newer, newerBundle, true},
	}
	for _, tt := range accepted {
		t.Run(tt.name, func(t *testing.T) {
			dir, ok, err := runUpdate(t, v, tt.installed, release{tt.file, tt.bundle})
			if err != nil || ok != tt.wantInstalled {
				t.Fatalf("Update = %v, %v; want %v with no error", ok, err, tt.wantInstalled)
			}
			checkInstalled(t, dir, tt.file)
		})
	}

	other, _ := newSigner(t)
	// otherCA trusts the other instance's log and timestamp authority but not
	// its CA, so only the certificate chain can refuse its bundle.
	otherCA, err := verify.NewVerifier(root.TrustedMaterialCollection{s.TrustedMaterial(), withoutCAs{other.TrustedMaterial()}}, verifierOptions...)
	if err != nil {
		t.Fatal(err)
	}
	identity := func(repo, workflow, ref string) string {
		return "https://github.com/" + repo + "/.github/workflows/" + workflow + "@" + ref
	}
	flipped := bytes.Clone(newer)
	flipped[len(flipped)/2] ^= 1
	older := datatest.File(t, gen-60)
	future := datatest.File(t, now.Add(6*time.Minute).Unix())
	farFuture := datatest.File(t, math.MaxInt64)
	badFormat := datatest.Encode(t, &datapb.Header{FormatMajor: 2, GeneratedAt: gen + 60})
	nameless := datatest.Record("npm", "evil")
	nameless.Name = ""
	badRecord := datatest.Encode(t, &datapb.Header{FormatMajor: 1, GeneratedAt: gen + 60, RecordCount: 1}, nameless)
	refusals := []struct {
		name         string
		file, bundle []byte
		verifier     *verify.Verifier // nil for v
		want         error
	}{
		{"flipped byte", flipped, newerBundle, nil, ErrUntrusted},
		{"truncated file", newer[:len(newer)-1], newerBundle, nil, ErrUntrusted},
		{"appended byte", append(bytes.Clone(newer), 0), newerBundle, nil, ErrUntrusted},
		{"flipped signature", newer, editBundle(t, newerBundle, func(b *protobundle.Bundle) {
			b.GetMessageSignature().Signature[0] ^= 1
		}), nil, ErrUntrusted},
		{"bundle for another file", newer, s.Bundle(t, signerIdentity, oidcIssuer, []byte("another file")), nil, ErrUntrusted},
		{"another repository", newer, s.Bundle(t, identity("attacker/data", "build.yml", "refs/heads/main"), oidcIssuer, newer), nil, ErrUntrusted},
		{"another workflow", newer, s.Bundle(t, identity("affectd/data", "release.yml", "refs/heads/main"), oidcIssuer, newer), nil, ErrUntrusted},
		{"another branch", newer, s.Bundle(t, identity("affectd/data", "build.yml", "refs/heads/dev"), oidcIssuer, newer), nil, ErrUntrusted},
		{"a pull request", newer, s.Bundle(t, identity("affectd/data", "build.yml", "refs/pull/1/merge"), oidcIssuer, newer), nil, ErrUntrusted},
		{"another issuer", newer, s.Bundle(t, signerIdentity, "https://accounts.google.com", newer), nil, ErrUntrusted},
		{"an issuer with control characters", newer, s.Bundle(t, signerIdentity, "https://evil.example\n\u202e\x1b[2K", newer), nil, ErrUntrusted},
		{"another Sigstore instance", newer, other.Bundle(t, signerIdentity, oidcIssuer, newer), nil, ErrUntrusted},
		{"certificate from an untrusted CA", newer, other.Bundle(t, signerIdentity, oidcIssuer, newer), otherCA, ErrUntrusted},
		{"no certificate", newer, editBundle(t, newerBundle, func(b *protobundle.Bundle) {
			b.VerificationMaterial.Content = nil
		}), nil, ErrUntrusted},
		{"no transparency-log entry", newer, editBundle(t, newerBundle, func(b *protobundle.Bundle) {
			b.VerificationMaterial.TlogEntries = nil
		}), nil, ErrUntrusted},
		{"not a bundle", newer, []byte("{}"), nil, ErrUntrusted},
		{"bundle over 1 MiB", newer, append(bytes.Clone(newerBundle), bytes.Repeat([]byte(" "), maxBundle)...), nil, ErrUntrusted},
		{"older file", older, s.Bundle(t, signerIdentity, oidcIssuer, older), nil, ErrOlder},
		{"generated over 5 minutes after it was signed", future, s.Bundle(t, signerIdentity, oidcIssuer, future), nil, ErrInvalid},
		{"generated at the end of time", farFuture, s.Bundle(t, signerIdentity, oidcIssuer, farFuture), nil, ErrInvalid},
		{"signed but malformed", badFormat, s.Bundle(t, signerIdentity, oidcIssuer, badFormat), nil, ErrInvalid},
		{"signed with a malformed record", badRecord, s.Bundle(t, signerIdentity, oidcIssuer, badRecord), nil, ErrInvalid},
	}
	for _, tt := range refusals {
		t.Run(tt.name, func(t *testing.T) {
			dir, ok, err := runUpdate(t, cmp.Or(tt.verifier, v), current, release{tt.file, tt.bundle})
			if ok || !errors.Is(err, tt.want) {
				t.Errorf("Update = %v, %v; want refused with %v", ok, err, tt.want)
			}
			checkPrintable(t, err)
			checkInstalled(t, dir, current)
		})
	}
}

// runUpdate runs Update with v against a fake GitHub serving rel, in a data
// directory holding installedCopy, or in a new one if installedCopy is nil.
func runUpdate(t *testing.T, v *verify.Verifier, installedCopy []byte, rel release) (dir string, ok bool, err error) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "data")
	if installedCopy != nil {
		dir = installed(t, installedCopy)
	}
	ok, err = newTestUpdater(t, newServer(t, serveRelease(rel)), v, dir).Update(t.Context())
	return dir, ok, err
}

// withoutCAs trusts a Sigstore instance's logs and timestamp authorities but
// none of its certificate authorities.
type withoutCAs struct{ root.TrustedMaterial }

func (withoutCAs) FulcioCertificateAuthorities() []root.CertificateAuthority { return nil }

// Transport failures fail the update without being reported as a refusal,
// and keep the installed copy.
func TestDataFetch(t *testing.T) {
	s, v := newSigner(t)
	current := datatest.File(t, time.Now().Add(-time.Hour).Unix())
	elsewhere := newServer(t, serveRelease(release{}))
	latest := func(location string, status int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			if location != "" {
				w.Header().Set("Location", location)
			}
			w.WriteHeader(status)
		}
	}
	// asset serves a valid release, except that the data file is served by h.
	asset := func(h http.HandlerFunc) http.Handler {
		newer := datatest.File(t, time.Now().Add(-time.Minute).Unix())
		mux := http.NewServeMux()
		mux.Handle("/", serveRelease(release{newer, s.Bundle(t, signerIdentity, oidcIssuer, newer)}))
		mux.HandleFunc("GET /assets/"+FileName, h)
		return mux
	}
	tests := []struct {
		name string
		h    http.Handler
		want error // a refusal category, or nil for a plain failure
	}{
		{"no releases yet", latest(releasePath+"/releases", http.StatusFound), nil},
		{"latest not found", latest("", http.StatusNotFound), nil},
		{"redirect without a location", latest("", http.StatusFound), nil},
		{"redirect that isn't a tag", latest(releasePath+"/releases/tag/a/b", http.StatusFound), nil},
		{"asset redirect to plain HTTP", asset(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://"+r.Host+"/x", http.StatusFound)
		}), nil},
		{"asset redirect to another host", asset(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL+"/assets/"+FileName, http.StatusFound)
		}), nil},
		{"redirect loop", asset(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, r.URL.Path, http.StatusFound)
		}), nil},
		{"asset not found", asset(http.NotFound), nil},
		{"declared size over 64 MiB", asset(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(maxDownload+1))
			w.WriteHeader(http.StatusOK)
		}), ErrInvalid},
		{"body shorter than declared", asset(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1000")
			_, _ = w.Write([]byte("short"))
		}), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := installed(t, current)
			ok, err := newTestUpdater(t, newServer(t, tt.h), v, dir).Update(t.Context())
			if ok || err == nil {
				t.Fatalf("Update = %v, %v; want an error", ok, err)
			}
			refused := errors.Is(err, ErrUntrusted) || errors.Is(err, ErrInvalid) || errors.Is(err, ErrOlder)
			if tt.want == nil && refused {
				t.Errorf("Update error = %v, want a failure that isn't a refusal", err)
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("Update error = %v, want %v", err, tt.want)
			}
			checkInstalled(t, dir, current)
		})
	}
}

// The tag is taken from the latest-release redirect only if it is one safe
// path segment of a tag page on the same host.
func TestDataLatestTag(t *testing.T) {
	_, v := newSigner(t)
	elsewhere := newServer(t, http.NotFoundHandler())
	tag := releasePath + "/releases/tag/"
	tests := []struct {
		location, want string // want is "" for a refusal
	}{
		{tag + testTag, testTag},
		{tag + "v1.2.3_rc-1", "v1.2.3_rc-1"},
		{tag + testTag + "?utm=1", testTag},
		{tag + strings.Repeat("a", 64), strings.Repeat("a", 64)},
		{tag + strings.Repeat("a", 65), ""},
		{tag, ""},
		{tag + "a/b", ""},
		{tag + "a%2Fb", ""},
		{tag + "..", ""},
		{tag + ".git", ""},
		{tag + "-rf", ""},
		{tag + "data%201", ""},
		{tag + "%E2%80%AEdata", ""}, // right-to-left override
		{releasePath + "/releases", ""},
		{"/attacker/data/releases/tag/" + testTag, ""},
		{elsewhere.URL + tag + testTag, ""},
	}
	for _, tt := range tests {
		srv := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, tt.location, http.StatusFound)
		}))
		got, err := newTestUpdater(t, srv, v, t.TempDir()).latestTag(t.Context())
		if got != tt.want || (err == nil) != (tt.want != "") {
			t.Errorf("redirect to %q: latestTag = %q, %v; want %q", tt.location, got, err, tt.want)
		}
	}
}

// Requests counts the requests already made, so the first redirect comes
// after 1 and the fifth, the last allowed, after 5.
func TestDataRedirectPolicy(t *testing.T) {
	base := &url.URL{Scheme: "https", Host: "github.com", Path: "/affectd/data"}
	tests := []struct {
		target   string
		requests int
		ok       bool
	}{
		{"https://github.com/affectd/data/releases/download/x/f", 1, true},
		{"https://release-assets.githubusercontent.com/f", 1, true},
		{"https://objects.githubusercontent.com/f", 5, true},
		{"https://objects.githubusercontent.com/f", 6, false},
		{"http://objects.githubusercontent.com/f", 1, false},
		{"http://github.com/affectd/data", 1, false},
		{"https://github.com.attacker.example/f", 1, false},
		{"https://githubusercontent.com.attacker.example/f", 1, false},
		{"https://attackergithubusercontent.com/f", 1, false},
		{"https://github.com:8443/f", 1, false},
	}
	for _, tt := range tests {
		target, err := url.Parse(tt.target)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkRedirect(base, target, tt.requests); (err == nil) != tt.ok {
			t.Errorf("checkRedirect(%s after %d requests) = %v, want allowed %v", tt.target, tt.requests, err, tt.ok)
		}
	}
}

func TestNewUpdater(t *testing.T) {
	u, err := NewUpdater(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := u.base.String(); got != "https://github.com/affectd/data" {
		t.Errorf("NewUpdater downloads from %s, want https://github.com/affectd/data", got)
	}
}

// A server that stops sending mid-file can't hold the update past the
// caller's context.
func TestDataFetchStalled(t *testing.T) {
	_, v := newSigner(t)
	started := make(chan struct{})
	mux := http.NewServeMux()
	mux.Handle("/", serveRelease(release{bundle: []byte("{}")}))
	mux.HandleFunc("GET /assets/"+FileName, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write([]byte("partial"))
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		<-started
		cancel()
	}()
	dir := installed(t, []byte("current"))
	if ok, err := newTestUpdater(t, newServer(t, mux), v, dir).Update(ctx); ok || !errors.Is(err, context.Canceled) {
		t.Errorf("Update = %v, %v; want context.Canceled", ok, err)
	}
	checkInstalled(t, dir, []byte("current"))
}

// A body without a declared size is cut off one byte past the limit. The
// limit is lowered so the test stays small.
func TestDataFetchLimit(t *testing.T) {
	_, v := newSigner(t)
	srv := newServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for range 11 {
			_, _ = w.Write([]byte("x"))
			w.(http.Flusher).Flush() // no Content-Length: the body is chunked
		}
	}))
	u := newTestUpdater(t, srv, v, t.TempDir())
	var buf bytes.Buffer
	if err := u.get(t.Context(), srv.URL+"/x", 10, &buf); !errors.Is(err, errTooLarge) {
		t.Errorf("get past the limit error = %v, want errTooLarge", err)
	}
	if buf.Len() > 11 {
		t.Errorf("get wrote %d bytes, want it to stop one past the 10-byte limit", buf.Len())
	}
	buf.Reset()
	if err := u.get(t.Context(), srv.URL+"/x", 11, &buf); err != nil || buf.Len() != 11 {
		t.Errorf("get at the limit = %d bytes, %v; want 11 bytes", buf.Len(), err)
	}
}

// Temp files left by a crash are removed once they are an hour old; newer
// ones may belong to an update still running.
func TestDataCleanup(t *testing.T) {
	dir := installed(t, []byte("current"))
	now := time.Now()
	files := map[string]time.Duration{
		"affectd-data-v1-111.partial": 2 * time.Hour,
		"affectd-data-v1-222.partial": 10 * time.Minute,
		"notes.txt":                   2 * time.Hour,
	}
	for name, age := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	u := &Updater{dir: dir, now: func() time.Time { return now }}
	u.removeStaleTemps(t.Context())
	for name := range files {
		_, err := os.Stat(filepath.Join(dir, name))
		if removed := errors.Is(err, os.ErrNotExist); removed != strings.HasPrefix(name, "affectd-data-v1-111") {
			t.Errorf("%s removed = %v (%v)", name, removed, err)
		}
	}
}

// failingContext fails every operation after the first few that check it, as a
// disk can. safeio checks it before each read.
type failingContext struct {
	context.Context
	checks int
	err    error
}

func (c *failingContext) Err() error {
	if c.checks == 0 {
		return c.err
	}
	c.checks--
	return nil
}

// If reading the installed copy fails partway, an older file doesn't replace it.
func TestDataInstalledCopyReadFails(t *testing.T) {
	now := time.Now()
	current := datatest.File(t, now.Add(-time.Hour).Unix(), datatest.Record("npm", "evil"))
	dir := installed(t, current)
	u := &Updater{dir: dir}
	older := &datapb.Header{GeneratedAt: now.Add(-2 * time.Hour).Unix()}
	errDisk := errors.New("disk error")
	for checks := range 1000 {
		newer, err := u.newerThanInstalled(&failingContext{t.Context(), checks, errDisk}, older)
		if newer {
			t.Errorf("failing after %d checks: an older file would replace the installed copy", checks)
		}
		if errors.Is(err, ErrOlder) { // it read the whole header
			if checks < 3 {
				t.Errorf("only %d checks before the header was read, want failures partway", checks)
			}
			return
		}
		if !errors.Is(err, errDisk) || errors.Is(err, ErrInvalid) {
			t.Errorf("failing after %d checks: %v; want the read error", checks, err)
		}
	}
	t.Error("the header was never read")
}
