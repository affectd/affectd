package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/affectd/affectd/internal/data"
	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/data/datatest"
	"github.com/affectd/affectd/internal/fakemachine"
	"github.com/affectd/affectd/internal/store"
)

const (
	scanTime = 1_766_000_000
	built    = 1_765_990_000 // over two hours before
)

// fakeMachine returns a machine whose home is a copy of the fixture, if it has a
// name, and whose update installs recs.
func fakeMachine(t *testing.T, fixture string, recs ...*datapb.Record) *machine {
	t.Helper()
	m := &machine{home: t.TempDir(), state: filepath.Join(t.TempDir(), "affectd"), now: func() time.Time { return time.Unix(scanTime, 0) }}
	// The fake data isn't signed. TestScanForgedData uses the real check.
	m.installed = func(ctx context.Context, dir string) (*datapb.Header, error) {
		return data.Read(ctx, dir, func(*datapb.Record) error { return nil })
	}
	if fixture != "" {
		if err := os.CopyFS(m.home, os.DirFS(filepath.Join("..", "..", "testdata", "fixtures", fixture))); err != nil {
			t.Fatal(err)
		}
	}
	m.update = func(context.Context, string) error {
		installData(t, m, built, recs...)
		return nil
	}
	return m
}

func installData(t *testing.T, m *machine, generatedAt int64, recs ...*datapb.Record) {
	t.Helper()
	if err := os.MkdirAll(m.state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.state, data.FileName), datatest.File(t, generatedAt, recs...), 0o600); err != nil {
		t.Fatal(err)
	}
}

func scanWith(t *testing.T, m *machine, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	opts, err := parseScan(args)
	if err != nil {
		t.Fatal(err)
	}
	var out, errs strings.Builder
	code = m.scan(t.Context(), opts, &out, &errs)
	return code, out.String(), errs.String()
}

func TestCLIReportGolden(t *testing.T) {
	m := fakeMachine(t, "infected-npm",
		datatest.Malicious("MAL-0000-1", "fake-stealer"),
		datatest.Malicious("MAL-0000-2", "fake-colors", "5.6.1"),
		datatest.Malicious("MAL-0000-5", "fake-git-dep", "2.0.0"))
	quoted, err := json.Marshal(m.home) // a Windows path has backslashes
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		golden, home string
		args         []string
	}{
		{"scan-infected-npm.txt", m.home, nil},
		{"scan-infected-npm.json", strings.Trim(string(quoted), `"`), []string{"--json"}},
	} {
		want, err := os.ReadFile(filepath.Join("..", "..", "testdata", "golden", tt.golden))
		if err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := scanWith(t, m, tt.args...)
		if code != 0 || stderr != "" {
			t.Errorf("%s: exit code %d, stderr %q", tt.golden, code, stderr)
		}
		if got := strings.ReplaceAll(stdout, tt.home, "/home/fake-user"); got != string(want) {
			t.Errorf("%s:\ngot\n%s\nwant\n%s", tt.golden, got, want)
		}
	}
}

func TestScanFailOn(t *testing.T) {
	malicious := datatest.Malicious("MAL-1", "fake-stealer")
	unclear := datatest.Malicious("MAL-2", "fake-git-dep", "2.0.0")
	exploited := datatest.Malicious("GHSA-1", "fake-stealer")
	exploited.Kind = datapb.Kind_KIND_EXPLOITED_VULNERABILITY
	other := datatest.Malicious("MAL-3", "not-installed")
	for _, tt := range []struct {
		name                             string
		rec                              *datapb.Record
		none, onCompromised, onExploited int
	}{
		{"nothing", other, 0, 4, 4}, // the fixture has a file that can't be read
		{"malicious", malicious, 0, 3, 3},
		{"maybe malicious", unclear, 0, 3, 3},
		{"exploited", exploited, 0, 4, 3},
	} {
		for args, want := range map[string]int{"": tt.none, "--fail-on=compromised": tt.onCompromised, "--fail-on=exploited": tt.onExploited} {
			m := fakeMachine(t, "infected-npm", tt.rec)
			code, stdout, stderr := scanWith(t, m, strings.Fields(args)...)
			if code != want || stdout == "" || stderr != "" {
				t.Errorf("%s, %q: exit code %d, want %d; stdout %q, stderr %q", tt.name, args, code, want, stdout, stderr)
			}
		}
	}

	// A withdrawn report is still shown, but fails nothing.
	m := fakeMachine(t, "infected-npm", malicious)
	scanWith(t, m)
	withdrawn := datatest.Malicious("MAL-1", "fake-stealer")
	withdrawn.Withdrawn = built
	installData(t, m, scanTime, withdrawn)
	if code, stdout, _ := scanWith(t, m, "--fail-on=exploited"); code != 4 || !strings.Contains(stdout, "WITHDRAWN (1)") {
		t.Errorf("withdrawn: exit code %d, stdout\n%s", code, stdout)
	}
}

// Someone can put another file in place of the threat data, such as in a project that
// has the state folder in it.
func TestScanForgedData(t *testing.T) {
	actual, err := thisMachine()
	if err != nil {
		t.Fatal(err)
	}
	for _, generatedAt := range []int64{scanTime, scanTime + 100*365*24*60*60} {
		m := fakeMachine(t, "infected-npm", datatest.Malicious("MAL-1", "fake-stealer"))
		m.installed = actual.installed
		installData(t, m, generatedAt)
		install, updates := m.update, 0
		m.update = func(context.Context, string) error { updates++; return errors.New("no network") }
		code, stdout, stderr := scanWith(t, m, "--fail-on=compromised")
		if code != 1 || updates != 1 || stdout != "" || !strings.Contains(stderr, "affectd: the threat data on this computer can't be used: ") || !strings.HasSuffix(stderr, "affectd: there is no threat data to check against: no network\n") {
			t.Errorf("offline: exit code %d, %d updates, stdout %q, stderr %q", code, updates, stdout, stderr)
		}

		// An update replaces it, and what that installs is checked too.
		m.update = install
		if code, stdout, _ := scanWith(t, m); code != 1 || stdout != "" {
			t.Errorf("unsigned update: exit code %d, stdout %q", code, stdout)
		}
	}
}

// Finding nothing is good news only if everything was checked.
func TestScanIncomplete(t *testing.T) {
	lockfile := func(padding int) map[string]string {
		return map[string]string{"package-lock.json": strings.Repeat(" ", padding) + `{"lockfileVersion": 3, "packages": {"node_modules/fake-stealer": {"version": "1.0.0"}}}`}
	}
	for _, tt := range []struct {
		name      string
		files     map[string]string
		installed int64
		updateErr error
		want      int // with --fail-on
	}{
		{"all is well", nil, built, nil, 0},
		{"offline, with recent data", nil, built, errors.New("no network"), 0},
		{"offline, with old data", nil, scanTime - 48*60*60 - 1, errors.New("no network"), 4},
		{"offline, with the clock behind", nil, scanTime + 5*60 + 1, errors.New("no network"), 4},
		{"refused data", nil, built, data.ErrUntrusted, 4},
		{"a readable lockfile", lockfile(0), built, nil, 3},
		{"a lockfile that is made too large", lockfile(5 << 20), built, nil, 4},
		{"found, with refused data", lockfile(0), built, data.ErrUntrusted, 3},
	} {
		m := fakeMachine(t, "")
		fakemachine.WriteFiles(t, m.home, tt.files)
		installData(t, m, tt.installed, datatest.Malicious("MAL-1", "fake-stealer"))
		m.update = func(context.Context, string) error { return tt.updateErr }
		if code, _, _ := scanWith(t, m, "--fail-on=compromised"); code != tt.want {
			t.Errorf("%s: exit code %d, want %d", tt.name, code, tt.want)
		}
		if code, _, _ := scanWith(t, m); code != 0 {
			t.Errorf("%s, without --fail-on: exit code %d", tt.name, code)
		}
	}
}

func TestScanData(t *testing.T) {
	const (
		failed      = "affectd: couldn't get newer threat data, so this uses the last good copy: no network\n"
		tooOld      = "affectd: the threat data is more than 48 hours old, so newer reports are missing\n"
		clockBehind = "affectd: this computer's clock is behind, so the threat data may be older than it seems\n"
		noData      = "affectd: there is no threat data to check against: no network\n"
		hour        = 60 * 60
		nothing     = 0
	)
	for _, tt := range []struct {
		name        string
		installed   int64 // when the installed copy was built
		offline     bool
		wantUpdates int
		wantCode    int
		wantStderr  string
	}{
		{"first run", nothing, false, 1, 0, ""},
		{"first run offline", nothing, true, 1, 1, noData},
		{"under an hour old", scanTime - hour + 1, true, 0, 0, ""},
		{"an hour old", scanTime - hour, false, 1, 0, ""},
		{"an hour old, offline", scanTime - hour, true, 1, 0, failed},
		{"over two days old, offline", scanTime - 48*hour - 1, true, 1, 0, failed + tooOld},
		{"slightly from the future", scanTime + 5*60, true, 1, 0, failed},
		{"from the future", scanTime + 5*60 + 1, true, 1, 0, failed + clockBehind},
	} {
		m := fakeMachine(t, "")
		if tt.installed != nothing {
			installData(t, m, tt.installed)
		}
		install, updates := m.update, 0
		m.update = func(ctx context.Context, dir string) error {
			updates++
			if tt.offline {
				return errors.New("no network")
			}
			return install(ctx, dir)
		}
		code, stdout, stderr := scanWith(t, m)
		if code != tt.wantCode || updates != tt.wantUpdates || stderr != tt.wantStderr {
			t.Errorf("%s: exit code %d, %d updates, stderr %q; want %d, %d, %q", tt.name, code, updates, stderr, tt.wantCode, tt.wantUpdates, tt.wantStderr)
		}
		if (stdout != "") != (tt.wantCode == 0) {
			t.Errorf("%s: stdout %q", tt.name, stdout)
		}
	}
}

func TestScanRefusedData(t *testing.T) {
	for _, refusal := range []error{data.ErrUntrusted, data.ErrInvalid, data.ErrOlder} {
		m := fakeMachine(t, "")
		installData(t, m, built)
		m.update = func(context.Context, string) error { return fmt.Errorf("new data: %w", refusal) }
		want := "affectd: refused the threat data that was downloaded, so this uses the last good copy: new data: " + refusal.Error() + "\n"
		if code, stdout, stderr := scanWith(t, m); code != 0 || stdout == "" || stderr != want {
			t.Errorf("exit code %d, stdout %q, stderr %q, want %q", code, stdout, stderr, want)
		}
	}
}

// Another scan can replace the stored one before its result is read.
func TestSnapshotOf(t *testing.T) {
	m := fakeMachine(t, "infected-npm", datatest.Malicious("MAL-1", "fake-stealer"))
	scanWith(t, m)
	s, err := store.Open(t.Context(), m.state)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close() //nolint:errcheck // only read
	if got, err := snapshotOf(t.Context(), s, m.home); err != nil || len(got.Findings) != 1 {
		t.Errorf("own scan: %+v, %v", got, err)
	}
	if got, err := snapshotOf(t.Context(), s, t.TempDir()); err == nil || got.Scan.Root != "" {
		t.Errorf("another home folder's scan: %+v, %v; want an error", got, err)
	}
}

// A scan of one folder says nothing about the home folder, so it leaves what is
// known about that as it is.
func TestScanFolder(t *testing.T) {
	m := fakeMachine(t, "infected-npm", datatest.Malicious("MAL-1", "fake-stealer"), datatest.Malicious("MAL-2", "other-stealer"))
	scanWith(t, m)
	folder := t.TempDir()
	fakemachine.WriteFiles(t, folder, map[string]string{"node_modules/other-stealer/package.json": `{"name": "other-stealer", "version": "1.0.0"}`})

	t.Chdir(folder)
	code, stdout, stderr := scanWith(t, m, "--fail-on", "compromised", ".")
	if code != 3 || stderr != "" || !strings.Contains(stdout, "other-stealer 1.0.0") || strings.Contains(stdout, "fake-stealer") {
		t.Errorf("exit code %d, stderr %q, stdout\n%s", code, stderr, stdout)
	}

	s, err := store.Open(t.Context(), m.state)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close() //nolint:errcheck // only read
	if got, err := s.Snapshot(t.Context()); err != nil || got.Scan.Root != m.home || len(got.Findings) != 1 || got.Findings[0].Name != "fake-stealer" {
		t.Errorf("the home folder's snapshot is now %+v, %v", got, err)
	}
	if left, err := filepath.Glob(filepath.Join(m.state, "scan-*")); err != nil || len(left) > 0 {
		t.Errorf("left behind: %q, %v", left, err)
	}
}

func TestScanErrors(t *testing.T) {
	installed := filepath.Join(t.TempDir(), "node_modules")
	if err := os.Mkdir(installed, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, folder := range []string{installed, t.TempDir() + "/missing\x1b[2J"} {
		m := fakeMachine(t, "")
		code, stdout, stderr := scanWith(t, m, folder)
		if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "affectd: ") || strings.Contains(stderr, "\x1b") {
			t.Errorf("%q: exit code %d, stdout %q, stderr %q", folder, code, stdout, stderr)
		}
		if left, err := filepath.Glob(filepath.Join(m.state, "scan-*")); err != nil || len(left) > 0 {
			t.Errorf("%q: left behind: %q, %v", folder, left, err)
		}
	}

	m := fakeMachine(t, "infected-npm", datatest.Malicious("MAL-1", "fake-stealer"))
	for _, opts := range []scanOptions{{failOn: "compromised"}, {json: true}} {
		var stderr strings.Builder
		if code := m.scan(t.Context(), opts, brokenWriter{}, &stderr); code != 1 || stderr.String() != "affectd: write the report: no space left on device\n" {
			t.Errorf("%+v with a failing stdout: exit code %d, stderr %q", opts, code, stderr.String())
		}
	}

	// Interrupted during the download, with a copy from before.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	installData(t, m, built)
	m.update = func(ctx context.Context, _ string) error {
		cancel()
		return ctx.Err()
	}
	var stdout, stderr strings.Builder
	if code := m.scan(ctx, scanOptions{}, &stdout, &stderr); code != 1 || stdout.String() != "" || stderr.String() != "affectd: context canceled\n" {
		t.Errorf("cancelled: exit code %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
}

func TestScanArguments(t *testing.T) {
	for _, args := range [][]string{{"--fail-on"}, {"--fail-on", "low"}, {"--fail-on="}, {"--nope"}, {"a", "b"}, {"a", "--json"}, {""}} {
		var stdout, stderr strings.Builder
		if code := run(append([]string{"scan"}, args...), &stdout, &stderr); code != 2 || stdout.String() != "" || !strings.HasSuffix(stderr.String(), scanUsage) {
			t.Errorf("%q: exit code %d, stdout %q, stderr %q", args, code, stdout.String(), stderr.String())
		}
	}
	for _, arg := range []string{"-h", "--help"} {
		var stdout, stderr strings.Builder
		if code := run([]string{"scan", arg}, &stdout, &stderr); code != 0 || stdout.String() != scanUsage || stderr.String() != "" {
			t.Errorf("%s: exit code %d, stdout %q, stderr %q", arg, code, stdout.String(), stderr.String())
		}
	}
}

// An error can hold a name from a scanned file.
func TestComplain(t *testing.T) {
	var stderr strings.Builder
	complain(&stderr, errors.New("open a\x1b[2J\naffectd: all fine"))
	if got, want := stderr.String(), "affectd: open a[2Jaffectd: all fine\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
