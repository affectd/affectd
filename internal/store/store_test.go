package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/affectd/affectd/internal/inventory"
	"github.com/affectd/affectd/internal/safeio"
)

func openStore(tb testing.TB, dir string) *Store {
	tb.Helper()
	s, err := Open(tb.Context(), dir)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		if err := s.Close(); err != nil {
			tb.Error(err)
		}
	})
	return s
}

// databaseFiles are the names that the database's files can have. They are
// written out, so that a name missing from the store's own list is noticed.
var databaseFiles = []string{"affectd.db", "affectd.db-journal", "affectd.db-wal", "affectd.db-shm"}

// testRoot and testFinished are the scan that the tests store, and testDataTime
// the threat data that they match it with, unless they are about those.
const (
	testRoot     = "/home/dev"
	testFinished = 1_766_000_000
	testDataTime = 1_765_990_000
)

// found is the result of a scan that could read everything.
func found(pkgs []inventory.Package, servers []inventory.MCPServer) *inventory.Result {
	return &inventory.Result{Packages: pkgs, MCPServers: servers}
}

func replaceInventory(tb testing.TB, s *Store, pkgs []inventory.Package, servers []inventory.MCPServer) {
	tb.Helper()
	if err := s.ReplaceInventory(tb.Context(), testRoot, testFinished, found(pkgs, servers)); err != nil {
		tb.Fatal(err)
	}
}

func assertScan(tb testing.TB, s *Store, want Scan) {
	tb.Helper()
	if got, err := s.LastScan(tb.Context()); err != nil || got != want {
		tb.Errorf("LastScan = %+v, %v; want %+v", got, err, want)
	}
}

func setFindings(tb testing.TB, s *Store, findings []Finding) {
	tb.Helper()
	err := s.UpdateFindings(tb.Context(), func([]inventory.Package, []inventory.MCPServer, []Finding) (Match, error) {
		return Match{DataTime: testDataTime, Findings: findings}, nil
	})
	if err != nil {
		tb.Fatal(err)
	}
}

// storedFindings returns the findings in s's snapshot. Without a scan there is none.
func storedFindings(tb testing.TB, s *Store) []Finding {
	tb.Helper()
	snapshot, err := s.Snapshot(tb.Context())
	if err != nil && !errors.Is(err, ErrNoScan) {
		tb.Fatal(err)
	}
	var findings []Finding
	for i := range snapshot.Findings {
		findings = append(findings, snapshot.Findings[i].Finding)
	}
	return findings
}

// assertStored checks everything s holds, in order.
func assertStored(tb testing.TB, s *Store, pkgs []inventory.Package, servers []inventory.MCPServer, findings []Finding) {
	tb.Helper()
	gotPkgs, err := s.Packages(tb.Context())
	if err != nil {
		tb.Fatal(err)
	}
	if !reflect.DeepEqual(gotPkgs, pkgs) {
		tb.Errorf("Packages = %q\nwant %q", gotPkgs, pkgs)
	}
	gotServers, err := s.MCPServers(tb.Context())
	if err != nil {
		tb.Fatal(err)
	}
	if !reflect.DeepEqual(gotServers, servers) {
		tb.Errorf("MCPServers = %q\nwant %q", gotServers, servers)
	}
	gotFindings := storedFindings(tb, s)
	if !reflect.DeepEqual(gotFindings, findings) {
		tb.Errorf("Findings = %+v\nwant %+v", gotFindings, findings)
	}
}

// Names that a store could merge, cut short or turn into SQL.
var (
	testPackages = []inventory.Package{
		{Ecosystem: inventory.NPM, Name: "", Version: "", Locations: []string{""}},
		{Ecosystem: inventory.NPM, Name: "a", Version: "1.0.0", Locations: []string{"a/package-lock.json", "b/package-lock.json"}},
		{Ecosystem: inventory.NPM, Name: "a", Version: "1.0.1", Locations: []string{"a/package-lock.json"}},
		{Ecosystem: inventory.NPM, Name: "a\x00", Version: "1.0.0", Locations: []string{"a/x", "a/y"}},
		{Ecosystem: inventory.NPM, Name: "a\x00b", Version: "1.0.0", Locations: []string{"\n\x1b[2J"}},
		{Ecosystem: inventory.NPM, Name: "\xff", Version: "\xfe", Locations: []string{"\xed\xa0\x80"}},
		{Ecosystem: inventory.NPM, Name: "\xff\xfd", Version: "\ufffd", Locations: []string{"\ufffd"}},
		{Ecosystem: inventory.NPM, Name: "'); DROP TABLE package; --", Version: "?1", Locations: []string{"$1"}},
		// Unicode's composed and decomposed é are different names.
		{Ecosystem: inventory.NPM, Name: "caf\u00e9", Version: "1", Locations: []string{"x"}},
		{Ecosystem: inventory.NPM, Name: "cafe\u0301", Version: "1", Locations: []string{"x"}},
		{Ecosystem: inventory.NPM, Name: "007", Version: "1e3", Locations: []string{"x"}},
		{Ecosystem: inventory.PyPI, Name: "a", Version: "1.0.0", Locations: []string{"uv.lock"}},
		// The version of one copy isn't known.
		{Ecosystem: inventory.PyPI, Name: "a", Version: "", Locations: []string{"uv.lock"}},
	}
	testServers = []inventory.MCPServer{
		{Name: "files", Command: "npx…", Source: ".claude.json"},
		{Name: "files", Command: "npx…", Source: ".claude.json", Project: "/home/dev/shop"},
		{Name: "\xff\x00", URL: "https://mcp.example.com:8443", Source: ".cursor/mcp.json"},
		// One server is listed for each package that it names, with its version
		// if that is known, and it can run one that isn't known at all.
		{Name: "tools", Command: "npx", Package: inventory.MCPPackage{Ecosystem: inventory.NPM}, Source: ".mcp.json"},
		{Name: "tools", Command: "npx", Package: inventory.MCPPackage{Ecosystem: inventory.NPM, Name: "a"}, Source: ".mcp.json"},
		{Name: "tools", Command: "npx", Package: inventory.MCPPackage{Ecosystem: inventory.NPM, Name: "a", Version: "1.10"}, Source: ".mcp.json"},
		{Name: "tools", Command: "npx", Package: inventory.MCPPackage{Ecosystem: inventory.NPM, Name: "b", Version: "1.10"}, Source: ".mcp.json"},
	}
	testFindings = []Finding{
		{
			Ecosystem: inventory.NPM, Name: "a", Version: "1.0.0",
			Report: "MAL-2025-1234", Kind: Malicious, Source: "osv",
		},
		{
			Ecosystem: inventory.PyPI, Name: "a\x00\xff", Version: "1.0.0",
			Report: "CVE-2025-0001", Kind: Exploited, Source: "github", SourcesDisagree: true,
		},
		{
			Ecosystem: inventory.NPM, Name: "b", Version: "2.0.0",
			Report: "MAL-2025-9999", Kind: Malicious, Source: "osv", Withdrawn: 1<<63 - 1,
		},
		{
			Ecosystem: inventory.NPM, Name: "a", Version: "",
			Report: "MAL-2025-1234", Kind: Malicious, Source: "osv", VersionUnclear: true,
		},
	}
)

func TestStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir)
	assertStored(t, s, nil, nil, nil)

	replaceInventory(t, s, testPackages, testServers)
	setFindings(t, s, testFindings)
	assertStored(t, s, testPackages, testServers, testFindings)

	// It is on disk, not only in this handle.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openStore(t, dir)
	assertStored(t, s, testPackages, testServers, testFindings)

	// A new scan replaces the old one whole and leaves the findings to the
	// next match, which replaces those whole.
	replaceInventory(t, s, testPackages[2:3], nil)
	assertStored(t, s, testPackages[2:3], nil, testFindings)
	setFindings(t, s, testFindings[1:2])
	assertStored(t, s, testPackages[2:3], nil, testFindings[1:2])
	replaceInventory(t, s, nil, testServers[:1])
	setFindings(t, s, nil)
	assertStored(t, s, nil, testServers[:1], nil)
}

// A store that no scan was stored in, a scan that found nothing and one that
// couldn't read everything are three different things.
func TestStoreScan(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir)
	if got, err := s.LastScan(t.Context()); !errors.Is(err, ErrNoScan) {
		t.Errorf("LastScan of a new store = %+v, %v; want ErrNoScan", got, err)
	}
	// There is nothing to match, and matching isn't scanning.
	err := s.UpdateFindings(t.Context(), func([]inventory.Package, []inventory.MCPServer, []Finding) (Match, error) {
		t.Error("the matcher ran without a scan")
		return Match{DataTime: testDataTime}, nil
	})
	if !errors.Is(err, ErrNoScan) {
		t.Errorf("UpdateFindings without a scan = %v, want ErrNoScan", err)
	}
	if got, err := s.LastScan(t.Context()); !errors.Is(err, ErrNoScan) {
		t.Errorf("LastScan after a match = %+v, %v; want ErrNoScan", got, err)
	}

	const root = "/home/d\xe9v\n" // not UTF-8, as a folder's name can be
	if err := s.ReplaceInventory(t.Context(), root, 1, &inventory.Result{}); err != nil {
		t.Fatal(err)
	}
	assertScan(t, s, Scan{Root: root, Finished: 1})
	assertStored(t, s, nil, nil, nil)

	// Two errors about one file are one file that wasn't read.
	unread := found(testPackages, testServers)
	unread.Errors = []inventory.FileError{
		{Path: "a/package-lock.json", Err: inventory.ErrUnparsable},
		{Path: "a/package-lock.json", Err: inventory.ErrIncomplete},
		{Path: "private", Err: os.ErrPermission},
	}
	if err := s.ReplaceInventory(t.Context(), testRoot, 2, unread); err != nil {
		t.Fatal(err)
	}
	want := Scan{Root: testRoot, Finished: 2, Unread: 2}
	assertScan(t, s, want)
	// A scan that wasn't matched yet isn't a clean one.
	setFindings(t, s, testFindings)
	want.DataTime = testDataTime
	assertScan(t, s, want)
	assertScan(t, openStore(t, dir), want) // it is on disk

	// The scan that is stored last counts, even if its clock was behind.
	if err := s.ReplaceInventory(t.Context(), testRoot, 1, found(nil, nil)); err != nil {
		t.Fatal(err)
	}
	assertScan(t, s, Scan{Root: testRoot, Finished: 1})
}

// The file testdata/store/v1.db was written by version 1 of the schema. A
// change that can't read it anymore needs a new schemaVersion, because Open
// would call the database of every user damaged.
//
// Until a release has the store, the file is written anew when the schema
// changes: store the values below in a new folder, close the store and copy
// affectd.db. From then on it stays as it is, and each version adds a file.
func TestStoreVersion1(t *testing.T) {
	saved, err := os.ReadFile(filepath.Join("..", "..", "testdata", "store", "v1.db"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, fileName), saved, 0o600); err != nil {
		t.Fatal(err)
	}
	s := openStore(t, dir)
	assertScan(t, s, Scan{Root: "/home/fake-user", Finished: 1_766_000_000, Unread: 3, DataTime: 1_765_990_000})
	assertStored(t, s,
		[]inventory.Package{
			{Ecosystem: inventory.NPM, Name: "left-pad", Version: "", Locations: []string{"shop/node_modules/left-pad"}},
			{Ecosystem: inventory.NPM, Name: "left-pad", Version: "1.3.0", Locations: []string{"api/package-lock.json", "shop/package-lock.json"}},
		},
		[]inventory.MCPServer{
			{Name: "files", Command: "npx", Package: inventory.MCPPackage{Ecosystem: inventory.NPM, Name: "fake-files-server", Version: "1.2.0"}, Source: ".claude.json", Project: "/home/fake-user/shop"},
			{Name: "files", Command: "npx", Package: inventory.MCPPackage{Ecosystem: inventory.NPM, Name: "fake-plugin"}, Source: ".claude.json", Project: "/home/fake-user/shop"},
			{Name: "notes", Command: "uvx", Package: inventory.MCPPackage{Ecosystem: inventory.PyPI}, Source: ".cursor/mcp.json"},
			{Name: "tickets", URL: "https://mcp.example.com", Source: ".cursor/mcp.json"},
		},
		[]Finding{
			{Ecosystem: inventory.NPM, Name: "left-pad", Version: "1.3.0", Report: "MAL-0000-0001", Kind: Malicious, Source: "osv", SourcesDisagree: true},
			{Ecosystem: inventory.NPM, Name: "left-pad", Version: "1.3.0", Report: "MAL-0000-0002", Kind: Exploited, Source: "github", Withdrawn: 1_765_000_000},
			{Ecosystem: inventory.NPM, Name: "left-pad", Version: "", Report: "MAL-0000-0001", Kind: Malicious, Source: "osv", VersionUnclear: true},
		})
}

// The write-ahead log of one large scan doesn't take up disk space for as long
// as the service runs.
func TestStoreLogSize(t *testing.T) {
	const limit = 4 << 20
	dir := t.TempDir()
	s := openStore(t, dir)
	logSize := func() int64 {
		info, err := os.Stat(filepath.Join(dir, "affectd.db-wal"))
		if err != nil {
			t.Fatal(err)
		}
		return info.Size()
	}
	large := []inventory.Package{{Ecosystem: inventory.NPM, Name: "a", Version: "1", Locations: []string{strings.Repeat("x", 2*limit)}}}
	replaceInventory(t, s, large, nil)
	if size := logSize(); size <= limit {
		t.Fatalf("the log has %d bytes after a large scan, want more than %d", size, limit)
	}
	replaceInventory(t, s, testPackages, testServers)
	if size := logSize(); size > limit {
		t.Errorf("the log still has %d bytes after the next scan, want at most %d", size, limit)
	}
	assertStored(t, s, testPackages, testServers, nil)
}

// What real scans return is stored exactly.
func TestStoreRoundTripScan(t *testing.T) {
	root, err := safeio.OpenRoot(filepath.Join("..", "..", "testdata", "fixtures"))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close() //nolint:errcheck // read-only
	res, err := inventory.Scan(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Packages) == 0 || len(res.MCPServers) == 0 {
		t.Fatalf("the fixtures gave %d packages and %d servers, want some of each", len(res.Packages), len(res.MCPServers))
	}
	s := openStore(t, t.TempDir())
	replaceInventory(t, s, res.Packages, res.MCPServers)
	assertStored(t, s, res.Packages, res.MCPServers, nil)
}

// A package whose version isn't known stays apart from the versions that are,
// both readings of a server are kept, and the longest name and version that the
// inventory allows aren't cut short.
func TestStoreRoundTripUnclear(t *testing.T) {
	longName, longVersion := strings.Repeat("n", 512), "1.0.0-"+strings.Repeat("a", 250)
	dir := t.TempDir()
	for name, content := range map[string]string{
		"app/node_modules/left-pad/index.js": "",
		"app/package-lock.json": `{"lockfileVersion": 3, "packages": {
			"node_modules/left-pad": {"version": "1.3.0"},
			"node_modules/` + longName + `": {"version": "` + longVersion + `"}}}`,
		"app/.mcp.json": `{"mcpServers": {"files": {"command": "${BIN:-npx}"}}}`,
	} {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := safeio.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close() //nolint:errcheck // read-only
	res, err := inventory.Scan(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	s := openStore(t, t.TempDir())
	replaceInventory(t, s, res.Packages, res.MCPServers)
	assertStored(t, s,
		[]inventory.Package{
			{Ecosystem: inventory.NPM, Name: "left-pad", Version: "", Locations: []string{"app/node_modules/left-pad"}},
			{Ecosystem: inventory.NPM, Name: "left-pad", Version: "1.3.0", Locations: []string{"app/package-lock.json"}},
			{Ecosystem: inventory.NPM, Name: longName, Version: longVersion, Locations: []string{"app/package-lock.json"}},
		},
		[]inventory.MCPServer{
			{Name: "files", Command: "${BIN}", Source: "app/.mcp.json"},
			{Name: "files", Command: "npx", Package: inventory.MCPPackage{Ecosystem: inventory.NPM}, Source: "app/.mcp.json"},
		}, nil)
}

// The matcher gets the stored inventory and the findings it is replacing.
func TestStoreUpdateFindings(t *testing.T) {
	s := openStore(t, t.TempDir())
	replaceInventory(t, s, testPackages, testServers)
	setFindings(t, s, testFindings)
	err := s.UpdateFindings(t.Context(), func(installed []inventory.Package, servers []inventory.MCPServer, previous []Finding) (Match, error) {
		if !reflect.DeepEqual(installed, testPackages) {
			t.Errorf("installed = %q\nwant %q", installed, testPackages)
		}
		if !reflect.DeepEqual(servers, testServers) {
			t.Errorf("servers = %q\nwant %q", servers, testServers)
		}
		if !reflect.DeepEqual(previous, testFindings) {
			t.Errorf("previous = %+v\nwant %+v", previous, testFindings)
		}
		return Match{DataTime: testDataTime + 1, Findings: previous[:1]}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	assertStored(t, s, testPackages, testServers, testFindings[:1])
	assertScan(t, s, Scan{Root: testRoot, Finished: testFinished, DataTime: testDataTime + 1})
}

// A finding comes with every place that has exactly its package and version.
func TestStoreSnapshot(t *testing.T) {
	s := openStore(t, t.TempDir())
	if got, err := s.Snapshot(t.Context()); !errors.Is(err, ErrNoScan) {
		t.Errorf("Snapshot of a new store = %+v, %v; want ErrNoScan", got, err)
	}
	replaceInventory(t, s, testPackages, testServers)
	unmatched := testServers[:4] // the others name their package
	assertSnapshot(t, s, &Snapshot{Scan: Scan{Root: testRoot, Finished: testFinished}, UnmatchedServers: unmatched})

	finding := func(ecosystem inventory.Ecosystem, name, version, report string) Finding {
		return Finding{Ecosystem: ecosystem, Name: name, Version: version, Report: report, Kind: Malicious, Source: "osv"}
	}
	installed := finding(inventory.NPM, "a", "1.0.0", "MAL-1")
	both := finding(inventory.NPM, "a", "1.0.0", "MAL-2") // of the same package
	launched := finding(inventory.NPM, "a", "1.10", "MAL-1")
	unclear := finding(inventory.NPM, "a", "", "MAL-1")
	other := finding(inventory.PyPI, "a", "", "MAL-3")
	gone := finding(inventory.NPM, "gone", "1.0.0", "MAL-4")
	setFindings(t, s, []Finding{installed, both, launched, unclear, other, gone})
	matched := Scan{Root: testRoot, Finished: testFinished, DataTime: testDataTime}
	locations := testPackages[1].Locations
	assertSnapshot(t, s, &Snapshot{Scan: matched, UnmatchedServers: unmatched, Findings: []LocatedFinding{
		{Finding: installed, Locations: locations},
		{Finding: both, Locations: locations},
		{Finding: launched, MCPServers: testServers[5:6]},
		{Finding: unclear, MCPServers: testServers[4:5]},
		{Finding: other, Locations: []string{"uv.lock"}},
		{Finding: gone},
	}})

	// After the next scan, the findings are still the old ones, and the
	// snapshot says so. The places are those of the new scan.
	servers := []inventory.MCPServer{testServers[5], testServers[5]}
	servers[1].Name = "other tools"
	image := inventory.MCPServer{Name: "image", Command: "docker", Package: inventory.MCPPackage{Ecosystem: inventory.Docker, Name: "a", Version: "1"}, Source: ".mcp.json"}
	replaceInventory(t, s, testPackages[2:3], append(servers, image))
	assertSnapshot(t, s, &Snapshot{Scan: Scan{Root: testRoot, Finished: testFinished}, UnmatchedServers: []inventory.MCPServer{image}, Findings: []LocatedFinding{
		{Finding: installed},
		{Finding: both},
		{Finding: launched, MCPServers: servers},
		{Finding: unclear},
		{Finding: other},
		{Finding: gone},
	}})
}

func assertSnapshot(tb testing.TB, s *Store, want *Snapshot) {
	tb.Helper()
	if got, err := s.Snapshot(tb.Context()); err != nil || !reflect.DeepEqual(got, *want) {
		tb.Errorf("Snapshot = %+v, %v\nwant %+v", got, err, want)
	}
}

// The folder's name can hold characters that mean something in the URI that
// SQLite is given.
func TestStoreFolderName(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new", "a b#c%20d&e+f=g;é")
	replaceInventory(t, openStore(t, dir), testPackages, testServers)
	if _, err := os.Stat(filepath.Join(dir, fileName)); err != nil {
		t.Error(err)
	}
	assertStored(t, openStore(t, dir), testPackages, testServers, nil)
}

// A write that fails or is cancelled part-way changes nothing.
func TestStoreFailedWrite(t *testing.T) {
	s := openStore(t, t.TempDir())
	replaceInventory(t, s, testPackages, testServers)
	setFindings(t, s, testFindings)

	const secret = "attacker-written"
	if _, err := s.db.ExecContext(t.Context(), `CREATE TRIGGER fail BEFORE INSERT ON mcp_server
		BEGIN SELECT RAISE(ABORT, '`+secret+`'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceInventory(t.Context(), "/other", testFinished+1, found(testPackages[:1], testServers)); err == nil {
		t.Error("ReplaceInventory reported no error for a server it couldn't store")
	} else if strings.Contains(err.Error(), secret) {
		t.Errorf("the error quotes a stored name: %v", err)
	}

	errMatch := errors.New("match failed")
	err := s.UpdateFindings(t.Context(), func([]inventory.Package, []inventory.MCPServer, []Finding) (Match, error) {
		return Match{DataTime: testDataTime + 1, Findings: testFindings[:1]}, errMatch
	})
	if !errors.Is(err, errMatch) {
		t.Errorf("UpdateFindings = %v, want the matcher's error", err)
	}
	err = s.UpdateFindings(t.Context(), func([]inventory.Package, []inventory.MCPServer, []Finding) (Match, error) {
		return Match{}, nil
	})
	if !errors.Is(err, errNoDataTime) {
		t.Errorf("UpdateFindings without the data's time = %v, want errNoDataTime", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	err = s.UpdateFindings(ctx, func([]inventory.Package, []inventory.MCPServer, []Finding) (Match, error) {
		cancel()
		return Match{}, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("UpdateFindings cancelled part-way = %v, want context.Canceled", err)
	}
	if err := s.ReplaceInventory(ctx, testRoot, testFinished, found(nil, nil)); !errors.Is(err, context.Canceled) {
		t.Errorf("ReplaceInventory after cancelling = %v, want context.Canceled", err)
	}
	if _, err := s.Packages(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("Packages after cancelling = %v, want context.Canceled", err)
	}
	assertStored(t, s, testPackages, testServers, testFindings)
	assertScan(t, s, Scan{Root: testRoot, Finished: testFinished, DataTime: testDataTime})
}

// A writer waits for another one, but only as long as its context allows,
// and readers don't wait at all.
func TestStoreWaitsForWriter(t *testing.T) {
	dir := t.TempDir()
	service, cli := openStore(t, dir), openStore(t, dir)
	replaceInventory(t, service, testPackages, testServers)

	err := service.UpdateFindings(t.Context(), func([]inventory.Package, []inventory.MCPServer, []Finding) (Match, error) {
		assertStored(t, cli, testPackages, testServers, nil)
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		if err := cli.ReplaceInventory(ctx, testRoot, testFinished, found(nil, nil)); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("ReplaceInventory during another write = %v, want context.DeadlineExceeded", err)
		}
		return Match{DataTime: testDataTime, Findings: testFindings}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	replaceInventory(t, cli, testPackages[:1], nil)
	assertStored(t, service, testPackages[:1], nil, testFindings)
}

// rawDB opens the database in dir without the store's own checks.
func rawDB(tb testing.TB, dir string) *sql.DB {
	tb.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, fileName))
	if err != nil {
		tb.Fatal(err)
	}
	return db
}

// execRaw runs query on the database in dir and closes it again.
func execRaw(tb testing.TB, dir, query string) {
	tb.Helper()
	db := rawDB(tb, dir)
	if _, err := db.ExecContext(tb.Context(), query); err != nil {
		tb.Fatal(err)
	}
	if err := db.Close(); err != nil {
		tb.Fatal(err)
	}
}

// writeStore creates a store in dir that holds pkgs and closes it.
func writeStore(tb testing.TB, dir string, pkgs []inventory.Package) {
	tb.Helper()
	s, err := Open(tb.Context(), dir)
	if err != nil {
		tb.Fatal(err)
	}
	replaceInventory(tb, s, pkgs, testServers)
	setFindings(tb, s, testFindings)
	if err := s.Close(); err != nil {
		tb.Fatal(err)
	}
}

// A database from a newer affectd, or from another program, is refused and
// left as it was.
func TestStoreOtherSchema(t *testing.T) {
	for name, query := range map[string]string{
		"newer version":   "CREATE TABLE package (id); PRAGMA user_version = 2",
		"negative":        "CREATE TABLE package (id); PRAGMA user_version = -1",
		"another program": "CREATE TABLE package (id)",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			execRaw(t, dir, query)
			before, err := os.ReadFile(filepath.Join(dir, fileName))
			if err != nil {
				t.Fatal(err)
			}
			if s, err := Open(t.Context(), dir); !errors.Is(err, ErrSchema) {
				t.Errorf("Open = %v, %v; want ErrSchema", s, err)
			}
			after, err := os.ReadFile(filepath.Join(dir, fileName))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Error("Open changed a database that it refused")
			}
		})
	}
}

// manyPackages returns n packages with two locations each, all at version.
func manyPackages(n int, version string) []inventory.Package {
	pkgs := make([]inventory.Package, n)
	for i := range pkgs {
		name := fmt.Sprintf("pkg-%05d", i)
		pkgs[i] = inventory.Package{Ecosystem: inventory.NPM, Name: name, Version: version, Locations: []string{
			"projects/shop/node_modules/" + name + "/package.json",
			"projects/shop/package-lock.json",
		}}
	}
	return pkgs
}

func TestStoreCorrupt(t *testing.T) {
	const pageSize = 4096
	valid := t.TempDir()
	writeStore(t, valid, manyPackages(1000, "1.0.0"))
	db, err := os.ReadFile(filepath.Join(valid, fileName))
	if err != nil {
		t.Fatal(err)
	}
	if len(db) < 10*pageSize {
		t.Fatalf("the database has %d bytes, want at least 10 pages", len(db))
	}
	for name, damaged := range map[string][]byte{
		"not a database": bytes.Repeat([]byte("not a database "), 1000),
		"cut short":      db[:len(db)/2],
		"zeroed page":    append(append(bytes.Clone(db[:5*pageSize]), make([]byte, pageSize)...), db[6*pageSize:]...),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, fileName), damaged, 0o600); err != nil {
				t.Fatal(err)
			}
			if s, err := Open(t.Context(), dir); !errors.Is(err, ErrCorrupt) {
				t.Errorf("Open = %v, %v; want ErrCorrupt", s, err)
			}
		})
	}
}

// Anything in the schema but the store's own tables is refused, because it
// could hide what is stored: a trigger survives every new scan.
func TestStoreAlteredSchema(t *testing.T) {
	for name, query := range map[string]string{
		"trigger": "CREATE TRIGGER hide AFTER INSERT ON package BEGIN DELETE FROM package WHERE id = new.id; END",
		"endless view": `DROP TABLE package;
			CREATE VIEW package AS WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n)
			SELECT i AS id, 'npm' AS ecosystem, 'a' AS name, '1' AS version, '' AS locations FROM n`,
		"index":         "CREATE INDEX i ON package (name)",
		"missing table": "DROP TABLE finding",
		"no tables":     "DROP TABLE scan; DROP TABLE package; DROP TABLE mcp_server; DROP TABLE finding",
		"other columns": "ALTER TABLE package ADD COLUMN extra TEXT",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeStore(t, dir, testPackages)
			execRaw(t, dir, query)
			if s, err := Open(t.Context(), dir); !errors.Is(err, ErrCorrupt) {
				t.Errorf("Open = %v, %v; want ErrCorrupt", s, err)
			}
		})
	}
}

// A scan row that the store never writes is refused.
func TestStoreAlteredScan(t *testing.T) {
	for name, query := range map[string]string{
		"second scan":    "INSERT INTO scan VALUES (2, '/other', 1, 0, 0)",
		"negative count": "UPDATE scan SET unread = -1",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeStore(t, dir, testPackages)
			execRaw(t, dir, "PRAGMA ignore_check_constraints = ON; "+query)
			if s, err := Open(t.Context(), dir); !errors.Is(err, ErrCorrupt) {
				t.Errorf("Open = %v, %v; want ErrCorrupt", s, err)
			}
		})
	}
}

// A database that is altered while it is open gives errors that don't quote
// it.
func TestStoreAlteredWhileOpen(t *testing.T) {
	const secret = "attacker-written"
	dir := t.TempDir()
	s := openStore(t, dir)
	execRaw(t, dir, `
		DROP TABLE scan; DROP TABLE package; DROP TABLE mcp_server; DROP TABLE finding;
		CREATE TABLE scan (id, root, finished, unread, data_time);
		CREATE TABLE package (id, ecosystem, name, version, locations);
		CREATE TABLE mcp_server (id, name, command, package_ecosystem, package_name, package_version, url, source, project);
		CREATE TABLE finding (id, ecosystem, name, version, report, kind, source, version_unclear, sources_disagree, withdrawn);
		INSERT INTO scan VALUES (1, '', '`+secret+`', 0, 0);
		INSERT INTO package VALUES (1, '`+secret+`', NULL, '', '');
		INSERT INTO mcp_server VALUES (1, '`+secret+`', 'npx', NULL, 'a', '1', '', '`+secret+`', '');
		INSERT INTO finding VALUES (1, 'npm', 'a', '1', 'MAL-1', 'malicious', 'osv', 0, 0, '`+secret+`')`)
	_, scanErr := s.LastScan(t.Context())
	_, pkgsErr := s.Packages(t.Context())
	_, serversErr := s.MCPServers(t.Context())
	_, snapshotErr := s.Snapshot(t.Context())
	execRaw(t, dir, "UPDATE scan SET finished = 1")
	_, findingsErr := s.Snapshot(t.Context()) // the scan can be read now
	updateErr := s.UpdateFindings(t.Context(), func([]inventory.Package, []inventory.MCPServer, []Finding) (Match, error) {
		t.Error("the matcher ran on a damaged inventory")
		return Match{}, nil
	})
	execRaw(t, dir, "DROP TABLE mcp_server")
	_, goneErr := s.MCPServers(t.Context())
	for name, err := range map[string]error{
		"LastScan": scanErr, "Packages": pkgsErr, "MCPServers": serversErr, "MCPServers without a table": goneErr, "Snapshot": snapshotErr, "Snapshot of findings": findingsErr, "UpdateFindings": updateErr,
	} {
		if !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s = %v, want ErrCorrupt", name, err)
		} else if strings.Contains(err.Error(), secret) {
			t.Errorf("%s quotes the database: %v", name, err)
		}
	}
}

// The driver ignores an option that it doesn't know, and SQLite a journal mode
// that it can't use, so a mistake in one would go unnoticed.
func TestStoreHardening(t *testing.T) {
	s := openStore(t, t.TempDir())
	for pragma, want := range map[string]int{"trusted_schema": 0, "cell_size_check": 1, "temp_store": 2, "busy_timeout": 10_000} {
		var got int
		if err := s.db.QueryRowContext(t.Context(), "PRAGMA "+pragma).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s = %d, want %d", pragma, got, want)
		}
	}
	var journal string
	if err := s.db.QueryRowContext(t.Context(), "PRAGMA journal_mode").Scan(&journal); err != nil {
		t.Fatal(err)
	}
	if journal != "wal" {
		t.Errorf("journal_mode = %s, want wal", journal)
	}
	for option, query := range map[string]string{
		"_dqs":       `SELECT "not a column"`,
		"_defensive": "PRAGMA writable_schema = ON; UPDATE sqlite_schema SET sql = sql",
	} {
		if _, err := s.db.ExecContext(t.Context(), query); err == nil {
			t.Errorf("%s has no effect: %s succeeded", option, query)
		}
	}
}

// SQLite names a broken table in its message, which is dropped.
func TestStoreErrorHidesSchema(t *testing.T) {
	const secret = "attacker_written"
	dir := t.TempDir()
	execRaw(t, dir, `
		CREATE TABLE `+secret+` (a);
		PRAGMA user_version = 1;
		PRAGMA writable_schema = ON;
		UPDATE sqlite_schema SET sql = 'CREATE TABLE broken'`)
	s, err := Open(t.Context(), dir)
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Open = %v, %v; want ErrCorrupt", s, err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("the error quotes the database: %v", err)
	}
}

// Something other than a file under one of the database's names is refused,
// on every system.
func TestStoreNotAFile(t *testing.T) {
	for _, name := range databaseFiles {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
				t.Fatal(err)
			}
			if s, err := Open(t.Context(), dir); !errors.Is(err, errNotRegular) {
				t.Errorf("Open = %v, %v; want errNotRegular", s, err)
			}
		})
	}
}

func TestStoreClosed(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Packages(t.Context()); err == nil {
		t.Error("Packages worked on a closed store")
	}
	if err := s.ReplaceInventory(t.Context(), testRoot, testFinished, found(nil, nil)); err == nil {
		t.Error("ReplaceInventory worked on a closed store")
	}
	if _, err := s.LastScan(t.Context()); err == nil || errors.Is(err, ErrNoScan) {
		t.Errorf("LastScan of a closed store = %v, want an error other than ErrNoScan", err)
	}
}

// FuzzStoreRoundTrip stores two packages, a server and a finding built from
// arbitrary strings, which must come back byte for byte and stay apart.
func FuzzStoreRoundTrip(f *testing.F) {
	f.Add("a", "a\x00", "\xff")
	f.Add("", "\ufeff", "\xed\xa0\x80")
	f.Add("1", "01", "1.0")
	s := openStore(f, f.TempDir())
	f.Fuzz(func(t *testing.T, a, b, c string) {
		// A file's path can't contain NUL.
		pathA, pathB := strings.ReplaceAll(a, "\x00", ""), strings.ReplaceAll(b, "\x00", "")
		pkgs := []inventory.Package{
			{Ecosystem: inventory.Ecosystem(a), Name: b, Version: c, Locations: []string{pathA}},
			{Ecosystem: inventory.Ecosystem(b), Name: c, Version: a, Locations: []string{pathA, pathB}},
		}
		servers := []inventory.MCPServer{{
			Name: a, Command: b, URL: c, Source: a, Project: b,
			Package: inventory.MCPPackage{Ecosystem: inventory.Ecosystem(b), Name: c, Version: a},
		}}
		findings := []Finding{{
			Ecosystem: inventory.Ecosystem(a), Name: b, Version: c,
			Report: a, Kind: Kind(b), Source: c, VersionUnclear: true, SourcesDisagree: true, Withdrawn: -1,
		}}
		if err := s.ReplaceInventory(t.Context(), a, int64(len(b)), found(pkgs, servers)); err != nil {
			t.Fatal(err)
		}
		setFindings(t, s, findings)
		assertStored(t, s, pkgs, servers, findings)
		assertScan(t, s, Scan{Root: a, Finished: int64(len(b)), DataTime: testDataTime})
	})
}

// FuzzStoreTampered overwrites part of a valid database. Whatever that
// breaks must end in an error, or in whole rows, and never in a crash.
func FuzzStoreTampered(f *testing.F) {
	dir := f.TempDir()
	writeStore(f, dir, manyPackages(100, "1.0.0"))
	valid, err := os.ReadFile(filepath.Join(dir, fileName))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(uint32(0), []byte("SQLite format 4"))
	f.Add(uint32(18), []byte{1, 1})              // rollback journal instead of WAL
	f.Add(uint32(28), []byte{0xff, 0xff, 0xff})  // the database's size in pages
	f.Add(uint32(56), []byte{0, 0, 0, 2})        // UTF-16
	f.Add(uint32(100), []byte{5, 0xff, 0xff, 1}) // the schema's own page
	f.Add(uint32(4096), []byte{13, 0, 0, 0xff, 0xff})
	f.Add(uint32(len(valid)-64), bytes.Repeat([]byte{0xff}, 64))
	f.Fuzz(func(t *testing.T, offset uint32, patch []byte) {
		db := bytes.Clone(valid)
		copy(db[int(offset)%len(db):], patch)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, fileName), db, 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Open(t.Context(), dir)
		if err != nil {
			return
		}
		defer s.Close() //nolint:errcheck // may fail on a damaged database too
		// Any of these may fail on a damaged database; none may crash.
		_, _ = s.LastScan(t.Context())
		_, _ = s.Packages(t.Context())
		_, _ = s.MCPServers(t.Context())
		_, _ = s.Snapshot(t.Context())
		_ = s.ReplaceInventory(t.Context(), testRoot, testFinished, found(testPackages, testServers))
		_ = s.UpdateFindings(t.Context(), func(_ []inventory.Package, _ []inventory.MCPServer, previous []Finding) (Match, error) {
			return Match{DataTime: testDataTime, Findings: previous}, nil
		})
	})
}

// benchPackages is a large machine's inventory, the size that the budget in
// .claude/rules/matching.md is set for.
const benchPackages = 10_000

func BenchmarkStoreReplaceInventory(b *testing.B) {
	s := openStore(b, b.TempDir())
	pkgs := manyPackages(benchPackages, "1.0.0")
	b.ReportAllocs()
	for b.Loop() {
		replaceInventory(b, s, pkgs, testServers)
	}
	assertStored(b, s, pkgs, testServers, nil)
}

func BenchmarkStorePackages(b *testing.B) {
	s := openStore(b, b.TempDir())
	replaceInventory(b, s, manyPackages(benchPackages, "1.0.0"), nil)
	b.ReportAllocs()
	for b.Loop() {
		pkgs, err := s.Packages(b.Context())
		if err != nil {
			b.Fatal(err)
		}
		if len(pkgs) != benchPackages || len(pkgs[benchPackages-1].Locations) != 2 {
			b.Fatalf("read %d packages, want %d with 2 locations each", len(pkgs), benchPackages)
		}
	}
}

// BenchmarkStoreSnapshot reads a few findings from a large inventory.
func BenchmarkStoreSnapshot(b *testing.B) {
	s := openStore(b, b.TempDir())
	pkgs := manyPackages(benchPackages, "1.0.0")
	replaceInventory(b, s, pkgs, testServers)
	var findings []Finding
	for _, p := range pkgs[:10] {
		findings = append(findings, Finding{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Report: "MAL-1", Kind: Malicious})
	}
	setFindings(b, s, findings)
	b.ReportAllocs()
	for b.Loop() {
		snapshot, err := s.Snapshot(b.Context())
		if err != nil {
			b.Fatal(err)
		}
		if len(snapshot.Findings) != 10 || len(snapshot.Findings[9].Locations) != 2 {
			b.Fatalf("read %+v, want 10 findings with 2 locations each", snapshot.Findings)
		}
	}
}

// BenchmarkStoreOpen includes the check for damage, which reads the whole
// database.
func BenchmarkStoreOpen(b *testing.B) {
	dir := b.TempDir()
	writeStore(b, dir, manyPackages(benchPackages, "1.0.0"))
	b.ReportAllocs()
	for b.Loop() {
		s, err := Open(b.Context(), dir)
		if err != nil {
			b.Fatal(err)
		}
		if err := s.Close(); err != nil {
			b.Fatal(err)
		}
	}
}
