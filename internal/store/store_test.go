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

func replaceInventory(tb testing.TB, s *Store, pkgs []inventory.Package, servers []inventory.MCPServer) {
	tb.Helper()
	if err := s.ReplaceInventory(tb.Context(), pkgs, servers); err != nil {
		tb.Fatal(err)
	}
}

func setFindings(tb testing.TB, s *Store, findings []Finding) {
	tb.Helper()
	err := s.UpdateFindings(tb.Context(), func([]inventory.Package, []Finding) ([]Finding, error) {
		return findings, nil
	})
	if err != nil {
		tb.Fatal(err)
	}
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
	gotFindings, err := s.Findings(tb.Context())
	if err != nil {
		tb.Fatal(err)
	}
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
			Report: "MAL-2025-1234", Kind: Malicious, Source: "osv",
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
	longName, longVersion := strings.Repeat("n", 512), strings.Repeat("1", 256)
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
			{Name: "files", Command: "npx", Source: "app/.mcp.json"},
		}, nil)
}

// The matcher gets the stored inventory and the findings it is replacing.
func TestStoreUpdateFindings(t *testing.T) {
	s := openStore(t, t.TempDir())
	replaceInventory(t, s, testPackages, testServers)
	setFindings(t, s, testFindings)
	err := s.UpdateFindings(t.Context(), func(installed []inventory.Package, previous []Finding) ([]Finding, error) {
		if !reflect.DeepEqual(installed, testPackages) {
			t.Errorf("installed = %q\nwant %q", installed, testPackages)
		}
		if !reflect.DeepEqual(previous, testFindings) {
			t.Errorf("previous = %+v\nwant %+v", previous, testFindings)
		}
		return previous[:1], nil
	})
	if err != nil {
		t.Fatal(err)
	}
	assertStored(t, s, testPackages, testServers, testFindings[:1])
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
	if err := s.ReplaceInventory(t.Context(), testPackages[:1], testServers); err == nil {
		t.Error("ReplaceInventory reported no error for a server it couldn't store")
	} else if strings.Contains(err.Error(), secret) {
		t.Errorf("the error quotes a stored name: %v", err)
	}

	errMatch := errors.New("match failed")
	err := s.UpdateFindings(t.Context(), func([]inventory.Package, []Finding) ([]Finding, error) {
		return testFindings[:1], errMatch
	})
	if !errors.Is(err, errMatch) {
		t.Errorf("UpdateFindings = %v, want the matcher's error", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	err = s.UpdateFindings(ctx, func([]inventory.Package, []Finding) ([]Finding, error) {
		cancel()
		return nil, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("UpdateFindings cancelled part-way = %v, want context.Canceled", err)
	}
	if err := s.ReplaceInventory(ctx, nil, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("ReplaceInventory after cancelling = %v, want context.Canceled", err)
	}
	if _, err := s.Packages(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("Packages after cancelling = %v, want context.Canceled", err)
	}
	assertStored(t, s, testPackages, testServers, testFindings)
}

// A writer waits for another one, but only as long as its context allows,
// and readers don't wait at all.
func TestStoreWaitsForWriter(t *testing.T) {
	dir := t.TempDir()
	service, cli := openStore(t, dir), openStore(t, dir)
	replaceInventory(t, service, testPackages, testServers)

	err := service.UpdateFindings(t.Context(), func([]inventory.Package, []Finding) ([]Finding, error) {
		assertStored(t, cli, testPackages, testServers, nil)
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		if err := cli.ReplaceInventory(ctx, nil, nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("ReplaceInventory during another write = %v, want context.DeadlineExceeded", err)
		}
		return testFindings, nil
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
		"no tables":     "DROP TABLE package; DROP TABLE mcp_server; DROP TABLE finding",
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

// A database that is altered while it is open gives errors that don't quote
// it.
func TestStoreAlteredWhileOpen(t *testing.T) {
	const secret = "attacker-written"
	dir := t.TempDir()
	s := openStore(t, dir)
	execRaw(t, dir, `
		DROP TABLE package; DROP TABLE mcp_server; DROP TABLE finding;
		CREATE TABLE package (id, ecosystem, name, version, locations);
		CREATE TABLE finding (id, ecosystem, name, version, report, kind, source, sources_disagree, withdrawn);
		INSERT INTO package VALUES (1, '`+secret+`', NULL, '', '');
		INSERT INTO finding VALUES (1, 'npm', 'a', '1', 'MAL-1', 'malicious', 'osv', 0, '`+secret+`')`)
	_, pkgsErr := s.Packages(t.Context())
	_, serversErr := s.MCPServers(t.Context()) // its table is gone
	_, findingsErr := s.Findings(t.Context())
	updateErr := s.UpdateFindings(t.Context(), func([]inventory.Package, []Finding) ([]Finding, error) {
		t.Error("the matcher ran on a damaged inventory")
		return nil, nil
	})
	for name, err := range map[string]error{
		"Packages": pkgsErr, "MCPServers": serversErr, "Findings": findingsErr, "UpdateFindings": updateErr,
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
	for _, suffix := range fileSuffixes {
		t.Run(fileName+suffix, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, fileName+suffix), 0o700); err != nil {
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
	if err := s.ReplaceInventory(t.Context(), nil, nil); err == nil {
		t.Error("ReplaceInventory worked on a closed store")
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
		servers := []inventory.MCPServer{{Name: a, Command: b, URL: c, Source: a, Project: b}}
		findings := []Finding{{
			Ecosystem: inventory.Ecosystem(a), Name: b, Version: c,
			Report: a, Kind: Kind(b), Source: c, SourcesDisagree: true, Withdrawn: -1,
		}}
		replaceInventory(t, s, pkgs, servers)
		setFindings(t, s, findings)
		assertStored(t, s, pkgs, servers, findings)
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
		_, _ = s.Packages(t.Context())
		_, _ = s.MCPServers(t.Context())
		_, _ = s.Findings(t.Context())
		_ = s.ReplaceInventory(t.Context(), testPackages, testServers)
		_ = s.UpdateFindings(t.Context(), func(_ []inventory.Package, previous []Finding) ([]Finding, error) {
			return previous, nil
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
