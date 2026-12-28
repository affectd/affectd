// Package store keeps the last inventory and the current findings in a SQLite
// database that only the user can read. The service and the command-line tool
// can use it at the same time.
//
// Everything in it can be built again: scan, then match. What is lost with the
// file is which reports were withdrawn, so the user is no longer told about
// those findings.
//
// Every string it holds is attacker-written, as are those that inventory
// returns. They come back byte for byte, including invalid UTF-8 and NUL, so
// strip control and invisible characters before display. The database file
// itself isn't trusted either: Open refuses one that is damaged or has another
// schema, and no error from SQLite is passed on, because its message can quote
// the file.
//
// Two things it can't tell. A program that runs as the user can change or delete
// rows, which looks like any other write. And damage to the write-ahead log looks
// like the end of the log, so the last writes can be lost without an error.
//
// Each read sees all of a write or nothing of it, but another process can write
// between two reads. Those can then be from two scans, so what belongs together is
// one read, [Store.Snapshot].
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/affectd/affectd/internal/inventory"
)

var (
	// ErrSchema means the database was written by another version of affectd,
	// usually a newer one, or by another program. It is left as it was.
	ErrSchema = errors.New("the database is from another version of affectd")
	// ErrCorrupt means the database is damaged, or its tables aren't the
	// store's. Only the service may replace it, when it starts, by renaming its
	// files and scanning again.
	//
	// Another process may still have it open. On Windows the renaming then
	// fails, and elsewhere what that process writes is lost. The database's own
	// file has to be renamed last: SQLite would read an old write-ahead log
	// into a new database.
	ErrCorrupt = errors.New("the database is damaged")
	// ErrNoScan means that no scan was stored yet, so nothing is known about
	// what is installed.
	ErrNoScan = errors.New("nothing was scanned yet")

	errNoDataTime = errors.New("the match doesn't say which threat data it is from")
)

// schemaVersion is the database's user_version. Raise it with every change to
// schema, and say what happens to a database that has the old one.
const schemaVersion = 1

// schema is everything that a database holds, as SQLite keeps it. Rows are read
// back in the order of their id, which is the order they were given in. STRICT
// makes SQLite keep each value's type, so a version such as 1.10 stays text.
//
// A package's locations are one value, with locationSeparator between them. A
// row for each makes reading and writing about twice as slow, and nothing looks
// a package up by its location.
//
// The scan is one row, which every inventory replaces along with the rest.
//
// A finding doesn't say where its package is, because the inventory does: in the
// packages' locations and in the servers that name the package.
const schema = `CREATE TABLE scan (
	id        INTEGER PRIMARY KEY CHECK (id = 1),
	root      TEXT NOT NULL,
	finished  INTEGER NOT NULL,
	unread    INTEGER NOT NULL CHECK (unread >= 0),
	data_time INTEGER NOT NULL
) STRICT;
CREATE TABLE package (
	id        INTEGER PRIMARY KEY,
	ecosystem TEXT NOT NULL,
	name      TEXT NOT NULL,
	version   TEXT NOT NULL,
	locations TEXT NOT NULL
) STRICT;
CREATE TABLE mcp_server (
	id                INTEGER PRIMARY KEY,
	name              TEXT NOT NULL,
	command           TEXT NOT NULL,
	package_ecosystem TEXT NOT NULL,
	package_name      TEXT NOT NULL,
	package_version   TEXT NOT NULL,
	url               TEXT NOT NULL,
	source            TEXT NOT NULL,
	project           TEXT NOT NULL
) STRICT;
CREATE TABLE finding (
	id               INTEGER PRIMARY KEY,
	ecosystem        TEXT NOT NULL,
	name             TEXT NOT NULL,
	version          TEXT NOT NULL,
	report           TEXT NOT NULL,
	kind             TEXT NOT NULL,
	source           TEXT NOT NULL,
	version_unclear  INTEGER NOT NULL,
	sources_disagree INTEGER NOT NULL,
	withdrawn        INTEGER NOT NULL
) STRICT;
`

// locationSeparator can't be part of a location, because no system allows it in
// a file's path.
const locationSeparator = "\x00"

// Scan is what is known about the last scan, apart from what it found.
type Scan struct {
	// Root is the absolute path of the folder that was scanned. The packages'
	// locations and the servers' sources are relative to it.
	Root string
	// Finished is when the scan ended, in Unix seconds, by the clock of then.
	// Like Withdrawn, it can be out of range for a [time.Time] if the database
	// was altered.
	Finished int64
	// Unread is how many files, folders and links the scan couldn't read, or
	// not fully. Unless it is 0, something that wasn't found may be installed
	// all the same.
	Unread int
	// DataTime is when the threat data was built that the scan was matched with,
	// in Unix seconds. It is 0 if the scan wasn't matched yet. The findings are
	// then still those from before it, and having none says nothing.
	DataTime int64
}

// Kind is what a report says about a package.
type Kind string

const (
	// Malicious means that the package itself is an attack.
	Malicious Kind = "malicious"
	// Exploited means that the package has a vulnerability that a trusted
	// source reports as exploited.
	Exploited Kind = "exploited"
)

// Finding is a version of a package that a report is about, and that is installed
// or that an MCP server asks for. The rest of the report is in the threat data,
// under its ID.
type Finding struct {
	// Ecosystem, Name and Version are the package's, as in [inventory.Package]
	// and [inventory.MCPPackage], so Version is empty if it isn't known.
	Ecosystem inventory.Ecosystem
	Name      string
	Version   string
	// Report is the authoritative report's ID, such as MAL-2025-1234.
	Report string
	Kind   Kind
	// Source is the first source that lists this version, or that can.
	Source string
	// VersionUnclear means that only some versions are affected, and it can't be
	// told whether this is one of them, because this version or theirs isn't known
	// or can't be read. The user has to check.
	VersionUnclear bool
	// SourcesDisagree means that another source doesn't list this version.
	SourcesDisagree bool
	// Withdrawn is when the report was withdrawn, in Unix seconds, or 0 if it
	// stands. A withdrawn finding is kept, for as long as its package is there,
	// only to tell the user why it is no longer one. It is a number, as in the threat data, because a crafted one
	// can be out of range for a [time.Time].
	Withdrawn int64
}

// Match is what matching the inventory with the threat data gave.
type Match struct {
	// DataTime is when that data was built, from its header. See [Scan.DataTime].
	DataTime int64
	Findings []Finding
}

// Snapshot is the current findings, and the scan that says how much they are worth.
type Snapshot struct {
	Scan Scan
	// Findings are in the order they were stored, including the withdrawn ones.
	Findings []LocatedFinding
	// UnmatchedServers are the MCP servers that matching can't check, so that no
	// finding is about them: those whose package isn't known, those that start
	// another program or connect to an address, and those that run a container image,
	// which the threat data doesn't have (decision 0017). Never show them as safe.
	UnmatchedServers []inventory.MCPServer
}

// LocatedFinding is a finding and where its package is, by the last scan. It has no
// place if that scan wasn't matched yet and the package is gone.
type LocatedFinding struct {
	Finding
	// Locations are where the package is installed, as in [inventory.Package].
	Locations []string
	// MCPServers are those whose configuration asks for the package.
	MCPServers []inventory.MCPServer
}

// Store is an open database. It is safe for concurrent use, also by several
// processes: readers never wait, and see all of a write or nothing of it.
// Writers wait for each other until their context is done, at most 10 seconds
// each time.
type Store struct {
	db *sql.DB
}

// Open opens the database in dir, and creates both if they don't exist. dir
// comes from affectd's own configuration and must be for affectd alone, on a
// local disk, inside a folder that other users can't write to.
//
// Open takes away other users' access to dir and to the database's files. On
// Windows, where files have no mode, they inherit the access list of the
// folder that dir is in, so dir must be in the user's profile. Access that
// macOS grants through such a list, which is rare, isn't taken away either.
//
// It returns an error that wraps [ErrSchema] or [ErrCorrupt] if it can't use
// the database that is there.
func Open(ctx context.Context, dir string) (*Store, error) {
	if err := makePrivate(dir); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	db, err := openDB(dir)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	s := &Store{db: db}
	if err := s.prepare(ctx); err != nil {
		_ = db.Close() // the first error says more
		return nil, err
	}
	// SQLite gave the files it created dir's mode, which is as private but
	// has the execute bit.
	if err := makePrivate(dir); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: %w", err)
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error {
	if err := s.db.Close(); err != nil {
		return dbError(context.Background(), "close", err)
	}
	return nil
}

// prepare creates the tables in a new database, and checks any other.
func (s *Store) prepare(ctx context.Context) error {
	version, err := userVersion(ctx, s.db)
	if err != nil {
		return dbError(ctx, "open", err)
	}
	switch version {
	case schemaVersion:
	case 0:
		if err := s.inTx(ctx, nil, "create", createSchema); err != nil {
			return err
		}
	default:
		return fmt.Errorf("store: %w: its schema is version %d, not %d", ErrSchema, version, schemaVersion)
	}
	if err := s.check(ctx); err != nil {
		return dbError(ctx, "check", err)
	}
	if err := s.enableWAL(ctx); err != nil {
		return dbError(ctx, "open", err)
	}
	return nil
}

// check returns an error if the file's structure is damaged or the schema isn't
// exactly the store's. Either could hide a package or a finding without one.
func (s *Store) check(ctx context.Context) error {
	// A trigger could delete rows as they are written, and a view in place of
	// a table could return anything, or never end.
	var got strings.Builder
	err := readRows(ctx, s.db, "SELECT sql FROM sqlite_schema ORDER BY rowid", func(rows *sql.Rows) error {
		var statement string
		if err := rows.Scan(&statement); err != nil {
			return err
		}
		got.WriteString(statement + ";\n")
		return nil
	})
	if err != nil {
		return err
	}
	if got.String() != schema {
		return ErrCorrupt
	}
	// SQLite can read past some kinds of damage, and leave rows out.
	var result string
	if err := s.db.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return ErrCorrupt
	}
	return nil
}

// enableWAL gives the database a write-ahead log, with which readers and a
// writer don't wait for each other. The database keeps it, so this changes
// something only the first time.
func (s *Store) enableWAL(ctx context.Context) error {
	start := time.Now()
	for {
		_, err := s.db.ExecContext(ctx, "PRAGMA journal_mode = WAL")
		// Unlike for any other lock, SQLite doesn't always wait here for
		// another process that is opening the new database too.
		var sqliteErr *sqlite.Error
		if !errors.As(err, &sqliteErr) || sqliteErr.Code()&0xff != sqlite3.SQLITE_BUSY || time.Since(start) >= busyTimeout {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func createSchema(ctx context.Context, tx *sql.Tx) error {
	// Another process may have created the tables since prepare looked.
	version, err := userVersion(ctx, tx)
	if err != nil || version == schemaVersion {
		return err
	}
	var tables int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema").Scan(&tables); err != nil {
		return err
	}
	if version != 0 || tables != 0 {
		return ErrSchema
	}
	_, err = tx.ExecContext(ctx, schema+"PRAGMA user_version = "+strconv.Itoa(schemaVersion))
	return err
}

// querier is a *sql.DB or a *sql.Tx.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func userVersion(ctx context.Context, q querier) (int, error) {
	var version int
	err := q.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version)
	return version, err
}

// ReplaceInventory stores the result of a scan of the folder root, which ended
// at finished, in Unix seconds, in place of the one before. Findings stay as
// they are until [Store.UpdateFindings], which should follow.
//
// Store only scans of the user's home folder, with its absolute path. A scan of
// another folder would replace what is known about the home folder, and the next
// match would then drop its findings, so give that one a store of its own.
//
// The last write wins, whichever scan started or ended first. Each package needs
// at least one location, as every package from a scan has. An [inventory.Scan]
// that returned an error has no result, so there is nothing to store and the
// inventory stays as it is.
func (s *Store) ReplaceInventory(ctx context.Context, root string, finished int64, result *inventory.Result) error {
	// One file can have several errors.
	unread := map[string]bool{}
	for _, e := range result.Errors {
		unread[e.Path] = true
	}
	return s.inTx(ctx, nil, "replace the inventory", func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM scan; DELETE FROM package; DELETE FROM mcp_server"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO scan (id, root, finished, unread, data_time) VALUES (1, ?, ?, ?, 0)", root, finished, len(unread)); err != nil {
			return err
		}
		insert, err := tx.PrepareContext(ctx, "INSERT INTO package (ecosystem, name, version, locations) VALUES (?, ?, ?, ?)")
		if err != nil {
			return err
		}
		for _, p := range result.Packages {
			if _, err := insert.ExecContext(ctx, string(p.Ecosystem), p.Name, p.Version, strings.Join(p.Locations, locationSeparator)); err != nil {
				return err
			}
		}
		insert, err = tx.PrepareContext(ctx, "INSERT INTO mcp_server (name, command, package_ecosystem, package_name, package_version, url, source, project) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
		if err != nil {
			return err
		}
		for i := range result.MCPServers {
			m := &result.MCPServers[i] // a copy of each would be large
			if _, err := insert.ExecContext(ctx, m.Name, m.Command, string(m.Package.Ecosystem), m.Package.Name, m.Package.Version, m.URL, m.Source, m.Project); err != nil {
				return err
			}
		}
		return nil
	})
}

// LastScan returns what is known about the scan that the inventory is from, or
// [ErrNoScan] if there was none.
func (s *Store) LastScan(ctx context.Context) (Scan, error) {
	scan, err := readScan(ctx, s.db)
	if err != nil {
		return Scan{}, dbError(ctx, "read the last scan", err)
	}
	return scan, nil
}

func readScan(ctx context.Context, q querier) (Scan, error) {
	var scan Scan
	found := false
	err := readRows(ctx, q, "SELECT root, finished, unread, data_time FROM scan", func(rows *sql.Rows) error {
		found = true
		return rows.Scan(&scan.Root, &scan.Finished, &scan.Unread, &scan.DataTime)
	})
	if err == nil && !found {
		err = ErrNoScan
	}
	return scan, err
}

// Packages returns the packages of the last scan, in the order they were
// stored. There are none if nothing was scanned yet, which [Store.LastScan]
// tells apart from a scan that found none.
func (s *Store) Packages(ctx context.Context) ([]inventory.Package, error) {
	packages, err := readPackages(ctx, s.db, "")
	if err != nil {
		return nil, dbError(ctx, "read packages", err)
	}
	return packages, nil
}

// readPackages returns the packages that where, a WHERE clause, selects, or all if
// it is empty.
func readPackages(ctx context.Context, q querier, where string) ([]inventory.Package, error) {
	var packages []inventory.Package
	err := readRows(ctx, q, "SELECT ecosystem, name, version, locations FROM package "+where+" ORDER BY id", func(rows *sql.Rows) error {
		var p inventory.Package
		var locations string
		if err := rows.Scan(&p.Ecosystem, &p.Name, &p.Version, &locations); err != nil {
			return err
		}
		p.Locations = strings.Split(locations, locationSeparator)
		packages = append(packages, p)
		return nil
	})
	return packages, err
}

// MCPServers returns the MCP servers of the last scan, in the order they were
// stored. Several can have the same name and source, as a server is listed once
// for each package, program or address that it can have. No Package means that a
// server is safe, not even an empty one: see [inventory.MCPPackage].
func (s *Store) MCPServers(ctx context.Context) ([]inventory.MCPServer, error) {
	servers, err := readMCPServers(ctx, s.db, "")
	if err != nil {
		return nil, dbError(ctx, "read MCP servers", err)
	}
	return servers, nil
}

// readMCPServers is [readPackages] for the servers.
func readMCPServers(ctx context.Context, q querier, where string) ([]inventory.MCPServer, error) {
	var servers []inventory.MCPServer
	err := readRows(ctx, q, "SELECT name, command, package_ecosystem, package_name, package_version, url, source, project FROM mcp_server "+where+" ORDER BY id", func(rows *sql.Rows) error {
		var m inventory.MCPServer
		if err := rows.Scan(&m.Name, &m.Command, &m.Package.Ecosystem, &m.Package.Name, &m.Package.Version, &m.URL, &m.Source, &m.Project); err != nil {
			return err
		}
		servers = append(servers, m)
		return nil
	})
	return servers, err
}

// Snapshot returns the findings with where their packages are, or [ErrNoScan] if
// nothing was scanned yet. All of it is from one moment, so check its Scan before
// taking no findings for good news.
func (s *Store) Snapshot(ctx context.Context) (Snapshot, error) {
	var snapshot Snapshot
	err := s.inTx(ctx, &sql.TxOptions{ReadOnly: true}, "read the findings", func(ctx context.Context, tx *sql.Tx) (err error) {
		snapshot, err = readSnapshot(ctx, tx)
		return err
	})
	if err != nil {
		return Snapshot{}, err
	}
	return snapshot, nil
}

func readSnapshot(ctx context.Context, q querier) (Snapshot, error) {
	scan, err := readScan(ctx, q)
	if err != nil {
		return Snapshot{}, err
	}
	findings, err := readFindings(ctx, q)
	if err != nil {
		return Snapshot{}, err
	}
	packages, err := readPackages(ctx, q, "WHERE (ecosystem, name, version) IN (SELECT ecosystem, name, version FROM finding)")
	if err != nil {
		return Snapshot{}, err
	}
	servers, err := readMCPServers(ctx, q, "WHERE (package_ecosystem, package_name, package_version) IN (SELECT ecosystem, name, version FROM finding)")
	if err != nil {
		return Snapshot{}, err
	}
	unmatched, err := readMCPServers(ctx, q, "WHERE package_name = '' OR package_ecosystem = '"+string(inventory.Docker)+"'")
	if err != nil {
		return Snapshot{}, err
	}
	// Findings about one package share its places, however many there are.
	locations := map[inventory.MCPPackage][]string{}
	for _, p := range packages {
		locations[inventory.MCPPackage{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version}] = p.Locations
	}
	launchedBy := map[inventory.MCPPackage][]inventory.MCPServer{}
	for i := range servers {
		launchedBy[servers[i].Package] = append(launchedBy[servers[i].Package], servers[i])
	}
	snapshot := Snapshot{Scan: scan, UnmatchedServers: unmatched}
	for _, f := range findings {
		pkg := inventory.MCPPackage{Ecosystem: f.Ecosystem, Name: f.Name, Version: f.Version}
		snapshot.Findings = append(snapshot.Findings, LocatedFinding{f, locations[pkg], launchedBy[pkg]})
	}
	return snapshot, nil
}

func readFindings(ctx context.Context, q querier) ([]Finding, error) {
	const query = `SELECT ecosystem, name, version, report, kind, source, version_unclear, sources_disagree, withdrawn
		FROM finding ORDER BY id`
	var findings []Finding
	err := readRows(ctx, q, query, func(rows *sql.Rows) error {
		var f Finding
		if err := rows.Scan(&f.Ecosystem, &f.Name, &f.Version, &f.Report, &f.Kind, &f.Source, &f.VersionUnclear, &f.SourcesDisagree, &f.Withdrawn); err != nil {
			return err
		}
		findings = append(findings, f)
		return nil
	})
	return findings, err
}

// UpdateFindings replaces the findings with those that match returns for the
// stored inventory, and records which threat data they are from. match gets the
// packages that are installed, the MCP servers, each of which can ask for one more,
// and the findings so far, to tell which are new and which were withdrawn. If it
// returns an error, everything stays as it is, and UpdateFindings returns an error
// that wraps it, or ctx's if that is done. Without a scan it returns [ErrNoScan] and
// doesn't call match.
//
// All of it is one write, so that a match of an older inventory can never
// replace the findings of a newer one. Other writers wait for match, so it
// should be quick, and it must not write to the store itself.
//
// The service has to call it when it starts, too, even if [Scan.DataTime] is that of
// the current data: another version of affectd can match differently.
func (s *Store) UpdateFindings(ctx context.Context, match func(packages []inventory.Package, servers []inventory.MCPServer, previous []Finding) (Match, error)) error {
	return s.inTx(ctx, nil, "update findings", func(ctx context.Context, tx *sql.Tx) error {
		if _, err := readScan(ctx, tx); err != nil {
			return err
		}
		packages, err := readPackages(ctx, tx, "")
		if err != nil {
			return err
		}
		servers, err := readMCPServers(ctx, tx, "")
		if err != nil {
			return err
		}
		previous, err := readFindings(ctx, tx)
		if err != nil {
			return err
		}
		result, err := match(packages, servers, previous)
		if err != nil {
			return err
		}
		if result.DataTime <= 0 {
			return errNoDataTime // the scan would look as if it wasn't matched
		}
		if _, err := tx.ExecContext(ctx, "UPDATE scan SET data_time = ?", result.DataTime); err != nil {
			return err
		}
		return replaceFindings(ctx, tx, result.Findings)
	})
}

func replaceFindings(ctx context.Context, tx *sql.Tx, findings []Finding) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM finding"); err != nil {
		return err
	}
	insert, err := tx.PrepareContext(ctx, `INSERT INTO finding
		(ecosystem, name, version, report, kind, source, version_unclear, sources_disagree, withdrawn)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	for _, f := range findings {
		if _, err := insert.ExecContext(ctx, string(f.Ecosystem), f.Name, f.Version, f.Report, string(f.Kind), f.Source, f.VersionUnclear, f.SourcesDisagree, f.Withdrawn); err != nil {
			return err
		}
	}
	return nil
}

// inTx runs fn in a transaction that is committed if fn succeeds, and describes
// an error as a failure to do op. Without opts it can write.
func (s *Store) inTx(ctx context.Context, opts *sql.TxOptions, op string, fn func(context.Context, *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, opts)
	if err != nil {
		return dbError(ctx, op, err)
	}
	defer tx.Rollback() //nolint:errcheck // does nothing after Commit, and otherwise fn's error says more
	if err := fn(ctx, tx); err != nil {
		return dbError(ctx, op, err)
	}
	if err := tx.Commit(); err != nil {
		return dbError(ctx, op, err)
	}
	return nil
}

// readRows calls scan for each row of query's result.
func readRows(ctx context.Context, q querier, query string, scan func(*sql.Rows) error) error {
	rows, err := q.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close() //nolint:errcheck // read-only, and rows.Err reports a failed read
	for rows.Next() {
		if err := scan(rows); err != nil {
			// A value of another type than the column's, which the error
			// would quote.
			return ErrCorrupt
		}
	}
	return rows.Err()
}

// dbError describes a failure to do op. It keeps the kind of a SQLite error
// and drops its message, which can quote names from a damaged database.
func dbError(ctx context.Context, op string, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("store: %s: %w", op, ctxErr)
	}
	var sqliteErr *sqlite.Error
	if !errors.As(err, &sqliteErr) {
		return fmt.Errorf("store: %s: %w", op, err)
	}
	switch code := sqliteErr.Code() & 0xff; code { // the low byte is the kind, the rest the detail
	case sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB,
		// The statements are constant, so the tables aren't the store's.
		sqlite3.SQLITE_ERROR:
		return fmt.Errorf("store: %s: %w", op, ErrCorrupt)
	default:
		return fmt.Errorf("store: %s: %s, code %d", op, sqlite.ErrorCodeString[code], sqliteErr.Code())
	}
}
