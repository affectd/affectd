package store

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// fileName is the database's name in its folder.
const fileName = "affectd.db"

// busyTimeout is how long to wait for another process that is writing. A write
// takes well under a second, so one that takes longer is stuck.
const busyTimeout = 10 * time.Second

// maxLogSize is what the write that follows a large one cuts the write-ahead log
// down to, unless a reader still uses it. Without a limit, the log keeps its
// largest size for as long as the database is open. The limit is about the size
// at which SQLite copies the log into the database, so small writes stay below.
const maxLogSize = 4 << 20

// fileSuffixes are what SQLite adds to the database's name for each file it
// keeps, starting with the database itself.
var fileSuffixes = []string{"", "-journal", "-wal", "-shm"}

var (
	errNotRegular = errors.New("not a regular file")
	errOtherNames = errors.New("the file is also linked somewhere else")
	errNotPrivate = errors.New("other users' access can't be taken away")
)

// makePrivate creates dir if needed, and makes it and the database's files
// that exist the user's alone. The folder comes first: from then on, no one
// else can reach the files or put others in their place.
//
// Someone who opened a file while it was open to others can still use it.
func makePrivate(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := chmodPrivate(dir, 0o700); err != nil {
		return err
	}
	for _, suffix := range fileSuffixes {
		path := filepath.Join(dir, fileName+suffix)
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return &fs.PathError{Op: "open", Path: path, Err: errNotRegular}
		}
		// Someone who could write to the folder may have linked another of
		// the user's files here, which SQLite would overwrite.
		if hasOtherNames(info) {
			return &fs.PathError{Op: "open", Path: path, Err: errOtherNames}
		}
		// Another process that closes the database deletes some of them.
		if err := chmodPrivate(path, 0o600); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// chmodPrivate sets path's mode, which only its owner can do, so it fails for
// a file that another user put there. It checks the result, because some file
// systems have no modes and ignore the change.
func chmodPrivate(path string, mode fs.FileMode) error {
	if runtime.GOOS == "windows" {
		return nil // it has no modes, see Open
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return &fs.PathError{Op: "chmod", Path: path, Err: errNotPrivate}
	}
	return nil
}

// openDB returns a handle on the database in dir, which must be private
// already. It doesn't connect yet.
func openDB(dir string) (*sql.DB, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	path := filepath.ToSlash(filepath.Join(dir, fileName))
	if !strings.HasPrefix(path, "/") {
		path = "/" + path // file:///C:/…
	}
	options := url.Values{
		// Create the database with the folder's mode, whatever the umask is.
		// SQLite gives the other files the database's mode.
		"modeof": {filepath.ToSlash(dir)},
		// A writer takes the lock when it begins, because one that has read
		// first can't wait for it.
		"_txlock":       {"immediate"},
		"_busy_timeout": {strconv.FormatInt(busyTimeout.Milliseconds(), 10)},
		// What SQLite recommends for a file that may have been altered:
		// https://www.sqlite.org/security.html
		"_defensive": {"1"},
		"_dqs":       {"0"},
		"_pragma": {
			"trusted_schema(0)",
			"cell_size_check(1)",
			"temp_store(2)", // in memory, not in the shared temporary folder
			"journal_size_limit(" + strconv.Itoa(maxLogSize) + ")",
		},
	}
	uri := url.URL{
		Scheme: "file",
		Path:   path,
		// SQLite doesn't read a plus sign as a space.
		RawQuery: strings.ReplaceAll(options.Encode(), "+", "%20"),
	}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, fmt.Errorf("open the database: %w", err)
	}
	return db, nil
}
