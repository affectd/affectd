package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"
	"time"

	"github.com/affectd/affectd/internal/data"
	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/display"
	"github.com/affectd/affectd/internal/inventory"
	"github.com/affectd/affectd/internal/match"
	"github.com/affectd/affectd/internal/report"
	"github.com/affectd/affectd/internal/safeio"
	"github.com/affectd/affectd/internal/store"
)

const scanUsage = `Usage: affectd scan [--json] [--fail-on <what>] [folder]

Checks installed packages, editor extensions and MCP servers against reports of
malicious packages and exploited vulnerabilities. It looks in your home folder,
or only in the folder you name.

Options:
  --json                 Print the report as JSON
  --fail-on compromised  Exit with 3 if a package is, or may be, malicious
  --fail-on exploited    The same, or if one has, or may have, a vulnerability
                         that attackers are using

Exit codes:
  0  The scan finished, whatever it found
  1  The scan or the check failed, so there is no result
  2  The arguments are wrong
  3  The scan found what --fail-on names
  4  The scan didn't find what --fail-on names, but it may have missed it: some
     files couldn't be read, or the threat data is over 48 hours old or an update
     of it was refused

MCP servers that affectd can't check are in the report, and don't change the
exit code.
`

const (
	exitFailed     = 1
	exitUsage      = 2
	exitFound      = 3
	exitIncomplete = 4
)

type scanOptions struct {
	json   bool
	failOn string // "compromised", "exploited", or empty for never
	folder string // empty for the home folder
}

// parseScan returns the options in args. Its error is [flag.ErrHelp] if they ask for
// help.
func parseScan(args []string) (scanOptions, error) {
	var opts scanOptions
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // the caller prints the error and the usage
	flags.BoolVar(&opts.json, "json", false, "")
	flags.Func("fail-on", "", func(s string) error {
		if s != "compromised" && s != "exploited" {
			return errors.New(`must be "compromised" or "exploited"`)
		}
		opts.failOn = s
		return nil
	})
	if err := flags.Parse(args); err != nil {
		return scanOptions{}, err
	}
	switch {
	case flags.NArg() > 1:
		return scanOptions{}, errors.New("name one folder, after the options")
	case flags.NArg() == 1 && flags.Arg(0) == "":
		// An unset variable in a script mustn't scan some other folder.
		return scanOptions{}, errors.New("the folder's name is empty")
	}
	opts.folder = flags.Arg(0)
	return opts, nil
}

// runScan is the scan command for this machine and user.
func runScan(args []string, stdout, stderr io.Writer) int {
	opts, err := parseScan(args)
	if errors.Is(err, flag.ErrHelp) {
		if _, err := io.WriteString(stdout, scanUsage); err != nil {
			complain(stderr, fmt.Errorf("write output: %w", err))
			return exitFailed
		}
		return 0
	}
	if err != nil {
		complain(stderr, err)
		_, _ = io.WriteString(stderr, scanUsage)
		return exitUsage
	}
	m, err := thisMachine()
	if err != nil {
		complain(stderr, err)
		return exitFailed
	}
	// The first signal lets the scan remove its temporary files, and a second one ends
	// it at once, because a read from a slow disk or network can't be cancelled.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	context.AfterFunc(ctx, stop)
	return m.scan(ctx, opts, stdout, stderr)
}

// machine is what a scan needs from the computer it runs on.
type machine struct {
	home   string // the user's home folder
	state  string // affectd's own folder, with the threat data and the database
	update func(ctx context.Context, dir string) error
	// installed returns the header of the threat data in dir, if it is signed.
	installed func(ctx context.Context, dir string) (*datapb.Header, error)
	now       func() time.Time
}

func thisMachine() (*machine, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	state, err := stateDir(home)
	if err != nil {
		return nil, err
	}
	return &machine{home: home, state: state, update: updateData, installed: data.Installed, now: time.Now}, nil
}

// stateDir returns the folder for what affectd keeps between runs. It has to stay on
// this computer and mustn't be cleaned up like a cache.
func stateDir(home string) (string, error) {
	var parent string
	var err error
	switch runtime.GOOS {
	case "windows":
		parent, err = os.UserCacheDir() // %LocalAppData%; the one for settings can roam
	case "darwin":
		parent, err = os.UserConfigDir() // ~/Library/Application Support
	default:
		// The specification says to ignore a relative path.
		if parent = os.Getenv("XDG_STATE_HOME"); !filepath.IsAbs(parent) {
			parent = filepath.Join(home, ".local", "state")
		}
	}
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, "affectd"), nil
}

func updateData(ctx context.Context, dir string) error {
	u, err := data.NewUpdater(dir)
	if err != nil {
		return err
	}
	_, err = u.Update(ctx)
	return err
}

// scan scans, checks what it found, writes the report, and returns the exit code.
func (m *machine) scan(ctx context.Context, opts scanOptions, stdout, stderr io.Writer) int {
	// First, because without threat data there is no point in the scan, which is slow.
	current, err := m.refreshData(ctx, stderr)
	if err != nil {
		complain(stderr, err)
		return exitFailed
	}
	snapshot, err := m.check(ctx, opts.folder, stderr)
	if err != nil {
		complain(stderr, err)
		return exitFailed
	}
	write := report.Text
	if opts.json {
		write = report.JSON
	}
	if err := write(stdout, &snapshot); err != nil {
		complain(stderr, fmt.Errorf("write the report: %w", err))
		return exitFailed
	}
	switch {
	case opts.failOn == "":
		return 0
	case found(snapshot.Findings, opts.failOn):
		return exitFound
	case !current || snapshot.Scan.Unread > 0:
		// Whoever wrote a project can make its lockfile unreadable to affectd.
		return exitIncomplete
	default:
		return 0
	}
}

// maxClockSkew is how far this computer's clock can be behind without a complaint.
const maxClockSkew = 5 * time.Minute

// refreshData installs newer threat data if there can be any. If that fails, it says
// so, and the copy from before is used. Its error means that there is no copy to use.
// current is false if reports may be missing from it, because it is old, because
// this computer's clock can't tell, or because what was downloaded was refused.
func (m *machine) refreshData(ctx context.Context, stderr io.Writer) (current bool, err error) {
	// Nobody else may replace the installed copy between its check and the match.
	if err := data.PrivateDir(m.state); err != nil {
		return false, err
	}
	// The data is built every hour (decision 0003), so there can hardly be a newer
	// copy than one from the last hour.
	installed, err := m.installed(ctx, m.state)
	if err == nil {
		if age := m.now().Sub(time.Unix(installed.GetGeneratedAt(), 0)); 0 <= age && age < time.Hour {
			return true, nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) && ctx.Err() == nil {
		complain(stderr, fmt.Errorf("the threat data on this computer can't be used: %w", err))
	}
	updateErr := m.update(ctx, m.state)
	current = true
	switch {
	case ctx.Err() != nil:
		return false, ctx.Err()
	case updateErr != nil && err != nil:
		return false, fmt.Errorf("there is no threat data to check against: %w", updateErr)
	case errors.Is(updateErr, data.ErrUntrusted), errors.Is(updateErr, data.ErrInvalid), errors.Is(updateErr, data.ErrOlder):
		current = false
		complain(stderr, fmt.Errorf("refused the threat data that was downloaded, so this uses the last good copy: %w", updateErr))
	case updateErr != nil:
		complain(stderr, fmt.Errorf("couldn't get newer threat data, so this uses the last good copy: %w", updateErr))
	}
	installed, err = m.installed(ctx, m.state)
	if err != nil {
		return false, err
	}
	if time.Unix(installed.GetGeneratedAt(), 0).Sub(m.now()) > maxClockSkew {
		current = false
		complain(stderr, errors.New("this computer's clock is behind, so the threat data may be older than it seems"))
	}
	if data.Stale(installed, m.now()) {
		current = false
		complain(stderr, errors.New("the threat data is more than 48 hours old, so newer reports are missing"))
	}
	return current, nil
}

// check scans folder, or the home folder if it is empty, and returns what is known
// about it. What goes wrong after that doesn't change the result, so it is only
// printed.
func (m *machine) check(ctx context.Context, folder string, stderr io.Writer) (store.Snapshot, error) {
	root, dir := m.home, m.state
	if folder != "" {
		var err error
		if root, err = absolute(folder); err != nil {
			return store.Snapshot{}, err
		}
		// The store is for the home folder, and this scan would replace it.
		if dir, err = os.MkdirTemp(m.state, "scan-*"); err != nil {
			return store.Snapshot{}, err
		}
		defer func() {
			if err := os.RemoveAll(dir); err != nil {
				complain(stderr, fmt.Errorf("remove the scan's temporary files: %w", err))
			}
		}()
	}
	result, err := scanFolder(ctx, root)
	if err != nil {
		return store.Snapshot{}, err
	}
	s, err := store.Open(ctx, dir)
	if err != nil {
		return store.Snapshot{}, err
	}
	defer func() {
		if err := s.Close(); err != nil {
			complain(stderr, err)
		}
	}()
	if err := s.ReplaceInventory(ctx, root, m.now().Unix(), result); err != nil {
		return store.Snapshot{}, err
	}
	if err := match.Update(ctx, s, m.state); err != nil {
		return store.Snapshot{}, err
	}
	return snapshotOf(ctx, s, root)
}

// snapshotOf returns what s knows about root. Users with different home folders can
// share a store, so another scan may have replaced this one.
func snapshotOf(ctx context.Context, s *store.Store, root string) (store.Snapshot, error) {
	snapshot, err := s.Snapshot(ctx)
	if err != nil {
		return store.Snapshot{}, err
	}
	if snapshot.Scan.Root != root {
		return store.Snapshot{}, errors.New("a scan of another home folder replaced this one; run it again")
	}
	return snapshot, nil
}

// absolute returns the absolute path of folder as the system understands it.
// filepath.Abs alone takes link/.. for the folder that the link is in.
func absolute(folder string) (string, error) {
	// Windows can't resolve some folders, and a missing one gives an error later.
	if resolved, err := filepath.EvalSymlinks(folder); err == nil {
		folder = resolved
	}
	return filepath.Abs(folder)
}

func scanFolder(ctx context.Context, dir string) (*inventory.Result, error) {
	root, err := safeio.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close() //nolint:errcheck // only read
	return inventory.Scan(ctx, root)
}

// found reports whether one of the findings is what failOn names. A version that
// can't be told counts, because it may be the affected one.
func found(findings []store.LocatedFinding, failOn string) bool {
	return slices.ContainsFunc(findings, func(f store.LocatedFinding) bool {
		return f.Withdrawn == 0 && (f.Kind == store.Malicious || failOn == "exploited")
	})
}

// complain prints err for the user. It can hold names from scanned files.
func complain(stderr io.Writer, err error) {
	_, _ = fmt.Fprintf(stderr, "affectd: %s\n", display.Line(err.Error())) // stderr is the last place to report a failure
}
