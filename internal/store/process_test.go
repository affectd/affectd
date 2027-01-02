package store

import (
	"bufio"
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"
	"time"

	"modernc.org/sqlite"

	"github.com/affectd/affectd/internal/inventory"
)

// writerEnv makes the test binary run as a second process, which writes to the
// store in its working directory in the way that the value names, until it is
// killed.
const writerEnv = "AFFECTD_TEST_STORE_WRITER"

var writers = map[string]func(dir string) error{
	"forever": writeForever,
	"halfway": writeHalfway,
}

// writerFailed is that process's exit code if it stops by itself. Windows
// gives a killed process code 1.
const writerFailed = 3

func TestMain(m *testing.M) {
	if write, ok := writers[os.Getenv(writerEnv)]; ok {
		// Standard input ends when the test process does, even if that was
		// killed and couldn't stop this one.
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			os.Exit(writerFailed)
		}()
		fmt.Fprintln(os.Stderr, write("."))
		os.Exit(writerFailed)
	}
	os.Exit(m.Run())
}

// writtenPackages is how many packages every inventory has in the tests with
// several writers.
const writtenPackages = 50

// writeForever stores one inventory after another, each at a version of its
// own, and the findings for each. It prints a line once the first is stored.
func writeForever(dir string) error {
	s, err := Open(context.Background(), dir)
	if err != nil {
		return err
	}
	for i := 0; ; i++ {
		if err := s.ReplaceInventory(context.Background(), testRoot, testFinished, found(manyPackages(writtenPackages, "child-"+strconv.Itoa(i)), nil)); err != nil {
			return err
		}
		if err := s.UpdateFindings(context.Background(), matchAll); err != nil {
			return err
		}
		if i == 0 {
			fmt.Println("ready")
		}
		// SQLite's lock isn't a queue: a process that takes it again at once
		// keeps the others out.
		time.Sleep(20 * time.Millisecond)
	}
}

// writeHalfway stores one inventory and its findings, and then stops for good
// in the middle of storing another. It prints a line when it gets there.
func writeHalfway(dir string) error {
	err := sqlite.RegisterScalarFunction("stop_here", 0, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) {
		fmt.Println("ready")
		select {}
	})
	if err != nil {
		return err
	}
	ctx := context.Background()
	s, err := Open(ctx, dir)
	if err != nil {
		return err
	}
	if err := s.ReplaceInventory(ctx, testRoot, testFinished, found(manyPackages(writtenPackages, "whole"), nil)); err != nil {
		return err
	}
	if err := s.UpdateFindings(ctx, matchAll); err != nil {
		return err
	}
	s.db.SetMaxOpenConns(1) // both of these are for one connection
	// With a cache of one page, SQLite writes to the disk before the commit.
	_, err = s.db.ExecContext(ctx, `PRAGMA cache_size = 1; CREATE TEMP TRIGGER stop AFTER INSERT ON main.package
		WHEN new.name = 'pkg-00025' BEGIN SELECT stop_here(); END`)
	if err != nil {
		return err
	}
	return s.ReplaceInventory(ctx, testRoot, testFinished+1, found(manyPackages(writtenPackages, "half"), nil))
}

// matchAll reports every package, after checking that it was given one
// whole inventory.
func matchAll(installed []inventory.Package, _ []inventory.MCPServer, _ []Finding) (Match, error) {
	if err := checkWhole(installed); err != nil {
		return Match{}, err
	}
	findings := make([]Finding, len(installed))
	for i, p := range installed {
		findings[i] = Finding{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Report: "MAL-0000-0000", Kind: Malicious}
	}
	return Match{DataTime: testDataTime, Findings: findings}, nil
}

// checkWhole reports whether pkgs is exactly one of the inventories that the
// writers store, rather than parts of two.
func checkWhole(pkgs []inventory.Package) error {
	if len(pkgs) != writtenPackages {
		return fmt.Errorf("%d packages, want %d", len(pkgs), writtenPackages)
	}
	for i, p := range pkgs {
		if p.Name != fmt.Sprintf("pkg-%05d", i) || p.Version != pkgs[0].Version || len(p.Locations) != 2 {
			return fmt.Errorf("package %d is %+v in an inventory at version %s", i, p, pkgs[0].Version)
		}
	}
	return nil
}

// readWhole checks that the inventory and the findings that s holds are each
// from one write.
func readWhole(ctx context.Context, s *Store) error {
	pkgs, err := s.Packages(ctx)
	if err != nil {
		return err
	}
	if err := checkWhole(pkgs); err != nil {
		return err
	}
	snapshot, err := s.Snapshot(ctx)
	if err != nil {
		return err
	}
	findings := snapshot.Findings
	if len(findings) != writtenPackages {
		return fmt.Errorf("%d findings, want %d", len(findings), writtenPackages)
	}
	for i := range findings {
		f := &findings[i]
		if f.Version != findings[0].Version {
			return errors.New("findings from two matches")
		}
		// The writers report every package of an inventory.
		if snapshot.Scan.DataTime != 0 && len(f.Locations) != 2 {
			return errors.New("the findings are from another scan than the snapshot says")
		}
	}
	return nil
}

// startWriter runs one of the writers on dir in another process and returns
// once that says it is ready. stop kills it.
func startWriter(t *testing.T, writer, dir string) (stop func()) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0])
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), writerEnv+"="+writer)
	cmd.Stderr = os.Stderr
	if _, err := cmd.StdinPipe(); err != nil { // open until this process ends
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop = sync.OnceFunc(func() {
		_ = cmd.Process.Kill()
		_, _ = io.Copy(io.Discard, out)
		if err := cmd.Wait(); err == nil || cmd.ProcessState.ExitCode() == writerFailed {
			t.Errorf("the writer ended by itself: %v", err)
		}
	})
	t.Cleanup(stop)
	if line, err := bufio.NewReader(out).ReadString('\n'); line != "ready\n" {
		t.Fatalf("the writer said %q, %v; want ready", line, err)
	}
	return stop
}

// The service and the command-line tool are two processes that use one
// store. Each reads whole inventories while the other writes, and neither
// fails because the other is busy.
func TestStoreConcurrentAccess(t *testing.T) {
	dir := t.TempDir()
	stop := startWriter(t, "forever", dir)
	s := openStore(t, dir)
	const rounds = 10
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for range rounds {
				if err := readWhole(t.Context(), s); err != nil {
					t.Errorf("read: %v", err)
					return
				}
			}
		})
	}
	wg.Go(func() {
		for i := range rounds {
			if err := s.ReplaceInventory(t.Context(), testRoot, testFinished, found(manyPackages(writtenPackages, "parent-"+strconv.Itoa(i)), nil)); err != nil {
				t.Errorf("write: %v", err)
				return
			}
			if err := s.UpdateFindings(t.Context(), matchAll); err != nil {
				t.Errorf("update findings: %v", err)
				return
			}
		}
	})
	wg.Wait()
	stop()
}

// A process that is killed in the middle of a write leaves the inventory that
// was there before.
func TestStoreKilledWriter(t *testing.T) {
	dir := t.TempDir()
	startWriter(t, "halfway", dir)()
	s := openStore(t, dir)
	assertStored(t, s, manyPackages(writtenPackages, "whole"), nil, wholeFindings(t))
	assertScan(t, s, Scan{Root: testRoot, Finished: testFinished, DataTime: testDataTime})
}

func wholeFindings(t *testing.T) []Finding {
	t.Helper()
	match, err := matchAll(manyPackages(writtenPackages, "whole"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return match.Findings
}

// Whoever comes first creates the tables, and the others wait for it.
func TestStoreConcurrentOpen(t *testing.T) {
	for range 5 {
		dir := t.TempDir()
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				s, err := Open(t.Context(), dir)
				if err != nil {
					t.Error(err)
					return
				}
				if err := s.ReplaceInventory(t.Context(), testRoot, testFinished, found(testPackages, testServers)); err != nil {
					t.Error(err)
				}
				if err := s.Close(); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		assertStored(t, openStore(t, dir), testPackages, testServers, nil)
	}
}
