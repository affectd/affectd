package store

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/affectd/affectd/internal/inventory"
)

// writerEnv, when set, makes the test binary run as a second process that
// keeps writing to the store in its working directory until it is killed.
const writerEnv = "AFFECTD_TEST_STORE_WRITER"

// writerFailed is that process's exit code if it stops by itself. Windows
// gives a killed process code 1.
const writerFailed = 3

func TestMain(m *testing.M) {
	if os.Getenv(writerEnv) != "" {
		fmt.Fprintln(os.Stderr, writeForever("."))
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
		if err := s.ReplaceInventory(context.Background(), manyPackages(writtenPackages, "child-"+strconv.Itoa(i)), nil); err != nil {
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

// matchAll reports every package, after checking that it was given one
// whole inventory.
func matchAll(installed []inventory.Package, _ []Finding) ([]Finding, error) {
	if err := checkWhole(installed); err != nil {
		return nil, err
	}
	findings := make([]Finding, len(installed))
	for i, p := range installed {
		findings[i] = Finding{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Report: "MAL-0000-0000", Kind: Malicious}
	}
	return findings, nil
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
	findings, err := s.Findings(ctx)
	if err != nil {
		return err
	}
	if len(findings) != writtenPackages {
		return fmt.Errorf("%d findings, want %d", len(findings), writtenPackages)
	}
	for _, f := range findings {
		if f.Version != findings[0].Version {
			return errors.New("findings from two matches")
		}
	}
	return nil
}

// startWriter runs writeForever on dir in another process and returns once
// its first inventory is stored. stop kills it in the middle of whatever it
// is doing.
func startWriter(t *testing.T, dir string) (stop func()) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0])
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), writerEnv+"=1")
	cmd.Stderr = os.Stderr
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
	stop := startWriter(t, dir)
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
			if err := s.ReplaceInventory(t.Context(), manyPackages(writtenPackages, "parent-"+strconv.Itoa(i)), nil); err != nil {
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

// A process that is killed while it writes leaves one whole inventory.
func TestStoreKilledWriter(t *testing.T) {
	dir := t.TempDir()
	for range 3 {
		startWriter(t, dir)()
		s, err := Open(t.Context(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := readWhole(t.Context(), s); err != nil {
			t.Error(err)
		}
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}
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
				if err := s.ReplaceInventory(t.Context(), testPackages, testServers); err != nil {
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
