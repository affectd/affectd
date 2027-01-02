package inventory

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	scalibrinv "github.com/google/osv-scalibr/inventory"

	"github.com/affectd/affectd/internal/fakemachine"
)

// fakeExtractor stands in for an extractor. Only the methods the scanner calls
// are implemented; the embedded nil interface makes any other call fail the
// test with a panic.
type fakeExtractor struct {
	filesystem.Extractor
	name     string
	wants    func(path string) bool
	extracts func(ctx context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error)
}

func (e fakeExtractor) Name() string { return e.name }

func (e fakeExtractor) FileRequired(api filesystem.FileAPI) bool { return e.wants(api.Path()) }

func (e fakeExtractor) Extract(ctx context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
	return e.extracts(ctx, input)
}

func wantsFile(name string) func(string) bool {
	return func(path string) bool { return path == name }
}

// found returns an inventory of one package at version 1.0.0, which a test
// expects the scanner to keep or discard.
func found(name string) scalibrinv.Inventory {
	return scalibrinv.Inventory{Packages: []*extractor.Package{{Name: name, Version: "1.0.0"}}}
}

// One bad file must not stop the scan or hide what the rest of the
// machine holds, whichever way an extractor fails on it.
func TestInventoryExtractorFailures(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{"a.lock": "a", "b.lock": "FAKE-file-content-0000", "c.lock": "c"})
	exs := []ecosystemExtractor{
		{fakeExtractor{name: "panics-choosing", wants: func(path string) bool {
			if path == "a.lock" {
				panic("crafted input")
			}
			return false
		}}, NPM, 1 << 20},
		{fakeExtractor{name: "panics-extracting", wants: wantsFile("b.lock"),
			extracts: func(context.Context, *filesystem.ScanInput) (scalibrinv.Inventory, error) {
				panic("crafted input")
			}}, NPM, 1 << 20},
		{fakeExtractor{name: "rejects", wants: wantsFile("b.lock"),
			extracts: func(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
				b, _ := io.ReadAll(input.Reader)
				return found("half-parsed"), errors.New("unexpected " + string(b))
			}}, NPM, 1 << 20},
		{fakeExtractor{name: "works", wants: func(path string) bool { return path != "b.lock" },
			extracts: func(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
				return found("pkg-" + input.Path), nil
			}}, NPM, 1 << 20},
	}

	res, err := scan(t.Context(), openRoot(t, dir), exs, nil)
	if err != nil {
		t.Fatal(err)
	}
	// What an extractor did parse before rejecting a file is kept, so one
	// bad entry can't hide the rest of the file.
	assertPackages(t, res.Packages, []Package{
		{NPM, "half-parsed", "1.0.0", []string{"b.lock"}},
		{NPM, "pkg-a.lock", "1.0.0", []string{"a.lock"}},
		{NPM, "pkg-c.lock", "1.0.0", []string{"c.lock"}},
	})
	wantErrs := []struct {
		path string
		err  error
	}{
		{"a.lock", ErrExtractorPanic},
		{"b.lock", ErrExtractorPanic},
		{"b.lock", ErrUnparsable},
	}
	if len(res.Errors) != len(wantErrs) {
		t.Fatalf("Errors = %v, want %d", res.Errors, len(wantErrs))
	}
	for i, want := range wantErrs {
		got := res.Errors[i]
		if got.Path != want.path || !errors.Is(got, want.err) {
			t.Errorf("Errors[%d] = %v, want %q: %v", i, got, want.path, want.err)
		}
		if strings.Contains(got.Error(), "FAKE-file-content") || strings.Contains(got.Error(), "crafted") {
			t.Errorf("Errors[%d] = %q quotes the file or the panic", i, got)
		}
	}
}

// When reading fails, whatever the extractor made of a truncated file is
// discarded and the read error is reported, even if the extractor swallowed
// it.
func TestInventoryReadErrorWins(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{"a.lock": "a"})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ex := ecosystemExtractor{fakeExtractor{name: "swallows",
		extracts: func(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
			cancel()
			_, _ = io.ReadAll(input.Reader)
			return found("partial"), nil
		}}, NPM, 1 << 20}

	pkgs, err := extract(ctx, openRoot(t, dir), ex, "a.lock")
	if !errors.Is(err, context.Canceled) || pkgs != nil {
		t.Errorf("extract = %v, %v; want no packages and context.Canceled", pkgs, err)
	}
}

// namedExtractor also names a package by the path of its file.
type namedExtractor struct{ fakeExtractor }

func (namedExtractor) nameFromPath(string) (name, version string) { return "by-path", "" }

// A package that is named by the path of its file is reported when reading the
// file fails partway.
func TestInventoryReadErrorNamesPackage(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{"a.lock": "a"})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ex := ecosystemExtractor{namedExtractor{fakeExtractor{name: "fails",
		extracts: func(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
			cancel()
			_, err := io.ReadAll(input.Reader)
			return found("partial"), err
		}}}, NPM, 1 << 20}

	pkgs, err := extract(ctx, openRoot(t, dir), ex, "a.lock")
	if !errors.Is(err, context.Canceled) || len(pkgs) != 1 || pkgs[0].Name != "by-path" {
		t.Errorf("extract = %v, %v; want by-path and context.Canceled", pkgs, err)
	}
}

// Extractors open neighbouring files through ScanInput.FS. Those opens go
// through safeio, and whatever the extractor leaves open is closed for it.
func TestInventoryScanFS(t *testing.T) {
	base := t.TempDir()
	fakemachine.WriteFiles(t, base, map[string]string{"outside/secret": "FAKE-outside-secret-0000", "root/a.lock": "a", "root/b.lock": "b"})
	if err := os.Symlink(filepath.Join("..", "outside", "secret"), filepath.Join(base, "root", "escape")); err != nil {
		t.Fatal(err)
	}
	var leaked io.Closer
	var openErrs []error
	ex := ecosystemExtractor{fakeExtractor{name: "opens-neighbours",
		extracts: func(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
			f, err := input.FS.Open("b.lock")
			if err != nil {
				return scalibrinv.Inventory{}, err
			}
			leaked = f
			for _, name := range []string{"escape", "../outside/secret", "/etc/passwd"} {
				_, err := input.FS.Open(name)
				openErrs = append(openErrs, err)
			}
			return scalibrinv.Inventory{}, nil
		}}, NPM, 1 << 20}

	if _, err := extract(t.Context(), openRoot(t, filepath.Join(base, "root")), ex, "a.lock"); err != nil {
		t.Fatal(err)
	}
	for i, err := range openErrs {
		if err == nil {
			t.Errorf("open %d of a path outside the root succeeded", i)
		}
	}
	if leaked == nil {
		t.Fatal("the extractor couldn't open a file inside the root")
	}
	if err := leaked.Close(); err == nil {
		t.Error("the file the extractor left open was still open after extraction")
	}
}

// A scan cancelled while the walk's last file is read is incomplete, and
// must say so rather than return what it found as the whole inventory.
func TestInventoryCancelledDuringLastFile(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{"a.lock": "a"})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	exs := []ecosystemExtractor{{fakeExtractor{name: "cancels", wants: wantsFile("a.lock"),
		extracts: func(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
			cancel()
			_, _ = io.ReadAll(input.Reader)
			return found("partial"), nil
		}}, NPM, 1 << 20}}

	res, err := scan(ctx, openRoot(t, dir), exs, nil)
	if !errors.Is(err, context.Canceled) || res != nil {
		t.Errorf("scan = %v, %v; want no result and context.Canceled", res, err)
	}
}

// A package named by its path, because its file can't be read, follows the same
// rules as one that a file lists.
func TestInventoryNamedByPath(t *testing.T) {
	pypi := ecosystemExtractor{fileExtractor: installedMetadata{}, ecosystem: PyPI}
	for path, want := range map[string][]Package{
		"Foo_Bar-1.0.dist-info/METADATA":           {{Ecosystem: PyPI, Name: "foo-bar", Version: "1.0"}},
		"six-1:FAKE-token-0000.dist-info/METADATA": {{Ecosystem: PyPI, Name: "six"}},
		"https:six-1.0.dist-info/METADATA":         nil,
		".dist-info/METADATA":                      nil,
	} {
		if got := pypi.namedBy(path); !slices.EqualFunc(got, want, equalPackage) {
			t.Errorf("namedBy(%q) = %+v, want %+v", path, got, want)
		}
	}
}

// A file that wasn't read to its end is reported, and what was found in it is
// kept.
func TestInventoryStoppedEarly(t *testing.T) {
	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{"a.lock": "ab"})
	exs := []ecosystemExtractor{{fakeExtractor{name: "stops", wants: wantsFile("a.lock"),
		extracts: func(_ context.Context, input *filesystem.ScanInput) (scalibrinv.Inventory, error) {
			_, err := input.Reader.Read(make([]byte, 1))
			return found("ok"), err
		}}, NPM, 1 << 20}}

	res, err := scan(t.Context(), openRoot(t, dir), exs, nil)
	if err != nil {
		t.Fatal(err)
	}

	assertPackages(t, res.Packages, []Package{{NPM, "ok", "1.0.0", []string{"a.lock"}}})
	if len(res.Errors) != 1 || res.Errors[0].Path != "a.lock" || !errors.Is(res.Errors[0], ErrUnparsable) {
		t.Errorf("Errors = %v, want a.lock reported as unparsable", res.Errors)
	}
}
