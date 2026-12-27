package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/affectd/affectd/internal/data"
	"github.com/affectd/affectd/internal/data/build"
)

func TestRunUsage(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"no folder", nil},
		{"unknown flag", []string{"-dir", "x", "-force"}},
		{"extra argument", []string{"-dir", "x", "extra"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stderr strings.Builder
			if err := run(t.Context(), tt.args, &stderr); !errors.Is(err, errUsage) {
				t.Errorf("error = %v, want errUsage", err)
			}
			if !strings.Contains(stderr.String(), "-dir") {
				t.Errorf("stderr = %q, want the usage", stderr.String())
			}
		})
	}
}

// The context is cancelled, so no request succeeds. Which one fails shows
// whether the latest release is compared.
func TestRunFailureWritesNoFile(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	tests := []struct {
		args    []string
		compare bool
	}{
		{nil, true},
		{[]string{"-allow-drop"}, true},
		{[]string{"-first"}, false},
	}
	for _, tt := range tests {
		dir := filepath.Join(t.TempDir(), "dist")
		var stderr strings.Builder
		err := run(ctx, append(tt.args, "-dir", dir), &stderr)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("%v: error = %v, want context.Canceled", tt.args, err)
		}
		if got := strings.Contains(err.Error(), "get the latest release"); got != tt.compare {
			t.Errorf("%v: error = %v; asked for the latest release: %v, want %v", tt.args, err, got, tt.compare)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("%v: a failed build left a file: %v", tt.args, err)
		}
	}
}

func TestRunVerify(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{data.FileName, data.FileName + ".sigstore.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stderr strings.Builder
	if err := run(t.Context(), []string{"-verify", "-dir", dir}, &stderr); !errors.Is(err, data.ErrUntrusted) {
		t.Errorf("error = %v, want ErrUntrusted", err)
	}
}

// The workflow opens an issue if there is a file with the losses.
func TestWrite(t *testing.T) {
	loss := build.Loss{Group: "npm malicious packages", ID: "MAL-2026-1", Change: build.Gone}
	for _, losses := range [][]build.Loss{nil, {loss}} {
		dir := filepath.Join(t.TempDir(), "dist")
		if err := write(dir, []byte("data"), losses); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(filepath.Join(dir, data.FileName)); err != nil || string(got) != "data" {
			t.Errorf("the data file holds %q, %v", got, err)
		}
		got, err := os.ReadFile(filepath.Join(dir, lossesFile))
		if losses == nil && !os.IsNotExist(err) {
			t.Errorf("without losses there is a file: %q, %v", got, err)
		}
		if losses != nil && (err != nil || !strings.Contains(string(got), loss.ID)) {
			t.Errorf("the losses are %q, %v; want %s in them", got, err, loss.ID)
		}
	}
}
