package main

import (
	"path/filepath"
	"testing"
)

func TestStateDir(t *testing.T) {
	home, state := t.TempDir(), t.TempDir()
	fallback := filepath.Join(home, ".local", "state", "affectd")
	for value, want := range map[string]string{"": fallback, "relative/state": fallback, state: filepath.Join(state, "affectd")} {
		t.Setenv("XDG_STATE_HOME", value)
		if got, err := stateDir(home); err != nil || got != want {
			t.Errorf("XDG_STATE_HOME=%q: got %q, %v; want %q", value, got, err, want)
		}
	}
}
