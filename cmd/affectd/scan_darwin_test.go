package main

import (
	"path/filepath"
	"testing"
)

func TestStateDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if got, err := stateDir(home); err != nil || got != filepath.Join(home, "Library", "Application Support", "affectd") {
		t.Errorf("got %q, %v", got, err)
	}
}
