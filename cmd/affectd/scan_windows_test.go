package main

import (
	"path/filepath"
	"testing"
)

func TestStateDir(t *testing.T) {
	local := t.TempDir()
	t.Setenv("LocalAppData", local)
	if got, err := stateDir(t.TempDir()); err != nil || got != filepath.Join(local, "affectd") {
		t.Errorf("got %q, %v", got, err)
	}
}
