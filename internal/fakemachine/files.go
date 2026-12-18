package fakemachine

import (
	"os"
	"path/filepath"
	"testing"
)

// WriteFiles writes each entry of files, keyed by a slash-separated path
// relative to dir, creating directories as needed.
func WriteFiles(tb testing.TB, dir string, files map[string]string) {
	tb.Helper()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		mkdir(tb, filepath.Dir(path))
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			tb.Fatal(err)
		}
	}
}

func mkdir(tb testing.TB, dir string) {
	tb.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		tb.Fatal(err)
	}
}
