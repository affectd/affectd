package inventory

import (
	"bytes"
	"log"
	"testing"

	"github.com/affectd/affectd/internal/fakemachine"
)

// A scan writes nothing to the standard log, so no text from a scanned file can
// reach it.
func TestInventoryLogsNothing(t *testing.T) {
	var buf bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&buf)

	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		// An entry without a version.
		"yarn/yarn.lock": "# yarn lockfile v1\n\n\"evil\\x1b[2J\\n2026/12/15 00:00:00 forged@^1.0.0\":\n  resolved \"https://registry.npmjs.org/x.tgz\"\n",
		// A v6 key without its leading "/".
		"pnpm/pnpm-lock.yaml": "lockfileVersion: '6.0'\npackages:\n  evil@1.0.0:\n    name: \"x\\n2026/12/15 00:00:00 forged line\"\n    resolution: {integrity: sha512-FAKE-integrity-0000}\n",
	})
	scanDir(t, dir)

	if buf.Len() != 0 {
		t.Errorf("the scan wrote to the standard log: %q", buf.String())
	}
}
