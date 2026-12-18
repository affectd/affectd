package inventory

import (
	"bytes"
	"log"
	"testing"

	"github.com/affectd/affectd/internal/fakemachine"
)

// SCALIBR's default logger writes extractor messages, some quoting the
// scanned file, straight to the standard log. Attacker-written names must
// never reach a log that way: they could forge log lines or recolour a
// terminal.
func TestInventoryScalibrLogsNothing(t *testing.T) {
	var buf bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&buf)

	dir := t.TempDir()
	fakemachine.WriteFiles(t, dir, map[string]string{
		// An entry without a version, which yarnlock logs by name.
		"yarn/yarn.lock": "# yarn lockfile v1\n\n\"evil\\x1b[2J\\n2026/12/15 00:00:00 forged@^1.0.0\":\n  resolved \"https://registry.npmjs.org/x.tgz\"\n",
		// A v6 key without its leading "/", which pnpmlock logs in full.
		"pnpm/pnpm-lock.yaml": "lockfileVersion: '6.0'\npackages:\n  evil@1.0.0:\n    name: \"x\\n2026/12/15 00:00:00 forged line\"\n    resolution: {integrity: sha512-FAKE-integrity-0000}\n",
	})
	scanDir(t, dir)

	if buf.Len() != 0 {
		t.Errorf("SCALIBR wrote to the standard log: %q", buf.String())
	}
}
