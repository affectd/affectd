package inventory

import scalibrlog "github.com/google/osv-scalibr/log"

// SCALIBR's extractors log through a package-level logger whose default
// writes to the standard log without any filtering, and some messages quote
// the scanned file: a package name, or a whole lockfile entry. That text is
// attacker-written, so it could forge log lines or recolour a terminal.
// Everything the scan needs to report reaches the caller as a FileError
// instead, so SCALIBR's messages are discarded. This runs once, before any
// extractor can be called; SetLogger isn't safe to call during a scan.
func init() { scalibrlog.SetLogger(discard{}) }

// discard is a SCALIBR logger that drops every message.
type discard struct{}

func (discard) Errorf(string, ...any) {}
func (discard) Error(...any)          {}
func (discard) Warnf(string, ...any)  {}
func (discard) Warn(...any)           {}
func (discard) Infof(string, ...any)  {}
func (discard) Info(...any)           {}
func (discard) Debugf(string, ...any) {}
func (discard) Debug(...any)          {}
