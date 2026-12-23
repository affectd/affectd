package inventory

import scalibrlog "github.com/google/osv-scalibr/log"

// Everything a scan has to report reaches the caller as a FileError, and no log
// may quote a scanned file, so extractors log nothing. This runs once, before
// any extractor can be called.
func init() { scalibrlog.SetLogger(discard{}) }

// discard is a logger that drops every message.
type discard struct{}

func (discard) Errorf(string, ...any) {}
func (discard) Error(...any)          {}
func (discard) Warnf(string, ...any)  {}
func (discard) Warn(...any)           {}
func (discard) Infof(string, ...any)  {}
func (discard) Info(...any)           {}
func (discard) Debugf(string, ...any) {}
func (discard) Debug(...any)          {}
