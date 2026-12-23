//go:build unix

package store

import (
	"io/fs"
	"syscall"
)

// hasOtherNames reports whether the file is also linked somewhere else.
func hasOtherNames(info fs.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink > 1
}
