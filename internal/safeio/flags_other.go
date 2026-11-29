//go:build !unix

package safeio

import "os"

// openFlags opens files read-only. Outside Unix there are no FIFOs in the
// file system to block an open waiting for a writer.
const openFlags = os.O_RDONLY
