//go:build !unix

package safeio

import "os"

// openFlags opens files read-only. Outside Unix, opening a file can't block
// waiting for a writer, so no other flag is needed.
const openFlags = os.O_RDONLY
