//go:build unix

package safeio

import (
	"os"
	"syscall"
)

// openFlags adds O_NONBLOCK so that opening a FIFO returns at once instead of
// waiting for a writer; checkOpened then refuses it. O_NONBLOCK has no effect
// on reads from regular files.
const openFlags = os.O_RDONLY | syscall.O_NONBLOCK
