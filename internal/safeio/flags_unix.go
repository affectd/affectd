//go:build unix

package safeio

import (
	"os"
	"syscall"
)

// openFlags adds O_NONBLOCK so that opening a FIFO returns at once instead of
// waiting for a writer, and O_NOCTTY so that opening a terminal device can't
// make it affectd's controlling terminal; checkOpened then refuses both.
// Neither flag affects reads from regular files.
const openFlags = os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOCTTY
