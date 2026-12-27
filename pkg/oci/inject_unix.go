//go:build unix

package oci

import "syscall"

// injectOpenFlags are added to writeInjectFile's open. O_NOFOLLOW: a symlink
// at the path fails the open instead of sending the write wherever it
// points. O_NONBLOCK: a FIFO with no reader fails the open at once (ENXIO)
// instead of waiting for one for ever (#1944). It changes nothing for the
// regular file the open is for.
const injectOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
