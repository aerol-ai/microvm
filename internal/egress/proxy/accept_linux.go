//go:build linux

package proxy

import "syscall"

// osAcceptRetryErrnos are the accept errors that pass which only Linux
// names: ENONET (machine is not on the network), one of the pending
// network errors of a new connection that accept(2) says to retry.
var osAcceptRetryErrnos = []syscall.Errno{syscall.ENONET}
