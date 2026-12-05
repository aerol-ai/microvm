//go:build !linux

package proxy

import "syscall"

// osAcceptRetryErrnos is empty off Linux: ENONET is Linux's alone, and the
// gateway only runs for real on Linux.
var osAcceptRetryErrnos []syscall.Errno
