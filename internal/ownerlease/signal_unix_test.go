//go:build unix

package ownerlease

import (
	"os/signal"
	"syscall"
)

func signalIgnoreXFSZ() { signal.Ignore(syscall.SIGXFSZ) }
func signalResetXFSZ()  { signal.Reset(syscall.SIGXFSZ) }
