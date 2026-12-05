//go:build linux

package proxy

import (
	"syscall"
	"testing"
)

// ENONET is a pending network error of one new connection that accept(2)
// on Linux says to retry, like EHOSTUNREACH; only Linux names it.
func TestAcceptRetryableENONET(t *testing.T) {
	if !acceptRetryable(acceptErr(syscall.ENONET)) {
		t.Fatal("ENONET from accept must be retried, as accept(2) says")
	}
}
