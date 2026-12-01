//go:build linux

package main

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// A boot clock that cannot be read is no clock: the lease counts as run
// out rather than as frozen in time.
func TestLeaseClockUnreadable(t *testing.T) {
	old := clockGettimeFn
	t.Cleanup(func() { clockGettimeFn = old })
	clockGettimeFn = func(int32, *unix.Timespec) error { return errors.New("no boot clock") }
	if _, ok := leaseClock(); ok {
		t.Fatal("an unreadable clock read as a time")
	}
}
