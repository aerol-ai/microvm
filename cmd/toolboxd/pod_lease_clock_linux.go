//go:build linux

package main

import (
	"time"

	"golang.org/x/sys/unix"
)

// leaseClock is the lease's clock on Linux: CLOCK_BOOTTIME, which, unlike
// Go's monotonic clock (CLOCK_MONOTONIC), keeps counting while the machine
// is suspended. A node that sleeps through its sandbox's lease must find
// it run out on waking, not resume with the time it had left. false when
// it cannot be read: the lease then counts as run out.
func leaseClock() (time.Duration, bool) {
	var ts unix.Timespec
	if err := clockGettimeFn(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, false
	}
	return time.Duration(ts.Nano()), true
}

// clockGettimeFn is unix.ClockGettime; tests replace it.
var clockGettimeFn = unix.ClockGettime
