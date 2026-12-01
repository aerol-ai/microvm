//go:build !linux

package main

import "time"

// leaseClockStart is the origin of leaseClock where there is no
// CLOCK_BOOTTIME (toolboxd runs in pods on Linux only; this keeps the
// package building and testable elsewhere).
var leaseClockStart = time.Now()

// leaseClock is the time since leaseClockStart on Go's monotonic clock.
func leaseClock() (time.Duration, bool) {
	return time.Since(leaseClockStart), true
}
