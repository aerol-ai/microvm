package service

import (
	"context"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// coalescerDrainsWaiting counts the goroutines that are draining the
// coalescer, or about to: those whose stack is in drain or drainFlushWindow.
func coalescerDrainsWaiting() int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	count := 0
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "(*caddyCoalescer).drain(") || strings.Contains(g, "(*caddyCoalescer).drainFlushWindow(") {
			count++
		}
	}
	return count
}

// TestCoalescerFlushBurstSharesOneDrain: a burst of Flushes for different
// keys within one window is drained by one drain, not one per Flush (#120).
// The test holds the coalescer's lock once every op is queued, so each
// drain the window starts blocks on the lock where it can be counted. Each
// Flush used to arm its own timer and start its own drain: 50 here.
func TestCoalescerFlushBurstSharesOneDrain(t *testing.T) {
	const n = 50
	// A long tick, so all n ops are queued well before the window ends.
	// No Run: only the Flush window drains.
	c := newCaddyCoalescer(quietLogger(), time.Second)
	var ran atomic.Int64
	errs := make(chan error, n)
	for i := range n {
		go func() {
			errs <- c.Flush(context.Background(), "sb-burst", 8000+i, func() error {
				ran.Add(1)
				return nil
			})
		}()
	}
	if !waitFor(5*time.Second, func() bool { return c.pendingSize() == n }) {
		t.Fatalf("pendingSize = %d, want %d", c.pendingSize(), n)
	}

	c.mu.Lock()
	if len(c.pending) != n {
		c.mu.Unlock()
		t.Fatalf("the window drained before the lock was taken (%d ops left of %d): the machine stalled for over a second", len(c.pending), n)
	}
	if !waitFor(5*time.Second, func() bool { return coalescerDrainsWaiting() >= 1 }) {
		c.mu.Unlock()
		t.Fatal("no drain started for the window")
	}
	// The Flushes queued within a few milliseconds, so every timer one of
	// them armed has fired by now.
	time.Sleep(300 * time.Millisecond)
	drains := coalescerDrainsWaiting()
	c.mu.Unlock()

	for range n {
		if err := <-errs; err != nil {
			t.Fatalf("Flush returned %v, want nil", err)
		}
	}
	if drains != 1 {
		t.Fatalf("%d drains started for one window of %d Flushes, want 1", drains, n)
	}
	if got := ran.Load(); got != n {
		t.Fatalf("%d ops ran, want %d", got, n)
	}
}
