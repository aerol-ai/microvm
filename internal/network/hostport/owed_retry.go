package hostport

// Owed flushes are retried while the process runs (#2129). Before this,
// an owed port was flushed again only by a later removal of the same
// port, by a reconcile, prune or clear, or at the next boot. So once the
// cause was fixed (nf_conntrack_netlink loaded, say), the other owed
// ports waited for a restart, and their old flows kept their old
// destination until then.
//
// RetryOwedFlushes is a slow loop beside the forwarder. While nothing is
// owed, a tick only reads the size of the set. While something is, a tick
// flushes each owed port under f.mu, checking first that it is still
// owed, so a port that gets a target again is never flushed by a retry
// (owed.go says why). The tick takes f.mu once per port, not once for
// them all: each flush dumps the whole conntrack table, and with many
// ports owed one hold for all of them would keep every Ensure and Remove
// on the node waiting for every dump. This way an Ensure waits for at
// most about one port's flush. A flush that keeps failing usually fails
// at once (the kernel refuses the request), and a tick stops at the first
// port that fails. A retry that fails doubles the wait, up to
// owedRetryMax. One that works, or that finds nothing owed, goes back to
// owedRetryMin. The gauge, the file and the rate-limited log line move as
// they do for any other flush.

import (
	"context"
	"time"
)

const (
	// owedRetryMin is the wait before the first retry, and again after a
	// retry that works: an owed port is flushed within about this long of
	// its cause being fixed, unless retries are backing off.
	owedRetryMin = 30 * time.Second
	// owedRetryMax caps the wait while retries keep failing.
	owedRetryMax = 10 * time.Minute
)

// RetryOwedFlushes flushes the owed host ports again until ctx ends. It
// blocks: run it in its own goroutine, beside the forwarder's other users.
func (f *Forwarder) RetryOwedFlushes(ctx context.Context) {
	wait := owedRetryMin
	for {
		select {
		case <-ctx.Done():
			return
		case <-f.after(wait):
		}
		wait = f.retryOwed(wait)
	}
}

// retryOwed is one tick: it flushes what was owed when it began, one port
// at a time, and returns the next wait. A port owed after that waits for
// the next tick.
func (f *Forwarder) retryOwed(wait time.Duration) time.Duration {
	f.mu.Lock()
	ports := f.owedLocked()
	f.mu.Unlock()
	for _, hp := range ports {
		if f.retryOwedPort(hp) != nil {
			return min(2*wait, owedRetryMax)
		}
	}
	return owedRetryMin
}

// retryOwedPort flushes hp under f.mu if it is still owed.
func (f *Forwarder) retryOwedPort(hp int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.owed[hp] {
		return nil
	}
	defer f.settleOwedLocked()
	if err := f.flush(hp); err != nil {
		return f.flushFailedLocked(hp, err)
	}
	delete(f.owed, hp)
	return nil
}
