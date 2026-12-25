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
// flushes it the way Reconcile does: under f.mu, so a port that gets a
// target again between ticks is never flushed by a retry (owed.go says
// why). An Ensure that comes during that flush waits for it, as it waits
// for Reconcile's. This happens only while something is owed and at most
// once per wait, and a flush that keeps failing usually fails at once
// (the kernel refuses the request). A retry that fails doubles the wait,
// up to owedRetryMax. One that works, or that finds nothing owed, goes
// back to owedRetryMin. The gauge, the file and the rate-limited log line
// move as they do for any other flush.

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

// retryOwed is one tick: it flushes what is owed and returns the next wait.
func (f *Forwarder) retryOwed(wait time.Duration) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.owed) == 0 {
		return owedRetryMin
	}
	if f.flushOwedLocked() != nil {
		return min(2*wait, owedRetryMax)
	}
	return owedRetryMin
}
