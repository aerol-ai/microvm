package docker

import "time"

// The per-image pull failure backoff, shared by the dockerd engine
// (Client.pullImageDedup) and the containerd engine (its Driver.pullImage).
// After a failed pull a node refuses new pulls of that image for a while,
// so a burst of cold creates does not hammer a registry that just failed.
//
// A failure that passes (TransientPullFailure: a timeout, a 5xx, a refused
// connection, a rate limit) starts short and grows while the failures go on
// (#2496). One TLS handshake that timed out on a fresh worker used to
// refuse every create of the image there for the whole
// SB_IMAGE_PULL_FAILURE_BACKOFF (30 s), while placement kept sending creates
// to that worker. A failure that does not pass (a missing tag, a refused
// login) gets the whole limit at once: asking again soon changes nothing.

// pullBackoffFirst is the backoff after the first failure of a streak that
// passes. It doubles with each failure after it.
const pullBackoffFirst = 2 * time.Second

// PullBackoff is how long a node refuses pulls of an image after a failed
// one. limit is SB_IMAGE_PULL_FAILURE_BACKOFF, the longest backoff; 0 or
// less turns the backoff off. streak counts the failures in a row, this one
// included (NextPullStreak): 1 for the first.
func PullBackoff(limit time.Duration, streak int, transient bool) time.Duration {
	if limit <= 0 {
		return 0
	}
	if !transient {
		return limit
	}
	d := min(pullBackoffFirst, limit)
	for i := 1; i < streak && d < limit; i++ {
		d *= 2
	}
	return min(d, limit)
}

// NextPullStreak is the streak of a failure at now. prevStreak and
// prevUntil are the image's last failure (its streak, and when its backoff
// ended); ok is false when the node has none. A failure within limit of
// the last backoff's end is one more in a row; a later one starts a new
// streak, as does the first.
func NextPullStreak(prevStreak int, prevUntil time.Time, ok bool, now time.Time, limit time.Duration) int {
	if !ok || PullFailureForgotten(prevUntil, now, limit) {
		return 1
	}
	return prevStreak + 1
}

// PullFailureForgotten reports whether a failure whose backoff ended at
// until no longer counts toward a streak at now: limit has passed since.
// Until then its entry is kept, expired or not, so the next failure can
// read its streak; a successful pull drops it at once.
func PullFailureForgotten(until, now time.Time, limit time.Duration) bool {
	return !now.Before(until.Add(max(limit, 0)))
}
