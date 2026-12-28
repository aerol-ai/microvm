package docker

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A failure that passes starts short and doubles while the failures go on,
// up to the limit; one that does not pass gets the limit at once (#2496).
func TestPullBackoff(t *testing.T) {
	const limit = 30 * time.Second
	for _, tc := range []struct {
		name      string
		limit     time.Duration
		streak    int
		transient bool
		want      time.Duration
	}{
		{"off", 0, 1, true, 0},
		{"off, below zero", -time.Second, 3, false, 0},
		{"first blip", limit, 1, true, 2 * time.Second},
		{"second in a row", limit, 2, true, 4 * time.Second},
		{"third in a row", limit, 3, true, 8 * time.Second},
		{"fourth in a row", limit, 4, true, 16 * time.Second},
		{"fifth reaches the limit", limit, 5, true, limit},
		{"long streak stays at the limit", limit, 40, true, limit},
		{"no streak counted", limit, 0, true, 2 * time.Second},
		{"a missing tag gets the limit", limit, 1, false, limit},
		{"a limit below the first step", time.Second, 1, true, time.Second},
		{"a limit between steps", 5 * time.Second, 3, true, 5 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PullBackoff(tc.limit, tc.streak, tc.transient); got != tc.want {
				t.Fatalf("PullBackoff(%v, %d, %v) = %v, want %v", tc.limit, tc.streak, tc.transient, got, tc.want)
			}
		})
	}
}

// A failure within the limit of the last backoff's end is one more in a
// row; a later one, or the first, starts a new streak.
func TestNextPullStreak(t *testing.T) {
	const limit = 30 * time.Second
	now := time.Date(2026, 12, 28, 10, 43, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		prev  int
		until time.Time
		ok    bool
		want  int
	}{
		{"the first failure", 0, time.Time{}, false, 1},
		{"right after the backoff", 1, now.Add(-time.Second), true, 2},
		{"while the backoff runs", 2, now.Add(time.Second), true, 3},
		{"just inside the limit", 3, now.Add(-limit + time.Nanosecond), true, 4},
		{"the limit after the backoff", 4, now.Add(-limit), true, 1},
		{"long after", 4, now.Add(-time.Hour), true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := NextPullStreak(tc.prev, tc.until, tc.ok, now, limit); got != tc.want {
				t.Fatalf("NextPullStreak = %d, want %d", got, tc.want)
			}
		})
	}
}

// The dockerd engine's backoff (#2496): one failure that passes refuses
// the image for 2 s, not the whole limit, and says so in Retry-After;
// failures in a row grow it; a pull that works ends the streak; a caller
// that left leaves the streak as it was.
func TestClientPullBackoffGrows(t *testing.T) {
	const limit = 30 * time.Second
	blip := errors.New("dial tcp 10.0.0.9:5000: connect: connection refused")
	c := &Client{pullBackoff: limit}
	step := func(err error) (time.Duration, int) {
		t.Helper()
		c.pullMu.Lock()
		defer c.pullMu.Unlock()
		c.recordPullFailureLocked("k", err)
		f := c.pullFailures["k"]
		return f.retryAt.Sub(f.createdAt), f.streak
	}
	for i, want := range []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second} {
		if got, streak := step(blip); got != want || streak != i+1 {
			t.Fatalf("failure %d: backoff %v, streak %d; want %v, %d", i+1, got, streak, want, i+1)
		}
	}
	if left := c.pullRetryAfter("k"); left <= 4*time.Second || left > 8*time.Second {
		t.Fatalf("Retry-After %v, want what is left of the 8 s backoff", left)
	}
	if _, streak := step(context.Canceled); streak != 3 {
		t.Fatalf("a caller that left changed the streak to %d", streak)
	}
	c.pullMu.Lock()
	c.recordPullFailureLocked("k", nil)
	_, kept := c.pullFailures["k"]
	c.pullMu.Unlock()
	if kept {
		t.Fatal("a pull that worked kept the streak")
	}
	if got, streak := step(blip); got != 2*time.Second || streak != 1 {
		t.Fatalf("after a pull that worked: backoff %v, streak %d; want 2s, 1", got, streak)
	}
	if left := c.pullRetryAfter("k"); left <= 0 || left > 2*time.Second {
		t.Fatalf("Retry-After after one blip %v, want at most 2s", left)
	}
	missing := errors.New(`failed to resolve reference "r/a:1": r/a:1: not found`)
	if got, _ := step(missing); got != limit {
		t.Fatalf("a missing tag: backoff %v, want the limit", got)
	}
	if left := c.pullRetryAfter("none"); left != limit {
		t.Fatalf("Retry-After with no entry %v, want the limit", left)
	}
}
