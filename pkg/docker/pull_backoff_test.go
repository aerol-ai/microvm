package docker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"
	"time"

	remoteerrors "github.com/containerd/containerd/v2/core/remotes/errors"
)

// A failure of the transport starts short and doubles while the failures
// go on, up to the limit; any other gets the limit at once (#2496).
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

// Only a failure of the transport starts short (#2496). A rate limit gets
// the whole limit at once: the registry's limit is shared by the fleet, and
// 2,000 workers retrying a 429 within seconds would make it worse for all.
func TestPullBackoffStartsShort(t *testing.T) {
	const limit = 30 * time.Second
	status := func(code int, text string) error {
		return fmt.Errorf("failed to resolve reference: %w", remoteerrors.ErrUnexpectedStatus{Status: text, StatusCode: code, RequestMethod: "HEAD", RequestURL: "https://r/v2/a/manifests/1"})
	}
	for _, tc := range []struct {
		name  string
		err   error
		first time.Duration // the backoff of a first failure
	}{
		{"TLS handshake timeout", errors.New(`failed to fetch anonymous token: Get "https://public.ecr.aws/token/": net/http: TLS handshake timeout`), 2 * time.Second},
		{"i/o timeout", errors.New("dial tcp 10.0.0.9:443: i/o timeout"), 2 * time.Second},
		{"network timeout, typed", fmt.Errorf("pull: %w", &net.OpError{Op: "dial", Err: timeoutError{}}), 2 * time.Second},
		{"connection refused", errors.New("dial tcp 10.0.0.9:5000: connect: connection refused"), 2 * time.Second},
		{"connection reset, typed", fmt.Errorf("pull: %w", syscall.ECONNRESET), 2 * time.Second},
		{"registry 500, typed", status(500, "500 Internal Server Error"), 2 * time.Second},
		{"registry 503", errors.New(`unexpected status from GET request to http://r/v2/: 503 Service Unavailable`), 2 * time.Second},
		{"rate limited, typed", status(429, "429 Too Many Requests"), limit},
		{"rate limited", errors.New(`unexpected status from HEAD request to https://registry-1.docker.io/v2/library/alpine/manifests/3.20: 429 Too Many Requests`), limit},
		{"rate limited, dockerd", errors.New("toomanyrequests: You have reached your pull rate limit."), limit},
		{"missing tag", errors.New(`failed to resolve reference "r/a:1": r/a:1: not found`), limit},
		{"refused login", status(401, "401 Unauthorized"), limit},
		{"caller left", fmt.Errorf("pull: %w", context.Canceled), limit},
		{"something else", errors.New("invalid reference format"), limit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := PullBackoff(limit, 1, PullBackoffStartsShort(tc.err)); got != tc.first {
				t.Fatalf("first backoff of %v = %v, want %v", tc.err, got, tc.first)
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
	// A rate limit as the first failure gets the whole limit, and so does
	// the Retry-After of its create.
	c.pullMu.Lock()
	c.recordPullFailureLocked("k", nil)
	c.pullMu.Unlock()
	rateLimited := errors.New(`unexpected status from HEAD request to https://registry-1.docker.io/v2/library/alpine/manifests/3.20: 429 Too Many Requests`)
	if got, streak := step(rateLimited); got != limit || streak != 1 {
		t.Fatalf("a first rate limit: backoff %v, streak %d; want the limit, 1", got, streak)
	}
	if left := c.pullRetryAfter("k"); left <= limit-time.Second || left > limit {
		t.Fatalf("Retry-After of a rate limit %v, want the limit", left)
	}
	if left := c.pullRetryAfter("none"); left != limit {
		t.Fatalf("Retry-After with no entry %v, want the limit", left)
	}
}
