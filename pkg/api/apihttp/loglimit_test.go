package apihttp

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeClock is a settable clock for LogLimiter.now. Its readings carry no
// monotonic part, like a wall clock that an operator or NTP can step.
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

// A LogLimiter lets the first line through, holds back the lines that follow
// within LogLimitEvery, and once the gap has passed lets the next one through
// with the count it held back. A nil logger neither logs nor counts.
func TestLogLimiterSpacesOutLines(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	clock := &fakeClock{t: time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC)}
	l := LogLimiter{now: clock.now}

	l.Warn(nil, "w-1", "nobody hears this")
	l.Warn(logger, "w-1", "peer down", "node", "w-1")
	l.Warn(logger, "w-1", "peer down", "node", "w-1")
	clock.t = clock.t.Add(LogLimitEvery - time.Millisecond)
	l.Warn(logger, "w-1", "peer down", "node", "w-1")
	if n := strings.Count(logs.String(), "peer down"); n != 1 {
		t.Fatalf("lines in the gap = %d, want 1: %q", n, logs.String())
	}
	if strings.Contains(logs.String(), "suppressed") {
		t.Fatalf("first line reports held-back lines: %q", logs.String())
	}

	// The gap has passed: the next line goes out and counts the two held
	// back (the nil-logger call counted nothing).
	clock.t = clock.t.Add(time.Millisecond)
	logs.Reset()
	l.Warn(logger, "w-1", "peer down", "node", "w-1")
	if !strings.Contains(logs.String(), "suppressed=2") || !strings.Contains(logs.String(), "held_back=w-1") {
		t.Fatalf("line after the gap = %q, want suppressed=2 held_back=w-1", logs.String())
	}

	// Reset ends the gap at once: the next line goes out and reports the
	// line held back since the last one.
	l.Warn(logger, "w-1", "peer down", "node", "w-1")
	l.Reset()
	logs.Reset()
	l.Warn(logger, "w-1", "peer down", "node", "w-1")
	if n := strings.Count(logs.String(), "peer down"); n != 1 || !strings.Contains(logs.String(), "suppressed=1") {
		t.Fatalf("line after Reset = %q, want one line with suppressed=1", logs.String())
	}
}

// A burst about one node does not hide another node: the line after the
// gap names every node it held back, first held first, up to MaxHeldKeys,
// while the count covers all of them.
func TestLogLimiterNamesHeldBackKeys(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	clock := &fakeClock{t: time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC)}
	l := LogLimiter{now: clock.now}

	l.Warn(logger, "worker-a", "node down", "node", "worker-a")
	for range 49 {
		l.Warn(logger, "worker-a", "node down", "node", "worker-a")
	}
	l.Warn(logger, "worker-b", "node down", "node", "worker-b")
	l.Warn(logger, "", "node down") // no key: counted, not named
	clock.t = clock.t.Add(LogLimitEvery)
	logs.Reset()
	l.Warn(logger, "worker-c", "node down", "node", "worker-c")
	if !strings.Contains(logs.String(), "suppressed=51") || !strings.Contains(logs.String(), "held_back=worker-a,worker-b\n") {
		t.Fatalf("line after the gap = %q, want suppressed=51 held_back=worker-a,worker-b", logs.String())
	}

	// More distinct keys than MaxHeldKeys: the first ones are named, the
	// count has them all.
	for i := range MaxHeldKeys + 5 {
		l.Warn(logger, fmt.Sprintf("w-%02d", i), "node down")
	}
	clock.t = clock.t.Add(LogLimitEvery)
	ok, n, held := l.Allow("w-last")
	if !ok || n != MaxHeldKeys+5 || len(held) != MaxHeldKeys || held[0] != "w-00" || held[MaxHeldKeys-1] != fmt.Sprintf("w-%02d", MaxHeldKeys-1) {
		t.Fatalf("Allow after the gap = %v, %d, %v; want %d lines and the first %d keys", ok, n, held, MaxHeldKeys+5, MaxHeldKeys)
	}
}

// A wall clock stepped back must not silence the lines until it catches up:
// a reading earlier than the last line's lets the next line through. The
// production clock (time.Now) measures the gap on its monotonic reading,
// which never steps back.
func TestLogLimiterClockStepBack(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC)}
	l := LogLimiter{now: clock.now}
	if ok, _, _ := l.Allow("w-1"); !ok {
		t.Fatal("first line held back")
	}
	clock.t = clock.t.Add(time.Second)
	if ok, _, _ := l.Allow("w-1"); ok {
		t.Fatal("line inside the gap let through")
	}
	clock.t = clock.t.Add(-time.Hour) // an operator or NTP steps the clock back
	if ok, n, _ := l.Allow("w-1"); !ok || n != 1 {
		t.Fatalf("line after the clock stepped back: ok=%v suppressed=%d, want through with 1", ok, n)
	}
	clock.t = clock.t.Add(time.Second)
	if ok, _, _ := l.Allow("w-1"); ok {
		t.Fatal("the gap restarts from the stepped-back reading")
	}

	// The real clock keeps a monotonic reading in what it stores.
	var real LogLimiter
	real.Allow("w-1")
	if !strings.Contains(real.last.String(), " m=") {
		t.Fatalf("stored time %v has no monotonic reading", real.last)
	}
}

// Callers racing for the same gap: exactly one wins it.
func TestLogLimiterOneLinePerGapUnderRace(t *testing.T) {
	var l LogLimiter
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _, _ := l.Allow("w-1"); ok {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if allowed != 1 {
		t.Fatalf("allowed = %d, want 1", allowed)
	}
	if l.suppressed != 31 || len(l.held) != 1 {
		t.Fatalf("suppressed = %d, held = %v; want 31 and [w-1]", l.suppressed, l.held)
	}
}
