package apihttp

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// A LogLimiter lets the first line through, holds back the lines that follow
// within LogLimitEvery, and once the gap has passed lets the next one through
// with the count it held back. A nil logger neither logs nor counts.
func TestLogLimiterSpacesOutLines(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	var l LogLimiter

	l.Warn(nil, "nobody hears this")
	l.Warn(logger, "peer down", "node", "w-1")
	l.Warn(logger, "peer down", "node", "w-1")
	l.Warn(logger, "peer down", "node", "w-1")
	if n := strings.Count(logs.String(), "peer down"); n != 1 {
		t.Fatalf("lines in the gap = %d, want 1: %q", n, logs.String())
	}
	if strings.Contains(logs.String(), "suppressed") {
		t.Fatalf("first line reports held-back lines: %q", logs.String())
	}

	// The gap has passed: the next line goes out and counts the two held
	// back (the nil-logger call counted nothing).
	l.last.Store(time.Now().Add(-LogLimitEvery).UnixNano())
	logs.Reset()
	l.Warn(logger, "peer down", "node", "w-1")
	if !strings.Contains(logs.String(), "suppressed=2") {
		t.Fatalf("line after the gap = %q, want suppressed=2", logs.String())
	}

	// Reset ends the gap at once: the next line goes out and reports the
	// line held back since the last one.
	l.Warn(logger, "peer down", "node", "w-1")
	l.Reset()
	logs.Reset()
	l.Warn(logger, "peer down", "node", "w-1")
	if n := strings.Count(logs.String(), "peer down"); n != 1 || !strings.Contains(logs.String(), "suppressed=1") {
		t.Fatalf("line after Reset = %q, want one line with suppressed=1", logs.String())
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
			if ok, _ := l.Allow(); ok {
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
	if got := l.suppressed.Load(); got != 31 {
		t.Fatalf("suppressed = %d, want 31", got)
	}
}
