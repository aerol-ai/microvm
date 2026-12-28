package service

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// fakePinClock is a pinClock that moves only when a test witness's call
// moves it (spend). The pin tests that hold a time rule (a lock wait, the
// budget, the hold estimate) read it, so the rule counts the witness's time
// and nothing else. On the wall clock those tests also counted each
// record's fsync, one after another on the sink's one writer, and the
// receipt's fsyncs under the ship lock: a loaded runner stretched those
// past the rule and the tests failed with the code doing what it should
// (#2599).
type fakePinClock struct {
	mu       sync.Mutex
	now      time.Time
	timeouts []*fakePinTimeout
}

// newFakePinClock starts at the Unix epoch, well before any wall-clock
// deadline: a context.WithTimeout made under one of its contexts (the
// ship's own read and write timeouts) keeps the fake deadline, which comes
// first.
func newFakePinClock() *fakePinClock { return &fakePinClock{now: time.Unix(0, 0).UTC()} }

func (c *fakePinClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock d on and ends every timeout due by then.
func (c *fakePinClock) Advance(d time.Duration) {
	c.advance(func(now time.Time) time.Time { return now.Add(d) })
}

// AdvanceTo moves the clock to at, when that is later.
func (c *fakePinClock) AdvanceTo(at time.Time) {
	c.advance(func(now time.Time) time.Time {
		if at.After(now) {
			return at
		}
		return now
	})
}

func (c *fakePinClock) advance(next func(time.Time) time.Time) {
	c.mu.Lock()
	c.now = next(c.now)
	var due []*fakePinTimeout
	keep := c.timeouts[:0]
	for _, t := range c.timeouts {
		switch {
		case !t.deadline.After(c.now):
			due = append(due, t)
		case t.Err() == nil:
			keep = append(keep, t)
		}
	}
	clear(c.timeouts[len(keep):])
	c.timeouts = keep
	c.mu.Unlock()
	for _, t := range due {
		t.end(context.DeadlineExceeded)
	}
}

func (c *fakePinClock) WithTimeout(parent context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	t := &fakePinTimeout{parent: parent, done: make(chan struct{})}
	c.mu.Lock()
	t.deadline = c.now.Add(d)
	due := d <= 0
	if !due {
		c.timeouts = append(c.timeouts, t)
	}
	c.mu.Unlock()
	if due {
		t.end(context.DeadlineExceeded)
	}
	stop := context.AfterFunc(parent, func() { t.end(parent.Err()) })
	return t, func() {
		stop()
		t.end(context.Canceled)
	}
}

// spend is a test witness's call that takes d on c: the clock moves d on,
// or to ctx's deadline when that comes first, and the call then ends with
// ctx, as a real call cut by its timeout does. A wall-clock deadline (a
// regular ship's) is always later than this clock, so it never cuts.
func (c *fakePinClock) spend(ctx context.Context, d time.Duration) error {
	if dl, ok := ctx.Deadline(); ok && !dl.After(c.Now().Add(d)) {
		c.AdvanceTo(dl)
		<-ctx.Done()
		return ctx.Err()
	}
	c.Advance(d)
	return ctx.Err()
}

// fakePinTimeout is fakePinClock's context. It is done when the clock
// passes its deadline (context.DeadlineExceeded, as a real timeout says),
// when its parent is, or when it is cancelled. Its own Done channel makes
// a child context watch it rather than its parent's.
type fakePinTimeout struct {
	parent   context.Context
	deadline time.Time
	done     chan struct{}
	mu       sync.Mutex
	err      error
}

func (t *fakePinTimeout) Deadline() (time.Time, bool) { return t.deadline, true }
func (t *fakePinTimeout) Done() <-chan struct{}       { return t.done }
func (t *fakePinTimeout) Value(key any) any           { return t.parent.Value(key) }

func (t *fakePinTimeout) Err() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.err
}

func (t *fakePinTimeout) end(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.err == nil {
		t.err = err
		close(t.done)
	}
}

// The fake clock behaves as the pin path reads a real one: a timeout ends
// only when the clock passes it, with the error a real deadline gives,
// and so does a context made under it; a cancel or a parent ends it too;
// and a witness call is cut at its deadline.
func TestFakePinClock(t *testing.T) {
	ctx := context.Background()
	isDone := func(c context.Context) bool {
		select {
		case <-c.Done():
			return true
		default:
			return false
		}
	}
	t.Run("a deadline", func(t *testing.T) {
		clock := newFakePinClock()
		wait, cancel := clock.WithTimeout(ctx, time.Second)
		defer cancel()
		// The ship's own read timeout, made under the budget.
		read, cancelRead := context.WithTimeout(wait, 10*time.Second)
		defer cancelRead()
		if dl, _ := read.Deadline(); !dl.Equal(clock.Now().Add(time.Second)) {
			t.Fatalf("a timeout made under it has deadline %s, want the fake one", dl)
		}
		clock.Advance(999 * time.Millisecond)
		if isDone(wait) || wait.Err() != nil {
			t.Fatal("a timeout ended before the clock passed it")
		}
		clock.Advance(time.Millisecond)
		if !isDone(wait) || !errors.Is(wait.Err(), context.DeadlineExceeded) {
			t.Fatalf("a timeout the clock passed: %v", wait.Err())
		}
		<-read.Done()
		if !errors.Is(read.Err(), context.DeadlineExceeded) {
			t.Fatalf("a timeout made under it: %v", read.Err())
		}
		if len(clock.timeouts) != 0 {
			t.Fatalf("%d timeouts left on the clock", len(clock.timeouts))
		}
	})
	t.Run("a cancel, a parent and none", func(t *testing.T) {
		clock := newFakePinClock()
		wait, cancel := clock.WithTimeout(ctx, time.Second)
		cancel()
		if !errors.Is(wait.Err(), context.Canceled) {
			t.Fatalf("cancelled: %v", wait.Err())
		}
		parent, stop := context.WithCancel(ctx)
		child, cancelChild := clock.WithTimeout(parent, time.Second)
		defer cancelChild()
		stop()
		<-child.Done()
		if !errors.Is(child.Err(), context.Canceled) {
			t.Fatalf("a parent that stopped: %v", child.Err())
		}
		if now, _ := clock.WithTimeout(ctx, 0); !errors.Is(now.Err(), context.DeadlineExceeded) {
			t.Fatalf("no time at all: %v", now.Err())
		}
		clock.Advance(time.Second) // drops the cancelled ones
		if len(clock.timeouts) != 0 {
			t.Fatalf("%d timeouts left on the clock", len(clock.timeouts))
		}
	})
	t.Run("a witness call", func(t *testing.T) {
		clock := newFakePinClock()
		start := clock.Now()
		budget, cancel := clock.WithTimeout(ctx, 250*time.Millisecond)
		defer cancel()
		if err := clock.spend(budget, 200*time.Millisecond); err != nil || clock.Now().Sub(start) != 200*time.Millisecond {
			t.Fatalf("a call inside its budget: %v after %s", err, clock.Now().Sub(start))
		}
		if err := clock.spend(budget, 200*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) || clock.Now().Sub(start) != 250*time.Millisecond {
			t.Fatalf("a call cut at its budget: %v after %s", err, clock.Now().Sub(start))
		}
		// A regular ship's wall-clock deadline never cuts it.
		real, stop := context.WithTimeout(ctx, time.Hour)
		defer stop()
		if err := clock.spend(real, 2*time.Hour); err != nil {
			t.Fatalf("a call under a wall-clock deadline: %v", err)
		}
		clock.AdvanceTo(start) // never back
		if got := clock.Now().Sub(start); got != 250*time.Millisecond+2*time.Hour {
			t.Fatalf("the clock went back to %s", got)
		}
	})
	if (&Service{}).pinClockFor() != (wallPinClock{}) {
		t.Fatal("a service with no test clock does not read the wall clock")
	}
}
