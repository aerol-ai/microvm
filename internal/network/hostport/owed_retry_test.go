package hostport

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeAfter is RetryOwedFlushes's clock. Each wait the loop asks for goes
// to asked, and the loop waits until the test fires it. A wait read from
// asked means the tick before it has finished.
type fakeAfter struct {
	asked chan time.Duration
	fire  chan time.Time
}

func newFakeAfter() *fakeAfter {
	return &fakeAfter{asked: make(chan time.Duration, 1), fire: make(chan time.Time)}
}

func (c *fakeAfter) after(d time.Duration) <-chan time.Time {
	c.asked <- d
	return c.fire
}

// next is the wait the loop asks for next.
func (c *fakeAfter) next(t *testing.T) time.Duration {
	t.Helper()
	select {
	case d := <-c.asked:
		return d
	case <-time.After(5 * time.Second):
		t.Fatal("the retry loop did not wait again")
		return 0
	}
}

// tick ends the current wait, and returns the wait after that tick.
func (c *fakeAfter) tick(t *testing.T) time.Duration {
	t.Helper()
	select {
	case c.fire <- time.Time{}:
	case <-time.After(5 * time.Second):
		t.Fatal("the retry loop is not waiting")
	}
	return c.next(t)
}

// startRetries runs f's retry loop on a fake clock until the test ends,
// and returns the clock and a stop that waits for the loop to return.
func startRetries(t *testing.T, f *Forwarder) (*fakeAfter, func()) {
	t.Helper()
	clk := newFakeAfter()
	f.after = clk.after
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		f.RetryOwedFlushes(ctx)
		close(done)
	}()
	stop := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the retry loop did not stop with its context")
		}
	}
	t.Cleanup(stop)
	return clk, stop
}

// An owed flush is retried while the process runs, not only on the next
// removal of the same port or at the next boot (#2129). Retries back off
// while they fail, and once the cause is fixed every owed port is flushed,
// the file goes and the gauge comes back down without a restart.
func TestOwedFlushesAreRetriedWhileRunning(t *testing.T) {
	base := owedGauge.Value()
	var logged strings.Builder
	now := time.Unix(1000, 0)
	fl := &flakyFlush{fail: true}
	f := New(newMem(), fl.flush)
	f.SetLogger(slog.New(slog.NewTextHandler(&logged, nil)))
	f.now = func() time.Time { return now }
	path := filepath.Join(t.TempDir(), "owed")
	if err := f.PersistOwed(path); err != nil {
		t.Fatal(err)
	}
	for _, hp := range []int{22000, 22001} {
		if err := f.Ensure(hp, dnat("10.0.0.5:5432", true)); err != nil {
			t.Fatal(err)
		}
		if err := f.Remove(hp); err == nil {
			t.Fatalf("Remove(%d) with the flush failing: no error", hp)
		}
	}
	clk, stop := startRetries(t, f)
	if d := clk.next(t); d != owedRetryMin {
		t.Fatalf("first wait %v, want %v", d, owedRetryMin)
	}

	// Failing retries double the wait, up to owedRetryMax.
	for i, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, owedRetryMax, owedRetryMax} {
		if d := clk.tick(t); d != want {
			t.Fatalf("wait after failed retry %d = %v, want %v", i+1, d, want)
		}
	}
	if got := f.Owed(); !slices.Equal(got, []int{22000, 22001}) {
		t.Fatalf("owed %v after failed retries, want [22000 22001]", got)
	}
	if got := fl.flushed(); len(got) != 0 {
		t.Fatalf("flushed %v while the flush fails", got)
	}
	// The log line stays rate-limited: the removals logged once, and six
	// retries within owedLogEvery add nothing.
	if n := strings.Count(logged.String(), "conntrack flush failed"); n != 1 {
		t.Fatalf("%d log lines within owedLogEvery, want 1", n)
	}
	now = now.Add(owedLogEvery)
	if d := clk.tick(t); d != owedRetryMax {
		t.Fatalf("wait %v, want %v", d, owedRetryMax)
	}
	if n := strings.Count(logged.String(), "conntrack flush failed"); n != 2 {
		t.Fatalf("%d log lines after owedLogEvery, want 2", n)
	}

	// The cause is fixed: the next retry flushes both, without a removal.
	fl.set(false)
	if d := clk.tick(t); d != owedRetryMin {
		t.Fatalf("wait after a retry that worked = %v, want %v", d, owedRetryMin)
	}
	if got := fl.flushed(); !slices.Equal(got, []int{22000, 22001}) {
		t.Fatalf("flushed %v, want [22000 22001]", got)
	}
	if got := f.Owed(); len(got) != 0 {
		t.Fatalf("still owed %v", got)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the owed file stayed after the retry worked: %v", err)
	}
	if got := owedGauge.Value() - base; got != 0 {
		t.Fatalf("gauge moved %d after the retry worked, want 0", got)
	}

	// Nothing owed: a tick flushes nothing and keeps the short wait.
	if d := clk.tick(t); d != owedRetryMin {
		t.Fatalf("wait with nothing owed = %v, want %v", d, owedRetryMin)
	}
	if got := fl.flushed(); len(got) != 2 {
		t.Fatalf("flushed %v with nothing owed, want no new flush", got)
	}
	stop()
}

// A retry never flushes a port that has a target again: it reads the owed
// set under the forwarder's lock, as Reconcile does, and Ensure takes the
// port out of the set.
func TestOwedRetrySkipsAPortTakenAgain(t *testing.T) {
	fl := &flakyFlush{fail: true}
	f := New(newMem(), fl.flush)
	for _, hp := range []int{22000, 22001} {
		if err := f.Ensure(hp, dnat("10.0.0.5:5432", true)); err != nil {
			t.Fatal(err)
		}
		_ = f.Remove(hp)
	}
	if err := f.Ensure(22001, dnat("10.0.0.9:5432", true)); err != nil {
		t.Fatal(err)
	}
	fl.set(false)
	clk, _ := startRetries(t, f)
	clk.next(t)
	clk.tick(t)
	if got := fl.flushed(); !slices.Equal(got, []int{22000}) {
		t.Fatalf("flushed %v, want only [22000] (22001 is wanted again)", got)
	}
	if got := f.Owed(); len(got) != 0 {
		t.Fatalf("still owed %v", got)
	}
}

// The wait goes back to owedRetryMin after a tick that finds nothing
// owed, even while retries were backing off: the next port to become
// owed is retried within owedRetryMin, not after the long wait.
func TestOwedRetryWaitResetsWhenNothingIsOwed(t *testing.T) {
	fl := &flakyFlush{fail: true}
	f := New(newMem(), fl.flush)
	if err := f.Ensure(22000, dnat("10.0.0.5:5432", true)); err != nil {
		t.Fatal(err)
	}
	_ = f.Remove(22000)
	clk, _ := startRetries(t, f)
	clk.next(t)
	for _, want := range []time.Duration{time.Minute, 2 * time.Minute} {
		if d := clk.tick(t); d != want {
			t.Fatalf("wait after a failed retry = %v, want %v", d, want)
		}
	}
	// Ensure takes the only owed port back, so nothing is owed.
	if err := f.Ensure(22000, dnat("10.0.0.9:5432", true)); err != nil {
		t.Fatal(err)
	}
	if d := clk.tick(t); d != owedRetryMin {
		t.Fatalf("wait after a tick with nothing owed = %v, want %v", d, owedRetryMin)
	}
	if got := fl.flushed(); len(got) != 0 {
		t.Fatalf("flushed %v, want nothing", got)
	}
}

// A tick takes the forwarder's lock once per owed port, not once for them
// all: each flush dumps the whole conntrack table, so an Ensure that
// waited for every owed port's flush would wait for many dumps. Here an
// Ensure of the last owed port comes during the first port's flush. It
// gets the lock between two ports, and the tick then skips that port,
// which has a target again.
func TestOwedRetryLetsEnsureInBetweenPorts(t *testing.T) {
	ports := []int{22000, 22001, 22002, 22003, 22004}
	last := ports[len(ports)-1]
	failing := true
	started, release := make(chan int, len(ports)), make(chan struct{})
	f := New(newMem(), func(hp int) error {
		if failing {
			return errors.New("operation not permitted")
		}
		started <- hp
		<-release
		return nil
	})
	for _, hp := range ports {
		if err := f.Ensure(hp, dnat("10.0.0.5:5432", true)); err != nil {
			t.Fatal(err)
		}
		_ = f.Remove(hp)
	}
	failing = false // set before the loop starts, so the loop reads it after
	clk, _ := startRetries(t, f)
	clk.next(t)
	select {
	case clk.fire <- time.Time{}:
	case <-time.After(5 * time.Second):
		t.Fatal("the retry loop is not waiting")
	}
	var flushed []int
	select {
	case hp := <-started:
		flushed = append(flushed, hp)
	case <-time.After(5 * time.Second):
		t.Fatal("the retry did not flush")
	}
	ensured := make(chan error, 1)
	go func() { ensured <- f.Ensure(last, dnat("10.0.0.9:5432", true)) }()
	// Exactly one flush waits for release at the top of each pass. Each is
	// held long enough that the waiting Ensure passes sync.Mutex's 1 ms
	// starvation bound, so it gets the lock at the next release at the
	// latest.
	for done := false; !done; {
		time.Sleep(20 * time.Millisecond)
		release <- struct{}{}
		select {
		case err := <-ensured:
			if err != nil {
				t.Fatal(err)
			}
			done = true
		case hp := <-started:
			flushed = append(flushed, hp)
		case <-time.After(5 * time.Second):
			t.Fatal("neither Ensure returned nor the next port was flushed")
		}
	}
	close(release)
	if d := clk.next(t); d != owedRetryMin {
		t.Fatalf("wait after the tick = %v, want %v", d, owedRetryMin)
	}
	for len(started) > 0 {
		flushed = append(flushed, <-started)
	}
	if slices.Contains(flushed, last) {
		t.Fatalf("flushed %v: %d was flushed after Ensure waited for it, so Ensure waited for the whole tick", flushed, last)
	}
	if got := f.Owed(); len(got) != 0 {
		t.Fatalf("still owed %v", got)
	}
}

// A retry holds the forwarder's lock while it flushes, as Reconcile does:
// an Ensure that comes during the flush waits for it. Without the lock, a
// retry that read the owed set could flush a port that Ensure gives a new
// target in the meantime, and cut that target's new connections.
func TestOwedRetryHoldsTheLockWhileItFlushes(t *testing.T) {
	failing := true
	started, release := make(chan int, 1), make(chan struct{})
	f := New(newMem(), func(hp int) error {
		if failing {
			return errors.New("operation not permitted")
		}
		started <- hp
		<-release
		return nil
	})
	if err := f.Ensure(22000, dnat("10.0.0.5:5432", true)); err != nil {
		t.Fatal(err)
	}
	_ = f.Remove(22000)
	failing = false // set before the loop starts, so the loop reads it after
	clk, _ := startRetries(t, f)
	clk.next(t)
	select {
	case clk.fire <- time.Time{}:
	case <-time.After(5 * time.Second):
		t.Fatal("the retry loop is not waiting")
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the retry did not flush 22000")
	}
	ensured := make(chan error, 1)
	go func() { ensured <- f.Ensure(22000, dnat("10.0.0.9:5432", true)) }()
	select {
	case err := <-ensured:
		close(release)
		t.Fatalf("Ensure returned (%v) while the retry was flushing, want it to wait for the flush", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-ensured:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Ensure did not return after the flush")
	}
	if d := clk.next(t); d != owedRetryMin {
		t.Fatalf("wait after a retry that worked = %v, want %v", d, owedRetryMin)
	}
	if got := f.Owed(); len(got) != 0 {
		t.Fatalf("still owed %v", got)
	}
}

// With no flusher nothing is ever owed, so the loop only waits.
func TestOwedRetryWithoutAFlusher(t *testing.T) {
	f := New(newMem(), nil)
	if err := f.Ensure(22000, dnat("10.0.0.5:5432", true)); err != nil {
		t.Fatal(err)
	}
	if err := f.Remove(22000); err != nil {
		t.Fatal(err)
	}
	clk, _ := startRetries(t, f)
	clk.next(t)
	if d := clk.tick(t); d != owedRetryMin {
		t.Fatalf("wait %v, want %v", d, owedRetryMin)
	}
}

// New's clock is the real one, so a forwarder built outside the tests
// retries on real time.
func TestNewRetriesOnRealTime(t *testing.T) {
	f := New(newMem(), nil)
	select {
	case <-f.after(time.Millisecond):
	case <-time.After(5 * time.Second):
		t.Fatal("New's retry clock never fired")
	}
}
