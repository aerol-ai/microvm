package netns

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A burst of creates against the warm queue, with a fake host whose
// namespace build takes a fixed time. Measured with:
//
//	go test -run '^$' -bench RefillUnderBurst -benchtime 5x ./internal/network/netns/
//
// "tick_only" is main's refiller (no wake on claim); "refill_on_claim" is
// this one. The defaults are production's: 4 warm slots, a 2 s tick.

const (
	burstDepth  = 4
	burstClaims = 20
	burstTick   = 2 * time.Second
	// burstRealize stands in for one namespace build: netns create,
	// loopback, two IPv6 writes and the CNI ADD. 40 ms is the middle of
	// the plan's 30-50 ms estimate for an inline build on a node.
	burstRealize = 40 * time.Millisecond
)

// delayHost makes every build, a prewarm's or a create's own, take delay.
// The sleep is outside FakeHost's lock so builds overlap, as on a node.
type delayHost struct {
	*FakeHost
	delay time.Duration
}

func (h delayHost) Realize(ctx context.Context, slot Slot) (string, string, error) {
	time.Sleep(h.delay)
	return h.FakeHost.Realize(ctx, slot)
}

type burst struct {
	perSecond     float64
	claims        int
	tick, realize time.Duration
	refillOnClaim bool
}

// run fires the claims at an even pace, each on its own goroutine like a
// create, and returns how many missed the queue. A miss is a create whose
// namespace is named after itself: it built one inline instead of taking a
// warm slot (named after the slot). The pace is the wall clock's: after a
// stall, run fires every claim that came due at once. That suits the
// benchmark, which reports a rate, but not a pass/fail test.
func (c burst) run(tb testing.TB) (misses int) {
	tb.Helper()
	ctx := context.Background()
	p := testPool(tb, 64)
	if !c.refillOnClaim {
		p.claimed = nil // main's refiller: nothing wakes it but the tick
	}
	host := delayHost{FakeHost: NewFakeHost(), delay: c.realize}
	r := NewRefiller(p, host, burstDepth, c.tick)
	go r.Run(ctx)
	defer r.Stop()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		stats, err := p.Stats(ctx)
		if err != nil {
			tb.Fatal(err)
		}
		if stats.Pooled == burstDepth {
			break
		}
		if time.Now().After(deadline) {
			tb.Fatalf("queue never filled: %+v", stats)
		}
	}

	h := NewRuntimeHandoff(p, host)
	gap := time.Duration(float64(time.Second) / c.perSecond)
	var (
		wg     sync.WaitGroup
		missed atomic.Int32
	)
	start := time.Now()
	for i := 0; i < c.claims; i++ {
		time.Sleep(time.Until(start.Add(time.Duration(i) * gap)))
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			path, _, err := h.Provision(ctx, fmt.Sprintf("burst-%02d", i))
			if err != nil {
				tb.Error(err)
				return
			}
			if !strings.HasPrefix(filepath.Base(path), slotNamePrefix) {
				missed.Add(1)
			}
		}(i)
	}
	wg.Wait()
	return int(missed.Load())
}

func BenchmarkRefillUnderBurst(b *testing.B) {
	for _, perSecond := range []float64{5, 10, 30} {
		for _, mode := range []struct {
			name    string
			onClaim bool
		}{{"tick_only", false}, {"refill_on_claim", true}} {
			b.Run(fmt.Sprintf("%gps/%s", perSecond, mode.name), func(b *testing.B) {
				c := burst{perSecond: perSecond, claims: burstClaims, tick: burstTick, realize: burstRealize, refillOnClaim: mode.onClaim}
				total := 0
				for i := 0; i < b.N; i++ {
					total += c.run(b)
				}
				b.ReportMetric(float64(total)/float64(b.N), "misses/burst")
				b.ReportMetric(100*float64(total)/float64(b.N*burstClaims), "miss%")
			})
		}
	}
}

// TestBurstIsServedFromTheWarmQueue: 20 creates against a 1 ms build and
// no tick at all, in bursts of burstDepth creates at once. Before each
// burst the test waits for the queue to be full again, and that wait is
// what checks the refill: with no tick only refill on claim fills the
// queue, and without it the test fails at the second wait ("warm queue
// holds 0 slots, want 4"). The miss check after each burst checks only
// ClaimPooled under burstDepth creates at once: a burst that fits the
// queue must all be served warm. Whether the refill keeps pace with
// creates is TestStreamIsServedFromTheWarmQueue's check; each wait here
// lets the refill take up to 2 s.
//
// The bursts wait for the queue, not the clock. This test used to fire the
// creates 15 ms apart, each at its due time. A CPU-starved CI runner can
// freeze the test process for tens of ms; after that the test fired every
// create that had come due at once, more creates than warm slots, and the
// extra ones built inline (6 of 20 on PR #1687).
func TestBurstIsServedFromTheWarmQueue(t *testing.T) {
	ctx := context.Background()
	p := testPool(t, 64)
	host := delayHost{FakeHost: NewFakeHost(), delay: time.Millisecond}
	startRefiller(t, p, host, burstDepth)
	h := NewRuntimeHandoff(p, host)
	for b := 0; b < burstClaims/burstDepth; b++ {
		waitPooled(t, p, burstDepth)
		var (
			wg     sync.WaitGroup
			missed atomic.Int32
		)
		for i := 0; i < burstDepth; i++ {
			id := fmt.Sprintf("burst-%02d", b*burstDepth+i)
			wg.Add(1)
			go func() {
				defer wg.Done()
				path, _, err := h.Provision(ctx, id)
				if err != nil {
					t.Error(err)
					return
				}
				if !strings.HasPrefix(filepath.Base(path), slotNamePrefix) {
					missed.Add(1)
				}
			}()
		}
		wg.Wait()
		// Each create had a warm slot waiting, whatever the refiller did
		// meanwhile: a miss here is ClaimPooled failing a create, not a
		// slow refill (the wait above checks that).
		if n := missed.Load(); n > 0 {
			t.Fatalf("burst %d: %d of %d creates built their namespace inline; a burst the queue has room for must all be served warm", b, n, burstDepth)
		}
	}
}

// The stream's pace: one create every 15 ms against a 1 ms build, the pace
// of the clock-paced test this file used to have. streamMaxMisses is the
// room a CPU-starved runner needs: there a rebuild can take longer than a
// gap now and then.
const (
	streamGap       = 15 * time.Millisecond
	streamMaxMisses = 2
)

// TestStreamIsServedFromTheWarmQueue is the pace check of refill on claim
// (plan item L5, PR #1014): a stream of 20 creates, five times the queue,
// one every streamGap, with no tick at all. The queue serves it warm only
// if each create's wake gets a slot rebuilt before the next few creates
// empty the queue. A refiller that takes 30 ms more per slot (7 of 20
// built inline, with no CPU limit), or waits 250 ms before it answers a
// wake (12 of 20, with no CPU limit), fails here;
// TestBurstIsServedFromTheWarmQueue's 2 s wait lets both pass.
//
// The stream is paced by completion: one create at a time, each sent one
// gap after the last one returned, never at a due time on the clock. A
// frozen test process then only delays the stream; it never fires a
// backlog of creates at once, which made the clock-paced test flaky. And
// the refiller's writes never queue for the store's one writer behind more
// than the one create in flight.
func TestStreamIsServedFromTheWarmQueue(t *testing.T) {
	ctx := context.Background()
	p := testPool(t, 64)
	host := delayHost{FakeHost: NewFakeHost(), delay: time.Millisecond}
	startRefiller(t, p, host, burstDepth)
	waitPooled(t, p, burstDepth)
	h := NewRuntimeHandoff(p, host)
	misses := 0
	for i := 0; i < burstClaims; i++ {
		if i > 0 {
			time.Sleep(streamGap)
		}
		path, _, err := h.Provision(ctx, fmt.Sprintf("stream-%02d", i))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(filepath.Base(path), slotNamePrefix) {
			misses++
		}
	}
	if misses > 0 {
		t.Logf("%d of %d creates built their namespace inline", misses, burstClaims)
	}
	if misses > streamMaxMisses {
		t.Fatalf("%d of %d creates built their namespace inline; want at most %d (the refill does not keep pace with one create every %v)",
			misses, burstClaims, streamMaxMisses, streamGap)
	}
}

// TestRefillWakeNeverBlocksAndFolds: slot takes with no refiller running
// return at once, and however many there are, they leave one pending pass.
// A Pool built without New (no wake channel) takes slots without blocking
// too.
func TestRefillWakeNeverBlocksAndFolds(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(600, 0).UTC()
	p := testPool(t, 64)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			if _, err := p.Reserve(ctx, fmt.Sprintf("sb-%d", i), now); err != nil {
				t.Errorf("reserve %d: %v", i, err)
			}
		}
		bare := &Pool{st: p.st}
		_, _ = bare.Reserve(ctx, "sb-bare", now)
		_, _, _ = bare.ClaimPooled(ctx, "sb-bare-2", now)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("slot takes blocked with no refiller running")
	}
	if got := len(p.claimed); got != 1 {
		t.Fatalf("pending refill passes = %d, want 1", got)
	}
}

// TestMissWakesRefillOnlyOnceTheCreateHoldsItsSlot: a warm queue miss does
// not wake the refiller; the create's Reserve for its inline build does,
// after the slot is the create's. Woken at the miss, the refill could take
// the last free slot first and fail a create that fits. The end-to-end half
// runs that edge with a live refiller: one slot free, queue empty, and the
// create that misses still gets it.
func TestMissWakesRefillOnlyOnceTheCreateHoldsItsSlot(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(700, 0).UTC()

	p := testPool(t, 1)
	if _, hit, err := p.ClaimPooled(ctx, "sb-miss", now); err != nil || hit {
		t.Fatalf("claim on an empty queue: hit=%v err=%v, want a miss", hit, err)
	}
	if got := len(p.claimed); got != 0 {
		t.Fatalf("a miss left %d pending refill passes, want 0 until the create reserves", got)
	}
	slot, err := p.Reserve(ctx, "sb-miss", now)
	if err != nil || slot.SandboxID != "sb-miss" {
		t.Fatalf("reserve: %+v %v", slot, err)
	}
	if got := len(p.claimed); got != 1 {
		t.Fatalf("pending refill passes after the reserve = %d, want 1", got)
	}

	for i := 0; i < 10; i++ {
		p := testPool(t, 2)
		host := NewFakeHost()
		h := NewRuntimeHandoff(p, host)
		if _, _, err := h.Provision(ctx, "sb-held"); err != nil {
			t.Fatal(err)
		}
		<-p.claimed // sb-held's wake: no refiller is running yet
		host.SetRealizeError(errors.New("cni not ready yet"))
		r := NewRefiller(p, host, 1, refillTick)
		go r.Run(ctx)
		waitFailedPass(t, p, func() bool { return host.RemovedCount() > 0 })
		host.SetRealizeError(nil)
		path, _, err := h.Provision(ctx, "sb-last")
		r.Stop()
		if err != nil {
			t.Fatalf("round %d: create with the last free slot: %v", i, err)
		}
		if filepath.Base(path) != "sb-last" {
			t.Fatalf("round %d: create got %s, want its own inline build", i, path)
		}
	}
}
