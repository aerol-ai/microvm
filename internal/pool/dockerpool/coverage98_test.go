package dockerpool

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"
)

func TestDepthLockedFallsBackToMinDepth(t *testing.T) {
	// reconcileDemandLocked always installs a demand state. A restart, or
	// a state that was dropped, still has to aim at MinDepth.
	p := New(nil)
	key := testKey()
	p.SetConfigured([]Configured{{Key: key, MinDepth: 3, MaxDepth: 9}})
	p.mu.Lock()
	delete(p.demand, key.KeyString())
	got := p.depthLocked(key.KeyString())
	p.mu.Unlock()
	if got != 3 {
		t.Fatalf("depth = %d, want MinDepth 3", got)
	}
}

func TestRecordLoadedDecrementsAnInFlightSpawn(t *testing.T) {
	p := New(nil)
	key := testKey()
	p.MarkSpawning(key.KeyString())
	p.RecordLoaded(&ParkedSlot{ID: "park-1", Key: key, Handle: &fakeHandle{alive: true}})
	p.mu.Lock()
	left := p.spawning[key.KeyString()]
	p.mu.Unlock()
	if left != 0 {
		t.Fatalf("spawning = %d, want 0", left)
	}
}

func TestReapIdleKeepsARecentlyUsedTarget(t *testing.T) {
	p := New(nil)
	p.SetIdleTTL(time.Hour)
	key := testKey()
	p.NoteTarget(key)
	if n := p.ReapIdle(time.Now().UTC()); n != 0 {
		t.Fatalf("reaped %d recently used targets", n)
	}
	if len(p.ListTargets()) != 1 {
		t.Fatal("the recent target was dropped")
	}
}

func TestSpawnBudgetClampsWhenMoreAreInFlightThanWanted(t *testing.T) {
	p := New(nil)
	p.SetDefaultDepth(1)
	key := testKey()
	p.NoteTarget(key)
	p.MarkSpawning(key.KeyString())
	p.MarkSpawning(key.KeyString())
	if got := p.SpawnBudget(key.KeyString()); got != 0 {
		t.Fatalf("budget = %d, want 0", got)
	}
}

func TestRunTakesARefillKickAndAnIdleTick(t *testing.T) {
	p := New(nil)
	// Buffered before Run starts, so the first select takes the kick
	// rather than waiting out the interval.
	p.refillKick <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.Run(ctx, RefillConfig{RefillInterval: 5 * time.Millisecond, SpawnTimeout: time.Second, IdleTTL: time.Hour}, &fakeSpawner{}, nil)
	}()
	time.Sleep(40 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("refill loop did not stop")
	}
}

func TestRunRefillStopsWhenTheContextIsAlreadyCancelled(t *testing.T) {
	p := New(nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	RunRefill(ctx, p, RefillConfig{RefillInterval: time.Hour, SpawnTimeout: time.Hour}, &fakeSpawner{}, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
}

type refusePark struct{}

func (refusePark) CanPark(ParkShape) bool                  { return true }
func (refusePark) ParkReservation(string, ParkShape) error { return errors.New("full") }
func (refusePark) ReleasePark(string)                      {}

func TestRefillTickStopsWhenTheParkIsRefused(t *testing.T) {
	p := New(nil)
	p.SetDefaultDepth(1)
	key := testKey()
	p.NoteTarget(key)
	p.refillTick(context.Background(), RefillConfig{SpawnTimeout: time.Second}, &fakeSpawner{}, refusePark{})
	if p.HasReady(key) {
		t.Fatal("a refused park was queued")
	}
}

func TestRetainFailedDestroyInitializesThePendingMap(t *testing.T) {
	p := New(nil)
	p.pending = nil
	p.retainFailedDestroy(&ParkedSlot{ID: "park-1", ContainerID: "c1"}, nil, errors.New("busy"))
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pending["park-1"] == nil {
		t.Fatal("the failed teardown was not kept")
	}
}

func TestRetryPendingDestroysOrdersByAge(t *testing.T) {
	p := New(nil)
	p.SetSpawner(&fakeSpawner{})
	older := time.Unix(1, 0)
	newer := time.Unix(2, 0)
	p.mu.Lock()
	p.pending["old"] = &pendingDestroy{key: "old", slot: &ParkedSlot{ID: "old"}, since: older, next: older}
	p.pending["new"] = &pendingDestroy{key: "new", slot: &ParkedSlot{ID: "new"}, since: newer, next: newer}
	p.mu.Unlock()
	p.retryPendingDestroys(context.Background(), true)
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.pending) != 0 {
		t.Fatalf("pending = %d, want both teardowns gone", len(p.pending))
	}
}
