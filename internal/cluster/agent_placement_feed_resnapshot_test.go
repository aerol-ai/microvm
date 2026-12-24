package cluster

import (
	"context"
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// The wait before a resnapshot's page walk is uniform over [0, spread):
// spread is the 30 s cap, or half the age limit when that is smaller, so
// the wait alone never puts the rows past it.
func TestPlacementFeedResnapshotDelayIsBounded(t *testing.T) {
	below1 := math.Nextafter(1, 0)
	for _, tc := range []struct {
		name     string
		maxStale time.Duration
		rand     float64
		want     time.Duration
	}{
		{"no age limit: the cap", 0, 0.5, 15 * time.Second},
		{"default age limit (15 s): half of it", 15 * time.Second, 0.5, 3750 * time.Millisecond},
		{"long age limit: the cap", 2 * time.Minute, 0.5, 15 * time.Second},
		{"the lowest draw waits nothing", 15 * time.Second, 0, 0},
		{"the highest draw stays under the spread", 15 * time.Second, below1, time.Duration(below1 * float64(7500*time.Millisecond))},
	} {
		f := &agentPlacementFeed{maxStale: tc.maxStale, rand: func() float64 { return tc.rand }}
		if got := f.resnapshotDelay(); got != tc.want {
			t.Errorf("%s: delay = %v, want %v", tc.name, got, tc.want)
		}
	}
	// The real source stays in bounds too.
	f := &agentPlacementFeed{maxStale: 15 * time.Second}
	for range 1000 {
		if d := f.resnapshotDelay(); d < 0 || d >= 7500*time.Millisecond {
			t.Fatalf("delay %v outside [0, 7.5s)", d)
		}
	}
}

// The run loop takes the wait when a poll answers Resnapshot, before the
// page walk, and not on the first load at start. A stop during the wait
// ends the loop without the walk.
func TestPlacementFeedWaitsBeforeAResnapshot(t *testing.T) {
	oldMin := feedBackoffMin
	feedBackoffMin = 20 * time.Millisecond
	defer func() { feedBackoffMin = oldMin }()

	srv, cleanup := newTestCluster(t, "srv-feed-resnap", true, nil)
	defer cleanup()
	waitForLeader(t, srv, 10*time.Second)
	ctx := context.Background()
	if err := srv.applyCommand(ctx, place("sb1", "w1")); err != nil {
		t.Fatal(err)
	}
	var offline atomic.Bool
	var walks atomic.Int32
	cp := feedControlPlane(srv, nil, &offline)
	agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == PublicInternalPlacementsPagePath && !offline.Load() {
			walks.Add(1)
		}
		cp.ServeHTTP(w, r)
	}), Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleWorker})

	var mu sync.Mutex
	var waits []time.Duration
	var walksAtWait []int32
	release := make(chan bool)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	f := &agentPlacementFeed{
		rows:     make(map[string]Placement),
		maxStale: 4 * time.Second,
		stop:     cancel,
		done:     make(chan struct{}),
		rand:     func() float64 { return 0.75 },
		sleep: func(ctx context.Context, d time.Duration) bool {
			mu.Lock()
			waits = append(waits, d)
			walksAtWait = append(walksAtWait, walks.Load())
			mu.Unlock()
			select {
			case ok := <-release:
				return ok
			case <-ctx.Done():
				return false
			}
		},
	}
	agent.feed = f
	go agent.runPlacementFeed(runCtx, f)
	// The feed's own rows: feedIDs would fall back to a page walk of its
	// own while the feed is not synced, and the walk count would include it.
	synced := func(ids ...string) bool {
		f.mu.RLock()
		defer f.mu.RUnlock()
		for _, id := range ids {
			if _, ok := f.rows[id]; !ok {
				return false
			}
		}
		return f.synced
	}

	waitForFeed(t, "the first load", func() bool { return synced("sb1") })
	mu.Lock()
	if len(waits) != 0 {
		mu.Unlock()
		t.Fatalf("the first load waited %v; only a resnapshot answer waits", waits)
	}
	mu.Unlock()

	// Take away the agent's cursor, as in TestAgentPlacementFeedTracksTheServer.
	offline.Store(true)
	srv.fsm.mu.Lock()
	srv.fsm.changes = newPlacementChangeLog(1)
	srv.fsm.changes.reset(srv.fsm.version)
	srv.fsm.mu.Unlock()
	for _, id := range []string{"sb2", "sb3"} {
		if err := srv.applyCommand(ctx, place(id, "w1")); err != nil {
			t.Fatal(err)
		}
	}
	offline.Store(false)
	waitForFeed(t, "the wait before the resnapshot", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(waits) == 1
	})
	mu.Lock()
	// 0.75 of half the 4 s age limit.
	if waits[0] != 1500*time.Millisecond || walksAtWait[0] != 1 {
		mu.Unlock()
		t.Fatalf("wait = %v after %d walks, want 1.5s after the first load's walk only", waits[0], walksAtWait[0])
	}
	mu.Unlock()
	time.Sleep(100 * time.Millisecond)
	if n := walks.Load(); n != 1 {
		t.Fatalf("%d walks during the wait, want the first load's only", n)
	}
	release <- true
	waitForFeed(t, "the walk after the wait", func() bool {
		return walks.Load() == 2 && synced("sb2", "sb3")
	})

	// Again, and stop the feed during the wait: no walk follows.
	offline.Store(true)
	srv.fsm.mu.Lock()
	srv.fsm.changes.reset(srv.fsm.version)
	srv.fsm.mu.Unlock()
	for _, id := range []string{"sb4", "sb5"} {
		if err := srv.applyCommand(ctx, place(id, "w1")); err != nil {
			t.Fatal(err)
		}
	}
	offline.Store(false)
	waitForFeed(t, "the second wait", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(waits) == 2
	})
	cancel()
	select {
	case <-f.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the feed did not stop during the wait")
	}
	if n := walks.Load(); n != 2 {
		t.Fatalf("%d walks, want none after a stop during the wait", n)
	}
}

// The real timer: a stop ends the wait at once, and a short spread ends
// on its own.
func TestPlacementFeedResnapshotWaitTimer(t *testing.T) {
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	slow := &agentPlacementFeed{maxStale: time.Hour, rand: func() float64 { return 0.99 }}
	start := time.Now()
	if slow.waitBeforeResnapshot(stopped) {
		t.Fatal("a stopped wait reported it ran out")
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("a stopped wait took %v", took)
	}
	quick := &agentPlacementFeed{maxStale: 20 * time.Millisecond, rand: func() float64 { return 0.5 }}
	if !quick.waitBeforeResnapshot(context.Background()) {
		t.Fatal("a 5 ms wait did not run out")
	}
}
