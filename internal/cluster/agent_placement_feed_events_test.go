package cluster

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// feedEvents collects a WatchPlacementFeed consumer's events.
type feedEvents struct {
	mu     sync.Mutex
	events []PlacementFeedEvent
}

func (e *feedEvents) add(ev PlacementFeedEvent) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, ev)
}

func (e *feedEvents) find(match func(PlacementFeedEvent) bool) (PlacementFeedEvent, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ev := range e.events {
		if match(ev) {
			return ev, true
		}
	}
	return PlacementFeedEvent{}, false
}

func changeFor(ev PlacementFeedEvent, id string) (PlacementChange, bool) {
	for _, ch := range ev.Changes {
		if ch.SandboxID == id {
			return ch, true
		}
	}
	return PlacementChange{}, false
}

// A feed consumer gets each step with its position: the full view, the rows
// that moved (a run-state change at the same Version included), a delete
// with the row as it was, the in-flux view and the way back. Positions never
// go backwards.
func TestWatchPlacementFeedEvents(t *testing.T) {
	oldMin := feedBackoffMin
	feedBackoffMin = 20 * time.Millisecond
	defer func() { feedBackoffMin = oldMin }()
	if (&Agent{}).WatchPlacementFeed(context.Background(), func(PlacementFeedEvent) {}) {
		t.Fatal("a watcher with the feed off")
	}

	srv, cleanup := newTestCluster(t, "srv-feed-events", true, nil)
	defer cleanup()
	waitForLeader(t, srv, 10*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.applyCommand(ctx, place("sb1", "w1")); err != nil {
		t.Fatal(err)
	}
	var offline atomic.Bool
	agent := newAgentControlPlaneHarness(t, feedControlPlane(srv, nil, &offline), Member{NodeID: "gw-self", Alive: true, Role: config.NodeRoleWorker})
	agent.cfg.IngressProxyRouting = true
	agent.startPlacementFeed()
	defer agent.stopPlacementFeed()
	waitForFeed(t, "the first resync", func() bool {
		rows, ok := agent.feedPlacements(PlacementShardFilter{})
		return ok && len(rows) == 1 && rows[0].SandboxID == "sb1"
	})

	var got feedEvents
	if !agent.WatchPlacementFeed(ctx, got.add) {
		t.Fatal("a watcher refused with the feed on")
	}
	initial, ok := got.find(func(ev PlacementFeedEvent) bool { return ev.View })
	if !ok || initial.Next == 0 || initial.InFlux || len(initial.Full) != 1 {
		t.Fatalf("initial view = %+v", initial)
	}

	if err := srv.applyCommand(ctx, place("sb2", "w1")); err != nil {
		t.Fatal(err)
	}
	waitForFeed(t, "sb2 as a change", func() bool {
		_, ok := got.find(func(ev PlacementFeedEvent) bool { _, ok := changeFor(ev, "sb2"); return ok })
		return ok
	})
	if _, err := srv.SetRunStates(ctx, []RunStateReport{{SandboxID: "sb2", IncarnationID: "inc-sb2", OwnerNodeID: "w1", State: RunStateSuspended}}); err != nil {
		t.Fatal(err)
	}
	waitForFeed(t, "sb2's stop as a change", func() bool {
		_, ok := got.find(func(ev PlacementFeedEvent) bool {
			ch, ok := changeFor(ev, "sb2")
			return ok && ch.Placement != nil && ch.Placement.RunState == RunStateSuspended && ev.Next >= ch.Placement.RunStateIndex
		})
		return ok
	})
	if err := srv.applyCommand(ctx, command{Op: opDelete, SandboxID: "sb1", ExpectedIncarnationID: "inc-sb1"}); err != nil {
		t.Fatal(err)
	}
	waitForFeed(t, "sb1's delete with its row", func() bool {
		_, ok := got.find(func(ev PlacementFeedEvent) bool {
			ch, ok := changeFor(ev, "sb1")
			return ok && ch.Deleted && ch.Placement != nil && ch.Placement.OwnerNodeID == "w1"
		})
		return ok
	})

	// Past the age limit (the control plane cut off) the consumer gets the
	// in-flux view, then the real one when the control plane answers again.
	offline.Store(true)
	f := agent.feed
	f.mu.Lock()
	f.lastAnswered = time.Now().Add(-time.Hour)
	f.mu.Unlock()
	if !agent.checkPlacementFeedAge(f) {
		t.Fatal("no in-flux transition past the age limit")
	}
	if ev, ok := got.find(func(ev PlacementFeedEvent) bool { return ev.InFlux }); !ok || !ev.View || ev.Next == 0 {
		t.Fatalf("in-flux view = %+v (%v)", ev, ok)
	}
	// sb3 lands while the agent is cut off, so the first answer after the
	// cut carries it inside the real view.
	if err := srv.applyCommand(ctx, place("sb3", "w1")); err != nil {
		t.Fatal(err)
	}
	offline.Store(false)
	waitForFeed(t, "the real view back with sb3", func() bool {
		_, ok := got.find(func(ev PlacementFeedEvent) bool {
			if !ev.View || ev.InFlux {
				return false
			}
			for _, p := range ev.Full {
				if p.SandboxID == "sb3" {
					return true
				}
			}
			return false
		})
		return ok
	})

	got.mu.Lock()
	defer got.mu.Unlock()
	var last uint64
	for i, ev := range got.events {
		if ev.Next < last {
			t.Fatalf("event %d moved the position back: %d after %d", i, ev.Next, last)
		}
		last = ev.Next
	}
}

// A consumer that registers before the first sync gets no initial view; one
// that registers past the age limit gets the in-flux view.
func TestPlacementFeedView(t *testing.T) {
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	if _, ok := (&agentPlacementFeed{clock: clock}).view(); ok {
		t.Fatal("a view before the first sync")
	}
	row := Placement{SandboxID: "sb1", OwnerNodeID: "w1", OwnerAPIURL: "http://w1", Spec: nil}
	stale := &agentPlacementFeed{rows: map[string]Placement{"sb1": row}, synced: true, cursor: 7,
		lastAnswered: now.Add(-time.Minute), maxStale: time.Second, clock: clock}
	ev, ok := stale.view()
	if !ok || !ev.View || !ev.InFlux || ev.Next != 7 || len(ev.Full) != 1 {
		t.Fatalf("stale view = %+v (%v)", ev, ok)
	}
	if want := staleViewPlacement(row); ev.Full[0].OwnerAPIURL != want.OwnerAPIURL {
		t.Fatalf("stale row = %+v, want %+v", ev.Full[0], want)
	}
}

// The route responder (WatchPlacementChanges) is called exactly as before:
// for every view, an empty one included, and for every change; never for a
// position-only event.
func TestNotifyWatchersKeepsTheLegacyCalls(t *testing.T) {
	var calls []string
	f := &agentPlacementFeed{watchers: map[int]PlacementChangeHandler{0: func(full []Placement, changes []PlacementChange) {
		calls = append(calls, fmt.Sprintf("full=%v changes=%d", full != nil, len(changes)))
	}}}
	f.notifyWatchers(PlacementFeedEvent{View: true, Next: 3}, nil)
	f.notifyWatchers(PlacementFeedEvent{Next: 4}, nil)
	f.notifyWatchers(PlacementFeedEvent{Changes: []PlacementChange{{SandboxID: "sb1"}}, Next: 5}, []PlacementChange{{SandboxID: "sb1"}, {SandboxID: "sb2"}})
	if got := fmt.Sprint(calls); got != "[full=false changes=0 full=false changes=2]" {
		t.Fatalf("legacy calls = %s", got)
	}
}

// The feed runs for proxy routing, and for the agent-sandbox API on an
// ingress node whether that node serves sandbox links or not (C17; found
// live: without an edge, proxy routing is off, and the API had no feed).
func TestPlacementFeedWanted(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg  config.Config
		want bool
	}{
		"proxy routing":         {config.Config{IngressProxyRouting: true}, true},
		"the API on an ingress": {config.Config{AgentSandboxAPI: true, NodeRole: config.NodeRoleIngress}, true},
		"the API on a worker":   {config.Config{AgentSandboxAPI: true, NodeRole: config.NodeRoleWorker}, false},
		"neither":               {config.Config{NodeRole: config.NodeRoleIngress}, false},
		// A chart gateway (#1997): routing off, the edge on. Its per-sandbox
		// routes need the feed to follow placements (review of #2007, P2-1).
		"an ingress with the edge, routing off": {config.Config{NodeRole: config.NodeRoleIngress, EnableCaddy: true, Domain: "sbx.example.com"}, true},
		"an ingress with Caddy, no domain":      {config.Config{NodeRole: config.NodeRoleIngress, EnableCaddy: true}, false},
		"an ingress with a domain, no Caddy":    {config.Config{NodeRole: config.NodeRoleIngress, Domain: "sbx.example.com"}, false},
		"a worker with the edge, routing off":   {config.Config{NodeRole: config.NodeRoleWorker, EnableCaddy: true, Domain: "sbx.example.com"}, false},
		// Phase 3 item 4: a remote gateway routes from the feed in a cut.
		"a remote gateway": {config.Config{ClusterOrchestratorRemote: true, NodeRole: config.NodeRoleIngress}, true},
		"a remote worker":  {config.Config{ClusterOrchestratorRemote: true, NodeRole: config.NodeRoleWorker}, false},
	} {
		if got := placementFeedWanted(tc.cfg); got != tc.want {
			t.Errorf("%s = %v, want %v", name, got, tc.want)
		}
	}
	// The feed goroutine starts at once and logs its first failed resync
	// (this agent has no control plane), so it needs a logger: without one
	// it panics when it runs before stopPlacementFeed.
	a := &Agent{
		cfg:    config.Config{AgentSandboxAPI: true, NodeRole: config.NodeRoleIngress},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	a.startPlacementFeed()
	defer a.stopPlacementFeed()
	if a.feed == nil {
		t.Fatal("no feed for the agent-sandbox API without proxy routing")
	}
}

// A chart gateway runs with proxy routing off (#1997) and serves links
// through per-sandbox Caddy routes. Its Agent still starts the feed, and
// SubscribePlacement hands the ingress reconcile a wake channel: without
// one the reconcile runs only on its 5 s tick, and a new link answers 404
// through the gateway until then (review of #2007, P2-1).
func TestPlacementFeedOnAGatewayWithRoutingOff(t *testing.T) {
	a := &Agent{
		cfg:    config.Config{NodeRole: config.NodeRoleIngress, EnableCaddy: true, Domain: "sbx.example.com"},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	a.startPlacementFeed()
	defer a.stopPlacementFeed()
	if a.feed == nil {
		t.Fatal("no placement feed on a gateway with routing off")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if a.SubscribePlacement(ctx) == nil {
		t.Fatal("SubscribePlacement is nil on a gateway with routing off: its reconcile would wait for the tick")
	}
}

// Every feed event names the cell generation its positions belong to
// (issue #2081): the id this node had confirmed when the walk that loaded
// the rows began. A walk the node confirms a newer id during keeps the id
// it began with, so the label is never newer than the history the rows
// came from; the next walk takes the new id. Events between walks, the
// view a new watcher gets, and a node with no id carry the same rule.
func TestPlacementFeedEventsCarryTheWalksGeneration(t *testing.T) {
	cp := &restoreControlPlane{}
	cp.set(placementHistory{rows: []Placement{keepRow("sb1", "w1", 40)}, head: 50})
	// A server on the id the node sends: each answer names it.
	sameID := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(HeaderCellGeneration, r.Header.Get(HeaderCellGenerationSeen))
		cp.ServeHTTP(w, r)
	})
	agent := newAgentControlPlaneHarness(t, sameID, Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleWorker})
	agent.cellGen = &nodeCellGeneration{rec: CellGenerationRecord{ID: genID('a')}}
	f := &agentPlacementFeed{rows: map[string]Placement{}}
	agent.feed = f
	got := &feedEvents{}
	if !agent.WatchPlacementFeed(context.Background(), got.add) {
		t.Fatal("the feed is off")
	}
	confirm := func(id string) {
		agent.cellGen.mu.Lock()
		agent.cellGen.rec.ID = id
		agent.cellGen.mu.Unlock()
	}
	// The node confirms b while the walk runs: the view is still a's.
	cp.walkHit = func() { confirm(genID('b')) }
	if err := agent.resyncPlacementFeed(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if ev, ok := got.find(func(ev PlacementFeedEvent) bool { return ev.View }); !ok || ev.Generation != genID('a') || ev.Next != 50 {
		t.Fatalf("the walk's view = %+v, want generation a", ev)
	}
	// An event between walks (a poll's) carries the rows' label, not
	// the node's newer id.
	f.transitionMu.Lock()
	f.notifyWatchers(PlacementFeedEvent{Next: 51}, nil)
	f.transitionMu.Unlock()
	if ev, ok := got.find(func(ev PlacementFeedEvent) bool { return ev.Next == 51 }); !ok || ev.Generation != genID('a') {
		t.Fatalf("the poll's event = %+v, want generation a", ev)
	}
	// The next walk began under b.
	cp.walkHit = nil
	cp.set(placementHistory{rows: []Placement{keepRow("sb1", "w1", 60)}, head: 60})
	if err := agent.resyncPlacementFeed(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if ev, ok := got.find(func(ev PlacementFeedEvent) bool { return ev.View && ev.Next == 60 }); !ok || ev.Generation != genID('b') {
		t.Fatalf("the next walk's view = %+v, want generation b", ev)
	}
	if ev, ok := f.view(); !ok || ev.Generation != genID('b') {
		t.Fatalf("a new watcher's view = %+v, %v", ev, ok)
	}
	// A node with no id labels nothing.
	bare := newAgentControlPlaneHarness(t, cp, Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleWorker})
	g := &agentPlacementFeed{rows: map[string]Placement{}}
	bare.feed = g
	none := &feedEvents{}
	bare.WatchPlacementFeed(context.Background(), none.add)
	if err := bare.resyncPlacementFeed(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	if ev, ok := none.find(func(ev PlacementFeedEvent) bool { return ev.View }); !ok || ev.Generation != "" {
		t.Fatalf("a node with no id: %+v", ev)
	}
}

// TestPlacementFeedEventsCarryTheHistoryCut (#2232): every event of a walk
// says whether a bare position may name a history that is gone under its
// id, read from the node's record with the id: a root cut other than
// "none", or an id the node held before. The record is in the node's
// database, so a gateway's first walk after a restart says it too.
func TestPlacementFeedEventsCarryTheHistoryCut(t *testing.T) {
	for _, tc := range []struct {
		name string
		rec  CellGenerationRecord
		cut  bool
	}{
		{"the cell's first id", CellGenerationRecord{ID: genID('a'), RootCut: "none"}, false},
		{"an id after a restore", CellGenerationRecord{ID: genID('b'), RootCut: "12"}, true},
		{"an id whose walk is unknown", CellGenerationRecord{ID: genID('b'), RootCut: "unknown"}, true},
		{"a record stored with no root cut", CellGenerationRecord{ID: genID('a')}, true},
		{"the first id again, after the cell went back", CellGenerationRecord{ID: genID('a'), RootCut: "none", Recent: []string{genID('b')}}, true},
		{"no id", CellGenerationRecord{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := &restoreControlPlane{}
			cp.set(placementHistory{rows: []Placement{keepRow("sb1", "w1", 40)}, head: 50})
			// The server is on the node's id; a cell with no id answers
			// unstamped.
			sameID := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if seen := r.Header.Get(HeaderCellGenerationSeen); seen != CellGenerationSeenNone {
					w.Header().Set(HeaderCellGeneration, seen)
				}
				cp.ServeHTTP(w, r)
			})
			agent := newAgentControlPlaneHarness(t, sameID, Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleWorker})
			agent.cellGen = &nodeCellGeneration{rec: tc.rec}
			f := &agentPlacementFeed{rows: map[string]Placement{}}
			agent.feed = f
			got := &feedEvents{}
			if !agent.WatchPlacementFeed(context.Background(), got.add) {
				t.Fatal("the feed is off")
			}
			if err := agent.resyncPlacementFeed(context.Background(), f); err != nil {
				t.Fatal(err)
			}
			if ev, ok := got.find(func(ev PlacementFeedEvent) bool { return ev.View }); !ok || ev.HistoryCut != tc.cut || ev.Generation != tc.rec.ID {
				t.Fatalf("the walk's view = %+v, want generation %q, cut %v", ev, tc.rec.ID, tc.cut)
			}
			f.transitionMu.Lock()
			f.notifyWatchers(PlacementFeedEvent{Next: 51}, nil)
			f.transitionMu.Unlock()
			if ev, ok := got.find(func(ev PlacementFeedEvent) bool { return ev.Next == 51 }); !ok || ev.HistoryCut != tc.cut {
				t.Fatalf("the poll's event = %+v, want cut %v", ev, tc.cut)
			}
			if ev, ok := f.view(); !ok || ev.HistoryCut != tc.cut {
				t.Fatalf("a new watcher's view = %+v, want cut %v", ev, tc.cut)
			}
		})
	}
}
