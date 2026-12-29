package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The cell generation followers (cell_generation_followers.go): what each
// agent-side copy of cell state does when the node confirms a new id with
// a restore between it and the old one.

// The deny mirror after a reset: the restored cell's set is taken although
// its version is lower; the key tombstones held before the reset still
// refuse until they expire (the carry, Q4); a plain deny id is not
// carried; an answer to a poll sent before the reset is dropped.
func TestDenyMirrorResetTakesALowerSetAndCarriesKeys(t *testing.T) {
	now := time.Now().UnixNano()
	hour := int64(time.Hour)
	old := DeniedNodesResponse{
		Version: 90,
		Nodes:   []NodeDenyRecord{{NodeID: "wkr-gone"}},
		RevokedKeys: []RevokedKey{
			{KeyHash: "k-live", ExpiresUnixNano: now + hour},
			{KeyHash: "k-short", ExpiresUnixNano: now + 10},
			{KeyHash: nodeCertsTombstoneKey("wkr-gone"), NodeID: "wkr-gone", IssuedBeforeUnixNano: now - hour, ExpiresUnixNano: now + hour},
		},
	}
	var m agentDenyMirror
	if _, taken := m.mergePolled(old, now, 0); !taken {
		t.Fatal("the first set was not taken")
	}
	_, staleEpoch := m.pollState()

	m.beginReset(now)
	if since, _ := m.pollState(); since != 0 || !m.resetting() {
		t.Fatalf("after the reset: since %d, resetting %v", since, m.resetting())
	}
	// A poll of the old history answers after the reset: dropped.
	if _, taken := m.mergePolled(DeniedNodesResponse{Version: 95, Nodes: []NodeDenyRecord{{NodeID: "x"}}}, now, staleEpoch); taken || m.has("x") || !m.resetting() {
		t.Fatal("an answer to a poll sent before the reset was merged")
	}
	_, epoch := m.pollState()
	restored := DeniedNodesResponse{Version: 4, Nodes: []NodeDenyRecord{{NodeID: "wkr-new"}}}
	added, taken := m.mergePolled(restored, now+20, epoch)
	if !taken || len(added) != 1 || added[0] != "wkr-new" || m.cursor() != 4 || m.resetting() {
		t.Fatalf("the restored set: taken %v, added %v, cursor %d", taken, added, m.cursor())
	}
	if m.has("wkr-gone") {
		t.Fatal("a plain deny id was carried (Q4 carries only the keys)")
	}
	if !m.revokedKey("k-live", now+20) {
		t.Fatal("a key revoked before the reset no longer refuses after it")
	}
	if m.revokedKey("k-short", now+20) {
		t.Fatal("an expired carried key still refuses")
	}
	if !m.oldCert("wkr-gone", time.Unix(0, now-2*hour), now+20) || m.oldCert("wkr-gone", time.Unix(0, now), now+20) {
		t.Fatal("the carried by-identity cutoff does not refuse the old cert only")
	}
	// Back to the plain rule: an equal or lower version is dropped again.
	if _, taken := m.mergePolled(DeniedNodesResponse{Version: 3}, now+30, epoch); taken {
		t.Fatal("a lower version was taken outside a reset")
	}
	// The carry lives until it expires: a later merge prunes it.
	if _, taken := m.mergePolled(DeniedNodesResponse{Version: 5}, now+2*hour, epoch); !taken || m.revokedKey("k-live", now+2*hour) {
		t.Fatal("an expired carried key was not pruned")
	}
	m.mu.RLock()
	left := len(m.carriedRevoked) + len(m.carriedCutoffs)
	m.mu.RUnlock()
	if left != 0 {
		t.Fatalf("%d carried entries left after they expired", left)
	}
}

// Two resets before an answer keep the later expiry and the later cutoff.
func TestDenyMirrorRepeatedResetsKeepTheWidestCarry(t *testing.T) {
	now := time.Now().UnixNano()
	var m agentDenyMirror
	m.mergeAt(DeniedNodesResponse{Version: 9, RevokedKeys: []RevokedKey{
		{KeyHash: "k", ExpiresUnixNano: now + 100},
		{KeyHash: nodeCertsTombstoneKey("n"), NodeID: "n", IssuedBeforeUnixNano: 50, ExpiresUnixNano: now + 100},
	}}, now)
	m.beginReset(now)
	_, epoch := m.pollState()
	m.mergePolled(DeniedNodesResponse{Version: 2, RevokedKeys: []RevokedKey{
		{KeyHash: "k", ExpiresUnixNano: now + 50},
		{KeyHash: nodeCertsTombstoneKey("n"), NodeID: "n", IssuedBeforeUnixNano: 10, ExpiresUnixNano: now + 50},
	}}, now, epoch)
	m.beginReset(now)
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.carriedRevoked["k"] != now+100 || m.carriedCutoffs["n"].before != 50 {
		t.Fatalf("carry = %v %v, want the later expiry and cutoff", m.carriedRevoked, m.carriedCutoffs)
	}

	// The other order: the restored cell holds the later expiry and the
	// later cutoff, so the second reset widens the carry.
	var w agentDenyMirror
	w.mergeAt(DeniedNodesResponse{Version: 9, RevokedKeys: []RevokedKey{
		{KeyHash: "k", ExpiresUnixNano: now + 50},
		{KeyHash: nodeCertsTombstoneKey("n"), NodeID: "n", IssuedBeforeUnixNano: 10, ExpiresUnixNano: now + 50},
	}}, now)
	w.beginReset(now)
	_, epoch = w.pollState()
	w.mergePolled(DeniedNodesResponse{Version: 2, RevokedKeys: []RevokedKey{
		{KeyHash: "k", ExpiresUnixNano: now + 100},
		{KeyHash: nodeCertsTombstoneKey("n"), NodeID: "n", IssuedBeforeUnixNano: 50, ExpiresUnixNano: now + 100},
	}}, now, epoch)
	w.beginReset(now)
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.carriedRevoked["k"] != now+100 || w.carriedCutoffs["n"].before != 50 {
		t.Fatalf("carry = %v %v, want it widened to the later expiry and cutoff", w.carriedRevoked, w.carriedCutoffs)
	}
}

// The poll after a reset sends since=0 at once (no tick wait), and takes
// the restored cell's lower set; a 304 to it means the cell holds no
// record, which is taken too.
func TestAgentDenyMirrorResetPollsAtOnce(t *testing.T) {
	for _, tc := range []struct {
		name     string
		answer   func(w http.ResponseWriter)
		wantDeny bool
	}{
		{"a lower set", func(w http.ResponseWriter) {
			_ = json.NewEncoder(w).Encode(DeniedNodesResponse{Version: 2, Nodes: []NodeDenyRecord{{NodeID: "wkr-b"}}})
		}, true},
		{"no record (304)", func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotModified) }, false},
		{"an older server (404)", func(w http.ResponseWriter) { http.NotFound(w, nil) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var restored atomic.Bool
			var mu sync.Mutex
			var sinces []string
			capture := &agentControlPlaneCapture{}
			agent := newAgentControlPlaneHarness(t, capture.handler(t, func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != PublicInternalDeniedNodesPath {
					return false
				}
				mu.Lock()
				sinces = append(sinces, r.URL.Query().Get("since"))
				mu.Unlock()
				if restored.Load() {
					tc.answer(w)
					return true
				}
				_ = json.NewEncoder(w).Encode(DeniedNodesResponse{Version: 40, Nodes: []NodeDenyRecord{{NodeID: "wkr-a"}}})
				return true
			}))
			agent.cellGen, _ = loadNodeCellGeneration(context.Background(), nil)
			agent.startDenyMirror(time.Hour)
			defer agent.Close()
			waitForFeed(t, "the first poll", func() bool { return agent.IsNodeDenied("wkr-a") })
			restored.Store(true)
			agent.resetCellGenerationFollowers(CellGenerationEvent{ID: genID('b'), Previous: genID('a'), Reset: true, Cut: "7"})
			waitForFeed(t, "the poll after the reset", func() bool { return !agent.deny.resetting() })
			if agent.IsNodeDenied("wkr-a") || agent.IsNodeDenied("wkr-b") != tc.wantDeny {
				t.Fatalf("after the reset: wkr-a %v, wkr-b %v", agent.IsNodeDenied("wkr-a"), agent.IsNodeDenied("wkr-b"))
			}
			mu.Lock()
			defer mu.Unlock()
			if len(sinces) != 2 || sinces[1] != "0" {
				t.Fatalf("polls sent since=%v, want 0 then 0 after the reset", sinces)
			}
		})
	}
}

// placementHistory is one history of a fake control plane's placement
// state: its rows and its change log position.
type placementHistory struct {
	rows []Placement
	head uint64
}

// restoreControlPlane serves a placement feed from one history, then from
// another (the restore). A poll at or past the head parks until the
// request ends, as a parked long-poll does, or until the test sends a
// change on deltas (nil: never).
type restoreControlPlane struct {
	mu      sync.Mutex
	cur     placementHistory
	walkHit func()
	parked  atomic.Int32
	deltas  chan PlacementChange
}

func (cp *restoreControlPlane) set(h placementHistory) {
	cp.mu.Lock()
	cp.cur = h
	cp.mu.Unlock()
}

func (cp *restoreControlPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cp.mu.Lock()
	h, hit := cp.cur, cp.walkHit
	cp.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case PublicInternalPlacementsPagePath:
		if hit != nil {
			hit()
		}
		_ = json.NewEncoder(w).Encode(PlacementPageResponse{Placements: h.rows, Authoritative: true})
	case PublicInternalPlacementChangesPath:
		since, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
		wait, _ := time.ParseDuration(r.URL.Query().Get("wait"))
		if since == 0 || wait == 0 || since < h.head {
			_ = json.NewEncoder(w).Encode(PlacementChangesResponse{Next: max(h.head, since)})
			return
		}
		cp.parked.Add(1)
		select {
		case ch := <-cp.deltas:
			_ = json.NewEncoder(w).Encode(PlacementChangesResponse{Next: ch.Index, Changes: []PlacementChange{ch}})
		case <-r.Context().Done():
		}
	default:
		http.NotFound(w, r)
	}
}

func recreateRow(id, owner string, version uint64) Placement {
	return Placement{
		SandboxID: id, OwnerNodeID: owner, Version: version,
		OwnerAPIURL: "http://" + owner, OwnerDataPlaneHost: owner,
		Spec: &models.CreateSandboxRequest{Failover: &models.Failover{Policy: models.FailoverPolicyRecreate}},
	}
}

func keepRow(id, owner string, version uint64) Placement {
	return Placement{SandboxID: id, OwnerNodeID: owner, Version: version, OwnerAPIURL: "http://" + owner, OwnerDataPlaneHost: owner}
}

// The placement feed after a reset: a parked poll of the old history is
// ended at once; until the walk lands the rows go out in the stale view
// (recreate rows in flux, the rest keep their routes) and the high-water
// marks read 0; the walk lands after its spread with the restored rows and
// position, below the old one, and the watchers get that view marked
// Reset. Without the reset the poll stayed parked on the restored cell
// (its head is below the cursor) and the gateway routed by the old owners.
func TestAgentPlacementFeedResetsOnARestore(t *testing.T) {
	cp := &restoreControlPlane{deltas: make(chan PlacementChange, 1)}
	cp.set(placementHistory{rows: []Placement{recreateRow("sb-r", "w1", 40), keepRow("sb-k", "w1", 45)}, head: 50})
	agent := newAgentControlPlaneHarness(t, cp, Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleWorker})
	release := make(chan bool, 1)
	var waits atomic.Int32
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &agentPlacementFeed{
		rows: make(map[string]Placement), maxStale: time.Hour, stop: cancel, done: make(chan struct{}),
		sleep: func(ctx context.Context, _ time.Duration) bool {
			waits.Add(1)
			select {
			case ok := <-release:
				return ok
			case <-ctx.Done():
				return false
			}
		},
	}
	agent.feed = f
	var evMu sync.Mutex
	var events []PlacementFeedEvent
	agent.WatchPlacementFeed(runCtx, func(ev PlacementFeedEvent) {
		evMu.Lock()
		events = append(events, ev)
		evMu.Unlock()
	})
	go agent.runPlacementFeed(runCtx, f)
	waitForFeed(t, "the first load and a parked poll", func() bool { return cp.parked.Load() == 1 })
	if v := agent.PlacementVersion(); v != 45 {
		t.Fatalf("PlacementVersion before the restore = %d", v)
	}

	cp.set(placementHistory{rows: []Placement{recreateRow("sb-r", "w2", 20), keepRow("sb-new", "w2", 25)}, head: 30})
	agent.resetCellGenerationFollowers(CellGenerationEvent{ID: genID('b'), Previous: genID('a'), Reset: true, Cut: "18"})
	waitForFeed(t, "the wait before the walk", func() bool { return waits.Load() == 1 })

	// Until the walk lands: the stale view, the marks at 0, the gauge at 1.
	rows, _, ok := agent.feedView(PlacementShardFilter{})
	if !ok || len(rows) != 2 {
		t.Fatalf("the view while resetting = %v %v", rows, ok)
	}
	for _, p := range rows {
		inFlux := p.OwnerAPIURL == ""
		if inFlux != (p.SandboxID == "sb-r") {
			t.Fatalf("while resetting %s in flux = %v; want only the recreate row", p.SandboxID, inFlux)
		}
	}
	if agent.PlacementVersion() != 0 || agent.walkVersion.Load() != 0 || cellGenerationResettingPlacements.Value() != 1 {
		t.Fatalf("while resetting: PlacementVersion %d, walkVersion %d, resetting %d",
			agent.PlacementVersion(), agent.walkVersion.Load(), cellGenerationResettingPlacements.Value())
	}
	if agent.PlacementViewResets() != 0 {
		t.Fatal("the view reset was counted before the walk landed")
	}

	release <- true
	waitForFeed(t, "the walk after the reset", func() bool { return agent.PlacementViewResets() == 1 })
	rows, cursor, ok := agent.feedView(PlacementShardFilter{})
	byID := map[string]Placement{}
	for _, p := range rows {
		byID[p.SandboxID] = p
	}
	if !ok || cursor != 30 || len(rows) != 2 || byID["sb-r"].OwnerNodeID != "w2" || byID["sb-r"].OwnerAPIURL == "" || byID["sb-new"].Version != 25 {
		t.Fatalf("after the walk: %v at %d (%v)", rows, cursor, ok)
	}
	if agent.PlacementVersion() != 25 || cellGenerationResettingPlacements.Value() != 0 {
		t.Fatalf("after the walk: PlacementVersion %d, resetting %d", agent.PlacementVersion(), cellGenerationResettingPlacements.Value())
	}
	// A change of the new history, after the landing, moves the mark: the
	// apply raises it under the current reset count, not one from before
	// the reset (review of #2094, round 2, P3).
	waitForFeed(t, "a parked poll after the walk", func() bool { return cp.parked.Load() == 2 })
	late := keepRow("sb-late", "w2", 31)
	cp.deltas <- PlacementChange{Index: 31, SandboxID: "sb-late", Placement: &late}
	waitForFeed(t, "the route-lag mark to follow a change after the reset", func() bool { return agent.PlacementVersion() == 31 })
	evMu.Lock()
	defer evMu.Unlock()
	var sawInFlux, sawReset bool
	for _, ev := range events {
		switch {
		case ev.View && ev.InFlux:
			sawInFlux = true
		case ev.View && ev.Reset:
			sawReset = sawInFlux && ev.Next == 30
		}
	}
	if !sawInFlux || !sawReset {
		t.Fatalf("watcher events = %+v; want the in-flux view, then the restored view marked Reset at 30", events)
	}
}

// A poll answer of the old history that arrives just before a reset is
// dropped, never applied after it: applied, it would put an old row back
// and raise the marks to the old history after they were reset.
func TestAgentPlacementFeedDropsAnAnswerFromBeforeAReset(t *testing.T) {
	var resetOnce sync.Once
	var agent *Agent
	answered := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case PublicInternalPlacementsPagePath:
			_ = json.NewEncoder(w).Encode(PlacementPageResponse{Placements: []Placement{keepRow("sb1", "w1", 10)}, Authoritative: true})
		case PublicInternalPlacementChangesPath:
			since, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
			if since == 0 {
				_ = json.NewEncoder(w).Encode(PlacementChangesResponse{Next: 10})
				return
			}
			// An old-history change, answered before the reset is seen.
			old := keepRow("sb-old", "w1", 99)
			_ = json.NewEncoder(w).Encode(PlacementChangesResponse{Next: 99, Changes: []PlacementChange{{Index: 99, SandboxID: "sb-old", Placement: &old}}})
		}
	})
	agent = newAgentControlPlaneHarness(t, handler, Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleWorker})
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &agentPlacementFeed{
		rows: make(map[string]Placement), stop: cancel, done: make(chan struct{}),
		sleep: func(ctx context.Context, _ time.Duration) bool { <-ctx.Done(); return false },
	}
	f.beforeApply = func() {
		resetOnce.Do(func() {
			agent.resetCellGenerationFollowers(CellGenerationEvent{ID: genID('b'), Previous: genID('a'), Reset: true, Cut: "5"})
			close(answered)
		})
	}
	agent.feed = f
	go agent.runPlacementFeed(runCtx, f)
	<-answered
	// The loop is now waiting its spread (sleep blocks until cancel).
	waitForFeed(t, "the loop to pass the answer", func() bool {
		f.mu.RLock()
		defer f.mu.RUnlock()
		return !f.resetPending
	})
	f.mu.RLock()
	_, put := f.rows["sb-old"]
	f.mu.RUnlock()
	if put || agent.PlacementVersion() != 0 {
		t.Fatalf("the old answer was applied after the reset: row %v, PlacementVersion %d", put, agent.PlacementVersion())
	}
}

// lockedLog is a log sink the feed loop and the test read together.
type lockedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// A reset between the loop's read of the cursor and its poll (review P3-2
// on #2094): the poll starts cancelled and never reaches the server, since
// its cursor is of the old history; the loop takes the cancel as the
// reset's, not as a failure to back off from; nothing of the old history
// is applied.
func TestAgentPlacementFeedPollAfterAResetStartsCancelled(t *testing.T) {
	var polled atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case PublicInternalPlacementsPagePath:
			_ = json.NewEncoder(w).Encode(PlacementPageResponse{Placements: []Placement{keepRow("sb1", "w1", 10)}, Authoritative: true})
		case PublicInternalPlacementChangesPath:
			since, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
			if since == 0 {
				_ = json.NewEncoder(w).Encode(PlacementChangesResponse{Next: 10})
				return
			}
			polled.Add(1)
			old := keepRow("sb-old", "w1", 99)
			_ = json.NewEncoder(w).Encode(PlacementChangesResponse{Next: 99, Changes: []PlacementChange{{Index: 99, SandboxID: "sb-old", Placement: &old}}})
		}
	})
	agent := newAgentControlPlaneHarness(t, handler, Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleWorker})
	logs := &lockedLog{}
	agent.logger = slog.New(slog.NewTextHandler(logs, nil))
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &agentPlacementFeed{
		rows: make(map[string]Placement), stop: cancel, done: make(chan struct{}),
		sleep: func(ctx context.Context, _ time.Duration) bool { <-ctx.Done(); return false },
	}
	var resetOnce sync.Once
	reset := make(chan struct{})
	f.beforePoll = func() {
		resetOnce.Do(func() {
			agent.resetCellGenerationFollowers(CellGenerationEvent{ID: genID('b'), Previous: genID('a'), Reset: true, Cut: "5"})
			close(reset)
		})
	}
	agent.feed = f
	go agent.runPlacementFeed(runCtx, f)
	<-reset
	waitForFeed(t, "the loop to take the reset", func() bool {
		f.mu.RLock()
		defer f.mu.RUnlock()
		return !f.resetPending
	})
	f.mu.RLock()
	_, put := f.rows["sb-old"]
	f.mu.RUnlock()
	if n := polled.Load(); n != 0 || put || agent.PlacementVersion() != 0 {
		t.Fatalf("an old-cursor poll went out after the reset: polls %d, row %v, PlacementVersion %d", n, put, agent.PlacementVersion())
	}
	if strings.Contains(logs.String(), "placement feed poll failed") {
		t.Fatalf("the reset's cancel was taken as a failure:\n%s", logs.String())
	}

	// startPoll alone: a ctx of the current count runs; one of an older
	// count starts cancelled.
	g := &agentPlacementFeed{resets: 3}
	if ctx := g.startPoll(context.Background(), 3); ctx.Err() != nil {
		t.Fatal("a poll of the current count started cancelled")
	}
	if ctx := g.startPoll(context.Background(), 2); ctx.Err() == nil {
		t.Fatal("a poll of an older count was sent")
	}
	g.endPoll()
}

// A resync walk that a reset overtakes is discarded: its rows are of the
// history the reset left.
func TestAgentPlacementFeedResyncOvertakenByAReset(t *testing.T) {
	cp := &restoreControlPlane{}
	cp.set(placementHistory{rows: []Placement{keepRow("sb1", "w1", 40)}, head: 50})
	agent := newAgentControlPlaneHarness(t, cp, Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleWorker})
	f := &agentPlacementFeed{rows: map[string]Placement{"sb0": keepRow("sb0", "w1", 5)}, loadedOnce: true}
	agent.feed = f
	cp.walkHit = func() { agent.resetPlacementFeed(f) }
	if err := agent.resyncPlacementFeed(context.Background(), f); !errors.Is(err, errPlacementFeedReset) {
		t.Fatalf("resync = %v, want errPlacementFeedReset", err)
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	if _, ok := f.rows["sb1"]; ok || f.synced || !f.resetting {
		t.Fatalf("the overtaken walk landed: rows %v, synced %v, resetting %v", f.rows, f.synced, f.resetting)
	}
}

// A reset before the feed's first load leaves the view to the page walk,
// as before any load: there are no rows to hold out as stale.
func TestAgentPlacementFeedResetBeforeTheFirstLoad(t *testing.T) {
	agent := newAgentControlPlaneHarness(t, http.NotFoundHandler())
	f := &agentPlacementFeed{rows: map[string]Placement{}}
	agent.feed = f
	agent.resetPlacementFeed(f)
	if _, _, ok := agent.feedView(PlacementShardFilter{}); ok {
		t.Fatal("a feed with no rows served a view while resetting")
	}
}

// A page walk that began before a reset does not raise walkVersion after
// it: the walk read the history the reset left.
func TestPlacementWalkStartedBeforeAResetDoesNotRaiseTheMark(t *testing.T) {
	var agent *Agent
	agent = newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != PublicInternalPlacementsPagePath {
			http.NotFound(w, r)
			return
		}
		agent.resetCellGenerationFollowers(CellGenerationEvent{ID: genID('b'), Previous: genID('a'), Reset: true, Cut: "5"})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(PlacementPageResponse{Placements: []Placement{keepRow("sb1", "w1", 40)}, Authoritative: true})
	}))
	agent.walkVersion.Store(30)
	if _, v := agent.PlacementViewForShards(PlacementShardFilter{}); v != 40 {
		t.Fatalf("the walk's own version = %d", v)
	}
	if got := agent.walkVersion.Load(); got != 0 {
		t.Fatalf("walkVersion = %d after a walk the reset overtook, want 0", got)
	}
	if got := agent.PlacementVersion(); got != 0 {
		t.Fatalf("placementVersion = %d after a walk the reset overtook, want 0 (review P3-1 on #2094)", got)
	}
	if agent.PlacementViewResets() != 1 {
		t.Fatal("a node without the feed did not count the view reset at the event")
	}
	// A walk that begins after the reset raises it.
	agent.raiseWalkVersion(12, agent.placementMarksEpoch())
	if agent.walkVersion.Load() != 12 {
		t.Fatal("a walk after the reset did not raise the mark")
	}
}

// A node without the feed whose first walk after a reset fails hands out
// its cache with version 0 when the cache is from before the reset
// (#2097): the old history's high would become the ingress's installed
// version and never come back down. The cached rows still route. A cache
// written by a walk after the reset keeps its own version.
func TestPlacementWalkFailureAfterAResetGivesNoOldVersion(t *testing.T) {
	for _, tc := range []struct {
		name   string
		filter PlacementShardFilter
	}{
		{"all shards", PlacementShardFilter{}},
		{"one shard", PlacementShardFilter{ShardCount: 16384, Shards: []int{7}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fail atomic.Bool
			var row atomic.Value
			row.Store(keepRow("sb-old", "w1", 40))
			agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != PublicInternalPlacementsPagePath {
					http.NotFound(w, r)
					return
				}
				if fail.Load() {
					http.Error(w, "down", http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(PlacementPageResponse{Placements: []Placement{row.Load().(Placement)}, Authoritative: true})
			}))
			view := func() ([]Placement, uint64) {
				t.Helper()
				return agent.PlacementViewForShards(tc.filter)
			}
			if _, v := view(); v != 40 {
				t.Fatalf("the walk before the reset: version %d, want 40", v)
			}
			fail.Store(true)
			if rows, v := view(); v != 40 || len(rows) != 1 {
				t.Fatalf("a failed walk with no reset: %d rows at version %d, want the cache at 40", len(rows), v)
			}

			agent.resetCellGenerationFollowers(CellGenerationEvent{ID: genID('b'), Previous: genID('a'), Reset: true, Cut: "5"})
			if agent.PlacementViewResets() != 1 {
				t.Fatal("the node without the feed did not count the view reset")
			}
			rows, v := view()
			if v != 0 {
				t.Fatalf("the first walk after the reset failed: version %d, want 0, not the old history's high", v)
			}
			if len(rows) != 1 || rows[0].SandboxID != "sb-old" {
				t.Fatalf("the failed walk after the reset dropped the cached rows: %+v", rows)
			}

			// The restored history answers, then the control plane goes again:
			// that cache is from after the reset, so it keeps its version.
			fail.Store(false)
			row.Store(keepRow("sb-new", "w1", 7))
			if _, v := view(); v != 7 {
				t.Fatalf("the walk after the reset: version %d, want 7", v)
			}
			fail.Store(true)
			if rows, v := view(); v != 7 || len(rows) != 1 || rows[0].SandboxID != "sb-new" {
				t.Fatalf("a failed walk on a cache from after the reset: %+v at version %d, want sb-new at 7", rows, v)
			}
		})
	}
}

// Every read that raises placementVersion (the route lag's mark) and began
// before a reset leaves it alone after the reset (review P3-1 on #2094): a
// page, a point read, a by-ids read. One that begins after the reset
// raises it.
func TestPlacementReadsStartedBeforeAResetDoNotRaiseTheVersion(t *testing.T) {
	var agent *Agent
	var resetOnRead atomic.Bool
	agent = newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if resetOnRead.Load() {
			agent.resetCellGenerationFollowers(CellGenerationEvent{ID: genID('b'), Previous: genID('a'), Reset: true, Cut: "5"})
		}
		w.Header().Set("Content-Type", "application/json")
		row := keepRow("sb1", "w1", 40)
		switch {
		case r.URL.Path == PublicInternalPlacementsPagePath:
			_ = json.NewEncoder(w).Encode(PlacementPageResponse{Placements: []Placement{row}, Authoritative: true})
		case strings.HasPrefix(r.URL.Path, PublicInternalPlacementPath):
			_ = json.NewEncoder(w).Encode(PlacementLookupResponse{SandboxID: "sb1", Placement: row})
		default:
			_ = json.NewEncoder(w).Encode(map[string]Placement{"sb1": row})
		}
	}))
	for _, tc := range []struct {
		name string
		read func()
	}{
		{"a page", func() { agent.fetchPlacementPage(PlacementPageRequest{Limit: 10}) }},
		{"a point read", func() { agent.PlacementOf("sb1") }},
		{"a by-ids read", func() { agent.PlacementsByIDs([]string{"sb1"}) }},
	} {
		agent.placementVersion.Store(30)
		resetOnRead.Store(true)
		tc.read()
		if got := agent.PlacementVersion(); got != 0 {
			t.Errorf("%s the reset overtook: placementVersion = %d, want 0", tc.name, got)
		}
		resetOnRead.Store(false)
		tc.read()
		if got := agent.PlacementVersion(); got != 40 {
			t.Errorf("%s after the reset: placementVersion = %d, want 40", tc.name, got)
		}
	}
}

// The follower loop: a reset and an overflow reset the followers; an adopt
// (no restore between the ids) does not; Close ends the loop.
func TestCellGenerationFollowersRunOnResetAndOverflowOnly(t *testing.T) {
	ctx := context.Background()
	agent := newAgentControlPlaneHarness(t, http.NotFoundHandler())
	agent.cellGen, _ = loadNodeCellGeneration(ctx, nil)
	agent.deny.version = 7
	events, unsubscribe := agent.cellGen.subscribe()
	agent.startCellGenerationFollowers(events, unsubscribe)
	before := cellGenerationResets.Get("denied")
	count := func() int64 {
		if v := cellGenerationResets.Get("denied"); v != nil {
			return v.(*expvar.Int).Value()
		}
		return 0
	}
	start := int64(0)
	if before != nil {
		start = before.(*expvar.Int).Value()
	}
	if err := agent.cellGen.confirm(ctx, genID('a'), "none", false, ""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if count() != start || agent.deny.cursor() != 7 {
		t.Fatal("an adopt reset the followers")
	}
	if err := agent.cellGen.confirm(ctx, genID('b'), "none", true, "12"); err != nil {
		t.Fatal(err)
	}
	// The loop counts the deny reset first and the view reset just after;
	// wait for both, or this reads between them.
	waitForFeed(t, "the reset", func() bool { return count() == start+1 && agent.PlacementViewResets() == 1 })
	if agent.deny.cursor() != 0 || !agent.deny.resetting() {
		t.Fatal("the deny mirror was not reset")
	}
	agent.resetCellGenerationFollowers(CellGenerationEvent{ID: genID('c'), Previous: genID('b'), Overflow: true})
	if count() != start+2 {
		t.Fatal("an overflow did not reset the followers")
	}
	agent.followersStop()
	agent.followersStop() // Close twice is safe
	if err := agent.cellGen.confirm(ctx, genID('d'), "none", true, "3"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if count() != start+2 {
		t.Fatal("the follower loop ran after it was stopped")
	}
}

// A feed whose loop stopped (the server has no change feed) leaves the view
// to the page walk: the reset counts the view reset at the event, so the
// ingress reconcile does not wait for a walk landing that never comes, and
// the gauge is not left at 1.
func TestAgentPlacementFeedResetOnAStoppedFeed(t *testing.T) {
	agent := newAgentControlPlaneHarness(t, http.NotFoundHandler())
	done := make(chan struct{})
	close(done)
	agent.feed = &agentPlacementFeed{rows: map[string]Placement{}, done: done}
	cellGenerationResettingPlacements.Set(0)
	agent.resetCellGenerationFollowers(CellGenerationEvent{ID: genID('b'), Previous: genID('a'), Reset: true, Cut: "5"})
	if agent.PlacementViewResets() != 1 || cellGenerationResettingPlacements.Value() != 0 {
		t.Fatalf("stopped feed: view resets %d, resetting %d", agent.PlacementViewResets(), cellGenerationResettingPlacements.Value())
	}
}

// A walk that lands after a reset clears the reset's pending wait: it began
// after the reset, so the loop must not wait a spread again before its next
// poll (a reset during a resnapshot's wait).
func TestAgentPlacementFeedLandingClearsAPendingReset(t *testing.T) {
	cp := &restoreControlPlane{}
	cp.set(placementHistory{rows: []Placement{keepRow("sb1", "w1", 20)}, head: 30})
	agent := newAgentControlPlaneHarness(t, cp, Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleWorker})
	f := &agentPlacementFeed{rows: map[string]Placement{"sb0": keepRow("sb0", "w1", 5)}, loadedOnce: true}
	agent.feed = f
	agent.resetPlacementFeed(f)
	if err := agent.resyncPlacementFeed(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.resetPending || f.resetting || !f.synced || f.cursor != 30 {
		t.Fatalf("after the landing: pending %v, resetting %v, synced %v, cursor %d", f.resetPending, f.resetting, f.synced, f.cursor)
	}
}

// TestCellGenerationFollowersRunOnAnOverflowEvent: an event marked
// Overflow (the node dropped events, one may have been a reset) resets
// the followers through the loop, even when it is not a reset itself.
func TestCellGenerationFollowersRunOnAnOverflowEvent(t *testing.T) {
	agent := newAgentControlPlaneHarness(t, http.NotFoundHandler())
	agent.cellGen, _ = loadNodeCellGeneration(context.Background(), nil)
	start := int64(0)
	if v := cellGenerationResets.Get("denied"); v != nil {
		start = v.(*expvar.Int).Value()
	}
	events := make(chan CellGenerationEvent, 1)
	agent.startCellGenerationFollowers(events, func() {})
	defer agent.followersStop()
	events <- CellGenerationEvent{ID: genID('c'), Previous: genID('b'), Overflow: true}
	waitForFeed(t, "the overflow reset", func() bool {
		v := cellGenerationResets.Get("denied")
		return v != nil && v.(*expvar.Int).Value() == start+1
	})
}
