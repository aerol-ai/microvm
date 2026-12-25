package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/hashicorp/raft"
)

// placeOnWindow places id on node-x with lifetime inc through leader, and
// waits until every node has applied it.
func placeOnWindow(t *testing.T, nodes []*windowNode, leader *windowNode, id, inc string) {
	t.Helper()
	applyOnWindowNode(t, leader, command{Op: opPlace, SandboxID: id, OwnerNodeID: "node-x", OwnerAPIURL: "http://node-x",
		IncarnationID: inc, Spec: &models.CreateSandboxRequest{Image: "alpine"}})
	for _, n := range nodes {
		waitWindow(t, n.id+" to apply the placement", func() bool { _, ok := n.fsm.get(id); return ok })
	}
}

// failoverMove is the dead-owner failover's move of id to node-n.
func failoverMove(t *testing.T, id, inc string) []byte {
	t.Helper()
	raw, err := encodeCommand(command{Op: opReassign, SandboxID: id, OwnerNodeID: "node-n", OwnerAPIURL: "http://node-n",
		ExpectedIncarnationID: inc, ReassignCause: reassignCauseFailover})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func ownerIn(got map[string]Placement, id string) string { return got[id].OwnerNodeID }

// R1, an apply stall inside one term. The leader has latched its term
// (LeaderReadReady), commits the failover's move of sb-stall from node-x to
// node-n, and its FSM goroutine stalls before it applies the move. A
// follower that heard of the commit has applied it, so node-n can recreate
// the sandbox. The leader read still answers node-x, the answer on which
// node-n's stale-ownership pass destroys its own running copy. A strict
// read refuses while the stall lasts, and answers node-n once it ends.
func TestStrictReadRefusesWhileTheLeaderApplyLoopStalls(t *testing.T) {
	const id, inc = "sb-stall", "inc-sb-stall"
	nodes := newWindowClusterWith(t, 20*time.Millisecond)
	waitWindow(t, "a leader", func() bool { return windowLeader(nodes) != nil })
	leader := windowLeader(nodes)
	placeOnWindow(t, nodes, leader, id, inc)
	c := &Cluster{nodeID: leader.id, fsm: leader.fsm, raft: &raftNode{raft: leader.r}}
	ctx := context.Background()
	if err := c.LeaderReadReady(ctx); err != nil {
		t.Fatalf("latch the term: %v", err)
	}

	leader.applyGate.close()
	moved := leader.r.Apply(failoverMove(t, id, inc), 0)
	leader.applyGate.waitEntered(t)
	var follower *windowNode
	for _, n := range nodes {
		if n != leader {
			follower = n
		}
	}
	waitWindow(t, "a follower to apply the move", func() bool { p, _ := follower.fsm.get(id); return p.OwnerNodeID == "node-n" })
	got, err := c.AuthoritativePlacementsByIDs(ctx, []string{id})
	if err != nil || ownerIn(got, id) != "node-x" {
		t.Fatalf("the stall did not open the window: %v, %v", got, err)
	}

	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	got, err = c.StrictPlacementsByIDs(short, []string{id})
	cancel()
	if !errors.Is(err, ErrStrictReadNotReady) || !errors.Is(err, ErrNotLeader) || got != nil {
		t.Fatalf("strict read during the stall = %v, %v; want a refusal", got, err)
	}

	leader.applyGate.open()
	if err := moved.Error(); err != nil {
		t.Fatalf("the move: %v", err)
	}
	got, err = c.StrictPlacementsByIDs(ctx, []string{id})
	if err != nil || ownerIn(got, id) != "node-n" {
		t.Fatalf("strict read after the stall = %v, %v; want node-n", got, err)
	}
}

// R1 with a short stall: it ends while the strict read waits on its
// barrier. The read must take its answer from the copy after the barrier,
// never before it: a copy read during the stall still names node-x, and the
// barrier that then passes would hand that old owner back as strict.
func TestStrictReadAnswersFromAfterItsBarrierWhenAStallEnds(t *testing.T) {
	const id, inc = "sb-short-stall", "inc-sb-short-stall"
	nodes := newWindowClusterWith(t, 20*time.Millisecond)
	waitWindow(t, "a leader", func() bool { return windowLeader(nodes) != nil })
	leader := windowLeader(nodes)
	placeOnWindow(t, nodes, leader, id, inc)
	c := &Cluster{nodeID: leader.id, fsm: leader.fsm, raft: &raftNode{raft: leader.r}}
	ctx := context.Background()
	if err := c.LeaderReadReady(ctx); err != nil {
		t.Fatalf("latch the term: %v", err)
	}

	leader.applyGate.close()
	moved := leader.r.Apply(failoverMove(t, id, inc), 0)
	leader.applyGate.waitEntered(t)
	for _, n := range nodes {
		if n != leader {
			waitWindow(t, "a follower to apply the move", func() bool { p, _ := n.fsm.get(id); return p.OwnerNodeID == "node-n" })
			break
		}
	}
	if p, _ := leader.fsm.get(id); p.OwnerNodeID != "node-x" {
		t.Fatalf("the stall did not hold the leader's copy: owner %q", p.OwnerNodeID)
	}

	type answer struct {
		got map[string]Placement
		err error
	}
	done := make(chan answer, 1)
	go func() {
		got, err := c.StrictPlacementsByIDs(ctx, []string{id})
		done <- answer{got, err}
	}()
	waitWindow(t, "the strict read to wait on its barrier", func() bool {
		c.barrierMu.Lock()
		defer c.barrierMu.Unlock()
		return c.barrierRunning
	})
	// The stall ends while the barrier waits.
	leader.applyGate.open()
	select {
	case a := <-done:
		if a.err != nil || ownerIn(a.got, id) != "node-n" {
			t.Fatalf("strict read across the end of a stall = %v, %v; want node-n", a.got, a.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the strict read never returned")
	}
	if err := moved.Error(); err != nil {
		t.Fatalf("the move: %v", err)
	}
}

// R2, a deposed leader after a pause. The old leader's leader loop stops in
// a log write (a process pause: no lease check runs) and it is cut off. A
// follower wins and commits the failover's move of sb-pause to node-n. The
// old leader still says it leads, and its leader read, latched for its
// term, answers node-x. The new leader also takes sb-new, a sandbox made
// during the pause, which the old leader's read does not have at all: the
// "no placement" answer a node retires a sealed env on, or destroys an
// unplaced sandbox on. A strict read sent during the pause and served once
// it ends gets a refusal, never node-x or "no placement": VerifyLeader
// fails on a server another one has replaced.
func TestStrictReadRefusesOnALeaderReplacedDuringAPause(t *testing.T) {
	const id, inc, made = "sb-pause", "inc-sb-pause", "sb-new"
	nodes := newWindowClusterWith(t, 20*time.Millisecond)
	waitWindow(t, "a leader", func() bool { return windowLeader(nodes) != nil })
	old := windowLeader(nodes)
	placeOnWindow(t, nodes, old, id, inc)
	c := &Cluster{nodeID: old.id, fsm: old.fsm, raft: &raftNode{raft: old.r}}
	ctx := context.Background()
	if err := c.LeaderReadReady(ctx); err != nil {
		t.Fatalf("latch the term: %v", err)
	}

	// The pause: the leader loop stops in the write of a new entry.
	old.logGate.close()
	raw, err := encodeCommand(command{Op: opPlace, SandboxID: "sb-pad", OwnerNodeID: "node-x", OwnerAPIURL: "http://node-x",
		IncarnationID: "inc-pad", Spec: &models.CreateSandboxRequest{Image: "alpine"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = old.r.Apply(raw, 0)
	old.logGate.waitEntered(t)
	var others []*windowNode
	for _, n := range nodes {
		if n != old {
			others = append(others, n)
		}
	}
	old.trans.DisconnectAll()
	for _, n := range others {
		n.trans.Disconnect(raft.ServerAddress(old.id))
	}
	var leader *windowNode
	waitWindow(t, "a new leader", func() bool {
		for _, n := range others {
			if n.r.State() == raft.Leader {
				leader = n
				return true
			}
		}
		return false
	})
	applyOnWindowNode(t, leader, command{Op: opReassign, SandboxID: id, OwnerNodeID: "node-n", OwnerAPIURL: "http://node-n",
		ExpectedIncarnationID: inc, ReassignCause: reassignCauseFailover})
	applyOnWindowNode(t, leader, command{Op: opPlace, SandboxID: made, OwnerNodeID: "node-n", OwnerAPIURL: "http://node-n",
		IncarnationID: "inc-" + made, Spec: &models.CreateSandboxRequest{Image: "alpine"}})
	if old.r.State() != raft.Leader {
		t.Fatalf("the paused leader stepped down (%v): no window", old.r.State())
	}
	got, err := c.AuthoritativePlacementsByIDs(ctx, []string{id, made})
	if _, has := got[made]; err != nil || ownerIn(got, id) != "node-x" || has {
		t.Fatalf("the pause did not open the window: %v, %v", got, err)
	}

	type answer struct {
		got map[string]Placement
		err error
	}
	done := make(chan answer, 1)
	go func() {
		got, err := c.StrictPlacementsByIDs(ctx, []string{id, made})
		done <- answer{got, err}
	}()
	waitWindow(t, "the strict read to wait on its barrier", func() bool {
		c.barrierMu.Lock()
		defer c.barrierMu.Unlock()
		return c.barrierRunning
	})
	// The pause ends.
	for _, n := range others {
		old.trans.Connect(raft.ServerAddress(n.id), n.trans.InmemTransport)
		n.trans.Connect(raft.ServerAddress(old.id), old.trans.InmemTransport)
	}
	old.logGate.open()
	select {
	case a := <-done:
		if !errors.Is(a.err, ErrStrictReadNotReady) || !errors.Is(a.err, ErrNotLeader) || a.got != nil {
			t.Fatalf("strict read on the replaced leader = %v, %v; want a refusal", a.got, a.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the strict read never returned")
	}
}

// A strict read that fails is counted, so an operator sees destroys held
// back; one that answers is not.
func TestStrictPlacementsByIDsCountsFailures(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name       string
		barrierErr error
		want       int64
	}{
		{name: "a strict answer"},
		{name: "a refused read", barrierErr: errors.New("quorum lost"), want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHookLeader(3)
			h.barrierErr = tc.barrierErr
			before := strictReadFailures.Value()
			_, err := StrictPlacementsByIDs(ctx, h.Cluster, []string{"sb-1"})
			if got := strictReadFailures.Value() - before; got != tc.want || (err != nil) != (tc.want > 0) {
				t.Fatalf("counted %d for %v, want %d", got, err, tc.want)
			}
		})
	}
}

// F2: the leader read waits for its term's barrier with no real raft, so
// removing that gate from AuthoritativePlacementsByIDs fails here too, not
// only in the real-raft tests.
func TestAuthoritativePlacementsByIDsWaitsForTheTermBarrier(t *testing.T) {
	ctx := context.Background()
	h := newHookLeader(7)
	h.fsm.placements["sb-1"] = Placement{SandboxID: "sb-1", OwnerNodeID: "node-x", IncarnationID: "inc-1"}
	h.barrierErr = errors.New("quorum lost")

	got, err := h.AuthoritativePlacementsByIDs(ctx, []string{"sb-1"})
	if !errors.Is(err, ErrLeaderReadNotReady) || got != nil || h.barriers.Load() != 1 {
		t.Fatalf("before the term barrier = %v, %v after %d barriers; want a refusal", got, err, h.barriers.Load())
	}
	h.barrierErr = nil
	for i := range 2 {
		got, err = h.AuthoritativePlacementsByIDs(ctx, []string{"sb-1"})
		if err != nil || ownerIn(got, "sb-1") != "node-x" {
			t.Fatalf("read %d = %v, %v", i, got, err)
		}
	}
	if h.barriers.Load() != 2 {
		t.Fatalf("barriers = %d, want one more for the term, then none", h.barriers.Load())
	}
}

// A strict read runs a barrier of its own on every call, latched term or
// not, and any failure refuses it.
func TestStrictPlacementsByIDsRunsABarrierOnEveryRead(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name       string
		leading    bool
		barrierErr error
		want       error
	}{
		{name: "it leads and the barrier returns", leading: true},
		{name: "the barrier fails", leading: true, barrierErr: errors.New("quorum lost"), want: ErrStrictReadNotReady},
		{name: "VerifyLeader says another server leads", leading: true, barrierErr: ErrNotLeader, want: ErrStrictReadNotReady},
		{name: "it does not lead", want: ErrNotLeader},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHookLeader(3)
			h.leading, h.barrierErr = tc.leading, tc.barrierErr
			h.fsm.placements["sb-1"] = Placement{SandboxID: "sb-1", OwnerNodeID: "node-n"}
			h.leaderReadTerm.Store(3) // latched: a leader read would run no barrier
			for i := range 3 {
				got, err := h.StrictPlacementsByIDs(ctx, []string{"sb-1"})
				if !errors.Is(err, tc.want) || (tc.want == nil) != (got != nil) {
					t.Fatalf("read %d = %v, %v; want %v", i, got, err, tc.want)
				}
				if tc.want == nil && ownerIn(got, "sb-1") != "node-n" {
					t.Fatalf("read %d = %v", i, got)
				}
			}
			wantBarriers := int32(3)
			if !tc.leading {
				wantBarriers = 0
			}
			if h.barriers.Load() != wantBarriers {
				t.Fatalf("barriers = %d, want %d", h.barriers.Load(), wantBarriers)
			}
		})
	}
}

// A server that cannot take a strict read, or answer one, says so.
func TestStrictReadWithNoRaftOrNoReader(t *testing.T) {
	ctx := context.Background()
	if _, err := (*Cluster)(nil).StrictPlacementsByIDs(ctx, []string{"sb"}); err == nil {
		t.Fatal("a nil cluster answered a strict read")
	}
	single := &Cluster{nodeID: "single", fsm: newPlacementFSM()}
	if _, err := single.StrictPlacementsByIDs(ctx, []string{"sb"}); err == nil {
		t.Fatal("a cluster with no raft answered a strict read")
	}
	// The leader side: a server with no raft holds the whole truth.
	if err := single.StrictLeaderRead(ctx); err != nil {
		t.Fatalf("StrictLeaderRead with no raft = %v", err)
	}
	if err := StrictLeaderRead(ctx, single); err != nil {
		t.Fatalf("StrictLeaderRead(cluster) = %v", err)
	}
	// A client that cannot run the barrier refuses to answer as strict.
	noop := NewNoop("srv-1", "http://srv-1", "")
	if err := StrictLeaderRead(ctx, noop); !errors.Is(err, ErrStrictReadNotReady) {
		t.Fatalf("StrictLeaderRead(noop) = %v, want a refusal", err)
	}
	// With no raft log there is nothing to trail: Noop's read is the truth.
	got, err := StrictPlacementsByIDs(ctx, noop, []string{"sb"})
	if err != nil || got == nil {
		t.Fatalf("StrictPlacementsByIDs(noop) = %v, %v", got, err)
	}
	// A client with a strict reader answers through it.
	reader := newHookLeader(1)
	reader.fsm.placements["sb"] = Placement{SandboxID: "sb", OwnerNodeID: "node-n"}
	got, err = StrictPlacementsByIDs(ctx, reader.Cluster, []string{"sb"})
	if err != nil || ownerIn(got, "sb") != "node-n" || reader.barriers.Load() != 1 {
		t.Fatalf("StrictPlacementsByIDs(cluster) = %v, %v after %d barriers", got, err, reader.barriers.Load())
	}
	// A server that does not lead runs no barrier for a strict read, and a
	// hook follower has no raft to find the leader with.
	h := newHookLeader(1)
	h.leading = false
	if err := h.StrictLeaderRead(ctx); !errors.Is(err, ErrNotLeader) || h.barriers.Load() != 0 {
		t.Fatalf("StrictLeaderRead on a follower = %v after %d barriers", err, h.barriers.Load())
	}
	if _, err := h.StrictPlacementsByIDs(ctx, []string{"sb"}); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("strict read on a raft-less follower = %v", err)
	}
	if _, err := h.AuthoritativePlacementsByIDs(ctx, []string{"sb"}); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("leader read on a raft-less follower = %v", err)
	}
}

// A follower sends a strict read to the leader and takes only an answer
// that says the leader ran the read's barrier. A server on an older build
// ignores the query and answers a bare map: refused, so a mixed-version
// cluster delays a destroy and never takes one on an unproved answer.
func TestStrictReadFromAFollowerTakesOnlyAStrictAnswer(t *testing.T) {
	nodes := newWindowCluster(t)
	waitWindow(t, "a leader", func() bool { return windowLeader(nodes) != nil })
	leader := windowLeader(nodes)
	var follower *windowNode
	for _, n := range nodes {
		if n != leader {
			follower = n
		}
	}
	waitWindow(t, "the follower to know the leader", func() bool { _, id := follower.r.LeaderWithID(); return id != "" })

	var status atomic.Int32
	var body atomic.Value
	var query atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query.Store(r.URL.RawQuery)
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	t.Cleanup(srv.Close)
	index := newGossipMemberIndex()
	index.upsert(Member{NodeID: leader.id, Alive: true, InternalURL: srv.URL})
	probe := &Cluster{nodeID: follower.id, patToken: "tok", fsm: follower.fsm, raft: &raftNode{raft: follower.r}, gossip: &gossipNode{memberIndex: index}}
	probe.setInternalClient(srv.Client())

	strictBody := func(v StrictPlacementsResponse) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	for _, tc := range []struct {
		name   string
		status int
		body   string
		owner  string
		check  func(error) bool
	}{
		{name: "a strict answer", status: http.StatusOK, owner: "node-n",
			body: strictBody(StrictPlacementsResponse{Strict: true, Placements: map[string]Placement{"sb-1": {SandboxID: "sb-1", OwnerNodeID: "node-n"}}})},
		{name: "a strict answer with no rows", status: http.StatusOK, body: `{"placements":null,"strict":true}`},
		{name: "an older server's bare map", status: http.StatusOK, body: `{"sb-1":{"sandbox_id":"sb-1","owner_node_id":"node-x"}}`,
			check: func(err error) bool { return errors.Is(err, errStrictReadNotStrict) }},
		{name: "an answer that says it is not strict", status: http.StatusOK, body: `{"placements":{},"strict":false}`,
			check: func(err error) bool { return errors.Is(err, errStrictReadNotStrict) }},
		{name: "the leader refuses", status: http.StatusServiceUnavailable, body: "not ready",
			check: func(err error) bool { return errors.Is(err, ErrNotLeader) }},
		{name: "a server error", status: http.StatusInternalServerError, body: "boom",
			check: func(err error) bool {
				return err != nil && strings.Contains(err.Error(), "strict placement read: status 500")
			}},
		{name: "a body that is not JSON", status: http.StatusOK, body: "{",
			check: func(err error) bool {
				return err != nil && strings.Contains(err.Error(), "decode strict placement read")
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status.Store(int32(tc.status))
			body.Store(tc.body)
			got, err := probe.StrictPlacementsByIDs(context.Background(), []string{"sb-1"})
			if q, _ := query.Load().(string); q != LeaderReadQuery+"&"+StrictLeaderReadQuery {
				t.Fatalf("query = %q", q)
			}
			if tc.check != nil {
				if !tc.check(err) || got != nil {
					t.Fatalf("got %v, %v", got, err)
				}
				return
			}
			if err != nil || got == nil || ownerIn(got, "sb-1") != tc.owner {
				t.Fatalf("got %v, %v", got, err)
			}
		})
	}
}

// The agent asks for a strict read on the leader-first path, pages like
// its leader read, and takes only a strict answer.
func TestAgentStrictReadTakesOnlyAStrictAnswer(t *testing.T) {
	var strict atomic.Bool
	var calls atomic.Int32
	agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Query().Get("authoritative") != "true" || r.URL.Query().Get("strict") != "true" {
			http.Error(w, "not a strict read", http.StatusBadRequest)
			return
		}
		var req placementsByIDsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		out := map[string]Placement{}
		for _, id := range req.IDs {
			out[id] = Placement{SandboxID: id, OwnerNodeID: "node-n"}
		}
		if !strict.Load() {
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		_ = json.NewEncoder(w).Encode(StrictPlacementsResponse{Placements: out, Strict: true})
	}))
	ctx := context.Background()
	ids := make([]string, MaxPlacementPageLimit+1)
	for i := range ids {
		ids[i] = fmt.Sprintf("sb-%d", i)
	}

	strict.Store(true)
	got, err := agent.StrictPlacementsByIDs(ctx, ids)
	if err != nil || len(got) != len(ids) || ownerIn(got, "sb-0") != "node-n" || calls.Load() != 2 {
		t.Fatalf("strict read = %d rows, %v after %d calls", len(got), err, calls.Load())
	}
	if !isLeaderCall(strictPlacementsByIDsPath) {
		t.Fatal("the strict read is not sent to the leader first")
	}

	strict.Store(false)
	if got, err := agent.StrictPlacementsByIDs(ctx, []string{"sb-1"}); !errors.Is(err, errStrictReadNotStrict) || got != nil {
		t.Fatalf("an older server's bare map = %v, %v; want a refusal", got, err)
	}
	failing := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	if got, err := failing.StrictPlacementsByIDs(ctx, []string{"sb-1"}); err == nil || got != nil {
		t.Fatalf("a failing server = %v, %v", got, err)
	}
}
