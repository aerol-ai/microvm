package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The obligations an attestation discharges live in the delete outbox of
// whichever node owns the secret, and an operator's request reaches an
// arbitrary entry node. The attestation therefore has to be replicated
// control-plane state — small administrative metadata, one row per
// decommissioned node — not a row on the node that served the call.
func TestNodeStorageRetirementIsReplicatedControlPlaneState(t *testing.T) {
	c, cleanup := newTestCluster(t, "srv-retire", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()

	attestedAt := time.Now().Add(-time.Minute).Truncate(time.Second)
	if err := c.RetireNodeStorage(ctx, "node-gone", "operator", "disk destroyed", attestedAt); err != nil {
		t.Fatalf("RetireNodeStorage: %v", err)
	}
	// Idempotent: a repeat attestation replaces rather than duplicates.
	if err := c.RetireNodeStorage(ctx, "node-gone", "operator", "disk destroyed", attestedAt); err != nil {
		t.Fatalf("repeat RetireNodeStorage: %v", err)
	}

	recs, err := c.NodeStorageRetirements(ctx)
	if err != nil {
		t.Fatalf("NodeStorageRetirements: %v", err)
	}
	if len(recs) != 1 || recs[0].NodeID != "node-gone" {
		t.Fatalf("retirements = %+v, want exactly one for node-gone", recs)
	}
	if !recs[0].AttestedAt().Equal(attestedAt.UTC()) {
		t.Fatalf("attested at %v, want %v; every replica must fence against the same time", recs[0].AttestedAt(), attestedAt.UTC())
	}
	if recs[0].Actor != "operator" || recs[0].Reason != "disk destroyed" {
		t.Fatalf("attestation lost its provenance: %+v", recs[0])
	}

	// A peer read carries the same answer, marked authoritative so a worker
	// can tell it apart from "could not ask".
	peer := c.NodeStorageRetirementsForPeer()
	if !peer.Authoritative || len(peer.Retirements) != 1 {
		t.Fatalf("peer read = %+v; a non-authoritative answer must never read as an empty set", peer)
	}

	if err := c.RevokeNodeStorageRetirement(ctx, "node-gone"); err != nil {
		t.Fatalf("RevokeNodeStorageRetirement: %v", err)
	}
	if recs, err = c.NodeStorageRetirements(ctx); err != nil || len(recs) != 0 {
		t.Fatalf("after revoke: recs=%+v err=%v", recs, err)
	}
}

// Attestations must survive log compaction like any other FSM state.
func TestNodeStorageRetirementSurvivesSnapshotRestore(t *testing.T) {
	fsm := newPlacementFSM()
	fsm.storageRetirements["node-gone"] = NodeStorageRetirement{
		NodeID: "node-gone", Actor: "op", Reason: "shredded", AttestedUnixNano: time.Now().UnixNano(),
	}

	snap, err := fsm.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	sink := &fakeSnapshotSink{Buffer: &bytes.Buffer{}}
	if err := snap.Persist(sink); err != nil {
		t.Fatalf("Persist: %v", err)
	}

	restored := newPlacementFSM()
	if err := restored.Restore(io.NopCloser(sink.Buffer)); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	got := restored.nodeStorageRetirementsSnapshot()
	if len(got) != 1 || got[0].NodeID != "node-gone" || got[0].Reason != "shredded" {
		t.Fatalf("restored retirements = %+v; a compacted log would forget the attestation", got)
	}
}

// An operator's request can land on a worker or ingress, which hold no FSM.
// Both the write and the read are then RPCs, and an unreachable control plane
// must surface as an error — "no attestations" would silently re-pin every
// obligation the operator discharged.
func TestAgentNodeStorageRetirementRoundTrip(t *testing.T) {
	var applied []command
	authoritative := true
	agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case PublicInternalApplyPath, InternalAPIPath:
			body, _ := io.ReadAll(r.Body)
			cmd, err := decodeCommand(body)
			if err != nil {
				t.Errorf("decode forwarded command: %v", err)
				return
			}
			applied = append(applied, cmd)
			w.WriteHeader(http.StatusNoContent)
		case PublicInternalNodeStorageRetirementsPath:
			_ = json.NewEncoder(w).Encode(NodeStorageRetirementsResponse{
				Retirements:   []NodeStorageRetirement{{NodeID: "node-gone", AttestedUnixNano: 42}},
				Authoritative: authoritative,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	ctx := context.Background()

	// An attestation is an operator's call: a worker or gateway sends it on
	// to a server with the operator's credential and never proposes it.
	if err := agent.RetireNodeStorage(ctx, "node-gone", "op", "disk destroyed", time.Unix(1700000000, 0)); !errors.Is(err, ErrOperatorCallOnServer) {
		t.Fatalf("RetireNodeStorage: %v", err)
	}
	if err := agent.RevokeNodeStorageRetirement(ctx, "node-gone"); !errors.Is(err, ErrOperatorCallOnServer) {
		t.Fatalf("RevokeNodeStorageRetirement: %v", err)
	}
	if len(applied) != 0 {
		t.Fatalf("an agent proposed an attestation: %+v", applied)
	}

	recs, err := agent.NodeStorageRetirements(ctx)
	if err != nil || len(recs) != 1 || recs[0].NodeID != "node-gone" {
		t.Fatalf("read = %+v err=%v", recs, err)
	}
	authoritative = false
	if _, err := agent.NodeStorageRetirements(ctx); err == nil {
		t.Fatal("a non-authoritative retirement read was accepted as the attestation set")
	}
}

// A worker's authoritative read asks the control plane for the LEADER's
// answer; the discovery read does not.
func TestAgentAuthoritativeRetirementReadAsksForTheLeader(t *testing.T) {
	var paths []string
	agent := newAgentControlPlaneHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.RequestURI())
		_ = json.NewEncoder(w).Encode(NodeStorageRetirementsResponse{Authoritative: true})
	}))
	ctx := context.Background()

	if _, err := agent.NodeStorageRetirements(ctx); err != nil {
		t.Fatalf("discovery read: %v", err)
	}
	if _, err := agent.AuthoritativeNodeStorageRetirements(ctx); err != nil {
		t.Fatalf("authoritative read: %v", err)
	}
	if len(paths) != 2 {
		t.Fatalf("requests = %v", paths)
	}
	if strings.Contains(paths[0], "authoritative=true") {
		t.Fatalf("the discovery read asked for the leader: %q", paths[0])
	}
	if !strings.Contains(paths[1], "authoritative=true") {
		t.Fatalf("the authoritative read did not ask for the leader: %q", paths[1])
	}

	var none *Agent
	if _, err := none.AuthoritativeNodeStorageRetirements(ctx); err == nil {
		t.Fatal("an unconfigured agent answered an authoritative read")
	}
}

// A zero attestation time cannot fence anything, so it reads as "no time".
func TestNodeStorageRetirementAttestedAtPrecision(t *testing.T) {
	if got := (NodeStorageRetirement{}).AttestedAt(); !got.IsZero() {
		t.Fatalf("zero attestation carried a time: %v", got)
	}
	// Sub-second precision matters: a copy distributed a few hundred
	// milliseconds before the attestation must not read as newer than it.
	at := time.Now().UTC()
	rec := NodeStorageRetirement{AttestedUnixNano: at.UnixNano()}
	if got := rec.AttestedAt(); !got.Equal(at) {
		t.Fatalf("attested at %v, want %v", got, at)
	}
}

// A follower's own FSM cannot order itself against a revoke, so the
// authoritative read forwards to the leader. Server and mixed nodes hold
// delete outboxes of their own, so this path has to work for them — without
// it every one of them fails closed forever on an attestation the operator
// did make.
func TestClusterAuthoritativeRetirementReadForwardsToTheLeader(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	leader, cleanupL := newTestCluster(t, "srv-retire-leader", true, nil)
	defer cleanupL()
	follower, cleanupF := newTestCluster(t, "srv-retire-follower", false, []string{leader.gossip.selfGossipAddr})
	defer cleanupF()
	waitForLeader(t, leader, 10*time.Second)
	waitForVoter(t, leader, follower.nodeID, 20*time.Second)
	waitForLeader(t, follower, 10*time.Second)
	ctx := context.Background()

	// The leader answers from its own FSM.
	if err := leader.RetireNodeStorage(ctx, "node-gone", "operator", "disk destroyed", time.Now()); err != nil {
		t.Fatal(err)
	}
	recs, err := leader.AuthoritativeNodeStorageRetirements(ctx)
	if err != nil || len(recs) != 1 {
		t.Fatalf("leader read = %+v err=%v", recs, err)
	}

	// A follower forwards. The probe reuses the leader's raft so the HTTP
	// branches do not need a second election; only its gossip view and
	// internal client differ.
	var status int
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("authoritative") != "true" {
			http.Error(w, "the forwarded read did not ask for the leader", http.StatusBadRequest)
			return
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)

	leaderID := follower.Leader()
	if leaderID == "" {
		t.Fatal("follower reported no leader")
	}
	// The probe reuses the FOLLOWER's raft, so it really is a follower; only
	// its gossip view and internal client are redirected at the stub.
	probeFor := func(internalURL string, client *http.Client) *Cluster {
		index := newGossipMemberIndex()
		index.upsert(Member{NodeID: leaderID, Alive: true, InternalURL: internalURL})
		probe := &Cluster{
			nodeID:   follower.nodeID,
			patToken: "tok",
			fsm:      follower.fsm,
			raft:     follower.raft,
			gossip:   &gossipNode{memberIndex: index},
		}
		probe.setInternalClient(client)
		return probe
	}

	status, body = http.StatusOK, `{"retirements":[{"node_id":"node-gone","attested_unix_nano":7}],"authoritative":true}`
	got, err := probeFor(srv.URL, srv.Client()).AuthoritativeNodeStorageRetirements(ctx)
	if err != nil || len(got) != 1 || got[0].NodeID != "node-gone" {
		t.Fatalf("forwarded read = %+v err=%v", got, err)
	}

	// An answer that is not authoritative is refused rather than trusted.
	status, body = http.StatusOK, `{"retirements":[],"authoritative":false}`
	if _, err := probeFor(srv.URL, srv.Client()).AuthoritativeNodeStorageRetirements(ctx); err == nil {
		t.Fatal("a non-authoritative answer was accepted")
	}

	status, body = http.StatusOK, "{not-json"
	if _, err := probeFor(srv.URL, srv.Client()).AuthoritativeNodeStorageRetirements(ctx); err == nil {
		t.Fatal("decode error expected")
	}
	status, body = http.StatusServiceUnavailable, "not leader"
	if _, err := probeFor(srv.URL, srv.Client()).AuthoritativeNodeStorageRetirements(ctx); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("503 = %v", err)
	}
	status, body = http.StatusInternalServerError, "boom"
	if _, err := probeFor(srv.URL, srv.Client()).AuthoritativeNodeStorageRetirements(ctx); err == nil {
		t.Fatal("500 expected")
	}
	if _, err := probeFor("http://127.0.0.1:1", http.DefaultClient).AuthoritativeNodeStorageRetirements(ctx); err == nil {
		t.Fatal("dial error expected")
	}

	var none *Cluster
	if _, err := none.AuthoritativeNodeStorageRetirements(ctx); err == nil {
		t.Fatal("a nil cluster answered an authoritative read")
	}
}

// The forwarding path's preconditions: no leader, no internal client, and no
// internal URL for the leader are all fail-closed, because a discharge
// authorized by nothing is not authorized at all.
func TestClusterAuthoritativeRetirementReadPreconditions(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	leader, cleanupL := newTestCluster(t, "srv-precond-leader", true, nil)
	defer cleanupL()
	follower, cleanupF := newTestCluster(t, "srv-precond-follower", false, []string{leader.gossip.selfGossipAddr})
	defer cleanupF()
	waitForLeader(t, leader, 10*time.Second)
	waitForVoter(t, leader, follower.nodeID, 20*time.Second)
	waitForLeader(t, follower, 10*time.Second)
	ctx := context.Background()

	leaderID := follower.Leader()
	if leaderID == "" {
		t.Fatal("follower reported no leader")
	}

	// Gossip knows the leader but has no internal URL for it.
	index := newGossipMemberIndex()
	index.upsert(Member{NodeID: leaderID, Alive: true})
	noURL := &Cluster{nodeID: follower.nodeID, fsm: follower.fsm, raft: follower.raft, gossip: &gossipNode{memberIndex: index}}
	noURL.setInternalClient(http.DefaultClient)
	if _, err := noURL.AuthoritativeNodeStorageRetirements(ctx); !errors.Is(err, ErrPeerInternalURLRequired) {
		t.Fatalf("missing internal URL = %v, want ErrPeerInternalURLRequired", err)
	}

	// No internal client at all.
	noClient := &Cluster{nodeID: follower.nodeID, fsm: follower.fsm, raft: follower.raft, gossip: &gossipNode{memberIndex: index}}
	if _, err := noClient.AuthoritativeNodeStorageRetirements(ctx); !errors.Is(err, ErrPeerInternalURLRequired) {
		t.Fatalf("missing internal client = %v, want ErrPeerInternalURLRequired", err)
	}

	// A node with no FSM cannot answer either.
	if _, err := (&Cluster{}).AuthoritativeNodeStorageRetirements(ctx); err == nil {
		t.Fatal("a cluster with no placement state answered an authoritative read")
	}
}

// Leadership is not an authority claim on its own: raft applies to the FSM
// asynchronously, so a node can win an election while its FSM still holds an
// attestation the operator already revoked. The authoritative read therefore
// takes a quorum round (VerifyLeader) and waits for the apply queue to drain
// (Barrier) before answering, and the PEER path uses the same read rather
// than touching the FSM directly.
func TestAuthoritativeRetirementReadWaitsForTheFSM(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	c, cleanup := newTestCluster(t, "srv-barrier", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()

	if err := c.RetireNodeStorage(ctx, "node-gone", "operator", "disk destroyed", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := c.RevokeNodeStorageRetirement(ctx, "node-gone"); err != nil {
		t.Fatal(err)
	}
	// The barrier is what makes this read see the revoke that was committed
	// a moment ago rather than whatever the FSM happened to have applied.
	recs, err := c.AuthoritativeNodeStorageRetirements(ctx)
	if err != nil {
		t.Fatalf("authoritative read: %v", err)
	}
	if len(recs) != 0 {
		t.Fatalf("read returned %+v after a committed revoke", recs)
	}

	// The peer-facing form answers from the same barriered path.
	resp, err := c.NodeStorageRetirementsForPeerAuthoritative(ctx)
	if err != nil || !resp.Authoritative || len(resp.Retirements) != 0 {
		t.Fatalf("peer authoritative read = %+v err=%v", resp, err)
	}

	// A node that is no longer able to prove leadership must fail closed
	// rather than serve its own FSM.
	if err := c.raft.raft.Shutdown().Error(); err != nil {
		t.Fatalf("shutdown raft: %v", err)
	}
	if _, err := c.AuthoritativeNodeStorageRetirements(ctx); err == nil {
		t.Fatal("a node that cannot prove leadership still answered an authoritative read")
	}
	if _, err := c.NodeStorageRetirementsForPeerAuthoritative(ctx); err == nil {
		t.Fatal("the peer path served an unverified answer")
	}
}

// The barrier makes the read authoritative, but raft gives no way to CANCEL
// one: Barrier's timeout bounds enqueueing the entry, not waiting for the FSM
// to apply it, and neither future wait watches ctx.Done(). A stuck FSM
// therefore holds the caller — the secret-outbox maintenance loop, or a peer
// handler whose client has already gone — for as long as it stays stuck, and
// then answers with a nil error although the deadline has long passed.
func TestAuthoritativeRetirementReadHonoursItsDeadline(t *testing.T) {
	c, cleanup := newTestCluster(t, "srv-deadline", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)

	// Gate the FSM the way a slow apply does: hold its lock, then put an
	// entry in flight so the FSM goroutine is parked inside Apply. Every
	// later entry — including a barrier — queues behind it.
	c.fsm.mu.Lock()
	unlocked := false
	defer func() {
		if !unlocked {
			c.fsm.mu.Unlock()
		}
	}()
	go func() {
		_ = c.RetireNodeStorage(context.Background(), "node-gone", "operator", "disk destroyed", time.Now())
	}()
	// Let the entry reach Apply and block there.
	time.Sleep(300 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := c.AuthoritativeNodeStorageRetirements(ctx)
		done <- err
	}()

	select {
	case err := <-done:
		elapsed := time.Since(start)
		if elapsed > 2*time.Second {
			t.Fatalf("a read with a 50ms deadline returned after %s", elapsed)
		}
		if err == nil {
			t.Fatal("a read whose deadline expired returned success; it must fail closed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a read with a 50ms deadline was still blocked after 2s: the caller's deadline does not bound the authority read")
	}

	c.fsm.mu.Unlock()
	unlocked = true
}

// gatedBarrier is a barrierHook whose calls each wait for a release: the
// test sees when a barrier starts, and chooses when it returns and with
// what. calls counts the barriers run.
type gatedBarrier struct {
	started chan int
	release chan error
	calls   atomic.Int32
}

func newGatedBarrier() *gatedBarrier {
	return &gatedBarrier{started: make(chan int, 16), release: make(chan error)}
}

func (g *gatedBarrier) hook(time.Duration) error {
	g.started <- int(g.calls.Add(1))
	return <-g.release
}

// waitJoined waits until n callers have joined the round that has not
// started yet.
func waitJoined(t *testing.T, c *Cluster, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c.barrierMu.Lock()
		joined := 0
		if c.barrierNext != nil {
			joined = c.barrierNext.joined
		}
		c.barrierMu.Unlock()
		if joined == n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("%d callers never joined the next barrier", n)
}

func awaitAsync(c *Cluster, ctx context.Context) chan error {
	out := make(chan error, 1)
	go func() { out <- c.awaitAuthoritativeFSM(ctx) }()
	return out
}

// Route-wall review round 5 R5-2: callers share fsm barriers, and the order
// still holds. A barrier answers only the callers that joined before it
// started: one that arrives while a barrier runs joins the next round, and
// gets that round's answer.
func TestAuthoritativeBarrierAnswersOnlyEarlierCallers(t *testing.T) {
	g := newGatedBarrier()
	c := &Cluster{barrierHook: g.hook}

	first := c.joinBarrierRound()
	if n := <-g.started; n != 1 {
		t.Fatalf("barrier %d started, want 1", n)
	}
	late := c.joinBarrierRound() // arrives while barrier 1 runs
	if late == first {
		t.Fatal("a caller joined a barrier that had already started")
	}
	g.release <- nil
	<-first.done
	if first.err != nil {
		t.Fatalf("first caller = %v", first.err)
	}
	if n := <-g.started; n != 2 {
		t.Fatalf("barrier %d started, want 2", n)
	}
	select {
	case <-late.done:
		t.Fatal("a caller that arrived during barrier 1 was answered before barrier 2 returned")
	default:
	}
	notLeader := errors.New("not the leader any more")
	g.release <- notLeader
	<-late.done
	if !errors.Is(late.err, notLeader) {
		t.Fatalf("late caller = %v, want barrier 2's answer", late.err)
	}
	if got := g.calls.Load(); got != 2 {
		t.Fatalf("barriers = %d, want 2", got)
	}
}

// R5-2: the callers waiting while one barrier runs all share the next one,
// and the runner stops once no caller waits.
func TestAuthoritativeBarrierSharedByWaitingCallers(t *testing.T) {
	g := newGatedBarrier()
	c := &Cluster{barrierHook: g.hook}
	ctx := context.Background()

	blocker := c.joinBarrierRound()
	<-g.started
	const n = 50
	waiting := make([]chan error, n)
	for i := range waiting {
		waiting[i] = awaitAsync(c, ctx)
	}
	waitJoined(t, c, n)
	g.release <- nil
	<-blocker.done
	<-g.started
	g.release <- nil
	for i, ch := range waiting {
		if err := <-ch; err != nil {
			t.Fatalf("caller %d = %v", i, err)
		}
	}
	if got := g.calls.Load(); got != 2 {
		t.Fatalf("barriers = %d for 1 + %d callers, want 2", got, n)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.barrierMu.Lock()
		running := c.barrierRunning
		c.barrierMu.Unlock()
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the barrier runner did not stop")
		}
		time.Sleep(time.Millisecond)
	}
}

// R5-2: a caller that gives up fails closed, and does not hold up the
// next caller, which still gets a barrier that started after it arrived.
func TestAuthoritativeBarrierCallerGivesUp(t *testing.T) {
	g := newGatedBarrier()
	c := &Cluster{barrierHook: g.hook}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := c.awaitAuthoritativeFSM(ctx); err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a caller past its deadline = %v, want it to fail closed", err)
	}
	<-g.started
	next := awaitAsync(c, context.Background()) // no deadline: barrierTimeout bounds it
	waitJoined(t, c, 1)
	g.release <- nil
	<-g.started
	g.release <- nil
	if err := <-next; err != nil {
		t.Fatalf("the next caller = %v", err)
	}
	if got := (&Cluster{}).barrierTimeout(); got != controlPlaneRequestTimeout {
		t.Fatalf("default barrier timeout = %v", got)
	}
	if got := (&Cluster{commitTimeout: time.Second}).barrierTimeout(); got != time.Second {
		t.Fatalf("barrier timeout = %v, want the commit timeout", got)
	}
}

// A leader that did not restart has its catch-up flag latched, but may not
// have applied the old leader's last commits yet: a new leader before its
// FSM reaches them (#2706 review probe B2). A fresh join of the ID among
// them is not in its view, so its clamp would not move the fence, and the
// attestation would discharge the new machine's deletes. One authoritative
// round before the clamp applies them. Only an attestation waits for one.
func TestAttestationOnALeaderBehindTheOldLeadersCommits(t *testing.T) {
	const del = int64(10_000_000_000) + 1
	minute := int64(time.Minute)
	joinAt := del + minute
	log := reusedIDLog(t, del, nil, nil, joinAt, reusedIDStep{})
	behind := newPlacementFSM()
	for i, s := range log[:len(log)-1] {
		applyDenyLogAt(t, behind, uint64(i+1), s.cmd)
	}
	later := joinAt + 60*minute
	c := &Cluster{nodeID: "s-1", fsm: behind}
	if !c.PlacementViewCaughtUp() {
		t.Fatal("the leader's flag is not latched: this is the restarted case")
	}
	// The window: the latched flag lets the attestation through, unclamped.
	if _, cmd, err := c.stampProposal(mustEncode(t, attestX(later)), attestX(later), "s-2", true); err != nil || cmd.StorageRetirement.AttestedUnixNano != later {
		t.Fatalf("the stamp without a round: %v, fence %d; want it unclamped at %d (the view is not behind)", err, cmd.StorageRetirement.AttestedUnixNano, later)
	}

	// The round applies what the old leader committed: the join.
	var rounds atomic.Int64
	c.barrierHook = func(time.Duration) error {
		if rounds.Add(1) == 1 {
			applyDenyLogAt(t, behind, uint64(len(log)), log[len(log)-1].cmd)
		}
		return nil
	}
	ctx := context.Background()
	if err := c.awaitRetirementView(ctx, attestX(later)); err != nil {
		t.Fatal(err)
	}
	if _, cmd, err := c.stampProposal(mustEncode(t, attestX(later)), attestX(later), "s-2", true); err != nil || cmd.StorageRetirement.AttestedUnixNano != del {
		t.Fatalf("the stamp after the round: %v, fence %d; want the delete's %d", err, cmd.StorageRetirement.AttestedUnixNano, del)
	}
	if r := c.retirementCommand("wkr-x", "op", "", time.Unix(0, later)).StorageRetirement; r.AttestedUnixNano != del {
		t.Fatalf("the serving fence after the round %d, want %d", r.AttestedUnixNano, del)
	}
	for _, cmd := range []command{{Op: opRevokeNodeStorage, NodeID: "wkr-x"}, owesX(1, 3, later)} {
		if err := c.awaitRetirementView(ctx, cmd); err != nil {
			t.Fatal(err)
		}
	}
	if got := rounds.Load(); got != 1 {
		t.Fatalf("%d rounds, want 1: only the attestation waits", got)
	}
}

// The round runs on the leader before it stamps an attestation, on its own
// call (applyCommand) and on a forwarded one (ApplyEncoded). A round that
// fails takes no attestation: the operator gets ErrNotCaughtUp, a 503 to
// retry, or ErrNotLeader, so the sender finds the new leader. A revoke
// runs no round.
func TestLeaderRunsARoundBeforeItStampsAnAttestation(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	c, cleanup := newTestCluster(t, "srv-retire-round", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	ctx := context.Background()
	fromPeer := ContextWithApplyPeer(ctx, c.nodeID, nil)
	forwarded := func(t *testing.T, cmd command) error {
		t.Helper()
		return c.ApplyEncoded(fromPeer, mustEncode(t, cmd))
	}
	attest := func(t *testing.T, path string) error {
		t.Helper()
		if path == "own" {
			return c.RetireNodeStorage(ctx, "node-gone", "operator", "disk destroyed", time.Now())
		}
		return forwarded(t, c.retirementCommand("node-gone", "operator", "disk destroyed", time.Now()))
	}
	var rounds atomic.Int64
	for _, path := range []string{"own", "forwarded"} {
		t.Run(path, func(t *testing.T) {
			for _, tc := range []struct {
				name  string
				round error
				want  error
			}{
				{name: "a round that fails", round: errors.New("barrier down"), want: ErrNotCaughtUp},
				{name: "a leader that lost its term", round: ErrNotLeader, want: ErrNotLeader},
			} {
				c.barrierHook = func(time.Duration) error { rounds.Add(1); return tc.round }
				before := rounds.Load()
				err := attest(t, path)
				if !errors.Is(err, tc.want) || (tc.want == ErrNotLeader && errors.Is(err, ErrNotCaughtUp)) {
					t.Fatalf("%s: %v, want %v", tc.name, err, tc.want)
				}
				if got := rounds.Load() - before; got != 1 {
					t.Fatalf("%s: %d rounds, want 1", tc.name, got)
				}
				if recs := c.fsm.nodeStorageRetirementsSnapshot(); len(recs) != 0 {
					t.Fatalf("%s: recorded %+v", tc.name, recs)
				}
			}

			c.barrierHook = func(timeout time.Duration) error {
				rounds.Add(1)
				return c.verifyLeaderAndBarrier(timeout)
			}
			before := rounds.Load()
			if err := attest(t, path); err != nil {
				t.Fatalf("with a round that passes: %v", err)
			}
			if got := rounds.Load() - before; got != 1 {
				t.Fatalf("%d rounds for the attestation, want 1", got)
			}
			if recs := c.fsm.nodeStorageRetirementsSnapshot(); len(recs) != 1 || recs[0].NodeID != "node-gone" {
				t.Fatalf("recorded %+v, want node-gone's", recs)
			}
			before = rounds.Load()
			revoke := command{Op: opRevokeNodeStorage, NodeID: "node-gone"}
			var err error
			if path == "own" {
				err = c.RevokeNodeStorageRetirement(ctx, "node-gone")
			} else {
				err = forwarded(t, revoke)
			}
			if err != nil {
				t.Fatalf("revoke: %v", err)
			}
			if got := rounds.Load() - before; got != 0 {
				t.Fatalf("the revoke ran %d rounds, want none", got)
			}
			if recs := c.fsm.nodeStorageRetirementsSnapshot(); len(recs) != 0 {
				t.Fatalf("after the revoke: %+v", recs)
			}
		})
	}
	c.barrierHook = nil
}

// The round must come before the stamp, on both call sites, through the
// real raft apply (#2714 review, PROBE-ORDER). The leader's FSM is behind
// a fresh join of the ID; its round applies the join, as a Barrier applies
// the last leader's commits. Only a stamp after the round sees the join,
// so only then is the recorded fence the delete's. A stamp before the
// round records the operator's later time, and the attestation would
// discharge the new machine's deletes. Each path has its own cluster, so
// no round outlives the hook it reads.
func TestAttestationFenceIsTheDeletesOnBothPaths(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	for _, path := range []string{"own", "forwarded"} {
		t.Run(path, func(t *testing.T) {
			c, cleanup := newTestCluster(t, "srv-retire-order-"+path, true, nil)
			defer cleanup()
			waitForLeader(t, c, 10*time.Second)
			const del = int64(10_000_000_000) + 1
			minute := int64(time.Minute)
			joinAt := del + minute
			later := joinAt + 60*minute
			log := reusedIDLog(t, del, nil, nil, joinAt, reusedIDStep{})
			// Far above raft's own indexes, so the applied history keeps
			// its order.
			const base = 1_000_000
			for i, s := range log[:len(log)-1] {
				applyDenyLogAt(t, c.fsm, uint64(base+i), s.cmd)
			}
			var rounds atomic.Int64
			c.barrierHook = func(timeout time.Duration) error {
				if rounds.Add(1) == 1 {
					applyDenyLogAt(t, c.fsm, uint64(base+len(log)-1), log[len(log)-1].cmd)
				}
				return c.verifyLeaderAndBarrier(timeout)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var err error
			if path == "own" {
				err = c.RetireNodeStorage(ctx, "wkr-x", "operator", "disk destroyed", time.Unix(0, later))
			} else {
				err = c.ApplyEncoded(ContextWithApplyPeer(ctx, c.nodeID, nil), mustEncode(t, attestX(later)))
			}
			if err != nil {
				t.Fatalf("attest: %v", err)
			}
			if got := rounds.Load(); got != 1 {
				t.Fatalf("%d rounds, want 1", got)
			}
			var fence int64 = -1
			for _, r := range c.fsm.nodeStorageRetirementsSnapshot() {
				if r.NodeID == "wkr-x" {
					fence = r.AttestedUnixNano
				}
			}
			if fence != del {
				t.Fatalf("the recorded fence is %d, want the delete's %d (the operator's time was %d): the stamp ran before the round", fence, del, later)
			}
		})
	}
}
