package cluster

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/hashicorp/raft"
)

// gatedTransport is an in-memory raft transport whose log-carrying
// AppendEntries can be held (they fail) while heartbeats and votes pass.
// Pipelining is off, so every AppendEntries goes through the gate.
type gatedTransport struct {
	*raft.InmemTransport
	hold atomic.Bool
	// commitCap, when set, fails every AppendEntries that would tell the
	// target an index at or past it committed.
	commitCap atomic.Uint64
	// timeoutNow holds a leadership transfer's TimeoutNow RPC while closed,
	// as a target too busy to read it does.
	timeoutNow stallGate
	// voteMu guards the two vote rules below. With deafVotes set, this
	// server's vote and pre-vote requests fail without reaching anyone, so
	// it cannot win an election. answerLostTo names one server whose next
	// vote request from here is delivered but whose answer is lost: the
	// receiver sees the new term (a leader steps down), yet the vote is
	// never counted.
	voteMu       sync.Mutex
	deafVotes    bool
	answerLostTo raft.ServerAddress
}

// voteRule reports whether a vote request to target is delivered and
// whether its answer is kept.
func (g *gatedTransport) voteRule(target raft.ServerAddress) (deliver, answer bool) {
	g.voteMu.Lock()
	defer g.voteMu.Unlock()
	if g.answerLostTo != "" && g.answerLostTo == target {
		g.answerLostTo = ""
		return true, false
	}
	return !g.deafVotes, !g.deafVotes
}

func (g *gatedTransport) RequestVote(id raft.ServerID, target raft.ServerAddress, args *raft.RequestVoteRequest, resp *raft.RequestVoteResponse) error {
	deliver, answer := g.voteRule(target)
	if !deliver {
		return errors.New("test: vote request lost")
	}
	if err := g.InmemTransport.RequestVote(id, target, args, resp); err != nil || answer {
		return err
	}
	return errors.New("test: vote answer lost")
}

func (g *gatedTransport) RequestPreVote(id raft.ServerID, target raft.ServerAddress, args *raft.RequestPreVoteRequest, resp *raft.RequestPreVoteResponse) error {
	g.voteMu.Lock()
	deaf := g.deafVotes
	g.voteMu.Unlock()
	if deaf {
		return errors.New("test: pre-vote request lost")
	}
	return g.InmemTransport.RequestPreVote(id, target, args, resp)
}

// setVotes sets the vote rules (see deafVotes and answerLostTo).
func (g *gatedTransport) setVotes(deaf bool, answerLostTo raft.ServerAddress) {
	g.voteMu.Lock()
	defer g.voteMu.Unlock()
	g.deafVotes, g.answerLostTo = deaf, answerLostTo
}

func (g *gatedTransport) TimeoutNow(id raft.ServerID, target raft.ServerAddress, args *raft.TimeoutNowRequest, resp *raft.TimeoutNowResponse) error {
	g.timeoutNow.pass()
	return g.InmemTransport.TimeoutNow(id, target, args, resp)
}

func (g *gatedTransport) AppendEntries(id raft.ServerID, target raft.ServerAddress, args *raft.AppendEntriesRequest, resp *raft.AppendEntriesResponse) error {
	if g.hold.Load() && len(args.Entries) > 0 {
		return errors.New("test: log entries held")
	}
	if c := g.commitCap.Load(); c > 0 && args.LeaderCommitIndex >= c {
		return errors.New("test: commit index held")
	}
	return g.InmemTransport.AppendEntries(id, target, args, resp)
}

func (g *gatedTransport) AppendEntriesPipeline(raft.ServerID, raft.ServerAddress) (raft.AppendPipeline, error) {
	return nil, raft.ErrPipelineReplicationNotSupported
}

type windowNode struct {
	id    string
	r     *raft.Raft
	fsm   *placementFSM
	trans *gatedTransport
	// applyGate holds raft's FSM goroutine before it applies an entry;
	// logGate holds every write to the raft log (on a leader, the leader
	// loop itself). Both are open until a test closes them.
	applyGate, logGate *stallGate
}

// newWindowCluster starts three voters on gated in-memory transports, each
// with its own FSM. The commit timeout is an hour, so a follower learns an
// entry committed only from an entry the leader sends after it, never from
// a timer (raft heartbeats carry no commit index).
func newWindowCluster(t *testing.T) []*windowNode {
	t.Helper()
	return newWindowClusterWith(t, time.Hour)
}

// newWindowClusterWith is newWindowCluster with its commit timeout. A
// short one lets followers learn a commit from the timer.
func newWindowClusterWith(t *testing.T, commitTimeout time.Duration) []*windowNode {
	t.Helper()
	ids := []string{"srv-a", "srv-b", "srv-c"}
	servers := make([]raft.Server, 0, len(ids))
	nodes := make([]*windowNode, 0, len(ids))
	for _, id := range ids {
		_, inner := raft.NewInmemTransport(raft.ServerAddress(id))
		nodes = append(nodes, &windowNode{id: id, fsm: newPlacementFSM(), trans: &gatedTransport{InmemTransport: inner},
			applyGate: &stallGate{}, logGate: &stallGate{}})
		servers = append(servers, raft.Server{ID: raft.ServerID(id), Address: raft.ServerAddress(id), Suffrage: raft.Voter})
	}
	for _, a := range nodes {
		for _, b := range nodes {
			if a != b {
				a.trans.Connect(raft.ServerAddress(b.id), b.trans.InmemTransport)
			}
		}
	}
	for _, n := range nodes {
		conf := raft.DefaultConfig()
		conf.LocalID = raft.ServerID(n.id)
		conf.HeartbeatTimeout = 150 * time.Millisecond
		conf.ElectionTimeout = 150 * time.Millisecond
		conf.LeaderLeaseTimeout = 150 * time.Millisecond
		conf.CommitTimeout = commitTimeout
		conf.LogOutput = io.Discard
		stable, snaps := raft.NewInmemStore(), raft.NewInmemSnapshotStore()
		logs := stallLogStore{InmemStore: stable, gate: n.logGate}
		if err := raft.BootstrapCluster(conf, logs, stable, snaps, n.trans, raft.Configuration{Servers: servers}); err != nil {
			t.Fatal(err)
		}
		r, err := raft.NewRaft(conf, stallFSM{placementFSM: n.fsm, gate: n.applyGate}, logs, stable, snaps, n.trans)
		if err != nil {
			t.Fatal(err)
		}
		n.r = r
		t.Cleanup(func() { _ = r.Shutdown().Error() })
		// Runs first: a node held at a gate could not shut down.
		t.Cleanup(func() { n.applyGate.open(); n.logGate.open(); n.trans.timeoutNow.open() })
	}
	return nodes
}

// stallGate holds callers while it is closed. entered gets a signal when a
// caller is held, so a test knows the stall has begun.
type stallGate struct {
	mu      sync.Mutex
	held    chan struct{}
	entered chan struct{}
}

// close holds every later caller until open.
func (g *stallGate) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.held == nil {
		g.held, g.entered = make(chan struct{}), make(chan struct{}, 1)
	}
}

func (g *stallGate) open() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.held != nil {
		close(g.held)
		g.held = nil
	}
}

// waitEntered blocks until a caller is held at the closed gate.
func (g *stallGate) waitEntered(t *testing.T) {
	t.Helper()
	g.mu.Lock()
	entered := g.entered
	g.mu.Unlock()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("nothing reached the closed gate")
	}
}

func (g *stallGate) pass() {
	g.mu.Lock()
	held, entered := g.held, g.entered
	g.mu.Unlock()
	if held == nil {
		return
	}
	select {
	case entered <- struct{}{}:
	default:
	}
	<-held
}

// stallFSM is a node's FSM behind its apply gate: a closed gate stalls
// raft's FSM goroutine while reads of the copy go on.
type stallFSM struct {
	*placementFSM
	gate *stallGate
}

func (f stallFSM) Apply(l *raft.Log) any {
	f.gate.pass()
	return f.placementFSM.Apply(l)
}

// stallLogStore is a node's raft log behind its log gate. A leader writes
// its own entries from its leader loop, so a closed gate stops that loop:
// no lease check, no VerifyLeader, while State() still says Leader. That
// is a leader in a process pause.
type stallLogStore struct {
	*raft.InmemStore
	gate *stallGate
}

func (s stallLogStore) StoreLog(l *raft.Log) error {
	s.gate.pass()
	return s.InmemStore.StoreLog(l)
}

func (s stallLogStore) StoreLogs(logs []*raft.Log) error {
	s.gate.pass()
	return s.InmemStore.StoreLogs(logs)
}

func waitWindow(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func windowLeader(nodes []*windowNode) *windowNode {
	for _, n := range nodes {
		if n.r.State() == raft.Leader {
			return n
		}
	}
	return nil
}

func applyOnWindowNode(t *testing.T, n *windowNode, cmd command) uint64 {
	t.Helper()
	raw, err := encodeCommand(cmd)
	if err != nil {
		t.Fatal(err)
	}
	f := n.r.Apply(raw, 2*time.Second)
	if err := f.Error(); err != nil {
		t.Fatalf("raft apply: %v", err)
	}
	if err, ok := f.Response().(error); ok && err != nil {
		t.Fatalf("fsm apply: %v", err)
	}
	return f.Index()
}

// leaderWindow is a new leader in the window: it leads, and its copy has
// not applied the failover move the old leader committed (moveIndex),
// because its own first entry cannot commit while the followers hold
// log-carrying appends.
type leaderWindow struct {
	leader, other *windowNode
	moveIndex     uint64
}

// openLeaderWindow places sb-window on node-x, has the old leader commit
// and apply the failover's move to node-n without any follower hearing it
// committed, holds the followers' log-carrying appends, and cuts the old
// leader off until a follower wins.
func openLeaderWindow(t *testing.T) leaderWindow {
	t.Helper()
	const id, inc = "sb-window", "inc-sb-window"
	nodes := newWindowCluster(t)
	waitWindow(t, "a first leader", func() bool { return windowLeader(nodes) != nil })
	old := windowLeader(nodes)

	applyOnWindowNode(t, old, command{Op: opPlace, SandboxID: id, OwnerNodeID: "node-x", OwnerAPIURL: "http://node-x",
		IncarnationID: inc, Spec: &models.CreateSandboxRequest{Image: "alpine"}})
	// The next entry tells the followers the placement committed.
	applyOnWindowNode(t, old, command{Op: opPlace, SandboxID: "sb-pad", OwnerNodeID: "node-x", OwnerAPIURL: "http://node-x",
		IncarnationID: "inc-pad", Spec: &models.CreateSandboxRequest{Image: "alpine"}})
	for _, n := range nodes {
		waitWindow(t, n.id+" to apply the placement", func() bool { _, ok := n.fsm.get(id); return ok })
	}

	// The failover's move. The old leader commits and applies it, and no
	// follower hears that it committed.
	old.trans.commitCap.Store(old.r.LastIndex() + 1)
	moveIndex := applyOnWindowNode(t, old, command{Op: opReassign, SandboxID: id, OwnerNodeID: "node-n", OwnerAPIURL: "http://node-n",
		ExpectedIncarnationID: inc, ReassignCause: reassignCauseFailover})
	if p, _ := old.fsm.get(id); p.OwnerNodeID != "node-n" {
		t.Fatalf("the old leader did not apply the move: %+v", p)
	}
	var followers []*windowNode
	for _, n := range nodes {
		if n != old {
			followers = append(followers, n)
		}
	}
	// The new leader's first entry cannot reach the other follower, so it
	// cannot commit; heartbeats and votes still pass. Then the old leader
	// goes away.
	for _, n := range followers {
		n.trans.hold.Store(true)
	}
	old.trans.DisconnectAll()
	for _, n := range followers {
		n.trans.Disconnect(raft.ServerAddress(old.id))
	}
	var leader *windowNode
	waitWindow(t, "a new leader", func() bool {
		for _, n := range followers {
			if n.r.State() == raft.Leader {
				leader = n
				return true
			}
		}
		return false
	})
	if p, _ := leader.fsm.get(id); p.OwnerNodeID != "node-x" || leader.r.AppliedIndex() >= moveIndex {
		t.Fatalf("the window did not open: the new leader applied %d of %d, owner %q", leader.r.AppliedIndex(), moveIndex, p.OwnerNodeID)
	}
	w := leaderWindow{leader: leader, moveIndex: moveIndex}
	for _, n := range followers {
		if n != leader {
			w.other = n
		}
	}
	return w
}

// The dead-owner failover moves sb-window from node-x to node-n; the
// leader commits the move, and node-n can act on it. The leader then goes
// away before the followers learn the move committed, and the one that
// wins can commit it only with an entry of its own. Until then its copy
// names node-x, the owner from before the failover, with the same
// incarnation: the answer on which node-n's lifecycle reconciler destroys
// its own running copy (reconcileStaleOwnership). Every leader read on that
// leader waits for its term's barrier instead, and answers once the copy
// is current. So does a rollout apply, whose checks read the same copy.
func TestNewLeaderRefusesLeaderReadsUntilItsTermBarrier(t *testing.T) {
	const id = "sb-window"
	w := openLeaderWindow(t)
	leader := w.leader
	followers := []*windowNode{w.leader, w.other}

	c := &Cluster{nodeID: leader.id, fsm: leader.fsm, raft: &raftNode{raft: leader.r}, gossip: &gossipNode{memberIndex: newGossipMemberIndex()}}
	if !c.PlacementViewCaughtUp() {
		t.Fatal("the new leader reports not caught up; that gate alone would have refused")
	}
	for _, read := range []struct {
		name string
		read func(context.Context) error
		want error
	}{
		{"authoritative placements", func(ctx context.Context) error {
			_, err := c.AuthoritativePlacementsByIDs(ctx, []string{id})
			return err
		}, ErrLeaderReadNotReady},
		{"owner", func(ctx context.Context) error { _, _, err := c.LeaderOwnerOf(ctx, id); return err }, ErrLeaderReadNotReady},
		{"owner by name", func(ctx context.Context) error {
			_, _, err := c.LeaderOwnerOfName(ctx, "acct-a", "box")
			return err
		}, ErrLeaderReadNotReady},
		{"node", func(ctx context.Context) error { _, err := c.LeaderNodeDetail(ctx, "node-n", 0); return err }, ErrLeaderReadNotReady},
		{"node it does not know", func(ctx context.Context) error { _, err := c.NodeDetail(ctx, "node-n", 0); return err }, ErrNodeLeaderUnasked},
		{"enrollment", func(ctx context.Context) error { _, err := c.LeaderEnrollmentNode(ctx, "node-n"); return err }, ErrLeaderReadNotReady},
		// A rollout apply checks the copy's rollout, active version and
		// operator record (#2074).
		{"rollout apply", func(ctx context.Context) error { _, _, err := c.ApplyRollout(ctx, "pat:op", goodApply()); return err }, ErrLeaderReadNotReady},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		err := read.read(ctx)
		cancel()
		if !errors.Is(err, read.want) {
			t.Errorf("%s in the window: %v, want %v", read.name, err, read.want)
		}
	}
	if got := c.leaderReadTerm.Load(); got != 0 {
		t.Fatalf("a refused term was latched: %d", got)
	}

	// Once the hold lifts, the new leader's first entry commits and the
	// move with it. (The hour-long commit timeout never retries the held
	// entries; a new one does.)
	for _, n := range followers {
		n.trans.hold.Store(false)
	}
	if err := leader.r.Barrier(5 * time.Second).Error(); err != nil {
		t.Fatalf("barrier after the hold: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got, err := c.AuthoritativePlacementsByIDs(ctx, []string{id})
	if err != nil || got[id].OwnerNodeID != "node-n" {
		t.Fatalf("after the barrier: %+v, %v; want owner node-n", got[id], err)
	}
	if _, owner, err := c.LeaderOwnerOf(ctx, id); err != nil || owner.NodeID != "node-n" {
		t.Fatalf("owner after the barrier: %+v, %v", owner, err)
	}
	if got, want := c.leaderReadTerm.Load(), leader.r.CurrentTerm(); got != want {
		t.Fatalf("latched term %d, want the leader's %d", got, want)
	}
}

// A new leader whose term's first barrier ends without committing, because
// it loses the lead or shuts down: raft fails the barrier as a lost lead,
// and the read is refused at once as ErrNotLeader, not left to its
// deadline. Nothing is latched, so a later term runs a barrier of its own.
func TestNewLeaderWhoseBarrierFailsRefuses(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(w leaderWindow)
		want error
	}{
		{name: "it loses the lead", end: func(w leaderWindow) {
			w.leader.trans.Disconnect(raft.ServerAddress(w.other.id))
			w.other.trans.Disconnect(raft.ServerAddress(w.leader.id))
		}, want: ErrNotLeader},
		{name: "it shuts down", end: func(w leaderWindow) { _ = w.leader.r.Shutdown() }, want: ErrNotLeader},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := openLeaderWindow(t)
			c := &Cluster{nodeID: w.leader.id, fsm: w.leader.fsm, raft: &raftNode{raft: w.leader.r}}
			last := w.leader.r.LastIndex()
			done := make(chan error, 1)
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_, err := c.AuthoritativePlacementsByIDs(ctx, []string{"sb-window"})
				done <- err
			}()
			// End the term only once the barrier is in the log: past the
			// leader check, waiting to commit.
			waitWindow(t, "the barrier to wait in the log", func() bool { return w.leader.r.LastIndex() > last })
			tc.end(w)

			select {
			case err := <-done:
				if !errors.Is(err, ErrLeaderReadNotReady) || !errors.Is(err, tc.want) || errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("err = %v, want %v, not a deadline", err, tc.want)
				}
			case <-time.After(15 * time.Second):
				t.Fatal("the read did not return after the barrier failed")
			}
			if got := c.leaderReadTerm.Load(); got != 0 {
				t.Fatalf("a refused term was latched: %d", got)
			}
		})
	}
}

// hookLeader is a server with no raft that leads by its hooks: leading and
// term are what leaderTerm reports, and its barrier counts its runs and
// answers barrierErr. The barrier runs on the barrier goroutine and the
// reader waits for it, so the hooks' writes are seen.
type hookLeader struct {
	*Cluster
	mu         sync.Mutex
	leading    bool
	term       uint64
	barriers   atomic.Int32
	barrierErr error
	// during runs inside the barrier: a term change or a lost lead.
	during func(h *hookLeader)
}

func newHookLeader(term uint64) *hookLeader {
	h := &hookLeader{Cluster: &Cluster{nodeID: "srv-1", fsm: newPlacementFSM(), gossip: &gossipNode{memberIndex: newGossipMemberIndex()}}, leading: true, term: term}
	h.leaderTermHook = func() (bool, uint64) {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.leading, h.term
	}
	h.barrierHook = func(time.Duration) error {
		h.barriers.Add(1)
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.during != nil {
			h.during(h)
		}
		return h.barrierErr
	}
	return h
}

// One barrier per leader term: the first leader read of a term runs it and
// latches the term once it returns; a failed barrier, or one the term or
// the lead moved under, latches nothing and refuses the read.
func TestLeaderReadReadyRunsOneBarrierPerTerm(t *testing.T) {
	quorumLost := errors.New("quorum lost")
	for _, tc := range []struct {
		name         string
		latched      uint64
		leading      bool
		barrierErr   error
		during       func(h *hookLeader)
		want         error // nil, ErrNotLeader or ErrLeaderReadNotReady
		wantBarriers int32
		wantLatch    uint64
	}{
		{name: "the first read of a term runs the barrier", leading: true, wantBarriers: 1, wantLatch: 7},
		{name: "a latched term needs no barrier", latched: 7, leading: true, wantLatch: 7},
		{name: "a new term runs a new barrier", latched: 6, leading: true, wantBarriers: 1, wantLatch: 7},
		{name: "a failed barrier refuses and latches nothing", leading: true, barrierErr: quorumLost, want: ErrLeaderReadNotReady, wantBarriers: 1},
		{name: "a barrier that lost the lead refuses", leading: true, barrierErr: ErrNotLeader, want: ErrNotLeader, wantBarriers: 1},
		{name: "a term that moved during the barrier refuses", leading: true, during: func(h *hookLeader) { h.term = 8 }, want: ErrLeaderReadNotReady, wantBarriers: 1},
		{name: "a lead lost during the barrier refuses", leading: true, during: func(h *hookLeader) { h.leading = false }, want: ErrNotLeader, wantBarriers: 1},
		{name: "a follower runs no barrier", leading: false, want: ErrNotLeader},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHookLeader(7)
			h.leading, h.barrierErr, h.during = tc.leading, tc.barrierErr, tc.during
			h.leaderReadTerm.Store(tc.latched)
			err := h.LeaderReadReady(context.Background())
			switch {
			case tc.want == nil && err != nil,
				tc.want != nil && !errors.Is(err, tc.want),
				tc.want == ErrNotLeader && tc.barrierErr == nil && errors.Is(err, ErrLeaderReadNotReady):
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if got := h.barriers.Load(); got != tc.wantBarriers {
				t.Fatalf("%d barriers, want %d", got, tc.wantBarriers)
			}
			if got := h.leaderReadTerm.Load(); got != tc.wantLatch {
				t.Fatalf("latched %d, want %d", got, tc.wantLatch)
			}
		})
	}
}

// A barrier that outlives the read's deadline refuses it, and the next
// read of the term runs one again.
func TestLeaderReadReadyRefusesPastItsDeadline(t *testing.T) {
	h := newHookLeader(3)
	release := make(chan struct{})
	h.barrierHook = func(time.Duration) error {
		h.barriers.Add(1)
		<-release
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := h.LeaderReadReady(ctx); !errors.Is(err, ErrLeaderReadNotReady) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want ErrLeaderReadNotReady past the deadline", err)
	}
	if h.leaderReadTerm.Load() != 0 {
		t.Fatal("a refused read latched its term")
	}
	close(release)
	if err := h.LeaderReadReady(context.Background()); err != nil {
		t.Fatalf("after the barrier returned: %v", err)
	}
	if h.leaderReadTerm.Load() != 3 {
		t.Fatalf("latched %d, want 3", h.leaderReadTerm.Load())
	}
}

// The first reads of a term share barriers: many arriving together wait
// for one or two, not one each, and none of them answers before one has
// returned.
func TestLeaderReadsArrivingTogetherShareTheTermBarrier(t *testing.T) {
	h := newHookLeader(5)
	h.barrierHook = func(time.Duration) error {
		h.barriers.Add(1)
		time.Sleep(20 * time.Millisecond)
		return nil
	}
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for range 32 {
		wg.Go(func() { errs <- h.LeaderReadReady(context.Background()) })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("a read: %v", err)
		}
	}
	if got := h.barriers.Load(); got < 1 || got > 2 {
		t.Fatalf("%d barriers for 32 reads, want 1 or 2", got)
	}
	if h.leaderReadTerm.Load() != 5 {
		t.Fatalf("latched %d, want 5", h.leaderReadTerm.Load())
	}
}

// A server with no raft holds the whole truth, and a client with no gate
// (Noop, a test stub) has no log to trail: both are always ready.
func TestLeaderReadReadyWithNoRaftOrNoGate(t *testing.T) {
	ctx := context.Background()
	var nilCluster *Cluster
	for name, c := range map[string]Client{
		"nil cluster": nilCluster,
		"no raft":     &Cluster{nodeID: "single", fsm: newPlacementFSM()},
		"noop":        NewNoop("single", "http://single", ""),
	} {
		if err := LeaderReadReady(ctx, c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	h := newHookLeader(2)
	h.barrierErr = errors.New("quorum lost")
	if err := LeaderReadReady(ctx, h.Cluster); !errors.Is(err, ErrLeaderReadNotReady) {
		t.Fatalf("a gated cluster: %v, want its own refusal", err)
	}
	if !IsLeaderUnavailable(ErrLeaderReadNotReady) {
		t.Fatal("an unready leader must read as an unavailable leader: a 503 to ask again")
	}
}
