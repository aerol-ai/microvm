package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/testport"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/hashicorp/raft"
)

// TestClusterSingleNodeBootstrap is the smallest possible end-to-end test of
// the real raft + memberlist stack: bootstrap a one-node cluster on real
// ports, become leader, commit a placement, read it back. If this fails the
// other cluster tests aren't worth running.
func TestClusterSingleNodeBootstrap(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires opening real raft/memberlist sockets")
	}
	c, cleanup := newTestCluster(t, "n1", true, nil)
	defer cleanup()

	waitForLeader(t, c, 10*time.Second)
	if got := c.Leader(); got != "n1" {
		t.Fatalf("leader = %q, want n1", got)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.RecordPlacement(ctx, "sb-1", nil, PlacementSecrets{}); err != nil {
		t.Fatalf("RecordPlacement: %v", err)
	}
	owner, err := c.OwnerOf("sb-1")
	if err != nil {
		t.Fatalf("OwnerOf: %v", err)
	}
	if !owner.IsSelf || owner.NodeID != "n1" {
		t.Fatalf("owner = %+v, want IsSelf=true NodeID=n1", owner)
	}
	if err := c.DeletePlacement(ctx, "sb-1"); err != nil {
		t.Fatalf("DeletePlacement: %v", err)
	}
	if _, err := c.OwnerOf("sb-1"); err == nil {
		t.Fatal("expected ErrUnknownSandbox after delete")
	}

	members := c.Members()
	if len(members) != 1 || members[0].NodeID != "n1" {
		t.Fatalf("members = %+v, want exactly self", members)
	}
}

// TestClusterTwoNodeReplication validates the Phase 2 auto-voter promotion:
// a follower joins via memberlist alone, the leader auto-promotes it to a
// raft voter, and an FSM commit on the leader replicates to the follower.
// No manual AddVoter required.
func TestClusterTwoNodeReplication(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires opening real raft/memberlist sockets")
	}

	leader, cleanupLeader := newTestCluster(t, "leader", true, nil)
	defer cleanupLeader()
	waitForLeader(t, leader, 10*time.Second)

	// Follower joins the gossip ring via the leader's gossip address.
	follower, cleanupFollower := newTestCluster(t, "follower", false, []string{leader.gossip.selfGossipAddr})
	defer cleanupFollower()

	// Wait for the leader to auto-promote the follower as a raft voter. This
	// happens either via the NotifyJoin event (fast path) or the periodic
	// reconcile loop (slow path) once the follower's gossiped RaftAddr arrives.
	waitForVoter(t, leader, "follower", 10*time.Second)
	// waitForVoter reads the leader's latest Raft configuration, which
	// takes the follower in as a voter the moment the leader appends that
	// entry, before the follower has answered once. From then on the leader
	// needs the follower for its quorum: it steps down if it has not heard
	// from it within LeaderLeaseTimeout, and a follower that hears no
	// heartbeat for a HeartbeatTimeout starts an election. Both are 250 ms in
	// this package's tests (TestMain). On a slow runner a write right after
	// waitForVoter failed with ErrNotLeader. recordPlacementAfterVoterJoins
	// first waits until the follower knows a leader and has caught up
	// through that leader's read index (which needs both voters), then
	// writes, and retries while no leader can take the write.
	recordPlacementAfterVoterJoins(t, follower, leader, "sb-replicate", nil)

	// Poll the follower's FSM until it sees the placement (or times out).
	deadline := time.Now().Add(10 * time.Second)
	var got OwnerInfo
	for time.Now().Before(deadline) {
		o, err := follower.OwnerOf("sb-replicate")
		if err == nil {
			got = o
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if got.NodeID != "leader" {
		t.Fatalf("follower OwnerOf returned %+v after timeout, want NodeID=leader", got)
	}
	if got.IsSelf {
		t.Fatal("follower should not see itself as owner of leader-placed sandbox")
	}
}

// TestFollowerWriteForwardsToLeader pins down the issue-1 fix: a
// RecordPlacement issued on a follower must transparently forward to the
// leader's /v1/cluster/internal/apply endpoint and succeed, instead of
// returning ErrNotLeader. Without leader-forwarding every owner-side mutating
// API on a non-leader node would 503 — the entire cluster would degrade to a
// one-node cluster whenever the leader didn't happen to win placement.
func TestFollowerWriteForwardsToLeader(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires opening real raft/memberlist sockets")
	}

	// Pre-bind the leader's API port so we can both advertise it via gossip and
	// start an httptest server on it. Without this, the gossip delegate would
	// publish the placeholder URL from newTestCluster, which the follower would
	// then try to POST to.
	apiListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("api listen: %v", err)
	}
	leaderAPIURL := "http://" + apiListener.Addr().String()

	leader, cleanupLeader := newTestClusterWithAPI(t, "leader-fw", true, nil, leaderAPIURL)
	defer cleanupLeader()
	waitForLeader(t, leader, 10*time.Second)

	// Wire the internal apply route onto our pre-bound listener.
	srv := startInternalApplyServer(t, leader, apiListener)
	defer srv.Close()

	follower, cleanupFollower := newTestCluster(t, "follower-fw", false, []string{leader.gossip.selfGossipAddr})
	defer cleanupFollower()
	waitForSteadyVoter(t, leader, follower, 10*time.Second)

	// Give gossip a beat to propagate the leader's metadata to the follower so
	// LeaderAPIURL resolves to a non-empty URL.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if strings.HasPrefix(follower.LeaderAPIURL(), "http://") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if got := follower.LeaderAPIURL(); !strings.HasPrefix(got, "http://") {
		t.Fatalf("follower never resolved leader API URL (got %q)", got)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// With the fix: forwarded to the leader and applied. Without the fix:
	// returns ErrNotLeader from applyCommand on the follower.
	if err := follower.RecordPlacement(ctx, "sb-forwarded", nil, PlacementSecrets{}); err != nil {
		t.Fatalf("follower RecordPlacement: %v", err)
	}

	owner, err := leader.OwnerOf("sb-forwarded")
	if err != nil {
		t.Fatalf("leader OwnerOf after follower-forwarded write: %v", err)
	}
	if owner.NodeID != "follower-fw" {
		t.Fatalf("owner node = %q, want follower-fw", owner.NodeID)
	}
}

// whileLeaderUnavailable runs write until it returns anything other than
// "no leader can take this" (IsLeaderUnavailable) or
// whileLeaderUnavailableWait passes, and returns its last error. That error
// is a retryable signal in production (the caller refreshes the leader and
// retries). In a test it comes from a leader that stepped down between two
// steps: a two-node leader does once it has not heard from its one other
// voter for 250 ms (TestMain), and leftover clusters gossiping on 127.0.0.1
// can perturb leadership too. A write passed here must be safe to run
// again, even after a try that landed: ErrNotLeader can come after the
// commit (forwardApplyEventually says how). When it took more than one try,
// the test log says how many, so a run that only passed on a retry shows it.
func whileLeaderUnavailable(t *testing.T, write func() error) error {
	t.Helper()
	start := time.Now()
	tries, err := retryWhileLeaderUnavailable(write, whileLeaderUnavailableWait, 100*time.Millisecond)
	if tries > 1 {
		t.Logf("whileLeaderUnavailable: %d tries in %s (last error: %v)", tries, time.Since(start).Round(time.Millisecond), err)
	}
	return err
}

// whileLeaderUnavailableWait bounds whileLeaderUnavailable's retries: on a
// starved runner a two-node pair can take several elections to settle.
const whileLeaderUnavailableWait = 20 * time.Second

// retryWhileLeaderUnavailable is whileLeaderUnavailable's loop: write is run
// until it returns nil or an error other than IsLeaderUnavailable, or wait
// passes, with gap between tries. It returns how many tries it made.
func retryWhileLeaderUnavailable(write func() error, wait, gap time.Duration) (tries int, err error) {
	deadline := time.Now().Add(wait)
	for {
		tries++
		err = write()
		if err == nil || !IsLeaderUnavailable(err) || !time.Now().Before(deadline) {
			return tries, err
		}
		time.Sleep(gap)
	}
}

// removeMemberEventually force-removes a member with remove under
// whileLeaderUnavailable, each try with its own context, so no try is cut
// short by a deadline shorter than the retries. ErrUnknownMember on a later
// try means an earlier try's remove committed but its answer was lost in a
// leader change: the member is gone, which is what was asked. On the first
// try it is a real error.
func removeMemberEventually(t *testing.T, remove func(ctx context.Context) error) error {
	t.Helper()
	tries := 0
	return whileLeaderUnavailable(t, func() error {
		tries++
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := remove(ctx)
		if tries > 1 && errors.Is(err, ErrUnknownMember) {
			return nil
		}
		return err
	})
}

// forwardApplyEventually forwards an encoded command to the current leader,
// retrying while no leader can take it (whileLeaderUnavailable). This
// mirrors the real caller's retry semantics. ErrNotLeader does not say the
// entry failed: the leader may have committed it and then stepped down, or
// its answer was lost. So payload must be safe to apply twice. An opPlace
// expects the incarnation it places; one that expects none is refused once
// its first try landed (#2601).
func forwardApplyEventually(t *testing.T, c *Cluster, payload []byte) {
	t.Helper()
	if err := whileLeaderUnavailable(t, func() error {
		return c.forwardApplyToLeader(context.Background(), payload)
	}); err != nil {
		t.Fatalf("forwardApplyToLeader: %v", err)
	}
}

// writeAfterVoterJoins is a two-node test's first write after waitForVoter:
// it waits until the follower knows a leader and has caught up
// (waitForLeader), then runs write under whileLeaderUnavailable.
// waitForVoter alone returns before the follower has answered once, and the
// leader can still lose its two-voter quorum then
// (TestClusterTwoNodeReplication says how).
func writeAfterVoterJoins(t *testing.T, follower *Cluster, write func() error) error {
	t.Helper()
	waitForLeader(t, follower, writeAfterVoterJoinsWait)
	return whileLeaderUnavailable(t, write)
}

// writeAfterVoterJoinsWait bounds the wait for a just-joined pair to work.
// 10 s ran out in a -race container at --cpus=2 on a loaded host (the pair
// lost its leader again and again before the follower caught up); the wait
// returns as soon as it holds, so a healthy run pays nothing for it.
const writeAfterVoterJoinsWait = 30 * time.Second

// waitForSteadyVoter is waitForVoter for a test whose next step, right after
// the join, needs leader to lead and joined to follow it: a write on leader, a
// forward from joined, or a check that joined does not lead. It waits until
// joined has stored the entry that made it a voter and names leader, and
// leader has heard from it (VerifyLeader needs both voters). If joined won
// the election that followed a step-down, it hands the lead back.
//
// Just after the join the pair is fragile. Raft starts counting the new
// voter's contact at the join (hashicorp/raft replication.go sets its
// lastContact then), and checkLeaderLease steps the leader down when no
// quorum, here both voters, answered within the lease (250 ms in this
// package, TestMain). On a loaded runner the new voter's first answer can
// take longer, so a write right after waitForVoter answered "not raft
// leader" (raft_peer_test.go:374, main run 52792921913). Either node may
// then win the election. Unlike writeAfterVoterJoins, which retries a
// write on whichever node leads, this keeps the roles the test named.
func waitForSteadyVoter(t *testing.T, leader, joined *Cluster, max time.Duration) {
	t.Helper()
	waitForVoter(t, leader, joined.nodeID, max)
	var index uint64
	var addr raft.ServerAddress
	if f := leader.raft.raft.GetConfiguration(); f.Error() == nil {
		index = f.Index()
		for _, srv := range f.Configuration().Servers {
			if string(srv.ID) == leader.nodeID {
				addr = srv.Address
			}
		}
	}
	transfers := 0
	for deadline := time.Now().Add(max); ; time.Sleep(20 * time.Millisecond) {
		if leader.raft.raft.State() == raft.Leader && joined.Leader() == leader.nodeID && joined.raft.raft.LastIndex() >= index &&
			leader.raft.raft.VerifyLeader().Error() == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s and %s never settled as leader and follower within %s: %s is %s, %s names %q and holds index %d of %d, %d transfers back tried",
				leader.nodeID, joined.nodeID, max, leader.nodeID, leader.raft.raft.State(), joined.nodeID, joined.Leader(), joined.raft.raft.LastIndex(), index, transfers)
		}
		if joined.raft.raft.State() == raft.Leader && addr != "" {
			// joined won the election that followed a step-down. Hand the
			// lead back; a transfer that is refused or times out is tried
			// again until the deadline.
			transfers++
			_ = joined.raft.raft.LeadershipTransferToServer(raft.ServerID(leader.nodeID), addr).Error()
		}
	}
}

// recordPlacementAfterVoterJoins is writeAfterVoterJoins for a placement
// that c records for itself. The incarnation is minted once and sent on
// every try: without one, RecordPlacement mints a new incarnation per call
// when its own FSM does not hold the row yet, so a retry after a lost answer
// (the entry committed, then the leader stepped down before it replied)
// would be refused with ErrIncarnationConflict.
func recordPlacementAfterVoterJoins(t *testing.T, follower, c *Cluster, sandboxID string, spec *models.CreateSandboxRequest) {
	t.Helper()
	incarnationID, err := MintIncarnationID()
	if err != nil {
		t.Fatalf("MintIncarnationID: %v", err)
	}
	if err := writeAfterVoterJoins(t, follower, func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return c.RecordPlacement(ctx, sandboxID, spec, PlacementSecrets{IncarnationID: incarnationID})
	}); err != nil {
		t.Fatalf("%s RecordPlacement(%s): %v", c.SelfNodeID(), sandboxID, err)
	}
}

// startInternalApplyServer mounts a minimal /v1/cluster/internal/apply route
// onto the supplied listener and returns the running server. We can't import
// pkg/api/v1 here without an import cycle, so the route contract is inlined.
func startInternalApplyServer(t *testing.T, c *Cluster, ln net.Listener) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/cluster/internal/apply", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := c.ApplyEncoded(r.Context(), body); err != nil {
			if err == ErrNotLeader {
				http.Error(w, "not leader", http.StatusServiceUnavailable)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	srv := &httptest.Server{
		Listener: ln,
		Config:   &http.Server{Handler: mux},
	}
	srv.Start()
	return srv
}

// --- helpers below ---

// testClusterMu serializes real raft/memberlist harness teardown. Memberlist
// shutdown is asynchronous enough that overlapping create/close operations
// can otherwise report "use of closed network connection" in tests.
var testClusterMu sync.Mutex

// newTestCluster builds a real *Cluster on dynamic ports under t.TempDir().
// bootstrap=true bootstraps a single-voter raft; peers (if non-nil) are gossip
// addresses to join. Returns a cleanup that closes the cluster — defer it.
func newTestCluster(t *testing.T, nodeID string, bootstrap bool, gossipPeers []string) (*Cluster, func()) {
	t.Helper()
	apiURL := fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t))
	return newTestClusterWithAPI(t, nodeID, bootstrap, gossipPeers, apiURL)
}

// newTestClusterWithAPI is newTestCluster with a caller-supplied API URL — used
// when the test needs to advertise a URL it has already pre-bound a listener
// on (so the gossip-published URL matches an HTTP server the test will start).
//
// Construction and Close are serialized via testClusterMu so concurrent
// harnesses do not overlap memberlist teardown. Multiple clusters may still
// run concurrently after New returns (two-node tests).
func newTestClusterWithAPI(t *testing.T, nodeID string, bootstrap bool, gossipPeers []string, apiURL string) (*Cluster, func()) {
	t.Helper()
	return newTestClusterFromConfig(t, testClusterConfig(t, nodeID, bootstrap, gossipPeers, apiURL, t.TempDir()))
}

// testClusterConfig is the config every harness cluster starts from: all
// listeners on loopback with OS-chosen ports, Raft state under dir/raft.
// Callers that must come back as the same Raft server after a restart (the
// fault harness) pin the ports and reuse dir.
func testClusterConfig(t *testing.T, nodeID string, bootstrap bool, gossipPeers []string, apiURL, dir string) config.Config {
	t.Helper()
	return config.Config{
		EnableCluster:                 true,
		NodeID:                        nodeID,
		RaftBindAddr:                  "127.0.0.1:0",
		RaftAdvertiseAddr:             "127.0.0.1:0",
		RaftDataDir:                   filepath.Join(dir, "raft"),
		GossipBindAddr:                "127.0.0.1:0",
		GossipAdvertiseAddr:           "127.0.0.1:0",
		BootstrapPeers:                gossipPeers,
		ClusterBootstrap:              bootstrap,
		SelfAPIAdvertiseURL:           apiURL,
		ClusterRaftCommitTimeout:      2 * time.Second,
		ClusterCapacityGossipInterval: time.Second,
		ClusterTLSDir:                 writeTestClusterTLSDir(t, nodeID),
		ClusterInternalListenAddr:     "127.0.0.1:0",
	}
}

// newTestClusterFromConfig starts a real *Cluster from cfg and returns it
// with a cleanup that closes it.
func newTestClusterFromConfig(t *testing.T, cfg config.Config, opts ...Option) (*Cluster, func()) {
	t.Helper()
	return newTestClusterWithLogger(t, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), opts...)
}

// newTestClusterWithLogger is newTestClusterFromConfig with the cluster's
// logger, which Raft's log goes to as well.
func newTestClusterWithLogger(t *testing.T, cfg config.Config, logger *slog.Logger, opts ...Option) (*Cluster, func()) {
	t.Helper()
	skipRealRaftUnderSkew(t)
	nodeID := cfg.NodeID
	testClusterMu.Lock()
	c, err := New(cfg, logger, nil, opts...)
	testClusterMu.Unlock()
	if err != nil {
		t.Fatalf("cluster.New(%s): %v", nodeID, err)
	}
	guardClusterConfig(t, &c.cfg)
	return c, func() {
		testClusterMu.Lock()
		defer testClusterMu.Unlock()
		if err := c.Close(); err != nil {
			t.Logf("cluster.Close(%s): %v", nodeID, err)
		}
		// Brief settle so memberlist UDP sockets release before the next
		// serialized harness binds the same loopback range.
		time.Sleep(50 * time.Millisecond)
	}
}

// pickFreeTCPPort returns an unused loopback port for the caller to bind
// later. It comes from below the ephemeral range (testport.Reserve), so no
// ":0" listener or outgoing connection takes it in between.
func pickFreeTCPPort(t *testing.T) int {
	t.Helper()
	return testport.Reserve(t, false)
}

// waitForLeader blocks until the cluster reports a leader and its placement
// view has caught up with that leader (catch_up.go), or fails the test. Tests
// read the FSM right after this returns; before catch-up a page is
// deliberately non-authoritative and the owner watcher deliberately idle.
func waitForLeader(t *testing.T, c *Cluster, max time.Duration) {
	t.Helper()
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		if c.Leader() != "" && c.PlacementViewCaughtUp() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("cluster %q never elected a leader and caught up within %s (leader %q, caught up %v)",
		c.SelfNodeID(), max, c.Leader(), c.PlacementViewCaughtUp())
}

// waitForFollowerToReachLeader blocks until follower can forward a write to
// leaderID: its Raft has heard from that leader, and gossip has brought it
// the leader's internal URL. waitForVoter only proves the leader's side; a
// follower promoted a moment ago may not have had a heartbeat yet, and then
// a forward fails with ErrNotLeader on a slow runner.
func waitForFollowerToReachLeader(t *testing.T, follower *Cluster, leaderID string, max time.Duration) {
	t.Helper()
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		if follower.Leader() == leaderID && follower.gossip.peerInternalURL(leaderID) != "" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("follower %q never learned leader %q and its internal URL within %s (knows %q)", follower.SelfNodeID(), leaderID, max, follower.Leader())
}

// waitForVoter blocks until nodeID appears in the leader's raft configuration
// as a voter (i.e. the auto-voter promotion has fired), or fails the test.
func waitForVoter(t *testing.T, leader *Cluster, nodeID string, max time.Duration) {
	t.Helper()
	waitForServerSuffrage(t, leader, nodeID, raft.Voter, max)
}

func waitForServerSuffrage(t *testing.T, leader *Cluster, nodeID string, suffrage raft.ServerSuffrage, max time.Duration) {
	t.Helper()
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		cfg := leader.raft.raft.GetConfiguration()
		if cfg.Error() == nil {
			for _, srv := range cfg.Configuration().Servers {
				if string(srv.ID) == nodeID && srv.Suffrage == suffrage {
					return
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("server %q never appeared in leader config with suffrage %v within %s", nodeID, suffrage, max)
}
