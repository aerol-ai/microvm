package cluster

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// TestDeadOwnerTrackerMarkAndClear verifies the tiny piece of state the
// reconciler relies on: marks are sticky (re-marking returns the original
// timestamp) and clear removes them.
func TestDeadOwnerTrackerMarkAndClear(t *testing.T) {
	tr := newDeadOwnerTracker()
	t0 := time.Now()
	got := tr.markDead("a", t0)
	if !got.Equal(t0) {
		t.Fatalf("first markDead returned %v, want %v", got, t0)
	}
	t1 := t0.Add(2 * time.Second)
	got = tr.markDead("a", t1)
	if !got.Equal(t0) {
		t.Fatalf("second markDead should preserve original ts; got %v, want %v", got, t0)
	}
	tr.clear("a")
	got = tr.markDead("a", t1)
	if !got.Equal(t1) {
		t.Fatalf("after clear, markDead should accept new ts; got %v, want %v", got, t1)
	}
}

// TestEvictDeadOwnerOrphansAndRemoves drives the eviction path on a real
// single-node cluster: place a sandbox owned by a fictional dead node, then
// invoke evictDeadOwner directly and verify (a) the placement gets orphaned
// (OwnerNodeID="") and (b) the dead node — if it had been a voter — would be
// removed from raft. We can't test the RemoveServer side-effect on a phantom
// node (it never joined), but we cover the orphan path which is the
// safety-critical half.
func TestEvictDeadOwnerOrphansAndRemoves(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestCluster(t, "leader", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)

	// Inject a placement owned by a phantom dead node by writing the FSM
	// command directly. Bypassing RecordPlacement avoids tying this test to
	// the leader's identity.
	cmd := command{Op: opPlace, SandboxID: "sb-orphan-me", OwnerNodeID: "dead-node", OwnerAPIURL: "http://gone"}
	payload, err := encodeCommand(cmd)
	if err != nil {
		t.Fatalf("encodeCommand: %v", err)
	}
	if err := c.raft.raft.Apply(payload, 2*time.Second).Error(); err != nil {
		t.Fatalf("raft Apply: %v", err)
	}

	// Sanity: placement starts with the dead owner.
	if owner, err := c.OwnerOf("sb-orphan-me"); err != nil || owner.NodeID != "dead-node" {
		t.Fatalf("pre-evict OwnerOf = %+v err=%v, want NodeID=dead-node nil err", owner, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.evictDeadOwner(ctx, "dead-node")

	// After eviction: OwnerOf should report ErrOrphaned.
	_, err = c.OwnerOf("sb-orphan-me")
	if err != ErrOrphaned {
		t.Fatalf("post-evict OwnerOf err = %v, want ErrOrphaned", err)
	}
	p, ok := c.PlacementOf("sb-orphan-me")
	if !ok || !p.IsOrphaned() || p.OrphanedOwnerNodeID != "dead-node" || p.OrphanedUnix == 0 {
		t.Fatalf("orphan metadata = %+v ok=%v, want previous owner dead-node", p, ok)
	}
}

// TestReconcileDeadOwnersRespectsGrace asserts that a node within the grace
// window does NOT get evicted, and a node past it does. The grace is taken
// from cfg.ClusterDeadOwnerGrace; we set it to a small value via a dedicated
// builder to keep the test fast.
func TestReconcileDeadOwnersRespectsGrace(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestClusterWithCfg(t, "ldr", true, nil, func(cfg *config.Config) {
		cfg.ClusterDeadOwnerGrace = 200 * time.Millisecond
	})
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)

	// Place a sandbox owned by a phantom node, then mark that node dead.
	cmd := command{Op: opPlace, SandboxID: "sb-grace", OwnerNodeID: "phantom"}
	payload, _ := encodeCommand(cmd)
	if err := c.raft.raft.Apply(payload, 2*time.Second).Error(); err != nil {
		t.Fatalf("raft Apply: %v", err)
	}
	c.deadOwners.markDead("phantom", time.Now())

	// Immediately reconcile — placement must still be intact (grace not yet up).
	c.reconcileDeadOwners(context.Background())
	if owner, err := c.OwnerOf("sb-grace"); err != nil || owner.NodeID != "phantom" {
		t.Fatalf("during grace, OwnerOf = %+v err=%v, want NodeID=phantom", owner, err)
	}

	// Wait past the grace window, reconcile, expect orphan.
	time.Sleep(300 * time.Millisecond)
	c.reconcileDeadOwners(context.Background())
	if _, err := c.OwnerOf("sb-grace"); err != ErrOrphaned {
		t.Fatalf("after grace, OwnerOf err = %v, want ErrOrphaned", err)
	}
}

// TestEvictDeadOwnerReassignsWhenSpecOptsIn drives the opt-in
// failover-recreate path: a placement carrying a portable Spec with
// failover.policy=recreate gets reassigned to a live node (the only candidate
// is self/leader) instead of being marked orphan. The owner watcher on the new
// owner picks up from there.
func TestEvictDeadOwnerReassignsWhenSpecOptsIn(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestCluster(t, "leader", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	seedSelfFailoverCapacity(c)

	// Placement with a non-nil spec belongs to a phantom dead node.
	cmd := command{
		Op: opPlace, SandboxID: "sb-reassign", OwnerNodeID: "dead-node", OwnerAPIURL: "http://gone",
		IncarnationID: "inc-reassign",
		Spec: &models.CreateSandboxRequest{
			Image:    "alpine",
			CPU:      0.5,
			MemoryMB: 256,
			Failover: &models.Failover{Policy: models.FailoverPolicyRecreate},
		},
	}
	payload, _ := encodeCommand(cmd)
	if err := c.raft.raft.Apply(payload, 2*time.Second).Error(); err != nil {
		t.Fatalf("raft Apply: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.evictDeadOwner(ctx, "dead-node")

	owner, err := c.OwnerOf("sb-reassign")
	if err != nil {
		t.Fatalf("post-evict OwnerOf err = %v, want nil (reassigned to leader)", err)
	}
	if owner.NodeID != "leader" || !owner.IsSelf {
		t.Fatalf("expected reassignment to self (leader); got %+v", owner)
	}
}

// TestSelectRecreationTargetRestrictsSecretPlacementToRecipients is the
// 2,000-node regression for the local-provider failure mode: only the owner
// and its selected backups receive the ciphertext row, so failover must never
// hand the sandbox to a higher-capacity non-recipient.
func TestSelectRecreationTargetRestrictsSecretPlacementToRecipients(t *testing.T) {
	index := newGossipMemberIndex()
	for i := 0; i < 2000; i++ {
		id := fmt.Sprintf("worker-%04d", i)
		freeCPU := 64.0
		if id == "worker-0100" {
			freeCPU = 4
		}
		if id == "worker-0200" {
			freeCPU = 8
		}
		index.upsert(Member{
			NodeID: id,
			APIURL: "http://" + id,
			Alive:  true,
			Role:   config.NodeRoleWorker,
			Capacity: capacity.Snapshot{
				HostCPUCores:      64,
				HostMemoryTotalMB: 65536,
				CPUBudget:         64,
				MemoryBudgetMB:    65536,
				ReservedCPU:       64 - freeCPU,
				AvailableCPU:      freeCPU,
				AvailableMemoryMB: 65536,
				CanAdmit:          true,
			},
		})
	}
	c := &Cluster{
		nodeID: "leader",
		fsm:    newPlacementFSM(),
		gossip: &gossipNode{memberIndex: index},
	}
	p := Placement{
		Spec:                 &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 256},
		SecretRef:            "present",
		SecretVersion:        secrets.RefVersion,
		SecretSealGeneration: 1,
		SecretRecipients:     []string{"dead-owner", "worker-0100", "worker-0200"},
	}
	if candidates := c.recreationCandidates(p); len(candidates) != 2 {
		t.Fatalf("recipient candidate count = %d, want 2 from 2,000 live workers", len(candidates))
	}
	target, ok := c.selectRecreationTarget(p)
	if !ok {
		t.Fatal("expected an alive recipient target")
	}
	if target.NodeID != "worker-0200" {
		t.Fatalf("target = %q, want best eligible recipient worker-0200", target.NodeID)
	}
}

func TestEvictDeadOwnerOrphansWhenNoSecretRecipientIsAlive(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestCluster(t, "leader", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	seedSelfFailoverCapacity(c)

	const sandboxID = "sb-no-live-recipient"
	const incarnationID = "inc-no-live-recipient"
	cmd := command{
		Op:                   opPlace,
		SandboxID:            sandboxID,
		OwnerNodeID:          "dead-node",
		OwnerAPIURL:          "http://gone",
		IncarnationID:        incarnationID,
		SecretRef:            secrets.FormatRef(sandboxID, incarnationID, secrets.RefVersion),
		SecretVersion:        secrets.RefVersion,
		SecretSealGeneration: 1,
		SecretRecipients:     []string{"dead-node", "dead-backup"},
		Spec: &models.CreateSandboxRequest{
			Image:    "alpine",
			CPU:      0.5,
			MemoryMB: 256,
			Failover: &models.Failover{Policy: models.FailoverPolicyRecreate},
		},
	}
	payload, err := encodeCommand(cmd)
	if err != nil {
		t.Fatalf("encodeCommand: %v", err)
	}
	if err := c.raft.raft.Apply(payload, 2*time.Second).Error(); err != nil {
		t.Fatalf("raft Apply: %v", err)
	}

	c.evictDeadOwner(context.Background(), "dead-node")
	if _, err := c.OwnerOf(sandboxID); err != ErrOrphaned {
		t.Fatalf("OwnerOf after eviction = %v, want ErrOrphaned", err)
	}
}

func TestEvictDeadOwnerOrphansSpecWithoutFailoverOptIn(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestCluster(t, "leader", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)

	cmd := command{
		Op: opPlace, SandboxID: "sb-no-ha", OwnerNodeID: "dead-node", OwnerAPIURL: "http://gone",
		IncarnationID: "inc-no-ha",
		Spec:          &models.CreateSandboxRequest{Image: "alpine", CPU: 0.5, MemoryMB: 256},
	}
	payload, _ := encodeCommand(cmd)
	if err := c.raft.raft.Apply(payload, 2*time.Second).Error(); err != nil {
		t.Fatalf("raft Apply: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.evictDeadOwner(ctx, "dead-node")

	if _, err := c.OwnerOf("sb-no-ha"); err != ErrOrphaned {
		t.Fatalf("post-evict OwnerOf err = %v, want ErrOrphaned", err)
	}
}

// A worker that cannot freeze a recreate-policy sandbox alone turns its
// policy off with an ordinary spec write (service review V4): opUpsertSpec,
// which every server applies, carrying no spec version while some server
// predates the version check. From then on the leader orphans the sandbox
// when its owner dies instead of recreating it elsewhere, so no leader, of
// any version that reads the spec, starts a second copy beside it.
func TestEvictDeadOwnerOrphansASandboxWhoseRecreateWasTurnedOff(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newTestCluster(t, "leader", true, nil)
	defer cleanup()
	waitForLeader(t, c, 10*time.Second)
	seedSelfFailoverCapacity(c)

	cmd := command{
		Op: opPlace, SandboxID: "sb-off", OwnerNodeID: "dead-node", OwnerAPIURL: "http://gone",
		IncarnationID: "inc-off",
		Spec: &models.CreateSandboxRequest{
			Image: "module", Runtime: models.RuntimeWasm, CPU: 0.5, MemoryMB: 256,
			Failover: &models.Failover{Policy: models.FailoverPolicyRecreate},
		},
	}
	payload, _ := encodeCommand(cmd)
	if err := c.raft.raft.Apply(payload, 2*time.Second).Error(); err != nil {
		t.Fatalf("raft Apply: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	spec := c.SpecOf("sb-off")
	spec.Failover = &models.Failover{Policy: models.FailoverPolicyNone}
	if err := c.UpsertSpec(ctx, "sb-off", spec, PlacementSecrets{}); err != nil {
		t.Fatalf("UpsertSpec: %v", err)
	}
	if p, _ := c.fsm.get("sb-off"); placementWantsFailoverRecreate(p) || p.FailoverRecreate {
		t.Fatalf("the placement still asks to be recreated: %+v", p.Spec.Failover)
	}

	c.evictDeadOwner(ctx, "dead-node")
	if _, err := c.OwnerOf("sb-off"); err != ErrOrphaned {
		t.Fatalf("post-evict OwnerOf err = %v, want ErrOrphaned (not recreated)", err)
	}
}

// newEvictFenceCluster is a single-node leader that can own sandboxes and
// has capacity, so every failover reassign targets the leader itself. The
// dead owner is not in gossip, which reads as not alive. The gossip refresh
// loop is stopped so a test can revive the dead owner by writing it into the
// member index; the loop would otherwise rewrite the index from memberlist.
func newEvictFenceCluster(t *testing.T, nodeID string) (*Cluster, func()) {
	t.Helper()
	return newEvictFenceClusterCfg(t, nodeID, nil)
}

// newEvictFenceClusterCfg is newEvictFenceCluster with mutate applied to the
// config before New (newTestClusterWithCfg).
func newEvictFenceClusterCfg(t *testing.T, nodeID string, mutate func(*config.Config)) (*Cluster, func()) {
	t.Helper()
	c, cleanup := newTestClusterWithCfg(t, nodeID, true, nil, mutate)
	waitForLeader(t, c, 10*time.Second)
	stopGossipRefresh(t, c)
	seedSelfFailoverCapacity(c)
	return c, cleanup
}

// markGossipDead makes c's gossip view report nodeID as not alive, the
// precondition reconcileDeadOwners checks before it evicts a node.
// evictDeadOwner re-reads that view before every step, so the refresh loop is
// stopped first: its next tick would rewrite the view from memberlist, where
// a live test peer is still alive, and stop the eviction halfway.
func markGossipDead(t *testing.T, c *Cluster, nodeID string) {
	t.Helper()
	stopGossipRefresh(t, c)
	m, _ := c.gossip.lookupMember(nodeID)
	m.NodeID = nodeID
	m.Alive = false
	c.gossip.currentMemberIndex().upsert(m)
}

func applyRaftCommand(t *testing.T, c *Cluster, cmd command) {
	t.Helper()
	raw, err := encodeCommand(cmd)
	if err != nil {
		t.Fatalf("encodeCommand: %v", err)
	}
	f := c.raft.raft.Apply(raw, 2*time.Second)
	if err := f.Error(); err != nil {
		t.Fatalf("raft apply: %v", err)
	}
	if err, ok := f.Response().(error); ok && err != nil {
		t.Fatalf("fsm apply: %v", err)
	}
}

// TestEvictDeadOwnerReassignIsFencedOnTheDeadOwner pins the owner fence on
// failover reassigns. opReassign keeps the incarnation, so the incarnation
// check alone cannot tell "still on the dead node" from "moved since the
// eviction read it". A placement that moves between the read and the write
// must stay where it moved to, and the refusal must not stop the eviction of
// the dead node's other sandboxes.
func TestEvictDeadOwnerReassignIsFencedOnTheDeadOwner(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	c, cleanup := newEvictFenceCluster(t, "srv-evict-fence")
	defer cleanup()

	// moved leaves the dead node after the eviction read it (the FSM fence
	// must refuse the write); movedEarly leaves before the eviction reads it
	// (the read re-check must skip it). next never moves.
	moved := placeFailoverPlacement(t, c, "sb-a-moves-first", "dead-worker")
	next := placeFailoverPlacement(t, c, "sb-b-still-dead", "dead-worker")
	movedEarly := placeFailoverPlacement(t, c, "sb-c-moves-early", "dead-worker")
	moveToOther := func(p Placement) {
		applyRaftCommand(t, c, command{
			Op: opReassign, SandboxID: p.SandboxID,
			OwnerNodeID: "other-worker", OwnerAPIURL: "http://other-worker",
			ExpectedIncarnationID: p.IncarnationID,
			ExpectedOwnerNodeID:   "dead-worker", ExpectedOwnerNodeIDSet: true,
		})
	}
	c.evictDeadOwnerStepHook = func(step evictDeadOwnerStep, sandboxID string) {
		if step != evictStepReassign || sandboxID != moved.SandboxID {
			return
		}
		// Another path (the stuck-owner watcher, an earlier eviction tick
		// on a former leader) moves placements while this eviction runs.
		moveToOther(moved)
		moveToOther(movedEarly)
	}

	c.evictDeadOwner(context.Background(), "dead-worker")

	for _, p := range []Placement{moved, movedEarly} {
		if got, _ := c.fsm.get(p.SandboxID); got.OwnerNodeID != "other-worker" {
			t.Fatalf("%s owner = %q, want other-worker: the eviction moved a sandbox that had already left the dead node", p.SandboxID, got.OwnerNodeID)
		}
	}
	if p, _ := c.fsm.get(next.SandboxID); p.OwnerNodeID != c.nodeID {
		t.Fatalf("%s owner = %q, want %s: one refused reassign stopped the rest of the eviction", next.SandboxID, p.OwnerNodeID, c.nodeID)
	}
}

// TestEvictDeadOwnerStopsWhenTheNodeRejoins pins the liveness re-check. Each
// eviction step is a Raft round trip, so a node with many sandboxes can come
// back while the loop runs. The sandboxes it still owns at that point must
// stay with it: not moved, not orphaned, and the node must stay a voter.
// The step that was already in flight when it came back is allowed to land.
func TestEvictDeadOwnerStopsWhenTheNodeRejoins(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft socket")
	}
	const (
		dead = "dead-worker"
		// self stands for the leader, the only failover target.
		self = "<leader>"
	)
	type want struct {
		owner    string
		orphaned bool
	}
	cases := []struct {
		name string
		// failover lists the sandboxes that opt into failover recreate;
		// plain ones carry no failover policy and can only be orphaned.
		failover []string
		plain    []string
		// reviveAt is the step (and sandbox, for a reassign) whose hook
		// brings the node back, just before that step's write.
		reviveStep    evictDeadOwnerStep
		reviveSandbox string
		want          map[string]want
	}{
		{
			name:          "rejoins before the next reassign",
			failover:      []string{"sb-a-first", "sb-b-second"},
			plain:         []string{"sb-c-plain"},
			reviveStep:    evictStepReassign,
			reviveSandbox: "sb-a-first",
			want: map[string]want{
				"sb-a-first":  {owner: self},
				"sb-b-second": {owner: dead},
				"sb-c-plain":  {owner: dead},
			},
		},
		{
			name:          "rejoins before the orphan step",
			failover:      []string{"sb-z-last"},
			plain:         []string{"sb-a-plain"},
			reviveStep:    evictStepReassign,
			reviveSandbox: "sb-z-last",
			want: map[string]want{
				"sb-z-last":  {owner: self},
				"sb-a-plain": {owner: dead},
			},
		},
		{
			name:       "rejoins before the voter removal",
			plain:      []string{"sb-a-plain"},
			reviveStep: evictStepOrphan,
			want: map[string]want{
				"sb-a-plain": {orphaned: true},
			},
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, cleanup := newEvictFenceCluster(t, fmt.Sprintf("srv-evict-rejoin-%d", i))
			defer cleanup()
			for _, id := range tc.failover {
				placeFailoverPlacement(t, c, id, dead)
			}
			for _, id := range tc.plain {
				applyRaftCommand(t, c, command{
					Op: opPlace, SandboxID: id, OwnerNodeID: dead, OwnerAPIURL: "http://" + dead,
					IncarnationID: "inc-" + id, Spec: &models.CreateSandboxRequest{Image: "alpine"},
				})
			}
			// Marked now, inside the default 30s grace, so the cluster's own
			// background dead-owner tick never evicts this node in parallel.
			c.deadOwners.markDead(dead, time.Now())
			c.evictDeadOwnerStepHook = func(step evictDeadOwnerStep, sandboxID string) {
				if step == tc.reviveStep && sandboxID == tc.reviveSandbox {
					c.gossip.currentMemberIndex().upsert(recreateCandidate(dead, config.NodeRoleWorker, 0))
				}
			}

			c.evictDeadOwner(context.Background(), dead)

			for id, w := range tc.want {
				if w.owner == self {
					w.owner = c.nodeID
				}
				p, ok := c.fsm.get(id)
				if !ok {
					t.Fatalf("%s: placement missing", id)
				}
				if p.IsOrphaned() != w.orphaned || (!w.orphaned && p.OwnerNodeID != w.owner) {
					t.Fatalf("%s: owner=%q orphaned=%v, want owner=%q orphaned=%v", id, p.OwnerNodeID, p.IsOrphaned(), w.owner, w.orphaned)
				}
			}
			// removeDeadOwnerServer clears the mark, so a mark still present
			// shows the voter-removal step never ran for the revived node.
			if _, marked := c.deadOwners.snapshot()[dead]; !marked {
				t.Fatal("dead-owner mark cleared: the voter-removal step ran for a node that had come back")
			}
		})
	}
}

// newTestClusterWithCfg is newTestCluster but with a hook to mutate the
// generated config before it's handed to New. Used by tests that need to
// shorten time-based knobs. It must run before New: the started cluster's
// loops read c.cfg with no lock (guardClusterConfig).
func newTestClusterWithCfg(t *testing.T, nodeID string, bootstrap bool, gossipPeers []string, mutate func(*config.Config), opts ...Option) (*Cluster, func()) {
	t.Helper()
	apiURL := fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t))
	cfg := testClusterConfig(t, nodeID, bootstrap, gossipPeers, apiURL, t.TempDir())
	if mutate != nil {
		mutate(&cfg)
	}
	return newTestClusterFromConfig(t, cfg, opts...)
}

// newRemoteCellTestServer is newTestClusterWithCfg for one server of a
// remote cell: New builds its link (ClusterLinkListenAddr) before it
// starts the loops that read c.link, around w when w is not nil. A test
// must not set c.link on a started cluster: those loops read it with no
// lock.
func newRemoteCellTestServer(t *testing.T, nodeID string, w *linkWitness, mutate func(*config.Config)) (*Cluster, func()) {
	t.Helper()
	return newTestClusterWithCfg(t, nodeID, true, nil, func(cfg *config.Config) {
		cfg.ClusterLinkListenAddr = "127.0.0.1:0"
		if mutate != nil {
			mutate(cfg)
		}
	}, withLinkWitness(w))
}

func seedSelfFailoverCapacity(c *Cluster) {
	if c == nil || c.capacityLeases == nil {
		return
	}
	c.capacityLeases.set(c.nodeID, capacity.Snapshot{
		HostCPUCores:      16,
		HostMemoryTotalMB: 65536,
		HostDiskTotalGB:   1024,
		CPUBudget:         16,
		MemoryBudgetMB:    65536,
		DiskBudgetGB:      1024,
		AvailableCPU:      16,
		AvailableMemoryMB: 65536,
		AvailableDiskGB:   1024,
		CanAdmit:          true,
	}, time.Now())
}
