package cluster

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// TestRoleSplitConvergenceOnWorkerDeath drives the headline release-gate
// scenario from plans/data-plane-load-balancer.md Phase 5 in a single
// in-process cluster: server bootstraps, worker joins, worker holds a
// placement, worker dies. The leader (server) must orphan the placement
// after SB_DEAD_OWNER_GRACE — at which point ingress nodes would see
// OwnerNodeID="" and stop routing to a dead host.
//
// The test runs entirely in-process — it does not exercise the actual ingress
// reconciler (that lives in internal/service). It does verify the FSM-level
// pipeline that ingress consumes: dead-owner detection → grace expiry →
// orphan in the replicated placement map.
func TestRoleSplitConvergenceOnWorkerDeath(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test: requires real raft/memberlist sockets")
	}

	server, cleanupServer := newTestClusterWithRoleCfg(t, "srv-cv", config.NodeRoleServer, true, nil, func(cfg *config.Config) {
		// A short grace, so the test does not wait the 30 s default.
		cfg.ClusterDeadOwnerGrace = 200 * time.Millisecond
		cfg.ClusterMaxAutoVoters = 10
	})
	defer cleanupServer()
	waitForLeader(t, server, 10*time.Second)

	worker, cleanupWorkerRaw := newTestAgentWithRole(t, "wkr-cv", config.NodeRoleWorker,
		[]string{server.gossip.ml.LocalNode().Address()})
	var workerCloseOnce sync.Once
	cleanupWorker := func() { workerCloseOnce.Do(cleanupWorkerRaw) }
	// cleanupWorker is sync.Once-guarded so a deferred call after the
	// explicit shutdown below is a no-op.
	defer cleanupWorker()

	// Wait until the worker shows up in gossip. Workers are no longer raft
	// non-voters; dead-owner handling now relies on memberlist membership for
	// non-server owners.
	waitForGossipMember(t, server, "wkr-cv", 10*time.Second)

	// Place a sandbox owned by the worker. We write directly to the FSM via
	// raft so the test doesn't depend on the service-layer create path.
	cmd := command{Op: opPlace, SandboxID: "sb-conv", OwnerNodeID: "wkr-cv", OwnerAPIURL: worker.apiURL}
	payload, err := encodeCommand(cmd)
	if err != nil {
		t.Fatalf("encodeCommand: %v", err)
	}
	if err := server.raft.raft.Apply(payload, 2*time.Second).Error(); err != nil {
		t.Fatalf("raft Apply: %v", err)
	}

	// Pre-kill sanity: placement is on the worker.
	if owner, err := server.OwnerOf("sb-conv"); err != nil || owner.NodeID != "wkr-cv" {
		t.Fatalf("pre-kill owner = %+v err=%v, want NodeID=wkr-cv", owner, err)
	}

	// "Kill" the worker. cleanupWorker is sync.Once-guarded so the
	// deferred cleanup runs as a no-op. This shuts down gossip + raft;
	// memberlist will mark the worker dead once the suspect timer fires.
	cleanupWorker()
	_ = worker // worker stays referenced only for clarity at the placement step above

	// Wait for the leader's dead-owner reconciler to fire — it polls every
	// few seconds and grace is 200ms, so the placement should orphan well
	// within ten seconds.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if !waitForOrphan(ctx, server, "sb-conv") {
		t.Fatalf("placement never orphaned after worker death")
	}
}

// waitForOrphan polls OwnerOf until it returns ErrOrphaned (the post-eviction
// state) or the context expires. Returns true on success.
func waitForOrphan(ctx context.Context, c *Cluster, sandboxID string) bool {
	for {
		_, err := c.OwnerOf(sandboxID)
		if err == ErrOrphaned {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(200 * time.Millisecond):
		}
	}
}
