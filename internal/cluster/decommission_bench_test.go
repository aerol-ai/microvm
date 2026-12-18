package cluster

import (
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// evacuateBenchFleet is sampledFleet with its capacity where production
// keeps it: in capacity heartbeats, not on the gossip members. Workers
// room(i) refuses are full.
func evacuateBenchFleet(n int, room func(int) bool, edit func(int, *Member)) *Cluster {
	c := sampledFleet(n, room, edit)
	c.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	// Fresh for the whole run: an hour's interval keeps every lease live.
	c.capacityLeases = newCapacityLeaseCache(c.nodeID, nil, time.Hour, nil)
	members := c.gossip.members()
	seedCapacityHeartbeats(c, members)
	for i := range members {
		members[i].Capacity = capacity.Snapshot{}
	}
	c.gossip.memberIndex.replace(members)
	return c
}

// One decommission pass's target picks (pickMoves) on a 2,000-worker
// fleet, with 1,000 movable sandboxes on the source:
//
//   - none-fit: no worker has room for any of them, so the pass makes
//     maxEvacuatePickFailures picks that find none.
//   - kms-other-key: KMS sandboxes, and only workers with another KMS key
//     have room, so each pick that finds none scans the fleet a second
//     time to say why (otherKMSKeyTakes).
//   - all-fit: every pick finds a target, maxEvacuateMoves of them.
//   - all-fit-unreported: all-fit, and every worker holds a landed move
//     its heartbeat does not show yet, so the view copies 2,000 sums of
//     unreported load (newEvacuateView).
func BenchmarkEvacuatePass(b *testing.B) {
	const workers, sandboxes = 2000, 1000
	recreate := func(memoryMB int) []evacuee {
		out := make([]evacuee, 0, sandboxes)
		for i := range sandboxes {
			p := failoverRecreatePlacement(fmt.Sprintf("sb-%04d", i), "worker-src")
			p.Spec.CPU, p.Spec.MemoryMB = 1, memoryMB
			out = append(out, evacuee{p: p, kind: evacuateRecreate})
		}
		return out
	}
	kms := func() []evacuee {
		out := make([]evacuee, 0, sandboxes)
		for i := range sandboxes {
			id := fmt.Sprintf("sb-%04d", i)
			out = append(out, evacuee{kind: evacuateSnapshot, p: Placement{SandboxID: id, OwnerNodeID: "worker-src", IncarnationID: "inc-" + id,
				State: PlacementStatePlaced, Confidential: true, Spec: &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128,
					Runtime: models.RuntimeFirecrackerNitro, Identity: &models.IdentityRequest{AWSRoleARN: "arn:aws:iam::111122223333:role/r"},
					Confidential: &models.ConfidentialRequest{}}}})
		}
		return out
	}
	source := Member{NodeID: "worker-src", Alive: true, Role: config.NodeRoleWorker, Arch: "amd64", Version: "v1"}
	kmsSource := source
	kmsSource.Capacity.ConfidentialKMS = testKMSA
	for _, bc := range []struct {
		name      string
		c         *Cluster
		movable   []evacuee
		source    Member
		limit     int
		picks     int
		pickFails int
	}{
		{"none-fit", evacuateBenchFleet(workers, nil, nil), recreate(1 << 20), source, defaultEvacuateMoves, 0, maxEvacuatePickFailures},
		{"kms-other-key", evacuateBenchFleet(workers, func(i int) bool { return i%2 == 1 }, func(i int, m *Member) {
			m.Arch, m.Version = source.Arch, source.Version
			m.Capacity.SupportedRuntimes = []string{models.RuntimeFirecrackerNitro}
			m.Capacity.ConfidentialGuests, m.Capacity.ConfidentialProfile, m.Capacity.EgressGatewayReady = true, "sealed", true
			// The workers with the source's key are the full ones.
			m.Capacity.ConfidentialKMS = testKMSA
			if i%2 == 1 {
				m.Capacity.ConfidentialKMS = testKMSB
			}
		}), kms(), kmsSource, defaultEvacuateMoves, 0, maxEvacuatePickFailures},
		{"all-fit", evacuateBenchFleet(workers, func(int) bool { return true }, nil), recreate(128), source, maxEvacuateMoves, maxEvacuateMoves, 0},
		{"all-fit-unreported", withUnreportedLoad(evacuateBenchFleet(workers, func(int) bool { return true }, nil)), recreate(128), source, maxEvacuateMoves, maxEvacuateMoves, 0},
	} {
		b.Run(fmt.Sprintf("%s/workers=%d", bc.name, workers), func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				picks, failed := bc.c.pickMoves(bc.source.NodeID, bc.movable, bc.source, bc.limit)
				if len(picks) != bc.picks || len(failed) != bc.pickFails {
					b.Fatalf("picks %d, failed %d; want %d, %d (first failure %v)", len(picks), len(failed), bc.picks, bc.pickFails, firstErr(failed))
				}
			}
		})
	}
}

// withUnreportedLoad records one landed 1-CPU move on every worker of c,
// as the FSM does when a move lands, before any heartbeat shows it.
func withUnreportedLoad(c *Cluster) *Cluster {
	for _, m := range c.gossip.members() {
		if m.Role == config.NodeRoleWorker {
			c.capacityLeases.unreported.recordFor(m.NodeID, "", capacity.Request{CPU: 1, MemoryMB: 128, Runtime: models.RuntimeDocker})
		}
	}
	return c
}

func firstErr(failed []moveOutcome) error {
	if len(failed) == 0 {
		return nil
	}
	return failed[0].err
}
