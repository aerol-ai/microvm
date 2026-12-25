package cluster

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aerol-ai/microvm/pkg/models"
)

// Cell limits (plans/managed-sandbox-plane.md Phase 6 items 6 and 7):
// SB_CLUSTER_MAX_SANDBOXES, SB_CLUSTER_MAX_WORKERS and SB_CLUSTER_TRIAL.
//
// The leader checks them before it proposes, never inside the FSM: a cap
// read from one server's settings inside apply would make replicas disagree
// whenever two servers' settings did. So there is no FSM change, and a
// cluster with none of them set runs exactly as before.
//
// The sandbox cap runs in the admission closure with capacity and team
// quotas, under the admission lock and against the ledger's in-flight
// holds, so two creates for the last slot are decided one after the other.
// It counts every placement row (reserved, placed, stopped or being
// deleted) by sandbox ID: a retried reserve or promote of a row that
// exists, or of a create still held, adds nothing, and only growth is
// refused. A cap lowered below the count therefore refuses new creates and
// nothing else.
//
// What it does not count: a worker's promote of a sandbox it already runs
// with no create mark (boot replay, a failover move, an orphan claim).
// Refusing those would drop a sandbox that exists; team quotas pass them
// for the same reason.

var (
	// ErrCellSandboxLimit is a create past the cell's sandbox cap.
	ErrCellSandboxLimit = models.ErrCellSandboxLimit
	// ErrTrialRecreateUnavailable is a trial cell's refusal of a
	// failover.policy=recreate create on a pod-mode worker.
	ErrTrialRecreateUnavailable = models.ErrTrialRecreateUnavailable
	// ErrCellWorkerLimit is a worker join past the cell's worker cap. Its
	// join reason and write code is worker_limit.
	ErrCellWorkerLimit = errors.New("cluster: this cell is at its worker cap")
)

// cellLimitsOn reports whether any create-time cell limit is set.
func (c *Cluster) cellLimitsOn() bool {
	return c.cfg.ClusterMaxSandboxes > 0 || c.cfg.ClusterTrial
}

// cellCreates lists the creates in cmd: every reservation, and a promote
// the create path marked (QuotaAdmit) because no reservation came first.
func cellCreates(cmd command) []reservationCommand {
	switch {
	case cmd.Op == opReserve || cmd.Op == opReserveBatch:
		return reservationCommands(cmd)
	case cmd.Op == opPlace && cmd.QuotaAdmit:
		return []reservationCommand{reservationFromCommand(cmd)}
	}
	return nil
}

// takesCellLimitAdmission reports whether a promote must go through the
// leader's admission path for the cell limits. Reservations always do.
func (c *Cluster) takesCellLimitAdmission(cmd command) bool {
	return cmd.Op == opPlace && cmd.QuotaAdmit && c.cellLimitsOn()
}

// admitCellLimits is the leader's cell-limit answer for cmd. It runs under
// the admission lock, ahead of the capacity and quota checks: its refusals
// are final, so a create the cell would refuse anyway is not sent off to
// retry on a capacity answer first.
func (c *Cluster) admitCellLimits(cmd command) error {
	if !c.cellLimitsOn() {
		return nil
	}
	creates := cellCreates(cmd)
	if len(creates) == 0 {
		return nil
	}
	if c.cfg.ClusterTrial {
		if err := c.refuseTrialRecreate(creates); err != nil {
			return err
		}
	}
	limit := c.cfg.ClusterMaxSandboxes
	if limit <= 0 {
		return nil
	}
	ids := make([]string, 0, len(creates))
	for _, r := range creates {
		ids = append(ids, r.SandboxID)
	}
	held, grow := c.fsm.cellSandboxCount(c.admission.heldSandboxes(), ids)
	if grow > 0 && held+grow > limit {
		return models.CellSandboxLimitError(held, grow, limit)
	}
	return nil
}

// refuseTrialRecreate refuses a failover.policy=recreate create whose owner
// is a pod-mode worker. In pod mode such a sandbox cannot freeze when its
// ownership lease runs out: its toolboxd ends it, and it starts again with
// its state lost (ownership_lease_pod.go). A trial cell has one server, so
// a routine restart of that server (a rollout, a lost machine) can outlast
// the lease. An owner whose mode is unknown is let through: capacity
// admission refuses an owner with no heartbeat anyway.
func (c *Cluster) refuseTrialRecreate(creates []reservationCommand) error {
	var owners []string
	for _, r := range creates {
		if specWantsFailoverRecreate(r.Spec) {
			owners = append(owners, r.OwnerNodeID)
		}
	}
	if len(owners) == 0 {
		return nil
	}
	for _, m := range c.membersWithCapacityFor(owners) {
		if m.Capacity.PrivilegeMode == models.PrivilegeModePod {
			return models.TrialRecreateError()
		}
	}
	return nil
}

// cellSandboxCount is what the cell holds and what adds would add to it:
// every placement row, plus the held creates not applied yet, plus the IDs
// in adds that are neither. Counted by ID, so a resend never counts twice.
func (f *placementFSM) cellSandboxCount(held, adds []string) (holds, grow int) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	holds = len(f.placements)
	seen := make(map[string]struct{}, len(held)+len(adds))
	fresh := func(id string) bool {
		if id == "" {
			return false
		}
		if _, ok := f.placements[id]; ok {
			return false
		}
		if _, ok := seen[id]; ok {
			return false
		}
		seen[id] = struct{}{}
		return true
	}
	for _, id := range held {
		if fresh(id) {
			holds++
		}
	}
	for _, id := range adds {
		if fresh(id) {
			grow++
		}
	}
	return holds, grow
}

// admitWorkerLimit checks a worker admit against SB_CLUSTER_MAX_WORKERS.
// On success the caller holds the cap's lock until its admit has
// committed, then calls release: two joins for the last slot are decided
// one after the other, and each counts the other. The count is read only
// once this leader's copy holds every earlier leader's admits
// (LeaderReadReady). A node already admitted is not counted, so a retried
// or replayed join of a worker inside the cap is never refused; nor are
// servers and gateways, which the cap does not cover.
func (c *Cluster) admitWorkerLimit(ctx context.Context, req JoinWriteRequest) (release func(), err error) {
	limit := c.cfg.ClusterMaxWorkers
	if limit <= 0 || req.Admit == nil || req.Admit.Role != JoinRoleWorker {
		return func() {}, nil
	}
	c.workerAdmitMu.Lock()
	if err := c.LeaderReadReady(ctx); err != nil {
		c.workerAdmitMu.Unlock()
		return nil, err
	}
	if n := c.fsm.admittedWorkersExcept(strings.TrimSpace(req.Admit.NodeID)); n >= limit {
		c.workerAdmitMu.Unlock()
		return nil, fmt.Errorf("%w: this cell admits at most %d workers and has %d; delete a worker node to make room", ErrCellWorkerLimit, limit, n)
	}
	return c.workerAdmitMu.Unlock, nil
}

// admittedWorkersExcept counts the admitted workers other than nodeID. A
// deleted node's record is gone (tombstoneAdmittedLocked), so it frees its
// slot.
func (f *placementFSM) admittedWorkersExcept(nodeID string) int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	n := 0
	for id, rec := range f.admitted {
		if id != nodeID && rec.Role == JoinRoleWorker {
			n++
		}
	}
	return n
}
