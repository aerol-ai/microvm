package cluster

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aerol-ai/microvm/pkg/models"
)

// Cell limits (plans/managed-sandbox-plane.md Phase 6 items 6 and 7):
// SB_CLUSTER_MAX_SANDBOXES, SB_CLUSTER_MAX_WORKERS and SB_CLUSTER_TRIAL. The
// two caps can also come from SB_CLUSTER_LIMITS_FILE, which changes them
// without a restart (cell_limits_file.go). The checks read the caps in
// force when they run.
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
// With a sandbox cap on, every place goes through admission, marked or
// not, whoever sends it. One for a row that exists (a reserved row's
// promote, a boot replay, a failover move) adds nothing and passes at any
// cap. One for an ID with no row (a worker's own place of a new sandbox,
// the reconcile pass placing a create still in flight in
// assertClusterOwnership) adds a row, and the cap counts it. The row is
// looked for only under the admission lock, and the ledger holds the
// place's ID until its entry settles: if the row's delete commits between
// the place's admission and its apply, the place re-creates the row, and
// the held ID keeps that slot from the next create. A row check before the
// lock would let the place skip the ledger, and the cell end one over.
// Costs: in a capped cell every promote takes the admission lock (held for
// the check, not the commit), and at the cap a replay of a row the FSM
// lost (an orphan claim after a restore) is refused until the cap is
// raised or a sandbox is deleted. Team quotas still pass unmarked places.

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
	return c.sandboxCap() > 0 || c.cfg.ClusterTrial
}

// cellCreates lists the creates in cmd: every reservation, and a promote
// the create path marked (QuotaAdmit) because no reservation came first.
// The trial check reads it; the sandbox cap reads cellSandboxAdds.
func cellCreates(cmd command) []reservationCommand {
	switch {
	case cmd.Op == opReserve || cmd.Op == opReserveBatch:
		return reservationCommands(cmd)
	case cmd.Op == opPlace && cmd.QuotaAdmit:
		return []reservationCommand{reservationFromCommand(cmd)}
	}
	return nil
}

// cellSandboxAdds lists the sandbox IDs cmd could add a row for: every
// reservation, and any place, marked or not. cellSandboxCount counts only
// the IDs with no row and no held create.
func cellSandboxAdds(cmd command) []string {
	switch cmd.Op {
	case opReserve, opReserveBatch:
		var ids []string
		for _, r := range reservationCommands(cmd) {
			ids = append(ids, r.SandboxID)
		}
		return ids
	case opPlace:
		return []string{cmd.SandboxID}
	}
	return nil
}

// takesCellLimitAdmission reports whether a place must go through the
// leader's admission path for the cell limits. Reservations always do. A
// marked promote does whenever a cell limit is on. With a sandbox cap on,
// every place does: whether it adds a row is decided under the lock
// (cellSandboxCount), never before it.
func (c *Cluster) takesCellLimitAdmission(cmd command) bool {
	if cmd.Op != opPlace || !c.cellLimitsOn() {
		return false
	}
	return cmd.QuotaAdmit || c.sandboxCap() > 0
}

// admitCellLimits is the leader's cell-limit answer for cmd. It runs under
// the admission lock, ahead of the capacity and quota checks: its refusals
// are final, so a create the cell would refuse anyway is not sent off to
// retry on a capacity answer first.
func (c *Cluster) admitCellLimits(cmd command) error {
	if !c.cellLimitsOn() {
		return nil
	}
	if c.cfg.ClusterTrial {
		if err := c.refuseTrialRecreate(cellCreates(cmd)); err != nil {
			return err
		}
	}
	limit := c.sandboxCap()
	if limit <= 0 {
		return nil
	}
	ids := cellSandboxAdds(cmd)
	if len(ids) == 0 {
		return nil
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
// the lease. An owner whose mode is unknown (no heartbeat yet) is let
// through. A reservation for it is refused anyway, by capacity admission.
// A create's promote with no reservation runs no capacity check, so a
// self-local create on a pod-mode worker the leader has not heard from yet
// passes. Refusing it would also refuse, for good, any create on a worker
// whose first heartbeat is late.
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

// admitWorkerLimit checks a worker admit against the worker cap in force.
// On success the caller holds the cap's lock until its admit has
// committed, then calls release: two joins for the last slot are decided
// one after the other, and each counts the other. The count is read only
// once this leader's copy holds every earlier leader's admits
// (LeaderReadReady). A worker already admitted with the same key joins
// again at any cap (a retry, or a node restarting): it adds no worker, even
// with the cap lowered below the count. Servers and gateways are not
// covered by the cap.
//
// applyCtx is the context the caller applies the admit with. Under the cap
// it does not end when ctx does: a caller that goes away must not let go of
// the lock before its admit commits, or the next join counts without it.
// The apply still ends if this node loses the leadership (awaitApply).
func (c *Cluster) admitWorkerLimit(ctx context.Context, req JoinWriteRequest) (applyCtx context.Context, release func(), err error) {
	limit := c.workerCap()
	if limit <= 0 || req.Admit == nil || req.Admit.Role != JoinRoleWorker {
		return ctx, func() {}, nil
	}
	c.workerAdmitMu.Lock()
	// The cap again, under the lock: the file may have changed it since
	// the read above, and two joins for the last slot must both count
	// against the same cap. The read above only spares a cell with no
	// cap the lock.
	if limit = c.workerCap(); limit <= 0 {
		c.workerAdmitMu.Unlock()
		return ctx, func() {}, nil
	}
	if err := c.LeaderReadReady(ctx); err != nil {
		c.workerAdmitMu.Unlock()
		return nil, nil, err
	}
	id := strings.TrimSpace(req.Admit.NodeID)
	if cur, ok := c.fsm.admittedNode(id); ok && cur.Role == JoinRoleWorker && cur.KeyHash == req.Admit.KeyHash {
		return context.WithoutCancel(ctx), c.workerAdmitMu.Unlock, nil
	}
	if n := c.fsm.admittedWorkersExcept(id); n >= limit {
		c.workerAdmitMu.Unlock()
		return nil, nil, fmt.Errorf("%w: this cell admits at most %d workers and has %d; delete a worker node to make room", ErrCellWorkerLimit, limit, n)
	}
	return context.WithoutCancel(ctx), c.workerAdmitMu.Unlock, nil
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
