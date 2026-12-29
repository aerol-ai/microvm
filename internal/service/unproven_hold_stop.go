package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The stop of a held copy whose lifetime the cell deleted (issue #2272,
// the owner's decision of 2026-12-28). A remote cell's worker holds an
// unproven copy for the admin (holdUnprovenLocalSandbox): the cell had no
// placement for it and no record of deleting it. When a record that the
// cell deleted this very lifetime shows up later, the copy is a deleted
// sandbox that still runs with its credentials and its network. The
// recheck pass then stops it:
//
//	the holds the hint does not place here, whose copy may still act
//	  ─► per hold: the cell's delete record for its exact lifetime
//	  ─► the ids with one, one strict read: any placement leaves the id
//	  ─► per id, under the lifecycle lock: the hold, the row and its
//	     lifetime unchanged ─► stop it (no wake), reason lifetime_deleted
//
// Only a stop, never a destroy: the disk stays for the admin, the hold
// stays open, and the copy stays in the unplaced list (RUNNING no). The
// admin's keep answers lifetime_deleted, and the admin's delete destroys
// the copy. The stop is the ordinary one, with nothing added: no egress cut
// and no token revoke. Its routes go, as for every stop. A copy whose stop
// would lose its files keeps running (stopLosesFiles).
//
// A wrong answer costs a stop, not a sandbox: the disk is kept. Still,
// only a record for the exact lifetime counts, which no other lifetime and
// no older history can show: a worker's reads are refused when they come
// from another cell id, and a server reads only once it has caught up.
// The strict read before the stop leaves any id the cell places by now to
// the paths that handle placed rows, as the unplaced destroy does.

// statusReasonLifetimeDeleted is the status reason of a held copy this
// pass stopped. Wake reconstruction leaves a row with it alone, so traffic
// does not start the copy again before the admin decides.
const statusReasonLifetimeDeleted = "lifetime_deleted"

// deletedCopyMayAct reports whether sb may still act: it runs, a restart
// on failure will start it, or traffic will wake it. The fleet suspend
// stops the same set, and an armed wake is disarmed by a stop too.
func deletedCopyMayAct(sb *models.Sandbox) bool {
	switch {
	case sb == nil:
		return false
	case sb.Status == models.SandboxStatusStarted, restartPending(sb):
		return true
	}
	return sb.Status == models.SandboxStatusStopped && sb.WakeArmed
}

// stopDeletedUnprovenCopies stops the copies of holds (open, unproven,
// under gen) whose exact lifetime the cell deleted. It reads the record
// only for a copy that may still act, so a stopped copy costs no read on
// later passes. A failed read ends it with an error and stops nothing
// more: the next pass asks again. A failed stop is counted, and the pass
// goes on to the next copy.
func (s *Service) stopDeletedUnprovenCopies(ctx context.Context, c cluster.Client, gen string, holds []store.RestoreHold) (int, error) {
	// A server's record read answers from its own copy, which may lack a
	// record it has not applied yet: it waits until it has caught up.
	if len(holds) == 0 || ctx.Err() != nil || !cluster.CaughtUp(c) {
		return 0, nil
	}
	var deleted []store.RestoreHold
	for _, h := range holds {
		if h.IncarnationID == "" {
			continue
		}
		sb, err := s.store.Get(ctx, h.SandboxID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if !deletedCopyMayAct(sb) {
			continue
		}
		acl, found, err := c.AuditACLForSandbox(ctx, h.SandboxID, h.IncarnationID)
		if err != nil {
			return 0, fmt.Errorf("unproven holds: the delete record of %s: %w", h.SandboxID, err)
		}
		if found && acl.IncarnationID == h.IncarnationID {
			deleted = append(deleted, h)
		}
	}
	if len(deleted) == 0 {
		return 0, nil
	}
	strict, err := strictHoldPlacements(ctx, c, deleted)
	if err != nil {
		return 0, err
	}
	stopped := 0
	for _, h := range deleted {
		if _, placed := strict[h.SandboxID]; placed {
			continue
		}
		done, err := s.stopDeletedUnprovenCopy(ctx, gen, h)
		if err != nil {
			return stopped, err
		}
		if done {
			stopped++
		}
	}
	return stopped, nil
}

// stopDeletedUnprovenCopy stops h's copy under the lifecycle lock, after
// it reads the hold and the row again with closePlacedUnprovenHold's
// checks: the hold is still open, unproven, under gen and of h's lifetime,
// and the row is still that lifetime and may still act. Every path that
// starts, stops or ends the copy takes the same lock. A node that has seen
// another cell id since the pass began acts on nothing.
//
// A copy whose stop would lose its files keeps running, as on a node the
// cell deleted (stopLosesFiles): a confidential copy whose disk key lives
// only in its guest, and a pod-mode copy, whose stop deletes its pod. The
// disk is the one thing the stop keeps for the admin. It is counted and
// logged on each pass.
//
// It does not wait for the lock: the next pass looks again
// (tryReconcileLock). done is false when nothing was stopped; err is a
// failed read of the hold or the row only.
func (s *Service) stopDeletedUnprovenCopy(ctx context.Context, gen string, h store.RestoreHold) (done bool, err error) {
	unlock, ok := s.tryReconcileLock(h.SandboxID, lockSkipUnprovenStop)
	if !ok {
		return false, nil
	}
	defer unlock()
	cur, open, err := s.store.RestoreHoldFor(ctx, h.SandboxID)
	if err != nil || !open || cur.State != store.RestoreHoldOpen || cur.Reason != store.RestoreHoldUnproven ||
		cur.GenerationTo != gen || cur.IncarnationID != h.IncarnationID {
		return false, err
	}
	row, err := s.store.Get(ctx, h.SandboxID)
	inc := ""
	if err == nil {
		inc, err = s.localSandboxAuditIncarnation(ctx, row)
	}
	if err != nil || inc != cur.IncarnationID {
		return false, ignoreNotFound(err)
	}
	if s.cellGenerationUnconfirmed() || !deletedCopyMayAct(row) {
		return false, nil
	}
	if s.stopLosesFiles(row) {
		clusterUnplacedRows.Add(unplacedRunningKeepsFiles, 1)
		if s.logger != nil {
			s.logger.Warn("cluster: the cell deleted this held sandbox's lifetime, but it keeps running: a stop would lose its files (a confidential sandbox whose disk key lives only in its guest, or a pod-mode sandbox); delete it from aerolvm unplaced list once its files are saved",
				"sandbox_id", h.SandboxID, "incarnation_id", h.IncarnationID, "cell_generation", gen)
		}
		return false, nil
	}
	record := s.beginSystemActionReason(ctx, h.SandboxID, systemActionClusterLifetimeDeletedStop, statusReasonLifetimeDeleted)
	_, err = s.stopSandboxLocked(ctx, h.SandboxID, stopModeManual, statusReasonLifetimeDeleted)
	if err == nil && row.Status == models.SandboxStatusStopped {
		// A stop of a stopped row keeps the row's reason. This one must
		// say why, or wake reconstruction would arm it again.
		_, err = s.store.SetStatusReasonIfStatus(ctx, h.SandboxID, models.SandboxStatusStopped, statusReasonLifetimeDeleted, nil)
	}
	record(err)
	if err != nil {
		// Counted, and the pass goes on: one copy's runtime says nothing
		// about the next one's. The next pass tries this one again.
		s.noteUnprovenRecheckFailure(fmt.Errorf("stop %s: %w", h.SandboxID, err))
		return false, nil
	}
	clusterUnplacedRows.Add(unplacedStoppedDeleted, 1)
	if s.logger != nil {
		s.logger.Warn("cluster: the cell deleted this held sandbox's lifetime; stopped it and kept its disk, and it stays held for the admin",
			"sandbox_id", h.SandboxID, "incarnation_id", h.IncarnationID, "cell_generation", gen)
	}
	return true, nil
}
