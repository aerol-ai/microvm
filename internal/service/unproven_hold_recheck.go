package service

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
)

// The second look at a remote cell's unproven holds (issue #2242). The
// ownership replay holds an unplaced row it cannot prove deleted
// (holdUnprovenLocalSandbox), and from then on it skips the row, as it
// skips every held row. So without this pass the hold stays open until the
// admin acts, even when the cell comes to place that very copy here: a
// create whose register op landed after the replay's strict read, for one.
// Each Reconcile pass, after the replay:
//
//	open unproven holds under this node's cell id   (one local read)
//	  ─► per batch: their placements, one ordinary read (a hint only)
//	  ─► the ids the hint places here, one strict read  (#2271)
//	  ─► per id it answers for, under the lifecycle lock (an id whose
//	     lock another step holds is left for the next pass): the hold,
//	     the row and its lifetime unchanged, and the strict answer places
//	     this copy here, live ─► release (placed_same_incarnation)
//
// Only the strict read closes a hold. The hint picks which ids to ask
// about: a worker's ordinary read answers "none" when it fails, and a
// server's copy may be behind, so a hint can only delay a close to the
// next pass, never cause one.
//
// The strict read runs before the lock, once per batch, so a pass sends
// the leader one strict read per batch and not one per id. That is as safe
// as a read under the lock: the lock never held the cell still. The leader
// and the other nodes change the cell's rows without this node's lock, so
// the cell could change after the read under the lock too. What the lock
// holds still is this node's own state, the hold and the row, and the
// close reads both again under it, after the strict read. A step that ran
// in between and changed the hold (a delete closes it in the transaction
// that deletes the row; a reset's confirm writes it again as pending under
// a new cell id; the admin's keep or delete ends it) is seen, and the
// close leaves the hold. The keep and a reset's confirm take no lifecycle
// lock, so either can also land after the re-read under it: the release
// then matches the hold's state and cell id, and ends nothing. It matches
// the reason too (#2296), as a backstop: the release pass writes its
// reasons only on pending holds (#2324), so no step in sandboxd changes an
// unproven hold's reason under the same cell id (#2345).
// A step that failed half way left the hold and the row as they were, and
// the release rests on a strict read that was true when it was taken: the
// same as a cell change that lands just after a read under the lock. The
// release ends only the hold. It destroys nothing, and the next replay
// reads the cell again for the row, as it does for every row.
//
// Anything else leaves the hold open for the admin: no placement, a
// placement elsewhere or of another lifetime, a reservation or a delete in
// flight, an orphaned row, or a failed read. That includes a delete record
// for this lifetime. A hold ends on proof that the cell keeps this copy
// here or on a local decision, never on the cell's word that the copy is
// gone; the admin's keep answers lifetime_deleted, and the admin's delete
// destroys the copy, after which the record's wait for this node ends on
// the next confirm pass (delete_proof_confirm.go). The pass does act on
// that record in one way (#2272): it stops the copy and keeps its disk,
// so a deleted sandbox does not run on with its credentials and its
// network while it waits for the admin (unproven_hold_stop.go).

// unprovenRecheckBatch is the most ids one hint read asks for: the
// by-ids route's batch, as the release pass reads it. A var for tests.
var unprovenRecheckBatch = cluster.MaxRestoredConfirmRows

// recheckUnprovenHolds runs the pass. A no-op with cluster mode off, in a
// flat cluster (which never opens an unproven hold), on a node with no
// cell id, and while the node has not confirmed the cell id it last saw: a
// reset's confirm holds every live row again as pending, and the release
// pass decides them then. A failure leaves every hold it did not close as
// it was, and the next pass asks again.
func (s *Service) recheckUnprovenHolds(ctx context.Context) {
	if s == nil || !s.cfg.EnableCluster || !s.cfg.OrchestratorRemote() {
		return
	}
	c := s.Cluster()
	g, ok := c.(interface{ CellGeneration() string })
	if !ok {
		return
	}
	gen := g.CellGeneration()
	if gen == "" || s.cellGenerationUnconfirmed() {
		return
	}
	holds, err := s.store.OpenRestoreHolds(ctx)
	if err != nil {
		s.noteUnprovenRecheckFailure(err)
		return
	}
	// A hold under an older id waits for the confirm of the newer one,
	// which writes it again as pending.
	held := slices.DeleteFunc(holds, func(h store.RestoreHold) bool {
		return h.Reason != store.RestoreHoldUnproven || h.GenerationTo != gen
	})
	self := c.SelfNodeID()
	closed, stopped := 0, 0
	defer func() {
		// A stop changes the list too: the copy no longer runs.
		if closed > 0 || stopped > 0 {
			s.publishRestoreHolds(ctx)
		}
	}()
	for batch := range slices.Chunk(held, unprovenRecheckBatch) {
		if ctx.Err() != nil {
			return
		}
		ids := make([]string, len(batch))
		for i, h := range batch {
			ids[i] = h.SandboxID
		}
		hint := c.PlacementsByIDs(ids)
		if hint == nil {
			// A worker's failed batch read: every id in it waits for the
			// next pass, and so would the next batch's.
			s.noteUnprovenRecheckFailure(errors.New("the placement read failed"))
			return
		}
		var asked, rest []store.RestoreHold
		for _, h := range batch {
			if p, found := hint[h.SandboxID]; found && placesCopy(p, self, h.IncarnationID) {
				asked = append(asked, h)
			} else {
				rest = append(rest, h)
			}
		}
		if len(asked) > 0 {
			strict, err := strictHoldPlacements(ctx, c, asked)
			if err != nil {
				// A refused strict read ends the pass and closes nothing: the
				// next batch would meet the same answer.
				s.noteUnprovenRecheckFailure(err)
				return
			}
			for _, h := range asked {
				p, found := strict[h.SandboxID]
				if !found {
					continue
				}
				done, err := s.closePlacedUnprovenHold(ctx, gen, h, p)
				if err != nil {
					// A failed read of the hold or the row ends the pass: the
					// next one would meet the same store.
					s.noteUnprovenRecheckFailure(err)
					return
				}
				if done {
					closed++
				}
			}
		}
		// The rest: a copy the cell does not place here may be one whose
		// lifetime it deleted, which is stopped (unproven_hold_stop.go).
		n, err := s.stopDeletedUnprovenCopies(ctx, c, gen, rest)
		stopped += n
		if err != nil {
			s.noteUnprovenRecheckFailure(err)
			return
		}
	}
}

// strictHoldPlacements is one strict read of the cell's rows for the
// holds' ids.
func strictHoldPlacements(ctx context.Context, c cluster.Client, holds []store.RestoreHold) (map[string]cluster.Placement, error) {
	ids := make([]string, len(holds))
	for i, h := range holds {
		ids[i] = h.SandboxID
	}
	placements, err := cluster.StrictPlacementsByIDs(ctx, c, ids)
	if err != nil {
		return nil, fmt.Errorf("unproven holds: read the cell for %d ids: %w", len(ids), err)
	}
	return placements, nil
}

// closePlacedUnprovenHold ends h when strict, the cell's row for h by a
// strict read, places h's copy here, live. strict must come from a strict
// read: no other answer closes a hold. The read ran before the lock (see
// the file comment for why that is safe); the close then reads the hold
// and the row again under the lifecycle lock, with
// holdUnprovenLocalSandbox's checks: the hold is still open, unproven,
// under gen and of h's lifetime, and the row is still that lifetime. Each
// path that ends the copy (a user's or the admin's delete, the lifetime
// timer) takes the same lock, so none can end it between the re-read and
// the release; the admin's keep and the release pass's reason write do
// not, and the release matches the reason so neither is overrun. done is
// false when anything changed or strict does not show the copy here.
//
// It does not wait for the lock: while another step holds it, the hold
// stays as it is and the next pass looks again (tryReconcileLock). The pass
// goes on to the next hold.
func (s *Service) closePlacedUnprovenHold(ctx context.Context, gen string, h store.RestoreHold, strict cluster.Placement) (done bool, err error) {
	unlock, ok := s.tryReconcileLock(h.SandboxID, lockSkipUnprovenRecheck)
	if !ok {
		return false, nil
	}
	defer unlock()
	cur, open, err := s.store.RestoreHoldFor(ctx, h.SandboxID)
	if err != nil || !open || cur.State != store.RestoreHoldOpen || cur.Reason != store.RestoreHoldUnproven ||
		cur.GenerationTo != gen || cur.IncarnationID != h.IncarnationID {
		return false, err
	}
	// The hold pins the lifetime on its own today (the store opens it only
	// for the row's own incarnation, never changes a row's incarnation in
	// place, and closes it in the transaction that deletes the row). The
	// row is read again anyway, as the hold's own pass does, and must be
	// the hold's lifetime: the release must never rest on a hold that
	// outlived its row.
	row, err := s.store.Get(ctx, h.SandboxID)
	inc := ""
	if err == nil {
		inc, err = s.localSandboxAuditIncarnation(ctx, row)
	}
	if err != nil || inc != cur.IncarnationID {
		return false, ignoreNotFound(err)
	}
	if !placesCopy(strict, s.Cluster().SelfNodeID(), h.IncarnationID) {
		return false, nil
	}
	// The hold can change since the re-read, as no step below takes the
	// lifecycle lock. The admin's keep may have ended it, and a reset's
	// confirm may have written it as pending under a new cell id; the
	// release matches gen, so it then finds nothing. No step in sandboxd
	// changes an open hold's reason under gen itself: the release pass
	// writes its reasons only on pending holds (#2324), and a reset's
	// confirm never reaches the store under the id the node holds
	// (nodeCellGeneration.confirmWith returns first). The release still
	// matches the reason (#2296), as a backstop: it ends only a hold that
	// is still unproven, and otherwise finds nothing and counts nothing.
	// The tests reach it by calling the store's ConfirmCellGenerationReset
	// again under the same id.
	n, err := s.store.ReleaseRestoreHoldsHeldAs(ctx, gen, store.RestoreHoldUnproven, map[string]string{h.SandboxID: store.RestoreHoldReleasedPlaced})
	if err != nil || n == 0 {
		return false, err
	}
	restoreHoldsReleased.Add(store.RestoreHoldReleasedPlaced, 1)
	if s.logger != nil {
		s.logger.Info("cluster: the cell now places a held sandbox on this node; its unproven hold ends",
			"sandbox_id", h.SandboxID, "incarnation_id", h.IncarnationID, "cell_generation", gen)
	}
	return true, nil
}

// ignoreNotFound is err, with a row that is gone as no error: the hold
// pass leaves a missing row alone, as the replay does.
func ignoreNotFound(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

func (s *Service) noteUnprovenRecheckFailure(err error) {
	restoreReleaseFailures.Add(unprovenRecheckCause, 1)
	if s.logger != nil {
		s.logger.Warn("cluster: could not check the unproven holds again; they stay held, and the next reconcile pass asks again", "error", err)
	}
}

// unprovenRecheckCause is the pass's key in
// aerolvm_cluster_restore_release_failures_total.
const unprovenRecheckCause = "unproven_recheck"
