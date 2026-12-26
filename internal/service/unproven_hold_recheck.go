package service

import (
	"context"
	"errors"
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
//	  ─► their placements, one ordinary batched read  (a hint only)
//	  ─► per id the hint places here, under the lifecycle lock (an id
//	     whose lock another step holds is left for the next pass):
//	       the hold, the row and its lifetime unchanged, and a strict
//	       read places this copy here, live ─► release (placed_same_incarnation)
//
// Only the strict read closes a hold. The hint picks which ids to ask
// about: a worker's ordinary read answers "none" when it fails, and a
// server's copy may be behind, so a hint can only delay a close to the
// next pass, never cause one.
//
// Anything else leaves the hold open for the admin: no placement, a
// placement elsewhere or of another lifetime, a reservation or a delete in
// flight, an orphaned row, or a failed read. That includes a delete record
// for this lifetime. A hold ends on proof that the cell keeps this copy
// here or on a local decision, never on the cell's word that the copy is
// gone; the admin's keep answers lifetime_deleted, and the admin's delete
// destroys the copy, after which the record's wait for this node ends on
// the next confirm pass (delete_proof_confirm.go).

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
	closed := 0
	defer func() {
		if closed > 0 {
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
		for _, h := range batch {
			p, found := hint[h.SandboxID]
			if !found || !placesCopy(p, self, h.IncarnationID) {
				continue
			}
			done, err := s.closePlacedUnprovenHold(ctx, gen, h)
			if err != nil {
				// A refused strict read ends the pass: the next one would
				// meet the same answer.
				s.noteUnprovenRecheckFailure(err)
				return
			}
			if done {
				closed++
			}
		}
	}
}

// closePlacedUnprovenHold ends h once a strict read shows the cell places
// its copy here. It runs under the lifecycle lock with
// holdUnprovenLocalSandbox's checks: the hold is still open, unproven,
// under gen and of this lifetime, and the row is still this lifetime. Each
// path that ends the copy (a user's or the admin's delete, the lifetime
// timer) takes the same lock, so none can end it between the read and the
// release. done is false when anything changed or the read does not show
// the copy here.
//
// It does not wait for the lock: while another step holds it, the hold
// stays as it is and the next pass looks again (tryReconcileLock). The pass
// goes on to the next hold.
func (s *Service) closePlacedUnprovenHold(ctx context.Context, gen string, h store.RestoreHold) (done bool, err error) {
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
	placed, err := s.placesThisCopyHere(ctx, cur)
	if err != nil || !placed {
		return false, err
	}
	// The admin's keep may have ended it since the re-read (it takes no
	// lifecycle lock); then this release finds nothing and counts nothing.
	n, err := s.store.ReleaseRestoreHolds(ctx, gen, map[string]string{h.SandboxID: store.RestoreHoldReleasedPlaced})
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
