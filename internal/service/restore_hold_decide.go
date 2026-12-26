package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The holder's side of the admin's keep and delete
// (plans/cell-generation-id.md 11.5; internal/cluster/unplaced_decide.go).
// The leader asks; this node decides from its own hold and a strict read
// of the cell, never from the leader's word alone:
//
//	view    the copy's tenant and its spec with every secret cleared
//	kept    end the hold, once the cell places this very copy here
//	delete  destroy the copy with the act token, unless the cell places
//	        this copy here by now (a keep won the race)

var _ cluster.RestoreHoldHandler = (*Service)(nil)

// RestoreHoldAction runs one holder action for the leader, and logs it
// here whatever the answer: on a remote cell the leader is Aerol's, and
// this line is the node owner's own record of what the cell asked for,
// for whom, and what this node did.
func (s *Service) RestoreHoldAction(ctx context.Context, a cluster.RestoreHoldAction) (res cluster.RestoreHoldActionResult, err error) {
	if s == nil {
		return res, fmt.Errorf("%w: placement client unavailable", ErrClusterFinalizationUnavailable)
	}
	defer func() { s.logRestoreHoldAction(a, res, err) }()
	if err := a.Validate(); err != nil {
		return res, err
	}
	if !s.cfg.EnableCluster || s.Cluster() == nil {
		return res, fmt.Errorf("%w: placement client unavailable", ErrClusterFinalizationUnavailable)
	}
	a.SandboxID, a.IncarnationID = strings.TrimSpace(a.SandboxID), strings.TrimSpace(a.IncarnationID)
	switch a.Action {
	case cluster.RestoreHoldActionView:
		res, err = s.restoreHoldView(ctx, a)
	case cluster.RestoreHoldActionKept:
		res, err = s.restoreHoldKept(ctx, a)
	default:
		res, err = s.restoreHoldDelete(ctx, a)
	}
	if err != nil {
		return cluster.RestoreHoldActionResult{}, err
	}
	// The hold as it is now, under the list's cell id: its state, its copy
	// and its times. A hold of another id is not this call's.
	if h, ok, herr := s.store.RestoreHoldFor(ctx, a.SandboxID); herr == nil && ok && h.GenerationTo == a.Generation {
		res.Hold = restoreHoldSummary(h)
	}
	return res, nil
}

// restoreHoldSummary is h without anything of the sandbox's own.
func restoreHoldSummary(h store.RestoreHold) *cluster.RestoreHoldSummary {
	out := &cluster.RestoreHoldSummary{State: h.State, Generation: h.GenerationTo, IncarnationID: h.IncarnationID,
		Reason: h.Reason, CloseReason: h.CloseReason, HeldUnix: h.HeldAt.Unix()}
	if !h.ClosedAt.IsZero() {
		out.ClosedUnix = h.ClosedAt.Unix()
	}
	return out
}

// logRestoreHoldAction is the holder's line for one call of the cell.
func (s *Service) logRestoreHoldAction(a cluster.RestoreHoldAction, res cluster.RestoreHoldActionResult, err error) {
	if s.logger == nil {
		return
	}
	outcome, msg := res.Outcome, ""
	if err != nil {
		outcome, msg = "error", err.Error()
	}
	s.logger.Warn("cluster: restore hold action asked by the cell",
		"action", a.Action, "sandbox_id", a.SandboxID, "cell_generation", a.Generation, "incarnation_id", a.IncarnationID,
		"outcome", outcome, "error", msg, "call_id", a.CallID, "actor", a.Actor, "actor_kind", a.ActorKind)
}

// openRestoreHoldFor is the open hold of a's copy under a's id, if there
// is one. Any other hold is another decision's.
func (s *Service) openRestoreHoldFor(ctx context.Context, a cluster.RestoreHoldAction) (store.RestoreHold, bool, error) {
	h, ok, err := s.store.RestoreHoldFor(ctx, a.SandboxID)
	if err != nil || !ok {
		return store.RestoreHold{}, false, err
	}
	if h.State != store.RestoreHoldOpen || h.GenerationTo != a.Generation || h.IncarnationID != a.IncarnationID {
		return h, false, nil
	}
	return h, true, nil
}

func (s *Service) restoreHoldView(ctx context.Context, a cluster.RestoreHoldAction) (cluster.RestoreHoldActionResult, error) {
	h, open, err := s.openRestoreHoldFor(ctx, a)
	if err != nil {
		return cluster.RestoreHoldActionResult{}, err
	}
	if !open {
		return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldNotHeld}, nil
	}
	if h.Reason == store.RestoreHoldPending {
		return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldPendingAnswer}, nil
	}
	sb, err := s.store.Get(ctx, a.SandboxID)
	if errors.Is(err, store.ErrNotFound) {
		return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldNotHeld}, nil
	}
	if err != nil {
		return cluster.RestoreHoldActionResult{}, err
	}
	spec, err := s.specFromSandbox(ctx, sb)
	if err != nil {
		return cluster.RestoreHoldActionResult{}, err
	}
	// The spec as the cell keeps it for every placed sandbox: no env, no
	// registry password, no mount credentials, and no file of the
	// sandbox's. A kept row carries no more than a placed one.
	view := cluster.CutoffPlacementView{OwnerRef: sb.OwnerRef}
	if spec != nil {
		redacted := RedactClusterSecrets(*spec)
		view.Spec = &redacted
	}
	return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldHeld, View: &view}, nil
}

// restoreHoldKept ends the hold once the cell places this copy here. A
// retry after the hold ended answers closed again.
func (s *Service) restoreHoldKept(ctx context.Context, a cluster.RestoreHoldAction) (cluster.RestoreHoldActionResult, error) {
	h, open, err := s.openRestoreHoldFor(ctx, a)
	if err != nil {
		return cluster.RestoreHoldActionResult{}, err
	}
	if !open {
		if h.SandboxID != "" && h.IncarnationID == a.IncarnationID && h.GenerationTo == a.Generation &&
			(h.CloseReason == store.RestoreHoldReleasedAdminKeep || h.CloseReason == store.RestoreHoldReleasedPlaced) {
			return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldClosed}, nil
		}
		return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldNotHeld}, nil
	}
	placed, err := s.placesThisCopyHere(ctx, h)
	if err != nil {
		return cluster.RestoreHoldActionResult{}, err
	}
	if !placed {
		return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldNotPlaced}, nil
	}
	done := s.beginSystemAction(ctx, a.SandboxID, systemActionUnplacedKeep)
	// Any reason, not ReleaseRestoreHoldsHeldAs (#2296): the keep rests on
	// the admin's decision and the strict read above, not on why the hold
	// is open, so a reason the release pass writes in between changes
	// nothing it rests on. A reset in between moves the hold's cell id,
	// which this release matches.
	_, err = s.store.ReleaseRestoreHolds(ctx, h.GenerationTo, map[string]string{a.SandboxID: store.RestoreHoldReleasedAdminKeep})
	done(err)
	if err != nil {
		return cluster.RestoreHoldActionResult{}, err
	}
	restoreHoldsReleased.Add(store.RestoreHoldReleasedAdminKeep, 1)
	s.publishRestoreHolds(ctx)
	return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldClosed}, nil
}

// restoreHoldDelete destroys the held copy with the act token
// (admin_delete), which ends its hold in the row delete's own
// transaction. A retry after the copy is gone answers gone.
//
// Only this node's copy goes. When the cell places another copy (another
// node's, or another lifetime here), that copy's row, secrets and volumes
// stay, as when a node finds its copy moved (destroyStaleLocalSandbox).
// With no row in the cell, the copy goes as a user's delete does: its
// cell steps find nothing, so nothing is written there.
func (s *Service) restoreHoldDelete(ctx context.Context, a cluster.RestoreHoldAction) (cluster.RestoreHoldActionResult, error) {
	ctx = withCellLocalDecision(ctx, cellReasonAdminDelete)
	unlock, err := s.lifecycleLocks.lockCtx(ctx, a.SandboxID)
	if err != nil {
		return cluster.RestoreHoldActionResult{}, err
	}
	defer unlock()
	h, open, err := s.openRestoreHoldFor(ctx, a)
	if err != nil {
		return cluster.RestoreHoldActionResult{}, err
	}
	current, err := s.store.Get(ctx, a.SandboxID)
	if errors.Is(err, store.ErrNotFound) {
		// The delete already happened: this one's, a user's or a timer's.
		return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldGone}, nil
	}
	if err != nil {
		return cluster.RestoreHoldActionResult{}, err
	}
	if !open {
		// A live row with no open hold of this copy is not the list's.
		return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldNotHeld}, nil
	}
	if h.Reason == store.RestoreHoldPending {
		return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldPendingAnswer}, nil
	}
	inc, err := s.localSandboxAuditIncarnation(ctx, current)
	if err != nil {
		return cluster.RestoreHoldActionResult{}, err
	}
	switch {
	case h.IncarnationID != "" && inc != h.IncarnationID:
		return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldNotHeld}, nil
	case inc == "":
		// Every destroy keeps the lifetime's audit record, keyed by its id; a
		// copy with none cannot be destroyed with a record (retainSandboxAuditACL).
		return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldNoIncarnation}, nil
	}
	// The cell, read strictly, under the lock: a keep of this copy may have
	// landed since the list, and then a destroy would end a live, placed
	// sandbox. A row of this copy here that is reserved or being deleted
	// is the cell's own work in flight, and not this delete's either. The
	// copy is the row's lifetime id now (inc): a hold written before the
	// row had one carries none.
	p, placed, err := s.strictCellRow(ctx, a.SandboxID)
	if err != nil {
		return cluster.RestoreHoldActionResult{}, err
	}
	if placed && namesCopyHere(p, s.Cluster().SelfNodeID(), inc) {
		return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldPlacedHere}, nil
	}
	if s.logger != nil {
		s.logger.Warn("cluster: destroying a held sandbox: the admin deleted it from the unplaced list",
			"sandbox_id", a.SandboxID, "incarnation_id", h.IncarnationID, "reason", h.Reason, "cell_row", placed)
	}
	done := s.beginSystemAction(ctx, a.SandboxID, systemActionUnplacedDelete)
	if placed {
		var removed bool
		removed, err = s.destroyHeldCopyOnly(ctx, current, p)
		if err == nil && !removed {
			// The teardown removed nothing, so this call destroyed nothing,
			// and neither the answer nor the audit record may say so. It
			// skips a row of this very copy placed here, which was refused
			// above with the same row and id, so here another path removed
			// the copy first, or the id holds a later lifetime: gone.
			done(nil)
			return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldGone}, nil
		}
	} else {
		err = s.destroySandboxLocked(ctx, a.SandboxID)
	}
	if errors.Is(err, store.ErrNotFound) {
		done(nil)
		return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldGone}, nil
	}
	done(err)
	if err != nil {
		return cluster.RestoreHoldActionResult{}, err
	}
	s.publishRestoreHolds(ctx)
	return cluster.RestoreHoldActionResult{Outcome: cluster.RestoreHoldDestroyed}, nil
}

// destroyHeldCopyOnly removes this node's copy and leaves the cell's row,
// which names another copy, as it is. It takes the destroy lock, as an API
// destroy does before it finds its placement moved. removed is false when
// the teardown left the row.
func (s *Service) destroyHeldCopyOnly(ctx context.Context, sb *models.Sandbox, p cluster.Placement) (removed bool, err error) {
	s.cancelRestartTimer(sb.ID)
	unlock := s.destroyLocks.lock(sb.ID)
	defer unlock()
	return s.finalizeStaleLocalSandboxRemoved(ctx, sb, p, false)
}

// placesThisCopyHere reads the cell strictly: does it place h's copy on
// this node?
func (s *Service) placesThisCopyHere(ctx context.Context, h store.RestoreHold) (bool, error) {
	p, ok, err := s.strictCellRow(ctx, h.SandboxID)
	if err != nil || !ok {
		return false, err
	}
	return placesCopy(p, s.Cluster().SelfNodeID(), h.IncarnationID), nil
}

// strictCellRow is the cell's row for id by a strict read. A worker's
// ordinary read may be behind, and either answer here decides whether a
// sandbox lives.
func (s *Service) strictCellRow(ctx context.Context, id string) (cluster.Placement, bool, error) {
	placements, err := cluster.StrictPlacementsByIDs(ctx, s.Cluster(), []string{id})
	if err != nil {
		return cluster.Placement{}, false, fmt.Errorf("restore hold %s: read the cell: %w", id, err)
	}
	p, ok := placements[id]
	return p, ok, nil
}

// placesCopy: p places the copy incarnationID on node self, live.
func placesCopy(p cluster.Placement, self, incarnationID string) bool {
	return namesCopyHere(p, self, incarnationID) && !p.IsDeleting() && !p.IsReserved()
}

// namesCopyHere: p names the copy incarnationID on node self, in any state
// but orphaned. An orphaned row is the failover's to place again, so the
// held copy may go while the row stays.
func namesCopyHere(p cluster.Placement, self, incarnationID string) bool {
	return incarnationID != "" && !p.IsOrphaned() &&
		strings.TrimSpace(p.OwnerNodeID) == strings.TrimSpace(self) && strings.TrimSpace(p.IncarnationID) == incarnationID
}
