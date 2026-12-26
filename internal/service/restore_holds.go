package service

import (
	"context"
	"expvar"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
)

// The restore hold's release pass (plans/cell-generation-id.md, section
// 11.3). A reset's confirm holds every live local row (the store writes the
// holds with the id); this pass ends the holds it can prove, and gives
// every other row its reason for the admin's list:
//
//	placed on this node, same incarnation ─► owner's confirm op ─► release
//	a delete record for this incarnation  ─► release (the normal path destroys it)
//	no placement                          ─► held: unplaced
//	placed on another node                ─► held: placed_elsewhere
//	placed here, another incarnation      ─► held: other_incarnation
//	placed here, an incarnation unknown   ─► held: unknown_incarnation
//
// A failed read changes nothing: the rows stay pending and the pass goes
// again. A row with a reason stays held until the admin or a local fact
// ends it (11.5); the cell never ends it, nor does time. One more proof
// ends a remote cell's unproven hold (reason unproven, never pending): a
// strict read that places this very copy here, on a Reconcile pass
// (unproven_hold_recheck.go).

// restoreReleaseClient is the cluster client of a node that holds
// sandboxes: a worker's Agent, or a server that hosts them.
type restoreReleaseClient interface {
	CellGeneration() string
	SubscribeCellGeneration() (<-chan cluster.CellGenerationEvent, func())
	SelfNodeID() string
	RestoreReleasePlacementsByIDs(ctx context.Context, ids []string) (map[string]cluster.Placement, error)
	RestoreReleaseAuditACL(ctx context.Context, sandboxID, incarnationID string) (cluster.AuditACL, bool, error)
	RestoredConfirmSupported() bool
	ConfirmRestoredPlacements(ctx context.Context, generation string, rows []cluster.RestoredPlacementRow) error
}

var (
	// restoreReleaseJitterMax is the pass's own spread: shorter than the
	// token walk's, since the pass is cheaper and it gives failover back
	// (section 10, P3-7). Vars for tests.
	restoreReleaseJitterMax = 5 * time.Second
	// restoreReleaseRetry is the wait after a pass that left rows pending.
	restoreReleaseRetry = 30 * time.Second
)

var (
	// restoreHoldsGauge is the open holds by reason (pending, unplaced,
	// placed_elsewhere, other_incarnation, unknown_incarnation, and
	// unproven: a remote cell's row with no placement and no delete record,
	// held by the ownership replay).
	restoreHoldsGauge = expvar.NewMap("aerolvm_cluster_restore_holds")
	// restoreHoldsReleased counts the holds the pass ended, by proof.
	restoreHoldsReleased = expvar.NewMap("aerolvm_cluster_restore_holds_released_total")
	// restoreReleaseFailures counts passes that left rows pending, by
	// cause: store, read, audit, confirm, version (the control plane does
	// not apply the confirm yet); and unproven_recheck, a Reconcile pass
	// that could not check the unproven holds again.
	restoreReleaseFailures = expvar.NewMap("aerolvm_cluster_restore_release_failures_total")
)

// restoreHoldReasons are the gauge's keys, each set every publish so a
// reason that empties reads 0, not its last count.
var restoreHoldReasons = []string{
	store.RestoreHoldPending,
	store.RestoreHoldUnplaced,
	store.RestoreHoldPlacedElsewhere,
	store.RestoreHoldOtherIncarnation,
	store.RestoreHoldUnknownIncarnation,
	store.RestoreHoldUnproven,
}

// StartRestoreHoldRelease runs the release pass after each reset confirm,
// and once at start for holds an earlier boot left pending. A no-op with
// cluster mode off, and on a client with no confirm (Noop).
func (s *Service) StartRestoreHoldRelease(ctx context.Context) {
	if s == nil || !s.cfg.EnableCluster {
		return
	}
	c, ok := s.Cluster().(restoreReleaseClient)
	if !ok {
		return
	}
	events, unsubscribe := c.SubscribeCellGeneration()
	s.publishRestoreHolds(ctx)
	s.restoreHoldLoops.Go(func() { s.runRestoreHoldRelease(ctx, c, events, unsubscribe) })
	// The held list for the admin (restore_hold_report.go).
	if rc, ok := c.(restoreHoldReportClient); ok {
		s.restoreHoldLoops.Go(func() { s.runRestoreHoldReport(ctx, rc) })
	}
}

func (s *Service) runRestoreHoldRelease(ctx context.Context, c restoreReleaseClient, events <-chan cluster.CellGenerationEvent, unsubscribe func()) {
	defer unsubscribe()
	timer := time.NewTimer(restoreReleaseJitter())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, open := <-events:
			if !open {
				return
			}
			// An overflow may have hidden a reset; a pass with nothing
			// pending costs one local read.
			if ev.Reset || ev.Overflow {
				timer.Reset(restoreReleaseJitter())
			}
		case <-timer.C:
			if s.restoreHoldReleasePass(ctx, c) {
				timer.Reset(restoreReleaseRetry + restoreReleaseJitter())
			}
		}
	}
}

func restoreReleaseJitter() time.Duration {
	if restoreReleaseJitterMax <= 0 {
		return 0
	}
	return rand.N(restoreReleaseJitterMax)
}

// restoreHoldReleasePass proves the pending holds of the confirmed id, in
// batches of the confirm's size. again is true when rows stay pending for a
// reason that may pass (a failed read, a refused confirm, old servers).
func (s *Service) restoreHoldReleasePass(ctx context.Context, c restoreReleaseClient) (again bool) {
	defer s.publishRestoreHolds(ctx)
	gen := c.CellGeneration()
	if gen == "" {
		return false
	}
	holds, err := s.store.OpenRestoreHolds(ctx)
	if err != nil {
		s.noteRestoreReleaseFailure("store", err)
		return true
	}
	// A hold of an older id waits for the confirm of the newer one, which
	// writes it again under that id.
	pending := slices.DeleteFunc(holds, func(h store.RestoreHold) bool {
		return h.Reason != store.RestoreHoldPending || h.GenerationTo != gen
	})
	if len(pending) == 0 {
		return false
	}
	// Until every server applies the confirm, a proved row cannot give
	// failover back; it stays held, the safe side, and nothing is read.
	if !c.RestoredConfirmSupported() {
		restoreReleaseFailures.Add("version", 1)
		return true
	}
	self := c.SelfNodeID()
	for batch := range slices.Chunk(pending, cluster.MaxRestoredConfirmRows) {
		if ctx.Err() != nil {
			return true
		}
		ok, stop := s.restoreHoldReleaseBatch(ctx, c, gen, self, batch)
		if !ok {
			again = true
		}
		// A refused read (the leader at its bound, or no leader) ends the
		// pass: the next batch would meet the same answer.
		if stop {
			return true
		}
	}
	return again
}

// restoreHoldReleaseBatch proves one batch. ok is false when a row stays
// pending; stop when the leader's read failed.
func (s *Service) restoreHoldReleaseBatch(ctx context.Context, c restoreReleaseClient, gen, self string, batch []store.RestoreHold) (ok, stop bool) {
	ids := make([]string, len(batch))
	for i, h := range batch {
		ids[i] = h.SandboxID
	}
	placed, err := c.RestoreReleasePlacementsByIDs(ctx, ids)
	if err != nil {
		s.noteRestoreReleaseFailure("read", err)
		return false, true
	}
	ok = true
	// auditStopped: a delete-record read failed, most often a server at
	// its bound. The rest of the batch's reads would meet the same answer,
	// so their rows wait for the next pass, and the pass ends after this
	// batch (C1 review, P3-2).
	auditStopped := false
	releaseNow := map[string]string{}
	reasons := map[string]string{}
	var confirm []cluster.RestoredPlacementRow
	for _, h := range batch {
		p, found := placed[h.SandboxID]
		switch {
		case found && p.OwnerNodeID == self && h.IncarnationID != "" && p.IncarnationID == h.IncarnationID:
			// A reservation or a delete in flight goes on through its own
			// op; the confirm would not rewrite it.
			if p.IsDeleting() || p.IsReserved() {
				releaseNow[h.SandboxID] = store.RestoreHoldReleasedPlaced
				continue
			}
			confirm = append(confirm, cluster.RestoredPlacementRow{SandboxID: h.SandboxID, IncarnationID: h.IncarnationID, Version: p.Version})
		case found && p.OwnerNodeID == self && (h.IncarnationID == "" || p.IncarnationID == ""):
			// Placed here, but nothing to compare: neither proof of this
			// copy nor of another (C1 review, P3-3).
			reasons[h.SandboxID] = store.RestoreHoldUnknownIncarnation
		case found && p.OwnerNodeID == self:
			reasons[h.SandboxID] = store.RestoreHoldOtherIncarnation
		case found:
			reasons[h.SandboxID] = store.RestoreHoldPlacedElsewhere
		case h.IncarnationID == "":
			// Nothing to match a delete record to.
			reasons[h.SandboxID] = store.RestoreHoldUnplaced
		case auditStopped:
			ok = false
		default:
			acl, deleted, err := c.RestoreReleaseAuditACL(ctx, h.SandboxID, h.IncarnationID)
			if err != nil {
				s.noteRestoreReleaseFailure("audit", err)
				ok, auditStopped = false, true
				continue
			}
			if deleted && acl.IncarnationID == h.IncarnationID {
				releaseNow[h.SandboxID] = store.RestoreHoldReleasedDeleteRecord
				continue
			}
			reasons[h.SandboxID] = store.RestoreHoldUnplaced
		}
	}
	if err := s.store.SetRestoreHoldReasons(ctx, gen, reasons); err != nil {
		s.noteRestoreReleaseFailure("store", err)
		ok = false
	}
	s.releaseRestoreHolds(ctx, gen, releaseNow, &ok)
	if len(confirm) == 0 {
		return ok, auditStopped
	}
	// The confirm first: a row released before its confirm committed
	// would stay frozen on the leader with nothing left to confirm it.
	if err := c.ConfirmRestoredPlacements(ctx, gen, confirm); err != nil {
		s.noteRestoreReleaseFailure("confirm", err)
		return false, auditStopped
	}
	// A committed confirm may skip a row, and the hold still ends. Each skip
	// is safe: a row whose owner, incarnation or version changed since the
	// read was written above the cut, so it is not the restored copy; and a
	// skip under a newer id means a newer reset: the node holds every row
	// from when it sees that id until it confirms it, and the confirm holds
	// each live row again under the new id.
	proved := make(map[string]string, len(confirm))
	for _, r := range confirm {
		proved[r.SandboxID] = store.RestoreHoldReleasedPlaced
	}
	s.releaseRestoreHolds(ctx, gen, proved, &ok)
	return ok, auditStopped
}

func (s *Service) releaseRestoreHolds(ctx context.Context, gen string, release map[string]string, ok *bool) {
	if len(release) == 0 {
		return
	}
	if _, err := s.store.ReleaseRestoreHolds(ctx, gen, release); err != nil {
		s.noteRestoreReleaseFailure("store", err)
		*ok = false
		return
	}
	for _, reason := range release {
		restoreHoldsReleased.Add(reason, 1)
	}
}

func (s *Service) noteRestoreReleaseFailure(cause string, err error) {
	restoreReleaseFailures.Add(cause, 1)
	if s.logger != nil {
		s.logger.Warn("cluster: restore hold release pass left rows held; will retry", "cause", cause, "error", err)
	}
}

// publishRestoreHolds sets the gauge from the store.
func (s *Service) publishRestoreHolds(ctx context.Context) {
	counts, err := s.store.RestoreHoldCounts(ctx)
	if err != nil {
		return
	}
	for _, reason := range restoreHoldReasons {
		v := new(expvar.Int)
		v.Set(int64(counts[reason]))
		restoreHoldsGauge.Set(reason, v)
	}
}
