package service

import (
	"context"
	"expvar"
	"fmt"

	"github.com/aerol-ai/microvm/internal/store"
)

// The service side of the cell holds (the cut-off design note, 9.6). The
// store keeps the set and the fail-safe guard (store/cell_holds.go); this
// file is layer 1, the teardown gate, and layer 3, the quiet path skips.

// cellHoldSkips counts ids a cell-side path left alone because the cell has
// not decided them yet, by path. A skip, not an error: an error from inside
// Reconcile would stop the whole pass for every sandbox on the node.
var cellHoldSkips = expvar.NewMap("aerolvm_cutoff_guard_skips_total")

// Paths that skip a held id (the key of cellHoldSkips).
const (
	cellPathUnplacedRow       = "unplaced_row"
	cellPathStaleOwnership    = "stale_ownership"
	cellPathObsoletePlacement = "obsolete_placement"
	cellPathSecretRetire      = "secret_retire"
	cellPathSecretPutOutbox   = "secret_put_outbox"
	cellPathReconcileReap     = "reconcile_reap"
	cellPathRollbackPending   = "rollback_pending"
	cellPathMoveRelease       = "move_release"
	cellPathWasmMigrate       = "wasm_migrate"
)

// Local decisions: the reason a journal row records when the destroy that
// carries the act token closes it.
const (
	cellReasonUserDelete     = "user_delete"
	cellReasonAutoDelete     = "auto_delete"
	cellReasonRuntimeGone    = "runtime_gone"
	cellReasonRuntimeRemoved = "runtime_removed"
	cellReasonFleetDelete    = "fleet_delete"
	cellReasonCreateUndo     = "create_undo"
	// cellReasonAdminDelete: the admin deleted a held copy from the
	// unplaced list (restore_hold_decide.go).
	cellReasonAdminDelete = "admin_delete"
)

// cellHeld reports whether the cell has not decided id yet, so no
// cell-side path may destroy, stop, tomb or hand it off. Its per-id
// sources are kept in one in-memory set by the store, and one more source
// covers the whole node:
//   - a cut-off grant: the worker made the sandbox while its cell link was
//     cut, and its cutoff_journal row is still open (not registered);
//   - a restore hold: a reset of the cell id held the sandbox, and the
//     release pass has not yet proved the restored cell still places it
//     here (restore_holds.go; store migration 24);
//   - node-wide, every id: this node saw another cell generation id and
//     has not confirmed it (cellGenerationUnconfirmed).
//
// Memory only, so a path can ask per row.
func (s *Service) cellHeld(id string) bool {
	return s != nil && (s.store.CellHeld(id) || s.cellGenerationUnconfirmed())
}

// cellGenerationUnconfirmed is the node-wide hold of the cell generation
// rule (plans/cell-generation-id.md 2.3): an answer named another id, so
// the cell this node answers to may have been restored to an earlier point
// and its decisions may come from a history the node never saw. No
// cell-side path acts on any sandbox until the node confirms the id, which
// takes one probe of the leader. An atomic load on the cluster client;
// false with no cluster (cluster.Noop).
func (s *Service) cellGenerationUnconfirmed() bool {
	h, ok := s.Cluster().(interface{ CellGenerationUnconfirmed() bool })
	return ok && h.CellGenerationUnconfirmed()
}

// withCellLocalDecision marks ctx as a local decision to destroy (a user
// delete, a TTL, a runtime that is gone). Callers set it when they start,
// whether or not the id is held then: a hold written while the destroy is
// in flight must not refuse the row delete after the runtime is gone. A
// reason already on ctx wins, so a caller that knows better (a fleet
// delete, a create undoing itself) keeps its own.
func withCellLocalDecision(ctx context.Context, reason string) context.Context {
	if _, ok := store.CellLocalDecision(ctx); ok {
		return ctx
	}
	return store.WithCellLocalDecision(ctx, reason)
}

// cellTeardownGate is layer 1. Each teardown orchestrator calls it before
// it touches routes, the runtime, mounts, egress or secrets: the store
// guard alone would refuse only the last step, the row delete, and leave a
// half-destroyed sandbox behind.
func (s *Service) cellTeardownGate(ctx context.Context, id, orchestrator string) error {
	if !s.cellHeld(id) {
		return nil
	}
	if _, ok := store.CellLocalDecision(ctx); ok {
		return nil
	}
	return fmt.Errorf("%s: %w: %s", orchestrator, store.ErrCellHeld, id)
}

// skipCellHeld is layer 3: a cell-side path asks it per id and leaves a held
// id alone, counted by path.
func (s *Service) skipCellHeld(id, path string) bool {
	if !s.cellHeld(id) {
		return false
	}
	cellHoldSkips.Add(path, 1)
	return true
}
