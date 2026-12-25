package daemon

import (
	"context"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
)

// cellGenerationStore hands the cluster client the node's confirmed cell
// generation id, kept in state.db (internal/store cell_generation.go) so a
// backup and restore of the node keeps it with the rows it describes. The
// cluster package does not import the store; this adapter is the seam.
type cellGenerationStore struct{ db *store.Store }

func (s cellGenerationStore) CellGeneration(ctx context.Context) (cluster.CellGenerationRecord, bool, error) {
	g, ok, err := s.db.CellGeneration(ctx)
	return cluster.CellGenerationRecord{ID: g.ID, Recent: g.Recent, RootCut: g.RootCut}, ok, err
}

func (s cellGenerationStore) ConfirmCellGeneration(ctx context.Context, id, rootCut string, now time.Time) (cluster.CellGenerationRecord, error) {
	g, err := s.db.ConfirmCellGeneration(ctx, id, rootCut, now)
	return cluster.CellGenerationRecord{ID: g.ID, Recent: g.Recent, RootCut: g.RootCut}, err
}

// ConfirmCellGenerationReset is the confirm of a reset: the restore holds
// (store migration 24) and the carry base, with the id, in one transaction.
func (s cellGenerationStore) ConfirmCellGenerationReset(ctx context.Context, id, rootCut string, now time.Time, w cluster.CellGenerationResetWrite) (cluster.CellGenerationRecord, error) {
	r := store.CellGenerationReset{Hold: w.Hold}
	if b := w.CarryBase; b != nil {
		r.CarryBase = &store.CellGenerationCarryBase{Cursor: b.Cursor, Cut: b.Cut, TokenIDs: b.TokenIDs, CutOnly: b.CutOnly, CopyGeneration: b.Generation}
	}
	g, err := s.db.ConfirmCellGenerationReset(ctx, id, rootCut, now, r)
	return cluster.CellGenerationRecord{ID: g.ID, Recent: g.Recent, RootCut: g.RootCut}, err
}

// ConfirmCellGenerationWithCarryBase is the confirm of a reset that also
// stores the token carry base in the same transaction (store migration 23).
func (s cellGenerationStore) ConfirmCellGenerationWithCarryBase(ctx context.Context, id, rootCut string, now time.Time, base cluster.CellGenerationCarryBase) (cluster.CellGenerationRecord, error) {
	g, err := s.db.ConfirmCellGenerationWithCarryBase(ctx, id, rootCut, now, &store.CellGenerationCarryBase{
		Cursor: base.Cursor, Cut: base.Cut, TokenIDs: base.TokenIDs, CutOnly: base.CutOnly, CopyGeneration: base.Generation,
	})
	return cluster.CellGenerationRecord{ID: g.ID, Recent: g.Recent, RootCut: g.RootCut}, err
}
