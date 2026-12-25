package daemon

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestCellGenerationStoreAdapter: the cluster client reads and writes the
// node's confirmed id through state.db, so the id survives a restart and
// a backup carries it with the rows it describes.
func TestCellGenerationStoreAdapter(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "state.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var s cluster.CellGenerationStore = cellGenerationStore{db: st}
	if _, ok, err := s.CellGeneration(ctx); err != nil || ok {
		t.Fatalf("a new database holds an id: %v %v", ok, err)
	}
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	if _, err := s.ConfirmCellGeneration(ctx, a, "none", time.Now()); err != nil {
		t.Fatal(err)
	}
	rec, err := s.ConfirmCellGeneration(ctx, b, "40", time.Now())
	if err != nil || rec.ID != b || rec.RootCut != "40" || !slices.Equal(rec.Recent, []string{a}) {
		t.Fatalf("confirm = %+v, %v", rec, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	got, ok, err := cellGenerationStore{db: st}.CellGeneration(ctx)
	if err != nil || !ok || got.ID != b || got.RootCut != "40" || !slices.Equal(got.Recent, []string{a}) {
		t.Fatalf("after reopen = %+v %v %v", got, ok, err)
	}
}

// TestCellGenerationStoreAdapterCarryBase: a reset's confirm stores the
// token carry base in state.db through the adapter (store migration 23).
func TestCellGenerationStoreAdapterCarryBase(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var s cluster.CellGenerationCarryBaseStore = cellGenerationStore{db: st}
	b := strings.Repeat("b", 32)
	rec, err := s.ConfirmCellGenerationWithCarryBase(ctx, b, "40", time.Now(), cluster.CellGenerationCarryBase{
		CellGenerationTokenCopy: cluster.CellGenerationTokenCopy{Cursor: 90, TokenIDs: []string{"tok_2", "tok_1"}}, Cut: "40",
	})
	if err != nil || rec.ID != b || rec.RootCut != "40" {
		t.Fatalf("confirm = %+v, %v", rec, err)
	}
	base, ok, err := st.CellGenerationCarryBase(ctx, b)
	if err != nil || !ok || base.GenerationID != b || base.Cursor != 90 || base.Cut != "40" || !slices.Equal(base.TokenIDs, []string{"tok_1", "tok_2"}) {
		t.Fatalf("base = %+v, %v, %v", base, ok, err)
	}
	// A reset on a node with no copy moves the base to the new id.
	c := strings.Repeat("c", 32)
	if _, err := s.ConfirmCellGenerationWithCarryBase(ctx, c, "30", time.Now(), cluster.CellGenerationCarryBase{Cut: "30", CutOnly: true}); err != nil {
		t.Fatal(err)
	}
	if base, ok, _ := st.CellGenerationCarryBase(ctx, c); !ok || base.Cut != "30" || base.Cursor != 90 {
		t.Fatalf("a cut-only reset: %+v, %v", base, ok)
	}
	// A copy made under the stored base's id replaces it: that base's walk
	// landed (review P2-C on #2117).
	d := strings.Repeat("d", 32)
	if _, err := s.ConfirmCellGenerationWithCarryBase(ctx, d, "60", time.Now(), cluster.CellGenerationCarryBase{
		CellGenerationTokenCopy: cluster.CellGenerationTokenCopy{Cursor: 200, TokenIDs: []string{"tok_9"}, Generation: c}, Cut: "60",
	}); err != nil {
		t.Fatal(err)
	}
	if base, ok, _ := st.CellGenerationCarryBase(ctx, d); !ok || base.Cut != "60" || base.Cursor != 200 {
		t.Fatalf("a landed base was kept: %+v, %v", base, ok)
	}
}

// TestCellGenerationStoreAdapterReset: a reset through the adapter holds
// the node's live sandboxes and stores the carry base with the id, in one
// write (store migrations 23 and 24).
func TestCellGenerationStoreAdapterReset(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{ID: "sb-1", Image: "alpine", Status: models.SandboxStatusStarted, CreatedAt: now, UpdatedAt: now, LastActiveAt: now}); err != nil {
		t.Fatal(err)
	}
	var s cluster.CellGenerationResetStore = cellGenerationStore{db: st}
	b := strings.Repeat("b", 32)
	rec, err := s.ConfirmCellGenerationReset(ctx, b, "40", time.Now(), cluster.CellGenerationResetWrite{
		Hold:      true,
		CarryBase: &cluster.CellGenerationCarryBase{CellGenerationTokenCopy: cluster.CellGenerationTokenCopy{Cursor: 9, TokenIDs: []string{"tok_1"}}, Cut: "40"},
	})
	if err != nil || rec.ID != b || rec.RootCut != "40" {
		t.Fatalf("confirm = %+v, %v", rec, err)
	}
	if base, ok, err := st.CellGenerationCarryBase(ctx, b); err != nil || !ok || base.Cursor != 9 {
		t.Fatalf("base = %+v, %v, %v", base, ok, err)
	}
	holds, err := st.OpenRestoreHolds(ctx)
	if err != nil || len(holds) != 1 || holds[0].SandboxID != "sb-1" || holds[0].GenerationTo != b {
		t.Fatalf("holds = %+v, %v", holds, err)
	}
	// A cut-only reset with no base stored writes none.
	c := strings.Repeat("c", 32)
	st2, err := store.Open(filepath.Join(t.TempDir(), "state2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if _, err := (cellGenerationStore{db: st2}).ConfirmCellGenerationReset(ctx, c, "30", time.Now(), cluster.CellGenerationResetWrite{
		Hold: true, CarryBase: &cluster.CellGenerationCarryBase{Cut: "30", CutOnly: true},
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st2.CellGenerationCarryBase(ctx, c); ok {
		t.Fatal("a cut-only reset with nothing stored wrote a base")
	}
}
