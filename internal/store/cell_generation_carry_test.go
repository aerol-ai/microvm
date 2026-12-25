package store

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// TestCellGenerationCarryMigration: migration 23 is an n1Safe pair of new
// tables, it can run twice, and a new database holds no base and no carry.
func TestCellGenerationCarryMigration(t *testing.T) {
	var m23 *schemaMigration
	for i := range newerSchemaMigrations {
		if newerSchemaMigrations[i].number == 23 {
			m23 = &newerSchemaMigrations[i]
		}
	}
	if m23 == nil || !m23.n1Safe || m23.applyTx == nil || m23.name != "cell_generation_carry" {
		t.Fatalf("migration 23 = %+v, want the n1Safe applyTx cell_generation_carry", m23)
	}
	ctx := context.Background()
	st := newTestStore(t)
	for i := range 2 {
		tx, err := st.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := m23.applyTx(ctx, tx); err != nil {
			_ = tx.Rollback()
			t.Fatalf("migration 23, run %d = %v", i+1, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, err := st.CellGenerationCarryBase(ctx); ok || err != nil {
		t.Fatalf("a new database holds a base: %v, %v", ok, err)
	}
	if ids, err := st.CellGenerationCarry(ctx); len(ids) != 0 || err != nil {
		t.Fatalf("a new database carries %v, %v", ids, err)
	}
}

// TestConfirmCellGenerationWithCarryBase (plans/cell-generation-id.md,
// section 2.4): the base is written in the confirm transaction, its ids in
// order; a second reset before the walk lands keeps the older copy and the
// smaller cut, and an unknown cut wins; a confirm without a base leaves the
// stored one alone; a base without a cut is refused and confirms nothing;
// the base survives a reopen.
func TestConfirmCellGenerationWithCarryBase(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "b", "none", now, &CellGenerationCarryBase{Cursor: 9}); err == nil {
		t.Fatal("a base with no cut was taken")
	}
	if _, ok, _ := st.CellGeneration(ctx); ok {
		t.Fatal("a refused base still confirmed the id")
	}
	if _, err := st.ConfirmCellGeneration(ctx, "a", "none", now); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.CellGenerationCarryBase(ctx); ok {
		t.Fatal("a confirm with no base wrote one")
	}
	rec, err := st.ConfirmCellGenerationWithCarryBase(ctx, "b", "40", now, &CellGenerationCarryBase{Cursor: 90, Cut: "50", TokenIDs: []string{"tok_c", "tok_a"}})
	if err != nil || rec.ID != "b" {
		t.Fatalf("confirm with a base = %+v, %v", rec, err)
	}
	want := CellGenerationCarryBase{GenerationID: "b", Cursor: 90, Cut: "50", TokenIDs: []string{"tok_a", "tok_c"}, CreatedAt: now}
	if got, ok, err := st.CellGenerationCarryBase(ctx); !ok || err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("base = %+v, %v, %v; want %+v", got, ok, err, want)
	}
	// A second reset before the walk: the older copy stays, the smaller cut.
	if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "c", "30", now, &CellGenerationCarryBase{Cursor: 120, Cut: "30", TokenIDs: []string{"tok_z"}}); err != nil {
		t.Fatal(err)
	}
	want.GenerationID, want.Cut = "c", "30"
	if got, _, _ := st.CellGenerationCarryBase(ctx); !reflect.DeepEqual(got, want) {
		t.Fatalf("after a second reset: %+v, want %+v", got, want)
	}
	// A larger cut does not raise it; an unknown one wins.
	if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "d", "none", now, &CellGenerationCarryBase{Cut: "70"}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := st.CellGenerationCarryBase(ctx); got.Cut != "30" || got.GenerationID != "d" {
		t.Fatalf("a larger cut: %+v", got)
	}
	if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "e", "none", now, &CellGenerationCarryBase{Cut: CarryCutUnknown}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConfirmCellGeneration(ctx, "f", "none", now); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got, ok, _ := st.CellGenerationCarryBase(ctx); !ok || got.Cut != CarryCutUnknown || got.GenerationID != "e" || got.Cursor != 90 {
		t.Fatalf("after a reopen: %+v, %v", got, ok)
	}
}

// TestCommitCellGenerationCarry: the carry is written and the base dropped
// in one transaction; a base of a newer reset stays for its own walk; an id
// already carried is not counted twice; past the bound the first ids are
// kept and the rest counted; the carry and a release survive a reopen.
func TestCommitCellGenerationCarry(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "b", "none", now, &CellGenerationCarryBase{Cursor: 9, Cut: "5"}); err != nil {
		t.Fatal(err)
	}
	// A walk of an older reset lands after a newer one was confirmed.
	if skipped, err := st.CommitCellGenerationCarry(ctx, "a", []string{"tok_1"}, now); err != nil || skipped != 0 {
		t.Fatalf("commit = %d, %v", skipped, err)
	}
	if _, ok, _ := st.CellGenerationCarryBase(ctx); !ok {
		t.Fatal("an older walk dropped the newer reset's base")
	}
	saved := maxCellGenerationCarry
	maxCellGenerationCarry = 3
	t.Cleanup(func() { maxCellGenerationCarry = saved })
	skipped, err := st.CommitCellGenerationCarry(ctx, "b", []string{"tok_1", "tok_2", " ", "tok_3", "tok_4"}, now)
	if err != nil || skipped != 1 {
		t.Fatalf("commit = %d skipped, %v; want 1 past the bound", skipped, err)
	}
	if _, ok, _ := st.CellGenerationCarryBase(ctx); ok {
		t.Fatal("the base of the landed walk is still there")
	}
	if ids, _ := st.CellGenerationCarry(ctx); !reflect.DeepEqual(ids, []string{"tok_1", "tok_2", "tok_3"}) {
		t.Fatalf("carry = %v", ids)
	}
	if err := st.ReleaseCellGenerationCarry(ctx, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := st.ReleaseCellGenerationCarry(ctx, []string{"tok_2 ", "tok_9"}, false); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if ids, _ := st.CellGenerationCarry(ctx); !reflect.DeepEqual(ids, []string{"tok_1", "tok_3"}) {
		t.Fatalf("after a release and a reopen: %v", ids)
	}
	if err := st.ReleaseCellGenerationCarry(ctx, nil, true); err != nil {
		t.Fatal(err)
	}
	if ids, _ := st.CellGenerationCarry(ctx); len(ids) != 0 {
		t.Fatalf("after a release of all: %v", ids)
	}
}

// TestMinCarryCut: the smaller index, and anything not an index is unknown.
func TestMinCarryCut(t *testing.T) {
	for _, tc := range []struct{ a, b, want string }{
		{"30", "50", "30"},
		{"50", " 30", "30"},
		{"7", "7", "7"},
		{CarryCutUnknown, "30", CarryCutUnknown},
		{"30", CarryCutUnknown, CarryCutUnknown},
		{"none", "30", CarryCutUnknown},
		{"", "", CarryCutUnknown},
	} {
		if got := minCarryCut(tc.a, tc.b); got != tc.want {
			t.Errorf("minCarryCut(%q, %q) = %q, want %q", tc.a, tc.b, got, tc.want)
		}
	}
}

// TestCellGenerationCarryErrors: a closed store, and a corrupt base row,
// are errors, never an empty answer the node would act on.
func TestCellGenerationCarryErrors(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now()
	if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "a", "none", now, &CellGenerationCarryBase{Cut: "3"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE cell_generation_carry_base SET cursor = 'x'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CellGenerationCarryBase(ctx); err == nil {
		t.Fatal("a corrupt base read as fine")
	}
	if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "b", "none", now, &CellGenerationCarryBase{Cut: "3"}); err == nil {
		t.Fatal("a confirm over a corrupt base went ahead")
	}
	if g, _, _ := st.CellGeneration(ctx); g.ID != "a" {
		t.Fatalf("a failed base write still confirmed %q", g.ID)
	}
	if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "b", "none", now, &CellGenerationCarryBase{Cut: " "}); err == nil {
		t.Fatal("a base with no cut was stored")
	}
	// A row the store never writes (no token id) fails the read, not the
	// node's start with a half carry.
	if _, err := st.db.ExecContext(ctx, `INSERT INTO cell_generation_carry (token_id, generation_id, added_at) VALUES (NULL, 'a', ?)`, now.UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CellGenerationCarry(ctx); err == nil {
		t.Fatal("a carry row with no id read as fine")
	}
	if _, err := st.db.ExecContext(ctx, `DROP TABLE cell_generation_carry`); err != nil {
		t.Fatal(err)
	}
	if err := st.ReleaseCellGenerationCarry(ctx, []string{"tok_1"}, false); err == nil {
		t.Fatal("a release with no carry table went ahead")
	}
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = tx.Rollback()
	if err := createCellGenerationCarryTables(ctx, tx); err == nil {
		t.Fatal("the migration ran on a finished transaction")
	}
	// No base (an adopt, or a node with no token copy): the id alone.
	if g, err := st.ConfirmCellGenerationWithCarryBase(ctx, "c", "none", now, nil); err != nil || g.ID != "c" {
		t.Fatalf("a confirm with no base: %+v, %v", g, err)
	}
	_ = st.Close()
	if _, _, err := st.CellGenerationCarryBase(ctx); err == nil {
		t.Fatal("a closed store read a base")
	}
	if _, err := st.CellGenerationCarry(ctx); err == nil {
		t.Fatal("a closed store read the carry")
	}
	if _, err := st.CommitCellGenerationCarry(ctx, "a", []string{"tok_1"}, now); err == nil {
		t.Fatal("a closed store committed a carry")
	}
	if err := st.ReleaseCellGenerationCarry(ctx, []string{"tok_1"}, false); err == nil {
		t.Fatal("a closed store released an id")
	}
	if err := st.ReleaseCellGenerationCarry(ctx, nil, true); err == nil {
		t.Fatal("a closed store released all")
	}
}
