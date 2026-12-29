package store

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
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
	if _, ok, err := st.CellGenerationCarryBase(ctx, "a"); ok || err != nil {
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
	if _, ok, _ := st.CellGenerationCarryBase(ctx, "a"); ok {
		t.Fatal("a confirm with no base wrote one")
	}
	// A reset on a node with no copy, and no base stored: nothing.
	if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "a2", "none", now, &CellGenerationCarryBase{Cut: "45", CutOnly: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := readCarryBase(ctx, st.rdb, ""); ok {
		t.Fatal("a cut-only confirm with no base stored wrote one")
	}
	rec, err := st.ConfirmCellGenerationWithCarryBase(ctx, "b", "40", now, &CellGenerationCarryBase{Cursor: 90, Cut: "50", TokenIDs: []string{"tok_c", "tok_a"}})
	if err != nil || rec.ID != "b" {
		t.Fatalf("confirm with a base = %+v, %v", rec, err)
	}
	want := CellGenerationCarryBase{GenerationID: "b", Cursor: 90, Cut: "50", TokenIDs: []string{"tok_a", "tok_c"}, CreatedAt: now}
	if got, ok, err := st.CellGenerationCarryBase(ctx, "b"); !ok || err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("base = %+v, %v, %v; want %+v", got, ok, err, want)
	}
	// The base is keyed: another id, or none, reads nothing.
	for _, id := range []string{"a", "", " "} {
		if _, ok, err := st.CellGenerationCarryBase(ctx, id); ok || err != nil {
			t.Fatalf("base of %q = %v, %v", id, ok, err)
		}
	}
	// A second reset before the walk: the older copy stays, the smaller cut.
	if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "c", "30", now, &CellGenerationCarryBase{Cursor: 120, Cut: "30", TokenIDs: []string{"tok_z"}}); err != nil {
		t.Fatal(err)
	}
	want.GenerationID, want.Cut = "c", "30"
	if got, _, _ := st.CellGenerationCarryBase(ctx, "c"); !reflect.DeepEqual(got, want) {
		t.Fatalf("after a second reset: %+v, want %+v", got, want)
	}
	if _, ok, _ := st.CellGenerationCarryBase(ctx, "b"); ok {
		t.Fatal("the overtaken reset's walk still reads a base")
	}
	// A reset on a node with no copy (it restarted before the walk) moves
	// the stored base to the new id, with the smaller cut.
	if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "c2", "none", now, &CellGenerationCarryBase{Cut: "20", CutOnly: true}); err != nil {
		t.Fatal(err)
	}
	if got, ok, _ := st.CellGenerationCarryBase(ctx, "c2"); !ok || got.Cut != "20" || got.Cursor != 90 || !reflect.DeepEqual(got.TokenIDs, want.TokenIDs) {
		t.Fatalf("a cut-only reset: %+v, %v", got, ok)
	}
	want.Cut = "20"
	// A larger cut does not raise it; an unknown one wins.
	if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "d", "none", now, &CellGenerationCarryBase{Cut: "70"}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := st.CellGenerationCarryBase(ctx, "d"); got.Cut != "20" || got.GenerationID != "d" {
		t.Fatalf("a larger cut: %+v", got)
	}
	// A copy made under another id than the stored base's (a walk of an
	// older history) does not replace it, whatever its cut.
	if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "d2", "none", now, &CellGenerationCarryBase{
		Cursor: 300, Cut: "80", TokenIDs: []string{"tok_y"}, CopyGeneration: "c2",
	}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := st.CellGenerationCarryBase(ctx, "d2"); got.Cut != "20" || got.Cursor != 90 || !reflect.DeepEqual(got.TokenIDs, want.TokenIDs) {
		t.Fatalf("a copy of another history replaced the base: %+v", got)
	}
	// A copy made under the stored base's own id: that base's walk landed
	// and its drop failed. The newer copy and the new cut replace it, with
	// no smaller cut kept (review P2-C on #2117).
	if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "d3", "none", now, &CellGenerationCarryBase{
		Cursor: 300, Cut: "80", TokenIDs: []string{"tok_y"}, CopyGeneration: "d2",
	}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := st.CellGenerationCarryBase(ctx, "d3"); got.Cut != "80" || got.Cursor != 300 || !reflect.DeepEqual(got.TokenIDs, []string{"tok_y"}) {
		t.Fatalf("a landed base was kept: %+v", got)
	}
	// A cut-only reset names no copy, so it never counts a base as landed.
	if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "d4", "none", now, &CellGenerationCarryBase{Cut: "90", CutOnly: true, CopyGeneration: "d3"}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := st.CellGenerationCarryBase(ctx, "d4"); got.Cut != "80" || got.Cursor != 300 {
		t.Fatalf("a cut-only reset: %+v", got)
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
	if got, ok, _ := readCarryBase(ctx, st.rdb, ""); !ok || got.Cut != CarryCutUnknown || got.GenerationID != "e" || got.Cursor != 300 {
		t.Fatalf("after a reopen: %+v, %v", got, ok)
	}
}

// TestCommitCellGenerationCarry: the carry is written only while the
// walk's base is stored, and the base stays until the walk landed (review
// P2-A on #2117); a walk whose base a newer reset moved commits nothing
// and drops nothing; an id already carried is not counted twice; past the
// bound the first ids are kept and the rest counted; the carry and a
// release survive a reopen.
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
	for _, gen := range []string{"a", ""} {
		if _, err := st.CommitCellGenerationCarry(ctx, gen, []string{"tok_1"}, nil, now); !errors.Is(err, ErrCarryBaseGone) {
			t.Fatalf("commit for %q = %v, want ErrCarryBaseGone", gen, err)
		}
	}
	if err := st.DropCellGenerationCarryBase(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.CellGenerationCarryBase(ctx, "b"); !ok {
		t.Fatal("an older walk dropped the newer reset's base")
	}
	if ids, _ := st.CellGenerationCarry(ctx); len(ids) != 0 {
		t.Fatalf("an older walk committed %v", ids)
	}
	saved := maxCellGenerationCarry
	maxCellGenerationCarry = 3
	t.Cleanup(func() { maxCellGenerationCarry = saved })
	skipped, err := st.CommitCellGenerationCarry(ctx, "b", []string{"tok_1", "tok_2", " ", "tok_3", "tok_4"}, nil, now)
	if err != nil || skipped != 1 {
		t.Fatalf("commit = %d skipped, %v; want 1 past the bound", skipped, err)
	}
	if _, ok, _ := st.CellGenerationCarryBase(ctx, "b"); !ok {
		t.Fatal("the commit dropped the base before its walk landed")
	}
	if err := st.DropCellGenerationCarryBase(ctx, "b"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.CellGenerationCarryBase(ctx, "b"); ok {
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
// TestCommitCellGenerationCarryDropsUnheldFirst (#2122): with held set, a
// commit drops the carried ids the walk's list no longer holds before it
// adds, in the same transaction, so they free their room under the bound.
// Without held (the old commit), they keep it and the new ids are skipped.
// A commit refused for its base, or one whose drop fails, drops nothing.
func TestCommitCellGenerationCarryDropsUnheldFirst(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	saved := maxCellGenerationCarry
	maxCellGenerationCarry = 3
	t.Cleanup(func() { maxCellGenerationCarry = saved })
	listed := func(id string) bool { return id == "tok_keep" || strings.HasPrefix(id, "tok_new") }
	// setup carries three ids (the bound) under "a", then confirms "b".
	setup := func(t *testing.T) *Store {
		st := newTestStore(t)
		if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "a", "none", now, &CellGenerationCarryBase{Cut: "3"}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.CommitCellGenerationCarry(ctx, "a", []string{"tok_old1", "tok_old2", "tok_keep"}, nil, now); err != nil {
			t.Fatal(err)
		}
		if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "b", "none", now, &CellGenerationCarryBase{Cut: "3"}); err != nil {
			t.Fatal(err)
		}
		return st
	}
	all := []string{"tok_keep", "tok_old1", "tok_old2"}
	for _, tc := range []struct {
		name    string
		gen     string
		held    func(string) bool
		plant   string
		skipped int
		want    []string
		wantErr bool
	}{
		{name: "held: the gone ids leave first", gen: "b", held: listed, want: []string{"tok_keep", "tok_new1", "tok_new2"}},
		{name: "no held: they keep their room", gen: "b", skipped: 2, want: all},
		{name: "everything still listed", gen: "b", held: func(string) bool { return true }, skipped: 2, want: all},
		{name: "refused for its base: nothing dropped", gen: "a", held: listed, want: all, wantErr: true},
		{name: "a failed drop: nothing dropped", gen: "b", held: listed, want: all, wantErr: true,
			plant: `CREATE TRIGGER planted_drop BEFORE DELETE ON cell_generation_carry BEGIN SELECT RAISE(ABORT, 'planted'); END`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := setup(t)
			if tc.plant != "" {
				if _, err := st.db.ExecContext(ctx, tc.plant); err != nil {
					t.Fatal(err)
				}
			}
			skipped, err := st.CommitCellGenerationCarry(ctx, tc.gen, []string{"tok_new1", "tok_new2"}, tc.held, now)
			if (err != nil) != tc.wantErr || skipped != tc.skipped {
				t.Fatalf("commit = %d skipped, %v", skipped, err)
			}
			if ids, err := st.CellGenerationCarry(ctx); err != nil || !reflect.DeepEqual(ids, tc.want) {
				t.Fatalf("carry = %v, %v; want %v", ids, err, tc.want)
			}
		})
	}
	t.Run("a carry row with no id fails the commit", func(t *testing.T) {
		st := setup(t)
		if _, err := st.db.ExecContext(ctx, `INSERT INTO cell_generation_carry (token_id, generation_id, added_at) VALUES (NULL, 'a', ?)`, now); err != nil {
			t.Fatal(err)
		}
		if _, err := st.CommitCellGenerationCarry(ctx, "b", []string{"tok_new1"}, listed, now); err == nil {
			t.Fatal("a commit over a carry row with no id went ahead")
		}
	})
}

// TestCommitCellGenerationCarryFailsClosed (#2122, after #2551): each step
// of a commit with held set fails the whole commit, and keeps the base for
// the next walk: a carry the drop step cannot read, one that fails part
// way through the read, and a commit SQLite refuses. The first two commit
// no new id, so only the planted step can fail them.
func TestCommitCellGenerationCarryFailsClosed(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	keepAll := func(string) bool { return true }
	for _, tc := range []struct {
		name  string
		plant []string
		ids   []string
		want  string
	}{
		{"the carry cannot be read", []string{
			`DROP TABLE cell_generation_carry`,
			`CREATE VIEW cell_generation_carry (added_at) AS SELECT 1`,
		}, nil, "no such column: token_id"},
		// The second row's abs overflows, so the read fails after a row.
		{"the carry fails part way through", []string{
			`DROP TABLE cell_generation_carry`,
			`CREATE VIEW cell_generation_carry (token_id) AS
				SELECT CASE WHEN n = 1 THEN 'tok_1' ELSE abs(-9223372036854775807 - (n - 1)) END
				FROM (SELECT 1 AS n UNION ALL SELECT 2)`,
		}, nil, "integer overflow"},
		// A deferred foreign key is checked only at commit.
		{"SQLite refuses the commit", []string{
			`DROP TABLE cell_generation_carry`,
			`CREATE TABLE planted_parent (id TEXT PRIMARY KEY)`,
			`CREATE TABLE cell_generation_carry (token_id TEXT PRIMARY KEY,
				generation_id TEXT NOT NULL REFERENCES planted_parent (id) DEFERRABLE INITIALLY DEFERRED,
				added_at DATETIME NOT NULL)`,
		}, []string{"tok_1"}, "FOREIGN KEY constraint failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newTestStore(t)
			if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "a", "none", now, &CellGenerationCarryBase{Cut: "3"}); err != nil {
				t.Fatal(err)
			}
			for _, q := range tc.plant {
				if _, err := st.db.ExecContext(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			_, err := st.CommitCellGenerationCarry(ctx, "a", tc.ids, keepAll, now)
			if err == nil || errors.Is(err, ErrCarryBaseGone) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("commit = %v, want an error with %q", err, tc.want)
			}
			if _, ok, err := st.CellGenerationCarryBase(ctx, "a"); err != nil || !ok {
				t.Fatalf("a failed commit lost the base: %v, %v", ok, err)
			}
		})
	}
}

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
// The write steps fail closed: a base that cannot be written confirms
// nothing, and a carry that cannot be counted or written commits nothing
// and keeps the base for the next walk.
func TestCellGenerationCarryWriteErrors(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	t.Run("the base write", func(t *testing.T) {
		st := newTestStore(t)
		if _, err := st.db.ExecContext(ctx, `CREATE TRIGGER planted_base BEFORE INSERT ON cell_generation_carry_base BEGIN SELECT RAISE(ABORT, 'planted'); END`); err != nil {
			t.Fatal(err)
		}
		if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "a", "none", now, &CellGenerationCarryBase{Cut: "3"}); err == nil || !strings.Contains(err.Error(), "carry base") {
			t.Fatalf("a failed base write = %v", err)
		}
		if g, ok, _ := st.CellGeneration(ctx); ok || g.ID != "" {
			t.Fatalf("a failed base write confirmed %+v", g)
		}
	})
	for name, sabotage := range map[string]string{
		"the count": `DROP TABLE cell_generation_carry`,
		"an insert": `CREATE TRIGGER planted_carry BEFORE INSERT ON cell_generation_carry BEGIN SELECT RAISE(ABORT, 'planted'); END`,
	} {
		t.Run(name, func(t *testing.T) {
			st := newTestStore(t)
			if _, err := st.ConfirmCellGenerationWithCarryBase(ctx, "a", "none", now, &CellGenerationCarryBase{Cut: "3", TokenIDs: []string{"tok_old"}}); err != nil {
				t.Fatal(err)
			}
			if _, err := st.db.ExecContext(ctx, sabotage); err != nil {
				t.Fatal(err)
			}
			if _, err := st.CommitCellGenerationCarry(ctx, "a", []string{"tok_1"}, nil, now); err == nil || errors.Is(err, ErrCarryBaseGone) {
				t.Fatalf("a failed carry write = %v", err)
			}
			if _, ok, err := st.CellGenerationCarryBase(ctx, "a"); err != nil || !ok {
				t.Fatalf("a failed carry write lost the base: %v, %v", ok, err)
			}
		})
	}
}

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
	if _, _, err := st.CellGenerationCarryBase(ctx, "a"); err == nil {
		t.Fatal("a corrupt base read as fine")
	}
	if _, err := st.CommitCellGenerationCarry(ctx, "a", []string{"tok_1"}, nil, now); err == nil || errors.Is(err, ErrCarryBaseGone) {
		t.Fatalf("a commit over a corrupt base = %v", err)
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
	if _, _, err := st.CellGenerationCarryBase(ctx, "a"); err == nil {
		t.Fatal("a closed store read a base")
	}
	if err := st.DropCellGenerationCarryBase(ctx, "a"); err == nil {
		t.Fatal("a closed store dropped a base")
	}
	if _, err := st.CellGenerationCarry(ctx); err == nil {
		t.Fatal("a closed store read the carry")
	}
	if _, err := st.CommitCellGenerationCarry(ctx, "a", []string{"tok_1"}, nil, now); err == nil {
		t.Fatal("a closed store committed a carry")
	}
	if err := st.ReleaseCellGenerationCarry(ctx, []string{"tok_1"}, false); err == nil {
		t.Fatal("a closed store released an id")
	}
	if err := st.ReleaseCellGenerationCarry(ctx, nil, true); err == nil {
		t.Fatal("a closed store released all")
	}
}
