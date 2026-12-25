package store

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestCellGenerationMigration: migration 22 is an n1Safe new table, it can
// run twice, and an open of an older database creates it with no row.
func TestCellGenerationMigration(t *testing.T) {
	var m22 *schemaMigration
	for i := range newerSchemaMigrations {
		if newerSchemaMigrations[i].number == 22 {
			m22 = &newerSchemaMigrations[i]
		}
	}
	if m22 == nil || !m22.n1Safe || m22.applyTx == nil || m22.name != "cell_generation" {
		t.Fatalf("migration 22 = %+v, want the n1Safe applyTx cell_generation", m22)
	}
	st := newTestStore(t)
	for i := range 2 {
		tx, err := st.db.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := m22.applyTx(context.Background(), tx); err != nil {
			_ = tx.Rollback()
			t.Fatalf("migration 22, run %d = %v", i+1, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, err := st.CellGeneration(context.Background()); ok || err != nil {
		t.Fatalf("a new database holds an id: %v, %v", ok, err)
	}
}

// TestConfirmCellGeneration: the confirmed id, its root cut, and the ids
// before it, newest first and capped; a repeat changes only the root cut;
// an id confirmed again leaves Recent; the record survives a reopen (it is
// in the database a backup carries).
func TestConfirmCellGeneration(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	if _, err := st.ConfirmCellGeneration(ctx, " ", "none", now); err == nil {
		t.Fatal("an empty id was taken")
	}
	if _, err := st.ConfirmCellGeneration(ctx, "a", "", now); err == nil {
		t.Fatal("an empty root cut was taken")
	}
	steps := []struct {
		id, root string
		recent   []string
	}{
		{"a", "none", nil},
		{"a", "40", nil},
		{"b", "40", []string{"a"}},
		{"c", "40", []string{"b", "a"}},
		{"d", "unknown", []string{"c", "b", "a"}},
		{"e", "12", []string{"d", "c", "b", "a"}},
		{"f", "12", []string{"e", "d", "c", "b"}},
		{"d", "12", []string{"f", "e", "c", "b"}},
	}
	for i, s := range steps {
		got, err := st.ConfirmCellGeneration(ctx, s.id, s.root, now.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		read, ok, err := st.CellGeneration(ctx)
		if err != nil || !ok {
			t.Fatalf("step %d read: %v, %v", i, ok, err)
		}
		if read.ID != s.id || read.RootCut != s.root || !reflect.DeepEqual(read.Recent, s.recent) || !read.UpdatedAt.Equal(got.UpdatedAt) {
			t.Fatalf("step %d: read %+v, want id %s root %s recent %v", i, read, s.id, s.root, s.recent)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if g, ok, err := st.CellGeneration(ctx); err != nil || !ok || g.ID != "d" || strings.Join(g.Recent, ",") != "f,e,c,b" {
		t.Fatalf("after reopen = %+v, %v, %v", g, ok, err)
	}
}

// TestCellGenerationReadErrors: a closed store and a corrupt recent list
// are errors, never an empty answer the node would act on.
func TestCellGenerationReadErrors(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	if _, err := st.ConfirmCellGeneration(ctx, "a", "none", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE cell_generation SET recent_json = '{'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CellGeneration(ctx); err == nil {
		t.Fatal("a corrupt recent list read as fine")
	}
	if _, err := st.ConfirmCellGeneration(ctx, "b", "none", time.Now()); err == nil {
		t.Fatal("a confirm over a corrupt row went ahead")
	}
	_ = st.Close()
	if _, _, err := st.CellGeneration(ctx); err == nil {
		t.Fatal("a closed store read as fine")
	}
	if _, err := st.ConfirmCellGeneration(ctx, "b", "none", time.Now()); err == nil {
		t.Fatal("a closed store confirmed")
	}
}
