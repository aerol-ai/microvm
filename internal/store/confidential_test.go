package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

// confidentialOf reads a sandbox's stored confidential record back through
// Get.
func confidentialOf(t *testing.T, st *Store, id string) *models.SandboxConfidential {
	t.Helper()
	got, err := st.Get(context.Background(), id)
	if err != nil {
		t.Fatalf("Get(%s): %v", id, err)
	}
	return got.Confidential
}

// TestSandboxConfidentialRoundTrip: the create writes what a confidential
// sandbox got, every read returns it (Get and the list reads), and a
// sandbox that is not confidential reads nil.
func TestSandboxConfidentialRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	sealed := sampleSandbox("sb-conf")
	sealed.Runtime = models.RuntimeFirecrackerNitro
	sealed.Confidential = &models.SandboxConfidential{Profile: "sealed"}
	if err := st.Create(ctx, sealed); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := st.Create(ctx, sampleSandbox("sb-plain")); err != nil {
		t.Fatalf("Create plain: %v", err)
	}
	if got := confidentialOf(t, st, "sb-conf"); got == nil || got.Profile != "sealed" {
		t.Fatalf("Get confidential = %+v, want profile sealed", got)
	}
	if got := confidentialOf(t, st, "sb-plain"); got != nil {
		t.Fatalf("a plain sandbox reads confidential %+v, want nil", got)
	}
	all, err := st.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	byRuntime, err := st.ListByRuntime(ctx, models.RuntimeFirecrackerNitro)
	if err != nil {
		t.Fatalf("ListByRuntime: %v", err)
	}
	if len(byRuntime) != 1 || byRuntime[0].Confidential == nil || byRuntime[0].Confidential.Profile != "sealed" {
		t.Fatalf("ListByRuntime = %+v, want the one sealed sandbox", byRuntime)
	}
	byOwner, err := st.ListByOwner(ctx, sealed.OwnerRef)
	if err != nil {
		t.Fatalf("ListByOwner: %v", err)
	}
	for _, list := range [][]*models.Sandbox{all, byOwner} {
		if len(list) != 2 {
			t.Fatalf("list = %d rows, want 2", len(list))
		}
		for _, sb := range list {
			if want := sb.ID == "sb-conf"; (sb.Confidential != nil) != want {
				t.Fatalf("%s confidential = %+v", sb.ID, sb.Confidential)
			}
		}
	}
}

// TestUpsertNeverWritesConfidential: the record says what the create got,
// so only the create's INSERT writes it, as for warm. A whole-row write
// from any read keeps it, and a row Upsert makes itself has none.
func TestUpsertNeverWritesConfidential(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	sb := sampleSandbox("sb-conf")
	sb.Confidential = &models.SandboxConfidential{Profile: "sealed"}
	if err := st.Create(ctx, sb); err != nil {
		t.Fatalf("Create: %v", err)
	}
	for _, c := range []*models.SandboxConfidential{nil, {Profile: "open"}} {
		row, err := st.Get(ctx, "sb-conf")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		row.Confidential, row.Status = c, models.SandboxStatusStopped
		if err := st.Upsert(ctx, row); err != nil {
			t.Fatalf("Upsert: %v", err)
		}
		if got := confidentialOf(t, st, "sb-conf"); got == nil || got.Profile != "sealed" {
			t.Fatalf("after an Upsert from a copy with %+v: %+v, want the create's sealed", c, got)
		}
	}
	fresh := sampleSandbox("sb-upserted")
	fresh.Confidential = &models.SandboxConfidential{Profile: "sealed"}
	if err := st.Upsert(ctx, fresh); err != nil {
		t.Fatalf("Upsert a new row: %v", err)
	}
	if got := confidentialOf(t, st, "sb-upserted"); got != nil {
		t.Fatalf("a row Upsert made has confidential %+v, want none recorded", got)
	}
}

// TestSandboxConfidentialBadColumn: a column a read cannot decode fails the
// read loudly instead of reading as "not confidential".
func TestSandboxConfidentialBadColumn(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	if err := st.Create(ctx, sampleSandbox("sb-bad")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `UPDATE sandboxes SET confidential_json = '{' WHERE id = ?`, "sb-bad"); err != nil {
		t.Fatalf("corrupt: %v", err)
	}
	if _, err := st.Get(ctx, "sb-bad"); err == nil || !strings.Contains(err.Error(), "decode sandbox confidential") {
		t.Fatalf("Get of a bad column = %v, want the decode error", err)
	}
}

// TestConfidentialMigration: migration 17 adds the column with "" for older
// rows, tolerates a column that is already there, and stops the open on
// any other failure.
func TestConfidentialMigration(t *testing.T) {
	var m17 *schemaMigration
	for i := range newerSchemaMigrations {
		if newerSchemaMigrations[i].number == 17 {
			m17 = &newerSchemaMigrations[i]
		}
	}
	if m17 == nil || !m17.n1Safe || m17.applyTx == nil || m17.name != "sandbox_confidential" {
		t.Fatalf("migration 17 = %+v, want the n1Safe applyTx sandbox_confidential", m17)
	}

	t.Run("any other error stops the open", func(t *testing.T) {
		db := rawDB(t, filepath.Join(t.TempDir(), "no-sandboxes.db"))
		tx, err := db.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		defer tx.Rollback()
		if err := m17.applyTx(context.Background(), tx); err == nil || strings.Contains(err.Error(), "duplicate column name") {
			t.Fatalf("migration 17 on a database without sandboxes = %v, want its error", err)
		}
	})

	t.Run("a column already there is kept", func(t *testing.T) {
		st := newTestStore(t)
		tx, err := st.db.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		defer tx.Rollback()
		if err := m17.applyTx(context.Background(), tx); err != nil {
			t.Fatalf("migration 17 over an existing column = %v, want nil", err)
		}
	})

	t.Run("an older database gets the column, its rows read none", func(t *testing.T) {
		ctx := context.Background()
		path := filepath.Join(t.TempDir(), "old.db")
		st, err := Open(path)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if err := st.Create(ctx, sampleSandbox("sb-old")); err != nil {
			t.Fatalf("Create: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		// Back to the previous release's shape: no column, no record of 17.
		raw := rawDB(t, path)
		for _, stmt := range []string{
			`ALTER TABLE sandboxes DROP COLUMN confidential_json`,
			`DELETE FROM schema_migrations WHERE number = 17`,
		} {
			if _, err := raw.Exec(stmt); err != nil {
				t.Fatalf("%s: %v", stmt, err)
			}
		}
		st, err = Open(path)
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		if got := confidentialOf(t, st, "sb-old"); got != nil {
			t.Fatalf("an older row's confidential = %+v, want none recorded", got)
		}
	})
}
