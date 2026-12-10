package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// formatTemplate is a ready template with a snapshot, saved with format,
// in push state pushState.
func formatTemplate(t *testing.T, st *Store, id, format, pushState string) *models.Template {
	t.Helper()
	now := time.Now().UTC().Round(time.Second)
	tpl := &models.Template{
		ID: id, Image: "docker://alpine:3.19", Status: models.TemplateStatusReady,
		CreatedAt: now, UpdatedAt: now, HasSnapshot: true, HasOverlay: true, RootfsPath: "/t/" + id + "/rootfs.ext4",
		SnapshotMemoryPath: "/t/" + id + "/snapshot.memory", SnapshotStatePath: "/t/" + id + "/snapshot.state",
		SnapshotChecksum: "sha256:old|sha256:old", SnapshotFormat: format, PushState: pushState,
	}
	if err := st.CreateTemplate(context.Background(), tpl); err != nil {
		t.Fatal(err)
	}
	return tpl
}

// restoreFromRegistry makes tpl's row what a restored owner's row is: it
// names the registry copy that its files came back from.
func restoreFromRegistry(t *testing.T, st *Store, id string) {
	t.Helper()
	if _, err := st.db.Exec(`UPDATE firecracker_templates SET registry_ref = 'registry/tpl:latest-arm64', push_digest = 'sha256:d0' WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
}

func templateMigration(t *testing.T, number int) *schemaMigration {
	t.Helper()
	for i := range newerSchemaMigrations {
		if newerSchemaMigrations[i].number == number {
			return &newerSchemaMigrations[i]
		}
	}
	t.Fatalf("no migration %d", number)
	return nil
}

// Migration 18 only adds columns, at open, and runs again over them
// without an error; an older database's rows read as format unknown.
func TestTemplateSnapshotFormatMigration(t *testing.T) {
	m18 := templateMigration(t, 18)
	if !m18.n1Safe || m18.applyTx == nil || m18.name != "template_snapshot_format" {
		t.Fatalf("migration 18 = %+v, want the n1Safe applyTx template_snapshot_format", m18)
	}

	t.Run("any other error stops the open", func(t *testing.T) {
		db := rawDB(t, filepath.Join(t.TempDir(), "no-templates.db"))
		tx, err := db.BeginTx(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := m18.applyTx(context.Background(), tx); err == nil || strings.Contains(err.Error(), "duplicate column name") {
			t.Fatalf("migration 18 on a database without templates = %v, want its error", err)
		}
	})

	t.Run("columns already there are kept", func(t *testing.T) {
		st := newTestStore(t)
		for range 2 {
			tx, err := st.db.BeginTx(context.Background(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := m18.applyTx(context.Background(), tx); err != nil {
				t.Fatalf("migration 18 over its columns = %v, want nil", err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
	})

	t.Run("an older database gets the columns, its rows read unknown", func(t *testing.T) {
		ctx := context.Background()
		path := filepath.Join(t.TempDir(), "old.db")
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		formatTemplate(t, st, "tpl-old", "v9.0.0", "")
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		// Back to the previous release's shape: no columns, no record of 18.
		raw := rawDB(t, path)
		for _, stmt := range []string{
			`ALTER TABLE firecracker_templates DROP COLUMN snapshot_format`,
			`ALTER TABLE firecracker_templates DROP COLUMN snapshot_format_checksum`,
			`DELETE FROM schema_migrations WHERE number = 18`,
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
		got, err := st.GetTemplate(ctx, "tpl-old")
		if err != nil || got.SnapshotFormat != "" {
			t.Fatalf("an older row = %+v, %v; want format unknown", got, err)
		}
	})
}

// The format holds only for the snapshot it was recorded with: a save by a
// release that does not record it (it records nested virtualization, as
// A1's save does) reads as unknown on every read path, while that save's
// nested-virtualization record still reads. RecordTemplateSnapshotFormat
// writes the format only while the row still holds that snapshot, and
// leaves updated_at as it was.
func TestTemplateSnapshotFormatFollowsItsChecksum(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	tpl := formatTemplate(t, st, "tpl-fmt", "", models.TemplatePushStatePending)
	before, err := st.GetTemplate(ctx, tpl.ID)
	if err != nil || before.SnapshotFormat != "" {
		t.Fatalf("a row saved with no format = %+v, %v", before, err)
	}

	if ok, err := st.RecordTemplateSnapshotFormat(ctx, tpl.ID, "sha256:other|sha256:other", "v9.0.0"); ok || err != nil {
		t.Fatalf("record against another checksum = %v, %v; want false, nil", ok, err)
	}
	if ok, err := st.RecordTemplateSnapshotFormat(ctx, tpl.ID, tpl.SnapshotChecksum, "v9.0.0"); !ok || err != nil {
		t.Fatalf("record = %v, %v", ok, err)
	}
	got, _ := st.GetTemplate(ctx, tpl.ID)
	if got.SnapshotFormat != "v9.0.0" || !got.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatalf("after the record: format %q, updated_at %v (was %v); want v9.0.0, unchanged", got.SnapshotFormat, got.UpdatedAt, before.UpdatedAt)
	}

	// A rollback's save: a new checksum and its nested-virtualization
	// record, the format columns untouched.
	if _, err := st.db.Exec(`UPDATE firecracker_templates SET snapshot_checksum = 'sha256:new|sha256:new',
		snapshot_nested_virt = 'on', snapshot_nested_virt_checksum = 'sha256:new|sha256:new' WHERE id = ?`, tpl.ID); err != nil {
		t.Fatal(err)
	}
	read := map[string]func() (*models.Template, error){
		"GetTemplate": func() (*models.Template, error) { return st.GetTemplate(ctx, tpl.ID) },
		"ListTemplates": func() (*models.Template, error) {
			rows, err := st.ListTemplates(ctx)
			if err != nil || len(rows) != 1 {
				t.Fatalf("listed %d, %v", len(rows), err)
			}
			return rows[0], nil
		},
		"ListTemplatesPendingPush": func() (*models.Template, error) {
			rows, err := st.ListTemplatesPendingPush(ctx)
			if err != nil || len(rows) != 1 {
				t.Fatalf("listed %d, %v", len(rows), err)
			}
			return rows[0], nil
		},
	}
	for name, get := range read {
		if got, err := get(); err != nil || got.SnapshotFormat != "" || got.SnapshotNestedVirt != "on" {
			t.Fatalf("%s after a save that did not record a format: %+v, %v; want format unknown, nested virt on", name, got, err)
		}
	}
	claimed, _, ok, err := st.ClaimTemplatePush(ctx, tpl.ID)
	if err != nil || !ok || claimed.SnapshotFormat != "" || claimed.SnapshotNestedVirt != "on" {
		t.Fatalf("claimed %+v, %v, %v; want format unknown, nested virt on", claimed, ok, err)
	}

	// No snapshot: nothing to record against.
	if _, err := st.MarkTemplateUnhealthy(ctx, tpl.ID, "rebuild"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := st.RecordTemplateSnapshotFormat(ctx, tpl.ID, "sha256:new|sha256:new", "v9.0.0"); ok {
		t.Fatal("recorded a format on a row with no snapshot")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordTemplateSnapshotFormat(ctx, tpl.ID, "x", "v9.0.0"); err == nil {
		t.Fatal("a closed store recorded without an error")
	}
}

// SwapTemplateSnapshot moves the push state from 'active' to 'pending' in
// its own UPDATE, when the node pushes: the node holds the template's row,
// so it is the template's owner, also when it got the files back from the
// registry. A node that does not push, and a row in any other push state,
// keep their state. The swap records the new snapshot's format.
func TestSwapTemplateSnapshotMarksTheTemplateForPush(t *testing.T) {
	for _, tc := range []struct {
		name      string
		state     string
		restored  bool
		markPush  bool
		wantState string
	}{
		{"pushed before", models.TemplatePushStateActive, false, true, models.TemplatePushStatePending},
		{"restored owner", models.TemplatePushStateActive, true, true, models.TemplatePushStatePending},
		{"node does not push", models.TemplatePushStateActive, false, false, models.TemplatePushStateActive},
		{"already pending", models.TemplatePushStatePending, false, true, models.TemplatePushStatePending},
		{"push in flight", models.TemplatePushStatePushing, false, true, models.TemplatePushStatePushing},
		{"push failed", models.TemplatePushStateError, false, true, models.TemplatePushStateError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st := newTestStore(t)
			tpl := formatTemplate(t, st, "tpl", "v8.0.0", tc.state)
			if tc.restored {
				restoreFromRegistry(t, st, tpl.ID)
			}
			ok, err := st.SwapTemplateSnapshot(ctx, tpl.ID, tpl.SnapshotChecksum, "/t/m2", "/t/s2", 9, "sha256:new|sha256:new", 7, "off", "v9.0.0", tc.markPush)
			if !ok || err != nil {
				t.Fatalf("swap = %v, %v", ok, err)
			}
			got, _ := st.GetTemplate(ctx, tpl.ID)
			if got.PushState != tc.wantState || got.SnapshotFormat != "v9.0.0" {
				t.Fatalf("after the swap: push %q format %q; want %q, v9.0.0", got.PushState, got.SnapshotFormat, tc.wantState)
			}
		})
	}
}

// A push that was running when the snapshot was saved again ends with the
// row 'pending', so the new copy is pushed too; one whose snapshot did not
// change ends 'active'. The same for a restored owner.
func TestTemplatePushThatRacedASwapPushesAgain(t *testing.T) {
	for _, tc := range []struct {
		name      string
		restored  bool
		swap      bool
		wantState string
	}{
		{"saved again during the push", false, true, models.TemplatePushStatePending},
		{"unchanged", false, false, models.TemplatePushStateActive},
		{"restored owner, saved again", true, true, models.TemplatePushStatePending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st := newTestStore(t)
			formatTemplate(t, st, "tpl", "v8.0.0", models.TemplatePushStatePending)
			if tc.restored {
				restoreFromRegistry(t, st, "tpl")
			}
			claimed, claimedAt, ok, err := st.ClaimTemplatePush(ctx, "tpl")
			if err != nil || !ok {
				t.Fatalf("claim = %v, %v", ok, err)
			}
			if tc.swap {
				if ok, err := st.SwapTemplateSnapshot(ctx, "tpl", claimed.SnapshotChecksum, "/t/m2", "/t/s2", 9, "sha256:new|sha256:new", 7, "off", "v9.0.0", true); !ok || err != nil {
					t.Fatalf("swap = %v, %v", ok, err)
				}
			}
			if applied, err := st.CompleteTemplatePush(ctx, "tpl", claimedAt, claimed.SnapshotChecksum, "registry/tpl:latest", "sha256:d"); !applied || err != nil {
				t.Fatalf("complete = %v, %v", applied, err)
			}
			got, _ := st.GetTemplate(ctx, "tpl")
			if got.PushState != tc.wantState || got.RegistryRef != "registry/tpl:latest" {
				t.Fatalf("after the push: %q ref %q; want %q", got.PushState, got.RegistryRef, tc.wantState)
			}
			if rows, _ := st.ListTemplatesPendingPush(ctx); (len(rows) == 1) != (tc.wantState == models.TemplatePushStatePending) {
				t.Fatalf("pending rows = %d, want the template listed only when pending", len(rows))
			}
		})
	}
}
