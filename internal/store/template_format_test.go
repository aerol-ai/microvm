package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// formatTemplate is a ready template with a snapshot, saved with format,
// in push state pushState, pulled or built here.
func formatTemplate(t *testing.T, st *Store, id, format, pushState string, pulled bool) *models.Template {
	t.Helper()
	now := time.Now().UTC().Round(time.Second)
	tpl := &models.Template{
		ID: id, Image: "docker://alpine:3.19", Status: models.TemplateStatusReady,
		CreatedAt: now, UpdatedAt: now, HasSnapshot: true, HasOverlay: true, RootfsPath: "/t/" + id + "/rootfs.ext4",
		SnapshotMemoryPath: "/t/" + id + "/snapshot.memory", SnapshotStatePath: "/t/" + id + "/snapshot.state",
		SnapshotChecksum: "sha256:old|sha256:old", SnapshotFormat: format, PushState: pushState, Pulled: pulled,
	}
	if err := st.CreateTemplate(context.Background(), tpl); err != nil {
		t.Fatal(err)
	}
	return tpl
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
// without an error; an older database's rows read as format unknown and
// not pulled.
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
		formatTemplate(t, st, "tpl-old", "v9.0.0", "", true)
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		// Back to the previous release's shape: no columns, no record of 18.
		raw := rawDB(t, path)
		for _, stmt := range []string{
			`ALTER TABLE firecracker_templates DROP COLUMN snapshot_format`,
			`ALTER TABLE firecracker_templates DROP COLUMN snapshot_format_checksum`,
			`ALTER TABLE firecracker_templates DROP COLUMN pulled`,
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
		if err != nil || got.SnapshotFormat != "" || got.Pulled {
			t.Fatalf("an older row = %+v, %v; want format unknown, not pulled", got, err)
		}
	})
}

// The format holds only for the snapshot it was recorded with: a save by a
// release that does not record it reads as unknown. RecordTemplateSnapshotFormat
// writes it only while the row still holds that snapshot, and leaves
// updated_at as it was.
func TestTemplateSnapshotFormatFollowsItsChecksum(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	tpl := formatTemplate(t, st, "tpl-fmt", "", "", false)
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

	// A rollback's save: a new checksum, the format column untouched.
	if _, err := st.db.Exec(`UPDATE firecracker_templates SET snapshot_checksum = 'sha256:new|sha256:new' WHERE id = ?`, tpl.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.GetTemplate(ctx, tpl.ID); got.SnapshotFormat != "" {
		t.Fatalf("format %q survived a save that did not record one; want unknown", got.SnapshotFormat)
	}
	if templates, _ := st.ListTemplates(ctx); len(templates) != 1 || templates[0].SnapshotFormat != "" {
		t.Fatalf("listed = %+v, want the format unknown", templates)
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

// SwapTemplateSnapshot moves the push state of a template this node built
// from 'active' to 'pending' in its own UPDATE, when the node pushes. A
// pulled template, a node that does not push, and a row in any other push
// state keep their state. The swap records the new snapshot's format.
func TestSwapTemplateSnapshotMarksABuiltTemplateForPush(t *testing.T) {
	for _, tc := range []struct {
		name      string
		state     string
		pulled    bool
		markPush  bool
		wantState string
	}{
		{"built here, pushed before", models.TemplatePushStateActive, false, true, models.TemplatePushStatePending},
		{"pulled", models.TemplatePushStateActive, true, true, models.TemplatePushStateActive},
		{"node does not push", models.TemplatePushStateActive, false, false, models.TemplatePushStateActive},
		{"already pending", models.TemplatePushStatePending, false, true, models.TemplatePushStatePending},
		{"push in flight", models.TemplatePushStatePushing, false, true, models.TemplatePushStatePushing},
		{"push failed", models.TemplatePushStateError, false, true, models.TemplatePushStateError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st := newTestStore(t)
			tpl := formatTemplate(t, st, "tpl", "v8.0.0", tc.state, tc.pulled)
			ok, err := st.SwapTemplateSnapshot(ctx, tpl.ID, tpl.SnapshotChecksum, "/t/m2", "/t/s2", 9, "sha256:new|sha256:new", 7, "off", "v9.0.0", tc.markPush)
			if !ok || err != nil {
				t.Fatalf("swap = %v, %v", ok, err)
			}
			got, _ := st.GetTemplate(ctx, tpl.ID)
			if got.PushState != tc.wantState || got.SnapshotFormat != "v9.0.0" || got.Pulled != tc.pulled {
				t.Fatalf("after the swap: push %q format %q pulled %v; want %q, v9.0.0, %v",
					got.PushState, got.SnapshotFormat, got.Pulled, tc.wantState, tc.pulled)
			}
		})
	}
}

// A push that was running when the snapshot was saved again ends with the
// row 'pending', so the new copy is pushed too; one whose snapshot did not
// change ends 'active'. A pulled template's push ends 'active' either way.
func TestTemplatePushThatRacedASwapPushesAgain(t *testing.T) {
	for _, tc := range []struct {
		name      string
		pulled    bool
		swap      bool
		wantState string
	}{
		{"saved again during the push", false, true, models.TemplatePushStatePending},
		{"unchanged", false, false, models.TemplatePushStateActive},
		{"pulled, saved again", true, true, models.TemplatePushStateActive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st := newTestStore(t)
			formatTemplate(t, st, "tpl", "v8.0.0", models.TemplatePushStatePending, tc.pulled)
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

// RecordTemplatePull marks a pulled template, for good, and records the
// pulled snapshot's format only against the checksum the row holds.
func TestRecordTemplatePull(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	tpl := formatTemplate(t, st, "tpl", "", "", false)

	if err := st.RecordTemplatePull(ctx, tpl.ID, "sha256:other|sha256:other", "v9.0.0"); err != nil {
		t.Fatal(err)
	}
	got, _ := st.GetTemplate(ctx, tpl.ID)
	if !got.Pulled || got.SnapshotFormat != "" {
		t.Fatalf("pull of another checksum: pulled %v, format %q; want pulled, format unknown", got.Pulled, got.SnapshotFormat)
	}
	if err := st.RecordTemplatePull(ctx, tpl.ID, tpl.SnapshotChecksum, "v9.0.0"); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.GetTemplate(ctx, tpl.ID); !got.Pulled || got.SnapshotFormat != "v9.0.0" {
		t.Fatalf("after the pull: %+v", got)
	}
	if err := st.RecordTemplatePull(ctx, "tpl-missing", "c", "v9.0.0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pull of a missing template = %v, want ErrNotFound", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordTemplatePull(ctx, tpl.ID, "c", "v9.0.0"); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("a closed store = %v, want its error", err)
	}
}
