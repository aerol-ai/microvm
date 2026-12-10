package service

import (
	"context"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// When a template's snapshot was last saved, as a fresh boot of an old
// stop compares it with the sandbox's creation
// (internal/runtime/firecracker kept_boot.go): the recorded time; for a
// row saved before it was recorded, the build's ready time when the build's
// files are still the row's, or updated_at once a rebuild or a save again
// named new ones.
func TestTemplateSnapshotSavedAt(t *testing.T) {
	ready := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	updated := ready.Add(48 * time.Hour)
	saved := ready.Add(24 * time.Hour)
	for _, tc := range []struct {
		name string
		tpl  *models.Template
		want time.Time
	}{
		{"nil", nil, time.Time{}},
		{"recorded", &models.Template{SnapshotSavedAt: &saved, ReadyAt: &ready, UpdatedAt: updated,
			SnapshotMemoryPath: "/t/a/snapshot.k1.memory"}, saved},
		{"not recorded, the build's files", &models.Template{ReadyAt: &ready, UpdatedAt: updated,
			SnapshotMemoryPath: "/t/a/" + snapshotMemoryFilename}, ready},
		{"not recorded, no snapshot files", &models.Template{ReadyAt: &ready, UpdatedAt: updated}, ready},
		{"not recorded, saved again under a new name", &models.Template{ReadyAt: &ready, UpdatedAt: updated,
			SnapshotMemoryPath: "/t/a/snapshot.k1.memory"}, updated},
		{"not recorded, never ready", &models.Template{UpdatedAt: updated,
			SnapshotMemoryPath: "/t/a/" + snapshotMemoryFilename}, time.Time{}},
	} {
		if got := TemplateSnapshotSavedAt(tc.tpl); !got.Equal(tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A save again (the start-up sweep's, resaveTemplateSnapshot) moves the
// snapshot's save time past the moment before it, and leaves ready_at as
// the build set it: template retirement reads ready_at.
func TestResaveMovesTheSnapshotSaveTimeNotTheReadyTime(t *testing.T) {
	setTemplateGOARCH(t, "amd64")
	ctx := context.Background()
	svc, st, templatesDir := newHealthHarness(t)
	tpl := seedTemplateSavedWith(t, st, templatesDir, "tpl-saved", "on") // node hides: needs a re-save
	if tpl.ReadyAt == nil {
		t.Fatal("seeded template has no ready time")
	}
	readyAt := *tpl.ReadyAt
	svc.SetTemplateSnapshotter(&fakeTemplateSnapshotter{rootOverlay: true, nestedVirt: "off"})
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})
	before := time.Now().UTC()
	if err := svc.resaveTemplateSnapshot(ctx, tpl); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetTemplate(ctx, tpl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if saved := TemplateSnapshotSavedAt(got); saved.Before(before) {
		t.Fatalf("save time %v, want at or after the save again (%v)", saved, before)
	}
	if got.ReadyAt == nil || !got.ReadyAt.Equal(readyAt) {
		t.Fatalf("ready_at %v, want the build's %v", got.ReadyAt, readyAt)
	}
}
