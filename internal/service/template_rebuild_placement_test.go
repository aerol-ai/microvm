package service

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// TestTemplateRebuildStaysInThePlacementInventory (#2537): while a ready
// template's snapshot is rebuilt, the node keeps offering the template, both
// while the rebuild waits (unhealthy) and while its VM saves (snapshotting).
// The inventory is what the capacity heartbeat gossips; placement reads a
// node that leaves a template out as an authoritative "no" unless its
// published catalogue holds the template. Before, the template left the
// list for the whole rebuild, though the node's creates could boot it.
func TestTemplateRebuildStaysInThePlacementInventory(t *testing.T) {
	svc, st, dir := newHealthHarness(t)
	tpl := seedReadyTemplate(t, st, dir, "tpl-place")
	// The seed skips ready_at. A real ready row always has it (the build's
	// ready transition stamps it), and it is what tells a rebuild's
	// snapshotting from a first build's: stamp it the same way.
	if err := st.UpdateTemplateStatus(context.Background(), tpl.ID, models.TemplateStatusReady, tpl.RootfsPath, "", tpl.RootfsSizeBytes); err != nil {
		t.Fatalf("stamp ready_at: %v", err)
	}
	snap := &fakeTemplateSnapshotter{done: make(chan struct{}, 2), block: make(chan struct{})}
	svc.SetTemplateSnapshotter(snap)
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})
	// The inventory is cached for 5 s: read it fresh each time.
	listed := func() []string {
		svc.localReadyTemplateIDsMu.Lock()
		svc.localReadyTemplateIDsExpires = time.Time{}
		svc.localReadyTemplateIDsMu.Unlock()
		ids, known := svc.LocalReadyTemplateInventory(context.Background())
		if !known {
			t.Fatal("inventory not known")
		}
		return ids
	}
	if ids := listed(); !slices.Contains(ids, tpl.ID) {
		t.Fatalf("ready template not offered: %v", ids)
	}

	if _, err := svc.RequestTemplateRebuild(context.Background(), tpl.ID); err != nil {
		t.Fatalf("RequestTemplateRebuild: %v", err)
	}
	got := waitForStatus(t, st, tpl.ID, models.TemplateStatusSnapshotting, 3*time.Second)
	if got.Status != models.TemplateStatusSnapshotting || got.HasSnapshot {
		t.Fatalf("during the rebuild: status=%s has_snapshot=%v, want snapshotting without a snapshot", got.Status, got.HasSnapshot)
	}
	if ids := listed(); !slices.Contains(ids, tpl.ID) {
		t.Errorf("template left the placement inventory while its snapshot is rebuilt: %v", ids)
	}
	// The recreate count reads it as the ready template it was.
	asReady := *got
	asReady.Status = models.TemplateStatusReady
	if templateNeedsRecreate(got) != templateNeedsRecreate(&asReady) {
		t.Errorf("templateNeedsRecreate: rebuilding %v, ready %v; want the same", templateNeedsRecreate(got), templateNeedsRecreate(&asReady))
	}

	close(snap.block)
	if !svc.WaitForTemplateRebuilds(5 * time.Second) {
		t.Fatal("rebuild did not finish")
	}
	if ids := listed(); !slices.Contains(ids, tpl.ID) {
		t.Errorf("rebuilt template not offered: %v", ids)
	}
}
