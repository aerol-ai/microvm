package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Rotation saves a stale template's snapshot again on the re-save queue
// (#148): one VM at a time, the template ready throughout, the old
// snapshot kept when a save fails, and a saved template off the stale
// list. Before, a sweep marked every stale template unhealthy at once and
// started one rebuild VM per template.

const rotationMaxAge = 30 * 24 * time.Hour

// newRotationHarness is newHealthHarness with rotation on, and the
// reconciler that reads its store.
func newRotationHarness(t *testing.T) (*Service, *store.Store, string, *TemplateRotationReconciler) {
	t.Helper()
	setTemplateGOARCH(t, "arm64") // nested virtualization is not judged here
	svc, st, templatesDir := newHealthHarness(t)
	svc.cfg.FirecrackerTemplateRotationInterval = time.Hour
	svc.cfg.FirecrackerTemplateMaxAge = rotationMaxAge
	r, err := NewTemplateRotationReconciler(TemplateRotationConfig{Interval: time.Hour, MaxAge: rotationMaxAge},
		&TemplateRotationStoreAdapter{Store: st}, svc, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil || r == nil {
		t.Fatalf("NewTemplateRotationReconciler = %v, %v", r, err)
	}
	return svc, st, templatesDir, r
}

// seedSavedTemplate is seedReadyTemplate for a template that became ready,
// and whose snapshot was saved, age ago.
func seedSavedTemplate(t *testing.T, st *store.Store, templatesDir, id string, age time.Duration) *models.Template {
	t.Helper()
	dir := filepath.Join(templatesDir, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"rootfs.ext4": "ROOTFS", snapshotMemoryFilename: "MEM", snapshotStateFilename: "STATE"}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().UTC().Add(-age)
	tpl := &models.Template{
		ID: id, Image: "docker://alpine:3.19", Status: models.TemplateStatusReady,
		RootfsPath: filepath.Join(dir, "rootfs.ext4"), RootfsSizeBytes: 6,
		SnapshotMemoryPath: filepath.Join(dir, snapshotMemoryFilename),
		SnapshotStatePath:  filepath.Join(dir, snapshotStateFilename),
		SnapshotSizeBytes:  8, SnapshotChecksum: "sha256:dead|sha256:beef", SnapshotVsockCID: 42,
		HasSnapshot: true, HasOverlay: true,
		CreatedAt: at, UpdatedAt: at, ReadyAt: &at, SnapshotSavedAt: &at,
	}
	if err := st.CreateTemplate(context.Background(), tpl); err != nil {
		t.Fatalf("CreateTemplate %s: %v", id, err)
	}
	got, err := st.GetTemplate(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// A sweep that finds many stale templates boots one VM at a time, and
// every template stays ready, with a snapshot, the whole time. A template
// saved within the max age is left alone.
func TestTemplateRotationSavesOneAtATimeAndStaysReady(t *testing.T) {
	ctx := context.Background()
	svc, st, templatesDir, r := newRotationHarness(t)
	const n = 6
	for i := range n {
		seedSavedTemplate(t, st, templatesDir, fmt.Sprintf("tpl-%d", i), 40*24*time.Hour)
	}
	fresh := seedSavedTemplate(t, st, templatesDir, "tpl-fresh", 24*time.Hour)

	var mu sync.Mutex
	var notReady []string
	gate := make(chan struct{})
	snapper := &serialSnapshotter{inner: &fakeTemplateSnapshotter{block: gate, checksum: "sha256:new|sha256:new"}}
	snapper.hook = func(req TemplateSnapshotRequest) {
		all, err := st.ListTemplates(ctx)
		if err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for _, tpl := range all {
			if tpl.Status != models.TemplateStatusReady || !tpl.HasSnapshot {
				notReady = append(notReady, fmt.Sprintf("%s %s (saving %s)", tpl.ID, tpl.Status, req.TemplateID))
			}
		}
	}
	svc.SetTemplateSnapshotter(snapper)
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})

	stats, err := r.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if stats.Scanned != n || stats.Marked != n || stats.Skipped != 0 {
		t.Fatalf("stats = %+v, want %d scanned and queued", stats, n)
	}
	for saved := 0; saved < n; saved++ {
		if !waitFor(10*time.Second, func() bool { return snapper.inFlight.Load() >= 1 }) {
			t.Fatalf("%d of %d templates saved; the next save never started", saved, n)
		}
		// Room for any other save to start alongside this one.
		waitFor(100*time.Millisecond, func() bool { return snapper.inFlight.Load() > 1 })
		gate <- struct{}{}
	}
	if !svc.WaitForTemplateRebuilds(10 * time.Second) {
		t.Fatal("the rotation saves did not finish")
	}
	if most := snapper.most.Load(); most != 1 {
		t.Fatalf("%d template VMs saved at once, want 1", most)
	}
	if snapper.inner.calls != n {
		t.Fatalf("%d saves for %d stale templates", snapper.inner.calls, n)
	}
	mu.Lock()
	if len(notReady) != 0 {
		t.Errorf("templates out of service while rotation saved: %v", notReady)
	}
	mu.Unlock()
	for i := range n {
		got, err := st.GetTemplate(ctx, fmt.Sprintf("tpl-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != models.TemplateStatusReady || got.SnapshotChecksum != "sha256:new|sha256:new" {
			t.Fatalf("tpl-%d after rotation: status %s checksum %s", i, got.Status, got.SnapshotChecksum)
		}
		if saved := TemplateSnapshotSavedAt(got); time.Since(saved) > time.Minute {
			t.Fatalf("tpl-%d snapshot saved at %v, want just now", i, saved)
		}
	}
	if got, _ := st.GetTemplate(ctx, fresh.ID); got.SnapshotChecksum != fresh.SnapshotChecksum {
		t.Fatalf("a template saved a day ago was saved again: %+v", got)
	}
}

// A rotation save that fails leaves the template ready with its old
// snapshot: same checksum, same files, no new files left behind. It stays
// on the stale list, is held off for a while like any failed save, and a
// later sweep saves it.
func TestTemplateRotationFailedSaveKeepsTheOldSnapshot(t *testing.T) {
	ctx := context.Background()
	svc, st, templatesDir, r := newRotationHarness(t)
	// A hold no slow run can outlast; the test ends it itself below.
	retry := templateResaveRetryAfter
	templateResaveRetryAfter = time.Hour
	t.Cleanup(func() { templateResaveRetryAfter = retry })
	old := seedSavedTemplate(t, st, templatesDir, "tpl-old", 40*24*time.Hour)
	snapper := &fakeTemplateSnapshotter{err: errors.New("no TAP slot"), checksum: "sha256:new|sha256:new"}
	svc.SetTemplateSnapshotter(snapper)
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})

	if stats, err := r.RunOnce(ctx); err != nil || stats.Marked != 1 {
		t.Fatalf("RunOnce = %+v, %v; want the template queued", stats, err)
	}
	if !svc.WaitForTemplateRebuilds(10*time.Second) || snapper.calls != 1 {
		t.Fatalf("the failing save did not run once (%d)", snapper.calls)
	}
	got, err := st.GetTemplate(ctx, old.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != models.TemplateStatusReady || !got.HasSnapshot || got.SnapshotChecksum != old.SnapshotChecksum ||
		got.SnapshotMemoryPath != old.SnapshotMemoryPath || got.SnapshotStatePath != old.SnapshotStatePath {
		t.Fatalf("after a failed rotation save: %+v, want the old snapshot, ready", got)
	}
	entries, err := os.ReadDir(filepath.Dir(old.RootfsPath))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("template folder holds %v after a failed save, want only the rootfs and the old snapshot", names)
	}

	// Held off: the next sweep finds it stale but does not queue it.
	if stats, _ := r.RunOnce(ctx); stats.Scanned != 1 || stats.Marked != 0 || stats.Skipped != 1 {
		t.Fatalf("sweep during the hold = %+v, want it scanned and skipped", stats)
	}
	// The hold ends, as its timer would end it.
	svc.templateResaves.Delete(old.ID)
	snapper.mu.Lock()
	snapper.err = nil
	snapper.mu.Unlock()
	if stats, err := r.RunOnce(ctx); err != nil || stats.Marked != 1 {
		t.Fatalf("sweep after the hold = %+v, %v; want the template queued", stats, err)
	}
	if !svc.WaitForTemplateRebuilds(10*time.Second) || snapper.calls != 2 {
		t.Fatalf("saves = %d, want 2", snapper.calls)
	}
	if got, _ := st.GetTemplate(ctx, old.ID); got.SnapshotChecksum != "sha256:new|sha256:new" {
		t.Fatalf("the later sweep did not save it: %+v", got)
	}
}

// Once rotation has saved a template, it is off the stale list: the next
// sweep finds nothing, and boots no VM. Its ready_at does not move (a save
// again leaves it), so the list goes by when the snapshot was saved.
func TestTemplateRotationSavedTemplateLeavesTheStaleList(t *testing.T) {
	ctx := context.Background()
	svc, st, templatesDir, r := newRotationHarness(t)
	old := seedSavedTemplate(t, st, templatesDir, "tpl-old", 40*24*time.Hour)
	snapper := &fakeTemplateSnapshotter{checksum: "sha256:new|sha256:new"}
	svc.SetTemplateSnapshotter(snapper)
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})

	adapter := &TemplateRotationStoreAdapter{Store: st}
	cutoff := time.Now().Add(-rotationMaxAge)
	if list, err := adapter.ListTemplatesReadyBefore(ctx, cutoff); err != nil || len(list) != 1 || list[0].ID != old.ID {
		t.Fatalf("stale list before = %v, %v; want %s", list, err, old.ID)
	}
	if stats, err := r.RunOnce(ctx); err != nil || stats.Marked != 1 {
		t.Fatalf("RunOnce = %+v, %v", stats, err)
	}
	if !svc.WaitForTemplateRebuilds(10*time.Second) || snapper.calls != 1 {
		t.Fatalf("saves = %d, want 1", snapper.calls)
	}
	got, err := st.GetTemplate(ctx, old.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ReadyAt == nil || !got.ReadyAt.Equal(*old.ReadyAt) {
		t.Fatalf("ready_at moved from %v to %v; this test needs it kept", old.ReadyAt, got.ReadyAt)
	}
	if list, err := adapter.ListTemplatesReadyBefore(ctx, cutoff); err != nil || len(list) != 0 {
		t.Fatalf("stale list after the save = %v, %v; want empty", list, err)
	}
	if stats, err := r.RunOnce(ctx); err != nil || stats.Scanned != 0 {
		t.Fatalf("the next sweep = %+v, %v; want nothing found", stats, err)
	}
	if !svc.WaitForTemplateRebuilds(5*time.Second) || snapper.calls != 1 {
		t.Fatalf("saves = %d after the next sweep, want still 1", snapper.calls)
	}
}

// QueueTemplateRotation's edges: no snapshotter queues nothing; a template
// saved since it was listed, a snapshot whose save time is not known, and
// a node with rotation off are not saved (the save re-checks the row).
func TestTemplateRotationEdges(t *testing.T) {
	ctx := context.Background()
	if (&Service{}).QueueTemplateRotation("tpl") {
		t.Fatal("a node with no snapshotter queued a rotation save")
	}

	svc, st, templatesDir, _ := newRotationHarness(t)
	snapper := &fakeTemplateSnapshotter{checksum: "sha256:new|sha256:new"}
	svc.SetTemplateSnapshotter(snapper)
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})

	fresh := seedSavedTemplate(t, st, templatesDir, "tpl-fresh", time.Hour)
	if !svc.QueueTemplateRotation(fresh.ID) || !svc.WaitForTemplateRebuilds(5*time.Second) || snapper.calls != 0 {
		t.Fatalf("a template saved an hour ago was saved again (%d saves)", snapper.calls)
	}

	unknown := seedSavedTemplate(t, st, templatesDir, "tpl-unknown", 40*24*time.Hour)
	unknown.SnapshotSavedAt, unknown.ReadyAt = nil, nil
	if svc.templateRotationDue(unknown, time.Now()) {
		t.Fatal("a snapshot with no known save time was judged stale")
	}

	stale := seedSavedTemplate(t, st, templatesDir, "tpl-stale", 40*24*time.Hour)
	for _, off := range []struct {
		name             string
		interval, maxAge time.Duration
	}{{"no interval", 0, rotationMaxAge}, {"no max age", time.Hour, 0}} {
		svc.cfg.FirecrackerTemplateRotationInterval, svc.cfg.FirecrackerTemplateMaxAge = off.interval, off.maxAge
		if svc.templateRotationDue(stale, time.Now()) {
			t.Fatalf("%s: rotation judged the template stale", off.name)
		}
		if !svc.QueueTemplateRotation(stale.ID) || !svc.WaitForTemplateRebuilds(5*time.Second) || snapper.calls != 0 {
			t.Fatalf("%s: rotation saved the template (%d saves)", off.name, snapper.calls)
		}
	}
	if got, _ := st.GetTemplate(ctx, stale.ID); got.SnapshotChecksum != stale.SnapshotChecksum {
		t.Fatalf("rotation off changed the template: %+v", got)
	}
}
