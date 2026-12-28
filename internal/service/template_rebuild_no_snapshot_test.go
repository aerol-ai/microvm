package service

// template_rebuild_no_snapshot_test.go covers #145: an operator rebuild of a
// ready_no_snapshot template takes a new snapshot from the rootfs the
// template already has, under the same id. Concurrent requests start one
// rebuild, a failure returns the row to ready_no_snapshot with the rootfs as
// it was, and failed stays 412.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// seedNoSnapshotTemplate inserts a row the way a build leaves it when its
// snapshot step failed: a rootfs on disk, no snapshot columns, the error.
func seedNoSnapshotTemplate(t *testing.T, st *store.Store, templatesDir, id string, status models.TemplateStatus) *models.Template {
	t.Helper()
	dir := filepath.Join(templatesDir, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	rootfs := filepath.Join(dir, "rootfs.ext4")
	if err := os.WriteFile(rootfs, []byte("ROOTFS"), 0o600); err != nil {
		t.Fatalf("write rootfs: %v", err)
	}
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(rootfs, old, old); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	now := time.Now().UTC()
	tpl := &models.Template{
		ID: id, Image: "docker://alpine:3.19", Status: status,
		RootfsPath: rootfs, RootfsSizeBytes: 6,
		SnapshotError: "snapshotter: no TAP slot",
		CreatedAt:     now, UpdatedAt: now, ReadyAt: &now,
	}
	if err := st.CreateTemplate(context.Background(), tpl); err != nil {
		t.Fatalf("CreateTemplate: %v", err)
	}
	return tpl
}

func newNoSnapshotRebuildHarness(t *testing.T) (*Service, *store.Store, string) {
	t.Helper()
	svc, st, dir := newHealthHarness(t)
	svc.cfg.FirecrackerSnapshotEnabled = true
	return svc, st, dir
}

// assertRootfsUntouched: the rebuild only reads the disk that cold-boot
// creates and stopped sandboxes use. Same path, same bytes, same mtime.
func assertRootfsUntouched(t *testing.T, st *store.Store, tpl *models.Template) {
	t.Helper()
	got, err := st.GetTemplate(context.Background(), tpl.ID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	if got.RootfsPath != tpl.RootfsPath || got.RootfsSizeBytes != tpl.RootfsSizeBytes {
		t.Errorf("rootfs columns moved: %q/%d, want %q/%d", got.RootfsPath, got.RootfsSizeBytes, tpl.RootfsPath, tpl.RootfsSizeBytes)
	}
	body, err := os.ReadFile(tpl.RootfsPath)
	if err != nil || !bytes.Equal(body, []byte("ROOTFS")) {
		t.Errorf("rootfs bytes = %q, %v; want ROOTFS", body, err)
	}
	info, err := os.Stat(tpl.RootfsPath)
	if err != nil {
		t.Fatalf("stat rootfs: %v", err)
	}
	if time.Since(info.ModTime()) < 30*time.Minute {
		t.Errorf("rootfs mtime %v: it was written", info.ModTime())
	}
}

func TestRequestTemplateRebuild_NoSnapshotRebuildsFromItsRootfs(t *testing.T) {
	svc, st, dir := newNoSnapshotRebuildHarness(t)
	tpl := seedNoSnapshotTemplate(t, st, dir, "tpl-nosnap-ok", models.TemplateStatusReadyNoSnapshot)
	gaugeBefore := intValue(templateUnhealthyGauge)

	snap := &fakeTemplateSnapshotter{done: make(chan struct{}, 4), block: make(chan struct{})}
	svc.SetTemplateSnapshotter(snap)
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})

	got, err := svc.RequestTemplateRebuild(context.Background(), tpl.ID)
	if err != nil {
		t.Fatalf("RequestTemplateRebuild: %v", err)
	}
	if got.ID != tpl.ID || (got.Status != models.TemplateStatusUnhealthy && got.Status != models.TemplateStatusSnapshotting) {
		t.Errorf("answer: id=%s status=%s, want %s unhealthy or snapshotting", got.ID, got.Status, tpl.ID)
	}
	if got.RootfsPath != tpl.RootfsPath {
		t.Errorf("answer's rootfs = %q, want %q (creates cold-boot from it meanwhile)", got.RootfsPath, tpl.RootfsPath)
	}
	if g := intValue(templateUnhealthyGauge); g != gaugeBefore+1 {
		t.Errorf("unhealthy gauge during the rebuild = %d, want %d", g, gaugeBefore+1)
	}

	close(snap.block)
	if !svc.WaitForTemplateRebuilds(5 * time.Second) {
		t.Fatal("rebuild did not finish")
	}
	final, err := st.GetTemplate(context.Background(), tpl.ID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	if final.Status != models.TemplateStatusReady || !final.HasSnapshot || final.SnapshotChecksum != "sha256:dead|sha256:beef" {
		t.Errorf("after the rebuild: status=%s has_snapshot=%v checksum=%q, want ready with the new snapshot",
			final.Status, final.HasSnapshot, final.SnapshotChecksum)
	}
	if filepath.Dir(final.SnapshotMemoryPath) != filepath.Dir(tpl.RootfsPath) {
		t.Errorf("snapshot written to %q, want the template's own folder", final.SnapshotMemoryPath)
	}
	snap.mu.Lock()
	calls, req := snap.calls, snap.lastReq
	snap.mu.Unlock()
	if calls != 1 || req.RootfsPath != tpl.RootfsPath || req.TemplateID != tpl.ID {
		t.Errorf("snapshotter: calls=%d rootfs=%q id=%q, want 1 call from %q under %q", calls, req.RootfsPath, req.TemplateID, tpl.RootfsPath, tpl.ID)
	}
	assertRootfsUntouched(t, st, tpl)
	if g := intValue(templateUnhealthyGauge); g != gaugeBefore {
		t.Errorf("unhealthy gauge after the rebuild = %d, want %d", g, gaugeBefore)
	}
}

// TestRequestTemplateRebuild_NoSnapshotConcurrentCallersCollapseToOne: the
// CAS lets one of N requests start the rebuild. The others see it running:
// unhealthy (202 with the row) or snapshotting (412, as for a ready
// template's rebuild).
func TestRequestTemplateRebuild_NoSnapshotConcurrentCallersCollapseToOne(t *testing.T) {
	svc, st, dir := newNoSnapshotRebuildHarness(t)
	tpl := seedNoSnapshotTemplate(t, st, dir, "tpl-nosnap-conc", models.TemplateStatusReadyNoSnapshot)
	gaugeBefore := intValue(templateUnhealthyGauge)
	snap := &fakeTemplateSnapshotter{done: make(chan struct{}, 16), block: make(chan struct{})}
	svc.SetTemplateSnapshotter(snap)
	svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})

	const n = 16
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = svc.RequestTemplateRebuild(context.Background(), tpl.ID)
		}()
	}
	wg.Wait()
	accepted := 0
	for i, err := range errs {
		switch {
		case err == nil:
			accepted++
		case !errors.Is(err, models.ErrTemplateNotRebuildable):
			t.Errorf("caller %d: %v, want nil or ErrTemplateNotRebuildable", i, err)
		}
	}
	if accepted == 0 {
		t.Error("no caller was accepted")
	}
	if g := intValue(templateUnhealthyGauge); g != gaugeBefore+1 {
		t.Errorf("unhealthy gauge = %d, want %d (one transition)", g, gaugeBefore+1)
	}
	time.Sleep(50 * time.Millisecond)
	snap.mu.Lock()
	calls := snap.calls
	snap.mu.Unlock()
	if calls != 1 {
		t.Errorf("snapshotter calls = %d, want 1", calls)
	}
	close(snap.block)
	if !svc.WaitForTemplateRebuilds(5 * time.Second) {
		t.Fatal("rebuild did not finish")
	}
	if got := waitForStatus(t, st, tpl.ID, models.TemplateStatusReady, time.Second); got.Status != models.TemplateStatusReady {
		t.Errorf("status = %s, want ready", got.Status)
	}
}

// TestRequestTemplateRebuild_NoSnapshotFailureReturnsToNoSnapshot: a failed
// snapshot puts the row back where it was, with the new error, the rootfs
// untouched and the CID given back. A later request can try again.
func TestRequestTemplateRebuild_NoSnapshotFailureReturnsToNoSnapshot(t *testing.T) {
	svc, st, dir := newNoSnapshotRebuildHarness(t)
	tpl := seedNoSnapshotTemplate(t, st, dir, "tpl-nosnap-fail", models.TemplateStatusReadyNoSnapshot)
	gaugeBefore := intValue(templateUnhealthyGauge)
	snap := &fakeTemplateSnapshotter{err: errors.New("vmm did not start")}
	alloc := &fakeCIDAllocator{cid: 42}
	svc.SetTemplateSnapshotter(snap)
	svc.SetTemplateCIDAllocator(alloc)

	if _, err := svc.RequestTemplateRebuild(context.Background(), tpl.ID); err != nil {
		t.Fatalf("RequestTemplateRebuild: %v", err)
	}
	if !svc.WaitForTemplateRebuilds(5 * time.Second) {
		t.Fatal("rebuild did not finish")
	}
	got, err := st.GetTemplate(context.Background(), tpl.ID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	if got.Status != models.TemplateStatusReadyNoSnapshot || got.HasSnapshot || !strings.Contains(got.SnapshotError, "vmm did not start") {
		t.Errorf("after a failed rebuild: status=%s has_snapshot=%v snapshot_error=%q, want ready_no_snapshot with the new error",
			got.Status, got.HasSnapshot, got.SnapshotError)
	}
	assertRootfsUntouched(t, st, tpl)
	alloc.mu.Lock()
	released := append([]string(nil), alloc.releaseIDs...)
	alloc.mu.Unlock()
	if len(released) != 1 || released[0] != tpl.ID {
		t.Errorf("CIDs released = %v, want [%s]", released, tpl.ID)
	}
	if g := intValue(templateUnhealthyGauge); g != gaugeBefore {
		t.Errorf("unhealthy gauge = %d, want %d", g, gaugeBefore)
	}

	// The cause passed: a second request rebuilds it.
	snap.mu.Lock()
	snap.err = nil
	snap.mu.Unlock()
	if _, err := svc.RequestTemplateRebuild(context.Background(), tpl.ID); err != nil {
		t.Fatalf("second RequestTemplateRebuild: %v", err)
	}
	if !svc.WaitForTemplateRebuilds(5 * time.Second) {
		t.Fatal("second rebuild did not finish")
	}
	if got := waitForStatus(t, st, tpl.ID, models.TemplateStatusReady, time.Second); got.Status != models.TemplateStatusReady || !got.HasSnapshot {
		t.Errorf("after the retry: status=%s has_snapshot=%v, want ready with a snapshot", got.Status, got.HasSnapshot)
	}
	assertRootfsUntouched(t, st, tpl)
}

// TestRebuildTemplateSnapshot_CIDFailureSettlesTheGauge: the rebuild's
// CID-allocate failure leaves the row ready_no_snapshot, so it must take
// back the +1 the unhealthy transition added, as the snapshotter's failure
// path does. Before, each such failure left the gauge one too high.
func TestRebuildTemplateSnapshot_CIDFailureSettlesTheGauge(t *testing.T) {
	for _, start := range []models.TemplateStatus{models.TemplateStatusReadyNoSnapshot, models.TemplateStatusReady} {
		t.Run(string(start), func(t *testing.T) {
			svc, st, dir := newNoSnapshotRebuildHarness(t)
			var tpl *models.Template
			if start == models.TemplateStatusReady {
				tpl = seedReadyTemplate(t, st, dir, "tpl-cid-ready")
			} else {
				tpl = seedNoSnapshotTemplate(t, st, dir, "tpl-cid-nosnap", start)
			}
			gaugeBefore := intValue(templateUnhealthyGauge)
			snap := &fakeTemplateSnapshotter{}
			svc.SetTemplateSnapshotter(snap)
			svc.SetTemplateCIDAllocator(&fakeCIDAllocator{allocateErr: errors.New("cid pool exhausted")})

			if _, err := svc.RequestTemplateRebuild(context.Background(), tpl.ID); err != nil {
				t.Fatalf("RequestTemplateRebuild: %v", err)
			}
			if !svc.WaitForTemplateRebuilds(5 * time.Second) {
				t.Fatal("rebuild did not finish")
			}
			got, err := st.GetTemplate(context.Background(), tpl.ID)
			if err != nil {
				t.Fatalf("GetTemplate: %v", err)
			}
			if got.Status != models.TemplateStatusReadyNoSnapshot || !strings.Contains(got.SnapshotError, "cid allocate") {
				t.Errorf("status=%s snapshot_error=%q, want ready_no_snapshot with the cid error", got.Status, got.SnapshotError)
			}
			if got.RootfsPath != tpl.RootfsPath {
				t.Errorf("rootfs path = %q, want %q", got.RootfsPath, tpl.RootfsPath)
			}
			if g := intValue(templateUnhealthyGauge); g != gaugeBefore {
				t.Errorf("unhealthy gauge = %d, want %d (the row is not unhealthy)", g, gaugeBefore)
			}
			snap.mu.Lock()
			calls := snap.calls
			snap.mu.Unlock()
			if calls != 0 {
				t.Errorf("snapshotter calls = %d, want 0", calls)
			}
		})
	}
}

// TestRequestTemplateRebuild_NoSnapshotRefusals: 412, and nothing moves,
// when there is nothing the rebuild could run, and for failed.
func TestRequestTemplateRebuild_NoSnapshotRefusals(t *testing.T) {
	cases := []struct {
		name       string
		status     models.TemplateStatus
		snapshots  bool
		snapshot   bool
		cid        bool
		dropRootfs bool
	}{
		{name: "snapshots off on this node", status: models.TemplateStatusReadyNoSnapshot, snapshot: true, cid: true},
		{name: "no snapshotter", status: models.TemplateStatusReadyNoSnapshot, snapshots: true, cid: true},
		{name: "no cid allocator", status: models.TemplateStatusReadyNoSnapshot, snapshots: true, snapshot: true},
		{name: "no rootfs path", status: models.TemplateStatusReadyNoSnapshot, snapshots: true, snapshot: true, cid: true, dropRootfs: true},
		{name: "failed stays 412", status: models.TemplateStatusFailed, snapshots: true, snapshot: true, cid: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, st, dir := newHealthHarness(t)
			svc.cfg.FirecrackerSnapshotEnabled = tc.snapshots
			tpl := seedNoSnapshotTemplate(t, st, dir, "tpl-refuse", tc.status)
			if tc.dropRootfs {
				if err := st.UpdateTemplateStatus(context.Background(), tpl.ID, tc.status, "", "", 0); err != nil {
					t.Fatalf("drop rootfs: %v", err)
				}
			}
			before, _ := st.GetTemplate(context.Background(), tpl.ID)
			snap := &fakeTemplateSnapshotter{}
			if tc.snapshot {
				svc.SetTemplateSnapshotter(snap)
			}
			if tc.cid {
				svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})
			}
			gaugeBefore := intValue(templateUnhealthyGauge)

			_, err := svc.RequestTemplateRebuild(context.Background(), tpl.ID)
			if !errors.Is(err, models.ErrTemplateNotRebuildable) {
				t.Fatalf("err = %v, want ErrTemplateNotRebuildable (412)", err)
			}
			svc.WaitForTemplateRebuilds(5 * time.Second)
			after, _ := st.GetTemplate(context.Background(), tpl.ID)
			if after.Status != before.Status || after.SnapshotError != before.SnapshotError || after.RootfsPath != before.RootfsPath {
				t.Errorf("row moved: %s/%q/%q -> %s/%q/%q", before.Status, before.SnapshotError, before.RootfsPath,
					after.Status, after.SnapshotError, after.RootfsPath)
			}
			if g := intValue(templateUnhealthyGauge); g != gaugeBefore {
				t.Errorf("unhealthy gauge = %d, want %d", g, gaugeBefore)
			}
			snap.mu.Lock()
			calls := snap.calls
			snap.mu.Unlock()
			if calls != 0 {
				t.Errorf("snapshotter calls = %d, want 0", calls)
			}
		})
	}
}

// TestRebuildNoSnapshotTemplate_LoserOfTheCAS: a request that read the row
// as ready_no_snapshot and then lost the CAS gets the running rebuild (202)
// when the row is unhealthy, and 412 when the rebuild is already
// snapshotting, as for a ready template. It never starts a second rebuild.
func TestRebuildNoSnapshotTemplate_LoserOfTheCAS(t *testing.T) {
	for _, tc := range []struct {
		name    string
		now     models.TemplateStatus
		wantErr bool
	}{
		{name: "the winner left it unhealthy", now: models.TemplateStatusUnhealthy},
		{name: "the rebuild is snapshotting", now: models.TemplateStatusSnapshotting, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, st, dir := newNoSnapshotRebuildHarness(t)
			stale := seedNoSnapshotTemplate(t, st, dir, "tpl-nosnap-loser", models.TemplateStatusReadyNoSnapshot)
			if changed, err := st.MarkNoSnapshotTemplateUnhealthy(context.Background(), stale.ID, "the winner"); err != nil || !changed {
				t.Fatalf("winner's CAS: changed=%v err=%v", changed, err)
			}
			if tc.now != models.TemplateStatusUnhealthy {
				if err := st.UpdateTemplateStatus(context.Background(), stale.ID, tc.now, stale.RootfsPath, "", stale.RootfsSizeBytes); err != nil {
					t.Fatalf("force %s: %v", tc.now, err)
				}
			}
			snap := &fakeTemplateSnapshotter{}
			svc.SetTemplateSnapshotter(snap)
			svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})
			gaugeBefore := intValue(templateUnhealthyGauge)

			err := svc.rebuildNoSnapshotTemplate(context.Background(), stale)
			if tc.wantErr != errors.Is(err, models.ErrTemplateNotRebuildable) || (!tc.wantErr && err != nil) {
				t.Errorf("err = %v, want 412: %v", err, tc.wantErr)
			}
			svc.WaitForTemplateRebuilds(5 * time.Second)
			snap.mu.Lock()
			calls := snap.calls
			snap.mu.Unlock()
			if calls != 0 {
				t.Errorf("snapshotter calls = %d, want 0 (the winner's rebuild is the only one)", calls)
			}
			if g := intValue(templateUnhealthyGauge); g != gaugeBefore {
				t.Errorf("unhealthy gauge = %d, want %d", g, gaugeBefore)
			}
		})
	}
}

// TestRebuildNoSnapshotTemplate_StoreErrors: the store's error comes back
// as it is, and nothing is kicked, when the CAS fails, or when a CAS that
// changed nothing finds no row on the re-read (a delete between the
// request's read and the CAS: a 404, not a 412).
func TestRebuildNoSnapshotTemplate_StoreErrors(t *testing.T) {
	t.Run("the CAS fails", func(t *testing.T) {
		svc, st, dir := newNoSnapshotRebuildHarness(t)
		tpl := seedNoSnapshotTemplate(t, st, dir, "tpl-nosnap-cas-error", models.TemplateStatusReadyNoSnapshot)
		snap := &fakeTemplateSnapshotter{}
		svc.SetTemplateSnapshotter(snap)
		svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})
		if err := st.Close(); err != nil {
			t.Fatalf("store.Close: %v", err)
		}
		gaugeBefore := intValue(templateUnhealthyGauge)
		err := svc.rebuildNoSnapshotTemplate(context.Background(), tpl)
		if err == nil || errors.Is(err, models.ErrTemplateNotRebuildable) {
			t.Fatalf("err = %v, want the store's error", err)
		}
		svc.WaitForTemplateRebuilds(5 * time.Second)
		snap.mu.Lock()
		calls := snap.calls
		snap.mu.Unlock()
		if calls != 0 {
			t.Errorf("snapshotter calls = %d, want 0", calls)
		}
		if g := intValue(templateUnhealthyGauge); g != gaugeBefore {
			t.Errorf("unhealthy gauge = %d, want %d", g, gaugeBefore)
		}
	})
	t.Run("the row is gone", func(t *testing.T) {
		svc, _, _ := newNoSnapshotRebuildHarness(t)
		svc.SetTemplateSnapshotter(&fakeTemplateSnapshotter{})
		svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})
		gone := &models.Template{ID: "tpl-nosnap-gone", Status: models.TemplateStatusReadyNoSnapshot, RootfsPath: "/nonexistent/rootfs.ext4"}
		if err := svc.rebuildNoSnapshotTemplate(context.Background(), gone); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("err = %v, want not found", err)
		}
	})
}

// TestRebuildTemplateSnapshot_PushesTheNewSnapshot: on a node that pushes
// templates, a rebuild marks the template for a push and wakes the push
// worker, as a build and a re-save do. Without it the registry kept the old
// copy, or none for a template that was ready_no_snapshot, and a peer that
// pulled the template never got the rebuilt snapshot. A node that does not
// push leaves push_state alone.
func TestRebuildTemplateSnapshot_PushesTheNewSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name   string
		start  models.TemplateStatus
		pusher bool
		want   string
	}{
		{name: "ready_no_snapshot, node pushes", start: models.TemplateStatusReadyNoSnapshot, pusher: true, want: models.TemplatePushStatePending},
		{name: "ready, node pushes", start: models.TemplateStatusReady, pusher: true, want: models.TemplatePushStatePending},
		{name: "ready_no_snapshot, node does not push", start: models.TemplateStatusReadyNoSnapshot, want: models.TemplatePushStateActive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, st, dir := newNoSnapshotRebuildHarness(t)
			var tpl *models.Template
			if tc.start == models.TemplateStatusReady {
				tpl = seedReadyTemplate(t, st, dir, "tpl-push")
			} else {
				tpl = seedNoSnapshotTemplate(t, st, dir, "tpl-push", tc.start)
			}
			var rec *TemplateArtifactPushReconciler
			if tc.pusher {
				svc.templateArtifactPusher = &TemplateArtifactPusher{}
				rec = NewTemplateArtifactPushReconciler(svc.templateArtifactPusher, st, slog.New(slog.NewTextHandler(io.Discard, nil)), 1)
				svc.templateArtifactPushReconciler = rec
			}
			svc.SetTemplateSnapshotter(&fakeTemplateSnapshotter{})
			svc.SetTemplateCIDAllocator(&fakeCIDAllocator{cid: 42})

			if _, err := svc.RequestTemplateRebuild(context.Background(), tpl.ID); err != nil {
				t.Fatalf("RequestTemplateRebuild: %v", err)
			}
			if !svc.WaitForTemplateRebuilds(5 * time.Second) {
				t.Fatal("rebuild did not finish")
			}
			got, err := st.GetTemplate(context.Background(), tpl.ID)
			if err != nil {
				t.Fatalf("GetTemplate: %v", err)
			}
			if got.Status != models.TemplateStatusReady || got.PushState != tc.want {
				t.Errorf("after the rebuild: status=%s push_state=%q, want ready and %q", got.Status, got.PushState, tc.want)
			}
			if kicked := rec != nil && len(rec.gate.wake) == 1; kicked != tc.pusher {
				t.Errorf("push worker woken: %v, want %v", kicked, tc.pusher)
			}
		})
	}
}
