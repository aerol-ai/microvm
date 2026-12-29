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

// TestTemplates_CRUD walks the full Create→Get→List→UpdateStatus→Delete
// path on a single template row, plus PK-collision detection. Mirrors
// the snapshot store coverage — the template janitor relies on every
// one of these working, so a regression here cascades into stuck
// PENDING rows and orphan rootfs.ext4 files on disk.
func TestTemplates_CRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	now := time.Now().UTC().Round(time.Second)
	tpl := &models.Template{
		ID:         "tpl-aaaaaaaa",
		Image:      "docker://alpine:3.19",
		Status:     models.TemplateStatusPending,
		MinSizeMiB: 256,
		CreatedAt:  now,
		UpdatedAt:  now,
	}

	if err := st.CreateTemplate(ctx, tpl); err != nil {
		t.Fatalf("CreateTemplate() error = %v", err)
	}

	// Re-insert with the same id must surface ErrTemplateIDConflict so the
	// API can map it to a 409 rather than a generic 500.
	if err := st.CreateTemplate(ctx, tpl); !errors.Is(err, ErrTemplateIDConflict) {
		t.Fatalf("duplicate CreateTemplate() error = %v, want ErrTemplateIDConflict", err)
	}

	got, err := st.GetTemplate(ctx, tpl.ID)
	if err != nil {
		t.Fatalf("GetTemplate() error = %v", err)
	}
	if got.ID != tpl.ID || got.Image != tpl.Image || got.Status != models.TemplateStatusPending {
		t.Fatalf("GetTemplate() = %+v, want id=%s image=%s status=pending", got, tpl.ID, tpl.Image)
	}
	if got.MinSizeMiB != 256 {
		t.Fatalf("GetTemplate().MinSizeMiB = %d, want 256", got.MinSizeMiB)
	}

	list, err := st.ListTemplates(ctx)
	if err != nil {
		t.Fatalf("ListTemplates() error = %v", err)
	}
	if len(list) != 1 || list[0].ID != tpl.ID {
		t.Fatalf("ListTemplates() = %+v, want exactly tpl-aaaaaaaa", list)
	}

	if err := st.UpdateTemplateStatus(ctx, tpl.ID, models.TemplateStatusReady, "/var/lib/aerolvm/templates/tpl-aaaaaaaa/rootfs.ext4", "", 1<<28); err != nil {
		t.Fatalf("UpdateTemplateStatus() error = %v", err)
	}
	after, err := st.GetTemplate(ctx, tpl.ID)
	if err != nil {
		t.Fatalf("GetTemplate() after update error = %v", err)
	}
	if after.Status != models.TemplateStatusReady {
		t.Fatalf("after update status = %s, want ready", after.Status)
	}
	if after.RootfsSizeBytes != 1<<28 {
		t.Fatalf("after update size = %d, want %d", after.RootfsSizeBytes, 1<<28)
	}
	if after.ReadyAt == nil {
		t.Fatalf("after update ReadyAt = nil, want non-nil")
	}

	if err := st.DeleteTemplate(ctx, tpl.ID); err != nil {
		t.Fatalf("DeleteTemplate() error = %v", err)
	}
	if _, err := st.GetTemplate(ctx, tpl.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetTemplate() after delete error = %v, want ErrNotFound", err)
	}
	if err := st.DeleteTemplate(ctx, tpl.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteTemplate() repeat error = %v, want ErrNotFound", err)
	}
}

// TestTemplates_IsReferenced confirms the DELETE-time guard: a sandbox
// row pointing at a template must block the template's removal so a
// live Firecracker guest doesn't lose its rootfs mid-flight. The
// scanSandbox + Create path must round-trip TemplateID for this to
// work — that contract is what this test pins.
func TestTemplates_IsReferenced(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	tpl := &models.Template{
		ID: "tpl-ref-1", Image: "docker://alpine:3.19",
		Status: models.TemplateStatusReady, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	if err := st.CreateTemplate(ctx, tpl); err != nil {
		t.Fatalf("CreateTemplate: %v", err)
	}

	// No sandbox yet → not referenced.
	ref, err := st.IsTemplateReferenced(ctx, tpl.ID)
	if err != nil {
		t.Fatalf("IsTemplateReferenced (no sb) error = %v", err)
	}
	if ref {
		t.Fatalf("IsTemplateReferenced before sandbox = true, want false")
	}

	sb := sampleSandbox("sb-tpl-1")
	sb.Runtime = models.RuntimeFirecracker
	sb.TemplateID = tpl.ID
	if err := st.Create(ctx, sb); err != nil {
		t.Fatalf("Create sandbox: %v", err)
	}

	ref, err = st.IsTemplateReferenced(ctx, tpl.ID)
	if err != nil {
		t.Fatalf("IsTemplateReferenced (with sb) error = %v", err)
	}
	if !ref {
		t.Fatalf("IsTemplateReferenced after sandbox = false, want true")
	}

	// Round-trip the sandbox row so the TemplateID column survives the
	// SELECT path too — without this we'd be testing INSERT only.
	got, err := st.Get(ctx, sb.ID)
	if err != nil {
		t.Fatalf("Get sandbox: %v", err)
	}
	if got.TemplateID != tpl.ID {
		t.Fatalf("Get sandbox TemplateID = %q, want %q", got.TemplateID, tpl.ID)
	}

	// Another template id with no sandbox stays unreferenced — confirms
	// the filter is scoped by id, not a "any sandbox at all" check.
	if err := st.CreateTemplate(ctx, &models.Template{
		ID: "tpl-ref-2", Image: "docker://alpine:3.19",
		Status: models.TemplateStatusReady, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("CreateTemplate tpl-ref-2: %v", err)
	}
	ref2, err := st.IsTemplateReferenced(ctx, "tpl-ref-2")
	if err != nil {
		t.Fatalf("IsTemplateReferenced tpl-ref-2 error = %v", err)
	}
	if ref2 {
		t.Fatalf("IsTemplateReferenced tpl-ref-2 = true, want false")
	}
}

// TestTemplates_IsReferencedByVMM covers the second reference graph for
// templates: warm Firecracker VMM slots. A slot row still names the
// template even after the sandbox reference is gone, so template delete/GC
// must wait for VMM-pool GC to remove that row first.
func TestTemplates_IsReferencedByVMM(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC()

	tpl := &models.Template{
		ID:        "tpl-vmm-ref",
		Image:     "docker://alpine:3.19",
		Status:    models.TemplateStatusReady,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := st.CreateTemplate(ctx, tpl); err != nil {
		t.Fatalf("CreateTemplate: %v", err)
	}

	ref, err := st.IsTemplateReferencedByVMM(ctx, tpl.ID)
	if err != nil {
		t.Fatalf("IsTemplateReferencedByVMM before slot: %v", err)
	}
	if ref {
		t.Fatalf("IsTemplateReferencedByVMM before slot = true, want false")
	}

	if err := st.InsertFirecrackerVMMSlot(ctx, FirecrackerVMMSlot{
		ID:         "vmms-ref",
		TemplateID: tpl.ID,
	}, now); err != nil {
		t.Fatalf("InsertFirecrackerVMMSlot: %v", err)
	}

	ref, err = st.IsTemplateReferencedByVMM(ctx, tpl.ID)
	if err != nil {
		t.Fatalf("IsTemplateReferencedByVMM after slot: %v", err)
	}
	if !ref {
		t.Fatalf("IsTemplateReferencedByVMM after slot = false, want true")
	}
}

// TestTemplates_GCQuery exercises the janitor's "what's eligible"
// query. Pending rows never qualify (build is in flight), referenced
// rows never qualify (live sandbox owns the file), and only rows older
// than the cutoff land in the result. The double-check inside
// runTemplateGC depends on this filter being tight — if it loosens, the
// GC can race CreateSandbox(template_id=t.id) and free the rootfs out
// from under the guest.
func TestTemplates_GCQuery(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	now := time.Now().UTC().Truncate(time.Second)

	mustInsert := func(id string, status models.TemplateStatus, updatedAt time.Time) {
		t.Helper()
		if err := st.CreateTemplate(ctx, &models.Template{
			ID: id, Image: "docker://alpine:3.19",
			Status: status, CreatedAt: updatedAt, UpdatedAt: updatedAt,
		}); err != nil {
			t.Fatalf("CreateTemplate %s: %v", id, err)
		}
		// CreateTemplate honors the caller-supplied updated_at directly, so
		// no extra UPDATE needed.
	}

	// Stale ready row — should qualify.
	mustInsert("tpl-stale", models.TemplateStatusReady, now.Add(-48*time.Hour))
	// Stale pending row — should NOT qualify (build goroutine may still
	// be writing).
	mustInsert("tpl-pending", models.TemplateStatusPending, now.Add(-48*time.Hour))
	// Fresh ready row — should NOT qualify (under cutoff).
	mustInsert("tpl-fresh", models.TemplateStatusReady, now.Add(-1*time.Hour))
	// Stale ready row WITH a sandbox referencing it — should NOT qualify.
	mustInsert("tpl-busy", models.TemplateStatusReady, now.Add(-48*time.Hour))
	sb := sampleSandbox("sb-busy")
	sb.Runtime = models.RuntimeFirecracker
	sb.TemplateID = "tpl-busy"
	if err := st.Create(ctx, sb); err != nil {
		t.Fatalf("Create busy sandbox: %v", err)
	}
	// Stale ready row WITH a warm-VMM pool slot — should NOT qualify
	// until VMM-pool GC has removed the slot row.
	mustInsert("tpl-warm", models.TemplateStatusReady, now.Add(-48*time.Hour))
	if err := st.InsertFirecrackerVMMSlot(ctx, FirecrackerVMMSlot{
		ID:         "vmms-warm",
		TemplateID: "tpl-warm",
	}, now); err != nil {
		t.Fatalf("InsertFirecrackerVMMSlot: %v", err)
	}

	cutoff := now.Add(-24 * time.Hour)
	rows, err := st.ListGCEligibleTemplates(ctx, cutoff)
	if err != nil {
		t.Fatalf("ListGCEligibleTemplates() error = %v", err)
	}
	if len(rows) != 1 || rows[0].ID != "tpl-stale" {
		ids := make([]string, len(rows))
		for i, r := range rows {
			ids[i] = r.ID
		}
		t.Fatalf("ListGCEligibleTemplates() = %v, want exactly [tpl-stale]", ids)
	}
}

// TestTemplates_GCQuery_ExcludesBuildingRootfs pins the Phase 3 widening
// of the gc-eligible filter: building_rootfs and snapshotting must be
// treated like pending — the build goroutine still owns the dir, and
// the janitor must not race it.
func TestTemplates_GCQuery_ExcludesBuildingRootfs(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)

	mustInsert := func(id string, status models.TemplateStatus) {
		t.Helper()
		if err := st.CreateTemplate(ctx, &models.Template{
			ID: id, Image: "x", Status: status,
			CreatedAt: now.Add(-48 * time.Hour), UpdatedAt: now.Add(-48 * time.Hour),
		}); err != nil {
			t.Fatalf("CreateTemplate %s: %v", id, err)
		}
	}
	mustInsert("tpl-rootfs", models.TemplateStatusBuildingRootfs)
	mustInsert("tpl-snap", models.TemplateStatusSnapshotting)
	mustInsert("tpl-ready", models.TemplateStatusReady)
	mustInsert("tpl-rno", models.TemplateStatusReadyNoSnapshot)

	rows, err := st.ListGCEligibleTemplates(ctx, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("ListGCEligibleTemplates: %v", err)
	}
	ids := map[string]bool{}
	for _, r := range rows {
		ids[r.ID] = true
	}
	if ids["tpl-rootfs"] || ids["tpl-snap"] {
		t.Errorf("intermediate-state templates leaked into GC list: %v", ids)
	}
	if !ids["tpl-ready"] || !ids["tpl-rno"] {
		t.Errorf("terminal-state templates missing from GC list: %v", ids)
	}
}

// TestUpdateTemplateSnapshotReady pins the round-trip on every
// snapshot column the Phase 3 store schema introduced. A read after
// write must see exactly what we wrote — a regression here cascades
// into the driver picking up stale paths or zero checksums and
// silently cold-booting instead of snapshot-loading.
func TestUpdateTemplateSnapshotReady(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	now := time.Now().UTC().Round(time.Second)
	tpl := &models.Template{
		ID: "tpl-snap-ok", Image: "docker://alpine:3.19",
		Status: models.TemplateStatusSnapshotting, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.CreateTemplate(ctx, tpl); err != nil {
		t.Fatalf("CreateTemplate: %v", err)
	}

	if err := st.UpdateTemplateSnapshotReady(ctx, tpl.ID,
		"/var/lib/aerolvm/templates/tpl-snap-ok/snapshot.memory",
		"/var/lib/aerolvm/templates/tpl-snap-ok/snapshot.state",
		1<<24, "sha256:deadbeef|sha256:cafef00d", 42, true, "off", "v9.0.0",
	); err != nil {
		t.Fatalf("UpdateTemplateSnapshotReady: %v", err)
	}

	got, err := st.GetTemplate(ctx, tpl.ID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	if !got.HasSnapshot {
		t.Errorf("HasSnapshot = false, want true")
	}
	if !got.HasOverlay {
		t.Errorf("HasOverlay = false, want true")
	}
	if got.SnapshotMemoryPath != "/var/lib/aerolvm/templates/tpl-snap-ok/snapshot.memory" {
		t.Errorf("SnapshotMemoryPath = %q", got.SnapshotMemoryPath)
	}
	if got.SnapshotStatePath != "/var/lib/aerolvm/templates/tpl-snap-ok/snapshot.state" {
		t.Errorf("SnapshotStatePath = %q", got.SnapshotStatePath)
	}
	if got.SnapshotSizeBytes != 1<<24 {
		t.Errorf("SnapshotSizeBytes = %d, want %d", got.SnapshotSizeBytes, 1<<24)
	}
	if got.SnapshotChecksum != "sha256:deadbeef|sha256:cafef00d" {
		t.Errorf("SnapshotChecksum = %q", got.SnapshotChecksum)
	}
	if got.SnapshotVsockCID != 42 {
		t.Errorf("SnapshotVsockCID = %d, want 42", got.SnapshotVsockCID)
	}
	if got.SnapshotFormat != "v9.0.0" {
		t.Errorf("SnapshotFormat = %q, want v9.0.0", got.SnapshotFormat)
	}
	// snapshot_error must be cleared on a successful capture — a stale
	// error string from a prior failed attempt would confuse operators
	// inspecting the row.
	if got.SnapshotError != "" {
		t.Errorf("SnapshotError = %q, want empty after success", got.SnapshotError)
	}
}

// TestUpdateTemplateSnapshotFailed pins the negative path: the
// snapshot_error column is populated, snapshot fields stay zero/empty,
// has_snapshot stays false. The terminal status (ready_no_snapshot)
// is set by a separate UpdateTemplateStatus call — this test focuses
// only on what the failure helper itself writes.
func TestUpdateTemplateSnapshotFailed(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	now := time.Now().UTC().Round(time.Second)
	tpl := &models.Template{
		ID: "tpl-snap-bad", Image: "docker://alpine:3.19",
		Status: models.TemplateStatusSnapshotting, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.CreateTemplate(ctx, tpl); err != nil {
		t.Fatalf("CreateTemplate: %v", err)
	}

	if err := st.UpdateTemplateSnapshotFailed(ctx, tpl.ID, "vmm boot timed out"); err != nil {
		t.Fatalf("UpdateTemplateSnapshotFailed: %v", err)
	}

	got, err := st.GetTemplate(ctx, tpl.ID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	if got.SnapshotError != "vmm boot timed out" {
		t.Errorf("SnapshotError = %q, want %q", got.SnapshotError, "vmm boot timed out")
	}
	if got.HasSnapshot {
		t.Errorf("HasSnapshot = true, want false on failure")
	}
	if got.SnapshotMemoryPath != "" || got.SnapshotStatePath != "" {
		t.Errorf("snapshot paths populated on failure: mem=%q state=%q", got.SnapshotMemoryPath, got.SnapshotStatePath)
	}
}

// TestMarkTemplateUnhealthy_IdempotentTransition pins the
// concurrency primitive Phase 6 PR-A's MarkSnapshotCorrupt depends
// on: the helper transitions a ready row exactly once and returns
// (false, nil) on every subsequent call. The rebuild kick is gated
// on the (true, nil) return so the rest of the system gets
// "exactly one rebuild per corruption event" for free.
func TestMarkTemplateUnhealthy_IdempotentTransition(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	now := time.Now().UTC().Round(time.Second)
	tpl := &models.Template{
		ID: "tpl-mark-unhealthy", Image: "docker://alpine:3.19",
		Status:             models.TemplateStatusReady,
		RootfsPath:         "/var/lib/sandboxd/templates/tpl-mark-unhealthy/rootfs.ext4",
		SnapshotMemoryPath: "/var/lib/sandboxd/templates/tpl-mark-unhealthy/snapshot/memory.bin",
		SnapshotStatePath:  "/var/lib/sandboxd/templates/tpl-mark-unhealthy/snapshot/state.bin",
		SnapshotChecksum:   "sha256:dead|sha256:beef",
		HasSnapshot:        true,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	if err := st.CreateTemplate(ctx, tpl); err != nil {
		t.Fatalf("CreateTemplate: %v", err)
	}

	// First observer must transition.
	changed, err := st.MarkTemplateUnhealthy(ctx, tpl.ID, "memory file digest mismatch")
	if err != nil {
		t.Fatalf("MarkTemplateUnhealthy (first): %v", err)
	}
	if !changed {
		t.Fatal("first MarkTemplateUnhealthy returned changed=false; the WHERE status='ready' guard should have hit")
	}

	got, err := st.GetTemplate(ctx, tpl.ID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	if got.Status != models.TemplateStatusUnhealthy {
		t.Errorf("status = %s, want unhealthy", got.Status)
	}
	if got.HasSnapshot {
		t.Errorf("HasSnapshot = true; mark-unhealthy must clear it so the resolver+lister see has_snapshot=false")
	}
	if got.SnapshotError != "memory file digest mismatch" {
		t.Errorf("SnapshotError = %q, want %q", got.SnapshotError, "memory file digest mismatch")
	}
	// Snapshot paths preserved for forensic inspection — the rebuild
	// overwrites them in place.
	if got.SnapshotMemoryPath == "" || got.SnapshotStatePath == "" {
		t.Errorf("snapshot paths cleared; rebuild needs them to know where to write")
	}

	// Subsequent observers must return changed=false with no error.
	// This is the per-event-deduplication primitive the rebuild kick
	// is gated on.
	changed, err = st.MarkTemplateUnhealthy(ctx, tpl.ID, "another reason")
	if err != nil {
		t.Fatalf("MarkTemplateUnhealthy (second): %v", err)
	}
	if changed {
		t.Fatal("second MarkTemplateUnhealthy returned changed=true; would fire a duplicate rebuild")
	}
	// And the snapshot_error from the second call must NOT clobber the
	// first one — the WHERE clause filtered the row out, so the row's
	// SnapshotError is whatever the first call set.
	got, err = st.GetTemplate(ctx, tpl.ID)
	if err != nil {
		t.Fatalf("GetTemplate after second mark: %v", err)
	}
	if got.SnapshotError != "memory file digest mismatch" {
		t.Errorf("SnapshotError mutated by no-op call: got %q", got.SnapshotError)
	}
}

// TestMarkTemplateUnhealthy_NoopOnNonReadyStates documents the
// state-machine surface: only `ready` is a valid input — pending,
// building_rootfs, snapshotting, ready_no_snapshot, failed, and an
// already-unhealthy row must all return (false, nil) and not mutate
// the status. Without this, a concurrent build pipeline could be
// yanked out of building_rootfs by a corruption observer who lost
// the race against the row's transition.
func TestMarkTemplateUnhealthy_NoopOnNonReadyStates(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Round(time.Second)

	nonReadyStates := []models.TemplateStatus{
		models.TemplateStatusPending,
		models.TemplateStatusBuildingRootfs,
		models.TemplateStatusSnapshotting,
		models.TemplateStatusReadyNoSnapshot,
		models.TemplateStatusFailed,
		models.TemplateStatusUnhealthy,
	}
	for _, state := range nonReadyStates {
		t.Run(string(state), func(t *testing.T) {
			id := "tpl-" + string(state)
			tpl := &models.Template{
				ID: id, Image: "docker://alpine:3.19",
				Status: state, CreatedAt: now, UpdatedAt: now,
			}
			if err := st.CreateTemplate(ctx, tpl); err != nil {
				t.Fatalf("CreateTemplate: %v", err)
			}
			changed, err := st.MarkTemplateUnhealthy(ctx, id, "should be ignored")
			if err != nil {
				t.Fatalf("MarkTemplateUnhealthy: %v", err)
			}
			if changed {
				t.Errorf("changed=true on state=%s; only ready should transition", state)
			}
			got, err := st.GetTemplate(ctx, id)
			if err != nil {
				t.Fatalf("GetTemplate: %v", err)
			}
			if got.Status != state {
				t.Errorf("status mutated: %s → %s (must be no-op)", state, got.Status)
			}
		})
	}
}

// TestMarkTemplatePushPending_OnlyFromActive pins the state-guarded
// transition the kickTemplateBuild success path depends on. The push
// kick is gated on (changed=true, err=nil): if a row is already
// pending or pushing, MarkTemplatePushPending must not flip it again,
// otherwise the reconciler would race itself or double-clear an
// in-flight push_error message that the operator was inspecting.
func TestMarkTemplatePushPending_OnlyFromActive(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Round(time.Second)

	mk := func(id, pushState string) {
		t.Helper()
		tpl := &models.Template{
			ID: id, Image: "docker://alpine:3.19",
			Status: models.TemplateStatusReady, CreatedAt: now, UpdatedAt: now,
			PushState: pushState,
		}
		if err := st.CreateTemplate(ctx, tpl); err != nil {
			t.Fatalf("CreateTemplate %s: %v", id, err)
		}
	}

	mk("tpl-active", models.TemplatePushStateActive)
	mk("tpl-pending", models.TemplatePushStatePending)
	mk("tpl-pushing", models.TemplatePushStatePushing)
	mk("tpl-error", models.TemplatePushStateError)

	// active → pending: the only allowed transition.
	changed, err := st.MarkTemplatePushPending(ctx, "tpl-active")
	if err != nil {
		t.Fatalf("MarkTemplatePushPending(active): %v", err)
	}
	if !changed {
		t.Fatal("changed=false on active→pending; reconciler kick would never fire")
	}
	got, err := st.GetTemplate(ctx, "tpl-active")
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	if got.PushState != models.TemplatePushStatePending {
		t.Errorf("PushState = %q, want pending", got.PushState)
	}

	// Calling it again on the now-pending row is a no-op.
	changed, err = st.MarkTemplatePushPending(ctx, "tpl-active")
	if err != nil {
		t.Fatalf("MarkTemplatePushPending(pending): %v", err)
	}
	if changed {
		t.Error("changed=true on pending→pending; would fire a duplicate reconciler kick")
	}

	// pushing/error rows must also be left alone — only active triggers.
	for _, id := range []string{"tpl-pending", "tpl-pushing", "tpl-error"} {
		changed, err := st.MarkTemplatePushPending(ctx, id)
		if err != nil {
			t.Fatalf("MarkTemplatePushPending(%s): %v", id, err)
		}
		if changed {
			t.Errorf("changed=true on %s; only active should transition", id)
		}
	}

	// Unknown id is a clean no-op, not an error — mirrors how
	// MarkTemplateUnhealthy treats missing rows (the reconciler runs
	// async and a row may have been GC'd between schedule and execute).
	changed, err = st.MarkTemplatePushPending(ctx, "tpl-does-not-exist")
	if err != nil {
		t.Fatalf("MarkTemplatePushPending(missing): %v", err)
	}
	if changed {
		t.Error("changed=true on missing row")
	}
}

// TestListTemplatesPendingPush_FiltersStates pins the reconciler's
// retry queue. Rows in push_state IN ('pending','error') AND
// status='ready' must be returned; everything else must be filtered
// out. Without the status='ready' guard, a half-built template
// (push_state somehow muddled) could be picked up before its bytes
// exist on disk — the pusher would then read partial files.
func TestListTemplatesPendingPush_FiltersStates(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Round(time.Second)

	mk := func(id string, status models.TemplateStatus, pushState string) {
		t.Helper()
		tpl := &models.Template{
			ID: id, Image: "docker://alpine:3.19",
			Status: status, CreatedAt: now, UpdatedAt: now,
			PushState: pushState,
		}
		if err := st.CreateTemplate(ctx, tpl); err != nil {
			t.Fatalf("CreateTemplate %s: %v", id, err)
		}
	}

	mk("tpl-ready-pending", models.TemplateStatusReady, models.TemplatePushStatePending)
	mk("tpl-ready-error", models.TemplateStatusReady, models.TemplatePushStateError)
	mk("tpl-ready-active", models.TemplateStatusReady, models.TemplatePushStateActive)
	mk("tpl-ready-pushing", models.TemplateStatusReady, models.TemplatePushStatePushing)
	mk("tpl-building-pending", models.TemplateStatusBuildingRootfs, models.TemplatePushStatePending)
	mk("tpl-failed-error", models.TemplateStatusFailed, models.TemplatePushStateError)
	mk("tpl-unhealthy-pending", models.TemplateStatusUnhealthy, models.TemplatePushStatePending)

	rows, err := st.ListTemplatesPendingPush(ctx)
	if err != nil {
		t.Fatalf("ListTemplatesPendingPush: %v", err)
	}
	gotIDs := map[string]bool{}
	for _, r := range rows {
		gotIDs[r.ID] = true
	}
	want := map[string]bool{
		"tpl-ready-pending": true,
		"tpl-ready-error":   true,
		// 'pushing' with no claim stamp is an abandoned claim — a row written
		// before the lease column existed, or one whose pusher died. It is
		// reclaimable; see TestTemplatePushClaimLease for the live-claim case.
		"tpl-ready-pushing": true,
	}
	if len(gotIDs) != len(want) {
		t.Fatalf("ListTemplatesPendingPush returned %v, want exactly %v", gotIDs, want)
	}
	for id := range want {
		if !gotIDs[id] {
			t.Errorf("missing expected id %q from result", id)
		}
	}
	for id := range gotIDs {
		if !want[id] {
			t.Errorf("unexpected id %q in result", id)
		}
	}
}

// TestListUnhealthyTemplates_FiltersByStatus pins the daemon-start
// scanner's source query: only rows in status='unhealthy' come back.
// Other states (ready, ready_no_snapshot, snapshotting, failed) must
// be filtered — re-kicking those would either no-op (RebuildTemplateSnapshot
// refuses non-unhealthy) or actively race against an in-flight build
// goroutine.
func TestListUnhealthyTemplates_FiltersByStatus(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Round(time.Second)

	mk := func(id string, status models.TemplateStatus) {
		t.Helper()
		tpl := &models.Template{
			ID: id, Image: "docker://alpine:3.19",
			Status: status, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.CreateTemplate(ctx, tpl); err != nil {
			t.Fatalf("CreateTemplate %s: %v", id, err)
		}
	}

	mk("tpl-unhealthy-1", models.TemplateStatusUnhealthy)
	mk("tpl-unhealthy-2", models.TemplateStatusUnhealthy)
	mk("tpl-ready", models.TemplateStatusReady)
	mk("tpl-ready-no-snap", models.TemplateStatusReadyNoSnapshot)
	mk("tpl-snapshotting", models.TemplateStatusSnapshotting)
	mk("tpl-building", models.TemplateStatusBuildingRootfs)
	mk("tpl-failed", models.TemplateStatusFailed)

	rows, err := st.ListUnhealthyTemplates(ctx)
	if err != nil {
		t.Fatalf("ListUnhealthyTemplates: %v", err)
	}
	gotIDs := map[string]bool{}
	for _, r := range rows {
		gotIDs[r.ID] = true
	}
	want := map[string]bool{
		"tpl-unhealthy-1": true,
		"tpl-unhealthy-2": true,
	}
	if len(gotIDs) != len(want) {
		t.Fatalf("ListUnhealthyTemplates returned %v, want exactly %v", gotIDs, want)
	}
	for id := range want {
		if !gotIDs[id] {
			t.Errorf("missing expected id %q", id)
		}
	}
}

// TestListUnhealthyTemplates_EmptyStore is the boring case the scanner
// hits on every daemon start that hasn't experienced corruption.
// Returning nil (not an error) keeps the scanner's caller path simple.
func TestListUnhealthyTemplates_EmptyStore(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	rows, err := st.ListUnhealthyTemplates(ctx)
	if err != nil {
		t.Fatalf("ListUnhealthyTemplates on empty store: %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("got %d rows on empty store, want 0", len(rows))
	}
}

// TestListReadyTemplateIDs_FiltersByStatus pins the Phase 6 PR-D
// capacity-heartbeat source query: the rows a create on this node can
// boot from (TemplateBootable). That is `ready`, `ready_no_snapshot`, and
// `unhealthy`: a snapshot rebuild never writes the rootfs, and creates
// cold-boot from it meanwhile (#2537). Building and failed rows must NOT
// be advertised, nor a first build's snapshotting (no ready_at): a peer
// placing against them would fail at boot. Status filter is the gate; the
// projection is IDs-only so heartbeats stay small once a cluster has
// hundreds of templates.
func TestListReadyTemplateIDs_FiltersByStatus(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Round(time.Second)

	mk := func(id string, status models.TemplateStatus) {
		t.Helper()
		tpl := &models.Template{
			ID: id, Image: "docker://alpine:3.19",
			Status: status, CreatedAt: now, UpdatedAt: now,
		}
		if err := st.CreateTemplate(ctx, tpl); err != nil {
			t.Fatalf("CreateTemplate %s: %v", id, err)
		}
	}

	mk("tpl-ready-1", models.TemplateStatusReady)
	mk("tpl-ready-no-snap", models.TemplateStatusReadyNoSnapshot)
	mk("tpl-ready-2", models.TemplateStatusReady)
	mk("tpl-unhealthy", models.TemplateStatusUnhealthy)
	mk("tpl-building", models.TemplateStatusBuildingRootfs)
	mk("tpl-failed", models.TemplateStatusFailed)
	mk("tpl-snapshotting", models.TemplateStatusSnapshotting)

	ids, err := st.ListReadyTemplateIDs(ctx)
	if err != nil {
		t.Fatalf("ListReadyTemplateIDs: %v", err)
	}
	gotSet := map[string]bool{}
	for _, id := range ids {
		gotSet[id] = true
	}
	want := map[string]bool{
		"tpl-ready-1":       true,
		"tpl-ready-no-snap": true,
		"tpl-ready-2":       true,
		"tpl-unhealthy":     true,
	}
	if len(gotSet) != len(want) {
		t.Fatalf("ListReadyTemplateIDs returned %v, want exactly %v", gotSet, want)
	}
	for id := range want {
		if !gotSet[id] {
			t.Errorf("missing expected id %q", id)
		}
	}
}

// TestListReadyTemplateIDs_EmptyStore is the boring case a fresh node
// hits before any templates are built. Returning a nil slice (not an
// error) lets the Capacity() caller treat it as "no inventory" without
// special-casing.
func TestListReadyTemplateIDs_EmptyStore(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	ids, err := st.ListReadyTemplateIDs(ctx)
	if err != nil {
		t.Fatalf("ListReadyTemplateIDs on empty store: %v", err)
	}
	if len(ids) != 0 {
		t.Errorf("got %d ids on empty store, want 0", len(ids))
	}
}

// TestListTemplatesReadyBefore_FiltersByStatusAndAge pins the Phase 6
// PR-E rotation query: a row must be both `ready` AND have
// `ready_at < cutoff` to surface. Rows missing ready_at (which the
// status='ready' update normally sets, but defensively) must NOT
// surface — a non-NULL guard avoids treating an in-flight build as
// rotation-ready.
func TestListTemplatesReadyBefore_FiltersByStatusAndAge(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Round(time.Second)
	stale := now.Add(-45 * 24 * time.Hour)
	freshTime := now.Add(-5 * time.Minute)

	mk := func(id string, status models.TemplateStatus, ready *time.Time) {
		t.Helper()
		tpl := &models.Template{
			ID: id, Image: "docker://alpine:3.19",
			Status: status, CreatedAt: now, UpdatedAt: now,
			ReadyAt: ready,
		}
		if err := st.CreateTemplate(ctx, tpl); err != nil {
			t.Fatalf("CreateTemplate %s: %v", id, err)
		}
	}

	mk("tpl-stale-ready", models.TemplateStatusReady, &stale)
	mk("tpl-fresh-ready", models.TemplateStatusReady, &freshTime)
	mk("tpl-stale-ready-no-snap", models.TemplateStatusReadyNoSnapshot, &stale)
	mk("tpl-stale-unhealthy", models.TemplateStatusUnhealthy, &stale)
	mk("tpl-ready-no-readyat", models.TemplateStatusReady, nil)

	cutoff := now.Add(-30 * 24 * time.Hour)
	rows, err := st.ListTemplatesReadyBefore(ctx, cutoff)
	if err != nil {
		t.Fatalf("ListTemplatesReadyBefore: %v", err)
	}
	gotSet := map[string]bool{}
	for _, r := range rows {
		gotSet[r.ID] = true
	}
	want := map[string]bool{"tpl-stale-ready": true}
	if len(gotSet) != len(want) {
		t.Fatalf("got %v, want exactly %v", gotSet, want)
	}
	for id := range want {
		if !gotSet[id] {
			t.Errorf("missing expected id %q", id)
		}
	}
}

// TestListTemplatesReadyBefore_EmptyStore is the no-op case. A fresh
// node has no templates; the reconciler ticks and gets back nil, which
// is a fast no-op in RunOnce.
func TestListTemplatesReadyBefore_EmptyStore(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	rows, err := st.ListTemplatesReadyBefore(ctx, time.Now())
	if err != nil {
		t.Fatalf("ListTemplatesReadyBefore on empty store: %v", err)
	}
	if len(rows) != 0 {
		t.Errorf("got %d rows on empty store, want 0", len(rows))
	}
}

// The nested-virt record (migration 15) round-trips through every write
// path, and holds only for the snapshot it was written with: a release
// before the column re-saves a snapshot without touching it, and the
// snapshot it leaves booted however that release booted VMs.
func TestTemplateSnapshotNestedVirtRecord(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Round(time.Second)

	pulled := &models.Template{
		ID: "tpl-nv-pulled", Image: "docker://alpine:3.19", Status: models.TemplateStatusReady,
		CreatedAt: now, UpdatedAt: now, HasSnapshot: true,
		SnapshotChecksum: "sha256:aa|sha256:bb", SnapshotNestedVirt: "off",
	}
	if err := st.CreateTemplate(ctx, pulled); err != nil {
		t.Fatalf("CreateTemplate: %v", err)
	}
	if got, _ := st.GetTemplate(ctx, pulled.ID); got == nil || got.SnapshotNestedVirt != "off" {
		t.Fatalf("CreateTemplate then GetTemplate: record = %+v, want off", got)
	}

	built := &models.Template{
		ID: "tpl-nv-built", Image: "docker://alpine:3.19", Status: models.TemplateStatusSnapshotting,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := st.CreateTemplate(ctx, built); err != nil {
		t.Fatalf("CreateTemplate: %v", err)
	}
	if got, _ := st.GetTemplate(ctx, built.ID); got.SnapshotNestedVirt != "" {
		t.Fatalf("a template with no snapshot yet has record %q, want empty", got.SnapshotNestedVirt)
	}
	if err := st.UpdateTemplateSnapshotReady(ctx, built.ID, "/m", "/s", 1, "sha256:cc|sha256:dd", 7, true, "on", ""); err != nil {
		t.Fatalf("UpdateTemplateSnapshotReady: %v", err)
	}
	list, err := st.ListTemplates(ctx)
	if err != nil {
		t.Fatalf("ListTemplates: %v", err)
	}
	seen := map[string]string{}
	for _, tpl := range list {
		seen[tpl.ID] = tpl.SnapshotNestedVirt
	}
	if seen[built.ID] != "on" || seen[pulled.ID] != "off" {
		t.Fatalf("ListTemplates records = %v", seen)
	}

	// What the previous release's UpdateTemplateSnapshotReady writes: a new
	// checksum, and nothing about nested virtualization.
	if _, err := st.db.ExecContext(ctx, `UPDATE firecracker_templates SET snapshot_checksum = ? WHERE id = ?`,
		"sha256:ee|sha256:ff", pulled.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.GetTemplate(ctx, pulled.ID); got.SnapshotNestedVirt != "" {
		t.Fatalf("a snapshot re-saved without the record still reads %q, want unknown", got.SnapshotNestedVirt)
	}
}

// Migration 15 runs again harmlessly (a database whose schema_migrations
// record was lost keeps its columns), and reports any other error.
func TestTemplateNestedVirtMigration(t *testing.T) {
	var m15 *schemaMigration
	for i := range newerSchemaMigrations {
		if newerSchemaMigrations[i].number == 15 {
			m15 = &newerSchemaMigrations[i]
		}
	}
	if m15 == nil || !m15.n1Safe || m15.applyTx == nil {
		t.Fatalf("migration 15 = %+v, want an n1Safe applyTx migration", m15)
	}
	ctx := context.Background()
	st := newTestStore(t)
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := m15.applyTx(ctx, tx); err != nil {
		t.Fatalf("migration 15 on a database that has the columns: %v", err)
	}
	_ = tx.Rollback()

	db := rawDB(t, filepath.Join(t.TempDir(), "no-templates.db"))
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := m15.applyTx(ctx, tx); err == nil || strings.Contains(err.Error(), "duplicate column name") {
		t.Fatalf("migration 15 on a database without templates = %v, want its error", err)
	}
}

// The save time (migration 19) round-trips through CreateTemplate, is set by
// a build's UpdateTemplateSnapshotReady and by SwapTemplateSnapshot, which
// moves it and leaves ready_at, and is read by every list. Like the
// nested-virt record, it holds only for the snapshot it was written with: a
// release before the column saves again without touching it.
func TestTemplateSnapshotSavedAtRecord(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Round(time.Second)
	earlier := now.Add(-time.Hour)

	pulled := &models.Template{
		ID: "tpl-saved-pulled", Image: "docker://alpine:3.19", Status: models.TemplateStatusReady,
		CreatedAt: now, UpdatedAt: now, HasSnapshot: true, SnapshotChecksum: "sha256:aa|sha256:bb",
		SnapshotSavedAt: &earlier,
	}
	if err := st.CreateTemplate(ctx, pulled); err != nil {
		t.Fatalf("CreateTemplate: %v", err)
	}
	if got, _ := st.GetTemplate(ctx, pulled.ID); got == nil || got.SnapshotSavedAt == nil || !got.SnapshotSavedAt.Equal(earlier) {
		t.Fatalf("CreateTemplate then GetTemplate: saved at = %+v, want %v", got, earlier)
	}

	built := &models.Template{
		ID: "tpl-saved-built", Image: "docker://alpine:3.19", Status: models.TemplateStatusSnapshotting,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := st.CreateTemplate(ctx, built); err != nil {
		t.Fatalf("CreateTemplate: %v", err)
	}
	if got, _ := st.GetTemplate(ctx, built.ID); got.SnapshotSavedAt != nil {
		t.Fatalf("a template with no snapshot yet has a save time %v", got.SnapshotSavedAt)
	}
	before := time.Now().UTC()
	if err := st.UpdateTemplateSnapshotReady(ctx, built.ID, "/t/snapshot.memory", "/t/snapshot.state", 1, "sha256:cc|sha256:dd", 7, true, "off", ""); err != nil {
		t.Fatalf("UpdateTemplateSnapshotReady: %v", err)
	}
	got, err := st.GetTemplate(ctx, built.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.SnapshotSavedAt == nil || got.SnapshotSavedAt.Before(before) || got.ReadyAt == nil || !got.ReadyAt.Equal(*got.SnapshotSavedAt) {
		t.Fatalf("after the build: saved at %v, ready at %v; want both the save's time", got.SnapshotSavedAt, got.ReadyAt)
	}
	readyAt, savedAt := *got.ReadyAt, *got.SnapshotSavedAt

	// A save again moves the save time and leaves ready_at.
	if ok, err := st.SwapTemplateSnapshot(ctx, built.ID, "sha256:cc|sha256:dd", "/t/snapshot.x.memory", "/t/snapshot.x.state", 1, "sha256:ee|sha256:ff", 7, "on", "", false); !ok || err != nil {
		t.Fatalf("swap = %v, %v", ok, err)
	}
	got, err = st.GetTemplate(ctx, built.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.SnapshotSavedAt == nil || !got.SnapshotSavedAt.After(savedAt) || got.ReadyAt == nil || !got.ReadyAt.Equal(readyAt) {
		t.Fatalf("after the swap: saved at %v (was %v), ready at %v (was %v); want the save moved, ready_at kept",
			got.SnapshotSavedAt, savedAt, got.ReadyAt, readyAt)
	}
	list, err := st.ListTemplates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, tpl := range list {
		seen[tpl.ID] = tpl.SnapshotSavedAt != nil
	}
	if !seen[built.ID] || !seen[pulled.ID] {
		t.Fatalf("ListTemplates save times read = %v", seen)
	}

	// What the previous release's save again writes: a new checksum, and no
	// save time. The recorded one is not that snapshot's.
	if _, err := st.db.ExecContext(ctx, `UPDATE firecracker_templates SET snapshot_checksum = ? WHERE id = ?`,
		"sha256:11|sha256:22", built.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.GetTemplate(ctx, built.ID); got.SnapshotSavedAt != nil {
		t.Fatalf("a snapshot saved again without the time still reads %v, want not recorded", got.SnapshotSavedAt)
	}
}

// Migration 19 runs again harmlessly (a database whose schema_migrations
// record was lost keeps its columns), and reports any other error.
func TestTemplateSnapshotSavedAtMigration(t *testing.T) {
	var m19 *schemaMigration
	for i := range newerSchemaMigrations {
		if newerSchemaMigrations[i].number == 19 {
			m19 = &newerSchemaMigrations[i]
		}
	}
	if m19 == nil || !m19.n1Safe || m19.applyTx == nil {
		t.Fatalf("migration 19 = %+v, want an n1Safe applyTx migration", m19)
	}
	ctx := context.Background()
	st := newTestStore(t)
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := m19.applyTx(ctx, tx); err != nil {
		t.Fatalf("migration 19 on a database that has the columns: %v", err)
	}
	_ = tx.Rollback()

	db := rawDB(t, filepath.Join(t.TempDir(), "no-templates.db"))
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := m19.applyTx(ctx, tx); err == nil || strings.Contains(err.Error(), "duplicate column name") {
		t.Fatalf("migration 19 on a database without templates = %v, want its error", err)
	}
}

// SwapTemplateSnapshot moves a ready template to a new snapshot only while
// the row still holds the one being replaced, and the record moves with
// the checksum it was written for.
func TestSwapTemplateSnapshot(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Round(time.Second)
	tpl := &models.Template{
		ID: "tpl-swap", Image: "docker://alpine:3.19", Status: models.TemplateStatusReady,
		CreatedAt: now, UpdatedAt: now, HasSnapshot: true, RootfsPath: "/t/rootfs.ext4",
		SnapshotMemoryPath: "/t/snapshot.memory", SnapshotStatePath: "/t/snapshot.state",
		SnapshotChecksum: "sha256:old|sha256:old",
	}
	if err := st.CreateTemplate(ctx, tpl); err != nil {
		t.Fatal(err)
	}

	// The row moved on: another checksum, then another status.
	if ok, err := st.SwapTemplateSnapshot(ctx, tpl.ID, "sha256:other|sha256:other", "/t/m2", "/t/s2", 9, "sha256:new|sha256:new", 7, "off", "", false); ok || err != nil {
		t.Fatalf("swap against a changed checksum = %v, %v; want false, nil", ok, err)
	}
	if ok, err := st.SwapTemplateSnapshot(ctx, "tpl-missing", tpl.SnapshotChecksum, "/t/m2", "/t/s2", 9, "c", 7, "off", "", false); ok || err != nil {
		t.Fatalf("swap of a missing template = %v, %v; want false, nil", ok, err)
	}

	ok, err := st.SwapTemplateSnapshot(ctx, tpl.ID, tpl.SnapshotChecksum, "/t/snapshot.x.memory", "/t/snapshot.x.state", 9, "sha256:new|sha256:new", 7, "off", "", false)
	if !ok || err != nil {
		t.Fatalf("swap = %v, %v", ok, err)
	}
	got, err := st.GetTemplate(ctx, tpl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != models.TemplateStatusReady || !got.HasSnapshot || !got.HasOverlay ||
		got.SnapshotMemoryPath != "/t/snapshot.x.memory" || got.SnapshotStatePath != "/t/snapshot.x.state" ||
		got.SnapshotChecksum != "sha256:new|sha256:new" || got.SnapshotVsockCID != 7 || got.SnapshotSizeBytes != 9 ||
		got.SnapshotNestedVirt != "off" {
		t.Fatalf("after the swap: %+v", got)
	}

	if _, err := st.MarkTemplateUnhealthy(ctx, tpl.ID, "rebuild"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := st.SwapTemplateSnapshot(ctx, tpl.ID, "sha256:new|sha256:new", "/t/m3", "/t/s3", 9, "c3", 7, "off", "", false); ok {
		t.Fatal("swapped a template that is no longer ready")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SwapTemplateSnapshot(ctx, tpl.ID, "x", "/m", "/s", 1, "c", 1, "off", "", false); err == nil {
		t.Fatal("a closed store swapped without an error")
	}
}

// TestMarkNoSnapshotTemplateUnhealthy pins the CAS the ready_no_snapshot
// rebuild (#145) starts on. Only a ready_no_snapshot row with a rootfs moves,
// and only once, so concurrent rebuild requests start one rebuild. The
// rootfs columns and ready_at stay: creates cold-boot from that disk while
// the rebuild runs, and a failed rebuild returns the row to them.
func TestMarkNoSnapshotTemplateUnhealthy(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Round(time.Second)
	mk := func(id string, status models.TemplateStatus, rootfs string) {
		t.Helper()
		if err := st.CreateTemplate(ctx, &models.Template{
			ID: id, Image: "docker://alpine:3.19", Status: status,
			RootfsPath: rootfs, RootfsSizeBytes: 4096,
			SnapshotError: "snapshotter: no TAP slot",
			CreatedAt:     now, UpdatedAt: now, ReadyAt: &now,
		}); err != nil {
			t.Fatalf("CreateTemplate %s: %v", id, err)
		}
	}

	mk("tpl-nosnap", models.TemplateStatusReadyNoSnapshot, "/var/lib/sandboxd/templates/tpl-nosnap/rootfs.ext4")
	changed, err := st.MarkNoSnapshotTemplateUnhealthy(ctx, "tpl-nosnap", "operator-requested")
	if err != nil || !changed {
		t.Fatalf("first call: changed=%v err=%v, want true, nil", changed, err)
	}
	got, err := st.GetTemplate(ctx, "tpl-nosnap")
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	if got.Status != models.TemplateStatusUnhealthy || got.SnapshotError != "operator-requested" || got.HasSnapshot {
		t.Errorf("after the CAS: status=%s snapshot_error=%q has_snapshot=%v, want unhealthy, operator-requested, false",
			got.Status, got.SnapshotError, got.HasSnapshot)
	}
	if got.RootfsPath != "/var/lib/sandboxd/templates/tpl-nosnap/rootfs.ext4" || got.RootfsSizeBytes != 4096 || got.ReadyAt == nil {
		t.Errorf("the rootfs columns moved: path=%q size=%d ready_at=%v", got.RootfsPath, got.RootfsSizeBytes, got.ReadyAt)
	}
	if changed, err := st.MarkNoSnapshotTemplateUnhealthy(ctx, "tpl-nosnap", "again"); err != nil || changed {
		t.Errorf("second call: changed=%v err=%v, want false, nil (one rebuild per request burst)", changed, err)
	}

	// No rootfs to rebuild from: refused, untouched.
	mk("tpl-nosnap-norootfs", models.TemplateStatusReadyNoSnapshot, "")
	// Every other status: refused, untouched. ready goes through
	// MarkTemplateUnhealthy, not this.
	others := []models.TemplateStatus{
		models.TemplateStatusPending, models.TemplateStatusBuildingRootfs,
		models.TemplateStatusSnapshotting, models.TemplateStatusReady,
		models.TemplateStatusFailed, models.TemplateStatusUnhealthy,
	}
	ids := []string{"tpl-nosnap-norootfs"}
	for _, status := range others {
		id := "tpl-other-" + string(status)
		mk(id, status, "/var/lib/sandboxd/templates/"+id+"/rootfs.ext4")
		ids = append(ids, id)
	}
	for _, id := range ids {
		before, _ := st.GetTemplate(ctx, id)
		changed, err := st.MarkNoSnapshotTemplateUnhealthy(ctx, id, "should be ignored")
		if err != nil || changed {
			t.Errorf("%s: changed=%v err=%v, want false, nil", id, changed, err)
		}
		after, _ := st.GetTemplate(ctx, id)
		if after.Status != before.Status || after.SnapshotError != before.SnapshotError {
			t.Errorf("%s: row moved: %s/%q -> %s/%q", id, before.Status, before.SnapshotError, after.Status, after.SnapshotError)
		}
	}

	// MarkTemplateUnhealthy keeps taking a ready row with no rootfs path,
	// as before: the rootfs check is the new path's alone.
	mk("tpl-ready-norootfs", models.TemplateStatusReady, "")
	if changed, err := st.MarkTemplateUnhealthy(ctx, "tpl-ready-norootfs", "corrupt"); err != nil || !changed {
		t.Errorf("MarkTemplateUnhealthy on a ready row with no rootfs: changed=%v err=%v, want true, nil", changed, err)
	}
	if changed, err := st.MarkNoSnapshotTemplateUnhealthy(ctx, "tpl-missing", "x"); err != nil || changed {
		t.Errorf("missing row: changed=%v err=%v, want false, nil", changed, err)
	}
}

// TestTemplateBootableAndInventory pins the one rule (#2537) the create
// path's resolver and the placement inventory share: a template being
// rebuilt (unhealthy, or snapshotting with ready_at set) is bootable and
// stays in the placement list; a first build's snapshotting (no ready_at)
// and every other build state stay out. Before, the list kept only ready
// and ready_no_snapshot, a different rule from the resolver's.
func TestTemplateBootableAndInventory(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Round(time.Second)
	cases := []struct {
		id         string
		status     models.TemplateStatus
		readyAt    bool
		bootable   bool
		rebuilding bool
	}{
		{id: "tpl-a-ready", status: models.TemplateStatusReady, readyAt: true, bootable: true},
		{id: "tpl-b-nosnap", status: models.TemplateStatusReadyNoSnapshot, readyAt: true, bootable: true},
		{id: "tpl-c-ready-no-ready-at", status: models.TemplateStatusReady, bootable: true},
		{id: "tpl-d-unhealthy", status: models.TemplateStatusUnhealthy, readyAt: true, bootable: true, rebuilding: true},
		{id: "tpl-e-rebuild-snapshotting", status: models.TemplateStatusSnapshotting, readyAt: true, bootable: true, rebuilding: true},
		{id: "tpl-f-first-snapshotting", status: models.TemplateStatusSnapshotting},
		{id: "tpl-g-pending", status: models.TemplateStatusPending},
		{id: "tpl-h-building", status: models.TemplateStatusBuildingRootfs},
		{id: "tpl-i-failed", status: models.TemplateStatusFailed},
	}
	var wantReady, wantCatalog []string
	for _, tc := range cases {
		tpl := &models.Template{ID: tc.id, Image: "img", Status: tc.status, RootfsPath: "/t/" + tc.id + "/rootfs.ext4", CreatedAt: now, UpdatedAt: now}
		if tc.readyAt {
			tpl.ReadyAt = &now
		}
		if bootable, rebuilding := TemplateBootable(tpl); bootable != tc.bootable || rebuilding != tc.rebuilding {
			t.Errorf("TemplateBootable(%s) = %v, %v; want %v, %v", tc.id, bootable, rebuilding, tc.bootable, tc.rebuilding)
		}
		if err := st.CreateTemplate(ctx, tpl); err != nil {
			t.Fatalf("CreateTemplate %s: %v", tc.id, err)
		}
		wantCatalog = append(wantCatalog, tc.id)
		if tc.bootable {
			wantReady = append(wantReady, tc.id)
		}
	}
	if b, r := TemplateBootable(nil); b || r {
		t.Errorf("TemplateBootable(nil) = %v, %v; want false, false", b, r)
	}
	ready, catalog, err := st.ListTemplateInventoryIDs(ctx)
	if err != nil {
		t.Fatalf("ListTemplateInventoryIDs: %v", err)
	}
	if strings.Join(ready, ",") != strings.Join(wantReady, ",") {
		t.Errorf("placement inventory = %v, want %v", ready, wantReady)
	}
	if strings.Join(catalog, ",") != strings.Join(wantCatalog, ",") {
		t.Errorf("catalogue = %v, want %v", catalog, wantCatalog)
	}

	// A rebuild that ends goes back to ready (or ready_no_snapshot), still
	// listed; one row at a time through the real transitions.
	if changed, err := st.MarkTemplateUnhealthy(ctx, "tpl-a-ready", "corrupt"); err != nil || !changed {
		t.Fatalf("MarkTemplateUnhealthy: %v, %v", changed, err)
	}
	if err := st.UpdateTemplateStatus(ctx, "tpl-a-ready", models.TemplateStatusSnapshotting, "/t/tpl-a-ready/rootfs.ext4", "", 0); err != nil {
		t.Fatalf("to snapshotting: %v", err)
	}
	if ids, _ := st.ListReadyTemplateIDs(ctx); !strings.Contains(strings.Join(ids, ","), "tpl-a-ready") {
		t.Errorf("a ready template's rebuild left the placement list: %v", ids)
	}
}
