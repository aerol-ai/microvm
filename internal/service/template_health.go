package service

// template_health.go is the Phase 6 PR-A service-layer side of
// snapshot corruption recovery. Two entry points:
//
//   - MarkSnapshotCorrupt is called from two sites: the cold-load
//     intercept inline in createFirecrackerSandbox (when the driver
//     returns an ErrSnapshotCorrupt-wrapping error), and the
//     warm-spawn path via the firecracker.TemplateHealthNotifier
//     interface (which *Service satisfies). Idempotent: many
//     concurrent Creates can hit the same corrupt snapshot in a burst
//     and only the first transitions the row + kicks the rebuild.
//
//   - RebuildTemplateSnapshot reruns the snapshot phase against the
//     existing on-disk rootfs (which is presumed intact — the build
//     succeeded once and only the snapshot artifact corrupted). If
//     the rootfs is *also* corrupt the snapshotter will fail; we then
//     flip to ready_no_snapshot via the existing
//     UpdateTemplateSnapshotFailed path, preserving the cold-boot
//     fallback. An operator can rebuild a ready_no_snapshot template
//     the same way (#145). A from-scratch rebuild that also builds the
//     rootfs again under the same id is not done here: it would have to
//     replace a disk that stopped sandboxes and cold-boot creates use.
//
// The notifier-interface contract is declared in
// internal/runtime/firecracker/health.go; we don't import that
// package here (cycle), so the method signature is matched
// structurally.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// MarkSnapshotCorrupt transitions a template from ready to unhealthy
// and, on the first such transition for a given corruption event,
// kicks an async snapshot rebuild. Subsequent concurrent calls for
// the same template return nil with no rebuild kicked — the
// idempotent UPDATE ... WHERE status='ready' is the gating primitive.
//
// reason is logged + persisted to the snapshot_error column so the
// operator-facing GET /v1/templates/{id} payload carries the
// human-readable detail.
//
// The method swallows store/rebuild errors after logging — the caller
// (driver.Create's failure path / warm-spawn notifier) is already
// returning its own user-facing error. The notification is a
// best-effort hint to the service layer; failing to honour it leaves
// the system no worse than today (next corruption observation
// retries).
func (s *Service) MarkSnapshotCorrupt(ctx context.Context, templateID, reason string) error {
	if templateID == "" {
		return errors.New("template id is required")
	}
	changed, err := s.store.MarkTemplateUnhealthy(ctx, templateID, reason)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// Template was deleted between the corrupt-load and the
			// mark — nothing to rebuild. Treat as no-op success.
			return nil
		}
		s.logger.Warn("mark snapshot corrupt: store update failed",
			"template_id", templateID, "reason", reason, "error", err)
		return err
	}
	if !changed {
		// Concurrent observer already transitioned the row. The
		// rebuild kick is bound to the first observer; we stay out
		// of its way.
		return nil
	}
	s.logger.Warn("template snapshot unusable (see reason); template marked unhealthy, rebuild kicked",
		"template_id", templateID, "reason", reason)
	addTemplateUnhealthyGauge(1)
	s.kickSnapshotRebuild(templateID)
	return nil
}

// RekickUnhealthyTemplatesAtStart sweeps every firecracker_templates
// row in status='unhealthy' and re-kicks the snapshot rebuild for each.
//
// Closes the crash-mid-rebuild gap: MarkSnapshotCorrupt flips the row
// then spawns an async kickSnapshotRebuild goroutine. If sandboxd dies
// between the row flip and the rebuild completing, the row is stuck
// unhealthy on restart and no caller re-kicks it — every subsequent
// create against that template fails with a confusing "template
// unhealthy" error until an operator intervenes.
//
// Designed to be called once at daemon start, after the snapshotter +
// CID-allocator wiring has landed (without those, RebuildTemplateSnapshot
// would refuse with a clear error and the rebuild would never happen).
// Returns nil and only logs on store errors — a daemon that can't list
// templates should still start, since the rest of the service may be
// healthy and the scanner re-runs on the next process restart.
//
// Idempotency: safe under repeated daemon starts. The CAS in
// MarkTemplateUnhealthy is not re-entered (the row is already
// unhealthy), and RebuildTemplateSnapshot re-checks the row's state
// before doing any work, so a row that another caller already recovered
// between this list and the rebuild kick short-circuits cleanly.
func (s *Service) RekickUnhealthyTemplatesAtStart(ctx context.Context) {
	if s.templateSnapshotter == nil || s.templateCIDAllocator == nil {
		// Without wiring the rebuild path can't run; logging here would
		// fire on every non-Firecracker deployment that imports this
		// package. The caller (main.go) gates the call on
		// cfg.EnableFirecracker, so a no-op return here means
		// "Firecracker enabled but template build wiring incomplete" —
		// worth a single warning.
		s.logger.Warn("rekick unhealthy templates skipped: snapshotter or cid allocator not wired")
		return
	}
	templates, err := s.store.ListUnhealthyTemplates(ctx)
	if err != nil {
		s.logger.Warn("rekick unhealthy templates: list failed", "error", err)
		return
	}
	// Seed the gauge so the operator's "unhealthy templates" panel is
	// accurate from t=0 of the daemon process, not just after the first
	// MarkSnapshotCorrupt or RebuildTemplateSnapshot transition. The
	// rebuild kicks below each decrement on completion.
	recordTemplateUnhealthyGauge(int64(len(templates)))
	if len(templates) == 0 {
		return
	}
	s.logger.Info("audit rekick unhealthy templates at start", "count", len(templates))
	for _, tpl := range templates {
		s.logger.Warn("rekick unhealthy template after daemon restart",
			"template_id", tpl.ID, "snapshot_error", tpl.SnapshotError)
		s.kickSnapshotRebuild(tpl.ID)
	}
}

// templateGOARCH is runtime.GOARCH, replaced in tests. Nested
// virtualization is hidden, and records checked, on amd64 only
// (firecracker.NestedVirtApplies).
var templateGOARCH = runtime.GOARCH

// ResaveTemplateSnapshotsForNestedVirtAtStart saves again, with this node's
// SB_FIRECRACKER_NESTED_VIRT setting, every ready template whose snapshot
// was saved under the other setting (or before the setting was recorded),
// every template snapshotted before the overlay placeholder, whose
// read-write root drive no longer loads, and every template whose snapshot
// is in a format this node's binary cannot load (templateResaveReason).
// A snapshot load restores the CPU the VM saved, so until then each clone
// of such a template gets the old CPU, as before the setting existed; the
// warm pool skips the template meanwhile. Creates from a template in a
// format the binary cannot load boot its disks until then.
//
// A ready template saved before formats were recorded is described first,
// in this call (one `--describe-snapshot` each, once ever:
// describeTemplateFormat).
//
// The template stays in service the whole time: resaveTemplateSnapshot
// saves to new file names and swaps the row only if it is unchanged, so
// creates keep loading the old snapshot until the swap, and clones already
// running keep the files they loaded. The saves run one at a time in the
// background, so an upgrade does not boot a VM per template at once. A
// save that fails leaves the template as it was, and the next start tries
// again.
//
// It also removes the snapshot files of ready templates that their row no
// longer names (left by an earlier save): at start nothing loads them, as
// the API is not serving yet and the warm pool's VMs were stopped. Call it
// after RekickUnhealthyTemplatesAtStart; it only touches ready rows.
func (s *Service) ResaveTemplateSnapshotsForNestedVirtAtStart(ctx context.Context) {
	if s.templateSnapshotter == nil || s.templateCIDAllocator == nil {
		return
	}
	templates, err := s.store.ListTemplates(ctx)
	if err != nil {
		s.logger.Warn("resave templates for nested virtualization: list failed", "error", err)
		return
	}
	allowed := s.cfg.FirecrackerNestedVirt
	binary := s.binarySnapshotFormat()
	var stale []string
	for _, tpl := range templates {
		if tpl.Status != models.TemplateStatusReady || !tpl.HasSnapshot {
			continue
		}
		s.removeUnusedTemplateSnapshotFiles(tpl)
		// A snapshot saved before formats were recorded is described here,
		// once: the answer is kept with its checksum, so no later start
		// asks again (template_format.go).
		s.describeTemplateFormat(ctx, tpl)
		if templateResaveReason(tpl, allowed, binary) != "" && s.claimTemplateResave(tpl.ID) {
			stale = append(stale, tpl.ID)
		}
	}
	if len(stale) == 0 {
		return
	}
	s.logger.Info("audit saving template snapshots again for the nested virtualization setting, a pre-overlay snapshot or a snapshot format this Firecracker cannot load, one at a time",
		"count", len(stale), "nested_virt", firecracker.NestedVirtSetting(allowed), "binary_format", binary)
	for _, id := range stale {
		s.queueTemplateResave(id)
	}
}

// templateSaveTimeout bounds one VM that saves a template's snapshot.
func (s *Service) templateSaveTimeout() time.Duration {
	if timeout := s.cfg.FirecrackerTemplateBuildTimeout; timeout > 0 {
		return timeout
	}
	return defaultTemplateBuildTimeout
}

// templateResaveReason says why a ready template's snapshot must be saved
// again, or "" when it need not be:
//   - "pre_overlay": it was saved before the overlay placeholder
//     (HasOverlay false). Those snapshots hold the root drive read-write,
//     and the driver stages a template's rootfs read-only for every load
//     (chrootSharedFile), so such a snapshot no longer loads until it is
//     saved again, which puts the root drive read-only and adds the
//     placeholder;
//   - "nested_virt": it was saved under the other SB_FIRECRACKER_NESTED_VIRT
//     setting (amd64 only, where the setting does something);
//   - "snapshot_format": this node's binary (binary, its latched format)
//     cannot load the snapshot's format. Creates boot the template's disks
//     until the new save is in place. Unknown on either side is not
//     judged, as on the create path.
func templateResaveReason(tpl *models.Template, nestedVirtAllowed bool, binary firecracker.SnapshotFormat) string {
	switch {
	case !tpl.HasOverlay:
		return "pre_overlay"
	case firecracker.NestedVirtApplies(templateGOARCH) && !firecracker.NestedVirt(tpl.SnapshotNestedVirt).Matches(nestedVirtAllowed):
		return "nested_virt"
	case binary.CannotLoad(firecracker.SnapshotFormat(tpl.SnapshotFormat)):
		return "snapshot_format"
	}
	return ""
}

// errTemplateMovedOn: the template changed while its snapshot was being
// saved again (a rebuild, a delete, another save), so the new save is
// dropped and the row is left to whoever changed it.
var errTemplateMovedOn = errors.New("the template changed while its snapshot was saved again")

// resaveTemplateSnapshot saves a ready template's snapshot again, with this
// node's setting and binary, without taking the template out of service:
// for a templateResaveReason, or, with none, because rotation is on and the
// snapshot is older than its max age (reason "rotation",
// templateRotationDue).
func (s *Service) resaveTemplateSnapshot(ctx context.Context, listed *models.Template) error {
	defer s.lockTemplateSnapshot(listed.ID)()
	return s.resaveTemplateSnapshotLocked(ctx, listed.ID)
}

// resaveTemplateSnapshotLocked is resaveTemplateSnapshot for a caller that
// holds the template's snapshot lock.
func (s *Service) resaveTemplateSnapshotLocked(ctx context.Context, templateID string) error {
	// Read the row under the lock: a rebuild, a delete or another save may
	// have changed it since the sweep listed it or a create reported it.
	tpl, err := s.store.GetTemplate(ctx, templateID)
	if errors.Is(err, store.ErrNotFound) {
		return errTemplateMovedOn
	}
	if err != nil {
		return fmt.Errorf("get template: %w", err)
	}
	binary := s.binarySnapshotFormat()
	reason := templateResaveReason(tpl, s.cfg.FirecrackerNestedVirt, binary)
	if reason == "" && s.templateRotationDue(tpl, time.Now()) {
		reason = "rotation"
	}
	if tpl.Status != models.TemplateStatusReady || !tpl.HasSnapshot || reason == "" {
		return errTemplateMovedOn
	}
	cid, err := s.templateCIDAllocator.AllocateForTemplate(ctx, tpl.ID)
	if err != nil {
		return fmt.Errorf("cid allocate: %w", err)
	}
	memOut, stateOut := newTemplateSnapshotPaths(filepath.Dir(tpl.RootfsPath))
	overlayOut := firecracker.SnapshotOverlayPath(memOut)
	drop := func() {
		_ = os.Remove(memOut)
		_ = os.Remove(stateOut)
		_ = os.Remove(overlayOut)
	}
	snap, err := s.templateSnapshotter.SnapshotTemplate(ctx, TemplateSnapshotRequest{
		TemplateID:     tpl.ID,
		RootfsPath:     tpl.RootfsPath,
		OutMemoryPath:  memOut,
		OutStatePath:   stateOut,
		OutOverlayPath: overlayOut,
		GuestCID:       cid,
		MemoryMB:       s.cfg.FirecrackerTemplateMemoryMB,
		VCPU:           s.cfg.FirecrackerTemplateVCPU,
	})
	if err != nil {
		drop()
		return fmt.Errorf("snapshotter: %w", err)
	}
	// A node that pushes templates marks the template for a push in the
	// swap's own statement, so the registry serves the new copy and a
	// crash cannot leave it unpushed (D9). This node holds the template's
	// row, so it is the template's owner, even when its files were pulled
	// back from the registry (SwapTemplateSnapshot).
	markPush := s.templateArtifactPusher != nil
	swapped, err := s.store.SwapTemplateSnapshot(ctx, tpl.ID, tpl.SnapshotChecksum, memOut, stateOut,
		snap.MemorySizeBytes+snap.StateSizeBytes, snap.Checksum, cid, snap.NestedVirt, snap.SnapshotFormat, markPush)
	if err != nil || !swapped {
		drop()
		if err == nil {
			err = errTemplateMovedOn
		}
		return err
	}
	if markPush {
		s.kickTemplateArtifactPushReconciler(tpl.ID)
	}
	s.MarkArtifactCatalogDirty(cluster.ArtifactKindTemplate)
	if mErr := writeTemplateManifest(filepath.Join(filepath.Dir(tpl.RootfsPath), templateManifestFilename), templateManifest{
		SourceImage:      tpl.Image,
		SnapshotChecksum: snap.Checksum,
		VsockCID:         cid,
		NestedVirt:       snap.NestedVirt,
		SnapshotFormat:   snap.SnapshotFormat,
		WritableRoot:     snap.RootOverlay,
		CreatedAt:        time.Now().UTC(),
	}); mErr != nil {
		s.logger.Warn("template snapshot save: manifest write failed", "template_id", tpl.ID, "error", mErr)
	}
	s.logger.Info("audit template snapshot saved again", "template_id", tpl.ID, "reason", reason,
		"nested_virt", firecracker.NestedVirtSetting(s.cfg.FirecrackerNestedVirt), "binary_format", binary)
	return nil
}

// lockTemplateSnapshot serializes the VMs that save one template's
// snapshot (a build's, a rebuild's, a nested-virtualization re-save's).
// They all use the VM id tpl-snap-<id>, with its TAP slot, run dir and API
// socket, so two at once would tear each other down. Returns the unlock.
func (s *Service) lockTemplateSnapshot(templateID string) func() {
	s.templateSnapshotLocksMu.Lock()
	if s.templateSnapshotLocks == nil {
		s.templateSnapshotLocks = make(map[string]*templateSnapshotLock)
	}
	l := s.templateSnapshotLocks[templateID]
	if l == nil {
		l = &templateSnapshotLock{}
		s.templateSnapshotLocks[templateID] = l
	}
	l.refs++
	s.templateSnapshotLocksMu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		s.templateSnapshotLocksMu.Lock()
		// The entry goes with its last holder or waiter, so the map holds
		// only templates being saved, never every id ever seen. A waiter
		// counted in refs keeps it, so two callers never get two locks.
		if l.refs--; l.refs == 0 {
			delete(s.templateSnapshotLocks, templateID)
		}
		s.templateSnapshotLocksMu.Unlock()
	}
}

// tryLockTemplateSnapshot is lockTemplateSnapshot without the wait: false,
// with nothing held, while a save of the template holds the lock.
func (s *Service) tryLockTemplateSnapshot(templateID string) (func(), bool) {
	s.templateSnapshotLocksMu.Lock()
	if s.templateSnapshotLocks == nil {
		s.templateSnapshotLocks = make(map[string]*templateSnapshotLock)
	}
	l := s.templateSnapshotLocks[templateID]
	if l == nil {
		l = &templateSnapshotLock{}
		s.templateSnapshotLocks[templateID] = l
	}
	if !l.mu.TryLock() {
		s.templateSnapshotLocksMu.Unlock()
		return nil, false
	}
	l.refs++
	s.templateSnapshotLocksMu.Unlock()
	return func() {
		l.mu.Unlock()
		s.templateSnapshotLocksMu.Lock()
		if l.refs--; l.refs == 0 {
			delete(s.templateSnapshotLocks, templateID)
		}
		s.templateSnapshotLocksMu.Unlock()
	}, true
}

// templateSnapshotLock is one template's lock and the number of callers
// holding or waiting on it.
type templateSnapshotLock struct {
	mu   sync.Mutex
	refs int
}

// withTemplateSnapshotLock runs fn under the template's snapshot lock, with
// a timeout that starts once the lock is held: a save that waited behind
// another save of the same template still gets its whole time.
func (s *Service) withTemplateSnapshotLock(templateID string, timeout time.Duration, fn func(ctx context.Context) error) error {
	defer s.lockTemplateSnapshot(templateID)()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return fn(ctx)
}

// newTemplateSnapshotPaths names a new snapshot of a template in its
// folder. A save to new names never changes the files a running clone
// loaded: with the jailer, each clone's jail holds a hard link to them, and
// Firecracker maps the memory file; writing the old name in place would
// change the memory under every such clone.
func newTemplateSnapshotPaths(dir string) (memPath, statePath string) {
	gen := strconv.FormatInt(time.Now().UnixNano(), 36)
	return filepath.Join(dir, "snapshot."+gen+".memory"), filepath.Join(dir, "snapshot."+gen+".state")
}

// isTemplateSnapshotFile reports whether a template folder's entry is a
// snapshot file: the build's names or newTemplateSnapshotPaths's, and the
// overlay image named after either memory file.
func isTemplateSnapshotFile(name string) bool {
	if name == snapshotMemoryFilename || name == snapshotStateFilename || name == "snapshot.overlay" {
		return true
	}
	rest, ok := strings.CutPrefix(name, "snapshot.")
	if !ok {
		return false
	}
	return strings.HasSuffix(rest, ".memory") || strings.HasSuffix(rest, ".state") || strings.HasSuffix(rest, ".overlay")
}

// removeUnusedTemplateSnapshotFiles removes the snapshot files in a ready
// template's folder that its row no longer names.
func (s *Service) removeUnusedTemplateSnapshotFiles(tpl *models.Template) {
	if tpl.RootfsPath == "" || tpl.SnapshotMemoryPath == "" || tpl.SnapshotStatePath == "" {
		return
	}
	dir := filepath.Dir(tpl.RootfsPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	overlay := TemplateSnapshotOverlayPath(tpl)
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if !e.Type().IsRegular() || !isTemplateSnapshotFile(e.Name()) || path == tpl.SnapshotMemoryPath || path == tpl.SnapshotStatePath || path == overlay {
			continue
		}
		if err := os.Remove(path); err != nil {
			s.logger.Warn("template snapshot file left over; not removed", "template_id", tpl.ID, "path", path, "error", err)
		}
	}
}

// RequestTemplateRebuild is the operator-triggered entry point for
// re-running the snapshot phase of a template. It is the service-layer
// half of POST /v1/templates/{id}/rebuild.
//
// State semantics:
//
//   - ready: delegate to MarkSnapshotCorrupt(reason="operator-requested").
//     The store-side CAS (UPDATE...WHERE status='ready') makes the
//     transition idempotent under concurrent operator requests — N
//     parallel callers collapse to one ready→unhealthy transition and one
//     rebuild kick. The N-1 callers that lose the race see the post-
//     transition row on the re-read below and get a successful 202.
//   - ready_no_snapshot: rebuildNoSnapshotTemplate. The same CAS, from
//     ready_no_snapshot, and the same rebuild, from the rootfs the row
//     already has (#145).
//   - unhealthy: a rebuild is already in flight (or will be re-kicked by
//     RekickUnhealthyTemplatesAtStart on next daemon restart). Returning
//     the row as-is is the simplest UX — operator polls GET /v1/templates/{id}
//     for the transition back to ready.
//   - anything else: ErrTemplateNotRebuildable. See the sentinel's
//     docstring for the reasoning per state.
//
// The 202-with-current-template response shape mirrors the rest of the
// async template lifecycle (POST /v1/templates also returns 202 with a
// PENDING row), so SDK callers can reuse their existing "poll until
// status=ready" code path.
func (s *Service) RequestTemplateRebuild(ctx context.Context, templateID string) (*models.Template, error) {
	if templateID == "" {
		return nil, errors.New("template id is required")
	}
	tpl, err := s.store.GetTemplate(ctx, templateID)
	if err != nil {
		return nil, err
	}
	switch tpl.Status {
	case models.TemplateStatusReady:
		if err := s.MarkSnapshotCorrupt(ctx, templateID, "operator-requested"); err != nil {
			return nil, err
		}
		// Re-read so the response reflects the post-transition state.
		// MarkSnapshotCorrupt's CAS may have lost to a concurrent caller,
		// in which case the row is unhealthy already — that's still the
		// correct answer to return.
		return s.store.GetTemplate(ctx, templateID)
	case models.TemplateStatusReadyNoSnapshot:
		if err := s.rebuildNoSnapshotTemplate(ctx, tpl); err != nil {
			return nil, err
		}
		return s.store.GetTemplate(ctx, templateID)
	case models.TemplateStatusUnhealthy:
		// Already in the rebuild pipeline; no second kick. The rebuild
		// either ran in this process (and we'll see ready on the next
		// poll) or will run on the next daemon restart via
		// RekickUnhealthyTemplatesAtStart.
		return tpl, nil
	default:
		return nil, fmt.Errorf("%w: current status=%s", models.ErrTemplateNotRebuildable, tpl.Status)
	}
}

// rebuildNoSnapshotTemplate takes a new snapshot of a ready_no_snapshot
// template from the rootfs it already has (#145): its build made the disk,
// and only the snapshot failed, most often for a reason that passes (no
// TAP slot or CID, a timeout). The row moves to unhealthy (a CAS, so
// concurrent requests start one rebuild) and the snapshot rebuild runs, as
// for a damaged snapshot. Creates keep cold-booting from the rootfs
// meanwhile, and a rebuild that fails puts the row back to
// ready_no_snapshot with the rootfs as it was. It never writes the rootfs:
// a template whose disk is bad still needs deleting and creating again.
//
// A node that cannot take snapshots refuses, as there is nothing to run:
// the row would stay unhealthy until a restart, whose rekick skips it too.
// A row without a rootfs path is refused by the CAS (lost the race to a
// delete, or never had one), the same 412.
func (s *Service) rebuildNoSnapshotTemplate(ctx context.Context, tpl *models.Template) error {
	if s.templateSnapshotter == nil || s.templateCIDAllocator == nil || !s.cfg.FirecrackerSnapshotEnabled {
		return fmt.Errorf("%w: current status=%s and this node takes no snapshots (SB_FIRECRACKER_SNAPSHOT_ENABLED)",
			models.ErrTemplateNotRebuildable, tpl.Status)
	}
	changed, err := s.store.MarkNoSnapshotTemplateUnhealthy(ctx, tpl.ID, "operator-requested")
	if err != nil {
		return err
	}
	if !changed {
		// Another request moved it first (it is unhealthy, its rebuild
		// started), or it has no rootfs. Re-read to tell them apart.
		cur, gerr := s.store.GetTemplate(ctx, tpl.ID)
		if gerr != nil {
			return gerr
		}
		if cur.Status == models.TemplateStatusUnhealthy {
			return nil
		}
		return fmt.Errorf("%w: current status=%s", models.ErrTemplateNotRebuildable, cur.Status)
	}
	s.logger.Warn("template has no snapshot; template marked unhealthy, rebuild kicked from its rootfs",
		"template_id", tpl.ID, "reason", "operator-requested", "previous_snapshot_error", tpl.SnapshotError)
	addTemplateUnhealthyGauge(1)
	s.kickSnapshotRebuild(tpl.ID)
	return nil
}

// kickSnapshotRebuild spawns the rebuild goroutine. Detached context
// + bounded timeout match kickTemplateBuild — the rebuild outlives
// the request that triggered it (which has already returned a 500 to
// the user), and a wedged snapshotter cannot pin the goroutine
// forever. The rebuild caller is the single source of "should we
// kick" — MarkSnapshotCorrupt gates this on the row transition
// having actually happened, so concurrent corruption observations
// produce exactly one rebuild.
func (s *Service) kickSnapshotRebuild(templateID string) {
	timeout := s.cfg.FirecrackerTemplateBuildTimeout
	if timeout <= 0 {
		timeout = defaultTemplateBuildTimeout
	}
	// Track the goroutine so callers can join it. A rebuild writes into the
	// templates directory, and an untracked one outlives whoever owns that
	// directory: tests saw TempDir cleanup race a still-writing rebuild
	// ("directory not empty"), and a daemon shutdown has the same shape.
	s.templateRebuildWG.Add(1)
	go func() {
		defer s.templateRebuildWG.Done()
		// The timeout starts once the template's snapshot lock is held: a
		// rebuild queued behind a re-save of the same template still gets
		// its whole time.
		err := s.withTemplateSnapshotLock(templateID, timeout, func(ctx context.Context) error {
			return s.rebuildTemplateSnapshotLocked(ctx, templateID)
		})
		if err != nil {
			s.logger.Warn("snapshot rebuild failed",
				"template_id", templateID, "error", err)
		}
	}()
}

// WaitForTemplateRebuilds blocks until every in-flight snapshot rebuild has
// finished, or until the deadline elapses. Returns false on timeout so a
// caller can report a stuck rebuild rather than hang.
func (s *Service) WaitForTemplateRebuilds(timeout time.Duration) bool {
	if s == nil {
		return true
	}
	done := make(chan struct{})
	go func() {
		s.templateRebuildWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// RebuildTemplateSnapshot reruns the snapshot phase against an
// existing rootfs, under the template's snapshot lock. Synchronous; the
// caller provides the goroutine and the timeout. The background path,
// kickSnapshotRebuild, calls rebuildTemplateSnapshotLocked through
// withTemplateSnapshotLock instead, so its timeout starts once it holds the
// lock; this entry point is for a caller that wants to wait on the
// rebuild directly.
//
// Precondition: template must exist and be in status=unhealthy, with a
// rootfs path. A ready_no_snapshot template gets here through
// rebuildNoSnapshotTemplate, which moves it to unhealthy first.
//
// State transitions on success: unhealthy → snapshotting → ready.
// On snapshotter failure: unhealthy → snapshotting → ready_no_snapshot.
// The intermediate snapshotting state is intentional — it matches the
// kickTemplateBuild semantics so operators see a uniform state
// machine on the dashboard.
func (s *Service) RebuildTemplateSnapshot(ctx context.Context, templateID string) error {
	defer s.lockTemplateSnapshot(templateID)()
	return s.rebuildTemplateSnapshotLocked(ctx, templateID)
}

// rebuildTemplateSnapshotLocked is RebuildTemplateSnapshot for a caller that
// holds the template's snapshot lock.
func (s *Service) rebuildTemplateSnapshotLocked(ctx context.Context, templateID string) error {
	if s.templateSnapshotter == nil || s.templateCIDAllocator == nil {
		return errors.New("snapshot rebuild requires snapshotter + cid allocator wiring")
	}
	template, err := s.store.GetTemplate(ctx, templateID)
	if err != nil {
		return fmt.Errorf("get template: %w", err)
	}
	if template.Status != models.TemplateStatusUnhealthy {
		// Either someone else already recovered the template, or the
		// state machine is in an unexpected place (operator may have
		// manually transitioned). Don't rebuild — would race with
		// whoever is driving the state.
		return fmt.Errorf("template %q is %s, expected unhealthy",
			templateID, template.Status)
	}
	if template.RootfsPath == "" {
		return fmt.Errorf("template %q has no rootfs path; full rebuild required",
			templateID)
	}

	// AllocateForTemplate is idempotent — the synthetic "template:<id>"
	// key returns the same CID that the original build reserved, so
	// the snapshot's vsock device stays consistent across the rebuild.
	cid, err := s.templateCIDAllocator.AllocateForTemplate(ctx, templateID)
	if err != nil {
		// Without a CID the snapshot phase can't run. Mirror the
		// build-time fallback: flip to ready_no_snapshot so cold-boot
		// keeps working until an operator intervenes.
		snapErrMsg := fmt.Sprintf("rebuild: cid allocate: %s", err.Error())
		_ = s.store.UpdateTemplateSnapshotFailed(ctx, templateID, snapErrMsg)
		_ = s.setTemplateStatus(ctx, templateID,
			models.TemplateStatusReadyNoSnapshot, template.RootfsPath, "",
			template.RootfsSizeBytes)
		// The row is no longer unhealthy, as on the snapshotter's failure
		// path below. A ready_no_snapshot rebuild (#145) is most often a
		// retry after this very failure, so a leaked count would grow.
		addTemplateUnhealthyGauge(-1)
		return fmt.Errorf("cid allocate: %w", err)
	}

	dir := filepath.Dir(template.RootfsPath)
	// New names: clones of the old snapshot may still be running on it
	// (newTemplateSnapshotPaths). The old files go once the new snapshot is
	// in place.
	memOut, stateOut := newTemplateSnapshotPaths(dir)
	overlayOut := firecracker.SnapshotOverlayPath(memOut)

	if uerr := s.setTemplateStatus(ctx, templateID,
		models.TemplateStatusSnapshotting, template.RootfsPath, "",
		template.RootfsSizeBytes); uerr != nil {
		s.logger.Warn("snapshot rebuild: status update to snapshotting failed",
			"template_id", templateID, "error", uerr)
	}
	templateRebuildStartedTotal.Add(1)

	snap, snapErr := s.templateSnapshotter.SnapshotTemplate(ctx, TemplateSnapshotRequest{
		TemplateID:     templateID,
		RootfsPath:     template.RootfsPath,
		OutMemoryPath:  memOut,
		OutStatePath:   stateOut,
		OutOverlayPath: overlayOut,
		GuestCID:       cid,
		MemoryMB:       s.cfg.FirecrackerTemplateMemoryMB,
		VCPU:           s.cfg.FirecrackerTemplateVCPU,
	})
	if snapErr != nil {
		// Snapshot phase failed but rootfs is presumed fine. Release
		// the CID so the next rebuild attempt gets a clean slot,
		// flip to ready_no_snapshot.
		if relErr := s.templateCIDAllocator.ReleaseForTemplate(ctx, templateID); relErr != nil {
			s.logger.Warn("snapshot rebuild: cid release after failure failed",
				"template_id", templateID, "error", relErr)
		}
		if uerr := s.store.UpdateTemplateSnapshotFailed(ctx, templateID, snapErr.Error()); uerr != nil {
			s.logger.Warn("snapshot rebuild: snapshot_error update failed",
				"template_id", templateID, "error", uerr)
		}
		if uerr := s.setTemplateStatus(ctx, templateID,
			models.TemplateStatusReadyNoSnapshot, template.RootfsPath, "",
			template.RootfsSizeBytes); uerr != nil {
			s.logger.Warn("snapshot rebuild: status update to ready_no_snapshot failed",
				"template_id", templateID, "error", uerr)
		}
		s.logger.Info("audit snapshot rebuild finished",
			"template_id", templateID,
			"status", models.TemplateStatusReadyNoSnapshot,
			"snapshot_error", snapErr.Error())
		templateRebuildFailedTotal.Add(1)
		// Row left ready_no_snapshot, no longer unhealthy — drop the gauge
		// so the operator's "templates currently unhealthy" panel reflects
		// the new steady state without waiting for the next scan.
		addTemplateUnhealthyGauge(-1)
		return fmt.Errorf("snapshotter: %w", snapErr)
	}

	snapshotSize := snap.MemorySizeBytes + snap.StateSizeBytes
	if uerr := s.store.UpdateTemplateSnapshotReady(ctx, templateID, memOut, stateOut,
		snapshotSize, snap.Checksum, cid, true, snap.NestedVirt, snap.SnapshotFormat); uerr != nil {
		s.logger.Warn("snapshot rebuild: snapshot ready update failed",
			"template_id", templateID, "error", uerr)
		return fmt.Errorf("snapshot ready update: %w", uerr)
	}
	if uerr := s.setTemplateStatus(ctx, templateID,
		models.TemplateStatusReady, template.RootfsPath, "",
		template.RootfsSizeBytes); uerr != nil {
		s.logger.Warn("snapshot rebuild: final status update failed",
			"template_id", templateID, "error", uerr)
		return fmt.Errorf("final status update: %w", uerr)
	}
	// A node that pushes templates pushes the new snapshot, as a build and a
	// re-save do. Otherwise the registry keeps the old copy, or none for a
	// template that was ready_no_snapshot (#145), and a peer that pulls the
	// template never gets this snapshot. No-op without a pusher.
	if s.markTemplateForPush(ctx, templateID) {
		s.kickTemplateArtifactPushReconciler(templateID)
	}
	// Operator-facing manifest is best-effort (matches kickTemplateBuild).
	if mErr := writeTemplateManifest(filepath.Join(dir, templateManifestFilename), templateManifest{
		SourceImage:      template.Image,
		SnapshotChecksum: snap.Checksum,
		VsockCID:         cid,
		NestedVirt:       snap.NestedVirt,
		SnapshotFormat:   snap.SnapshotFormat,
		WritableRoot:     snap.RootOverlay,
		CreatedAt:        time.Now().UTC(),
	}); mErr != nil {
		s.logger.Warn("snapshot rebuild: manifest write failed",
			"template_id", templateID, "error", mErr)
	}
	// The old pair goes now, or each rotation would leave one more memory
	// file. Clones still running on it keep it: their jail holds a hard
	// link, or Firecracker keeps it mapped. Creates that resolve the
	// template from MarkTemplateUnhealthy on read has_snapshot=0; one that
	// resolved it before and is still staging when the rebuild ends fails
	// to open the old file (ENOENT, not corruption, so no new rebuild), and
	// its retry gets the new snapshot.
	// The old overlay image goes with them: clones already running have
	// their own copies of it.
	oldFiles := []string{template.SnapshotMemoryPath, template.SnapshotStatePath, firecracker.SnapshotOverlayPath(template.SnapshotMemoryPath)}
	for _, old := range oldFiles {
		if old != "" && old != memOut && old != stateOut && old != overlayOut && filepath.Dir(old) == dir {
			if rmErr := os.Remove(old); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				s.logger.Warn("snapshot rebuild: old snapshot file not removed; the next start removes it",
					"template_id", templateID, "path", old, "error", rmErr)
			}
		}
	}
	s.logger.Info("audit snapshot rebuild finished",
		"template_id", templateID,
		"status", models.TemplateStatusReady,
		"snapshot_size_bytes", snapshotSize,
		"vsock_cid", cid,
		"writable_root", snap.RootOverlay)
	templateRebuildSucceededTotal.Add(1)
	addTemplateUnhealthyGauge(-1)
	return nil
}
