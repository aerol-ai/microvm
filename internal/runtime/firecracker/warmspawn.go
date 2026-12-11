package firecracker

// warmspawn.go implements the Phase 4 PR-B WarmSpawn primitive: spawn
// a firecracker process, issue LoadSnapshot against a template's
// snapshot artifacts, and leave the VMM paused (ResumeVM=false). The
// returned handle is what the warm-VMM pool stores so a later sandbox
// create can claim it, PATCH per-sandbox state onto it, and PATCH /vm
// state=Resumed. Firecracker v1.15 to v1.18 require TAP rebinding in
// LoadSnapshot.network_overrides, so warm slots own a real TAP before the
// snapshot is loaded and transfer that TAP to the claiming sandbox on acquire.
//
// Cleanup contract: WarmSpawn is responsible for tearing down the
// firecracker process on any failure path after spawn. Success returns
// a handle whose Shutdown method the pool calls when it ages the slot
// out or the daemon shuts down — pkg/runtime/firecracker/seams.go's
// VMMHandle is the structural match for the *firecracker.vmm we
// produce here.
//
import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// WarmSpawnRequest is the per-slot input the pool's Spawner hands to
// the runtime. Mirrors vmm.SnapshotInputs from internal/pool/vmm but
// is declared here so the runtime package keeps its zero-imports-from-
// pool-vmm property (the pool imports nothing above store, and the
// runtime adapter — which lives in this package — translates between
// the two shapes).
type WarmSpawnRequest struct {
	SlotID     string
	TemplateID string
	// RootfsPath is the template's rootfs, TemplateResolution.RootfsPath.
	RootfsPath         string
	SnapshotMemoryPath string
	SnapshotStatePath  string
	SnapshotChecksum   string
	VsockCID           uint32
	HasOverlay         bool
	// SnapshotOverlayPath is the snapshot's overlay image when its guest
	// has a writable root (TemplateResolution.SnapshotOverlayPath): the
	// slot's overlay disk is a copy of it, made here, off the create path.
	SnapshotOverlayPath string
}

// WarmHandle is the runtime-side handle the pool stores after a
// successful WarmSpawn. APISocket lets the Acquire-side code (in
// Driver.Create's pool-hit path) construct a fresh REST client
// against the paused VMM; RunDir gives the Acquire code a place to
// drop the per-sandbox overlay file. Shutdown is what the pool calls
// when it ages the slot out.
//
// This intentionally mirrors the existing VMMHandle interface in
// seams.go — the production type satisfies both via embedding. The
// separate name keeps the Spawner contract narrow (no Start /
// WaitSocket / Kill exposure into the pool layer).
type WarmHandle interface {
	APISocket() string
	RunDir() string
	Shutdown(ctx context.Context, grace time.Duration) error
	// Pid is the host PID of the paused firecracker process. PR 5-C
	// needs this so PoolSpawner can hand it to the RSS sampler (warm
	// slots count toward host memory pressure even before they're
	// claimed by a sandbox). See VMMHandle.Pid for the 0-sentinel
	// contract.
	Pid() int
}

// WarmSpawn produces a paused, snapshot-loaded firecracker process
// ready for the pool to hand to the Acquire-side code. The flow
// mirrors Driver.Create's snapshot-load steps up to (but not
// including) Resume:
//
//  1. Allocate a slot rundir via the same spawn seam Create uses
//     (creates the dir, returns a non-started handle).
//  2. Allocate and realize a TAP slot under the warm slot id.
//  3. Start the VMM process and wait for its API socket.
//  4. Optionally verify the snapshot checksums (SnapshotVerifyOnLoad).
//  5. Stage every file LoadSnapshot opens into the run dir: the
//     snapshot memory and state, the template rootfs, and the overlay
//     placeholder when the template has one.
//  6. LoadSnapshot with TrackDirtyPages=true, ResumeVM=false,
//     rebinding eth0 to the warm TAP via network_overrides.
//  7. Return the handle without resuming — the Acquire code transfers
//     the TAP owner and resumes.
//
// On any failure between Start and the final return, the spawned
// firecracker process is torn down and the rundir cleaned up so the
// pool never sees a leaked handle. The contract in spawner.go
// promises this and the GC sweep depends on it.
//
// Acquire-side responsibilities (NOT done here):
//
//   - Transferring the warm slot's TAP owner from slot id to sandbox id.
//
//   - Allocating the per-sandbox overlay file. The snapshot state
//     references the 1 MiB placeholder used at capture time; the
//     Acquire path PATCHes the drive's path_on_host before Resume.
//
//   - Issuing PATCH /vm state=Resumed and the vsock handshake.
//
// In privilege mode split (M1 PR 18) the slot's jail, group and jailer run
// under the slot's ID for the VM's whole life, claimed or not: the root
// helper knows a VM by that name alone. The template's memory, state and
// disk go in read-only in one helper call, the overlay placeholder is built
// in the stage folder and moved in, and the helper gives the VM's sockets to
// sandboxd's group after the load, so a claim needs no helper call of its
// own (tryAcquireWarm).
func (d *Driver) WarmSpawn(ctx context.Context, req WarmSpawnRequest) (WarmHandle, error) {
	if d.cfg.KernelImage == "" {
		return nil, fmt.Errorf("firecracker warm-spawn: KernelImage not configured (SB_FIRECRACKER_KERNEL): %w",
			models.ErrRuntimeNotImplemented)
	}
	if req.SlotID == "" {
		return nil, errors.New("firecracker warm-spawn: slot id is empty")
	}
	if err := validateSandboxID(req.SlotID); err != nil {
		return nil, fmt.Errorf("firecracker warm-spawn: %w", err)
	}
	if req.SnapshotMemoryPath == "" || req.SnapshotStatePath == "" {
		return nil, errors.New("firecracker warm-spawn: snapshot paths are required")
	}
	if req.RootfsPath == "" {
		return nil, errors.New("firecracker warm-spawn: template rootfs path is required")
	}
	if req.VsockCID < 3 {
		// Same guard as the template snapshotter; a CID below 3 means
		// the template was built incorrectly and the resulting handle
		// would be unreachable.
		return nil, fmt.Errorf("firecracker warm-spawn: VsockCID=%d is reserved (must be >= 3)", req.VsockCID)
	}
	if d.pool == nil {
		return nil, fmt.Errorf("firecracker warm-spawn: TAP pool not registered (main.go must call SetPool): %w",
			models.ErrRuntimeNotImplemented)
	}
	if d.tapHost == nil {
		return nil, fmt.Errorf("firecracker warm-spawn: TAP host manager not registered (main.go must call SetTapHost): %w",
			models.ErrRuntimeNotImplemented)
	}

	tapSlot, err := d.pool.Allocate(ctx, req.SlotID, time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("firecracker warm-spawn: tap allocate: %w", err)
	}
	tapReleased := false
	defer func() {
		if !tapReleased {
			if relErr := d.pool.Release(context.Background(), req.SlotID); relErr != nil {
				d.logger.Warn("firecracker warm-spawn: tap release after error failed",
					"slot_id", req.SlotID, "tap", tapSlot.TapName, "error", relErr)
			}
		}
	}()

	hostSlot := *tapSlot
	hostSlot.GuestMAC = macFromCID(req.VsockCID)
	if err := d.tapHost.Ensure(ctx, hostSlot); err != nil {
		return nil, fmt.Errorf("firecracker warm-spawn: tap host ensure %s: %w", tapSlot.TapName, err)
	}
	tapRemoved := false
	defer func() {
		if !tapRemoved {
			if rmErr := d.tapHost.Remove(context.Background(), tapSlot.TapName); rmErr != nil {
				d.logger.Warn("firecracker warm-spawn: tap remove after error failed",
					"slot_id", req.SlotID, "tap", tapSlot.TapName, "error", rmErr)
			}
		}
	}()

	// Step 1: spawn the VMM (creates the runDir we'll later use as
	// the overlay backing store + as the slot's identity in `ps`).
	handle, err := d.spawn(d.cfg, req.SlotID)
	if err != nil {
		return nil, fmt.Errorf("firecracker warm-spawn: spawn handle: %w", err)
	}
	// The cleanup closure is captured before any subsequent step so
	// every error path below can flip cleanupNeeded=true and let
	// defer do the work — same flag-and-defer pattern Driver.Create
	// uses (pr-review.md §4).
	cleanupNeeded := true
	defer func() {
		if !cleanupNeeded {
			return
		}
		// Best-effort process teardown. The VMM may or may not be
		// running depending on where we failed; Shutdown handles
		// both cases (it's a no-op if the process never started).
		_ = handle.Shutdown(context.Background(), 3*time.Second)
		if cErr := handle.Cleanup(); cErr != nil {
			d.logger.Warn("firecracker warm-spawn: cleanup failed",
				"slot_id", req.SlotID, "error", cErr)
		}
	}()

	// Step 2: start the firecracker process and wait for its API
	// socket to appear. The 5s ceiling matches Create's; cold-spawn
	// firecracker is sub-100ms on a healthy host.
	formatProbe := d.latchedProbe()
	if err := handle.Start(ctx); err != nil {
		return nil, fmt.Errorf("firecracker warm-spawn: vmm start: %w", err)
	}
	if err := handle.WaitSocket(ctx, 5*time.Second); err != nil {
		return nil, fmt.Errorf("firecracker warm-spawn: wait api socket: %w (stderr: %s)",
			err, handle.StderrTail())
	}
	// The format the slot's VM writes, read now, as Create does
	// (startedSnapshotFormat): the claim, on the create path, takes it
	// from the slot.
	format := d.startedSnapshotFormat(formatProbe)

	// Step 3: optional snapshot integrity check. Same gate as
	// Driver.configureVMMForLoad uses — operators can bypass it for
	// raw-load-cost benchmarking via
	// SB_FIRECRACKER_SNAPSHOT_VERIFY_ON_LOAD=false.
	//
	// Phase 6 PR-A: on ErrSnapshotCorrupt (checksum mismatch — wrapped
	// by verifySnapshotChecksum) notify the service layer so it can
	// transition the template to UNHEALTHY and kick a rebuild. Without
	// this hook the refill loop would spin forever on the same corrupt
	// template — the lister filters on status=ready and only the
	// service-side MarkSnapshotCorrupt moves the row out of ready.
	if d.cfg.SnapshotVerifyOnLoad && req.SnapshotChecksum != "" {
		if err := d.verifySnapshotForLoad(req.TemplateID, req.SnapshotMemoryPath, req.SnapshotStatePath, req.SnapshotOverlayPath, req.SnapshotChecksum); err != nil {
			if errors.Is(err, models.ErrSnapshotCorrupt) {
				d.notifyCorrupt(ctx, req.TemplateID, err.Error())
			}
			return nil, fmt.Errorf("firecracker warm-spawn: snapshot integrity: %w", err)
		}
	}

	// Step 4: LoadSnapshot. TrackDirtyPages=true unconditionally
	// (matches Driver.configureVMMForLoad — costs nothing on the
	// first load, required for CoW). ResumeVM=false keeps the VMM
	// paused so the Acquire code can PATCH per-sandbox state on top
	// of the snapshot's references before issuing Resume.
	client := d.newClient(handle.APISocket())
	var snapshotMemoryPath, snapshotStatePath string
	if d.split != nil {
		// The three read-only files in one helper call, as the cold load
		// shares them; they stay sandboxd's, with the jailer's group reading.
		if err := d.splitShare(ctx, handle.RunDir(), sharedFile{sandboxSnapshotMemoryFileName, req.SnapshotMemoryPath},
			sharedFile{sandboxSnapshotStateFileName, req.SnapshotStatePath}, sharedFile{rootfsFileName, req.RootfsPath}); err != nil {
			return nil, fmt.Errorf("firecracker warm-spawn: stage snapshot load artifacts: %w", err)
		}
		snapshotMemoryPath, snapshotStatePath = sandboxSnapshotMemoryFileName, sandboxSnapshotStateFileName
	} else {
		snapshotMemoryPath, snapshotStatePath, err = d.stageSnapshotLoadPaths(handle.RunDir(), req.SnapshotMemoryPath, req.SnapshotStatePath)
		if err != nil {
			return nil, fmt.Errorf("firecracker warm-spawn: stage snapshot load artifacts: %w", err)
		}
	}
	// The snapshot's root drive names rootfs.ext4 (chroot-relative under
	// the jailer), and LoadSnapshot opens it, so it is staged here, the
	// way Create stages it for the cold load (Step 3, then
	// configureVMMForLoad): linked or copied from the template, then kept
	// root's with the jailer's group and mode 0640 (chrootSharedFile). A
	// link shares the template's own file with every other VM of the
	// template, so it is never given to the jailer's user, not even while
	// the slot waits in the pool. Firecracker only reads it: every
	// template the pool warms was snapshotted with an overlay drive, so
	// its root drive is read-only, which PATCH /drives cannot change; the
	// guest writes to the overlay. A snapshot with a read-write root drive
	// (from before the overlay) cannot open it and fails the spawn; the
	// warm lister skips those templates until the service saves them
	// again. The pool-hit path reuses this file as it is: it is the rootfs
	// the paused VM was loaded against.
	if d.split == nil {
		rootfsPath := filepath.Join(handle.RunDir(), rootfsFileName)
		if err := linkOrCopyRootfs(req.RootfsPath, rootfsPath); err != nil {
			return nil, fmt.Errorf("firecracker warm-spawn: stage template rootfs: %w", err)
		}
		if _, err := d.chrootSharedFile(handle.RunDir(), rootfsPath, rootfsFileName); err != nil {
			return nil, fmt.Errorf("firecracker warm-spawn: stage template rootfs: %w", err)
		}
	}
	// The overlay drive LoadSnapshot opens. For a snapshot whose guest has
	// a writable root it is this slot's copy of the template's overlay
	// image (root_overlay.go), which the claim then uses as it is; else
	// the placeholder, which the claim replaces.
	rootOverlay := req.SnapshotOverlayPath != ""
	if rootOverlay || req.HasOverlay {
		overlayPath := filepath.Join(stageDirOf(handle), overlayFileName)
		if rootOverlay {
			if err := copyOverlayImage(req.SnapshotOverlayPath, overlayPath); err != nil {
				return nil, fmt.Errorf("firecracker warm-spawn: %w", err)
			}
		} else if err := allocateSparse(overlayPath, overlayPlaceholderBytes); err != nil {
			return nil, fmt.Errorf("firecracker warm-spawn: overlay placeholder alloc: %w", err)
		}
		if _, err := d.chrootFilePath(handle.RunDir(), overlayPath, overlayFileName); err != nil {
			return nil, fmt.Errorf("firecracker warm-spawn: stage overlay: %w", err)
		}
	}
	if err := client.LoadSnapshot(ctx, firecracker.SnapshotLoad{
		SnapshotPath: snapshotStatePath,
		MemBackend: &firecracker.MemoryBackend{
			BackendType: "File",
			BackendPath: snapshotMemoryPath,
		},
		TrackDirtyPages: true,
		ResumeVM:        false,
		NetworkOverrides: []firecracker.NetworkOverride{{
			IfaceID:     primaryIfaceID,
			HostDevName: tapSlot.TapName,
		}},
	}); err != nil {
		return nil, fmt.Errorf("firecracker warm-spawn: LoadSnapshot: %w", err)
	}
	if d.split != nil {
		// The load bound the vsock socket: the helper gives it to
		// sandboxd's group now, off the create path.
		if err := shareSockets(ctx, handle); err != nil {
			return nil, fmt.Errorf("firecracker warm-spawn: share sockets: %w", err)
		}
	}

	d.logger.Info("firecracker warm-spawn: paused VMM ready",
		"slot_id", req.SlotID, "template_id", req.TemplateID,
		"api_socket", handle.APISocket(), "vsock_cid", req.VsockCID,
		"tap", tapSlot.TapName)

	// Phase 5: register the warm slot with the RSS sampler under its
	// slot ID. The slot's firecracker process counts toward host memory
	// pressure from this moment, even before any sandbox claims it.
	// tryAcquireWarm re-keys (slotID → sandboxID) on hit; the GC-driven
	// Shutdown path uses warmHandle.Shutdown to clean up the slotID
	// entry. Nil-safe via rssRegister.
	d.rssRegister(req.SlotID, handle.Pid())

	cleanupNeeded = false
	tapRemoved = true
	tapReleased = true
	return &warmHandle{handle: handle, driver: d, slotID: req.SlotID, tapName: tapSlot.TapName, tapOwner: req.SlotID,
		rootOverlay: rootOverlay, format: format}, nil
}

// warmHandle wraps a VMMHandle and exposes only the narrow surface
// the pool consumes. Embedding rather than re-implementing keeps the
// production handle as the single source of truth for Shutdown
// semantics; the pool just sees APISocket / RunDir / Shutdown.
//
// driver + slotID are non-nil only on instances produced by WarmSpawn
// — Shutdown uses them to drop the slot's RSS sampler entry. On the
// GC-driven path the pool calls Shutdown directly without going
// through Driver.Destroy, so the sampler bookkeeping has to live here.
// After tryAcquireWarm re-keys the entry (slotID → sandboxID), an
// eventual Shutdown's Unregister(slotID) is a no-op (the sampler
// treats unknown ids as a no-op).
type warmHandle struct {
	handle  VMMHandle
	driver  *Driver
	slotID  string
	tapName string

	ownerMu  sync.Mutex
	tapOwner string

	// rootOverlay: the slot was loaded from a snapshot whose guest has a
	// writable root, with its own copy of the overlay image in its jail.
	rootOverlay bool
	// format is the snapshot format the slot's VM writes, read once its
	// API socket was up (startedSnapshotFormat).
	format firecracker.SnapshotFormat
}

func (w *warmHandle) APISocket() string                          { return w.handle.APISocket() }
func (w *warmHandle) hasRootOverlay() bool                       { return w.rootOverlay }
func (w *warmHandle) snapshotFormat() firecracker.SnapshotFormat { return w.format }
func (w *warmHandle) RunDir() string                             { return w.handle.RunDir() }
func (w *warmHandle) Pid() int                                   { return w.handle.Pid() }

// Kill ends the warm VM through its own handle: in privilege mode split
// that is the root helper's kill (splitVMM.Kill), as a signal from sandboxd
// to a VM the helper started is refused. A claim's rollback and Destroy
// reach it through warmDestroyHandle.Kill.
func (w *warmHandle) Kill() error { return w.handle.Kill() }

// Cleanup removes the warm VM's run dir, as Shutdown does once the VM is
// down: for a VM that only a Kill ended (a held claim, freed by the
// driver's retrier).
func (w *warmHandle) Cleanup() error { return w.handle.Cleanup() }

func (w *warmHandle) setTapOwner(owner string) {
	w.ownerMu.Lock()
	w.tapOwner = owner
	w.ownerMu.Unlock()
}
func (w *warmHandle) Shutdown(ctx context.Context, grace time.Duration) error {
	if w.driver != nil {
		w.driver.rssUnregister(w.slotID)
	}
	if err := w.handle.Shutdown(ctx, grace); err != nil {
		return err
	}
	if w.driver != nil && w.driver.tapHost != nil && w.tapName != "" {
		if err := w.driver.tapHost.Remove(ctx, w.tapName); err != nil {
			w.driver.logger.Warn("firecracker warm-spawn: tap remove on shutdown failed",
				"slot_id", w.slotID, "tap", w.tapName, "error", err)
		}
	}
	// A slot still in the pool gives its TAP slot back here. Once a
	// sandbox claimed it (setTapOwner), the TAP slot is the sandbox's, as
	// a cold-booted sandbox's is: Destroy clears the rules keyed by its
	// guest IP and then releases it, Stop keeps it for the next Start, and
	// a failed claim releases it in tryAcquireWarm's rollback. Released
	// here, a destroy found no slot (and left the guest IP's egress rules
	// in place), and a stopped sandbox could not start again ("tap slot
	// missing").
	w.ownerMu.Lock()
	owner := w.tapOwner
	w.ownerMu.Unlock()
	if owner == "" {
		owner = w.slotID
	}
	if w.driver != nil && w.driver.pool != nil && owner == w.slotID {
		if err := w.driver.pool.Release(ctx, owner); err != nil {
			w.driver.logger.Warn("firecracker warm-spawn: tap release on shutdown failed",
				"slot_id", w.slotID, "tap_owner", owner, "error", err)
		}
	}
	// Drop the runDir too — the pool's GC sweep deletes the row, but
	// the on-disk firecracker chroot would persist until manual
	// cleanup without this. Best-effort: a stale dir is recoverable.
	if cErr := w.handle.Cleanup(); cErr != nil {
		return fmt.Errorf("warm handle cleanup: %w", cErr)
	}
	return nil
}
