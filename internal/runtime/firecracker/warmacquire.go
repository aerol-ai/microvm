package firecracker

// warmacquire.go implements the Phase 4 PR-B Acquire side of the
// warm-VMM pool. Driver.Create calls tryAcquireWarm before the
// cold-spawn path; on a hit, the warm VMM gets PATCH'd with per-sandbox
// state and Resume'd, skipping the spawn + LoadSnapshot wall-clock
// that's the dominant cost of a snapshot-load Create today (~150ms+).
//
// What this file changes about the boot path:
//
//   - Spawn + WaitSocket: skipped. The pool's refill goroutine ran them
//     ahead of time; the slot row already has api_socket pointing at a
//     live, paused firecracker process.
//
//   - LoadSnapshot: skipped. The pool already issued it.
//
//   - Network rebinding: skipped. WarmSpawn already supplied
//     LoadSnapshot.network_overrides against a real TAP owned by the warm
//     slot; Acquire only transfers that TAP owner to the sandbox id.
//
// Failure-path consistency (pr-review.md §4): every resource acquired
// in this file (warm VMM slot, transferred TAP owner, overlay file, the VM's
// group under aerolvm-vmm, registry entries) is cleaned up in LIFO order on
// error. The pool slot's row
// is moved to 'released' and the handle is shut down so the TAP is removed and
// released — there is no path here that leaves a slot stuck in 'allocated'
// without a sandbox owner.

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	vmmpool "github.com/aerol-ai/microvm/internal/pool/vmm"
	"github.com/aerol-ai/microvm/internal/scaleobs"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// WarmPool is the seam Driver.Create uses to consult the warm-VMM
// pool. Production impl is *internal/pool/vmm.Pool; tests inject a
// fake that records Acquire/Release calls without touching SQLite.
//
// Declared as an interface so the runtime package keeps the
// import-cycle wall up the same way the TAP pool's TapPool seam does:
// internal/pool/vmm imports internal/store; the runtime package needs
// the SpawnedHandle/SnapshotInputs shapes (already imported via
// poolspawner.go) but should not depend on the Pool's full surface.
type WarmPool interface {
	AcquireWithHandle(ctx context.Context, templateID, sandboxID string, now time.Time) (*vmmpool.Slot, vmmpool.SpawnedHandle, error)
	Release(ctx context.Context, sandboxID string, now time.Time) error
	// ReleaseSlot releases one claimed row, slotID's, while sandboxID holds
	// it: a failed claim's rollback releases only the VM it rolls back.
	ReleaseSlot(ctx context.Context, slotID, sandboxID string, now time.Time) error
}

type warmTapOwnerSetter interface {
	setTapOwner(owner string)
}

// warmSkips counts template creates that did not ask the warm pool, by
// reason: "command" (a container_command, which needs a cold boot),
// "no_snapshot" (the template has none to warm), "egress_block_all"
// (block-all, whose lift the egress gateway attach drives) and
// "egress_not_cidr" (lists that are not a CIDR policy: hostnames for the
// gateway, or lists that do not compile, which the cold path refuses) and
// "snapshot_format" (this node's binary cannot load the template's
// snapshot; Create counts it, template_format.go). An empty pool is a pool
// miss (aerolvm_vmm_pool_acquire_total), not a skip.
var warmSkips = expvar.NewMap("aerolvm_firecracker_warm_skips_total")

// skipWarm records and logs why a template create took the cold path
// without asking the pool. The log line is what an operator greps when the
// pool fills and no create takes a VM from it (M2 (a), run m2a-pod-1201b:
// 0 hits of 20 and no line saying why).
func (d *Driver) skipWarm(reason, sandboxID, templateID string) {
	warmSkips.Add(reason, 1)
	if d.logger != nil {
		d.logger.Info("firecracker create: warm pool skipped",
			"reason", reason, "sandbox_id", sandboxID, "template_id", templateID)
	}
}

// SetWarmPool injects the warm-VMM pool. Called once by main.go after
// both the pool and the spawner adapter are constructed. Nil leaves
// the driver in pre-pool mode: every snapshot-load Create runs the
// existing cold-spawn + LoadSnapshot path.
func (d *Driver) SetWarmPool(p WarmPool) { d.warmPool = p }

// tryAcquireWarm is Driver.Create's pool-hit fast path. Returns
// (state, true, nil) on hit (caller returns state immediately),
// (nil, false, nil) on miss (caller falls through to cold spawn),
// (nil, false, err) on error (caller surfaces the error).
//
// Eligibility — the warm path applies only when:
//
//  1. The warm pool is wired (d.warmPool != nil).
//  2. The request has a TemplateID.
//  3. The template was resolved and has a snapshot (HasSnapshot=true).
//  4. The overlay request is compatible with the template (the same
//     HasOverlay guard the cold snapshot-load path enforces — a
//     template without an overlay placeholder cannot accept a clone
//     with overlay_size_gb > 0).
//
// All four checks fail-soft to the cold-spawn path rather than erroring
// — operators have no way to know in advance whether a particular
// (template, request) combination will hit the pool, and surfacing
// "missed the pool" as a user-visible error would be a regression
// against the pre-pool behavior the daemon shipped with.
func (d *Driver) tryAcquireWarm(
	ctx context.Context,
	req models.CreateSandboxRequest,
	sandboxID, toolboxToken string,
	snap *TemplateResolution,
	tapSlot *TapSlot,
	overlayPath string,
) (*models.SandboxRuntimeState, bool, error) {
	if d.warmPool == nil || req.TemplateID == "" {
		return nil, false, nil
	}
	// A warm VM's toolboxd started when the pool loaded it, with no
	// command. With CommandFromSnapshot off only a cold boot hands toolboxd
	// one (guest_command.go); on, the claim sends it after adopt (below).
	// Checked first, so the skip is counted as "command" even though
	// Create has already set the template's snapshot aside.
	if d.bootsForCommand(req) {
		d.skipWarm("command", sandboxID, req.TemplateID)
		return nil, false, nil
	}
	if snap == nil || !snap.HasSnapshot {
		d.skipWarm("no_snapshot", sandboxID, req.TemplateID)
		return nil, false, nil
	}
	// A CIDR egress policy is installed on the claimed slot's guest IP
	// below, after the TAP transfer and before the resume: a warm VM stays
	// paused from its load until then, so, as on the cold path, it never
	// runs unfiltered. That covers the private-range default every create
	// gets with SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT (the chart's default),
	// which kept every create on Kubernetes off the pool. Block-all, and a
	// hostname policy (it reaches the driver as block-all, lifted by the
	// egress gateway attach), still take the cold path.
	if req.NetworkBlockAll {
		d.skipWarm("egress_block_all", sandboxID, req.TemplateID)
		return nil, false, nil
	}
	if !firewallLists(req.NetworkAllowOut, req.NetworkDenyOut) {
		d.skipWarm("egress_not_cidr", sandboxID, req.TemplateID)
		return nil, false, nil
	}
	// Same guard as the cold snapshot-load path. Surfacing this as a hit
	// would lead to a mid-PATCH failure (or, for a template whose overlay
	// disk is the root's write layer, a disk swapped under a mounted
	// filesystem); surfacing it as a miss would silently downgrade the
	// user's overlay request. Returning an error is the only honest move.
	if err := overlayRequestError(req.OverlaySizeGB, snap); err != nil {
		return nil, false, err
	}

	// Each step of the claim is a stage of its own (fc_warm_* and
	// fc_register here; fc_env and fc_adopt in their helpers): in a
	// Kubernetes worker pod the claim spent ~46 ms outside the stages it
	// had, against ~9 ms on a host (M2 (a), runs m2a-pod-1202 and
	// m2-spa-fix-1126). Timer reads only.
	timing := createtiming.From(ctx)
	stepStart := time.Now()
	slot, handle, err := d.warmPool.AcquireWithHandle(ctx, req.TemplateID, sandboxID, time.Now().UTC())
	// Recorded on a hit only, below: a miss, or a slot from an earlier
	// snapshot, takes the cold path, whose create has no fc_warm stage.
	acquireTook := time.Since(stepStart)
	if err != nil {
		if errors.Is(err, vmmpool.ErrNoLoadedSlot) {
			// Empty pool — fall through to cold spawn. Not an error
			// path; the refill goroutine will catch up on its next
			// tick.
			d.logger.Info("firecracker create: warm pool miss",
				"sandbox_id", sandboxID, "template_id", req.TemplateID)
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("firecracker runtime: warm pool acquire: %w", err)
	}

	// A slot loaded from an earlier snapshot of this template (it was
	// rebuilt or saved again since) may differ in its overlay disk: a
	// writable root's copy of the overlay image, or the placeholder. Only
	// a slot loaded the way the template's snapshot is now is claimed, so
	// the overlay handling below always matches the VM it is applied to.
	// Any other is let go, and the create loads the snapshot itself.
	slotRootOverlay := slotHasRootOverlay(handle)
	if slotRootOverlay != (snap.SnapshotOverlayPath != "") {
		if relErr := d.warmPool.ReleaseSlot(context.Background(), slot.ID, sandboxID, time.Now().UTC()); relErr != nil {
			d.logger.Warn("firecracker create: warm slot from an earlier snapshot not released",
				"sandbox_id", sandboxID, "slot_id", slot.ID, "error", relErr)
		}
		if sErr := handle.Shutdown(context.Background(), 3*time.Second); sErr != nil {
			d.logger.Warn("firecracker create: warm slot from an earlier snapshot not shut down",
				"sandbox_id", sandboxID, "slot_id", slot.ID, "error", sErr)
		}
		d.logger.Info("firecracker create: warm slot from an earlier snapshot of the template; loading the current one",
			"sandbox_id", sandboxID, "template_id", req.TemplateID, "slot_id", slot.ID,
			"slot_writable_root", slotRootOverlay)
		return nil, false, nil
	}

	timing.RecordStage("fc_warm_acquire", acquireTook)
	d.logger.Info("firecracker create: warm pool hit",
		"sandbox_id", sandboxID, "template_id", req.TemplateID,
		"slot_id", slot.ID, "api_socket", slot.APISocket,
		"vsock_cid", slot.VsockCID)

	stepStart = time.Now()
	transferredSlot, err := d.pool.Transfer(ctx, slot.ID, sandboxID, time.Now().UTC())
	timing.RecordStage("fc_warm_transfer", time.Since(stepStart))
	if err == nil && transferredSlot == nil {
		// Defensive: the TapPool contract returns a slot on success, but a
		// nil/nil answer must still roll back — returning without cleanup
		// here would leak the claimed warm slot AND its paused VMM.
		err = errors.New("transfer returned no slot")
	}
	if err != nil {
		if relErr := d.warmPool.ReleaseSlot(context.Background(), slot.ID, sandboxID, time.Now().UTC()); relErr != nil {
			d.logger.Warn("firecracker create: warm acquire rollback after tap transfer failure (pool release)",
				"sandbox_id", sandboxID, "slot_id", slot.ID, "error", relErr)
		}
		if sErr := handle.Shutdown(context.Background(), 3*time.Second); sErr != nil {
			d.logger.Warn("firecracker create: warm acquire rollback after tap transfer failure (handle shutdown)",
				"sandbox_id", sandboxID, "slot_id", slot.ID, "error", sErr)
		}
		// The transfer refuses an ID that holds a slot already: a VM that
		// did not stop may hold it (vm_hold.go). Say so, as the cold path
		// does (a capacity error: retry shortly), not as a plain error.
		// Only here, on a failed transfer: a warm hit pays nothing for it.
		if held := d.heldIDError(sandboxID); held != nil {
			return nil, false, held
		}
		return nil, false, fmt.Errorf("firecracker runtime: warm tap transfer %s -> %s: %w", slot.ID, sandboxID, err)
	}
	tapSlot = transferredSlot
	if setter, ok := handle.(warmTapOwnerSetter); ok {
		setter.setTapOwner(sandboxID)
	}
	d.logger.Info("firecracker create: warm tap transferred",
		"sandbox_id", sandboxID, "slot_id", slot.ID, "tap", tapSlot.TapName,
		"guest_ip", tapSlot.GuestIP)
	// The VM's move into the sandbox's own group runs beside the rest of the
	// claim, which joins it before register (startPlaceVMM).
	placed := d.startPlaceVMM(sandboxID, handle.Pid())

	// From here on, any error must release the slot (move row to
	// 'released' so GC drops it AND the handle is Shutdown). The
	// flag-and-defer pattern mirrors the cold-spawn path's pool/tap/vmm
	// cleanup. The TAP slot is the sandbox's now: the handle's Shutdown
	// leaves it held (warmHandle.Shutdown), so the rules keyed by its guest
	// IP are cleared, with the VM down, before the slot can go to another
	// sandbox, as the cold path orders it.
	committed := false
	egressApplied := false
	// The handle Destroy gets on success (registered below); the rollback
	// stops the VM through it too, so a Shutdown that fails is followed by
	// a Kill (stopVM).
	wrapped := &warmDestroyHandle{
		spawned:   handle,
		apiSocket: slot.APISocket,
		runDir:    slot.RunDir,
	}
	defer func() {
		if committed {
			return
		}
		// The move ends before the VM is shut down, so it never writes a
		// pid that is gone, and the group it made is removed below.
		placed.wait()
		// The VM ends before anything it uses goes back, as on the cold
		// unwind (vm_hold.go). Once the guest is adopted it may run the
		// sandbox's program (a start_command that timed out after the agent
		// started it): a VM that neither Shutdown nor Kill ends keeps its
		// TAP slot, its group and the rules on its address, and its address
		// is blocked, while the driver's retrier tries again; the pool's row
		// goes once it is down (its cleanup). So the slot's address is
		// never given to the next sandbox while this VM may still send.
		if err := stopVM(context.Background(), wrapped, 3*time.Second); err != nil {
			// Once a kill works: its run dir (as its Shutdown would have
			// removed it), then its row, that slot's only.
			h := &heldVM{id: sandboxID, slot: tapSlot, kill: wrapped.Kill, cleanup: func() error {
				return errors.Join(wrapped.removeRunDir(),
					d.warmPool.ReleaseSlot(context.Background(), slot.ID, sandboxID, time.Now().UTC()))
			}}
			if egressApplied {
				h.allow, h.deny = req.NetworkAllowOut, req.NetworkDenyOut
			}
			d.holdSandboxVM(h, tapSlot.GuestIP, "firecracker warm claim", err)
			return
		}
		// Best-effort: release the row. The pool's GC sweep would
		// eventually catch a stuck 'allocated' row, but a fast release
		// frees the slot for the next Acquire instead of waiting on the
		// TTL.
		if relErr := d.warmPool.ReleaseSlot(context.Background(), slot.ID, sandboxID, time.Now().UTC()); relErr != nil {
			d.logger.Warn("firecracker create: warm acquire rollback (pool release)",
				"sandbox_id", sandboxID, "slot_id", slot.ID, "error", relErr)
		}
		if placed != nil {
			// Empty with the VM down; the kernel refuses while a VM is
			// still in it, and the group then goes with the next boot's
			// sweep.
			dropVMMGroup(sandboxID)
		}
		if egressApplied {
			if cErr := d.clearGuestRules(tapSlot.GuestIP, req.NetworkAllowOut, req.NetworkDenyOut); cErr != nil {
				d.logger.Warn("firecracker create: warm acquire rollback (clear egress rules)",
					"sandbox_id", sandboxID, "guest_ip", tapSlot.GuestIP, "error", cErr)
			}
		}
		// The handle's Shutdown removed the TAP device; the slot is
		// released last.
		if relErr := d.pool.Release(context.Background(), sandboxID); relErr != nil {
			d.logger.Warn("firecracker create: warm acquire rollback (tap release)",
				"sandbox_id", sandboxID, "tap", tapSlot.TapName, "error", relErr)
		}
	}()

	// Overlay file lives in the warm slot's RunDir so the firecracker
	// process (which runs under that chroot when jailer is enabled)
	// can open it. We're re-using the per-slot RunDir as the sandbox's
	// runtime directory for the lifetime of this Acquire.
	//
	// In privilege mode split (M1 PR 18) the slot's jail serves the
	// sandbox the same way, under the slot's ID: the row's run dir must be
	// that slot's own chroot, or the claim stops before any helper call.
	// The overlay is built in the jail's stage folder and moved in.
	warmDir := slot.RunDir
	if d.split != nil {
		jail, root, stage, err := d.splitJailOf(slot.RunDir)
		if err != nil || jail != slot.ID || slot.RunDir != root {
			return nil, false, fmt.Errorf("firecracker runtime: warm slot %s: its run dir %s is not its own jail", slot.ID, slot.RunDir)
		}
		warmDir = stage
	}
	stepStart = time.Now()
	warmOverlayPath := overlayPath
	// warmOverlayInChroot: the claim takes the overlay disk the refill
	// staged in the slot's jail: a split claim with no overlay of its own
	// takes the placeholder (unwritten, as the VM never ran), and a
	// writable-root slot its own copy of the template's overlay image,
	// which the paused VM's memory describes and nothing may replace.
	warmOverlayInChroot := false
	if slotRootOverlay {
		warmOverlayPath, warmOverlayInChroot = filepath.Join(slot.RunDir, overlayFileName), true
	} else if req.OverlaySizeGB > 0 {
		warmOverlayPath = filepath.Join(warmDir, overlayFileName)
		if err := allocateSparse(warmOverlayPath, int64(req.OverlaySizeGB)<<30); err != nil {
			return nil, false, fmt.Errorf("firecracker runtime: overlay alloc (warm): %w", err)
		}
		if d.cfg.OverlayMkfs && d.split != nil {
			if err := d.makeOverlayFS(ctx, warmOverlayPath); err != nil {
				return nil, false, fmt.Errorf("firecracker runtime: mkfs.ext4 overlay (warm): %w", err)
			}
		} else if d.cfg.OverlayMkfs {
			if d.cfg.Mkfs4Bin == "" {
				return nil, false, fmt.Errorf("firecracker runtime: SB_FIRECRACKER_OVERLAY_MKFS=true but SB_FIRECRACKER_MKFS_BIN is unset")
			}
			if mErr := runOverlayMkfs(ctx, d.cfg.Mkfs4Bin, warmOverlayPath); mErr != nil {
				return nil, false, fmt.Errorf("firecracker runtime: mkfs.ext4 overlay (warm): %w", mErr)
			}
		}
	}
	if snap.HasOverlay && warmOverlayPath == "" && d.split != nil {
		warmOverlayPath, warmOverlayInChroot = filepath.Join(slot.RunDir, overlayFileName), true
	} else if snap.HasOverlay && warmOverlayPath == "" {
		warmOverlayPath = filepath.Join(slot.RunDir, overlayFileName)
		if err := allocateSparse(warmOverlayPath, overlayPlaceholderBytes); err != nil {
			return nil, false, fmt.Errorf("firecracker runtime: overlay placeholder alloc (warm): %w", err)
		}
	}

	timing.RecordStage("fc_warm_overlay", time.Since(stepStart))
	stepStart = time.Now()

	// Construct a REST client against the warm slot's live API socket.
	// The pool already loaded the snapshot; this client only issues the
	// per-sandbox rebind PATCHes and PATCH /vm state=Resumed.
	client := d.newClient(slot.APISocket)

	// WarmSpawn staged the template's rootfs here before LoadSnapshot, and
	// the paused VM has it open. It is reused, not staged again: a new link
	// fails on the existing file, a cross-device copy would put a whole
	// rootfs copy on the create path, and either would take the template's
	// file as it is now rather than the one this VM was loaded against.
	// The PATCH below still binds the root drive to it before Resume, as
	// the cold load does. WarmSpawn left it root's with the jailer's group
	// (chrootSharedFile), so the claim changes nothing on it: it only
	// names it as Firecracker sees it, by its chroot name under the jailer
	// (as in split mode, where the refill shared it) or by its host path
	// without one. A slot from before a sandboxd restart is never claimed
	// (its handle is gone), so no slot staged another way reaches here.
	warmRootfsPath := filepath.Join(slot.RunDir, rootfsFileName)
	if _, err := os.Stat(warmRootfsPath); err != nil {
		return nil, false, fmt.Errorf("firecracker runtime: warm slot rootfs: %w", err)
	}
	warmRootfsAPIPath := rootfsFileName
	if d.split == nil && !d.cfg.UseJailer {
		warmRootfsAPIPath = warmRootfsPath
	}
	if err := client.PatchDrive(ctx, rootDriveID, firecracker.DrivePatch{
		DriveID:    rootDriveID,
		PathOnHost: warmRootfsAPIPath,
	}); err != nil {
		return nil, false, fmt.Errorf("firecracker runtime: warm patch rootfs drive: %w", err)
	}

	// PATCH overlay drive: same shape as the cold snapshot-load path.
	// The snapshot baked in the template's placeholder overlay; we
	// swap to this sandbox's per-sandbox file before Resume.
	if warmOverlayPath != "" {
		warmOverlayAPIPath := overlayFileName
		if warmOverlayInChroot && d.split == nil && !d.cfg.UseJailer {
			// No chroot: Firecracker names the file by its host path.
			warmOverlayAPIPath = warmOverlayPath
		}
		if !warmOverlayInChroot {
			warmOverlayAPIPath, err = d.chrootFilePath(slot.RunDir, warmOverlayPath, overlayFileName)
			if err != nil {
				return nil, false, fmt.Errorf("firecracker runtime: warm stage overlay for API: %w", err)
			}
		}
		if err := client.PatchDrive(ctx, overlayDriveID, firecracker.DrivePatch{
			DriveID:    overlayDriveID,
			PathOnHost: warmOverlayAPIPath,
		}); err != nil {
			return nil, false, fmt.Errorf("firecracker runtime: warm patch overlay drive: %w", err)
		}
	}

	timing.RecordStage("fc_warm_drives", time.Since(stepStart))
	// The create's CIDR egress policy on the slot's guest IP, before the
	// VM first runs (see the eligibility check above). No policy: nothing
	// runs and no stage is recorded.
	if len(req.NetworkAllowOut) > 0 || len(req.NetworkDenyOut) > 0 {
		egressStart := time.Now()
		egressApplied = true
		if err := d.applyCreateEgress(tapSlot.GuestIP, req); err != nil {
			return nil, false, fmt.Errorf("firecracker runtime: warm egress policy: %w", err)
		}
		timing.RecordStage("fc_egress", time.Since(egressStart))
	}

	// Resume the VMM. From the guest's perspective this is the first
	// instruction after the snapshot was taken — vCPUs start ticking
	// against the new TAP+overlay.
	resumeStart := time.Now()
	if err := client.PatchVM(ctx, firecracker.VM{State: firecracker.VMStateResumed}); err != nil {
		return nil, false, fmt.Errorf("firecracker runtime: warm patch VM Resumed: %w", err)
	}
	timing.RecordStage("fc_resume", time.Since(resumeStart))

	// Vsock handshake — dial the snapshot's reserved CID. The pool
	// slot's vsock_cid IS the snapshot's CID (RecordLoaded copies it
	// from SnapshotInputs.VsockCID), so slot.VsockCID is what we
	// dial. Dialing tapSlot.VsockCID would race the guest, which is
	// listening on the snapshot's CID baked in at template build.
	vsockPath := filepath.Join(slot.RunDir, hostVsockUDSName)
	if d.split != nil && !agentSocket(vsockPath) {
		// The refill shared the VM's sockets after its load; should the
		// vsock socket not be sandboxd's group's yet, the helper shares it
		// now (one call, only then).
		if _, _, err := d.split.PrepareFirecracker(ctx, slot.ID); err != nil {
			return nil, false, fmt.Errorf("firecracker runtime: warm share sockets: %w", err)
		}
	}
	handshakeStart := time.Now()
	if err := d.vsockHandshake(ctx, vsockPath, slot.VsockCID); err != nil {
		return nil, false, fmt.Errorf("firecracker runtime: warm vsock handshake: %w", err)
	}
	timing.RecordStage("fc_handshake", time.Since(handshakeStart))
	d.logger.Info("firecracker create: warm vsock handshake complete",
		"sandbox_id", sandboxID,
		"vsock_cid", slot.VsockCID,
		"guest_ip", tapSlot.GuestIP,
		"tap", tapSlot.TapName)

	// post_resume reseed (RNG + wallclock). Best-effort; same shape
	// as the cold snapshot-load path.
	postCtx, cancel := context.WithTimeout(ctx, d.cfg.PostResumeTimeout)
	postResumeStart := time.Now()
	postResumeErr := d.sendPostResume(postCtx, vsockPath, slot.VsockCID, postResumeData(tapSlot), d.runsGuestCommand(req))
	timing.RecordStage("fc_post_resume", time.Since(postResumeStart))
	if err := postResumeErr; err != nil {
		// A create with a command must not start the sandbox's program in
		// a clone the reseed did not reach (not sent, or no good ack:
		// sendPostResume): it would run on the template's clock and RNG
		// state, shared with every other clone, and with no new clone
		// generation. So it fails, and the rollback above ends the VM.
		// Without a command it goes on, as before.
		if d.runsGuestCommand(req) {
			cancel()
			return nil, false, fmt.Errorf("firecracker runtime: warm post_resume before the sandbox's command: %w", err)
		}
		d.logger.Warn("firecracker create: warm post_resume send failed (continuing)",
			"sandbox_id", sandboxID, "error", err)
	} else {
		d.logger.Info("firecracker create: warm post_resume acked",
			"sandbox_id", sandboxID,
			"vsock_cid", slot.VsockCID,
			"guest_ip", tapSlot.GuestIP,
			"gateway_ip", tapSlot.HostIP,
			"tap", tapSlot.TapName)
	}
	cancel()
	// The sandbox env, as on the cold path: the warm slot was loaded from a
	// template snapshot before this sandbox existed. A failure releases the
	// slot and shuts the VMM down through the deferred rollback above.
	if err := d.deliverGuestEnv(ctx, vsockPath, slot.VsockCID, sandboxID, req.Env); err != nil {
		return nil, false, err
	}
	// The sandbox's identity: the slot's agent was loaded from the template
	// snapshot token-less and serves nothing until it is adopted. A failure
	// rolls the slot back like any other.
	if err := d.adoptGuest(ctx, vsockPath, slot.VsockCID, sandboxID, toolboxToken, adoptRemedyCreate); err != nil {
		return nil, false, err
	}
	// The create's container_command (CommandFromSnapshot on): the slot's
	// agent booted without it, so the op carries it, after the env and the
	// identity as on a cold boot. A failure rolls the slot back like any
	// other. A create without one sends nothing.
	if d.runsGuestCommand(req) {
		if err := d.startGuestCommand(ctx, vsockPath, slot.VsockCID, sandboxID, req.ContainerCommand, false); err != nil {
			return nil, false, err
		}
	}
	d.scheduleToolboxTCPProbe("warm_acquire", sandboxID, tapSlot, true)

	// Register the warm handle + client into the driver's map so
	// Destroy finds them. The handle is the SpawnedHandle from the
	// pool — its method set is a strict subset of VMMHandle (no
	// Start/WaitSocket/Kill/Cleanup/StderrTail), so it is wrapped
	// (wrapped, above) in a shim that implements the unused methods as
	// no-ops. The Destroy path only calls Shutdown + Kill + Cleanup.
	//
	// Phase 5: re-key the RSS sampler entry from the warm slot's id
	// to the claiming sandbox's id (register adds the new one). WarmSpawn
	// registered the slot under slot.ID so its RSS counted toward host
	// pressure while it sat in the pool; now that a sandbox owns it,
	// sampler metrics (and Destroy's eventual Unregister(sandboxID)) need
	// to follow the sandbox. The pid is unchanged — same firecracker
	// process. The run dir stays the pool's.
	//
	// The VM is in its own group before register and before the create
	// returns: the join waits for the move started after the TAP transfer
	// (fc_warm_cgroup), and register moves it only if that move failed.
	// fc_register's parts are stages of their own (registerTimed).
	placed.join(ctx, d, sandboxID)
	stepStart = time.Now()
	d.rssUnregister(slot.ID)
	// The pool warms only templates whose record matches this node (the
	// daemon's template lister), so the VM booted with this node's setting.
	// Its format was read when the slot was spawned; its disks are the
	// template snapshot's (the slot's overlay check above matched them).
	d.registerTimed(ctx, placed, sandboxID, client, wrapped, slot.VsockCID, false, vmFacts{
		NestedVirt:     d.hostNestedVirt(),
		SnapshotFormat: slotSnapshotFormat(handle),
		DiskLayout:     loadedLayout(snap),
	})
	timing.RecordStage("fc_register", time.Since(stepStart))

	committed = true
	// A create served by a paused VMM from the pool is warm (O1).
	scaleobs.MarkWarmStart(ctx)
	return &models.SandboxRuntimeState{
		SandboxID:   sandboxID,
		ContainerID: slot.APISocket,
		ContainerIP: tapSlot.GuestIP,
		Status:      models.SandboxStatusStarted,
	}, true, nil
}

// warmDestroyHandle wraps a vmm pool SpawnedHandle into the runtime's
// fuller VMMHandle so the existing Destroy path can drive it
// transparently. The pool's contract gives us APISocket/RunDir/
// Shutdown; the Destroy path needs Start/WaitSocket/Kill/Cleanup/
// StderrTail too — all three of those are no-ops on a warm-acquired
// VMM because the supervisor lives inside the firecracker package
// the pool's PoolSpawner uses, and from this side we only ever ask
// it to stop (Shutdown).
type warmDestroyHandle struct {
	spawned   vmmpool.SpawnedHandle
	apiSocket string
	runDir    string
}

func (h *warmDestroyHandle) APISocket() string             { return h.apiSocket }
func (h *warmDestroyHandle) RunDir() string                { return h.runDir }
func (h *warmDestroyHandle) Pid() int                      { return h.spawned.Pid() }
func (h *warmDestroyHandle) Start(_ context.Context) error { return nil }
func (h *warmDestroyHandle) WaitSocket(_ context.Context, _ time.Duration) error {
	return nil
}
func (h *warmDestroyHandle) Shutdown(ctx context.Context, grace time.Duration) error {
	return h.spawned.Shutdown(ctx, grace)
}

// signalWarmVM is syscall.Kill. A test swaps it, so a fake handle's pid
// is never signalled on the machine running the tests.
var signalWarmVM = syscall.Kill

// Kill ends the warm VM's process at once. Destroy calls it for a VM the
// ownership lease froze, then Shutdown, which frees the pool's slot; a
// no-op here left the frozen process holding guest memory, and its TAP
// busy. A warm VM's own handle kills it (warmHandle.Kill): in privilege
// mode split only the root helper may, so a signal from here would be
// refused every time and a held VM never freed. A handle without a Kill
// (one the pool built another way) gets the signal.
func (h *warmDestroyHandle) Kill() error {
	if k, ok := h.spawned.(interface{ Kill() error }); ok {
		return k.Kill()
	}
	pid := h.spawned.Pid()
	if pid <= 0 {
		return nil
	}
	if err := signalWarmVM(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("warm vmm kill %d: %w", pid, err)
	}
	return nil
}
func (h *warmDestroyHandle) Cleanup() error     { return nil }
func (h *warmDestroyHandle) StderrTail() string { return "" }

// removeRunDir removes the warm VM's run dir once a Kill ended it, as its
// Shutdown would have (warmHandle.Cleanup). Cleanup stays a no-op: Destroy
// calls it after a Shutdown that already removed the dir.
func (h *warmDestroyHandle) removeRunDir() error {
	if c, ok := h.spawned.(interface{ Cleanup() error }); ok {
		return c.Cleanup()
	}
	return nil
}
