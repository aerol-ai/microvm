package firecracker

// snapshot.go is the Phase 3 template-snapshot capture path. The service
// layer's two-stage template builder calls Driver.SnapshotTemplate after
// the rootfs.ext4 has landed on disk; this file owns the transient VMM
// lifecycle (spawn → boot → handshake → quiesce → pause → write snapshot
// → tear down) that turns "rootfs.ext4" into "rootfs.ext4 + snapshot.memory
// + snapshot.state".
//
// The cleanup contract mirrors Driver.Create's: every allocation gets a
// flag-and-defer release so a mid-pipeline error frees everything the
// goroutine acquired. The transient VMM, its TAP slot, and any partial
// snapshot files are all owned by this function — none of them leak into
// the Driver's per-sandbox registry maps.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/aerol-ai/microvm/internal/rootpolicy"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TemplateSnapshotRequest is the driver-facing snapshot input. Mirrors
// service.TemplateSnapshotRequest exactly so the adapter in
// cmd/sandboxd/main.go is a one-field cast — keeping the shapes
// identical keeps the seam cheap and the mental model uniform.
type TemplateSnapshotRequest struct {
	TemplateID    string
	RootfsPath    string
	OutMemoryPath string
	OutStatePath  string
	// OutOverlayPath is where the template's overlay image is saved when
	// its guest gets a writable root (root_overlay.go). Empty, or
	// TemplateOverlayGB 0, takes the snapshot with a read-only root, as
	// before.
	OutOverlayPath string
	GuestCID       uint32
	MemoryMB       int
	VCPU           int
}

// TemplateSnapshotResult is the driver-facing snapshot result. Mirrors
// service.TemplateSnapshotResult. Checksum is the joined
// "sha256:<hex>|sha256:<hex>" (memory|state) computed before return so
// the service layer can persist it as a single column.
type TemplateSnapshotResult struct {
	MemorySizeBytes int64
	StateSizeBytes  int64
	Checksum        string
	// NestedVirt is the SB_FIRECRACKER_NESTED_VIRT setting the snapshot's
	// VM booted under; the service records it with the checksum.
	NestedVirt string
	// RootOverlay: the guest has a writable root, and its overlay image
	// is at the request's OutOverlayPath. The checksum then has its third
	// part, the image's digest.
	RootOverlay bool
	// SnapshotFormat is the Firecracker snapshot format the snapshot is in:
	// the format of the binary that ran the template's VM, read as Create
	// reads a VM's (startedSnapshotFormat). Unknown when no probe had
	// worked or the binary's file changed around the VM's start; the
	// daemon's next start asks the binary about the file instead.
	SnapshotFormat firecracker.SnapshotFormat
}

// snapshotVMMIDPrefix scopes the synthetic sandbox ID used for the
// transient template VMM. The prefix keeps these IDs visibly distinct
// from real sandbox IDs in `ps` output and on-disk paths — operators
// triaging a stuck `tpl-snap-...` runDir know immediately it was a
// template build, not a user sandbox.
const snapshotVMMIDPrefix = "tpl-snap-"

// SnapshotTemplate captures a Firecracker full snapshot of the template
// VMM. Two artifact files (req.OutStatePath, req.OutMemoryPath) are
// written and SHA256'd before return; on success the rootfs.ext4 the
// snapshot booted from is untouched, so callers can promote both files
// to the per-template directory in one step.
//
// Cleanup discipline: every allocation (TAP slot, host TAP device, VMM
// process, partial output files) is wrapped in a flag-and-defer release
// so a mid-pipeline error tears everything down. Output files are
// removed on failure — a half-written snapshot.memory is worse than no
// snapshot at all because the integrity check at load time would
// rightly reject it but the row would be marked has_snapshot=true.
func (d *Driver) SnapshotTemplate(ctx context.Context, req TemplateSnapshotRequest) (*TemplateSnapshotResult, error) {
	if d.nitro() {
		return nil, errNitroUnsupported("build a template snapshot")
	}
	// Same seam preconditions as Create. SnapshotTemplate shares the
	// pool, tapHost, and vsockDial dependencies — the rootfs builder
	// is the only seam Create needs that snapshot does not (the rootfs
	// is already on disk before we get here).
	if d.pool == nil {
		return nil, fmt.Errorf("firecracker snapshot: TAP pool not registered (main.go must call SetPool): %w",
			models.ErrRuntimeNotImplemented)
	}
	if d.tapHost == nil {
		return nil, fmt.Errorf("firecracker snapshot: TAP host manager not registered (main.go must call SetTapHost): %w",
			models.ErrRuntimeNotImplemented)
	}
	if d.vsockDial == nil {
		return nil, fmt.Errorf("firecracker snapshot: vsock dialer not registered (main.go must call SetVsockDialer): %w",
			models.ErrRuntimeNotImplemented)
	}
	if d.cfg.KernelImage == "" {
		return nil, fmt.Errorf("firecracker snapshot: KernelImage not configured (SB_FIRECRACKER_KERNEL): %w",
			models.ErrRuntimeNotImplemented)
	}
	if req.TemplateID == "" {
		return nil, errors.New("firecracker snapshot: template id is empty")
	}
	if req.RootfsPath == "" || req.OutMemoryPath == "" || req.OutStatePath == "" {
		return nil, errors.New("firecracker snapshot: rootfs/out paths are required")
	}
	if req.GuestCID < 3 {
		// CIDs 0-2 are reserved (host, hypervisor, loopback). Firecracker
		// would reject the PutVsock — catch it here with a clearer
		// message so the operator knows the allocator handed us garbage.
		return nil, fmt.Errorf("firecracker snapshot: GuestCID=%d is reserved (must be >= 3)", req.GuestCID)
	}

	vmmID := snapshotVMMIDPrefix + req.TemplateID
	if err := validateSandboxID(vmmID); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: %w", err)
	}

	// Step 1: allocate a transient TAP slot for the snapshot VMM. The
	// slot's VsockCID is ignored — we use req.GuestCID instead so the
	// captured snapshot has the template's reserved CID baked in.
	// We do still consume a TAP from the pool because the iface must
	// exist on the host for firecracker's PutNetworkInterface to
	// succeed; a synthetic per-template key keeps the pool's per-id
	// uniqueness gate honest if a previous build crashed mid-snapshot
	// and left the slot held.
	slot, err := d.pool.Allocate(ctx, vmmID, time.Now())
	if err != nil {
		return nil, fmt.Errorf("firecracker snapshot: tap allocate: %w", err)
	}
	released := false
	defer func() {
		if !released {
			if relErr := d.pool.Release(context.Background(), vmmID); relErr != nil {
				d.logger.Warn("firecracker snapshot: pool release after error failed",
					"template_id", req.TemplateID, "tap", slot.TapName, "error", relErr)
			}
		}
	}()

	// Step 2: spawn the VMM (creates the runDir; does not start the
	// process yet).
	handle, err := d.spawn(d.cfg, vmmID)
	if err != nil {
		return nil, fmt.Errorf("firecracker snapshot: spawn handle: %w", err)
	}
	vmmStarted := false
	cleanupVMM := func() {
		if vmmStarted {
			_ = handle.Shutdown(context.Background(), 3*time.Second)
		}
		if cErr := handle.Cleanup(); cErr != nil {
			d.logger.Warn("firecracker snapshot: vmm cleanup after error failed",
				"template_id", req.TemplateID, "error", cErr)
		}
	}
	defer func() {
		if !released {
			cleanupVMM()
		}
	}()

	// In jailer mode handle.RunDir() is the chroot root, which does not exist
	// until the jailer starts unless the daemon creates it first. Snapshot
	// capture stages the template rootfs before Start, so mirror Create's
	// pre-staging mkdir here.
	if err := os.MkdirAll(handle.RunDir(), 0o755); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: create runDir %s: %w", handle.RunDir(), err)
	}

	// Step 3: stage the template's rootfs into the VMM's runDir. The
	// jailer chroot covers the runDir, so the rootfs MUST live inside
	// it; hard-link first, copy on EXDEV.
	rootfsPath := filepath.Join(stageDirOf(handle), rootfsFileName)
	if d.split != nil {
		// The stage folder outlives a crashed build (only the chroot is
		// made again); a name left there would stop the link.
		if err := os.Remove(rootfsPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("firecracker snapshot: clear the stage folder: %w", err)
		}
	}
	if err := linkOrCopyRootfs(req.RootfsPath, rootfsPath); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: rootfs stage: %w", err)
	}

	// Step 4: bring up the host-side TAP. Same flag-and-defer release
	// pattern as Create's tap step. The template snapshot's NIC MAC is
	// derived from the reserved snapshot CID, not the temporary build
	// slot CID, because clones restore this NIC identity unchanged.
	templateSlot := *slot
	templateSlot.GuestMAC = macFromCID(req.GuestCID)
	if err := d.tapHost.Ensure(ctx, templateSlot); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: tap ensure %s: %w", slot.TapName, err)
	}
	tapRemoved := false
	defer func() {
		if !tapRemoved {
			if rmErr := d.tapHost.Remove(context.Background(), slot.TapName); rmErr != nil {
				d.logger.Warn("firecracker snapshot: tap remove failed",
					"template_id", req.TemplateID, "tap", slot.TapName, "error", rmErr)
			}
		}
	}()

	// Step 5: start the VMM and wait for its API socket. The snapshot is
	// in the format of the binary this VM runs: the latch is read before
	// the process starts and checked against the binary's file once the
	// socket is up, as Create does for a VM (snapshot_format.go). Read any
	// earlier, a binary swapped as the VMM starts would be recorded under
	// the old file's format.
	formatProbe := d.latchedProbe()
	if err := handle.Start(ctx); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: vmm start: %w", err)
	}
	vmmStarted = true
	if err := handle.WaitSocket(ctx, 5*time.Second); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: wait api socket: %w (stderr: %s)",
			err, handle.StderrTail())
	}
	snapshotFormat := d.startedSnapshotFormat(formatProbe)

	// Step 6: REST orchestration. Order mirrors Create's configureVMM,
	// with three differences:
	//   - VcpuCount + MemSizeMib come from req (operator-tunable
	//     SB_FIRECRACKER_TEMPLATE_VCPU / SB_FIRECRACKER_TEMPLATE_MEMORY_MB)
	//     rather than the per-sandbox request — the snapshotted
	//     resources are what every clone resumes with.
	//   - GuestCID is req.GuestCID (the template's reserved CID) rather
	//     than slot.VsockCID; the snapshot state bakes this in.
	//   - rootfs is attached read-only because it is the template's
	//     immutable base, shared by every clone; the guest writes to its
	//     overlay disk instead (root_overlay.go).
	client := d.newClient(handle.APISocket())
	if err := client.PutMachineConfig(ctx, firecracker.MachineConfig{
		VcpuCount:       req.VCPU,
		MemSizeMib:      req.MemoryMB,
		TrackDirtyPages: true,
	}); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: PutMachineConfig: %w", err)
	}
	// Every clone restores this VM's CPU, so the snapshot gets this
	// node's setting, and the result records it.
	if err := d.configureGuestCPU(ctx, client); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: %w", err)
	}
	kernelAPIPath, err := d.chrootSharedFile(handle.RunDir(), d.cfg.KernelImage, kernelFileName)
	if err != nil {
		return nil, fmt.Errorf("firecracker snapshot: stage kernel: %w", err)
	}
	rootfsAPIPath, err := d.chrootSharedFile(handle.RunDir(), rootfsPath, rootfsFileName)
	if err != nil {
		return nil, fmt.Errorf("firecracker snapshot: stage rootfs for API: %w", err)
	}
	// A writable root for every clone (root_overlay.go): asked for on the
	// kernel command line, set up by toolboxd-init before anything runs.
	rootOverlay := d.cfg.TemplateOverlayGB > 0 && req.OutOverlayPath != ""
	bootArgs := coldBootArgs(slot, d.cfg.ToolboxBinaryPath != "")
	if rootOverlay {
		bootArgs += " " + rootOverlayBootArg
	}
	if err := client.PutBootSource(ctx, firecracker.BootSource{
		KernelImagePath: kernelAPIPath,
		BootArgs:        bootArgs,
	}); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: PutBootSource: %w", err)
	}
	// Step 6: rootfs as read-only. PR-A captured rootfs as writable
	// because clones shared it directly; with PR-B the rootfs is the
	// immutable base under the per-sandbox overlay (Step 6b below), so
	// flipping IsReadOnly=true forces any clone that tries to mutate it
	// to fault loudly instead of corrupting the shared image. The guest
	// writes to the overlay disk, which its root's overlayfs puts on top
	// (root_overlay.go).
	if err := client.PutDrive(ctx, rootDriveID, firecracker.Drive{
		DriveID:      rootDriveID,
		PathOnHost:   rootfsAPIPath,
		IsRootDevice: true,
		IsReadOnly:   true,
		CacheType:    "Writeback",
	}); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: PutDrive root: %w", err)
	}
	// Step 6b: the overlay drive. It must exist at snapshot time so
	// /dev/vdb appears in the snapshot's virtio-blk state; clones PATCH
	// the backing path before Resume (Firecracker cannot add a drive
	// post-load, only PATCH an existing one's path). For a writable root
	// it is a formatted disk the guest puts under its root, saved at Step
	// 11b for every clone to start from. Otherwise it is a tiny
	// placeholder: only the device shape is captured into the snapshot
	// state, and the file is discarded with the staging runDir at Step 12.
	placeholderPath := filepath.Join(stageDirOf(handle), overlayFileName)
	if rootOverlay {
		if err := d.makeTemplateOverlay(ctx, placeholderPath); err != nil {
			return nil, fmt.Errorf("firecracker snapshot: overlay disk: %w", err)
		}
	} else if err := allocateSparse(placeholderPath, overlayPlaceholderBytes); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: overlay placeholder: %w", err)
	}
	placeholderAPIPath, err := d.chrootFilePath(handle.RunDir(), placeholderPath, overlayFileName)
	if err != nil {
		return nil, fmt.Errorf("firecracker snapshot: stage overlay placeholder for API: %w", err)
	}
	if err := client.PutDrive(ctx, overlayDriveID, firecracker.Drive{
		DriveID:    overlayDriveID,
		PathOnHost: placeholderAPIPath,
		IsReadOnly: false,
		CacheType:  "Writeback",
	}); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: PutDrive overlay: %w", err)
	}
	if err := client.PutNetworkInterface(ctx, primaryIfaceID, firecracker.NetworkInterface{
		IfaceID:     primaryIfaceID,
		HostDevName: slot.TapName,
		GuestMAC:    macFromCID(req.GuestCID),
	}); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: PutNetworkInterface: %w", err)
	}
	if err := client.PutVsock(ctx, firecracker.Vsock{
		GuestCID: int(req.GuestCID),
		UDSPath:  hostVsockUDSName,
	}); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: PutVsock: %w", err)
	}

	// Step 7: boot.
	if err := client.Action(ctx, firecracker.Action{ActionType: firecracker.ActionInstanceStart}); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: action InstanceStart: %w", err)
	}
	// Split mode: the helper gives the vsock socket, bound at the start,
	// to sandboxd's group.
	if err := shareSockets(ctx, handle); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: share the VM's sockets: %w", err)
	}

	// Step 8: wait for the in-guest toolbox. Same handshake Create does
	// — the snapshot is only worth capturing once the agent is up.
	vsockPath := filepath.Join(handle.RunDir(), hostVsockUDSName)
	if err := d.vsockHandshake(ctx, vsockPath, req.GuestCID); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: vsock handshake: %w", err)
	}

	// Step 8b: did the guest move its root onto the overlay? Only the
	// guest knows: an older toolboxd in the template's disk, or a kernel
	// without overlayfs, keeps the read-only root. Clones then get the
	// placeholder, as before; the snapshot must say which it is.
	if rootOverlay {
		has, err := d.guestHasRootOverlay(ctx, vsockPath, req.GuestCID)
		if err != nil {
			return nil, fmt.Errorf("firecracker snapshot: %w", err)
		}
		if !has {
			rootOverlay = false
			d.logger.Warn("firecracker snapshot: the template's guest kept a read-only root, so its sandboxes cannot write outside /tmp; "+
				"its disk holds an agent from before the writable root, or its kernel has no overlayfs. A disk built by an older release may also have no /etc/resolv.conf, "+
				"so its sandboxes cannot resolve names. Delete and create the template again to give it the current agent",
				"template_id", req.TemplateID)
		}
	}

	// Step 9: pre-snapshot quiesce signal. Best-effort: the PR-A toolbox
	// just logs and acks; PR-B will drain sessions and reseed entropy
	// here. We log a failed send rather than aborting because a missing
	// ack would leave us with no snapshot for an otherwise-healthy
	// template build.
	if err := d.sendVsockOp(ctx, vsockPath, req.GuestCID, "pre_snapshot", nil); err != nil {
		d.logger.Warn("firecracker snapshot: pre_snapshot send failed (continuing)",
			"template_id", req.TemplateID, "error", err)
	}

	// Step 10: pause. Firecracker requires Paused before CreateSnapshot;
	// resuming after a snapshot is the caller's choice (we don't —
	// we shut the VMM down).
	if err := client.PatchVM(ctx, firecracker.VM{State: firecracker.VMStatePaused}); err != nil {
		return nil, fmt.Errorf("firecracker snapshot: patch VM Paused: %w", err)
	}

	// Step 11: write the snapshot. SnapshotType=Full because there is
	// no base snapshot to diff against. Diff snapshots are a Phase 4+
	// optimization (per-clone deltas above the shared template state).
	sums, err := d.createSnapshotArtifacts(ctx, client, handle.RunDir(), req.OutMemoryPath, req.OutStatePath)
	if err != nil {
		// On failure, drop any partial artifact files — better to have
		// no snapshot.memory than a half-written one that integrity
		// verification would reject hours later.
		_ = os.Remove(req.OutMemoryPath)
		_ = os.Remove(req.OutStatePath)
		return nil, fmt.Errorf("firecracker snapshot: %w", err)
	}
	// Step 11b: save the overlay disk as the snapshot left it. The VM is
	// paused and does no more I/O, so this is exactly the disk the
	// snapshot's memory (its page cache, its mounted ext4) describes, and
	// every clone's overlay disk starts as a copy of it.
	dropOutputs := func() {
		_ = os.Remove(req.OutMemoryPath)
		_ = os.Remove(req.OutStatePath)
		if rootOverlay {
			_ = os.Remove(req.OutOverlayPath)
		}
	}
	if rootOverlay {
		if err := d.saveTemplateOverlay(ctx, handle.RunDir(), placeholderPath, req.OutOverlayPath); err != nil {
			dropOutputs()
			return nil, fmt.Errorf("firecracker snapshot: save the overlay disk: %w", err)
		}
	}

	// Step 12: tear the transient VMM down. We Shutdown rather than
	// PATCH /vm state=Resumed because the snapshot is captured -- anything the
	// VMM does after this is wasted CPU. handle.Shutdown signals the
	// firecracker process, which exits and releases its TAP grip;
	// then tapHost.Remove can succeed.
	if err := handle.Shutdown(ctx, 3*time.Second); err != nil {
		d.logger.Warn("firecracker snapshot: vmm shutdown after snapshot failed",
			"template_id", req.TemplateID, "error", err)
		// Not fatal — the snapshot files are good. We still want to
		// run tapHost.Remove + pool.Release below; the deferred
		// cleanup closures handle that when released stays false. But
		// we have a usable snapshot, so we'd rather promote it than
		// throw it away. Flip the flags as if cleanup succeeded.
	}
	vmmStarted = false

	if rmErr := d.tapHost.Remove(ctx, slot.TapName); rmErr != nil {
		d.logger.Warn("firecracker snapshot: tap remove after snapshot failed",
			"template_id", req.TemplateID, "tap", slot.TapName, "error", rmErr)
	}
	tapRemoved = true

	if cleanupErr := handle.Cleanup(); cleanupErr != nil {
		d.logger.Warn("firecracker snapshot: vmm cleanup after snapshot failed",
			"template_id", req.TemplateID, "error", cleanupErr)
	}

	if relErr := d.pool.Release(ctx, vmmID); relErr != nil {
		d.logger.Warn("firecracker snapshot: pool release after snapshot failed",
			"template_id", req.TemplateID, "error", relErr)
	}
	released = true

	// Step 13: integrity. Both artifacts' digests, so a later load can
	// detect bit-rot or tampering. Step 11 made them as it wrote the
	// files (createSnapshotArtifacts): streaming sha256, constant memory.
	memDigest, memSize := sums.mem.digest, sums.mem.size
	stateDigest, stateSize := sums.state.digest, sums.state.size
	checksum := formatSnapshotChecksum(memDigest, stateDigest)
	if rootOverlay {
		overlayDigest, err := overlayImageDigest(req.OutOverlayPath)
		if err != nil {
			dropOutputs()
			return nil, fmt.Errorf("firecracker snapshot: hash overlay image: %w", err)
		}
		checksum = rootOverlayChecksum(memDigest, stateDigest, overlayDigest)
	}

	return &TemplateSnapshotResult{
		MemorySizeBytes: memSize,
		StateSizeBytes:  stateSize,
		Checksum:        checksum,
		NestedVirt:      string(d.hostNestedVirt()),
		RootOverlay:     rootOverlay,
		SnapshotFormat:  snapshotFormat,
	}, nil
}

// sendVsockOp opens a fresh Firecracker host-side vsock proxy connection to
// the in-guest toolbox and writes one line of JSON
// ({"op":"<op>","data":<data>}). Used for the best-effort pre_snapshot /
// post_resume signals — vsockHandshake already proved the listener is up, so a
// failure here is "the agent didn't ack in time", not "agent unreachable". We
// do read the response so the connection stays well-formed (the toolbox writes
// ack-then-EOF), but we surface only the error path; the ack body itself is
// ignored. Passing data=nil omits the data field via json's "omitempty" on a
// *json.RawMessage built from the marshal.
func (d *Driver) sendVsockOp(ctx context.Context, socketPath string, guestCID uint32, op string, data any) error {
	return d.sendVsockOpWithin(ctx, defaultVsockOpTimeout, socketPath, guestCID, op, data)
}

// sendVsockOpWithin is sendVsockOp bounded by budget instead of the
// default: a KVM stop's pre_snapshot, which takes its time from
// guestWaitBudget.
func (d *Driver) sendVsockOpWithin(ctx context.Context, budget time.Duration, socketPath string, guestCID uint32, op string, data any) error {
	conn, cancel, err := d.openVsockOpWithin(ctx, budget, socketPath, guestCID, op, data)
	if err != nil {
		return err
	}
	defer cancel()
	defer conn.Close()
	// Read the single newline-delimited JSON ack the guest writes, and STOP at
	// the newline. The guest (cmd/toolboxd handleVsockConn) keeps the
	// connection open to serve further ops, so it never sends EOF after the
	// ack. The previous `io.CopyN(io.Discard, conn, 256)` demanded 256 bytes:
	// it read the ~12-byte ack, then blocked waiting for 244 bytes that never
	// arrive until the conn's read deadline fired — burning the full
	// PostResumeTimeout (~2s) on EVERY post_resume. That single stall was
	// ~98% of firecracker snapshot-clone create latency (server p50 2030ms,
	// fc_post_resume 2000ms, measured single-node-fc). The conn already carries
	// the dial-context read deadline (vsock_dial_linux.go SetDeadline), so a
	// genuinely hung guest still bails at the bound instead of hanging forever.
	// We only care that the ack arrived; its content is discarded.
	_, _ = bufio.NewReader(conn).ReadString('\n')
	return nil
}

// defaultVsockOpTimeout bounds one guest op, from connect to ack, unless
// the caller gives it a budget of its own (openVsockOpWithin).
const defaultVsockOpTimeout = 2 * time.Second

// deadlineConn is a conn whose deadline can move (the production dialer's
// net.Conn).
type deadlineConn interface {
	SetDeadline(time.Time) error
}

// openVsockOpWithin marshals {"op":<op>,"data":<data>}, dials the guest
// agent through Firecracker's host-side vsock proxy and writes the line. The
// caller reads the ack, then closes the conn and calls cancel.
//
// The connect itself never waits more than defaultVsockOpTimeout. The dialer
// puts the dial context's deadline on the conn (vsock_dial_linux.go), so an
// op with a longer budget, such as a flush of a lot of dirty data, moves the
// conn's deadline out to its budget (or the caller's deadline, if sooner);
// without that, every op's ack had 2 s, whatever budget the caller gave.
// The budget runs from before the connect, so a slow connect takes from it:
// a KVM stop's waits must each stay within what guestWaitBudget gave them.
func (d *Driver) openVsockOpWithin(ctx context.Context, budget time.Duration, socketPath string, guestCID uint32, op string, data any) (io.ReadWriteCloser, context.CancelFunc, error) {
	payload := struct {
		Op   string          `json:"op"`
		Data json.RawMessage `json:"data,omitempty"`
	}{Op: op}
	if data != nil {
		raw, err := json.Marshal(data)
		if err != nil {
			return nil, nil, fmt.Errorf("marshal data: %w", err)
		}
		payload.Data = raw
	}
	line, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal op: %w", err)
	}
	start := time.Now()
	dialCtx, cancel := context.WithTimeout(ctx, min(budget, defaultVsockOpTimeout))
	conn, err := d.vsockDial.Dial(dialCtx, socketPath, guestCID, defaultVsockPort)
	if err != nil {
		cancel()
		return nil, nil, fmt.Errorf("dial cid=%d: %w", guestCID, err)
	}
	if dc, ok := conn.(deadlineConn); ok && budget > defaultVsockOpTimeout {
		deadline := start.Add(budget)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
		if err := dc.SetDeadline(deadline); err != nil {
			_ = conn.Close()
			cancel()
			return nil, nil, fmt.Errorf("set op deadline: %w", err)
		}
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		_ = conn.Close()
		cancel()
		return nil, nil, fmt.Errorf("write: %w", err)
	}
	return conn, cancel, nil
}

// snapshotSums are the sha256 digests and sizes of a snapshot's memory and
// state files.
type snapshotSums struct{ mem, state fileSum }

// createSnapshotArtifacts has the VMM write its snapshot to outMemPath and
// outStatePath, and returns the two files' digests. Under the jailer it
// hashes each file as it copies it out of the chroot, so the copy is never
// read back.
func (d *Driver) createSnapshotArtifacts(ctx context.Context, client VMMClient, runDir, outMemPath, outStatePath string) (snapshotSums, error) {
	return d.createSnapshotArtifactsIn(ctx, client, runDir, outMemPath, outStatePath, d.newFileBatch())
}

// createSnapshotArtifactsIn is createSnapshotArtifacts with the operation's
// snapshot I/O batch (nil with the setting off). Under the jailer the two
// copies out of the chroot join it and it runs: a stop's disks, already in
// it, are copied in the same helper start.
func (d *Driver) createSnapshotArtifactsIn(ctx context.Context, client VMMClient, runDir, outMemPath, outStatePath string, batch *fileBatch) (snapshotSums, error) {
	memAPIPath := outMemPath
	stateAPIPath := outStatePath
	memHostPath := outMemPath
	stateHostPath := outStatePath

	if d.cfg.UseJailer {
		memHostPath = filepath.Join(runDir, sandboxSnapshotMemoryFileName)
		stateHostPath = filepath.Join(runDir, sandboxSnapshotStateFileName)
		memAPIPath = sandboxSnapshotMemoryFileName
		stateAPIPath = sandboxSnapshotStateFileName
		_ = os.Remove(memHostPath)
		_ = os.Remove(stateHostPath)
	}
	if d.split != nil {
		// A VM started from a snapshot has its saved memory and state
		// shared in under the usual names, sandboxd's and read-only to it,
		// and sandboxd cannot remove names in the chroot: firecracker
		// writes the new snapshot under names of its own.
		memAPIPath, stateAPIPath = rootpolicy.FirecrackerSavedMemory, rootpolicy.FirecrackerSavedState
	}

	if err := client.CreateSnapshot(ctx, firecracker.SnapshotCreate{
		SnapshotType: "Full",
		SnapshotPath: stateAPIPath,
		MemFilePath:  memAPIPath,
	}); err != nil {
		return snapshotSums{}, fmt.Errorf("CreateSnapshot: %w", err)
	}
	if !d.cfg.UseJailer {
		return hashSnapshotFiles(outMemPath, outStatePath)
	}
	if d.split != nil {
		// firecracker wrote both as the jailer's user: the helper lets
		// sandboxd read them, and sandboxd copies them out.
		if err := d.splitCopyOut(ctx, runDir, chrootFile{rootpolicy.FirecrackerSavedMemory, outMemPath},
			chrootFile{rootpolicy.FirecrackerSavedState, outStatePath}); err != nil {
			return snapshotSums{}, err
		}
		return hashSnapshotFiles(outMemPath, outStatePath)
	}
	if batch != nil {
		mem := batch.add("copy snapshot memory out of jailer chroot", fileOp{Op: opCopyHash, Src: memHostPath, Dst: outMemPath})
		state := batch.add("copy snapshot state out of jailer chroot", fileOp{Op: opCopyHash, Src: stateHostPath, Dst: outStatePath})
		sums, err := d.runFileBatch(batch)
		if err != nil {
			return snapshotSums{}, err
		}
		return snapshotSums{mem: sums[mem], state: sums[state]}, nil
	}
	mem, err := copyFileHashed(memHostPath, outMemPath)
	if err != nil {
		return snapshotSums{}, fmt.Errorf("copy snapshot memory out of jailer chroot: %w", err)
	}
	state, err := copyFileHashed(stateHostPath, outStatePath)
	if err != nil {
		return snapshotSums{}, fmt.Errorf("copy snapshot state out of jailer chroot: %w", err)
	}
	return snapshotSums{mem: mem, state: state}, nil
}

// hashSnapshotFiles hashes a snapshot's memory and state files where no
// copy hashed them: the VMM wrote them in place (no jailer), or split
// mode's copy-out made them.
func hashSnapshotFiles(memPath, statePath string) (snapshotSums, error) {
	var s snapshotSums
	var err error
	if s.mem.digest, s.mem.size, err = hashFile(memPath); err != nil {
		return snapshotSums{}, fmt.Errorf("hash memory: %w", err)
	}
	if s.state.digest, s.state.size, err = hashFile(statePath); err != nil {
		return snapshotSums{}, fmt.Errorf("hash state: %w", err)
	}
	return s, nil
}

// allocateSparse creates (or truncates) path to be sizeBytes long
// without writing any zeros. The kernel records the size; physical
// blocks are allocated lazily on write — so a 4 GiB overlay file
// occupies a few KiB on disk until the guest actually mutates it.
// Used for both the snapshot-capture placeholder (1 MiB) and the
// per-sandbox clone overlay (cfg-sized). No Linux dependency: the
// portable os.File.Truncate works the same on darwin (where CI runs
// the unit tests).
func allocateSparse(path string, sizeBytes int64) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer f.Close()
	if err := f.Truncate(sizeBytes); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("truncate %s to %d: %w", path, sizeBytes, err)
	}
	return nil
}

// hashFile streams a file through SHA256 and returns the hex digest and
// the byte count. Constant memory — the memory snapshot can be several
// GiB on a large template; a one-shot Read would OOM. It reads only the
// file's data, asking for it ahead (readAhead), and hashes the holes as
// the zeros they hold (readSparse): the digest of a plain read, without a
// page of zeros cached per hole.
func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	info, err := statFile(f)
	if err != nil {
		return "", 0, fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", 0, fmt.Errorf("read %s: not a regular file", path)
	}
	h := sha256.New()
	size := info.Size()
	ranges := dataRanges(f, size)
	src := &readAhead{f: f, r: readerOf(f), ranges: ranges}
	if err := readSparse(src, ranges, size, h, nil); err != nil {
		return "", 0, fmt.Errorf("read %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), size, nil
}

// formatSnapshotChecksum joins the memory and state digests into the
// single-string shape persisted on the template row. The pipe
// separator and the explicit "sha256:" prefix make it self-describing
// — a future migration to a different hash can introduce a new prefix
// without breaking existing rows (verifySnapshotChecksum dispatches on
// the prefix).
func formatSnapshotChecksum(memHex, stateHex string) string {
	return "sha256:" + memHex + "|sha256:" + stateHex
}

// parseSnapshotChecksum splits the persisted "sha256:<hex>|sha256:<hex>"
// shape back into the two halves so verifySnapshotChecksum can re-hash
// each file independently. Empty or malformed input returns an error so
// the caller can fall back to "checksum not verifiable" rather than
// silently treating bad input as a match.
func parseSnapshotChecksum(s string) (memHex, stateHex string, err error) {
	// Two halves separated by "|"; each starts with "sha256:".
	const prefix = "sha256:"
	pipe := -1
	for i := 0; i < len(s); i++ {
		if s[i] == '|' {
			pipe = i
			break
		}
	}
	if pipe <= 0 || pipe >= len(s)-1 {
		return "", "", fmt.Errorf("snapshot checksum: missing %q separator", "|")
	}
	mem := s[:pipe]
	state := s[pipe+1:]
	if len(mem) <= len(prefix) || mem[:len(prefix)] != prefix {
		return "", "", fmt.Errorf("snapshot checksum: memory missing %q prefix", prefix)
	}
	if len(state) <= len(prefix) || state[:len(prefix)] != prefix {
		return "", "", fmt.Errorf("snapshot checksum: state missing %q prefix", prefix)
	}
	return mem[len(prefix):], state[len(prefix):], nil
}

// verifySnapshotChecksum re-hashes the memory and state files and
// returns an error if either differs from the persisted checksum.
// O(read) — the integrity gate at load time pays the same scan that
// the snapshot phase paid at write time. Operators benchmarking raw
// load latency can disable verification via
// SB_FIRECRACKER_SNAPSHOT_VERIFY_ON_LOAD=false.
//
// Mismatches wrap models.ErrSnapshotCorrupt so the service-layer
// intercept can recognise corruption and kick a rebuild. File-I/O
// failures (hash memory/state) stay unwrapped — they are transient
// (open() race, disk hiccup) and a rebuild-on-transient would churn
// healthy templates.
func verifySnapshotChecksum(memPath, statePath, expected string) error {
	return verifySnapshotDigests(memPath, statePath, expected, hashFile)
}

// verifySnapshotDigests is verifySnapshotChecksum with hash in place of
// hashFile: the snapshot I/O helper's digests (Driver.restoreFiles).
func verifySnapshotDigests(memPath, statePath, expected string, hash func(path string) (string, int64, error)) error {
	wantMem, wantState, err := parseSnapshotChecksum(expected)
	if err != nil {
		return err
	}
	gotMem, _, err := hash(memPath)
	if err != nil {
		return fmt.Errorf("hash memory: %w", err)
	}
	if gotMem != wantMem {
		return fmt.Errorf("memory file %s digest=%s expected=%s: %w",
			memPath, gotMem, wantMem, models.ErrSnapshotCorrupt)
	}
	gotState, _, err := hash(statePath)
	if err != nil {
		return fmt.Errorf("hash state: %w", err)
	}
	if gotState != wantState {
		return fmt.Errorf("state file %s digest=%s expected=%s: %w",
			statePath, gotState, wantState, models.ErrSnapshotCorrupt)
	}
	return nil
}
