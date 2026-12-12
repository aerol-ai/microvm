package firecracker

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"os"
	"path/filepath"
	"time"

	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// keptBoot is a boot of a stopped sandbox's VM from the disks its Stop kept
// (bootFromKeptDisks): every Nitro start (startNitro), and a KVM start
// whose binary cannot load the stop snapshot (bootFreshFromStop).
type keptBoot struct {
	manifest *sandboxSnapshotManifest
	// req is the VM's shape (CPU, MemoryMB) and, on KVM, the
	// container_command the boot runs (freshBootCommand), as a create's
	// request carries them.
	req models.CreateSandboxRequest
	// layout attaches the disks the way the sandbox's create did; the zero
	// value (a root disk of its own) on Nitro.
	layout templateBoot
	// measure is a confidential Nitro VM's (confidentialStartMeasure); nil
	// for any other VM.
	measure *guestMeasure
	// slot is the sandbox's TAP slot when the caller looked it up
	// (bootFreshFromStop reads its CID first); nil: bootFromKeptDisks does.
	slot    *TapSlot
	token   string
	loadEnv sbruntime.AdoptEnvLoader
}

// keptBootWithoutCommand is the warning of a fresh boot whose guest cannot
// start the sandbox's container_command (errGuestCommandPredates), so the
// sandbox starts without it: it never ran it.
const keptBootWithoutCommand = "firecracker start: the guest agent predates container_command, so the sandbox starts without it, as it always ran; create it again from a new template to run the command"

// keptBootCommandUnfit is the warning of a fresh boot that leaves out a
// stored command a Firecracker VM cannot take (freshBootCommand). A new
// template would not help: a create refuses such a command. The logged
// reason names the rule it breaks; for the length, the fix is the one that
// reason gives.
const keptBootCommandUnfit = "firecracker start: the sandbox's container_command breaks a rule for commands on Firecracker (see reason), so the sandbox starts without it, as it always ran; a create refuses such a command, so to run one, create the sandbox again with a command that keeps the rule: shorten a long command, or put it in a file in the image and run that file"

// freshBootCommand is the container_command a fresh boot runs: the
// record's, or none when the boot line cannot carry it
// (models.FirecrackerCommandJSON), with the reason. Such a command was
// saved before the command's rules: a create has refused one since, and
// the first release that ran the command on Firecracker (guest_command.go)
// already had them. Before it, a Firecracker create dropped the command.
// So this sandbox never ran it, and it starts without, as it always ran,
// instead of staying stopped. The stored command is unchanged; only this
// boot leaves it out. Nothing is logged here: bootFreshFromStop warns
// (keptBootCommandUnfit) once the boot has gone ahead, so a boot that
// fails, and each retry of it, does not say the sandbox started.
func (d *Driver) freshBootCommand(argv []string) ([]string, error) {
	if !d.runsGuestCommand(models.CreateSandboxRequest{ContainerCommand: argv}) {
		return argv, nil
	}
	if _, err := encodeGuestCommand(argv); err != nil {
		return nil, err
	}
	return argv, nil
}

// bootFromKeptDisks boots a stopped sandbox's VM again from the disks its
// Stop kept, on the sandbox's own TAP slot: the cold boot Create does, then
// the same steps after the boot (the network applied again, the env from
// loadEnv, the sandbox's token, and on KVM the container_command). The
// agent it boots holds no port list (allowed_ports.go), so the service
// pushes the current one.
//
// The kept disks are copied into the VM's stage folder and the VM boots the
// copies, so a start never writes the stopped folder: whatever fails, it
// stays byte for byte as it was, and the sandbox stays stopped. The next
// Stop replaces it by the usual rename swap (writeStopDir).
//
// A failure unwinds as a failed create does (Driver.create's cleanupVMM):
// the VM is ended (stopVM), and one that will not end is held
// (holdSandboxVM, vm_hold.go) with its address blocked, its run dir and its
// Nitro share, and a start of the sandbox is refused (heldIDError) until it
// is gone. Unlike a create's, the slot stays the sandbox's then: the
// sandbox is still stopped, and its next start needs its address
// (heldVM.keepsSlot). A start that failed before the VM ran removes its
// TAP and run dir and gives its share back.
func (d *Driver) bootFromKeptDisks(ctx context.Context, sandboxID string, b keptBoot) (*models.SandboxRuntimeState, error) {
	manifest := b.manifest
	_, _, _, keptRootfs, keptOverlay, _ := d.sandboxSnapshotPaths(sandboxID)
	if _, err := os.Stat(keptRootfs); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: kept rootfs missing: %w", sandboxID, err)
	}
	if manifest.HasOverlay {
		if _, err := os.Stat(keptOverlay); err != nil {
			return nil, fmt.Errorf("firecracker runtime: start %s: kept overlay missing: %w", sandboxID, err)
		}
	}
	slot := b.slot
	var err error
	if slot == nil {
		if slot, err = d.keptSlot(ctx, sandboxID); err != nil {
			return nil, err
		}
	}
	// Like a create, a Nitro start comes before the parked pool: it ends
	// parked VMs when they hold the room it needs. A stopped sandbox's
	// disks are on this node, so it cannot be sent to another one instead.
	nitroHeld := false
	if d.nitro() {
		took, err := d.reserveNitro(ctx, sandboxID, vcpuFromRequest(b.req.CPU), d.nitroNeed(b.req.MemoryMB, manifest.HasOverlay))
		if err != nil {
			return nil, err
		}
		nitroHeld = took
	}
	var handle VMMHandle
	committed, vmmStarted, tapUp := false, false, false
	defer func() {
		if !committed {
			d.unwindKeptBoot(sandboxID, slot, handle, vmmStarted, tapUp, nitroHeld)
		}
	}()
	if handle, err = d.spawn(d.cfg, sandboxID); err != nil {
		handle = nil
		return nil, fmt.Errorf("firecracker runtime: start %s: spawn handle: %w", sandboxID, err)
	}
	if err := os.MkdirAll(handle.RunDir(), 0o755); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: create runDir %s: %w", sandboxID, handle.RunDir(), err)
	}
	rootfsPath := filepath.Join(stageDirOf(handle), rootfsFileName)
	if err := copyFile(keptRootfs, rootfsPath); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: stage kept rootfs: %w", sandboxID, err)
	}
	var overlayPath string
	var driveSize int64
	measure := b.measure
	switch {
	case measure != nil:
		// The kept disk holds the image already; the guest takes only the
		// agent from its second drive (startConfidential).
		overlayPath = filepath.Join(stageDirOf(handle), imageDriveFileName)
		if driveSize, measure.Agent, err = writeAgentDrive(d.cfg.ToolboxBinaryPath, overlayPath); err != nil {
			return nil, fmt.Errorf("firecracker runtime: start %s: the agent drive: %w", sandboxID, err)
		}
	case manifest.HasOverlay:
		overlayPath = filepath.Join(stageDirOf(handle), overlayFileName)
		if err := copyFile(keptOverlay, overlayPath); err != nil {
			return nil, fmt.Errorf("firecracker runtime: start %s: stage kept overlay: %w", sandboxID, err)
		}
	}
	if err := d.tapHost.Ensure(ctx, *slot); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: tap host ensure %s: %w", sandboxID, slot.TapName, err)
	}
	tapUp = true
	if measure != nil {
		// A KMS guest asks for its egress during the boot below
		// (runtime.EgressOpener): its observer learns the address first.
		// The address is the sandbox's own slot, kept while it was stopped.
		sbruntime.NotifyAddressKnown(ctx, slot.GuestIP)
	}
	// The latch before the binary runs; startedSnapshotFormat checks it
	// against the binary's file once the socket is up, as Create does.
	formatProbe := d.latchedProbe()
	// Set before Start: a Start that failed part way may have left a
	// process, which the unwind ends.
	vmmStarted = true
	if err := handle.Start(ctx); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: vmm start: %w", sandboxID, err)
	}
	if err := handle.WaitSocket(ctx, 5*time.Second); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: wait api socket: %w (stderr: %s)", sandboxID, err, handle.StderrTail())
	}
	// A Nitro VM keeps no memory, so it records no format.
	var spawnFormat firecracker.SnapshotFormat
	if !d.nitro() {
		spawnFormat = d.startedSnapshotFormat(formatProbe)
	}
	client := d.newClient(handle.APISocket())
	if err := d.configureBoot(ctx, client, b.req, rootfsPath, slot, overlayPath, b.layout); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: %w", sandboxID, err)
	}
	var measured *measuredBoot
	if measure != nil {
		if measured, err = d.prepareMeasuredBoot(*measure, slot, b.token, handle.RunDir(), driveSize, b.req.MemoryMB); err != nil {
			return nil, err
		}
		defer measured.close()
	}
	if err := client.Action(ctx, firecracker.Action{ActionType: firecracker.ActionInstanceStart}); err != nil {
		if full := d.nitroOutOfResources(sandboxID, err); full != nil {
			return nil, full
		}
		return nil, fmt.Errorf("firecracker runtime: start %s: action InstanceStart: %w", sandboxID, err)
	}
	if err := shareSockets(ctx, handle); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: share the VM's sockets: %w", sandboxID, err)
	}
	if err := measured.finish(ctx); err != nil {
		return nil, err
	}
	vsockPath := filepath.Join(handle.RunDir(), hostVsockUDSName)
	if err := d.vsockHandshake(ctx, vsockPath, slot.VsockCID); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: vsock handshake: %w", sandboxID, err)
	}
	postCtx, cancel := context.WithTimeout(ctx, d.cfg.PostResumeTimeout)
	if err := d.sendVsockOp(postCtx, vsockPath, slot.VsockCID, "post_resume", postResumeData(slot)); err != nil {
		d.logger.Warn("firecracker start: post_resume send failed (continuing)", "sandbox_id", sandboxID, "error", err)
	}
	cancel()
	// The env comes from the loader alone: the service's, which keeps an
	// egress secret withheld from the guest a placeholder.
	env, err := b.loadEnv(ctx)
	if err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: load env: %w", sandboxID, err)
	}
	if err := d.deliverGuestEnv(ctx, vsockPath, slot.VsockCID, sandboxID, env); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: %w", sandboxID, err)
	}
	if err := d.adoptGuest(ctx, vsockPath, slot.VsockCID, sandboxID, b.token, adoptRemedyColdStart); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: %w", sandboxID, err)
	}
	// A template sandbox's changes are on its overlay disk: a guest that
	// did not put its root there would look healthy and show none of them
	// (no round trip without a writable root on it).
	if err := d.checkTemplateRoot(ctx, vsockPath, slot.VsockCID, b.layout); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: %w", sandboxID, err)
	}
	// The container_command, as a create's cold boot runs it: the guest
	// holds it from its boot line, and starts it once it has the env and
	// its identity (guest_command.go). Nothing is sent without one.
	//
	// The op carries the argv as well (booted false), though the boot line
	// has it: the kept disk's agent can be newer than its init (a
	// template's, or one from SB_TOOLBOX_BINARY_PATH), and an init that
	// never read the boot line hands the agent nothing to hold. Such a
	// sandbox made by a CommandFromSnapshot create ran its command from the
	// op's data, so it gets it the same way here. An agent that holds the
	// command from its boot line takes only the same one and starts it once
	// (cmd/toolboxd startHeldCommand); an agent from before the data
	// ignores it. No init starts the command itself: each one execs the
	// agent with no arguments.
	if d.runsGuestCommand(b.req) {
		if err := d.startGuestCommand(ctx, vsockPath, slot.VsockCID, sandboxID, b.req.ContainerCommand, false); err != nil {
			// An agent older than container_command never ran this
			// sandbox's command: before guest_command.go a Firecracker
			// create dropped it, and since then a create with such an
			// agent is refused. So the sandbox starts as it always ran,
			// without the command, instead of staying stopped. Any other
			// failure of the command still fails the start.
			if !errors.Is(err, errGuestCommandPredates) {
				return nil, fmt.Errorf("firecracker runtime: start %s: %w", sandboxID, err)
			}
			d.logger.Warn(keptBootWithoutCommand, "sandbox_id", sandboxID)
		}
	}
	d.scheduleToolboxTCPProbe("start", sandboxID, slot, false)
	if measured != nil {
		// Before register, which records it with the VM.
		d.setGuestMeasure(sandboxID, measured.measure)
	}
	// A booted VM gets this node's CPU setting (configureBoot); on KVM it
	// writes this binary's format, and its disks are attached as the
	// layout says. A Nitro VM records neither.
	facts := vmFacts{NestedVirt: d.hostNestedVirt()}
	if !d.nitro() {
		facts.SnapshotFormat, facts.DiskLayout = spawnFormat, b.layout.layout()
	}
	d.register(sandboxID, client, handle, slot.VsockCID, true, facts)
	committed = true
	// The agent booted afresh: whatever list it held before the stop is
	// gone, and the manifest's list is never used (allowed_ports.go).
	d.allowed.Fresh(slot.GuestIP, b.token)
	return &models.SandboxRuntimeState{
		SandboxID:   sandboxID,
		ContainerID: handle.APISocket(),
		ContainerIP: slot.GuestIP,
		Status:      models.SandboxStatusStarted,
	}, nil
}

// keptSlot is the TAP slot a stopped sandbox kept: a kept boot runs on it,
// with the sandbox's address.
func (d *Driver) keptSlot(ctx context.Context, sandboxID string) (*TapSlot, error) {
	slot, err := d.pool.Get(ctx, sandboxID)
	if err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: tap lookup: %w", sandboxID, err)
	}
	if slot == nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: tap slot missing; cannot start with the sandbox's address", sandboxID)
	}
	return slot, nil
}

// unwindKeptBoot undoes a failed bootFromKeptDisks: the VM first, so its
// TAP is removed only once no VM holds it. A VM that will not end is held
// with everything it uses, and the hold gives each back once it is down.
func (d *Driver) unwindKeptBoot(sandboxID string, slot *TapSlot, handle VMMHandle, vmmStarted, tapUp, nitroHeld bool) {
	if handle != nil && vmmStarted {
		if err := stopVM(context.Background(), handle, 3*time.Second); err != nil {
			h := &heldVM{id: sandboxID, slot: slot, kill: handle.Kill, cleanup: handle.Cleanup, keepsSlot: true}
			if nitroHeld {
				h.budgetOwner = sandboxID
			}
			d.holdSandboxVM(h, slot.GuestIP, "firecracker start", err)
			return
		}
	}
	if tapUp {
		if err := d.tapHost.Remove(context.Background(), slot.TapName); err != nil {
			d.logger.Warn("firecracker start: tap remove after error failed", "sandbox_id", sandboxID, "tap", slot.TapName, "error", err)
		}
	}
	if handle != nil {
		if err := handle.Cleanup(); err != nil {
			d.logger.Warn("firecracker start: vmm cleanup after error failed", "sandbox_id", sandboxID, "error", err)
		}
	}
	if nitroHeld {
		d.budget.release(sandboxID)
	}
}

// Fresh boots of a KVM stop (bootFreshFromStop): every one, and those whose
// stop could not flush the guest's disk (D13), which may have lost the
// writes made just before that stop.
var (
	freshBootStarts     = expvar.NewInt("aerolvm_firecracker_fresh_boot_starts_total")
	unflushedFreshBoots = expvar.NewInt("aerolvm_firecracker_unflushed_fresh_boots_total")
)

var (
	// errFreshBootNeedsEnv: a start with no env loader (Start,
	// StartWithIdentity) met a stop snapshot this binary cannot load. A
	// fresh boot hands the guest its env again, and only the service's
	// loader may say what it is: it keeps an egress secret the guest must
	// not see a placeholder.
	errFreshBootNeedsEnv = fmt.Errorf("booting it fresh from its kept disks needs the sandbox's env (StartWithIdentityEnv): %w", models.ErrRuntimeNotImplemented)
	// errFreshBootNeedsSpec: the start carried no runtime.StartSpec, so a
	// fresh boot would not know the sandbox's container_command.
	errFreshBootNeedsSpec = fmt.Errorf("booting it fresh from its kept disks needs the sandbox's record (runtime.WithStartSpec): %w", models.ErrRuntimeNotImplemented)
	// errFreshBootLayoutUnknown: the stop recorded no disk layout or VM
	// size, and the template's row cannot tell them for sure (D12).
	errFreshBootLayoutUnknown = errors.New("its stop recorded no disk layout or VM size, and nothing else can tell them for sure; nothing was changed, and its files stay on this node: start it where its stop snapshot can be loaded, or delete it and make a new one")
)

// bootFreshFromStop is a KVM start whose binary cannot load the stop
// snapshot (check): the VM boots fresh from the disks the stop kept
// (bootFromKeptDisks), attached as its create attached them, instead of
// the start failing. The sandbox's files are there and its
// container_command runs again; the programs that ran at the stop and its
// /tmp (in memory) are gone, as on any boot. The next Stop writes a
// snapshot in this binary's format in place of the old one (the usual
// rename swap). Plan §4.2.
//
// A refusal or a failure changes nothing: a start never writes the stopped
// folder, and a failed boot unwinds as a failed create does. So a retry
// tries again from the same folder.
func (d *Driver) bootFreshFromStop(ctx context.Context, sandboxID, toolboxToken string, loadEnv sbruntime.AdoptEnvLoader, manifest *sandboxSnapshotManifest, check stopSnapshotCheck) (*models.SandboxRuntimeState, error) {
	reason := check.reason()
	if loadEnv == nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: %s: %w; %w", sandboxID, reason, errSnapshotFormatMismatch, errFreshBootNeedsEnv)
	}
	spec, ok := sbruntime.StartSpecFrom(ctx)
	if !ok {
		return nil, fmt.Errorf("firecracker runtime: start %s: %s: %w; %w", sandboxID, reason, errSnapshotFormatMismatch, errFreshBootNeedsSpec)
	}
	failed := func(err error) error {
		return fmt.Errorf("%w (booting fresh from its kept disks, as this Firecracker cannot load its stop snapshot: %s; its stopped folder is unchanged)", err, reason)
	}
	// The slot's CID tells a template boot from a clone (madeFromSnapshot).
	slot, err := d.keptSlot(ctx, sandboxID)
	if err != nil {
		return nil, failed(err)
	}
	plan, err := d.planFreshBoot(ctx, manifest, spec, slot.VsockCID)
	if err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: this Firecracker cannot load its stop snapshot (%s), and %w", sandboxID, reason, err)
	}
	state, err := d.bootFromKeptDisks(ctx, sandboxID, keptBoot{
		manifest: manifest,
		req:      plan.req,
		layout:   plan.layout,
		slot:     slot,
		token:    toolboxToken,
		loadEnv:  loadEnv,
	})
	if err != nil {
		return nil, failed(err)
	}
	freshBootStarts.Add(1)
	// plan.req is the request the boot used: its command is the one the
	// boot ran, without one freshBootCommand left out.
	d.logger.Info("firecracker start: booted fresh from its kept disks", "sandbox_id", sandboxID, "reason", reason,
		"vcpus", vcpuFromRequest(plan.req.CPU), "memory_mb", plan.req.MemoryMB, "size_from", plan.sizeFrom,
		"root_read_only", plan.layout.sharedRoot, "root_overlay", plan.layout.rootOverlay, "layout_from", plan.layoutFrom,
		"container_command", d.runsGuestCommand(plan.req))
	// Only now, once the sandbox has started: a boot that failed after the
	// command was left out did not start it without the command.
	if plan.commandLeftOut != nil {
		d.logger.Warn(keptBootCommandUnfit, "sandbox_id", sandboxID, "reason", plan.commandLeftOut.Error())
	}
	// The kept disks may lack writes still in the guest's page cache at a
	// stop that neither froze nor synced the guest: a restore gets them
	// back from the memory, a fresh boot reads the disks alone (D13). The
	// rule is the upgrade pre-step's (stopIsUnflushed, stop_flush.go), so
	// the stops the pre-step leaves alone are the ones that boot fresh here
	// without a warning.
	if stopIsUnflushed(manifest) {
		unflushedFreshBoots.Add(1)
		d.logger.Warn("firecracker start: its stop could not flush the guest's disk, so writes made just before that stop may be lost",
			"sandbox_id", sandboxID, "guest_flush", manifest.GuestFlush, "guest_sync", manifest.GuestSync)
		if spec.UnflushedFreshBoot != nil {
			spec.UnflushedFreshBoot(reason)
		}
	}
	return state, nil
}

// freshBootPlan is a fresh boot's VM size and disk layout, the
// container_command it runs (freshBootCommand), and where the size and
// layout came from (for the log): "manifest", "template" or "record", or
// "written down" plus one of those for a fact the back-fill kept
// (freshBootFacts). cloned: the row said the VM was made from its
// template's snapshot (madeFromSnapshot); false when the row was not read.
// commandLeftOut is why the boot leaves out the record's command; nil when
// it runs it, or there is none.
type freshBootPlan struct {
	req                  models.CreateSandboxRequest
	layout               templateBoot
	sizeFrom, layoutFrom string
	cloned               bool
	commandLeftOut       error
}

// planFreshBoot works out a fresh boot's size and disk layout. Each comes
// from the stop's manifest when the stop recorded it, on its own: a VM
// made before the layout was recorded and stopped after has a size and no
// layout, and a stop that could not read the VM's size has a layout and
// no size. What the stop lacks comes next from what was written down for
// it while its template's row still said it (m.FreshBoot,
// fresh_boot_facts.go), and only then from D12: the layout from the
// template's row, and the size from the template for a sandbox made from
// its snapshot (such a VM runs with the snapshot's size, not its
// record's), from the record otherwise. The container_command is the
// record's, unless the boot line cannot carry it (freshBootCommand).
// slotCID is the CID of the sandbox's own TAP slot.
func (d *Driver) planFreshBoot(ctx context.Context, m *sandboxSnapshotManifest, spec sbruntime.StartSpec, slotCID uint32) (freshBootPlan, error) {
	command, leftOut := d.freshBootCommand(spec.ContainerCommand)
	plan := freshBootPlan{req: models.CreateSandboxRequest{ContainerCommand: command}, commandLeftOut: leftOut}
	hasSize := m.VcpuCount > 0 && m.MemSizeMib > 0
	if hasSize {
		plan.req.CPU, plan.req.MemoryMB, plan.sizeFrom = float64(m.VcpuCount), m.MemSizeMib, "manifest"
	}
	hasLayout := m.DiskLayout != nil
	if hasLayout {
		plan.layout = templateBoot{sharedRoot: m.RootReadOnly, rootOverlay: m.RootOverlay}
		plan.layoutFrom = "manifest"
	}
	if f := m.FreshBoot; f.usable() {
		if !hasSize {
			plan.req.CPU, plan.req.MemoryMB, plan.sizeFrom = float64(f.VcpuCount), f.MemSizeMib, "written down from the "+f.SizeFrom
			hasSize = true
		}
		if !hasLayout {
			plan.layout = templateBoot{sharedRoot: f.RootReadOnly, rootOverlay: f.RootOverlay}
			plan.layoutFrom, hasLayout = "written down from the "+f.LayoutFrom, true
		}
	}
	if hasSize && hasLayout {
		return plan, nil
	}
	tmpl, err := d.keptTemplate(ctx, spec)
	if err != nil {
		return freshBootPlan{}, err
	}
	cloned, err := madeFromSnapshot(m, spec, tmpl, slotCID)
	if err != nil {
		return freshBootPlan{}, err
	}
	plan.cloned = cloned
	if !hasLayout {
		plan.layoutFrom = "template"
		switch {
		case cloned:
			plan.layout = templateBoot{sharedRoot: tmpl.HasOverlay, rootOverlay: tmpl.SnapshotOverlayPath != ""}
		case tmpl != nil && tmpl.HasSnapshot:
			plan.layout = templateBoot{sharedRoot: true, rootOverlay: tmpl.SnapshotOverlayPath != ""}
		default:
			// An image's sandbox, or a template's with no snapshot: a
			// root disk of its own.
			plan.layout = templateBoot{}
			if tmpl == nil {
				plan.layoutFrom = "record"
			}
		}
	}
	if !hasSize {
		if cloned {
			plan.req.CPU, plan.req.MemoryMB, plan.sizeFrom = float64(d.cfg.TemplateVCPU), d.cfg.TemplateMemoryMB, "template"
		} else {
			plan.req.CPU, plan.req.MemoryMB, plan.sizeFrom = spec.CPU, spec.MemoryMB, "record"
		}
		if plan.req.MemoryMB <= 0 {
			return freshBootPlan{}, fmt.Errorf("the %s gives no memory size: %w", plan.sizeFrom, errFreshBootLayoutUnknown)
		}
	}
	return plan, nil
}

// madeFromSnapshot reports whether a stopped VM was made from its
// template's snapshot (a clone, a warm VM, a CommandFromSnapshot create),
// which it ran with the snapshot's CID and size. A create with no command
// never boots a template that has a snapshot. One with a command may have
// done either, and the CIDs tell which only when exactly one matches: a
// template boot ran with its slot's own CID. When both match, they cannot
// tell: a node that pulled the template reserved no CID for it, so one of
// its slots can have the snapshot's. When neither does, the VM ran on
// another node's slot and moved here with its CID (sandbox_move.go), or
// the template's CID changed since. Both refuse.
func madeFromSnapshot(m *sandboxSnapshotManifest, spec sbruntime.StartSpec, tmpl *TemplateResolution, slotCID uint32) (bool, error) {
	if tmpl == nil || !tmpl.HasSnapshot {
		return false, nil
	}
	if len(spec.ContainerCommand) == 0 {
		return true, nil
	}
	onTemplate, onSlot := m.VsockCID == tmpl.SnapshotVsockCID, m.VsockCID == slotCID
	switch {
	case onTemplate && !onSlot:
		return true, nil
	case onSlot && !onTemplate:
		return false, nil
	case onTemplate:
		return false, fmt.Errorf("its VM ran with CID %d, which is both its template's snapshot's and its slot's, so whether it was made from the snapshot is unknown: %w",
			m.VsockCID, errFreshBootLayoutUnknown)
	}
	return false, fmt.Errorf("its VM ran with CID %d, which is neither its template's snapshot's (%d) nor its slot's (%d), so whether it was made from the snapshot is unknown: %w",
		m.VsockCID, tmpl.SnapshotVsockCID, slotCID, errFreshBootLayoutUnknown)
}

// keptTemplate is the template row a stop that recorded no layout or size
// is read against (D12); nil for a sandbox made from an image. A row that
// cannot be read refuses the fresh boot, and so does one that cannot say
// how the sandbox's disks were attached: found corrupt (unhealthy, so it
// no longer says whether it had a snapshot), ready again after the
// sandbox was made (a rebuild, or a snapshot added since), or its snapshot
// saved again since (a save puts the root drive as today's settings say,
// so a clone made before may have had it otherwise).
//
// Only the row is read: the boot uses the kept disks, never the template's
// files, so a resolver that can read the row alone (templateRecordResolver)
// is asked that way and nothing is pulled.
func (d *Driver) keptTemplate(ctx context.Context, spec sbruntime.StartSpec) (*TemplateResolution, error) {
	if spec.TemplateID == "" {
		return nil, nil
	}
	if d.templates == nil {
		return nil, fmt.Errorf("its template %q cannot be read on this node: %w", spec.TemplateID, errFreshBootLayoutUnknown)
	}
	resolve := d.templates.Resolve
	if r, ok := d.templates.(templateRecordResolver); ok {
		resolve = r.ResolveRecord
	}
	tmpl, err := resolve(ctx, spec.TemplateID)
	switch {
	case err != nil:
		// Not wrapped: a store's "not found" would read as the sandbox's.
		return nil, fmt.Errorf("its stop recorded no disk layout or VM size, and its template %q, which would tell them, cannot be read (%v); nothing was changed", spec.TemplateID, err)
	case tmpl == nil:
		return nil, fmt.Errorf("its template %q is gone: %w", spec.TemplateID, errFreshBootLayoutUnknown)
	case tmpl.Unhealthy:
		return nil, fmt.Errorf("its template %q is unhealthy: %w", spec.TemplateID, errFreshBootLayoutUnknown)
	case tmpl.ReadyAt.IsZero():
		return nil, fmt.Errorf("its template %q records no time it became ready, so it may have been rebuilt after the sandbox was made: %w", spec.TemplateID, errFreshBootLayoutUnknown)
	case spec.CreatedAt.IsZero():
		return nil, fmt.Errorf("its record has no creation time, so its template %q may have been rebuilt after it was made: %w", spec.TemplateID, errFreshBootLayoutUnknown)
	case tmpl.ReadyAt.After(spec.CreatedAt):
		return nil, fmt.Errorf("its template %q was rebuilt after the sandbox was made: %w", spec.TemplateID, errFreshBootLayoutUnknown)
	case tmpl.SnapshotSavedAt.After(spec.CreatedAt):
		return nil, fmt.Errorf("its template %q's snapshot was saved again after the sandbox was made: %w", spec.TemplateID, errFreshBootLayoutUnknown)
	}
	return tmpl, nil
}
