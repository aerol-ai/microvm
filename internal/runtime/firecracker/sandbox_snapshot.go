package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/aerol-ai/microvm/internal/network/tap/taphost"
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

const (
	sandboxSnapshotsDirName        = "_sandboxes"
	sandboxSnapshotManifestName    = "manifest.json"
	sandboxSnapshotMemoryFileName  = "snapshot.memory"
	sandboxSnapshotStateFileName   = "snapshot.state"
	sandboxSnapshotRootfsFileName  = rootfsFileName
	sandboxSnapshotOverlayFileName = overlayFileName
)

type sandboxSnapshotManifest struct {
	Version          int       `json:"version"`
	SandboxID        string    `json:"sandbox_id"`
	VsockCID         uint32    `json:"vsock_cid"`
	SnapshotChecksum string    `json:"snapshot_checksum"`
	HasOverlay       bool      `json:"has_overlay"`
	CreatedAt        time.Time `json:"created_at"`
	// GuestFlush records how freezing the guest's root filesystem before
	// the pause went; see guestFlush. Start does not need the freeze: it
	// restores the memory, which holds any write not yet on the disk.
	// CreateSnapshot exports the disk alone and needs guestFlushDone. Empty
	// in manifests written before this field existed, all by releases whose
	// agent cannot freeze.
	GuestFlush guestFlush `json:"guest_flush,omitempty"`
	// GuestSync records, for a guest that could not freeze (GuestFlush
	// root_overlay or unsupported), whether its writes were synced to its
	// disks before the pause (guest_sync.go). A start that cannot restore
	// the memory boots fresh from those disks. Empty when the guest froze
	// or its freeze failed, and in manifests written before this field.
	GuestSync guestSync `json:"guest_sync,omitempty"`
	// GuestSyncReason says why GuestSync is skipped (guestSyncReason).
	// Empty otherwise.
	GuestSyncReason guestSyncReason `json:"guest_sync_reason,omitempty"`
	// ThawOwed: the stop gave up on a freeze and could not take it back
	// (thawWithinBudget), so the saved memory may hold a freeze. Start
	// sends one thaw_fs within its own time (thawOwedAtStart). Empty
	// otherwise; an older release ignores it and leaves the thaw to the
	// agent's post_resume.
	ThawOwed bool `json:"thaw_owed,omitempty"`
	// NestedVirt is the setting the saved VM booted under (nested_virt.go);
	// Start restores that CPU. Empty in manifests written before it:
	// unknown, which counts as on.
	NestedVirt firecracker.NestedVirt `json:"nested_virt,omitempty"`
	// Cold: the stop kept the disks and no memory (a Nitro VM, nitro.go),
	// so Start boots the VM again from them, with VcpuCount and MemSizeMib.
	// False (absent) in every KVM manifest: memory and state are there.
	Cold bool `json:"cold,omitempty"`
	// VcpuCount and MemSizeMib are the VM's shape, as the VMM reported it
	// at the stop (GET /machine-config): a Nitro start boots with it, and
	// a KVM start whose binary cannot load the snapshot would boot from the
	// kept disks with it. A KVM VM's shape is not always its sandbox
	// record's: a snapshot clone runs with its template's. Zero in a KVM
	// manifest written before the shape was recorded, or when the stop
	// could not read it.
	VcpuCount  int `json:"vcpu_count,omitempty"`
	MemSizeMib int `json:"mem_size_mib,omitempty"`
	// SnapshotFormat is the format of the state file this stop wrote: the
	// format the VM's Firecracker writes, recorded when the VM was made
	// (vmFacts). Start compares it with the binary's (snapshot_format.go).
	// Empty in a manifest written before it, and for a VM made while the
	// binary's format was unknown: Start then asks the binary.
	SnapshotFormat firecracker.SnapshotFormat `json:"snapshot_format,omitempty"`
	// DiskLayout is how the VM's disks were attached when its sandbox was
	// made (vmFacts), as root_read_only and root_overlay. nil in a manifest
	// written before it, or for a VM whose record had none: unknown.
	*DiskLayout
	// FreshBoot is what a fresh boot of this stop would read from the
	// template's row for the layout or size it does not record (D12),
	// written down by a start of sandboxd while the row still said it,
	// before any save of the template (fresh_boot_facts.go). A fresh boot
	// reads it before the row, a restore takes its layout as the VM's, and
	// a move carries it with the file. nil for a stop that records both,
	// for one written before it, and when the row could not tell.
	FreshBoot *freshBootFacts `json:"fresh_boot,omitempty"`
	// HostMAC is the MAC the host end of the VM's TAP had when it stopped.
	// The saved memory holds it in the guest's ARP cache as its gateway's
	// MAC, and Start makes the TAP again, which gets a new MAC unless it is
	// given this one: the guest then sends every answer to a MAC nobody
	// has until the cache entry times out (restoreSandboxSnapshot). Empty
	// in manifests written before it, and when the stop could not read
	// it: Start then leaves the MAC to the kernel, as before.
	HostMAC string `json:"host_mac,omitempty"`
	// AllowedPorts is the port list the saved agent holds (toolboxd's
	// allow list, which the saved memory keeps), when the driver knew it at
	// Stop. Start restores the memory, so it knows the list again and does
	// not push the same one back (allowed_ports.go). Absent (nil): unknown,
	// as in manifests written before it, and the first push after the start
	// is sent. A pointer, so an empty list is told from none.
	AllowedPorts *[]int `json:"allowed_ports,omitempty"`
	// GuestMeasure is what a confidential Nitro VM measured into PCR16-19
	// (nitro_guest.go), with the disk key KMS wrapped at its first boot
	// (ciphertext only): its Start measures the same and asks KMS to
	// unwrap that key. Absent for any other VM.
	GuestMeasure *guestMeasure `json:"guest_measure,omitempty"`
}

// readTapMAC reads a TAP's MAC (taphost.ReadMAC); tests swap it.
var readTapMAC = taphost.ReadMAC

// guestFlush is how the guest's freeze_fs before a Stop went.
type guestFlush string

const (
	// guestFlushDone: the root filesystem was frozen, so rootfs.ext4 holds
	// every write made before Stop, with a clean journal. The saved memory
	// holds the freeze too, which Start lifts.
	guestFlushDone guestFlush = "done"
	// guestFlushFailed: the agent knows freeze_fs but the freeze failed or
	// timed out. A later Stop may freeze.
	guestFlushFailed guestFlush = "failed"
	// guestFlushUnsupported: the agent predates freeze_fs. It stays that
	// agent for the sandbox's whole life (Start restores its memory, it is
	// never restarted), so no Stop of this sandbox will ever freeze.
	guestFlushUnsupported guestFlush = "unsupported"
	// guestFlushRootOverlay: the sandbox came from a template and its root
	// is a writable overlay (root_overlay.go). Its changes are on the
	// overlay disk, which Stop saves and Start restores, not on the root
	// disk a snapshot exports.
	guestFlushRootOverlay guestFlush = "root_overlay"
)

// guestStopRecord is what a KVM stop's manifest records of the guest: its
// freeze, its sync (guest_sync.go) and a thaw it still owes.
type guestStopRecord struct {
	flush    guestFlush
	sync     guestSyncRecord
	thawOwed bool
}

func (d *Driver) sandboxSnapshotDir(sandboxID string) string {
	base := strings.TrimSpace(d.cfg.TemplatesDir)
	if base == "" {
		base = strings.TrimSpace(d.cfg.RunDir)
	}
	return filepath.Join(base, sandboxSnapshotsDirName, sandboxID)
}

func (d *Driver) sandboxSnapshotBase() (string, error) {
	base := strings.TrimSpace(d.cfg.TemplatesDir)
	if base == "" {
		base = strings.TrimSpace(d.cfg.RunDir)
	}
	if base == "" {
		return "", fmt.Errorf("firecracker runtime: TemplatesDir or RunDir must be configured for sandbox snapshots: %w",
			models.ErrRuntimeNotImplemented)
	}
	return filepath.Join(base, sandboxSnapshotsDirName), nil
}

func (d *Driver) sandboxSnapshotPaths(sandboxID string) (dir, memPath, statePath, rootfsPath, overlayPath, manifestPath string) {
	dir = d.sandboxSnapshotDir(sandboxID)
	memPath = filepath.Join(dir, sandboxSnapshotMemoryFileName)
	statePath = filepath.Join(dir, sandboxSnapshotStateFileName)
	rootfsPath = filepath.Join(dir, sandboxSnapshotRootfsFileName)
	overlayPath = filepath.Join(dir, sandboxSnapshotOverlayFileName)
	manifestPath = filepath.Join(dir, sandboxSnapshotManifestName)
	return dir, memPath, statePath, rootfsPath, overlayPath, manifestPath
}

func (d *Driver) readSandboxSnapshotManifest(sandboxID string) (*sandboxSnapshotManifest, error) {
	dir, _, _, _, _, manifestPath := d.sandboxSnapshotPaths(sandboxID)
	raw, err := os.ReadFile(manifestPath)
	if err != nil && errors.Is(err, os.ErrNotExist) {
		oldDir := dir + ".old"
		oldManifest := filepath.Join(oldDir, sandboxSnapshotManifestName)
		if _, statErr := os.Stat(oldManifest); statErr == nil {
			if _, finalErr := os.Stat(dir); errors.Is(finalErr, os.ErrNotExist) {
				_ = os.Rename(oldDir, dir)
			}
			raw, err = os.ReadFile(manifestPath)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("read sandbox snapshot manifest: %w", err)
	}
	var manifest sandboxSnapshotManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("decode sandbox snapshot manifest: %w", err)
	}
	if manifest.Version != 1 {
		return nil, fmt.Errorf("sandbox snapshot manifest version=%d is unsupported", manifest.Version)
	}
	if manifest.SandboxID != sandboxID {
		return nil, fmt.Errorf("sandbox snapshot manifest belongs to %q, want %q", manifest.SandboxID, sandboxID)
	}
	if manifest.VsockCID < 3 {
		return nil, fmt.Errorf("sandbox snapshot manifest has reserved vsock CID %d", manifest.VsockCID)
	}
	return &manifest, nil
}

func (d *Driver) stopToSandboxSnapshot(ctx context.Context, sandboxID string) error {
	if err := validateSandboxID(sandboxID); err != nil {
		return fmt.Errorf("firecracker runtime: stop: %w", err)
	}
	if _, err := d.sandboxSnapshotBase(); err != nil {
		return err
	}
	if d.pool == nil {
		return fmt.Errorf("firecracker runtime: stop: TAP pool not registered (main.go must call SetPool): %w",
			models.ErrRuntimeNotImplemented)
	}
	if d.tapHost == nil {
		return fmt.Errorf("firecracker runtime: stop: TAP host manager not registered (main.go must call SetTapHost): %w",
			models.ErrRuntimeNotImplemented)
	}

	d.mu.Lock()
	client, hasClient := d.clients[sandboxID]
	handle, hasHandle := d.vmms[sandboxID]
	guestCID := d.guestCID[sandboxID]
	d.mu.Unlock()
	if !hasClient || !hasHandle {
		if _, err := d.readSandboxSnapshotManifest(sandboxID); err == nil {
			return nil
		}
		return fmt.Errorf("firecracker runtime: stop %s: VMM is not registered and no stopped snapshot exists", sandboxID)
	}

	slot, err := d.pool.Get(ctx, sandboxID)
	if err != nil {
		return fmt.Errorf("firecracker runtime: stop %s: tap lookup: %w", sandboxID, err)
	}
	if slot == nil {
		return fmt.Errorf("firecracker runtime: stop %s: tap slot missing; refusing to create an unrestorable snapshot", sandboxID)
	}
	if guestCID < 3 {
		guestCID = slot.VsockCID
	}

	vsockPath := filepath.Join(handle.RunDir(), hostVsockUDSName)
	// Every wait on the guest from here to the pause takes its time from
	// guestWaitBudget, when it starts (the table there), so the pause and
	// the snapshot always keep time.
	//
	// Sessions flush their recordings first: those are writes to the disk,
	// which the freeze then holds still.
	if wait, ok := guestWaitBudget(ctx, defaultVsockOpTimeout); ok {
		if err := d.sendVsockOpWithin(ctx, wait, vsockPath, guestCID, "pre_snapshot", nil); err != nil {
			d.logger.Warn("firecracker stop: pre_snapshot send failed (continuing)",
				"sandbox_id", sandboxID, "error", err)
		}
	} else {
		d.logger.Warn("firecracker stop: too little time left for pre_snapshot; session recordings may not be on the disk",
			"sandbox_id", sandboxID, "budget", wait)
	}
	// With less than the floor left, no freeze is sent and the disk is
	// saved unflushed: the stop still ends, and a later stop freezes it.
	flush, agentSynced, thawOwed := guestFlushFailed, false, false
	if wait, ok := guestWaitBudget(ctx, guestSyncTimeout); ok {
		flush, agentSynced, thawOwed = d.freezeForStop(ctx, sandboxID, vsockPath, guestCID, wait,
			func() bool { return d.thawWithinBudget(ctx, sandboxID, vsockPath, guestCID) })
	} else {
		d.logger.Warn("firecracker stop: too little time left to freeze the guest; its disk is saved unflushed",
			"sandbox_id", sandboxID, "budget", wait)
	}
	frozen := flush == guestFlushDone
	// A freeze the stop cut and could not take back may still land. If the
	// stop fails, it is lifted with one that did (the sandbox runs on and
	// must be able to write); if the stop succeeds, Start lifts it
	// (thaw_owed in the manifest).
	mayBeFrozen := frozen || thawOwed
	// A guest that could not freeze syncs before the pause, so a start
	// that boots it fresh from the kept disks finds its writes
	// (guest_sync.go). Nothing for one that froze.
	synced := d.syncUnfrozenGuest(ctx, sandboxID, slot.GuestIP, flush, agentSynced)

	vmmStopped := false
	if err := client.PatchVM(ctx, firecracker.VM{State: firecracker.VMStatePaused}); err != nil {
		if mayBeFrozen {
			d.thawGuest(sandboxID, vsockPath, guestCID)
		}
		return fmt.Errorf("firecracker runtime: stop %s: patch VM Paused: %w", sandboxID, err)
	}
	defer func() {
		if vmmStopped {
			return
		}
		// The stop failed: the sandbox runs on, and must be able to write.
		if err := client.PatchVM(context.Background(), firecracker.VM{State: firecracker.VMStateResumed}); err != nil {
			d.logger.Warn("firecracker stop: resume after failed snapshot failed",
				"sandbox_id", sandboxID, "error", err)
			return
		}
		if mayBeFrozen {
			d.thawGuest(sandboxID, vsockPath, guestCID)
		}
	}()

	// While the TAP is still there: the MAC the guest knows its gateway by.
	hostMAC, macErr := readTapMAC(slot.TapName)
	if macErr != nil && d.logger != nil {
		d.logger.Warn("firecracker stop: read the TAP's MAC failed; the next start leaves its MAC to the kernel",
			"sandbox_id", sandboxID, "tap", slot.TapName, "error", macErr)
	}
	// The port list the agent holds goes into the manifest with the memory
	// that holds it, so Start knows it again (allowed_ports.go).
	var allowed *[]int
	if held, known := d.allowed.Held(slot.GuestIP); known {
		allowed = &held
	}
	guest := guestStopRecord{flush: flush, sync: synced, thawOwed: thawOwed}
	if err := d.writeSandboxSnapshot(ctx, sandboxID, handle, client, guestCID, guest, hostMAC, allowed); err != nil {
		return err
	}
	if err := handle.Shutdown(ctx, 3*time.Second); err != nil {
		d.logger.Warn("firecracker stop: shutdown after snapshot failed",
			"sandbox_id", sandboxID, "error", err)
		if killErr := handle.Kill(); killErr != nil {
			return fmt.Errorf("firecracker runtime: stop %s: shutdown failed: %w; kill failed: %v", sandboxID, err, killErr)
		}
	}
	vmmStopped = true

	d.unregister(sandboxID)
	d.allowed.Forget(slot.GuestIP)

	if err := d.tapHost.Remove(ctx, slot.TapName); err != nil {
		d.logger.Warn("firecracker stop: tap remove failed",
			"sandbox_id", sandboxID, "tap", slot.TapName, "error", err)
	}
	if err := handle.Cleanup(); err != nil {
		d.logger.Warn("firecracker stop: vmm cleanup failed",
			"sandbox_id", sandboxID, "error", err)
	}
	return nil
}

// guestSyncTimeout bounds the wait for the guest to flush and freeze its
// root filesystem. A flush of a lot of dirty data can take seconds; past
// this, Stop goes on and the saved disk is recorded as unflushed.
const guestSyncTimeout = time.Minute

// freezeForStop has the guest flush and freeze its root filesystem before
// the pause, and reports how that went. A flush alone is no barrier: the
// guest's programs keep writing until the pause, and those writes would be
// only in the saved memory. Frozen, every write made before the pause is on
// the saved disk, so a snapshot from the disk alone (CreateSnapshot) misses
// nothing; ext4 also leaves its journal clean when it freezes.
//
// Stop goes ahead either way: Start restores the memory, which holds any
// write not on the disk. The saved memory holds the freeze too, so Start
// lifts it (the agent on post_resume, and Start with thaw_fs).
//
// agentSynced is true when the agent refused an overlay-root freeze and
// said it synced first (rootOverlaySynced), so Stop need not sync it
// (guest_sync.go). wait bounds the answer: guestWaitBudget for a KVM stop,
// guestSyncTimeout for a Nitro one, which cannot end without the freeze.
//
// A freeze that failed, or whose answer did not come in time, may still
// land: thaw takes it back and reports whether it may still be held
// (thawOwed). A KVM stop thaws within its budget (thawWithinBudget); a
// Nitro stop, which is refused anyway, with thawGuest.
func (d *Driver) freezeForStop(ctx context.Context, sandboxID, vsockPath string, guestCID uint32, wait time.Duration, thaw func() (owed bool)) (flush guestFlush, agentSynced, thawOwed bool) {
	err := d.sendVsockOpAckWithin(ctx, wait, vsockPath, guestCID, "freeze_fs",
		map[string]int64{"thaw_after_ms": guestFreezeLimit.Milliseconds()})
	switch {
	case err == nil:
		return guestFlushDone, false, false
	case isUnknownOp(err):
		d.logger.Warn("firecracker stop: the guest agent predates freeze_fs; this sandbox cannot be snapshotted",
			"sandbox_id", sandboxID)
		return guestFlushUnsupported, false, false
	case isRootOverlayRefusal(err):
		// Nothing was frozen, so nothing to thaw. Start restores the
		// memory and the overlay disk, which hold every change.
		d.logger.Info("firecracker stop: the sandbox's root is a template overlay; its changes are saved with its overlay disk",
			"sandbox_id", sandboxID)
		return guestFlushRootOverlay, isRootOverlaySynced(err), false
	default:
		// Only the ack may have been lost: thaw, so the sandbox the stop
		// may yet hand back running is not left unable to write.
		owed := thaw()
		d.logger.Warn("firecracker stop: guest filesystem not frozen; a snapshot of this stopped sandbox will be refused until a Stop freezes it",
			"sandbox_id", sandboxID, "thaw_owed", owed, "error", err)
		return guestFlushFailed, false, owed
	}
}

// thawWithinBudget takes back a freeze a KVM stop gave up on: one try,
// within guestWaitBudget, and none under the floor. A thaw with time of its
// own would wait for the very flush the stop cut the freeze to escape: the
// agent holds its freeze lock while it flushes and freezes, and its thaw
// takes the same lock (cmd/toolboxd OnFreezeFS, OnThawFS).
//
// owed is true when a freeze may still be held: the agent refused the
// thaw or did not answer in time, or there was no time to ask. A thaw
// that reached the agent still runs there once the flush ends; owed covers
// one that did not, or failed. The stop goes on to the pause either way.
// If it fails, its deferred thaw lifts the freeze; if it succeeds, the
// manifest says thaw_owed and Start lifts it (post_resume in the agent,
// then thawOwedAtStart).
func (d *Driver) thawWithinBudget(ctx context.Context, sandboxID, vsockPath string, guestCID uint32) (owed bool) {
	wait, ok := guestWaitBudget(ctx, guestThawTimeout)
	if !ok {
		d.logger.Warn("firecracker stop: too little time left to thaw the guest after its freeze was cut; it is thawed at the next start",
			"sandbox_id", sandboxID, "budget", wait)
		return true
	}
	err := d.sendVsockOpAckWithin(ctx, wait, vsockPath, guestCID, "thaw_fs", nil)
	if err == nil || isUnknownOp(err) {
		return false
	}
	d.logger.Warn("firecracker stop: the thaw after a cut freeze did not finish; it is thawed at the next start",
		"sandbox_id", sandboxID, "budget", wait, "error", err)
	return true
}

// thawOwedAtStart lifts a freeze a stop gave up on (thaw_owed): one
// thaw_fs, within Start's context and the post_resume bound, with no retry.
// The memory Start restores holds the flush the stop cut, so that flush
// runs again, and the agent's thaw waits for it (its freeze lock). A longer
// wait, or a retry, would spend Start's time and then fail it: a serverless
// wake has 15 s (internal/service wakeStartTimeout), and each wake restores
// the same flush. Waiting buys nothing either: a thaw that reached the
// agent runs there once the flush ends, answer or not, and post_resume's
// own thaw (cmd/toolboxd OnPostResume) lifts the freeze too.
//
// The post_resume bound is what post_resume really waits: its context
// (PostResumeTimeout) and sendVsockOp's own defaultVsockOpTimeout, the
// shorter of the two. A larger setting, or none, does not give this thaw
// more.
func (d *Driver) thawOwedAtStart(ctx context.Context, sandboxID, vsockPath string, guestCID uint32) {
	wait := defaultVsockOpTimeout
	if p := d.cfg.PostResumeTimeout; p > 0 && p < wait {
		wait = p
	}
	err := d.sendVsockOpAckWithin(ctx, wait, vsockPath, guestCID, "thaw_fs", nil)
	var rejected *guestRejectedError
	switch {
	case err == nil || isUnknownOp(err):
		d.logger.Info("firecracker start: lifted the freeze the stop owed", "sandbox_id", sandboxID)
	case errors.As(err, &rejected):
		d.logger.Warn("firecracker start: the agent answered the thaw the stop owed with an error",
			"sandbox_id", sandboxID, "error", err)
	default:
		d.logger.Warn("firecracker start: the thaw the stop owed did not finish in time; once the flush the stop cut ends, a thaw that reached the guest lifts the freeze, as does post_resume",
			"sandbox_id", sandboxID, "within", wait, "error", err)
	}
}

// isUnknownOp reports an agent that does not know the op: one built before
// the op existed.
func isUnknownOp(err error) bool {
	var rejected *guestRejectedError
	return errors.As(err, &rejected) && strings.Contains(rejected.msg, "unknown op")
}

// writeSandboxSnapshot saves a paused KVM VM: its memory and state, its
// disks (writeStopDir), and a manifest with what the VM was made with
// (vmFacts), the shape the VMM reports now, and how the stop left the
// guest's disks (guest: its flush, its sync, a thaw owed).
func (d *Driver) writeSandboxSnapshot(ctx context.Context, sandboxID string, handle VMMHandle, client VMMClient, guestCID uint32, guest guestStopRecord, hostMAC string, allowed *[]int) error {
	return d.writeStopDir(ctx, sandboxID, handle.RunDir(), func(tmpDir string, batch *fileBatch) (sandboxSnapshotManifest, []string, error) {
		facts := d.vmFactsOf(sandboxID)
		shape := d.stopShape(ctx, sandboxID, client)
		tmpMem := filepath.Join(tmpDir, sandboxSnapshotMemoryFileName)
		tmpState := filepath.Join(tmpDir, sandboxSnapshotStateFileName)
		sums, err := d.createSnapshotArtifactsIn(ctx, client, handle.RunDir(), tmpMem, tmpState, batch)
		if err != nil {
			return sandboxSnapshotManifest{}, nil, fmt.Errorf("firecracker runtime: stop %s: %w", sandboxID, err)
		}
		memDigest, stateDigest := sums.mem.digest, sums.state.digest
		return sandboxSnapshotManifest{
			Version:          1,
			SandboxID:        sandboxID,
			VsockCID:         guestCID,
			SnapshotChecksum: formatSnapshotChecksum(memDigest, stateDigest),
			CreatedAt:        time.Now().UTC(),
			GuestFlush:       guest.flush,
			GuestSync:        guest.sync.sync,
			GuestSyncReason:  guest.sync.reason,
			ThawOwed:         guest.thawOwed,
			NestedVirt:       facts.NestedVirt,
			VcpuCount:        shape.VcpuCount,
			MemSizeMib:       shape.MemSizeMib,
			SnapshotFormat:   facts.SnapshotFormat,
			DiskLayout:       facts.DiskLayout,
			HostMAC:          hostMAC,
			AllowedPorts:     allowed,
		}, []string{tmpMem, tmpState}, nil
	})
}

// stopShape is the paused VM's vCPUs and memory, as stopNitro reads them. A
// failed read is logged and records no shape: the stop goes on, since the
// restore takes the shape from the snapshot, and only a boot from the kept
// disks would need it.
func (d *Driver) stopShape(ctx context.Context, sandboxID string, client VMMClient) firecracker.MachineConfig {
	mc, err := client.GetMachineConfig(ctx)
	switch {
	case err != nil:
	case mc == nil:
		err = errors.New("the VMM reported no machine config")
	case mc.VcpuCount < 1 || mc.MemSizeMib < 1:
		err = fmt.Errorf("the VMM reported %d vCPUs and %d MiB", mc.VcpuCount, mc.MemSizeMib)
	}
	if err != nil {
		d.log().Warn("firecracker stop: could not read the VM's shape; the manifest records none",
			"sandbox_id", sandboxID, "error", err)
		return firecracker.MachineConfig{}
	}
	return firecracker.MachineConfig{VcpuCount: mc.VcpuCount, MemSizeMib: mc.MemSizeMib}
}

// writeStopDir writes a stopped sandbox's folder and puts it in place of
// the last one. fill writes what only some stops keep (a KVM VM's memory
// and state) into tmpDir and returns the manifest and those files; the
// disks under runDir are copied here for every stop. The folder is built
// beside the live one and swapped in by rename, so a crash leaves either
// the old folder or the new one, never half of either.
//
// With the snapshot I/O cgroup on, the stop's file work is one helper
// start: the disks' copies are queued here to run last (addLast), as in
// process; fill adds the memory's and state's copies and runs it
// (createSnapshotArtifactsIn); and when fill copies nothing (a Nitro
// stop, or a VMM without the jailer, which wrote its snapshot in place) it
// runs here. Off, batch is nil and fill ignores it.
func (d *Driver) writeStopDir(ctx context.Context, sandboxID, runDir string, fill func(tmpDir string, batch *fileBatch) (sandboxSnapshotManifest, []string, error)) error {
	base, err := d.sandboxSnapshotBase()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(base, 0o755); err != nil {
		return fmt.Errorf("firecracker runtime: stop %s: create snapshot base: %w", sandboxID, err)
	}

	finalDir, _, _, _, _, _ := d.sandboxSnapshotPaths(sandboxID)
	tmpDir := finalDir + ".tmp"
	oldDir := finalDir + ".old"
	if err := os.RemoveAll(tmpDir); err != nil {
		return fmt.Errorf("firecracker runtime: stop %s: remove stale tmp snapshot: %w", sandboxID, err)
	}
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return fmt.Errorf("firecracker runtime: stop %s: create tmp snapshot dir: %w", sandboxID, err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	srcRootfs := filepath.Join(runDir, rootfsFileName)
	tmpRootfs := filepath.Join(tmpDir, sandboxSnapshotRootfsFileName)
	srcOverlay := filepath.Join(runDir, overlayFileName)
	tmpOverlay := filepath.Join(tmpDir, sandboxSnapshotOverlayFileName)
	batch := d.newFileBatch()
	hasOverlay := false
	// An overlay that cannot be looked at fails the stop after the rest of
	// its file work, as in copyStopDisks, so an earlier error still wins.
	var overlayErr error
	if batch != nil {
		// The helper runs with the jailer in privilege mode single, or with
		// no jailer; under the jailer runDir is the VM's chroot.
		copyOp := opCopy
		if d.cfg.UseJailer {
			copyOp = opCopyChroot
		}
		batch.addLast("copy rootfs", fileOp{Op: copyOp, Src: srcRootfs, Dst: tmpRootfs})
		if _, err := os.Stat(srcOverlay); err == nil {
			hasOverlay = true
			batch.addLast("copy overlay", fileOp{Op: copyOp, Src: srcOverlay, Dst: tmpOverlay})
		} else if !errors.Is(err, os.ErrNotExist) {
			overlayErr = fmt.Errorf("firecracker runtime: stop %s: stat overlay: %w", sandboxID, err)
		}
	}

	manifest, syncPaths, err := fill(tmpDir, batch)
	if err != nil {
		return err
	}

	if batch != nil {
		if !batch.ran {
			if _, err := d.runFileBatch(batch); err != nil {
				return fmt.Errorf("firecracker runtime: stop %s: %w", sandboxID, err)
			}
		}
		if overlayErr != nil {
			return overlayErr
		}
		manifest.HasOverlay = hasOverlay
	} else if err := d.copyStopDisks(ctx, sandboxID, srcRootfs, tmpRootfs, srcOverlay, tmpOverlay, &manifest); err != nil {
		return err
	}

	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("firecracker runtime: stop %s: marshal manifest: %w", sandboxID, err)
	}
	tmpManifest := filepath.Join(tmpDir, sandboxSnapshotManifestName)
	if err := os.WriteFile(tmpManifest, append(raw, '\n'), 0o600); err != nil {
		return fmt.Errorf("firecracker runtime: stop %s: write manifest: %w", sandboxID, err)
	}
	syncPaths = append(syncPaths, tmpRootfs, tmpManifest)
	if manifest.HasOverlay {
		syncPaths = append(syncPaths, tmpOverlay)
	}
	for _, path := range syncPaths {
		if err := syncFile(path); err != nil {
			return fmt.Errorf("firecracker runtime: stop %s: sync %s: %w", sandboxID, path, err)
		}
	}
	syncDir(tmpDir)

	if err := os.RemoveAll(oldDir); err != nil {
		return fmt.Errorf("firecracker runtime: stop %s: remove old backup snapshot: %w", sandboxID, err)
	}
	if _, err := os.Stat(finalDir); err == nil {
		if err := os.Rename(finalDir, oldDir); err != nil {
			return fmt.Errorf("firecracker runtime: stop %s: rotate previous snapshot: %w", sandboxID, err)
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("firecracker runtime: stop %s: stat previous snapshot: %w", sandboxID, err)
	}
	if err := os.Rename(tmpDir, finalDir); err != nil {
		if _, statErr := os.Stat(oldDir); statErr == nil {
			_ = os.Rename(oldDir, finalDir)
		}
		return fmt.Errorf("firecracker runtime: stop %s: promote snapshot: %w", sandboxID, err)
	}
	cleanupTmp = false
	syncDir(base)
	if err := os.RemoveAll(oldDir); err != nil {
		d.logger.Warn("firecracker stop: remove previous snapshot backup failed",
			"sandbox_id", sandboxID, "error", err)
	}
	return nil
}

// copyStopDisks copies a stop's disks in sandboxd, one by one: the setting
// off, or privilege mode split, where the root helper lets sandboxd read
// each first.
func (d *Driver) copyStopDisks(ctx context.Context, sandboxID, srcRootfs, tmpRootfs, srcOverlay, tmpOverlay string, manifest *sandboxSnapshotManifest) error {
	copyDisk := copyFile
	switch {
	case d.split != nil:
		// The disks are the jailer's user's in the chroot: the helper lets
		// sandboxd read each before it is copied.
		copyDisk = func(src, dst string) error {
			return d.splitCopyOut(ctx, filepath.Dir(src), chrootFile{filepath.Base(src), dst})
		}
	case d.cfg.UseJailer:
		// runDir is the VM's chroot, whose names the jailer's user can
		// change: the same open split mode's copy makes.
		copyDisk = copyChrootFile
	}
	if err := copyDisk(srcRootfs, tmpRootfs); err != nil {
		return fmt.Errorf("firecracker runtime: stop %s: copy rootfs: %w", sandboxID, err)
	}

	if _, err := os.Stat(srcOverlay); err == nil {
		manifest.HasOverlay = true
		if err := copyDisk(srcOverlay, tmpOverlay); err != nil {
			return fmt.Errorf("firecracker runtime: stop %s: copy overlay: %w", sandboxID, err)
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("firecracker runtime: stop %s: stat overlay: %w", sandboxID, err)
	}
	return nil
}

// startFromSandboxSnapshot is startFromStop with no env loader (Start,
// StartWithIdentity): a stop snapshot this binary cannot load is then
// refused rather than booted fresh.
func (d *Driver) startFromSandboxSnapshot(ctx context.Context, sandboxID, toolboxToken string) (*models.SandboxRuntimeState, error) {
	return d.startFromStop(ctx, sandboxID, toolboxToken, nil)
}

// startFromStop is a KVM start of a stopped sandbox: a restore of its stop
// snapshot, or, when this binary cannot load that snapshot, a fresh boot
// from its kept disks, which reads loadEnv (bootFreshFromStop).
func (d *Driver) startFromStop(ctx context.Context, sandboxID, toolboxToken string, loadEnv sbruntime.AdoptEnvLoader) (*models.SandboxRuntimeState, error) {
	if state, err := d.startChecks(ctx, sandboxID); err != nil || state != nil {
		return state, err
	}
	if d.nitro() {
		// Only StartWithIdentityEnv can start a Nitro VM: it boots afresh
		// and needs the env.
		return nil, errNitroStartNeedsEnv
	}
	// A restore must be able to adopt the guest it boots (see below).
	if strings.TrimSpace(toolboxToken) == "" {
		return nil, fmt.Errorf("firecracker runtime: start %s: %w", sandboxID, errGuestTokenMissing)
	}
	return d.restoreSandboxSnapshot(ctx, sandboxID, toolboxToken, loadEnv)
}

// startChecks is what every start checks first: the ID, the wiring, and a
// VM that already runs, whose state it returns (a start is idempotent). A
// nil state and nil error mean: go on and boot it.
func (d *Driver) startChecks(ctx context.Context, sandboxID string) (*models.SandboxRuntimeState, error) {
	if err := validateSandboxID(sandboxID); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start: %w", err)
	}
	if d.pool == nil {
		return nil, fmt.Errorf("firecracker runtime: start: TAP pool not registered (main.go must call SetPool): %w",
			models.ErrRuntimeNotImplemented)
	}
	if d.tapHost == nil {
		return nil, fmt.Errorf("firecracker runtime: start: TAP host manager not registered (main.go must call SetTapHost): %w",
			models.ErrRuntimeNotImplemented)
	}
	if d.vsockDial == nil {
		return nil, fmt.Errorf("firecracker runtime: start: vsock dialer not registered (main.go must call SetVsockDialer): %w",
			models.ErrRuntimeNotImplemented)
	}
	// A VM a Destroy of this sandbox could not stop may still run on the
	// sandbox's TAP slot (vm_hold.go): a start would boot a second VM on it.
	if err := d.heldIDError(sandboxID); err != nil {
		return nil, err
	}
	if _, ended := d.nitroEndedShape(sandboxID); ended {
		// Only StartWithIdentityEnv can finish that stop; any other start
		// would report the ended VM as running.
		return nil, fmt.Errorf("firecracker runtime: start %s: the last stop has not kept its disks yet; stop it again first", sandboxID)
	}
	d.mu.Lock()
	if handle, ok := d.vmms[sandboxID]; ok {
		d.mu.Unlock()
		slot, err := d.pool.Get(ctx, sandboxID)
		if err != nil {
			return nil, fmt.Errorf("firecracker runtime: start %s: tap lookup: %w", sandboxID, err)
		}
		if slot == nil {
			return nil, fmt.Errorf("firecracker runtime: start %s: running VMM has no tap slot", sandboxID)
		}
		return &models.SandboxRuntimeState{
			SandboxID:   sandboxID,
			ContainerID: handle.APISocket(),
			ContainerIP: slot.GuestIP,
			Status:      models.SandboxStatusStarted,
		}, nil
	}
	d.mu.Unlock()
	return nil, nil
}

// verifyFirst is a start's error for a missing disk. In process the verify
// runs before the disks are looked at, so its error wins. With the snapshot
// I/O cgroup on it runs later, with the copies (restoreFiles), so on this
// error path it runs here first, alone: the error is the same either way.
func (d *Driver) verifyFirst(sandboxID, dir string, verify bool, checksum, memPath, statePath string, missing error) error {
	if verify && d.snapIO != nil {
		if err := d.restoreFiles(sandboxID, dir, true, checksum, memPath, statePath, "", "", "", ""); err != nil {
			return err
		}
	}
	return missing
}

// restoreSandboxSnapshot is a KVM start: the VM's memory and state come
// back from the snapshot Stop wrote, on the sandbox's TAP slot. A snapshot
// this binary cannot load boots fresh from the kept disks instead
// (bootFreshFromStop); loadEnv is read only then.
func (d *Driver) restoreSandboxSnapshot(ctx context.Context, sandboxID, toolboxToken string, loadEnv sbruntime.AdoptEnvLoader) (*models.SandboxRuntimeState, error) {
	manifest, err := d.readSandboxSnapshotManifest(sandboxID)
	if err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: %w", sandboxID, err)
	}
	if manifest.Cold {
		return nil, fmt.Errorf("firecracker runtime: start %s: it was stopped by a Nitro node, which keeps no memory to restore", sandboxID)
	}
	dir, memPath, statePath, snapshotRootfs, snapshotOverlay, _ := d.sandboxSnapshotPaths(sandboxID)
	// Can the binary that runs now load this snapshot (snapshot_format.go)?
	// Asked before anything is spawned or read in full, so a refusal
	// leaves the stopped folder as it was.
	check, err := d.checkStopSnapshot(ctx, sandboxID, manifest, statePath)
	if err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: %w", sandboxID, err)
	}
	if !check.loadable {
		return d.bootFreshFromStop(ctx, sandboxID, toolboxToken, loadEnv, manifest, check)
	}
	verify := d.cfg.SnapshotVerifyOnLoad && manifest.SnapshotChecksum != ""
	// With the snapshot I/O cgroup on, the verify runs with the disk
	// copies below, in one helper start (restoreFiles).
	if verify && d.snapIO == nil {
		if err := verifySnapshotChecksum(memPath, statePath, manifest.SnapshotChecksum); err != nil {
			return nil, fmt.Errorf("firecracker runtime: start %s: snapshot integrity: %w", sandboxID, err)
		}
	}
	if _, err := os.Stat(snapshotRootfs); err != nil {
		return nil, d.verifyFirst(sandboxID, dir, verify, manifest.SnapshotChecksum, memPath, statePath,
			fmt.Errorf("firecracker runtime: start %s: snapshot rootfs missing: %w", sandboxID, err))
	}
	if manifest.HasOverlay {
		if _, err := os.Stat(snapshotOverlay); err != nil {
			return nil, d.verifyFirst(sandboxID, dir, verify, manifest.SnapshotChecksum, memPath, statePath,
				fmt.Errorf("firecracker runtime: start %s: snapshot overlay missing: %w", sandboxID, err))
		}
	}

	slot, err := d.pool.Get(ctx, sandboxID)
	if err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: tap lookup: %w", sandboxID, err)
	}
	if slot == nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: tap slot missing; cannot restore stable network identity", sandboxID)
	}

	handle, err := d.spawn(d.cfg, sandboxID)
	if err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: spawn handle: %w", sandboxID, err)
	}
	committed := false
	defer func() {
		if committed {
			return
		}
		_ = handle.Shutdown(context.Background(), 3*time.Second)
		if err := handle.Cleanup(); err != nil {
			d.logger.Warn("firecracker start: vmm cleanup after error failed",
				"sandbox_id", sandboxID, "error", err)
		}
	}()

	if err := os.MkdirAll(handle.RunDir(), 0o755); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: create runDir %s: %w", sandboxID, handle.RunDir(), err)
	}

	rootfsPath := filepath.Join(stageDirOf(handle), rootfsFileName)
	var overlayPath string
	if d.snapIO != nil {
		if manifest.HasOverlay {
			overlayPath = filepath.Join(stageDirOf(handle), overlayFileName)
		}
		if err := d.restoreFiles(sandboxID, dir, verify, manifest.SnapshotChecksum, memPath, statePath,
			snapshotRootfs, rootfsPath, snapshotOverlay, overlayPath); err != nil {
			return nil, err
		}
	} else {
		if err := copyFile(snapshotRootfs, rootfsPath); err != nil {
			return nil, fmt.Errorf("firecracker runtime: start %s: stage rootfs from %s: %w", sandboxID, dir, err)
		}
		if manifest.HasOverlay {
			overlayPath = filepath.Join(stageDirOf(handle), overlayFileName)
			if err := copyFile(snapshotOverlay, overlayPath); err != nil {
				return nil, fmt.Errorf("firecracker runtime: start %s: stage overlay from %s: %w", sandboxID, dir, err)
			}
		}
	}

	hostSlot := *slot
	if manifest.VsockCID >= 3 {
		hostSlot.GuestMAC = macFromCID(manifest.VsockCID)
	}
	// The TAP is made again with the MAC it had at the stop: the restored
	// guest's ARP cache names it as its gateway's, and the host never ARPs
	// for the guest (its MAC is pinned), so a new MAC went unlearned for 15
	// to 45 s and more; every host-to-guest connection waited that out (M2
	// (a), run m2a-pod-1201b: half the first execs failed at 30 s, the rest
	// took 15 s). A host whose udev gives each TAP name the same MAC never
	// saw it; a pod's network namespace has no udev. One that cannot be
	// used leaves the MAC to the kernel, as before.
	if manifest.HostMAC != "" {
		if mac, ok := taphost.ValidHostMAC(manifest.HostMAC); ok {
			hostSlot.HostMAC = mac
		} else if d.logger != nil {
			d.logger.Warn("firecracker start: the stop's TAP MAC is not one a TAP takes; leaving the MAC to the kernel",
				"sandbox_id", sandboxID, "host_mac", manifest.HostMAC)
		}
	}
	if err := d.tapHost.Ensure(ctx, hostSlot); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: tap host ensure %s: %w", sandboxID, slot.TapName, err)
	}
	tapCommitted := false
	defer func() {
		if tapCommitted {
			return
		}
		if err := d.tapHost.Remove(context.Background(), slot.TapName); err != nil {
			d.logger.Warn("firecracker start: tap remove after error failed",
				"sandbox_id", sandboxID, "tap", slot.TapName, "error", err)
		}
	}()

	formatProbe := d.latchedProbe()
	if err := handle.Start(ctx); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: vmm start: %w", sandboxID, err)
	}
	if err := handle.WaitSocket(ctx, 5*time.Second); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: wait api socket: %w (stderr: %s)",
			sandboxID, err, handle.StderrTail())
	}
	// The format the restored VM's next stop writes: the binary's that
	// runs it, checked once its socket is up, as Create does
	// (startedSnapshotFormat).
	spawnFormat := d.startedSnapshotFormat(formatProbe)
	client := d.newClient(handle.APISocket())
	if err := d.configureSandboxSnapshotRestore(ctx, client, manifest, memPath, statePath, rootfsPath, slot, overlayPath); err != nil {
		return nil, err
	}
	// Split mode: the helper gives the vsock socket, bound at the load,
	// to sandboxd's group.
	if err := shareSockets(ctx, handle); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: share the VM's sockets: %w", sandboxID, err)
	}
	// The restored agent holds the list its memory was saved with, on this
	// slot's address (a moved VM's too: it takes the new address and keeps
	// its memory). Recorded before the VM resumes, so a push that lands once
	// it runs is never overwritten by the saved list. Not recorded:
	// unknown, and the next push is sent. A start that fails from here
	// leaves the address unknown.
	if manifest.AllowedPorts != nil {
		d.allowed.Set(slot.GuestIP, toolboxToken, *manifest.AllowedPorts)
	} else {
		d.allowed.Forget(slot.GuestIP)
	}
	defer func() {
		if !committed {
			d.allowed.Forget(slot.GuestIP)
		}
	}()
	if err := client.PatchVM(ctx, firecracker.VM{State: firecracker.VMStateResumed}); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: patch VM Resumed: %w", sandboxID, err)
	}
	vsockPath := filepath.Join(handle.RunDir(), hostVsockUDSName)
	if err := d.vsockHandshake(ctx, vsockPath, manifest.VsockCID); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: vsock handshake: %w", sandboxID, err)
	}
	d.logger.Info("firecracker start: vsock handshake complete",
		"sandbox_id", sandboxID,
		"vsock_cid", manifest.VsockCID,
		"guest_ip", slot.GuestIP,
		"tap", slot.TapName)
	postCtx, cancel := context.WithTimeout(ctx, d.cfg.PostResumeTimeout)
	if err := d.sendVsockOp(postCtx, vsockPath, manifest.VsockCID, "post_resume", postResumeData(slot)); err != nil {
		d.logger.Warn("firecracker start: post_resume send failed (continuing)",
			"sandbox_id", sandboxID, "error", err)
	} else {
		d.logger.Info("firecracker start: post_resume acked",
			"sandbox_id", sandboxID,
			"vsock_cid", manifest.VsockCID,
			"guest_ip", slot.GuestIP,
			"gateway_ip", slot.HostIP,
			"tap", slot.TapName)
	}
	cancel()
	// Stop froze the root filesystem before saving the memory, so the VM
	// comes back frozen. The agent thaws itself on post_resume; this covers
	// a post_resume that did not land. After a freeze the stop gave up on
	// (thaw_owed), the flush it cut may still be running: thawOwedAtStart.
	switch {
	case manifest.GuestFlush == guestFlushDone:
		d.thawGuest(sandboxID, vsockPath, manifest.VsockCID)
	case manifest.ThawOwed:
		d.thawOwedAtStart(ctx, sandboxID, vsockPath, manifest.VsockCID)
	}
	// The restored agent's identity. It normally holds this token already
	// (it was adopted at create, and Stop snapshotted its memory) and the op
	// converges. One that holds none gets it now; one that cannot take it is
	// an agent from before identity delivery that serves without a token, so
	// it is shut down again with the snapshot left on disk.
	if err := d.adoptGuest(ctx, vsockPath, manifest.VsockCID, sandboxID, toolboxToken, adoptRemedyStart); err != nil {
		return nil, fmt.Errorf("firecracker runtime: start %s: %w", sandboxID, err)
	}
	d.probeToolboxTCP(ctx, "start", sandboxID, slot, true)

	// The restored VM keeps the CPU and disks it was saved with, and runs
	// under this binary, whose format its next stop writes. The layout is
	// the stop's, or the one written down for it (diskLayout), so its next
	// stop records it even once its template has been saved again.
	d.register(sandboxID, client, handle, manifest.VsockCID, true, vmFacts{
		NestedVirt:     manifest.NestedVirt,
		SnapshotFormat: spawnFormat,
		DiskLayout:     manifest.diskLayout(),
	})
	d.noteKeptNestedVirt(sandboxID, manifest.NestedVirt)

	tapCommitted = true
	committed = true
	return &models.SandboxRuntimeState{
		SandboxID:   sandboxID,
		ContainerID: handle.APISocket(),
		ContainerIP: slot.GuestIP,
		Status:      models.SandboxStatusStarted,
	}, nil
}

func (d *Driver) configureSandboxSnapshotRestore(ctx context.Context, client VMMClient, manifest *sandboxSnapshotManifest, memPath, statePath, rootfsPath string, slot *TapSlot, overlayPath string) error {
	runDir := filepath.Dir(rootfsPath)
	if d.split != nil {
		// Both read-only files in one helper call.
		if err := d.splitShare(ctx, runDir, sharedFile{sandboxSnapshotMemoryFileName, memPath},
			sharedFile{sandboxSnapshotStateFileName, statePath}); err != nil {
			return fmt.Errorf("firecracker runtime: stage snapshot load artifacts: %w", err)
		}
	}
	snapshotMemoryPath, snapshotStatePath, err := d.stageSnapshotLoadPaths(runDir, memPath, statePath)
	if err != nil {
		return fmt.Errorf("firecracker runtime: stage snapshot load artifacts: %w", err)
	}
	// LoadSnapshot reopens every drive the snapshot names, read-write, as the
	// jailer's uid. startFromSandboxSnapshot copied the rootfs in as root, so
	// it is chowned here, before the load, like the overlay (#248). Chowned
	// after the load, every Start under the jailer failed with
	// "Permission denied (os error 13) rootfs.ext4".
	rootfsAPIPath, err := d.chrootFilePath(runDir, rootfsPath, rootfsFileName)
	if err != nil {
		return fmt.Errorf("firecracker runtime: stage snapshot rootfs: %w", err)
	}
	var overlayAPIPath string
	if manifest.HasOverlay {
		overlayAPIPath, err = d.chrootFilePath(runDir, overlayPath, overlayFileName)
		if err != nil {
			return fmt.Errorf("firecracker runtime: stage snapshot overlay: %w", err)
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
			HostDevName: slot.TapName,
		}},
	}); err != nil {
		return fmt.Errorf("firecracker runtime: LoadSnapshot: %w", err)
	}
	if err := client.PatchDrive(ctx, rootDriveID, firecracker.DrivePatch{
		DriveID:    rootDriveID,
		PathOnHost: rootfsAPIPath,
	}); err != nil {
		return fmt.Errorf("firecracker runtime: PatchDrive rootfs: %w", err)
	}
	if manifest.HasOverlay {
		if err := client.PatchDrive(ctx, overlayDriveID, firecracker.DrivePatch{
			DriveID:    overlayDriveID,
			PathOnHost: overlayAPIPath,
		}); err != nil {
			return fmt.Errorf("firecracker runtime: PatchDrive overlay: %w", err)
		}
	}
	return nil
}

// copyFileDst is the destination open used by copyFile. Production opens a
// real file; tests swap it to inject Sync/Close/Write failures that real
// filesystems almost never surface. WriteAt and Truncate let copySparse
// write only the blocks that hold data and leave the rest as holes.
type copyFileDest interface {
	io.WriterAt
	Truncate(size int64) error
	Sync() error
	Close() error
}

var copyFileOpenDst = func(path string, perm os.FileMode) (copyFileDest, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
}

// copyFile copies src to dst and keeps dst sparse (see copySparse). Every
// caller copies a VM file that is mostly zeros: a 10 GiB rootfs or overlay
// holding a few hundred MiB, or a memory snapshot of mostly untouched RAM.
func copyFile(src, dst string) error {
	return copyFileSum(src, dst, nil)
}

// copyFileSum is copyFile that also gives sum, when it is not nil, the
// bytes of the copy (copySparseSum).
func copyFileSum(src, dst string, sum io.Writer) error {
	return copyFrom(openCopySource, src, dst, sum)
}

// copyChrootFile is copyFile for a file in a VM's jailer chroot, in
// privilege mode single: the source is opened without following a link
// (openNoFollow).
func copyChrootFile(src, dst string) error {
	return copyFrom(openNoFollow, src, dst, nil)
}

// openCopySource is copyFile's open of its source, which may be a link.
func openCopySource(src string) (*os.File, os.FileInfo, error) {
	info, err := os.Stat(src)
	if err != nil {
		return nil, nil, fmt.Errorf("stat %s: %w", src, err)
	}
	if info.IsDir() {
		return nil, nil, fmt.Errorf("source %s is a directory", src)
	}
	in, err := os.Open(src)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", src, err)
	}
	return in, info, nil
}

// openNoFollow opens path to read it without following a link in its last
// element and without waiting on a FIFO, and returns it with its info when
// it is a regular file. A VM's chroot belongs to the jailer's user, who
// can put a link in place of any name in it: split mode's copy opens the
// chroot's files the same way (copyFromChroot).
func openNoFollow(path string) (*os.File, os.FileInfo, error) {
	return openNoFollowFlag(path, os.O_RDONLY)
}

// openNoFollowFlag is openNoFollow opening with flag (os.O_RDONLY or
// os.O_RDWR).
func openNoFollowFlag(path string, flag int) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, flag|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", path, err)
	}
	info, err := statFile(f)
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%s: not a regular file", path)
	}
	return f, info, nil
}

// copyFrom is copyFileSum with the source opened by open.
func copyFrom(open func(string) (*os.File, os.FileInfo, error), src, dst string, sum io.Writer) error {
	in, info, err := open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return copyOpened(in, info, src, dst, sum)
}

// copyOpened is copyFrom from in, src as its opener gave it with info.
func copyOpened(in *os.File, info os.FileInfo, src, dst string, sum io.Writer) error {
	out, err := copyFileOpenDst(dst, info.Mode().Perm())
	if err != nil {
		return fmt.Errorf("create %s: %w", dst, err)
	}
	if err := copySparseSum(out, readerOf(in), dataRanges(in, info.Size()), info.Size(), sum); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return fmt.Errorf("copy %s to %s: %w", src, dst, err)
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return fmt.Errorf("sync %s: %w", dst, err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("close %s: %w", dst, err)
	}
	return nil
}

func syncFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func syncDir(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	_ = f.Sync()
	_ = f.Close()
}
