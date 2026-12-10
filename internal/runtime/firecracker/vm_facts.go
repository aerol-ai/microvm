package firecracker

import "github.com/aerol-ai/microvm/pkg/firecracker"

// vmFacts is what a running VM was made with. It is fixed for the VM's
// life: its record keeps it for the next sandboxd (vmmRecord), and its stop
// snapshot's manifest keeps it for the next start. A start that restores
// the snapshot takes the nested-virtualization record and the disk layout
// back from the manifest; the snapshot format is the binary's that runs
// the restored VM.
type vmFacts struct {
	// NestedVirt is the CPU the guest booted with (nested_virt.go).
	NestedVirt firecracker.NestedVirt
	// SnapshotFormat is the format the VM's Firecracker writes
	// (snapshot_format.go), so the format its stop snapshot will be in.
	// Unknown when no probe had worked, the binary had changed since the
	// probe when the VM was spawned, or for a Nitro VM, which keeps no
	// memory.
	SnapshotFormat firecracker.SnapshotFormat
	// DiskLayout is how the VM's disks were attached. nil: unknown (a VM
	// recorded before the layout was, or a Nitro VM).
	DiskLayout *DiskLayout
}

// DiskLayout is how a VM's disks were attached when its sandbox was made.
// A boot from a stopped VM's kept disks has to attach them the same way:
// a template's sandbox keeps the user's changes on its overlay disk, and
// booted without a writable root on it they would seem gone
// (plans/firecracker-v1.18-kvm.md §4.2, "Disk layout").
//
// The manifest and the VM record embed it as a pointer, so its two fields
// sit at the top of their JSON, as root_read_only and root_overlay, and a
// file with neither reads as nil: unknown, not "a root of its own". It is
// exported only because encoding/json cannot fill an embedded pointer to
// an unexported type.
type DiskLayout struct {
	// RootReadOnly: the root disk is attached read-only, as the template's
	// snapshot VM had it (a snapshot clone or warm VM of a template saved
	// with the overlay drive, a template boot). False for a root disk of
	// the sandbox's own (an image cold boot, a template without a
	// snapshot), and for a clone of a template saved before the overlay
	// drive (SnapshotTemplate saved its root read-write then).
	RootReadOnly bool `json:"root_read_only"`
	// RootOverlay: the guest's root is writable on its overlay disk
	// (root_overlay.go, rootOverlayBootArg).
	RootOverlay bool `json:"root_overlay"`
}

// layout is the disk layout of a boot laid out by b: the zero templateBoot
// is a root disk of the sandbox's own.
func (b templateBoot) layout() *DiskLayout {
	return &DiskLayout{RootReadOnly: b.sharedRoot, RootOverlay: b.rootOverlay}
}

// loadedLayout is the disk layout of a VM loaded from snap: the snapshot
// VM's (SnapshotTemplate). A snapshot taken with the overlay drive saved
// the root read-only; one from before it (HasOverlay false) saved it
// read-write.
func loadedLayout(snap *TemplateResolution) *DiskLayout {
	return &DiskLayout{RootReadOnly: snap.HasOverlay, RootOverlay: snap.SnapshotOverlayPath != ""}
}

// snapshotFormatSlot is a warm slot's handle that knows the format its VM
// writes, read when WarmSpawn spawned it (warmHandle).
type snapshotFormatSlot interface {
	snapshotFormat() firecracker.SnapshotFormat
}

// slotSnapshotFormat is the format a warm slot's VM writes, so the claim,
// on the create path, records it with no stat and no exec. A handle that
// does not say records unknown.
func slotSnapshotFormat(h any) firecracker.SnapshotFormat {
	if s, ok := h.(snapshotFormatSlot); ok {
		return s.snapshotFormat()
	}
	return firecracker.SnapshotFormatUnknown
}

// vmFactsOf is a running VM's facts; the zero value for one the driver does
// not know.
func (d *Driver) vmFactsOf(sandboxID string) vmFacts {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.facts[sandboxID]
}
