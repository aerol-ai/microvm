package firecracker

import (
	"fmt"

	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Disk-only moves of a confidential Nitro sandbox (plans/security-gaps-m1-
// m4.md §5.2 point 3, eng review D19). A Nitro VM has no memory to save, so
// a move carries what its stop kept (stopNitro): the manifest, whose
// measure holds the disk key KMS wrapped at the first boot, and the disk,
// which the guest encrypted. Both are ciphertext to every host: no host
// ever held the disk key in the clear, and the move sends no memory. The
// target starts the sandbox like any stopped one (startNitro): the guest
// attests again, a server checks the document against its own record of
// the sandbox before it releases the token, and the guest asks KMS itself
// to unwrap the key. So the move needs nothing the start does not already
// check. A direct-mode Nitro sandbox still does not move: D19 covers the
// confidential one only.

// moveManifestRefusal is why the snapshot folder described by m cannot
// move from or to this node, or nil. On a Nitro node only a confidential
// sandbox's stopped disk moves, and only where its start would work: the
// checks a start makes before it spends anything (confidentialStartMeasure:
// a wrapped key, this node's KMS key and issuer, the agent and the EIF
// here, a releaser). The target makes them as soon as the manifest arrives,
// before the disk comes over; the source makes them before it sends a
// byte. A KVM node takes no Nitro disk: it has no measured guest to boot it.
//
// A KVM memory snapshot moves only with its format (plans/firecracker-
// v1.18-kvm.md §4.5): the export fills in a stop's from before Release A
// (fillSnapshotFormat), so one still without a format is one the source's
// binary could not read, and no target can be shown to load it. The import
// also checks that its own binary loads the format (movedFormatRefusal).
func (d *Driver) moveManifestRefusal(sandboxID string, m *sandboxSnapshotManifest) error {
	switch {
	case !d.nitro() && m.Cold:
		return fmt.Errorf("a Nitro sandbox's disk boots only on a Nitro node: %w", models.ErrRuntimeNotImplemented)
	case !d.nitro() && m.SnapshotFormat == firecracker.SnapshotFormatUnknown:
		return fmt.Errorf("the snapshot's format is unknown, so no node can be shown to load it: %w", errSnapshotFormatMismatch)
	case !d.nitro():
		return nil
	case !d.confidential():
		return errNitroUnsupported("move with its memory")
	case !m.Cold || m.VcpuCount < 1 || m.MemSizeMib < 1:
		return fmt.Errorf("a Nitro node takes only a stopped Nitro sandbox's disk and its VM shape: %w", models.ErrRuntimeNotImplemented)
	}
	if _, err := d.confidentialStartMeasure(sandboxID, m); err != nil {
		return fmt.Errorf("this node could not start it: %w", err)
	}
	return nil
}
