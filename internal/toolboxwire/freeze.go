package toolboxwire

// The agent's answers to the freeze_fs vsock op when it does not freeze
// (cmd/toolboxd OnFreezeFS), which the Firecracker driver reads
// (internal/runtime/firecracker freezeForStop). The host matches the
// phrases, not the whole text, so both sides take them from here.

const (
	// RootOverlayRefusal is in the answer of every agent that refuses to
	// freeze a writable overlay root. Agents already in the field send
	// RootOverlayFreezeError, so this phrase must never change.
	RootOverlayRefusal = "the root is a writable overlay"
	// RootOverlayFreezeError is the whole refusal.
	RootOverlayFreezeError = "freeze_fs: " + RootOverlayRefusal + "; its changes are on the overlay disk"
	// RootOverlaySynced is added to the refusal by an agent that synced its
	// disks before it refused, so the host does not sync them again.
	RootOverlaySynced = "the guest synced its disks"
	// RootOverlaySyncedError is the refusal of an agent that synced first.
	// An older host reads it as the plain refusal.
	RootOverlaySyncedError = RootOverlayFreezeError + "; " + RootOverlaySynced
)
