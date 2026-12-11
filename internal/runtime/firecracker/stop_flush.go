package firecracker

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// StopUnflushed reports whether sandboxID's kept stop is a KVM stop whose
// guest's writes may not all be on its kept disks: neither its freeze
// (guest_flush=done) nor its sync (guest_sync=done) went through. Such a
// stop restores fine from its memory, which holds those writes, but a
// Firecracker that cannot load the memory boots the sandbox fresh from the
// disks (plans/firecracker-v1.18-kvm.md D2), and they would be lost. The
// upgrade pre-step starts and stops each such sandbox once, before the
// Firecracker swap, so the new stop syncs them (§4.3, D5).
//
// stoppedAt is when the stop was made (the manifest's created_at): the
// service tells one stop from the next by it. No stop folder is not an
// unflushed stop. A Nitro stop keeps only the disks and boots from them by
// design (stopNitro), so it is never one either.
//
// It only reads. It takes no lock: the service asks again under the
// sandbox's lifecycle lock before it acts, and a stop that swaps its
// folder meanwhile (writeStopDir) is never disturbed, as the .old rename
// in readSandboxSnapshotManifest could.
func (d *Driver) StopUnflushed(sandboxID string) (unflushed bool, stoppedAt time.Time, err error) {
	if d.nitro() {
		return false, time.Time{}, nil
	}
	if err := validateSandboxID(sandboxID); err != nil {
		return false, time.Time{}, err
	}
	m, err := d.peekSandboxSnapshotManifest(sandboxID)
	if errors.Is(err, os.ErrNotExist) {
		return false, time.Time{}, nil
	}
	if err != nil {
		return false, time.Time{}, err
	}
	return stopIsUnflushed(m), m.CreatedAt, nil
}

// stopIsUnflushed is the rule: a KVM stop with neither a freeze nor a sync
// done. That is every stop from before guest_flush existed (empty), every
// overlay-root or old-agent stop from before Release A (no guest_sync),
// a freeze that failed, and a sync that failed or was skipped. It is the one
// rule for both readers: the upgrade pre-step (StopUnflushed) and a fresh
// boot's D13 warning, metric and audit hook (bootFreshFromStop,
// kept_boot.go). A stop one of them counts as flushed, the other must too.
func stopIsUnflushed(m *sandboxSnapshotManifest) bool {
	return !m.Cold && m.GuestFlush != guestFlushDone && m.GuestSync != guestSyncDone
}

// peekSandboxSnapshotManifest reads the stop's manifest without changing
// anything on disk. A crash between writeStopDir's two renames leaves the
// last stop in <dir>.old with no <dir>; that one is read there.
func (d *Driver) peekSandboxSnapshotManifest(sandboxID string) (*sandboxSnapshotManifest, error) {
	dir, _, _, _, _, manifestPath := d.sandboxSnapshotPaths(sandboxID)
	raw, err := os.ReadFile(manifestPath)
	if errors.Is(err, os.ErrNotExist) {
		if _, statErr := os.Stat(dir); errors.Is(statErr, os.ErrNotExist) {
			raw, err = os.ReadFile(filepath.Join(dir+".old", sandboxSnapshotManifestName))
		}
	}
	if err != nil {
		return nil, fmt.Errorf("read sandbox snapshot manifest: %w", err)
	}
	var m sandboxSnapshotManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("decode sandbox snapshot manifest: %w", err)
	}
	if m.Version != 1 {
		return nil, fmt.Errorf("sandbox snapshot manifest version=%d is unsupported", m.Version)
	}
	if m.SandboxID != sandboxID {
		return nil, fmt.Errorf("sandbox snapshot manifest belongs to %q, want %q", m.SandboxID, sandboxID)
	}
	return &m, nil
}
