package firecracker

// Snapshot moves and the snapshot format (plans/firecracker-v1.18-kvm.md
// §4.5). A KVM sandbox's memory snapshot loads only under a Firecracker
// whose format loads the snapshot's (firecracker.SnapshotFormat.CanLoad),
// so a move goes only to a node that can load it:
//
//   - the node's format rides its capacity heartbeat (SnapshotFormat), and
//     the leader picks only a target whose format loads the source's;
//   - before the release stops anything, the source compares the sandbox's
//     own format (SandboxSnapshotFormat) with the target's: an old VM, or
//     an old stop, may be older than its node;
//   - the export fills in the format of a stop from before Release A
//     (fillSnapshotFormat), and the import refuses a format this node's
//     binary cannot load, or none, before the memory file arrives
//     (moveManifestRefusal, movedFormatRefusal).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/aerol-ai/microvm/pkg/firecracker"
)

// SnapshotFormat is the snapshot format this node's Firecracker writes, as
// the probe latched it, for the capacity heartbeat. Unknown on a Nitro
// node, which keeps no memory snapshot, and before a probe has worked. It
// reads the latch only, with no stat and no exec: the lease's refresh calls
// it on every placement. So it can be stale when the binary changed since
// the probe; the import checks the binary as it is then
// (movedFormatRefusal).
func (d *Driver) SnapshotFormat() firecracker.SnapshotFormat {
	if d.nitro() {
		return firecracker.SnapshotFormatUnknown
	}
	if p := d.latchedProbe(); p != nil {
		return p.format
	}
	return firecracker.SnapshotFormatUnknown
}

// SandboxSnapshotFormat is the format of sandboxID's memory snapshot, and
// whether its VM runs. A running VM's is its own (its facts: the format of
// the Firecracker that runs it, so of its next stop), which can be older
// than the node's. A stopped one's is its manifest's. A stop from before
// Release A recorded none: its state file is described once
// (fillSnapshotFormat). Unknown for a running VM recorded without a format
// (made before Release A, or while the binary's format was unknown), for a
// stop whose state file this binary cannot read, and for one with no
// checksum to check the file against.
func (d *Driver) SandboxSnapshotFormat(ctx context.Context, sandboxID string) (firecracker.SnapshotFormat, bool, error) {
	if err := validateSandboxID(sandboxID); err != nil {
		return firecracker.SnapshotFormatUnknown, false, fmt.Errorf("firecracker runtime: snapshot format: %w", err)
	}
	d.mu.Lock()
	_, running := d.vmms[sandboxID]
	facts := d.facts[sandboxID]
	d.mu.Unlock()
	if running {
		return facts.SnapshotFormat, true, nil
	}
	m, err := d.readSandboxSnapshotManifest(sandboxID)
	if err != nil {
		return firecracker.SnapshotFormatUnknown, false, fmt.Errorf("firecracker runtime: snapshot format of %s: %w", sandboxID, err)
	}
	if d.describeRefusedBefore(sandboxID, m) {
		return firecracker.SnapshotFormatUnknown, false, nil
	}
	var refused *describeRefusedError
	if err := d.fillSnapshotFormat(ctx, sandboxID, m); err != nil {
		if !errors.As(err, &refused) {
			return firecracker.SnapshotFormatUnknown, false, fmt.Errorf("firecracker runtime: snapshot format of %s: %w", sandboxID, err)
		}
		d.rememberDescribeRefused(sandboxID, m)
	}
	return m.SnapshotFormat, false, nil
}

// refusedDescribe is a stop the binary could not describe: the manifest's
// checksum of its state file, and the probe of the binary that refused it.
type refusedDescribe struct {
	checksum string
	probe    *firecrackerProbe
}

// describeRefusedBefore reports whether this binary already refused m, the
// manifest of sandboxID's stop: the same state file (its checksum) and the
// same binary file (the probe it latched, still current). A drain asks for
// such a sandbox's format on each pass until it is booted again in the
// node's format (D10); the answer cannot change while neither does. One
// stat of the binary, no exec. An entry for another stop or another binary
// is dropped, and the caller describes again.
func (d *Driver) describeRefusedBefore(sandboxID string, m *sandboxSnapshotManifest) bool {
	v, ok := d.refusedDescribes.Load(sandboxID)
	if !ok {
		return false
	}
	r := v.(refusedDescribe)
	if p := d.currentProbe(); p != nil && p == r.probe && r.checksum == m.SnapshotChecksum && m.SnapshotFormat == firecracker.SnapshotFormatUnknown {
		return true
	}
	d.refusedDescribes.CompareAndDelete(sandboxID, v)
	return false
}

// rememberDescribeRefused keeps that the binary refused m, sandboxID's
// stop, while the binary that refused it is the latched one. Without a
// current probe there is nothing to tell a later binary apart by, so
// nothing is kept. m has a checksum: a stop with none is never described
// (fillSnapshotFormat), so never refused.
func (d *Driver) rememberDescribeRefused(sandboxID string, m *sandboxSnapshotManifest) {
	if p := d.currentProbe(); p != nil {
		d.refusedDescribes.Store(sandboxID, refusedDescribe{checksum: m.SnapshotChecksum, probe: p})
	}
}

// fillSnapshotFormat gives m, a KVM stop's manifest with no format, the
// format its state file is in, once: the binary describes the file
// (describeSnapshotFormat, only on bytes whose checksum the manifest
// holds), and the manifest on disk keeps the answer, so neither a later
// move nor Start asks again. Such a manifest is a stop from before Release
// A, or of a VM made while the binary's format was unknown. Nothing to do
// for a manifest with a format, a Nitro stop, or one with no checksum to
// check the file against (it stays without a format).
//
// A binary that cannot read the file returns its *describeRefusedError,
// and m stays without a format. Any other error (a timeout, a file that is
// not the stop's) changes nothing, and a retry describes again.
func (d *Driver) fillSnapshotFormat(ctx context.Context, sandboxID string, m *sandboxSnapshotManifest) error {
	if m.Cold || m.SnapshotFormat != firecracker.SnapshotFormatUnknown {
		return nil
	}
	want, ok := recordedStateDigest(m.SnapshotChecksum)
	if !ok {
		return nil
	}
	_, _, statePath, _, _, manifestPath := d.sandboxSnapshotPaths(sandboxID)
	format, err := d.describeSnapshotFormat(ctx, statePath, want)
	if err != nil {
		return err
	}
	if err := setManifestSnapshotFormat(manifestPath, format); err != nil {
		return fmt.Errorf("keep the described snapshot format: %w", err)
	}
	m.SnapshotFormat = format
	d.log().Info("firecracker: described a stop snapshot that had no recorded format; the manifest keeps it",
		"sandbox_id", sandboxID, "snapshot_format", format)
	return nil
}

// setManifestSnapshotFormat writes format into the manifest at path as its
// snapshot_format (editManifest).
func setManifestSnapshotFormat(path string, format firecracker.SnapshotFormat) error {
	return editManifest(path, func(fields map[string]json.RawMessage) error {
		value, err := json.Marshal(format)
		if err != nil {
			return err
		}
		fields["snapshot_format"] = value
		return nil
	})
}

// manifestRewrites serializes editManifest's read, edit and rename: two
// rewrites of one manifest at once (a move's format fill and the
// fresh-boot back-fill) would each keep only their own key.
var manifestRewrites sync.Mutex

// editManifest changes the manifest at path in place: edit changes its
// keys, and only those change. The rest is kept as raw JSON, so a field
// this build does not know survives. The new file is synced and renamed
// over the old one, so a crash leaves one or the other whole. An error
// from edit leaves the file as it was.
func editManifest(path string, edit func(fields map[string]json.RawMessage) error) error {
	manifestRewrites.Lock()
	defer manifestRewrites.Unlock()
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return fmt.Errorf("decode the manifest: %w", err)
	}
	if err := edit(fields); err != nil {
		return err
	}
	out, err := json.MarshalIndent(fields, "", "  ")
	if err != nil {
		return err
	}
	// A temp file of its own (not a fixed name), so two exports that fill
	// the same manifest at once never write into one file.
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".manifest-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(append(out, '\n'))
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = renameManifest(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	syncDir(dir)
	return nil
}

// renameManifest is os.Rename in production; tests swap it to fail the
// last step of a manifest rewrite, after the new file is written.
var renameManifest = os.Rename

// movedFormatRefusal is why this node cannot load a moved KVM snapshot in
// m's format, or nil. The binary that runs now must load it: the latched
// answer while its file is the one probed, else a probe now
// (firecrackerProbeNow). The leader picked this node by the format its
// heartbeat named, which is stale when the binary changed since; this
// check is the one that holds. It runs as soon as the manifest arrives,
// before the memory file. A Nitro node takes disks only (nitro_move.go).
func (d *Driver) movedFormatRefusal(ctx context.Context, m *sandboxSnapshotManifest) error {
	if d.nitro() || m.Cold {
		return nil
	}
	p, err := d.firecrackerProbeNow(ctx)
	if err != nil {
		return fmt.Errorf("this node's Firecracker snapshot format is unknown (%v): %w", err, errSnapshotFormatMismatch)
	}
	if !p.format.CanLoad(m.SnapshotFormat) {
		return fmt.Errorf("this node's Firecracker writes snapshot format %s and cannot load %s: %w", p.format, m.SnapshotFormat, errSnapshotFormatMismatch)
	}
	return nil
}
