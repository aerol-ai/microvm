package firecracker

import (
	"context"
	"errors"
	"expvar"
	"fmt"

	"github.com/aerol-ai/microvm/pkg/firecracker"
)

// Template snapshots and the binary's snapshot format
// (plans/firecracker-v1.18-kvm.md §4.4, D9).
//
// A template's snapshot is in the format of the binary that saved it. After
// a binary change, a node's binary may not load it, and every create that
// loads it would fail at LoadSnapshot. So the create compares the format the
// template records (TemplateResolution.SnapshotFormat) with the latched
// one, and on a format the binary cannot load it boots the template's disks
// instead, as a create with a command does (templateBoot), with the size
// the template's snapshot VM had. The warm pool, which holds the same
// snapshot, is skipped. The service saves the snapshot again, once
// (TemplateFormatNotifier), and later creates load the new one.
//
// The compare is the only work this adds to a create that loads a
// template: a string compare against the latch, no exec and no store read.
// Unknown on either side is not judged: the load is tried, as before the
// format was recorded.

// templateFormatBoots counts creates that booted a template's disks because
// this node's binary cannot load the format of the template's snapshot.
// Not zero only after a binary change, until the template is saved again.
var templateFormatBoots = expvar.NewInt("aerolvm_firecracker_template_format_boots_total")

// TemplateFormatNotifier is told about a template whose snapshot this
// node's binary cannot load. It saves the snapshot again in the background,
// once however many creates report it; it never blocks the create.
// *service.Service satisfies it.
type TemplateFormatNotifier interface {
	ResaveTemplateForFormat(templateID string)
}

// SetTemplateFormatNotifier wires the re-save. nil (tests, or a daemon
// without the template pipeline) leaves creates booting the template's
// disks until something else saves it again.
func (d *Driver) SetTemplateFormatNotifier(n TemplateFormatNotifier) {
	d.formatNotifier = n
}

// templateCannotLoad reports a template snapshot that this node's binary is
// known not to load. A template with no recorded format (the common case
// until the start sweep describes old rows) returns before the latch is
// read; a matching one after one string compare.
func (d *Driver) templateCannotLoad(snap *TemplateResolution) bool {
	if snap == nil || !snap.HasSnapshot || snap.SnapshotFormat == firecracker.SnapshotFormatUnknown {
		return false
	}
	p := d.latchedProbe()
	if p == nil {
		return false
	}
	return p.format.CannotLoad(snap.SnapshotFormat)
}

// noteTemplateFormatBoot counts and logs a create that boots a template's
// disks because of its snapshot's format, and asks for the re-save.
func (d *Driver) noteTemplateFormatBoot(sandboxID string, snap *TemplateResolution, templateID string) {
	templateFormatBoots.Add(1)
	binary := firecracker.SnapshotFormatUnknown
	if p := d.latchedProbe(); p != nil {
		binary = p.format
	}
	d.log().Info("firecracker create: this Firecracker cannot load the template's snapshot, so the template's disks are booted; the snapshot is saved again",
		"sandbox_id", sandboxID, "template_id", templateID,
		"snapshot_format", snap.SnapshotFormat, "binary_format", binary)
	if d.formatNotifier != nil {
		d.formatNotifier.ResaveTemplateForFormat(templateID)
	}
}

// BinarySnapshotFormat is the snapshot format of the latched binary, or
// unknown before a probe has worked. The latch only: no exec, no stat.
func (d *Driver) BinarySnapshotFormat() string {
	if p := d.latchedProbe(); p != nil {
		return string(p.format)
	}
	return string(firecracker.SnapshotFormatUnknown)
}

// errNoStateDigest: the checksum names no state digest to check the file
// against, so it is not described.
var errNoStateDigest = errors.New("the template's checksum has no state digest to check the file against")

// DescribeTemplateSnapshot asks the binary which format a template's
// snapshot state file is in, for a template saved before the format was
// recorded, or pulled with none (plans/firecracker-v1.18-kvm.md §4.4). It
// describes only bytes whose SHA-256 is the state digest in checksum (the
// template's snapshot_checksum, two or three parts), and on the jailer
// path the copy it hashed (describeSnapshotFormat). Never on a create path.
//
// A binary that opens the file and exits with an error cannot load it:
// that answer is SnapshotFormatUnreadable, with no error, so the template
// is booted, not loaded, and saved again. An error otherwise: no answer now
// (a timeout, a binary that could not run), or a file that is not the one
// the checksum names (models.ErrSnapshotCorrupt); nothing is recorded then.
func (d *Driver) DescribeTemplateSnapshot(ctx context.Context, statePath, checksum string) (string, error) {
	base, _, _ := firecracker.SplitRootOverlayChecksum(checksum)
	want, ok := recordedStateDigest(base)
	if !ok {
		return "", errNoStateDigest
	}
	format, err := d.describeSnapshotFormat(ctx, statePath, want)
	var refused *describeRefusedError
	if errors.As(err, &refused) {
		d.log().Info("firecracker: this Firecracker cannot read a template snapshot's format",
			"state", statePath, "error", refused)
		return string(firecracker.SnapshotFormatUnreadable), nil
	}
	if err != nil {
		return "", fmt.Errorf("template snapshot: %w", err)
	}
	return string(format), nil
}
