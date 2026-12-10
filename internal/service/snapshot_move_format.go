package service

import (
	"context"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Snapshot formats and moves, the worker's half (plans/firecracker-v1.18-
// kvm.md §4.5). A KVM sandbox's memory snapshot loads only under a
// Firecracker whose format loads it. This node says which format its
// Firecracker writes in its capacity heartbeat, and the leader moves a
// sandbox only to a node that loads its source's format. A sandbox's own
// format can be older than its node's (a VM that still runs the
// Firecracker it started with, or a stop it made), so before a release
// stops anything the source checks the sandbox's own format against the
// target's (moveFormatAnswer).

// nodeSnapshotFormats is the Firecracker driver's node format: what its
// binary writes, as the probe latched it.
type nodeSnapshotFormats interface {
	SnapshotFormat() firecracker.SnapshotFormat
}

// sandboxSnapshotFormats is the Firecracker driver's per-sandbox format: a
// running VM's own, or a stopped one's manifest's.
type sandboxSnapshotFormats interface {
	SandboxSnapshotFormat(ctx context.Context, sandboxID string) (firecracker.SnapshotFormat, bool, error)
}

// FirecrackerSnapshotFormat is the snapshot format this node's Firecracker
// writes, for its capacity heartbeat (capacity.Snapshot.
// FirecrackerSnapshotFormat): "" on a node without KVM Firecracker, and
// before the probe has worked. A latched value: no stat, no exec, as the
// lease's refresh calls it on every placement.
func (s *Service) FirecrackerSnapshotFormat() string {
	if r, ok := s.firecracker.(nodeSnapshotFormats); ok {
		return string(r.SnapshotFormat())
	}
	return ""
}

// moveFormatAnswer is a release's answer for sb's snapshot move toward a
// target whose Firecracker writes target, or "" to go on: an answer of
// cluster.MoveNeedsConversionPrefix and sb's own format when the target
// cannot load it, or an error answer when that cannot be told now. Asked
// under sb's lifecycle lock, before the fence and the stop, so a refusal
// changes nothing. Only a KVM sandbox's memory has a format: any other
// sandbox, a target that reports none (target ""), or a runtime that
// cannot say goes on, and the target's import checks again.
//
// A running VM recorded without a format (made before Release A, or while
// the binary's format was unknown) goes on too: its stop writes the state
// file, the export describes it, and the import refuses a format it
// cannot load, or none. A stopped one without a format is one the source's
// binary cannot read, or that kept no checksum to check the file against:
// no node can be shown to load it, so it needs a fresh boot here first.
func (s *Service) moveFormatAnswer(ctx context.Context, sb *models.Sandbox, target string) string {
	if target == "" || sb.Runtime != models.RuntimeFirecracker || s.isConfidentialSandbox(sb) {
		return ""
	}
	r, ok := s.firecracker.(sandboxSnapshotFormats)
	if !ok {
		return ""
	}
	own, running, err := r.SandboxSnapshotFormat(ctx, sb.ID)
	switch {
	case err != nil:
		return "error: " + err.Error()
	case own == firecracker.SnapshotFormatUnknown && running:
		return ""
	case own == firecracker.SnapshotFormatUnknown:
		return cluster.MoveNeedsConversionPrefix + cluster.MoveSnapshotFormatUnknown
	case !firecracker.SnapshotFormat(target).CanLoad(own):
		return cluster.MoveNeedsConversionPrefix + string(own)
	}
	return ""
}
