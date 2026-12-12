package service

import (
	"context"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// KindUnflushedFreshBoot is the audit record a sandbox's owner reads when a
// start booted the sandbox fresh from its kept disks, and the stop before
// it could not flush the guest's disk: writes made just before that stop
// may be lost (plans/firecracker-v1.18-kvm.md D13).
const KindUnflushedFreshBoot = "sandbox.unflushed_fresh_boot"

// startSpecFor is what every start hands its runtime from sb's record
// (runtime.StartSpec). A Firecracker KVM start reads it only when its
// binary cannot load the stop snapshot and it boots the VM fresh from the
// kept disks instead; every other start just carries it. ctx is the
// start's: the D13 record names its caller.
func (s *Service) startSpecFor(ctx context.Context, sb *models.Sandbox) runtime.StartSpec {
	id, owner := sb.ID, sb.OwnerRef
	return runtime.StartSpec{
		CPU:              sb.CPU,
		MemoryMB:         sb.MemoryMB,
		TemplateID:       sb.TemplateID,
		ContainerCommand: sb.ContainerCommand,
		CreatedAt:        sb.CreatedAt,
		UnflushedFreshBoot: func(reason string) {
			s.noteUnflushedFreshBoot(ctx, id, owner, reason)
		},
	}
}

// noteUnflushedFreshBoot writes the D13 record to the sandbox's own audit
// log, through the stream NoticeDecommission uses. The start already
// worked; the record only tells the owner what it may have cost.
func (s *Service) noteUnflushedFreshBoot(ctx context.Context, sandboxID, ownerRef, reason string) {
	sink := s.secretAuditSink()
	if sink == nil {
		return
	}
	actor := s.auditActor()
	incarnationID, _ := s.auditIdentityFor(sandboxID)
	ev := SecretAuditEvent{
		Time:      time.Now().UTC(),
		Actor:     actor,
		NodeID:    actor,
		SandboxID: sandboxID,
		Result:    secretAuditResultSuccess,
		Reason: "started fresh from its kept disks, since this node's Firecracker cannot load its stop snapshot (" + reason +
			"); that stop could not flush the guest's disk, so writes made just before it may be lost",
		Kind:          KindUnflushedFreshBoot,
		IncarnationID: incarnationID,
		OwnerRef:      ownerRef,
		Caller:        s.auditCaller(ctx),
	}
	ensureSecretAuditEventID(&ev)
	sink.Emit(ev)
}
