package service

import (
	"context"
	"errors"
	"expvar"

	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Which background pass skipped a sandbox, as the key of
// aerolvm_sandbox_reap_skips_total.
const (
	reapSkipGone       = "gone_runtime"
	reapSkipStaleOwner = "stale_owner"
)

// sandboxReapSkipsTotal counts the sandboxes a reap left for a later pass
// because a teardown of the same sandbox held its destroy lock. A key that
// keeps rising with the same sandbox_id in the log is a teardown that does
// not end (a hung unmount, a Raft apply that never returns).
var sandboxReapSkipsTotal = expvar.NewMap("aerolvm_sandbox_reap_skips_total")

func (s *Service) noteReapSkipped(pass, id string) {
	sandboxReapSkipsTotal.Add(pass, 1)
	if s.logger != nil {
		s.logger.Info("reconcile: a teardown of this sandbox is under way; not reaped this pass",
			"sandbox_id", id, "pass", pass)
	}
}

// reapGoneSandbox tears down a sandbox whose runtime reconcile found
// definitively gone, and deletes its row. It is one of the paths that tear
// a lifetime down, with an API destroy and the destroy event, and like them
// it holds the id's destroy lock for the whole teardown (#1954). Without
// it, a reap could start while an API destroy was part way through (its
// runtime destroy is what makes the runtime gone): both tore the same
// lifetime down, and the one second to the row deleted by id the row a
// same-id create had written since, and tore down its routes and mounts.
//
// A pass never waits for the lock. The lock is this sandbox's own (one per
// id), so only an API destroy, a destroy event or the stale-ownership pass
// of this same sandbox holds it, for seconds, and that holder does this
// teardown itself. The sandbox is skipped and counted
// (noteReapSkipped), and the next pass reaps it if it is still here. The
// row is read again under the lock, so a destroy that finished first, or
// a create of the id since, leaves nothing to reap.
func (s *Service) reapGoneSandbox(ctx context.Context, sandbox *models.Sandbox) error {
	if err := s.cellTeardownGate(ctx, sandbox.ID, "reap gone"); err != nil {
		return err
	}
	unlock, ok := s.destroyLocks.tryLock(sandbox.ID)
	if !ok {
		s.noteReapSkipped(reapSkipGone, sandbox.ID)
		return nil
	}
	defer unlock()
	// The row was read before the runtimes were listed. A destroy
	// since then has done this teardown itself, and a create of the
	// same id since then made a sandbox whose container the listing
	// could not show: the steps below go by id, so they tore down
	// its routes and mounts, and its slot (its lifetime's) was left
	// with no destroy to come. Only this row's lifetime is reaped,
	// and the read is under the lock, so no other teardown of it can
	// start before the row delete. One primary-key read, for a row
	// about to be reaped.
	if current, err := s.store.Get(ctx, sandbox.ID); errors.Is(err, store.ErrNotFound) || (err == nil && otherLifetime(current, sandbox)) {
		return nil
	}
	// Definitively gone: its toolbox requests will never be
	// answered. (An unknown answer above ends nothing.)
	s.endToolboxCalls(sandbox.ID, toolboxEndGone, "runtime gone")
	// The reap's record (caller system:reconcile) is written once the
	// row is gone; the identity is resolved now, while it exists.
	reaped := s.beginSystemAction(ctx, sandbox.ID, systemActionReap)
	// Container is gone (manual `docker rm`, OOM kill, host reboot,
	// previous reconcile pass already destroyed it via events). Tear
	// down all our state and delete the row outright. Cascades through
	// exposed_ports, immediately freeing any reserved host_port back
	// to the L4 allocator pool — the partial unique index on
	// host_port doesn't filter by sandbox status, so a destroyed-but-
	// retained row would otherwise hold its host_port slot forever.
	//
	// Docker Destroy is intentionally skipped: the container is the
	// reason we're in this branch. Firecracker still gets Destroy so
	// driver-owned bookkeeping (TAP/VMM slot/run dir) is reconciled
	// before the store row disappears. Caddy / mounts / admitter /
	// image cleanup is best-effort and mirrors DestroySandbox's
	// order; failures here are picked up by gcZombieCaddyEntries on
	// a later pass and by the mounts.Sweep at the end of Reconcile.
	if s.caddy != nil {
		_ = s.publicRoutes().DeleteSandboxRoute(ctx, sandbox.ID)
	}
	for _, port := range sandbox.ExposedPorts {
		_ = s.deleteExposedPortRoute(ctx, sandbox, port)
	}
	if s.isFirecrackerSandbox(sandbox) || s.isWasmSandbox(sandbox) || s.isIsolateSandbox(sandbox) {
		rt, err := s.runtimeForSandbox(sandbox)
		if err != nil {
			return err
		}
		if err := rt.Destroy(s.gatewayReleaserCtx(ctx, sandbox, false), sandbox); err != nil {
			// One sandbox's failed teardown keeps its own row for the
			// next pass and ends nothing else: returning here ended
			// the pass, so the later rows, every runtime's orphan
			// sweep and the mount sweep never ran while it failed (a
			// Firecracker VM that will not stop fails every Destroy
			// until it is gone).
			if ctx.Err() != nil {
				return err
			}
			s.logger.Warn("reconcile: teardown of a gone sandbox failed; row kept for the next pass",
				"sandbox_id", sandbox.ID, "error", err)
			return nil
		}
	}
	if s.mounts != nil {
		err := s.mounts.UnmountAll(sandbox.ID)
		if s.testForceUnmountErr != nil {
			err = s.testForceUnmountErr
		}
		if err != nil {
			s.logger.Warn("reconcile destroyed unmount failed", "sandbox_id", sandbox.ID, "error", err)
		}
	} else if s.testForceUnmountErr != nil {
		s.logger.Warn("reconcile destroyed unmount failed", "sandbox_id", sandbox.ID, "error", s.testForceUnmountErr)
	}
	// The runtime is gone, so its egress enforcement on this node goes
	// now, before the row and its installed record do; it is local
	// whoever owns the sandbox (review 5 finding 5). The row stays
	// for the next pass until the rules are recorded (review 6
	// finding 3).
	if err := s.teardownSandboxEgress(ctx, sandbox, sandbox.ContainerIP); err != nil {
		s.logger.Warn("reconcile: egress rules of a gone sandbox not recorded; row kept", "sandbox_id", sandbox.ID, "error", err)
		return nil
	}
	// Runtime confirmation and teardown can overlap failover. An
	// authoritative recheck prevents this former owner from deleting the
	// active lifecycle's replicated secrets, volume attachments, or
	// external WASM checkpoints after ownership moved elsewhere.
	if placement, obsolete, err := s.obsoleteLocalPlacement(ctx, sandbox); err != nil {
		return err
	} else if obsolete {
		if err := s.finalizeStaleLocalSandbox(ctx, sandbox, placement, true); err != nil {
			return err
		}
		return nil
	}
	// Persist retained authorization before the distributed delete lease.
	// An owner crash after the fence can otherwise let leader expiry remove
	// the last authoritative ownership record before audit ACL retention.
	if err := s.retainSandboxAuditACL(ctx, sandbox); err != nil {
		return err
	}
	if err := s.beginSelfOwnedClusterPlacementDeleteStrict(ctx, sandbox); err != nil {
		return err
	}
	dwsVolumes := s.recordSandboxVolumeDeletes(ctx, sandbox)
	// Secret tomb/outbox before store/placement delete (no FK on
	// cluster_secrets). Same finalizer as DestroySandbox / docker events.
	if err := s.DeleteClusterSecrets(ctx, sandbox.ID, sandbox.AuditIncarnationID); err != nil {
		return err
	}
	if err := s.cleanupWasmSandboxArtifacts(ctx, sandbox); err != nil {
		return err
	}
	if err := s.deleteSelfOwnedClusterPlacementStrict(ctx, sandbox); err != nil {
		return err
	}
	// store.Delete must happen BEFORE schedulePendingImageGC. The
	// pending-image janitor uses HasActiveImageRef to decide whether
	// to actually call docker.RemoveImage at sweep time; a stale row
	// with status "started" sitting in sandboxes would make every
	// sweep skip this image, leaking layers across reconcile cycles
	// until something else changed.
	removed, runStart, err := s.deleteSandboxRowAndFenceAudit(ctx, sandbox)
	if err != nil {
		return err
	}
	if !removed {
		// Not this pass's lifetime to tear down any more, and no reap to
		// record (#1954).
		return nil
	}
	s.finishSandboxVolumeDeletes(ctx, sandbox.ID, dwsVolumes)
	s.forgetWakeFlight(sandbox.ID)
	s.invalidateWarm(sandbox.ID)
	s.forgetNetstatsActivity(sandbox.ID)
	s.forgetRunStartOf(sandbox.ID, runStart)
	s.conversions.forget(sandbox.ID)
	// Again for a request that read the row before it went.
	s.endToolboxCalls(sandbox.ID, toolboxEndGone, "runtime gone")
	s.releaseSlot(sandbox)
	if !s.isWasmSandbox(sandbox) {
		s.schedulePendingImageGC(ctx, models.SandboxEngine(sandbox), sandbox.Image)
	}
	if s.logger != nil {
		s.logger.Info("audit reconcile destroyed",
			"sandbox_id", sandbox.ID,
			"image", sandbox.Image,
		)
	}
	reaped(nil)
	s.NoteLocalOwnersChanged()
	return nil
}
