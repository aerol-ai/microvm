package service

import (
	"context"

	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A Firecracker sandbox's state lives in its kept disk (on a Nitro node,
// with the wrapped key beside it) while no VM runs: a stop keeps the disk,
// a start boots from a copy of it, and a start that fails leaves it as it
// was (the driver's startNitro). Reconcile cannot list a sandbox that has
// no VM, so it tells one that is stopped from one whose VM is gone by its
// row: it keeps a stopped row, and reaps any other row with no VM, with its
// disk, its row and its placement (the "runtime gone" branch of
// Reconcile). A start that failed used to leave the row in error, so the
// next pass destroyed the sandbox. In the live moves run m2-mv-12041724
// the start of a moved sandbox failed on its new node; the next pass there
// destroyed the moved disk and deleted the placement, and the source then
// dropped its own copy, as it does for any deleted sandbox.
//
// A WASM sandbox is the same. While no instance runs, its state is its
// row, its durable KV rows (wasm_state_kv) and its checkpoints, and the
// driver lists it only while it holds an instance: not after a restart,
// and not after a start that failed before the driver took the sandbox in
// (a module that does not resolve, a registry login that does not open).
// Reconcile keeps a stopped or passivated WASM row with no instance, and
// reaps a row in error with its state (cleanupWasmSandboxArtifacts).
//
// A V8-isolate sandbox is kept across a sandboxd restart by the boot step
// (AdoptIsolateSandboxes), which registers its started and stopped rows
// with the new driver. A row in error is not registered, so the first
// reconcile pass after the restart deletes it. A start of a stopped isolate
// that failed (a bundle that does not resolve, a group host that does not
// spawn) used to leave the row in error: reconcile set it back to stopped
// only on its next pass, and a restart before that pass lost the sandbox.
// An isolate is never passivated (create refuses durability passivatable).
//
// The rollback rule for a start of a stopped sandbox of any of these
// runtimes (a Firecracker one moved here or not, a WASM one stopped or
// passivated, a stopped isolate; CLAUDE.md non-negotiable 4): whichever
// step fails, the start undoes what it set up (the VM, instance or loaded
// bundle, a TAP, the admission, mounts, egress and the routes it wrote:
// undoStart in startSandboxLocked, for every step after the runtime's) and
// writes the row stopped, with the error in last_error. It never
// deletes the disk, the durable state, the row or the placement: only a
// destroy does, or the drop of a move that did not happen (DropMove). The
// sandbox stays on this node, owned by it, and a later start (the
// caller's, or for a move the move-in check's, checkMovedIn) can start it.

// failedStartStatus is the status a failed start of sb leaves: stopped for
// a Firecracker sandbox that was stopped or is a move's import waiting for
// its start, for a WASM sandbox that was stopped or passivated, and for an
// isolate sandbox that was stopped; error for any other sandbox, as before
// (a container runtime still lists a container that did not start, so
// reconcile does not reap its row).
func (s *Service) failedStartStatus(sb *models.Sandbox) models.SandboxStatus {
	switch {
	case s.isFirecrackerSandbox(sb) && (sb.Status == models.SandboxStatusStopped || awaitingMovedStart(sb)),
		s.isWasmSandbox(sb) && (sb.Status == models.SandboxStatusStopped || sb.Status == models.SandboxStatusPassivated),
		s.isIsolateSandbox(sb) && sb.Status == models.SandboxStatusStopped:
		return models.SandboxStatusStopped
	}
	return models.SandboxStatusError
}

// rolledBackStatus is the status a start's rollback (undoStart) writes in
// place of failStatus, sb's failedStartStatus read before the start. A
// Firecracker, WASM or isolate row says stopped, whatever it said before:
// reconcile keeps such a row with no VM or instance, and takes one whose
// run it still finds back as started, but reaps an error row with no VM,
// its disk with it (reconcileKeepsUnlistedFirecracker). A container row
// shows the failure as error, as a failed start always has, except in a
// restart on failure: retryRestartAfterError ends the restarts at error,
// and one Caddy error must not end them, so the row stays stopped and the
// backoff goes on.
func (s *Service) rolledBackStatus(sb *models.Sandbox, failStatus models.SandboxStatus, cause startCause) models.SandboxStatus {
	if cause == startForRestart || cause == startForLeaseRestart || s.isFirecrackerSandbox(sb) || s.isWasmSandbox(sb) || s.isIsolateSandbox(sb) {
		return models.SandboxStatusStopped
	}
	return failStatus
}

// leaveStartedAddress takes back the egress a failed start put on sb's new
// address, once its rollback has stopped the runtime again, as a stop does.
// A Firecracker VM keeps its slot and address while stopped, and a stop
// only shuts a gateway-mode guest (stopSandboxLocked): so does this. A
// container's address goes back to its engine, which can hand it on, and
// Docker may start the container at another one. A stop has the exit event
// tear down the row's address (markSandboxStopped), but a failed start
// never wrote its new address to the row: so the address its rules are on
// is torn down here, the event's way, behind the same check that no other
// sandbox holds it now. Both steps are idempotent, so the event's teardown
// that follows, at the same address or the row's older one, is safe.
func (s *Service) leaveStartedAddress(ctx context.Context, rt runtime.Runtime, sb *models.Sandbox) {
	if s.isFirecrackerSandbox(sb) {
		s.shutStoppedGuest(rt, sb)
		return
	}
	ip := sb.ContainerIP
	cr, ok := runtime.AsContainerRuntime(rt)
	if !ok || ip == "" {
		return
	}
	if !s.ipClaimedByOther(ctx, sb.ID, ip, cr) {
		if err := cr.ClearNetworkRules(ip); err != nil {
			s.logger.Warn("start: network rules not cleared after a failed start", "sandbox_id", sb.ID, "ip", ip, "error", err)
		}
	}
	if err := s.teardownSandboxEgress(ctx, sb, ip); err != nil {
		s.logger.Error("egress: rules left at a failed start's address are retried by this process only", "sandbox_id", sb.ID, "ip", ip, "error", err)
	}
}

// reconcileKeepsUnlistedFirecracker reports whether reconcile keeps sb, a
// Firecracker row with no VM: a stopped one, and a move's import in any
// status, moved in or with its start given up on. An import that an older
// build left in error after a failed start keeps its disk for the move-in
// check, which starts it, or drops it if the move did not happen.
func reconcileKeepsUnlistedFirecracker(sb *models.Sandbox) bool {
	return sb.Status == models.SandboxStatusStopped ||
		sb.StatusReason == statusReasonMovedIn || sb.StatusReason == statusReasonMoveStartFailed
}
