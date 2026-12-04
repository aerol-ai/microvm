package service

import "github.com/aerol-ai/microvm/pkg/models"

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
// The rollback rule for a start of a stopped Firecracker sandbox, moved
// here or not (CLAUDE.md non-negotiable 4): whichever step fails, the
// start undoes what it set up (the VM, its TAP, the admission, mounts and
// egress) and writes the row stopped, with the error in last_error. It
// never deletes the disk, the row or the placement: only a destroy does,
// or the drop of a move that did not happen (DropMove). The sandbox stays
// on this node, owned by it, and a later start (the caller's, or for a
// move the move-in check's, checkMovedIn) can start it.

// failedStartStatus is the status a failed start of sb leaves: stopped for
// a Firecracker sandbox that was stopped or is a move's import waiting for
// its start; error for any other sandbox, as before (a container runtime
// still lists a container that did not start, so reconcile does not reap
// its row).
func (s *Service) failedStartStatus(sb *models.Sandbox) models.SandboxStatus {
	if s.isFirecrackerSandbox(sb) && (sb.Status == models.SandboxStatusStopped || awaitingMovedStart(sb)) {
		return models.SandboxStatusStopped
	}
	return models.SandboxStatusError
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
