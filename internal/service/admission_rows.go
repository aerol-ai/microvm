package service

import (
	"context"
	"errors"

	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A sandbox's host admission slot lives as long as its row. A destroy
// deletes the row, then releases the slot (destroySandboxLocked, and
// Reconcile's reap of a sandbox the runtime lost). Three writers of the
// slot read the row first and reserve later, outside the lifecycle lock
// that orders destroys:
//
//   - Reconcile reads every row, then asks the runtimes and the leader
//     (seconds under a mass delete) before it reaches each row;
//   - the start event runs outside the lifecycle lock (events.go);
//   - ResizeSandbox holds only its own resize lock.
//
// A destroy that ended between that read and the reserve left a slot for a
// sandbox with no row. Nothing reads that id again, so the slot stayed until
// sandboxd restarted (ReplayReservations). Live on EKS, 2026-12-16, 6 of 54
// slots stayed held after a mass delete, and the cluster answered "full" at
// 48 sandboxes.
//
// reserveWhileRowExists reads the row again after the reserve. If the read
// finds the row, the destroy's release is still to come; if not, the slot
// goes back now. That holds for every order of the two, with no lock and no
// wait on a step that holds the sandbox. A read that fails keeps the slot,
// as before: giving back a live sandbox's slot would let the host overcommit.
func (s *Service) reserveWhileRowExists(ctx context.Context, sb *models.Sandbox) {
	s.admitter.Reserve(sb.ID, capacityRequestFromSandbox(sb))
	s.releaseIfRowGone(ctx, sb.ID)
}

// releaseIfRowGone gives back id's slot if its row is gone. A sandbox created
// again with the same id has a row, and keeps it. The read ignores the
// caller's cancel: it is local, and a request that ended (a resize whose
// client left) must still not leave a slot behind.
func (s *Service) releaseIfRowGone(ctx context.Context, id string) {
	if _, err := s.store.Get(context.WithoutCancel(ctx), id); errors.Is(err, store.ErrNotFound) {
		s.admitter.Release(id)
	}
}
