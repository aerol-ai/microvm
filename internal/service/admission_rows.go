package service

import (
	"context"
	"errors"
	"strings"

	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A sandbox's host admission slot belongs to one lifetime of its ID: from
// the create that admits it to the destroy that deletes its row. The ID
// outlives it: once the row is gone a create can take the ID again (an
// Idempotency-Key retry, a failover recreate). Many paths touch the slot
// from a view of the row that can be older than the ID's current lifetime
// by then:
//
//   - a destroy releases after its row delete (destroySandboxLocked,
//     handleDestroyEvent, Reconcile's reap, finalizeStaleLocalSandbox);
//   - Reconcile reads every row, then asks the runtimes and the leader
//     (seconds under a mass delete) before it reserves or releases each;
//   - the start event and ResizeSandbox run outside the lifecycle lock.
//
// Keyed by the ID alone, each of those could release, replace or resize a
// newer lifetime's slot, or leave one held that no path would free (#1878,
// #1881). So a slot is owned by its lifetime (capacity.Request.Owner, the
// row's AuditIncarnationID), and every path acts only on its own lifetime's
// slot: Reserve and Readmit leave another lifetime's alone, ReleaseFor
// frees only its own. A create does not know its lifetime when it admits,
// so it admits under a name no row carries and renames the slot to the
// row's lifetime just before the row is written (admitCreate,
// persistSandboxCreate). The full list of paths, and each order of each
// pair, is in the tests (slot_lifetime_test.go).
//
// A row with no AuditIncarnationID (written before incarnations) names no
// lifetime: its slot names none, and any path may change it, as before
// #1881; a path that read such a row cannot change a named slot.

// slotOwner is the lifetime sb's host admission slot belongs to.
func slotOwner(sb *models.Sandbox) string {
	return strings.TrimSpace(sb.AuditIncarnationID)
}

// releaseSlot gives back sb's host admission slot if sb's lifetime holds it.
func (s *Service) releaseSlot(sb *models.Sandbox) {
	if s.admitter != nil && sb != nil {
		s.admitter.ReleaseFor(sb.ID, slotOwner(sb))
	}
}

// reserveWhileRowExists reserves sb's slot for as long as sb's row exists,
// for a path that read the row and reserves later. It reserves first and
// reads the row again after: a destroy deletes the row before it releases,
// so if the read finds the row, its destroy's release is still to come; if
// it finds none, or a later lifetime's row, the slot goes back now. With
// lifetime-owned slots that holds for every order, with no lock: a newer
// lifetime's slot is never touched by the reserve or the release. A read
// that fails keeps the slot, as before: giving back a live sandbox's slot
// would let the host overcommit. The read ignores the caller's cancel: it is
// local, and a request that ended (a resize whose client left) must still
// not leave a slot behind. One primary-key read on the read-only pool, on
// reconcile, the start event and resize's failure paths only.
func (s *Service) reserveWhileRowExists(ctx context.Context, sb *models.Sandbox) {
	s.admitter.Reserve(sb.ID, capacityRequestFromSandbox(sb))
	switch row, err := s.store.Get(context.WithoutCancel(ctx), sb.ID); {
	case errors.Is(err, store.ErrNotFound), err == nil && otherLifetime(row, sb):
		s.releaseSlot(sb)
	}
}

// otherLifetime reports whether row is a later sandbox under sb's id: both
// name their lifetime and the names differ. A side without one counts as
// the same lifetime, as the store's own lifetime fence does (WriteRunState).
func otherLifetime(row, sb *models.Sandbox) bool {
	a, b := slotOwner(row), slotOwner(sb)
	return a != "" && b != "" && a != b
}
