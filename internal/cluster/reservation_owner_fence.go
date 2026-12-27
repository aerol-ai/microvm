package cluster

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// A reservation names the node that runs its create, until the promote.
//
// The edge reserves an id on a target for ReservationTTL, and the target
// promotes it with opPlace when its create ends. Two ways let the id run on
// two nodes at once for a few seconds:
//
//  1. A create longer than the TTL. Nothing kept the row, so a client's
//     retry could reserve the id again on another node over the expired
//     row while the first create still ran. The target now renews its
//     reservation while the create runs (Client.RenewReservation, an
//     opReserve with RenewOnly). A renew only moves the expiry of a live
//     Reserved row with the same owner and incarnation; anything else is
//     refused and writes nothing, and the target then stops its create.
//     A renew sends its hold (RenewTTLSeconds), and the FSM adds it to the
//     entry's own time, so no proposer's clock sets the expiry. The GC
//     sweep's cancel names the expiry it read (ExpectedExpiresUnix), so a
//     renew that lands between the sweep's read and its cancel keeps the
//     row.
//  2. A reassign of a Reserved row (the WASM migration's import). opPlace
//     checked the owner only of a placed row, so the first target's
//     promote took the reservation back and silently undid the move. With
//     RefuseOtherOwnerReservation, opPlace refuses a Reserved row another
//     node owns, and the first target's promote-failure path destroys its
//     copy.
//
// Rolling upgrade: an older server ignores these fields. It would apply a
// renew as a plain reserve (which can overwrite an expired row), a promote
// that a newer server refuses, and a sweep cancel that a newer server
// skips, so a proposer sets them only when every Raft server (Cluster) or
// every server the agent reads (Agent) runs
// reservationOwnerFenceFSMOpsVersion, and the leader checks that again
// against its own Raft configuration (gateFenceFields). Entries from
// before carry none and apply as they always did, so a log replay reaches
// the same state. Until then a create keeps today's behaviour: no renew,
// and the promote checks the owner only of a placed row.

// reservationOwnerFenceFSMOpsVersion: opReserve honours RenewOnly and
// opPlace honours RefuseOtherOwnerReservation. A placeholder that moves to
// the next free version when it merges.
const reservationOwnerFenceFSMOpsVersion = 52

// ErrReservationRenewUnavailable answers a renew before every server
// applies it: the caller keeps the reservation's first expiry, as before
// renews.
var ErrReservationRenewUnavailable = errors.New("cluster: reservation renew needs every server on the new version")

func (c *Cluster) reservationOwnerFenceReplicated() bool {
	if c == nil || c.raft == nil || c.raft.raft == nil {
		return false
	}
	return c.raftServersSupport(reservationOwnerFenceFSMOpsVersion, "reservation owner fence") == nil
}

func (a *Agent) reservationOwnerFenceReplicated() bool {
	if a == nil {
		return false
	}
	return a.controlPlaneAtLeast(reservationOwnerFenceFSMOpsVersion)
}

// takesReservationAdmission is whether the leader admits cmd as a new
// create (capacity, the pending cap, cell limits, team quota, a reserve
// slot) before it proposes it. A renew asks for nothing new: its row
// already holds the capacity, and the FSM alone decides it. Admitting it
// would let a full node or a burst of new creates refuse the renew, and so
// stop a create that was admitted long ago.
func takesReservationAdmission(cmd command) bool {
	return (cmd.Op == opReserve && !cmd.RenewOnly) || cmd.Op == opReserveBatch
}

// MaxReservationRenewTTL caps a renew's hold. The FSM computes the new
// expiry from the entry's own time, so a proposer cannot move a row
// further than this past the moment its renew is appended, whatever its
// clock or its ttl say.
//
// Changing it needs its own gate. renewReservationLocked applies the cap,
// so it is part of what a renew entry means. In a cell where servers run
// builds with different caps, the same entry would give a row a different
// expiry on each server. And a server that replays an older renew entry
// on the new build would give its row a different expiry from a server
// that restored a snapshot already holding that row. So a new cap must
// come with a new fsmOpsVersion, and the FSM must apply it only to entries
// proposed under that version.
const MaxReservationRenewTTL = 2 * time.Minute

// reservationRenewCommand is the renew owner sends for its own reservation.
// It carries no spec, secret or name: a renew changes only the expiry. It
// sends the hold, not an expiry: the FSM adds it to the entry's time.
func reservationRenewCommand(sandboxID, incarnationID, owner string, ttl time.Duration) (command, error) {
	sandboxID, incarnationID = strings.TrimSpace(sandboxID), strings.TrimSpace(incarnationID)
	if sandboxID == "" || incarnationID == "" {
		return command{}, fmt.Errorf("cluster: renew reservation requires sandbox_id and incarnation_id")
	}
	if ttl <= 0 {
		return command{}, fmt.Errorf("cluster: reservation ttl must be > 0")
	}
	return command{
		Op:              opReserve,
		RenewOnly:       true,
		SandboxID:       sandboxID,
		OwnerNodeID:     owner,
		IncarnationID:   incarnationID,
		RenewTTLSeconds: int64((ttl + time.Second - 1) / time.Second),
	}, nil
}

// gateFenceFields holds back, on any node that proposes or forwards cmd,
// what an older server would not apply the same way. Each field is set
// only once every server runs reservationOwnerFenceFSMOpsVersion (or
// deletedLifecycleFenceFSMOpsVersion), but a worker decides that from its
// own view, which can differ from the leader's Raft configuration (a
// server with no gossip entry counts as old here). A renew is refused with
// ErrReservationRenewUnavailable: as a plain reserve on an older server it
// could overwrite an expired row. The opPlace and sweep fields are dropped,
// so the entry applies as it did before the fence on every server.
func (c *Cluster) gateFenceFields(cmd command) (command, bool, error) {
	changed := false
	switch {
	case cmd.Op == opReserve && cmd.RenewOnly:
		if !c.reservationOwnerFenceReplicated() {
			return cmd, false, ErrReservationRenewUnavailable
		}
	case cmd.Op == opPlace:
		if cmd.RefuseOtherOwnerReservation && !c.reservationOwnerFenceReplicated() {
			cmd.RefuseOtherOwnerReservation, changed = false, true
		}
		if cmd.RefuseDeletedLifecycle && !c.deletedLifecycleFenceReplicated() {
			cmd.RefuseDeletedLifecycle, changed = false, true
		}
	case cmd.Op == opCancelReserve:
		if cmd.ExpectedExpiresUnix != 0 && !c.reservationOwnerFenceReplicated() {
			cmd.ExpectedExpiresUnix, changed = 0, true
		}
	}
	return cmd, changed, nil
}

// cancelExpiredReservation is the sweep's cancel of a row it read expired.
// It names the expiry it read, so a renew that lands between the read and
// the cancel keeps the row (the FSM's opCancelReserve skips a row whose
// expiry moved). Before every server applies that check it cancels as
// CancelReservation does.
func (c *Cluster) cancelExpiredReservation(ctx context.Context, p Placement) error {
	if !p.IsReserved() {
		return nil
	}
	incarnationID := strings.TrimSpace(p.IncarnationID)
	if incarnationID == "" {
		return fmt.Errorf("%w: cancel reservation requires current incarnation", ErrIncarnationConflict)
	}
	cmd := command{Op: opCancelReserve, SandboxID: p.SandboxID, ExpectedIncarnationID: incarnationID}
	if c.reservationOwnerFenceReplicated() {
		cmd.ExpectedExpiresUnix = p.ExpiresUnix
	}
	return c.applyCommand(ctx, cmd)
}

// RenewReservation moves this node's live reservation of sandboxID, for
// incarnationID, to expire ttl after the leader appends the renew. See
// Client.RenewReservation.
func (c *Cluster) RenewReservation(ctx context.Context, sandboxID, incarnationID string, ttl time.Duration) error {
	if !c.reservationOwnerFenceReplicated() {
		return ErrReservationRenewUnavailable
	}
	cmd, err := reservationRenewCommand(sandboxID, incarnationID, c.nodeID, ttl)
	if err != nil {
		return err
	}
	return c.applyCommand(ctx, cmd)
}

// RenewReservation is Cluster.RenewReservation for a worker: the leader
// applies it.
func (a *Agent) RenewReservation(ctx context.Context, sandboxID, incarnationID string, ttl time.Duration) error {
	if !a.reservationOwnerFenceReplicated() {
		return ErrReservationRenewUnavailable
	}
	cmd, err := reservationRenewCommand(sandboxID, incarnationID, a.nodeID, ttl)
	if err != nil {
		return err
	}
	return a.applyCommand(ctx, cmd)
}

// renewReservationLocked applies an opReserve with RenewOnly. It refuses,
// writing nothing, unless the row is Reserved, held by the renewing owner
// for the same incarnation, and not expired at the entry's time: the same
// "live" rule a retry's isReservationRetry uses. Every refusal is a
// verdict the target acts on by stopping its create, so each wraps a
// sentinel that survives a leader-forward hop (apply_verdict.go). A renew
// never makes a row, so one that lands after the GC sweep cancelled the
// reservation cannot bring it back.
func (f *placementFSM) renewReservationLocked(cmd command, now int64) error {
	id := strings.TrimSpace(cmd.SandboxID)
	if id == "" || strings.TrimSpace(cmd.OwnerNodeID) == "" {
		return fmt.Errorf("placementFSM: reservation renew requires sandbox_id and owner_node_id")
	}
	existing, exists := f.fullPlacementLocked(id)
	switch {
	case !exists:
		return fmt.Errorf("%w: %s has no reservation to renew", ErrReservationConflict, id)
	case !existing.IsReserved():
		return reservationConflictPlaced(id)
	case existing.OwnerNodeID != cmd.OwnerNodeID:
		return reservedForAnotherNode(id, existing.OwnerNodeID)
	case strings.TrimSpace(existing.IncarnationID) != strings.TrimSpace(cmd.IncarnationID):
		return fmt.Errorf("%w: reservation renew for incarnation %q, the row has %q", ErrIncarnationConflict,
			strings.TrimSpace(cmd.IncarnationID), strings.TrimSpace(existing.IncarnationID))
	case now > existing.ExpiresUnix:
		return fmt.Errorf("%w: the reservation of %s expired before its renew", ErrReservationConflict, id)
	case cmd.RenewTTLSeconds <= 0:
		return fmt.Errorf("placementFSM: reservation renew requires renew_ttl_seconds")
	}
	// The entry's time, not the proposer's: a target whose clock is behind
	// would otherwise send an expiry below the row's, and its renew would
	// change nothing while it counted as renewed.
	expires := now + min(cmd.RenewTTLSeconds, int64(MaxReservationRenewTTL/time.Second))
	if expires <= existing.ExpiresUnix {
		// The row is already held at least as long (the edge's own reserve,
		// or a leader whose clock ran ahead).
		return nil
	}
	existing.ExpiresUnix = expires
	existing.Version = f.version
	existing.UpdatedUnix = now
	if err := f.storePlacementLocked(id, existing); err != nil {
		return err
	}
	f.refreshPendingReservationExpiryLocked(id, expires)
	return nil
}

// reservedForAnotherNode is the refusal of a write by a node that a
// Reserved row does not name: a reassign moved it, or it expired and
// another create reserved it.
func reservedForAnotherNode(sandboxID, owner string) error {
	return fmt.Errorf("%w: %s is reserved for node %s", ErrReservationConflict, sandboxID, owner)
}
