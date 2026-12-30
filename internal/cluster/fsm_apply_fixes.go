package cluster

import (
	"reflect"
	"strings"
	"time"
)

// Three apply fixes that share one cluster version, because each changes
// what the FSM does with an entry older builds also apply:
//
//   - A place that changes nothing writes no action-log event (#2608). A
//     placement write whose answer was lost is sent again (applyCommand),
//     and the retry lands as a second entry for the same call. It writes
//     the same row, so its stamp's event said the call changed the
//     sandbox twice. The retry still bumps the row's version, as before:
//     only the event changes, so readers of the row see nothing new.
//   - A fresh join that replaces a deny also clears the ID's drain mark
//     (#2658). A delete writes the deny and then cordons the ID
//     (deleteNodeLocal). Before this version only an uncordon cleared the
//     mark, so a new machine that joined with the old ID got no sandboxes
//     until someone ran `aerolvm uncordon`.
//   - A deny that the join prune drops (its certs all expired) takes the
//     ID's drain mark with it. Then a later join, which finds no deny to
//     replace, does not inherit the cordon either.
//
// The drain obligation of a deleted node (storage_obligations.go) stays
// in both join cases. It is the old machine's storage, which still owes
// a wipe until an operator attests it; the new machine on the same ID does
// not change that. A debt that an owner reports only after a fresh join
// still opens the job (reportOpensJobOfReusedIDLocked): the delete's
// reseal makes the debt, and the owner's report can land up to
// obligationReportInterval later, after the new machine took the cordon
// away. Only within reusedIDReportWindow of the delete, and only until an
// operator attests the ID's storage: a debt first reported later opens no
// job, nor does one after the prune, when nothing in the FSM recalls the
// delete (its tombstones go at the same time). The drain's own job, and
// one a report opened in the window, stay.
//
// An attestation of a reused ID covers the old machine only: the leader
// sets its fence to the delete's stamp (clampRetirementToReusedID, on the
// proposing side; the apply is unchanged). Every copy the old machine got
// was sent before the delete, and every copy the new machine holds after
// its join, so the owners keep the new machine's deletes.
//
// Replay safety: each fix reads the active version (activeFVValue), which
// is replicated state at the entry's index (opSetActiveVersion), so every
// server and every replay of the same log decides the same way. An entry
// applied before the active version reached this one replays the old way.
// The active version never moves past a server in the Raft configuration
// (active_version.go), so while any server runs an older build, every
// replica keeps the old behavior. No op, entry field or snapshot field
// changes.
const applyFixesFSMOpsVersion = 54

// applyFixesOn reports whether entries applied now take the fixes above.
func (f *placementFSM) applyFixesOn() bool {
	return f.activeFVValue() >= applyFixesFSMOpsVersion
}

// placeChangesNothing reports whether a place of an existing row writes
// back what the row holds: every field the FSM keeps, as it splits it for
// storage (splitPlacement), apart from the version and update time each
// write stamps and the recovery store's key. A field it cannot compare
// exactly (a nil and an empty list) counts as a change, so an unsure
// answer writes the event, as before applyFixesFSMOpsVersion.
func placeChangesNothing(existing, p Placement) bool {
	eh, er := splitPlacement(existing)
	ph, pr := splitPlacement(p)
	eh.Version, eh.UpdatedUnix, eh.RecoveryRef = 0, 0, ""
	ph.Version, ph.UpdatedUnix, ph.RecoveryRef = 0, 0, ""
	return reflect.DeepEqual(eh, ph) && reflect.DeepEqual(er, pr)
}

// clearDrainMarkOfGoneNodeLocked drops nodeID's drain mark when a fresh
// join replaces its deny, or the prune drops the deny (see above). The
// caller holds f.mu.
func (f *placementFSM) clearDrainMarkOfGoneNodeLocked(nodeID string) {
	if f.applyFixesOn() {
		delete(f.drainedNodes, nodeID)
	}
}

// reusedIDReportWindow is how long after a delete an owner's debt to the
// deleted ID still opens the old machine's storage job, once a fresh join
// has taken the cordon away. The delete's reseal makes the debt at once,
// and owners report every obligationReportInterval (30 s), so a live
// owner names it well inside this window. A debt first named later comes
// from an owner that was silent; the job view lists that owner stale.
// Without a bound, any report naming the ID would open a job for as long
// as the tombstone lives (about 90 days), after an uncordon or an
// attestation too.
//
// Measured from the delete's stamp (the tombstone's RevokedUnixNano) to
// the report entry's stamp, either way (a leader's clock can be behind
// the one that stamped the delete): both are replicated time, never this
// server's clock, so every replica and every replay decide the same way.
// From the delete, not the fresh join: until the fresh join the cordon
// is still there, and the drained check opens the job on its own.
const reusedIDReportWindow = 15 * time.Minute

// reportOpensJobOfReusedIDLocked reports whether an owner's debt to
// nodeID, in a report entry stamped at stamp, opens a storage job though
// the ID is not cordoned: a fresh join replaced the ID's deny, which
// writes the delete's by-identity tombstone (tombstoneNodeCertsLocked)
// and, from applyFixesFSMOpsVersion, drops the cordon. Before this
// version the cordon stayed, so the drained check alone opened the job.
//
// A report does not say which machine a debt is to, so a debt to the new
// machine opens a job too, for reusedIDReportWindow at most. After that,
// or once an operator has attested the storage of the ID since the
// delete, a report opens nothing: a job then would only send the operator
// to attest the ID again. An attestation whose fence is the delete's
// stamp itself (clampRetirementToReusedID) counts as since the delete.
//
// The window runs both ways from the delete's stamp. A report entry that
// applies after the fresh join can carry a stamp before the delete's when
// a new leader's clock is behind the one that stamped the delete; with no
// lower bound, such a stamp would open a job however far back it read
// (#2683 r3 review P3-1). An unstamped entry (the leader stamps every
// report batch it applies) opens nothing. The caller holds f.mu.
func (f *placementFSM) reportOpensJobOfReusedIDLocked(nodeID string, stamp int64) bool {
	if !f.applyFixesOn() || stamp <= 0 {
		return false
	}
	tomb, reused := f.revokedKeys[nodeCertsTombstoneKey(nodeID)]
	if !reused {
		return false
	}
	if r, attested := f.storageRetirements[nodeID]; attested && r.AttestedUnixNano >= tomb.RevokedUnixNano {
		return false
	}
	d := stamp - tomb.RevokedUnixNano
	return d >= -int64(reusedIDReportWindow) && d <= int64(reusedIDReportWindow)
}

// reusedIDLocked reports whether a new machine joined with nodeID after
// it was deleted: the delete's by-identity tombstone, which only the
// fresh join that reuses the ID writes (tombstoneNodeCertsLocked), still
// stands. An open job of such an ID is the old machine's, whether or not
// the ID is cordoned now (a drain of the new machine cordons it again):
// an operator checks the old disk, never the new machine's. The caller
// holds f.mu (read).
func (f *placementFSM) reusedIDLocked(nodeID string) bool {
	_, reused := f.revokedKeys[nodeCertsTombstoneKey(nodeID)]
	return reused
}

// clampRetirementToReusedID moves an attestation's fence back to the
// delete's stamp when a new machine has joined with the ID since (#2683
// r3 review P2-1). An attestation's fence is the time the serving node
// took it, so after a fresh join it would discharge the deletes of copies
// the new machine got after its join too, which nobody would then delete.
// The old machine got every copy it holds before the delete, so the
// delete's stamp covers all of those and none of the new machine's. It
// runs where an attestation is proposed (RetireNodeStorage, and the
// leader's stampProposal for every proposal it takes), never in the
// apply, so the entry carries its fence and every replay agrees. An
// earlier fence stays. changed is false when nothing moves.
//
// It reads the tombstone from the lock-free trust view (deletedAt), never
// under f.mu: a proposal must not wait behind an apply that holds the
// FSM, and the view is republished on every change to the tombstones.
func (f *placementFSM) clampRetirementToReusedID(cmd command) (command, bool) {
	if cmd.Op != opRetireNodeStorage || cmd.StorageRetirement == nil {
		return cmd, false
	}
	view := f.peerTrustSnapshot()
	if view == nil {
		return cmd, false
	}
	deleted, reused := view.deletedAt[strings.TrimSpace(cmd.NodeID)]
	if !reused || deleted <= 0 || cmd.StorageRetirement.AttestedUnixNano <= deleted {
		return cmd, false
	}
	r := *cmd.StorageRetirement
	r.AttestedUnixNano = deleted
	cmd.StorageRetirement = &r
	return cmd, true
}
