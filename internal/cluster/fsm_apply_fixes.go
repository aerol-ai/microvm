package cluster

import "reflect"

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
// away. After the prune nothing in the FSM recalls the delete (its
// tombstones go at the same time), so a debt first reported later than
// every old cert's life opens no job; the drain's own job, and one a
// report opened in that life, stay.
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

// reportOpensJobOfReusedIDLocked reports whether an owner's debt to
// nodeID opens a storage job though the ID is not cordoned: a fresh join
// replaced the ID's deny, which writes the delete's by-identity tombstone
// (tombstoneNodeCertsLocked) and, from applyFixesFSMOpsVersion, drops the
// cordon. Before this version the cordon stayed, so the drained check
// alone opened the job. The tombstone lives until every old cert has
// expired, as the deny did.
//
// A report does not say which machine a debt is to. While the tombstone
// stands, a debt to the new machine opens a job too; that costs an
// operator an uncordon, where a missed one leaves the old disk unwiped
// with no record. The caller holds f.mu.
func (f *placementFSM) reportOpensJobOfReusedIDLocked(nodeID string) bool {
	if !f.applyFixesOn() {
		return false
	}
	_, reused := f.revokedKeys[nodeCertsTombstoneKey(nodeID)]
	return reused
}
