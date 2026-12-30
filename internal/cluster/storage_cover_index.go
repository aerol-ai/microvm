package cluster

import (
	"expvar"
	"strconv"
)

// Two fixes to the "owed, no job" list (#2694) that share one cluster
// version, because each records state every replica must agree on
// (#2702):
//
//   - An attestation covers the reports received before it by log index,
//     not by time. Before this version the cover compared a report's
//     stamp (the leader's clock when it batched the report) with the
//     attestation's fence (the clock of the server that took it, or the
//     delete's stamp for a reused ID). Two clocks: a dead owner's report
//     received a moment before an attestation whose server's clock was
//     behind stayed listed for good, as did, for a reused ID, a report
//     received between the delete and the attestation. Now the apply
//     records each report's entry index (ReceivedIndex) and each
//     attestation's CoverIndex, and a report is covered when it came
//     earlier in the log. No clock, and a leader change does not matter.
//   - A deleted owner's report leaves the live reports. The owner never
//     reports again, so its last counts never went down and the node they
//     name stayed listed, the alert firing. The report is not dropped: it
//     counts rows of that owner's delete outbox, the cluster's only record
//     of those copies. It moves to orphanedReports, which the view lists
//     as OrphanedCopies and the gauge aerolvm_storage_orphaned_copies
//     counts, with no alert. An attestation of the node they name covers
//     them, as it covers live reports.
//
// AttestedUnixNano keeps its meaning: it is the discharge fence the
// owners compare copy provenance with, the clamp of a reused ID moves it
// (clampRetirementToReusedID), and reportOpensJobOfReusedIDLocked reads
// it. Only the cover reads CoverIndex.
//
// Replay safety: every new branch reads the active version
// (storageCoverIndexOn), which is replicated state at the entry's index,
// so every server and every replay of the same log decides the same way.
// Below this version nothing new is recorded, moved or read: the FSM
// reaches the same state as an older build's, and the cover keeps the
// stamp rule. The active version never moves past a server in the Raft
// configuration (active_version.go), so while any server runs an older
// build, every replica keeps the old behavior. The reports of owners
// deleted before the version moves to the orphaned reports when the
// active version crosses it (storageCoverIndexRaisedLocked), in the entry
// that raises it, so a replica restored from a snapshot taken before the
// raise does the same when it replays that entry.
//
// Snapshots: the new fields are gob fields an older build skips, and an
// older build never restores a snapshot taken at this version: the boot
// version guard refuses a build below the active version. A snapshot
// from before it has no indexes (0) and no orphaned reports; the cover
// then keeps the stamp rule for the records it has, and the raise moves
// the deleted owners' reports when it replays.
const storageCoverIndexFSMOpsVersion = 56

// storageCoverIndexOn reports whether entries applied now take the fixes
// above.
func (f *placementFSM) storageCoverIndexOn() bool {
	return f.activeFVValue() >= storageCoverIndexFSMOpsVersion
}

// attestationCoverIndexLocked is the CoverIndex of an attestation of
// nodeID applied at index: the reports received at a lower index are the
// ones it covers. For an ID a new machine joined with after its delete
// (reusedIDLocked) it is the fresh join's index if that is lower: a
// report received after the join can count deletes of copies the new
// machine got, which the attestation does not discharge (its fence is
// the delete's stamp), so covering it would hide a real debt. A report
// received before the join names only the old machine's copies. The
// join's index is the by-identity tombstone's RevokedIndex, read from
// the FSM under f.mu, never from the lock-free trust view. A tombstone
// written before this version has none: 0 keeps the stamp rule, whose
// fence is the delete's. The caller holds f.mu.
func (f *placementFSM) attestationCoverIndexLocked(nodeID string, index uint64) uint64 {
	tomb, reused := f.revokedKeys[nodeCertsTombstoneKey(nodeID)]
	if !reused {
		return index
	}
	if tomb.RevokedIndex == 0 {
		return 0
	}
	return min(index, tomb.RevokedIndex)
}

// orphanedReportKey keys a deleted owner's report in orphanedReports: the
// owner and its delete's stamp, so a second delete of the same ID (a new
// machine joined with it, then was deleted too) keeps both owners' counts.
func orphanedReportKey(nodeID string, deniedUnixNano int64) string {
	return nodeID + "@" + strconv.FormatInt(deniedUnixNano, 10)
}

// orphanReportOfDeletedOwnerLocked moves a deleted owner's live report to
// the orphaned reports, at this version. A report that owes nothing goes:
// it records no copy. The delete applies it, and so does the raise of the
// active version, for every owner deleted before it. The caller holds
// f.mu.
func (f *placementFSM) orphanReportOfDeletedOwnerLocked(nodeID string, deny NodeDenyRecord) {
	if !f.storageCoverIndexOn() {
		return
	}
	r, ok := f.obligationReports[nodeID]
	if !ok {
		return
	}
	delete(f.obligationReports, nodeID)
	if len(r.Owed) > 0 {
		f.keepOrphanedReportLocked(orphanedReportKey(nodeID, deny.DeniedUnixNano), r)
	}
	f.publishOwedNoJobLocked()
}

// keepOrphanedReportLocked stores r under key unless the entry there is
// as new (by Seq): the owner's newest count of its outbox wins, as it
// does for a live report. It reports whether r was stored. The caller
// holds f.mu.
func (f *placementFSM) keepOrphanedReportLocked(key string, r StorageObligationReport) bool {
	if prev, ok := f.orphanedReports[key]; ok && r.Seq <= prev.Seq {
		return false
	}
	if f.orphanedReports == nil {
		f.orphanedReports = make(map[string]StorageObligationReport)
	}
	f.orphanedReports[key] = r
	return true
}

// storageCoverIndexRaisedLocked runs when an entry raises the active
// version from from to to: on crossing this version, never on a raise
// that starts at or above it, it moves the reports of the owners already
// deleted to the orphaned reports. Both raise paths call it
// (applySetActiveVersionLocked and a rollout's finalize), after they
// publish the new version. A restore never does: a snapshot taken after
// the raise holds its result, and one taken before replays the raise.
// The caller holds f.mu.
func (f *placementFSM) storageCoverIndexRaisedLocked(from, to int) {
	if from >= storageCoverIndexFSMOpsVersion || to < storageCoverIndexFSMOpsVersion {
		return
	}
	for nodeID, deny := range f.deniedNodes {
		f.orphanReportOfDeletedOwnerLocked(nodeID, deny)
	}
}

// storageOrphanedCopies is, per node, the copies the orphaned reports say
// it may still hold: deletes their owners still owed when the owners were
// deleted. It is the gauge of the view's OrphanedCopies, with no alert:
// an upper bound, see StorageObligationView.OrphanedCopies. Only the FSM
// Raft applies to publishes it (New), like storageOwedNoJob.
var storageOrphanedCopies = expvar.NewMap("aerolvm_storage_orphaned_copies")

// orphanedCopiesLocked sums, per node, the orphaned reports' debts that
// show (debtListedLocked): an attestation of the node covers those
// received before it, unless a job is open on it. The caller holds f.mu.
func (f *placementFSM) orphanedCopiesLocked() map[string]int {
	out := map[string]int{}
	for _, r := range f.orphanedReports {
		for nodeID, n := range r.Owed {
			if n <= 0 {
				continue
			}
			if listed, _ := f.debtListedLocked(nodeID, r); listed {
				out[nodeID] += n
			}
		}
	}
	return out
}

// publishNodeGauge brings gauge in line with now, a count per node:
// in-memory Sets and Deletes only, of the series that changed since
// published, so a node that no longer counts leaves no series behind. It
// returns what is published now. A nil gauge publishes nothing.
func publishNodeGauge(gauge *expvar.Map, published, now map[string]int) map[string]int {
	if gauge == nil {
		return published
	}
	for nodeID := range published {
		if _, still := now[nodeID]; !still {
			gauge.Delete(nodeID)
		}
	}
	for nodeID, n := range now {
		if was, ok := published[nodeID]; !ok || was != n {
			v := new(expvar.Int)
			v.Set(int64(n))
			gauge.Set(nodeID, v)
		}
	}
	return now
}
