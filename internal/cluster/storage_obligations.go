package cluster

import (
	"context"
	"expvar"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/raft"
)

// Storage-retirement obligations (UC-160).
//
// Draining a node that holds sealed secret material must leave one visible,
// fleet-wide record that the node still owes a wipe. Two patterns, both from
// systems that solved this at scale:
//
//   - One job per leaving node on the shared board (Cassandra decommission,
//     CockroachDB node decommission, Nomad drain). The job is opened by the
//     drain itself and closes only when the node is uncordoned (it is staying)
//     or an operator attests its storage destroyed. A delete ACK never closes
//     it: an ACK of the current copies is not proof the disk holds no older
//     ciphertext.
//
//   - Owners report a CURRENT total on a timer (Kubernetes node status, Ceph
//     recovery). Pending deletes live in each owner's private SQLite outbox;
//     every owner periodically reports "the set of nodes I still owe deletes
//     to, and how many rows each", and the leader REPLACES that owner's
//     previous report. A retried report cannot double-count, and a reporter
//     that stops checking in is shown stale — silence is never "nothing owed".
//
// Refused, as those systems refuse them: fanning out to every owner when the
// screen is read, a +1/-1 tally, and a raft write per secret copy.
//
// Current holders need no reporting at all: the placement FSM already stores
// every placement's SecretRecipients, so the job's "still a holder" count is
// read straight from it.

// opReportStorageObligations carries a batch of owner reports, folded by the
// leader into one raft entry.
const opReportStorageObligations opCode = 26

const (
	// obligationReportInterval is how often an owner recomputes its report.
	// It sends only when the report changed or obligationReportRefresh has
	// passed, so a quiet fleet costs no raft writes.
	obligationReportInterval = 30 * time.Second
	// obligationReportRefresh is the heartbeat for an unchanged report. It
	// is deliberately coarse: freshness rides raft, and a 30s heartbeat from
	// 2,000 owners would be a permanent write stream of "still nothing".
	obligationReportRefresh = 5 * time.Minute
	// obligationStaleAfter is three missed refreshes. A reporter older than
	// this is listed stale and the job is not complete.
	obligationStaleAfter = 3 * obligationReportRefresh
	// obligationBatchWindow is how long the leader gathers reports before
	// folding them into one raft entry.
	obligationBatchWindow = time.Second
	// obligationIdleReportTTL prunes the report of an owner that owes nothing
	// and has not reported for a day, so the table tracks the live fleet
	// rather than every node that ever existed. An owner that still owes a
	// delete is never pruned: that is exactly the silent disk that must stay
	// visible.
	obligationIdleReportTTL = 24 * time.Hour
)

// StorageObligationReport is one owner's current snapshot of the deletes it
// still owes. It REPLACES that owner's previous report.
type StorageObligationReport struct {
	Reporter string `json:"reporter"`
	// Seq increases on every report from this owner. The FSM ignores a report
	// whose Seq is not newer than the one it holds, so a retried or
	// out-of-order delivery can never resurrect an outbox row the owner has
	// already cleared.
	Seq uint64 `json:"seq"`
	// ObservedUnixNano is the owner's own clock when it took the snapshot.
	// Informational only: staleness is judged on ReceivedUnixNano.
	ObservedUnixNano int64 `json:"observed_unix_nano,omitempty"`
	// Owed maps node id -> number of outbox rows still owing that node a
	// delete. Empty is a real report ("I owe nothing"), not an absent one.
	Owed map[string]int `json:"owed,omitempty"`
	// ReceivedUnixNano is stamped by the leader when the batch is proposed,
	// never by Apply: every replica must reach the same state from the log.
	ReceivedUnixNano int64 `json:"received_unix_nano,omitempty"`
	// ReceivedIndex is the log index of the entry that applied the report,
	// from storageCoverIndexFSMOpsVersion on (0 before): an attestation
	// covers the reports received at a lower index (attestationCoversLocked).
	// The apply sets it; a sender's value is never kept.
	ReceivedIndex uint64 `json:"received_index,omitempty"`
}

// StorageObligation is the open job for one draining node.
type StorageObligation struct {
	NodeID         string `json:"node_id"`
	OpenedUnixNano int64  `json:"opened_unix_nano,omitempty"`
}

// StorageObligationReporter is one owner's contribution to a job, as the
// operator sees it.
type StorageObligationReporter struct {
	NodeID     string    `json:"node_id"`
	Owed       int       `json:"owed"`
	ReportedAt time.Time `json:"reported_at,omitempty"`
	Stale      bool      `json:"stale"`
}

// StorageObligationView is what GET /v1/cluster/storage-retirements shows for
// an open job, or (NoJob) for a node the owners owe deletes to while no job
// is open for it.
type StorageObligationView struct {
	NodeID   string    `json:"node_id"`
	OpenedAt time.Time `json:"opened_at,omitempty"`
	// NoJob marks a node with no job open, listed because owners report
	// owing it deletes (PendingDeletes, "owed, no job"), or because it may
	// hold orphaned copies (OrphanedCopies; PendingDeletes is then 0). A
	// live node shows here for a moment while its deletes are delivered.
	// One that stays owed is a node the owners cannot reach, which no
	// drain or delete turned into a job: a node that went away with no
	// delete, a debt an owner reported only after a new machine took a
	// deleted node's ID, or one reported after its job closed. The owners'
	// deliveries end it, or an attestation of the node's storage, which
	// covers the reports received before it (attestationCoversLocked). It
	// is never ready for attestation. SandboxdStorageOwedNoJob warns after
	// 30 minutes on the owed deletes only.
	NoJob bool `json:"no_job,omitempty"`
	// ReusedID marks an ID that a new machine has joined as since its
	// delete (reusedIDLocked). A job is then the old machine's: check
	// that disk. A debt with no job may be either machine's. An
	// attestation of the ID covers only copies sent before the delete
	// (clampRetirementToReusedID), so it never drops the new machine's
	// deletes. It stays set while the ID is cordoned again (Drained): a
	// drain of the new machine does not make the old disk's job its own.
	ReusedID bool `json:"reused_id,omitempty"`
	// Drained says the ID is cordoned now: by its drain or delete, or, for
	// a reused ID, by a drain of the new machine.
	Drained bool `json:"drained,omitempty"`
	// Holders is how many placements still list the node as a secret
	// recipient — copies the reseal has not moved yet.
	Holders int `json:"holders"`
	// PendingDeletes sums the owners' reported outbox rows owed to the node.
	PendingDeletes int `json:"pending_deletes"`
	// Reporters are the owners that report owing this node something.
	Reporters []StorageObligationReporter `json:"reporters,omitempty"`
	// OrphanedCopies are the deletes owed to the node in the last reports
	// of owners that were deleted since (from storageCoverIndexFSMOpsVersion
	// on). No owner is left to send them. It is the count recorded when
	// each owner was deleted, an upper bound: a live node retires such a
	// copy itself once the owner's sandbox is gone or recreated
	// (prepareSecretRefanoutRecord, every 10 minutes), and this count does
	// not go down when it does. A live node keeps one when the placement is
	// unbound or legacy (no seal generation or no recipients), when the
	// placement's SecretRef differs from the row's, while the sandbox is
	// under a cell hold (skipCellHeld), or while a scan's placement read
	// fails. Attesting the node is then what clears it. It matters for a
	// node that is down or gone: its storage job, which a drain or a
	// delete opens, is what ends it, and an attestation of the node covers
	// the orphaned reports as it covers live ones. Not in PendingDeletes,
	// the no-job gauge or its alert; the gauge
	// aerolvm_storage_orphaned_copies holds it, with no alert.
	OrphanedCopies int `json:"orphaned_copies,omitempty"`
	// OrphanedOwners are the deleted owners those copies are counted from,
	// with their counts and the time of their last report.
	OrphanedOwners []StorageObligationReporter `json:"orphaned_owners,omitempty"`
	// StaleReporters are owners expected to report whose last report is too
	// old (or absent). Their outbox is unknown, so PendingDeletes may be low.
	StaleReporters []StorageObligationReporter `json:"stale_reporters,omitempty"`
	// Complete is false whenever a reporter is stale: the counts are then a
	// floor, never an all-clear.
	Complete bool `json:"complete"`
	// ReadyForAttestation: a job is open, no copies left, no deletes owed,
	// every reporter fresh. Orphaned copies do not hold it back: no owner
	// will ever send their deletes, and the attestation covers them. The
	// job still stays open until an operator attests.
	ReadyForAttestation bool `json:"ready_for_attestation"`
}

// StorageObligationsResponse is the internal wire shape agents read.
type StorageObligationsResponse struct {
	Obligations []StorageObligationView `json:"obligations"`
}

// PublicInternalStorageObligationsPath serves the job view to agents (an
// ingress or worker has no FSM). One call to a server — never a fan-out.
const PublicInternalStorageObligationsPath = "/v1/cluster/internal/storage-obligations"

// StorageObligationReporterClient is implemented by clients that can submit
// an owner report. Optional (type-asserted) so no test double must grow it.
type StorageObligationReporterClient interface {
	ReportStorageObligations(ctx context.Context, report StorageObligationReport) error
}

// StorageObligationsReader is implemented by clients that can serve the job
// view.
type StorageObligationsReader interface {
	StorageObligations(ctx context.Context) ([]StorageObligationView, error)
}

// normalizeOwed drops non-positive and blank entries so equal reports compare
// equal and an "owes 0" entry never reads as a debt.
func normalizeOwed(in map[string]int) map[string]int {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]int, len(in))
	for id, n := range in {
		if id = strings.TrimSpace(id); id != "" && n > 0 {
			out[id] = n
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func owedEqual(a, b map[string]int) bool {
	a, b = normalizeOwed(a), normalizeOwed(b)
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// --- FSM rules (all under f.mu; deterministic: time comes from the command) ---

// nodeHoldsSecretCopyLocked reports whether any placement lists nodeID as a
// secret recipient. O(placements) with early exit; it runs once per drain, an
// operator action, never on the create path.
func (f *placementFSM) nodeHoldsSecretCopyLocked(nodeID string) bool {
	for _, p := range f.placements {
		for _, r := range p.SecretRecipients {
			if r == nodeID {
				return true
			}
		}
	}
	return false
}

// nodeOwedByReportsLocked reports whether any owner's report names a
// debt to nodeID. A deleted owner's report counts too (orphanedReports):
// the copies it counts may still be on the node, so a drain or a delete
// of the node opens its job for them as it did before the report moved.
func (f *placementFSM) nodeOwedByReportsLocked(nodeID string) bool {
	for _, r := range f.obligationReports {
		if r.Owed[nodeID] > 0 {
			return true
		}
	}
	for _, r := range f.orphanedReports {
		if r.Owed[nodeID] > 0 {
			return true
		}
	}
	return false
}

// applyDrainObligationLocked opens a job when a node that owes a wipe is
// drained, and withdraws it when the node is uncordoned (it is staying, so
// there is nothing to wipe). Idempotent on both edges.
func (f *placementFSM) applyDrainObligationLocked(nodeID string, drained bool, stamp int64) {
	defer f.publishOwedNoJobLocked()
	if !drained {
		delete(f.storageObligations, nodeID)
		return
	}
	if _, open := f.storageObligations[nodeID]; open {
		return
	}
	if !f.nodeHoldsSecretCopyLocked(nodeID) && !f.nodeOwedByReportsLocked(nodeID) {
		return
	}
	if f.storageObligations == nil {
		f.storageObligations = make(map[string]StorageObligation)
	}
	f.storageObligations[nodeID] = StorageObligation{NodeID: nodeID, OpenedUnixNano: stamp}
}

// closeObligationLocked discharges a job — an operator attested the node's
// storage destroyed. The attestation itself stays in storageRetirements.
func (f *placementFSM) closeObligationLocked(nodeID string) {
	delete(f.storageObligations, nodeID)
	f.publishOwedNoJobLocked()
}

// storageOwedNoJob is the deletes the owners report owing each node that
// has no open job, keyed by node ID: the "owed, no job" entries of the
// operator's view, as a gauge (SandboxdStorageOwedNoJob). Every server
// sets it from its own FSM, so each holds the same values; a node owed
// nothing has no series. Only the FSM Raft applies to publishes it
// (New): a throwaway FSM, such as the boot version guard's replay or
// lost-quorum recovery's, would leave series no later apply deletes.
var storageOwedNoJob = expvar.NewMap("aerolvm_storage_obligations_owed_no_job")

// owedNoJobLocked sums, per node with no open job, the deletes the live
// owners' reports owe it that show (debtListedLocked): a report an
// attestation of the node covers does not count. The attestation covers
// every copy distributed before it, and a live owner discharges those
// deletes on its next outbox scan and then reports less. A dead owner's
// last report never changes, so without the cover a node attested after
// its job closed would be listed for good. A deleted owner's report is
// not here at all (orphanedReports). The caller holds f.mu.
func (f *placementFSM) owedNoJobLocked() map[string]int {
	out := map[string]int{}
	for _, r := range f.obligationReports {
		for nodeID, n := range r.Owed {
			if n <= 0 {
				continue
			}
			if listed, open := f.debtListedLocked(nodeID, r); listed && !open {
				out[nodeID] += n
			}
		}
	}
	return out
}

// debtListedLocked reports whether report r's debt to nodeID shows, in
// the view and in the gauges: always while a job is open on the node
// (open), and otherwise unless an attestation of the node covers r. The
// view and both gauges read it, so they never disagree. The caller holds
// f.mu.
func (f *placementFSM) debtListedLocked(nodeID string, r StorageObligationReport) (listed, open bool) {
	_, open = f.storageObligations[nodeID]
	return open || !f.attestationCoversLocked(nodeID, r), open
}

// attestationCoversLocked reports whether the attestation of nodeID's
// storage covers every debt report r names to the node.
//
// From storageCoverIndexFSMOpsVersion on, an attestation records its
// CoverIndex, and it covers the reports received at a lower index: an
// earlier entry in the log, whatever the clocks say. A report received
// before the version has no index (0), and came before any attestation
// that has one. For a reused ID the CoverIndex is no later than the
// fresh join's (attestationCoverIndexLocked).
//
// An attestation without one (taken before the version, or of a reused
// ID whose tombstone predates it) keeps the stamp rule: the fence is no
// earlier than the time r was received. The two stamps come from
// different clocks. r's is the leader's when it batched the report; the
// fence is the clock of the server that took the attestation, and for a
// reused ID the clamp sets it back to the delete's stamp
// (clampRetirementToReusedID). So under that rule a dead owner's report
// received after the fence stays listed: one received between a reused
// ID's delete and its attestation, or one received just before an
// attestation whose server's clock is behind the leader's. Attesting
// again, once every server runs the version, gives the record its index,
// which ends the second case. It does not for a reused ID whose fresh
// join came before the version: its tombstone has no index, so every
// attestation of it keeps the stamp rule (attestationCoverIndexLocked).
// The caller holds f.mu.
func (f *placementFSM) attestationCoversLocked(nodeID string, r StorageObligationReport) bool {
	ret, attested := f.storageRetirements[nodeID]
	if !attested {
		return false
	}
	if ret.CoverIndex > 0 {
		return r.ReceivedIndex < ret.CoverIndex
	}
	return ret.AttestedUnixNano >= r.ReceivedUnixNano
}

// publishOwedNoJobLocked brings the two storage gauges in line with the
// FSM: owedNoJobGauge (owedNoJobLocked) and orphanedCopiesGauge
// (orphanedCopiesLocked). In-memory Sets and Deletes only, of the series
// that changed since the last publish, so a node no longer counted (paid,
// attested, or a job opened) leaves no series behind. Every apply that
// changes a job, a report, an orphaned report or an attestation, and
// Restore, calls it. A nil gauge (every FSM but the one New hands Raft)
// publishes nothing. The caller holds f.mu.
func (f *placementFSM) publishOwedNoJobLocked() {
	if f.owedNoJobGauge != nil {
		f.owedNoJobPublished = publishNodeGauge(f.owedNoJobGauge, f.owedNoJobPublished, f.owedNoJobLocked())
	}
	if f.orphanedCopiesGauge != nil {
		f.orphanedCopiesPublished = publishNodeGauge(f.orphanedCopiesGauge, f.orphanedCopiesPublished, f.orphanedCopiesLocked())
	}
}

// applyObligationReportsLocked replaces each reporter's snapshot with a newer
// one. A report whose Seq is not newer is ignored — that is the whole
// retry/reordering guarantee. A report naming a drained node that has no job
// yet opens one: the debt was created after the drain (e.g. by the reseal it
// triggered) and must still be visible. So does one naming a deleted ID that
// a new machine already joined as, which took the cordon away, soon after
// the delete (reportOpensJobOfReusedIDLocked).
//
// From storageCoverIndexFSMOpsVersion on, each report records index, its
// entry's (ReceivedIndex), and a report of a deleted owner that the leader
// batched before the delete and applies after it goes to the orphaned
// reports, where the delete moved that owner's last one: the owner never
// reports again, so it is not a live report. It still opens a job as
// any report does.
func (f *placementFSM) applyObligationReportsLocked(reports []StorageObligationReport, stamp int64, index uint64) {
	if f.obligationReports == nil {
		f.obligationReports = make(map[string]StorageObligationReport)
	}
	coverIndexOn := f.storageCoverIndexOn()
	for _, r := range reports {
		reporter := strings.TrimSpace(r.Reporter)
		if reporter == "" {
			continue
		}
		r.Reporter = reporter
		r.Owed = normalizeOwed(r.Owed)
		r.ReceivedUnixNano = stamp
		r.ReceivedIndex = 0
		if coverIndexOn {
			r.ReceivedIndex = index
		}
		if deny, denied := f.deniedNodes[reporter]; coverIndexOn && denied {
			if len(r.Owed) == 0 || !f.keepOrphanedReportLocked(orphanedReportKey(reporter, deny.DeniedUnixNano), r) {
				continue
			}
		} else {
			if prev, ok := f.obligationReports[reporter]; ok && r.Seq <= prev.Seq {
				continue
			}
			f.obligationReports[reporter] = r
		}
		for nodeID := range r.Owed {
			if !f.drainedNodes[nodeID] && !f.reportOpensJobOfReusedIDLocked(nodeID, stamp) {
				continue
			}
			if _, open := f.storageObligations[nodeID]; open {
				continue
			}
			if f.storageObligations == nil {
				f.storageObligations = make(map[string]StorageObligation)
			}
			f.storageObligations[nodeID] = StorageObligation{NodeID: nodeID, OpenedUnixNano: stamp}
		}
	}
	// Prune idle reporters by log time, never wall time, so replicas agree.
	if stamp > 0 {
		cutoff := stamp - int64(obligationIdleReportTTL)
		for id, r := range f.obligationReports {
			if len(r.Owed) == 0 && r.ReceivedUnixNano < cutoff {
				delete(f.obligationReports, id)
			}
		}
	}
	f.publishOwedNoJobLocked()
}

// obligationReport returns the FSM's current report for one owner.
func (f *placementFSM) obligationReport(reporter string) (StorageObligationReport, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	r, ok := f.obligationReports[reporter]
	return r, ok
}

// storageObligationViews builds the operator view. expectedReporters are the
// live members that can own sandboxes (every one of them reports, even with
// nothing owed); one that has no fresh report makes every job incomplete.
func (f *placementFSM) storageObligationViews(expectedReporters []string, now time.Time) []StorageObligationView {
	f.mu.RLock()
	defer f.mu.RUnlock()
	fresh := func(r StorageObligationReport) bool {
		return r.ReceivedUnixNano > 0 && now.Sub(time.Unix(0, r.ReceivedUnixNano)) <= obligationStaleAfter
	}
	// One pass over the reports' debts gives each node its reporters, and
	// one over the orphaned reports its orphaned copies. The nodes to show
	// are every open job, then every node the owners owe with no job
	// (NoJob), then every node with orphaned copies, so a debt is never out
	// of sight. Which debts show is debtListedLocked's call, as for the
	// gauges. It runs under the FSM's read lock, which every apply waits
	// on, so the work is the number of debts, not nodes times reports, and
	// the stale check is a set lookup, not a scan of the list. The
	// reporters are walked in ID order, so each node's lists come out
	// sorted.
	type owing struct {
		reporters, stale, orphaned []StorageObligationReporter
		pending, orphanedCopies    int
	}
	byNode := make(map[string]*owing, len(f.storageObligations))
	staleExpected := make(map[string]bool, len(expectedReporters))
	var stale []StorageObligationReporter
	for _, id := range expectedReporters {
		r, ok := f.obligationReports[id]
		if ok && fresh(r) {
			continue
		}
		entry := StorageObligationReporter{NodeID: id, Stale: true}
		if ok {
			entry.ReportedAt = time.Unix(0, r.ReceivedUnixNano).UTC()
		}
		stale = append(stale, entry)
		staleExpected[id] = true
	}
	ids := make([]string, 0, len(f.obligationReports))
	for id := range f.obligationReports {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		r := f.obligationReports[id]
		isFresh := fresh(r)
		reportedAt := time.Unix(0, r.ReceivedUnixNano).UTC()
		for nodeID, owed := range r.Owed {
			if owed <= 0 {
				continue
			}
			if listed, _ := f.debtListedLocked(nodeID, r); !listed {
				continue
			}
			o := byNode[nodeID]
			if o == nil {
				o = &owing{}
				byNode[nodeID] = o
			}
			entry := StorageObligationReporter{NodeID: id, Owed: owed, ReportedAt: reportedAt, Stale: !isFresh}
			o.reporters = append(o.reporters, entry)
			o.pending += owed
			if !isFresh && !staleExpected[id] {
				// A reporter that owes this node and has gone silent — dead
				// or partitioned — keeps its last count AND is flagged.
				o.stale = append(o.stale, entry)
			}
		}
	}
	keys := make([]string, 0, len(f.orphanedReports))
	for key := range f.orphanedReports {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		r := f.orphanedReports[key]
		reportedAt := time.Unix(0, r.ReceivedUnixNano).UTC()
		for nodeID, n := range r.Owed {
			if n <= 0 {
				continue
			}
			if listed, _ := f.debtListedLocked(nodeID, r); !listed {
				continue
			}
			o := byNode[nodeID]
			if o == nil {
				o = &owing{}
				byNode[nodeID] = o
			}
			o.orphaned = append(o.orphaned, StorageObligationReporter{NodeID: r.Reporter, Owed: n, ReportedAt: reportedAt})
			o.orphanedCopies += n
		}
	}
	for nodeID := range f.storageObligations {
		if byNode[nodeID] == nil {
			byNode[nodeID] = &owing{}
		}
	}
	if len(byNode) == 0 {
		return nil
	}
	holders := make(map[string]int, len(byNode))
	for _, p := range f.placements {
		for _, r := range p.SecretRecipients {
			if byNode[r] != nil {
				holders[r]++
			}
		}
	}
	views := make([]StorageObligationView, 0, len(byNode))
	for nodeID, o := range byNode {
		v := StorageObligationView{NodeID: nodeID, Holders: holders[nodeID], Reporters: o.reporters, PendingDeletes: o.pending,
			OrphanedCopies: o.orphanedCopies, OrphanedOwners: o.orphaned,
			ReusedID: f.reusedIDLocked(nodeID), Drained: f.drainedNodes[nodeID]}
		job, open := f.storageObligations[nodeID]
		v.NoJob = !open
		if job.OpenedUnixNano > 0 {
			v.OpenedAt = time.Unix(0, job.OpenedUnixNano).UTC()
		}
		// Both lists are already in ID order; only the expected reporters
		// that are stale, usually none, have to be sorted in.
		staleForJob := o.stale
		if len(stale) > 0 {
			staleForJob = append(append(make([]StorageObligationReporter, 0, len(stale)+len(o.stale)), stale...), o.stale...)
			sort.Slice(staleForJob, func(i, j int) bool { return staleForJob[i].NodeID < staleForJob[j].NodeID })
		}
		v.StaleReporters = staleForJob
		v.Complete = len(staleForJob) == 0
		// A no-job entry is never ready: with no job there is nothing to
		// attest for. It is listed while deletes are owed to it, or while
		// it may hold orphaned copies, which hold back no job.
		v.ReadyForAttestation = open && v.Complete && v.Holders == 0 && v.PendingDeletes == 0
		views = append(views, v)
	}
	sort.Slice(views, func(i, j int) bool { return views[i].NodeID < views[j].NodeID })
	return views
}

// --- Leader batcher ---

// obligationBatcher gathers owner reports on the leader and folds them into
// one raft entry per window. Reports are idempotent snapshots, so anything
// lost to a leader change is simply re-sent on the owner's next tick.
type obligationBatcher struct {
	mu      sync.Mutex
	pending map[string]StorageObligationReport
}

func (b *obligationBatcher) add(reports []StorageObligationReport) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pending == nil {
		b.pending = make(map[string]StorageObligationReport)
	}
	for _, r := range reports {
		id := strings.TrimSpace(r.Reporter)
		if id == "" {
			continue
		}
		// Keep only the newest per reporter: a burst of retries folds to one.
		if prev, ok := b.pending[id]; ok && prev.Seq >= r.Seq {
			continue
		}
		r.Reporter = id
		b.pending[id] = r
	}
}

func (b *obligationBatcher) take() []StorageObligationReport {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.pending) == 0 {
		return nil
	}
	out := make([]StorageObligationReport, 0, len(b.pending))
	for _, r := range b.pending {
		out = append(out, r)
	}
	b.pending = nil
	sort.Slice(out, func(i, j int) bool { return out[i].Reporter < out[j].Reporter })
	return out
}

// worthApplying drops a report the FSM already reflects and refreshed
// recently. Without it every owner's 5-minute heartbeat of an unchanged
// report would still be a raft write; with it, only changes and genuinely
// due refreshes reach the log.
func worthApplying(r StorageObligationReport, current StorageObligationReport, have bool, now time.Time) bool {
	if !have {
		return true
	}
	if r.Seq <= current.Seq {
		return false
	}
	if !owedEqual(r.Owed, current.Owed) {
		return true
	}
	return now.Sub(time.Unix(0, current.ReceivedUnixNano)) >= obligationReportRefresh-obligationReportInterval
}

// isRawObligationReport is a report proposed by an owner, which the leader
// batches. The folded batch the leader itself applies carries a stamp.
func isRawObligationReport(cmd command) bool {
	return cmd.Op == opReportStorageObligations && cmd.StampUnixNano == 0
}

// flushObligationReports folds the pending reports into one entry. Runs on
// the leader only.
func (c *Cluster) flushObligationReports(ctx context.Context, now time.Time) error {
	reports := c.obligations.take()
	if len(reports) == 0 {
		return nil
	}
	keep := reports[:0]
	for _, r := range reports {
		current, have := c.fsm.obligationReport(r.Reporter)
		if worthApplying(r, current, have, now) {
			keep = append(keep, r)
		}
	}
	if len(keep) == 0 {
		return nil
	}
	payload, err := encodeCommand(command{Op: opReportStorageObligations, ObligationReports: keep, StampUnixNano: now.UnixNano()})
	if err != nil {
		return err
	}
	return c.applyEncodedLocal(ctx, payload)
}

func (c *Cluster) startObligationBatcher() {
	ctx, cancel := context.WithCancel(context.Background())
	c.obligationBatcherStop = cancel
	go func() {
		t := time.NewTicker(obligationBatchWindow)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				if c.raft == nil || c.raft.raft.State() != raft.Leader {
					// Followers never apply; drop anything queued before a
					// leadership loss. Owners re-send on their next tick.
					c.obligations.take()
					continue
				}
				if err := c.flushObligationReports(ctx, now); err != nil && c.logger != nil {
					c.logger.Warn("cluster: storage obligation batch apply failed; owners re-send on their next tick", "err", err)
				}
			}
		}
	}()
}

// ReportStorageObligations submits one owner report. On the leader it is
// queued for the next batch; elsewhere it is forwarded to the leader, which
// queues it there.
func (c *Cluster) ReportStorageObligations(ctx context.Context, report StorageObligationReport) error {
	report.Owed = normalizeOwed(report.Owed)
	return c.applyCommand(ctx, command{Op: opReportStorageObligations, ObligationReports: []StorageObligationReport{report}})
}

// StorageObligations serves the job view from the local FSM. The expected
// reporters are the members gossip reports alive that can own sandboxes.
func (c *Cluster) StorageObligations(context.Context) ([]StorageObligationView, error) {
	if c == nil || c.fsm == nil {
		return nil, nil
	}
	var expected []string
	if c.gossip != nil {
		for _, m := range c.gossip.members() {
			if m.Alive && m.NodeID != "" && CanOwnSandboxRole(m.Role) {
				expected = append(expected, m.NodeID)
			}
		}
	}
	sort.Strings(expected)
	return c.fsm.storageObligationViews(expected, time.Now()), nil
}

// ReportStorageObligations submits one owner report through the control plane.
func (a *Agent) ReportStorageObligations(ctx context.Context, report StorageObligationReport) error {
	report.Owed = normalizeOwed(report.Owed)
	return a.applyCommand(ctx, command{Op: opReportStorageObligations, ObligationReports: []StorageObligationReport{report}})
}

// StorageObligations asks one control-plane server for the view.
func (a *Agent) StorageObligations(ctx context.Context) ([]StorageObligationView, error) {
	var resp StorageObligationsResponse
	if err := a.doControlPlaneJSON(ctx, http.MethodGet, PublicInternalStorageObligationsPath, PublicInternalStorageObligationsPath, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Obligations, nil
}
