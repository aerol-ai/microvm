package cluster

import (
	"errors"
	"expvar"
	"fmt"

	"github.com/aerol-ai/microvm/internal/cutoffheld"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Cut-off shares on the link (plans/managed-sandbox-plane.md Phase 3 item
// 6; the cut-off design note, 2.2). The FSM keeps the ledger
// (fsm_cutoff_shares.go); this file is what the gateway and the leader say
// to each other about it, on the sync exchange they already run
// (link_sync.go):
//
//	gateway ── sync ──► LinkReport.Cutoff: its holder id, whether its
//	                    operator opted out, its build, and the share it
//	                    holds (with its records once it has returned it)
//	leader  ◄── OK ──── linkSessionAnswer.Cutoff: the holder's share, a
//	                    request to return it, or word that its return
//	                    was acked
//
// Invariant S1 (2.2): a gateway takes a share only from the leader, on
// the gateway's own link session to it, and a share is never relayed. So
// the share is not a field of LinkInfo, which every copy of link state
// holds (the gateway's linkInfoBook, a worker's view from an entry). It
// rides only in linkSessionAnswer, which the sync loop reads and nothing
// keeps: the type system keeps a share from being passed on. The same
// holds for a return and an ack (round 3, P3-4).

// maxCutoffLinkShareSandboxes caps the share the leader asks for. It is
// the leader's own bound, lower than the FSM's maxCutoffShareSandboxes,
// so it needs no FSM change: the issue's amount is the most apply hands
// out. It bounds a return's records, which ride in one sync report:
// at the longest ids the cluster makes, 4,000 records are about 1.8 MB,
// under half of linkMaxSyncBytes, so the member list keeps the other
// half (TestCutoffLinkReturnFitsTheSync). A larger share would need its
// return paged across syncs.
const maxCutoffLinkShareSandboxes = 4_000

// cutoffShareRefusals is aerolvm_cutoff_shares_refused_total{key=reason}:
// cut-off answers a gateway dropped. not_leader: the answer came from a
// node that does not name itself leader; peer_mismatch: from a node other
// than the session's peer; not_session: through a path that is not a sync
// on this gateway's own session (a worker's entry); generation: a share
// issued under a generation this gateway has not confirmed. The share the
// gateway already holds stays.
var cutoffShareRefusals = expvar.NewMap("aerolvm_cutoff_shares_refused_total")

// LinkCutoffReport is the cut-off part of a gateway's sync report. A
// gateway sends it on every sync, outside the member list's hash, so a
// hash-only report carries it too.
type LinkCutoffReport struct {
	// HolderID names the gateway's holder key (cutoff_holder.go): a pod
	// that is replaced gets a new one.
	HolderID string `json:"holder_id"`
	// OptedOut is SB_CLUSTER_CUTOFF_CREATES=false: the leader gives this
	// holder no share (P3-8).
	OptedOut bool `json:"opted_out,omitempty"`
	// Build is the gateway's FSM op version, checked against the
	// data-plane floor (cutoffSharesFSMOpsVersion for now).
	Build int `json:"build,omitempty"`
	// Held is the share on the gateway's disk, if any.
	Held *LinkCutoffHeld `json:"held,omitempty"`
}

// LinkCutoffHeld is the share a gateway holds. Returned says the gateway
// wrote "returned" for it, so it never spends from it again: the leader
// acks it, with its records. Final marks a return on shutdown. Records go
// only to the leader's session, and only once returned.
type LinkCutoffHeld struct {
	Generation string `json:"generation,omitempty"`
	GrantID    uint64 `json:"grant_id"`
	ShareSeq   uint64 `json:"share_seq"`
	Returned   bool   `json:"returned,omitempty"`
	Final      bool   `json:"final,omitempty"`
	// Made is how many creates the gateway made from the share: above 0,
	// a cut happened, and the leader asks for the share back.
	Made int `json:"made,omitempty"`
	// Records are the holder's own list (cutoffheld): code in this package
	// can copy it here, never add to it.
	Records cutoffheld.Records[CutoffShareRecord] `json:"records,omitzero"`
}

// linkSessionAnswer is the sync answer on a link session: the LinkInfo
// every orchestrator node sends, and, from the leader only, the cut-off
// part. LinkInfo is embedded, so the JSON is LinkInfo's with one more
// key: a gateway from before reads the answer as it did, and a gateway
// reading an older node's answer finds no cut-off part.
type linkSessionAnswer struct {
	LinkInfo
	Cutoff *LinkCutoffAnswer `json:"cutoff,omitempty"`
}

// LinkCutoffAnswer is the leader's answer to one holder.
type LinkCutoffAnswer struct {
	// Share is the holder's current share, as the FSM holds it, with what
	// the gateway needs to spend from it.
	Share *LinkCutoffShare `json:"share,omitempty"`
	// Return asks the named holder to return the named share.
	Return *CutoffShareRef `json:"return,omitempty"`
	// Acked says the named share is no longer counted as issued: the
	// holder's return committed (or the share expired), so it may forget it.
	Acked *CutoffShareRef `json:"acked,omitempty"`
	// IssuePending says this leader proposed a share for the holder that
	// has not applied yet. Sent only to a holder that holds no share. A
	// stopping holder syncs on until the share comes and is handed back,
	// or the leader stops saying it (#2157). It is the leader's memory, not
	// the FSM's: a new leader does not know of an issue the old one
	// proposed, so after a leader change in that window the share is
	// handed back by the drain's sync loop, or expires.
	IssuePending bool `json:"issue_pending,omitempty"`
}

// LinkCutoffShare is a share as the leader hands it out: the FSM's share,
// the cell generation it was issued under (10.1), whether creates are
// paused, and the grant's life.
type LinkCutoffShare struct {
	CutoffShare
	Generation string `json:"generation"`
	Paused     bool   `json:"paused,omitempty"`
	// LifeSeconds is the grant's life. 0 means the grant was deleted: the
	// leader sends no life then, and the holder keeps the lowest life it
	// was told (takeShareLocked). Whatever spends from a share must read 0
	// as "spend nothing", never as "no limit" (#2157).
	LifeSeconds int `json:"life_seconds"`
}

// CutoffShareRef names one holder's share. share_seq only goes up per
// holder, but two holders may hold the same number, so a ref always names
// the holder too (round-3 review P3-4).
type CutoffShareRef struct {
	HolderID string `json:"holder_id"`
	ShareSeq uint64 `json:"share_seq"`
	// Generation is the cell generation of the named share, on a return or
	// an ack the leader sends. share_seq is a Raft index, and a restore puts
	// the index back below numbers the old history already used, so one
	// number can name a share from before the restore and one from after
	// it (10.1). A holder acts only on a ref that names its own share's
	// generation. "" comes from a leader of an older build, and names the
	// share by holder and share_seq alone, as before.
	Generation string `json:"generation,omitempty"`
}

// errCutoffLinkReport is a cut-off report the leader does not act on.
var errCutoffLinkReport = errors.New("cluster: cut-off report refused")

// validCutoffLinkRecord checks a record as the link carries it: the
// ledger's own rules, plus the cluster's id grammars, none of which JSON
// escapes. So a record's size on the wire is bounded by its ids' longest
// lengths, and a return of maxCutoffLinkShareSandboxes records fits the
// sync (TestCutoffLinkReturnFitsTheSync).
func validCutoffLinkRecord(r CutoffShareRecord) error {
	if err := r.validate(); err != nil {
		return err
	}
	if models.ValidateSandboxID(r.SandboxID) != nil || len(r.IncarnationID) > maxCutoffIncarnationIDLen ||
		models.ValidateSandboxID(r.IncarnationID) != nil || !models.ValidClusterNodeID(r.WorkerID) {
		return fmt.Errorf("%w: a record's ids are not the cluster's", errCutoffLinkReport)
	}
	return nil
}

// validate checks a report before the leader acts on it.
func (r *LinkCutoffReport) validate() error {
	switch {
	case r == nil || !validCutoffHolderID(r.HolderID):
		return fmt.Errorf("%w: no holder id", errCutoffLinkReport)
	case r.Build < 0:
		return fmt.Errorf("%w: a negative build", errCutoffLinkReport)
	case r.Held == nil:
		return nil
	case r.Held.ShareSeq == 0 || r.Held.GrantID == 0:
		return fmt.Errorf("%w: a held share needs its grant and share_seq", errCutoffLinkReport)
	case r.Held.Generation != "" && !validCellGenerationID(r.Held.Generation):
		return fmt.Errorf("%w: a held share's generation is malformed", errCutoffLinkReport)
	case r.Held.Records.Len() > 0 && !r.Held.Returned:
		return fmt.Errorf("%w: records come only with a returned share", errCutoffLinkReport)
	case r.Held.Records.Len() > maxCutoffLinkShareSandboxes || r.Held.Made < 0 || r.Held.Made > maxCutoffLinkShareSandboxes:
		return fmt.Errorf("%w: more records than any share", errCutoffLinkReport)
	}
	for _, rec := range r.Held.Records.Items() {
		if err := validCutoffLinkRecord(rec); err != nil {
			return err
		}
	}
	return nil
}

// cutoffShareRefused counts a dropped cut-off answer.
func cutoffShareRefused(reason string) {
	cutoffShareRefusals.Add(reason, 1)
}
