package cluster

import (
	"container/heap"
	"context"
	"errors"
	"expvar"
	"fmt"
	"math"
	"sort"
	"strings"
	"unicode"
)

// Cut-off shares (plans/managed-sandbox-plane.md Phase 3 item 6; the
// cut-off design note, 2.2 and 9.3). The create control's grant
// (fsm_create_control.go) is a budget for creates a remote cell's
// gateways may make while they are cut off from the cell. The leader hands
// it out in shares, one per gateway holder key, and the FSM keeps every
// part of it that may have been spent:
//
//   - issued[holder]: a share that is out, counted in full;
//   - unknown[share_seq]: a share that expired without an ack, so its spend
//     is not known, counted in full;
//   - unsettled[(id, incarnation)]: a record an ack reported, which has no
//     final outcome yet.
//
// U, the sum of the three, never passes the grant after an issue, and acks
// and expiries never raise it, so real spend <= U <= grant (2.2's proof).
// Amounts are integers (milli-vCPU), so U is exact on every replica.
//
// Every op is proposed only by the leader (applyLeaderOnlyOp; the forward
// path refuses them), gated on cutoffSharesFSMOpsVersion, and its apply
// reads only the command and the FSM. This file is the ledger and its ops;
// the link side (holder keys, the session answer, when the leader proposes
// what) comes with the gateway's part. Until then nothing proposes these
// ops, so a cell's ledger stays empty.

const (
	opIssueCutoffShare  opCode = 66 // give a holder a share of the grant
	opAckCutoffShare    opCode = 67 // a holder returned its share, with its records
	opExpireCutoffShare opCode = 68 // a share's life surely ran out with no ack
	opCutoffWindow      opCode = 69 // open, mark or close the cut-off window (fsm_cutoff_window.go)

	// cutoffSharesFSMOpsVersion is the build that applies the share and
	// window ops.
	cutoffSharesFSMOpsVersion = 40

	// cutoffHolderIDLen is a holder id's length: the first 16 bytes of
	// SHA-256 of the holder's public key, in hex (2.2).
	cutoffHolderIDLen = 32
	// The ids in a share and its records are at most what the cluster
	// makes, as an ack carries thousands of them in one entry: a node id
	// (a gateway, a worker) at models.ValidClusterNodeID's 128 bytes, a
	// sandbox id at models.ValidateSandboxID's 128, and an incarnation id
	// at the 64 hex of auditlog.LocalIncarnationID (cluster.MintIncarnationID
	// makes 32).
	maxCutoffNodeIDLen        = 128
	maxCutoffSandboxIDLen     = 128
	maxCutoffIncarnationIDLen = 64
	maxCutoffRecordMilliCPU   = maxCutoffGrantVCPU * 1000

	// maxCutoffShareSandboxes caps one share. An ack carries every record
	// of its share in one Raft entry: about 184 bytes a record with the
	// ids the cluster makes, and 433 bytes (4.13 MiB an ack at this cap)
	// with every id at its limit (TestCutoffSharesAtSize). With no cap a
	// share could be most of a 1,000,000-sandbox grant, a 175 MiB entry.
	maxCutoffShareSandboxes = 10_000
)

var (
	// ErrCutoffShareInvalid is a share op the rules refuse as malformed.
	ErrCutoffShareInvalid = errors.New("cluster: cut-off share op refused")
	// errCutoffShareOpNotForwardable refuses the share and window ops on
	// the generic forward path: only this leader's code proposes them.
	errCutoffShareOpNotForwardable = errors.New("cluster: cut-off shares are written only by the leader")

	// cutoffSharesGauge is aerolvm_cutoff_shares{key=state}: the sandboxes
	// counted as issued, unknown and unsettled, and the register op's
	// stored outcomes. Every server applies the same log, so any server
	// answers.
	cutoffSharesGauge     = expvar.NewMap("aerolvm_cutoff_shares")
	cutoffSharesIssued    = new(expvar.Int)
	cutoffSharesUnknown   = new(expvar.Int)
	cutoffSharesUnsettled = new(expvar.Int)
	cutoffSharesOutcomes  = new(expvar.Int)
)

func init() {
	cutoffSharesGauge.Set("issued", cutoffSharesIssued)
	cutoffSharesGauge.Set("unknown", cutoffSharesUnknown)
	cutoffSharesGauge.Set("unsettled", cutoffSharesUnsettled)
	cutoffSharesGauge.Set("outcomes", cutoffSharesOutcomes)
}

// isCutoffShareOp names the cut-off ops: only the leader proposes them, and
// the forward path refuses them all (client.go).
func isCutoffShareOp(op opCode) bool {
	switch op {
	case opIssueCutoffShare, opAckCutoffShare, opExpireCutoffShare, opCutoffWindow, opRegisterCutoff:
		return true
	}
	return false
}

// CutoffAmount is a part of the grant. vCPU is kept in milli-vCPU, so sums
// are exact and every replica gets the same U.
type CutoffAmount struct {
	Sandboxes int64 `json:"sandboxes"`
	MilliCPU  int64 `json:"milli_vcpu"`
	MemoryMB  int64 `json:"memory_mb"`
}

func (a CutoffAmount) add(b CutoffAmount) CutoffAmount {
	return CutoffAmount{Sandboxes: a.Sandboxes + b.Sandboxes, MilliCPU: a.MilliCPU + b.MilliCPU, MemoryMB: a.MemoryMB + b.MemoryMB}
}

func (a CutoffAmount) sub(b CutoffAmount) CutoffAmount {
	return CutoffAmount{Sandboxes: a.Sandboxes - b.Sandboxes, MilliCPU: a.MilliCPU - b.MilliCPU, MemoryMB: a.MemoryMB - b.MemoryMB}
}

// min is the smaller of a and b in each resource.
func (a CutoffAmount) min(b CutoffAmount) CutoffAmount {
	return CutoffAmount{Sandboxes: min(a.Sandboxes, b.Sandboxes), MilliCPU: min(a.MilliCPU, b.MilliCPU), MemoryMB: min(a.MemoryMB, b.MemoryMB)}
}

// within reports whether a is at most b in every resource.
func (a CutoffAmount) within(b CutoffAmount) bool {
	return a.Sandboxes <= b.Sandboxes && a.MilliCPU <= b.MilliCPU && a.MemoryMB <= b.MemoryMB
}

// usable reports whether a share of a could make at least one create.
func (a CutoffAmount) usable() bool {
	return a.Sandboxes >= 1 && a.MilliCPU >= 1 && a.MemoryMB >= 1
}

// View is the amount as the API shows it, in the grant's units.
func (a CutoffAmount) View() CutoffAmountView {
	return CutoffAmountView{Sandboxes: a.Sandboxes, VCPU: float64(a.MilliCPU) / 1000, MemoryMB: a.MemoryMB}
}

// CutoffAmountView is an amount in the grant's units (vCPU, not milli).
type CutoffAmountView struct {
	Sandboxes int64   `json:"sandboxes"`
	VCPU      float64 `json:"vcpu"`
	MemoryMB  int64   `json:"memory_mb"`
}

// grantAmount is the grant as an amount. The vCPU round is one multiply
// and a round, so every replica and architecture gets the same integer.
func grantAmount(g CutoffGrant) CutoffAmount {
	return CutoffAmount{Sandboxes: int64(g.Sandboxes), MilliCPU: int64(math.Round(g.VCPU * 1000)), MemoryMB: int64(g.MemoryMB)}
}

// CutoffShare is a share of the grant, issued to one holder key.
// ShareSeq is the Raft index of the issue, so it only goes up, per holder
// and across holders.
type CutoffShare struct {
	HolderID  string       `json:"holder_id"`
	GatewayID string       `json:"gateway_id"`
	GrantID   uint64       `json:"grant_id"`
	ShareSeq  uint64       `json:"share_seq"`
	Amount    CutoffAmount `json:"amount"`
}

// CutoffShareRecord is one create a gateway made from a share, as its ack
// reports it: one sandbox, made on WorkerID.
type CutoffShareRecord struct {
	SandboxID     string       `json:"sandbox_id"`
	IncarnationID string       `json:"incarnation_id"`
	WorkerID      string       `json:"worker_id"`
	Amount        CutoffAmount `json:"amount"`
}

// CutoffUnsettledRecord is a record an ack reported, with the share it
// was made from (2.2: holder and share_seq), until it has a final outcome.
type CutoffUnsettledRecord struct {
	CutoffShareRecord
	HolderID string `json:"holder_id"`
	ShareSeq uint64 `json:"share_seq"`
}

func cutoffRecordKey(sandboxID, incarnationID string) string {
	return sandboxID + "\x00" + incarnationID
}

// cutoffUnsettledEntry is an unsettled record and its map key, with one
// string allocation: the key holds both ids, and the record's ids are
// slices of it. ids interns worker and holder ids, which a few nodes share
// across many records. unsettled can hold a grant's worth of records on
// every server until they settle, so its bytes per record matter
// (TestCutoffSharesAtSize).
func cutoffUnsettledEntry(r CutoffShareRecord, holderID string, shareSeq uint64, ids map[string]string) (string, CutoffUnsettledRecord) {
	key := cutoffRecordKey(r.SandboxID, r.IncarnationID)
	r.SandboxID, r.IncarnationID = key[:len(r.SandboxID)], key[len(r.SandboxID)+1:]
	r.WorkerID = cutoffIntern(ids, r.WorkerID)
	return key, CutoffUnsettledRecord{CutoffShareRecord: r, HolderID: cutoffIntern(ids, holderID), ShareSeq: shareSeq}
}

func cutoffIntern(ids map[string]string, s string) string {
	if v, ok := ids[s]; ok {
		return v
	}
	ids[s] = s
	return s
}

// CutoffShareCommand carries the share ops. An issue names the holder,
// its gateway, the grant (GrantID) and the leader's target amount; an ack
// and an expiry name the holder and the share (ShareSeq), and an ack the
// records made from it. A return on shutdown is an ack like any other.
type CutoffShareCommand struct {
	HolderID  string              `json:"holder_id"`
	GatewayID string              `json:"gateway_id,omitempty"`
	GrantID   uint64              `json:"grant_id,omitempty"`
	ShareSeq  uint64              `json:"share_seq,omitempty"`
	Amount    CutoffAmount        `json:"amount,omitzero"`
	Records   []CutoffShareRecord `json:"records,omitempty"`
}

// Why a share op changed nothing. Each is judged in log order from the
// FSM alone, so every replica gives the same answer; none is an error.
const (
	cutoffRefusedNoGrant        = "no_grant"         // issue: no grant
	cutoffRefusedPaused         = "paused"           // issue: creates are paused
	cutoffRefusedStaleGrant     = "stale_grant"      // issue: the grant changed since the leader read it
	cutoffRefusedHolderHasShare = "holder_has_share" // issue: the holder holds a share (Share names it)
	cutoffRefusedNoRoom         = "no_room"          // issue: U leaves no usable share
	cutoffRefusedNoShare        = "no_share"         // ack, expire: the holder holds no such share
	cutoffRefusedOverShare      = "over_share"       // ack: the records add up to more than the share
	cutoffRefusedRecordKnown    = "record_known"     // ack: a record is listed twice, or already unsettled
)

// cutoffShareApplyResult is a share op's FSM answer.
type cutoffShareApplyResult struct {
	Changed bool
	Refused string
	Share   CutoffShare
}

// cutoffLedger is the FSM's ledger (snapshotted). Maps are made on first
// write; a nil map reads as empty.
type cutoffLedger struct {
	issued      map[string]CutoffShare           // by holder id
	unknown     map[uint64]CutoffShare           // by share_seq
	unsettled   map[string]CutoffUnsettledRecord // by cutoffRecordKey
	outstanding CutoffAmount                     // U
	window      cutoffWindow
	// outcomes are the register op's stored answers, by cutoffRecordKey
	// (fsm_cutoff_register.go).
	outcomes map[string]CutoffStoredOutcome
	// issuedSandboxes and unknownSandboxes are the sandboxes of issued and
	// of unknown, kept as each op changes them, so the gauges after an apply
	// read two numbers instead of every share (#2112): with small shares,
	// unknown can hold 100,000 of them. Derived, like outstanding: never in
	// a snapshot, and counted again on restore.
	issuedSandboxes, unknownSandboxes int64
}

func validCutoffHolderID(id string) bool {
	if len(id) != cutoffHolderIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validCutoffName(s string, maxLen int) bool {
	return s != "" && len(s) <= maxLen && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

func (r CutoffShareRecord) validate() error {
	switch {
	case !validCutoffName(r.SandboxID, maxCutoffSandboxIDLen) || !validCutoffName(r.IncarnationID, maxCutoffIncarnationIDLen):
		return fmt.Errorf("%w: a record needs a sandbox id and an incarnation", ErrCutoffShareInvalid)
	case !validCutoffName(r.WorkerID, maxCutoffNodeIDLen):
		return fmt.Errorf("%w: a record needs its worker", ErrCutoffShareInvalid)
	case r.Amount.Sandboxes != 1 || r.Amount.MilliCPU < 0 || r.Amount.MilliCPU > maxCutoffRecordMilliCPU ||
		r.Amount.MemoryMB < 0 || r.Amount.MemoryMB > maxCutoffGrantMemoryMB:
		return fmt.Errorf("%w: a record is one sandbox with its vCPU and memory", ErrCutoffShareInvalid)
	}
	return nil
}

func (cmd *CutoffShareCommand) validate(op opCode) error {
	if cmd == nil || !validCutoffHolderID(cmd.HolderID) {
		return fmt.Errorf("%w: no holder id", ErrCutoffShareInvalid)
	}
	switch op {
	case opIssueCutoffShare:
		if !validCutoffName(cmd.GatewayID, maxCutoffNodeIDLen) || cmd.GrantID == 0 || !cmd.Amount.usable() || len(cmd.Records) > 0 {
			return fmt.Errorf("%w: an issue needs a gateway, a grant and an amount", ErrCutoffShareInvalid)
		}
	case opAckCutoffShare:
		if cmd.ShareSeq == 0 {
			return fmt.Errorf("%w: an ack needs the share", ErrCutoffShareInvalid)
		}
		for _, r := range cmd.Records {
			if err := r.validate(); err != nil {
				return err
			}
		}
	case opExpireCutoffShare:
		if cmd.ShareSeq == 0 || len(cmd.Records) > 0 {
			return fmt.Errorf("%w: an expiry needs the share and no records", ErrCutoffShareInvalid)
		}
	}
	return nil
}

func (f *placementFSM) applyCutoffShareOpLocked(cmd command, index uint64) any {
	c := cmd.CutoffShare
	if err := c.validate(cmd.Op); err != nil {
		return err
	}
	var res cutoffShareApplyResult
	switch cmd.Op {
	case opIssueCutoffShare:
		res = f.issueCutoffShareLocked(*c, index)
	case opAckCutoffShare:
		res = f.ackCutoffShareLocked(*c, index)
	default:
		res = f.expireCutoffShareLocked(*c, index)
	}
	if res.Changed {
		f.setCutoffSharesGaugesLocked()
	}
	return res
}

// issueCutoffShareLocked gives a holder that holds no share a share of the
// live grant: the leader's target, lowered to what U leaves. The leader
// checked the same before it proposed; apply checks again in log order,
// so two racing issues can never pass the grant.
func (f *placementFSM) issueCutoffShareLocked(c CutoffShareCommand, index uint64) cutoffShareApplyResult {
	l := &f.cutoff
	cc := f.createControl
	switch {
	case cc.Grant == nil:
		return cutoffShareApplyResult{Refused: cutoffRefusedNoGrant}
	case cc.Paused:
		return cutoffShareApplyResult{Refused: cutoffRefusedPaused}
	case c.GrantID != cc.GrantID:
		return cutoffShareApplyResult{Refused: cutoffRefusedStaleGrant}
	}
	if held, ok := l.issued[c.HolderID]; ok {
		// A retried issue whose answer was lost gets the share it made.
		return cutoffShareApplyResult{Refused: cutoffRefusedHolderHasShare, Share: held}
	}
	amount := c.Amount.min(grantAmount(*cc.Grant).sub(l.outstanding))
	if amount.Sandboxes > maxCutoffShareSandboxes {
		// vCPU and memory are lowered by the same ratio, so a capped share
		// does not hold budget its sandboxes cannot use. Integer math, as
		// U is; amounts are at most a grant's, so nothing overflows.
		amount = CutoffAmount{Sandboxes: maxCutoffShareSandboxes,
			MilliCPU: amount.MilliCPU * maxCutoffShareSandboxes / amount.Sandboxes,
			MemoryMB: amount.MemoryMB * maxCutoffShareSandboxes / amount.Sandboxes}
	}
	if !amount.usable() {
		return cutoffShareApplyResult{Refused: cutoffRefusedNoRoom}
	}
	share := CutoffShare{HolderID: c.HolderID, GatewayID: c.GatewayID, GrantID: c.GrantID, ShareSeq: index, Amount: amount}
	if l.issued == nil {
		l.issued = make(map[string]CutoffShare)
	}
	l.issued[c.HolderID] = share
	l.issuedSandboxes += amount.Sandboxes
	l.outstanding = l.outstanding.add(amount)
	return cutoffShareApplyResult{Changed: true, Share: share}
}

// ackCutoffShareLocked takes a holder's return: the share leaves issued,
// and the records made from it go to unsettled. The gateway wrote
// "returned" before it sent the ack, and could not spend past the share,
// so records over the share are refused and U never grows. Records mean a
// cut happened, so the window opens (or is marked) in the same apply: no
// delete can fall between the ack and the leader's open.
func (f *placementFSM) ackCutoffShareLocked(c CutoffShareCommand, index uint64) cutoffShareApplyResult {
	l := &f.cutoff
	share, ok := l.issued[c.HolderID]
	if !ok || share.ShareSeq != c.ShareSeq {
		return cutoffShareApplyResult{Refused: cutoffRefusedNoShare}
	}
	// spent is every record, for the over-share check; open is what stays
	// unsettled. A record a worker registered before this ack already has
	// its outcome (16.1, P3-1), so it is settled and never re-enters
	// unsettled.
	var spent, open CutoffAmount
	seen := make(map[string]struct{}, len(c.Records))
	for _, r := range c.Records {
		key := cutoffRecordKey(r.SandboxID, r.IncarnationID)
		if _, dup := seen[key]; dup {
			return cutoffShareApplyResult{Refused: cutoffRefusedRecordKnown, Share: share}
		}
		if _, known := l.unsettled[key]; known {
			return cutoffShareApplyResult{Refused: cutoffRefusedRecordKnown, Share: share}
		}
		seen[key] = struct{}{}
		spent = spent.add(r.Amount)
		if _, decided := l.outcomes[key]; !decided {
			open = open.add(r.Amount)
		}
	}
	if !spent.within(share.Amount) {
		return cutoffShareApplyResult{Refused: cutoffRefusedOverShare, Share: share}
	}
	delete(l.issued, c.HolderID)
	l.issuedSandboxes -= share.Amount.Sandboxes
	l.outstanding = l.outstanding.sub(share.Amount).add(open)
	if len(c.Records) > 0 {
		ids := make(map[string]string)
		for _, r := range c.Records {
			if _, decided := l.outcomes[cutoffRecordKey(r.SandboxID, r.IncarnationID)]; decided {
				continue
			}
			if l.unsettled == nil {
				l.unsettled = make(map[string]CutoffUnsettledRecord, len(c.Records))
			}
			key, u := cutoffUnsettledEntry(r, share.HolderID, share.ShareSeq, ids)
			l.unsettled[key] = u
		}
		f.cutoffSawCutLocked(index)
	}
	return cutoffShareApplyResult{Changed: true, Share: share}
}

// expireCutoffShareLocked moves a share whose life surely ran out with no
// ack from issued to unknown, whole: U does not change. The leader proposes
// it only after life + 7 min with no sync from the holder, all of it under
// its own lead. An expiry means the holder was cut off, so the window
// opens (or is marked) in the same apply.
func (f *placementFSM) expireCutoffShareLocked(c CutoffShareCommand, index uint64) cutoffShareApplyResult {
	l := &f.cutoff
	share, ok := l.issued[c.HolderID]
	if !ok || share.ShareSeq != c.ShareSeq {
		return cutoffShareApplyResult{Refused: cutoffRefusedNoShare}
	}
	delete(l.issued, c.HolderID)
	if l.unknown == nil {
		l.unknown = make(map[uint64]CutoffShare)
	}
	l.unknown[share.ShareSeq] = share
	l.issuedSandboxes -= share.Amount.Sandboxes
	l.unknownSandboxes += share.Amount.Sandboxes
	f.cutoffSawCutLocked(index)
	return cutoffShareApplyResult{Changed: true, Share: share}
}

// setCutoffSharesGaugesLocked runs after every apply that changes the
// ledger, under the FSM lock, so it reads only the running sums and the
// maps' lengths.
func (f *placementFSM) setCutoffSharesGaugesLocked() {
	cutoffSharesIssued.Set(f.cutoff.issuedSandboxes)
	cutoffSharesUnknown.Set(f.cutoff.unknownSandboxes)
	cutoffSharesUnsettled.Set(int64(len(f.cutoff.unsettled)))
	cutoffSharesOutcomes.Set(int64(len(f.cutoff.outcomes)))
}

// CutoffSharesStatus is the ledger as GET /v1/cluster/create-control shows
// it: the shares out (issued, or expired with their spend unknown) and U.
// Shares lists at most maxCutoffShareViews of them, the oldest first;
// SharesIssued and SharesUnknown count them all.
type CutoffSharesStatus struct {
	Shares          []CutoffShareView  `json:"shares,omitempty"`
	SharesIssued    int                `json:"shares_issued,omitempty"`
	SharesUnknown   int                `json:"shares_unknown,omitempty"`
	SharesTruncated bool               `json:"shares_truncated,omitempty"`
	Outstanding     *CutoffOutstanding `json:"outstanding,omitempty"`
}

// maxCutoffShareViews caps the shares one GET lists (#2112). With small
// shares the ledger can hold 100,000, which a GET listed and sorted whole.
// The counts and U cover every share; the list is for reading, not for
// adding up.
const maxCutoffShareViews = 1000

// CutoffShareView is one share, with its state: "issued" or "unknown".
type CutoffShareView struct {
	State     string           `json:"state"`
	HolderID  string           `json:"holder_id"`
	GatewayID string           `json:"gateway_id"`
	GrantID   uint64           `json:"grant_id"`
	ShareSeq  uint64           `json:"share_seq"`
	Amount    CutoffAmountView `json:"amount"`
}

// CutoffOutstanding is U, the part of the grant that may have been spent,
// and how many reported creates have no final outcome yet.
type CutoffOutstanding struct {
	CutoffAmountView
	UnsettledRecords int `json:"unsettled_records"`
}

// cutoffSharesStatusLocked is the ledger's view: the oldest
// maxCutoffShareViews shares in issue order, and the counts of all. A
// ledger never written answers nothing, so a cell that never used it
// answers GET as before.
func (f *placementFSM) cutoffSharesStatusLocked() CutoffSharesStatus {
	l := f.cutoff
	if len(l.issued) == 0 && len(l.unknown) == 0 && len(l.unsettled) == 0 {
		return CutoffSharesStatus{}
	}
	oldest := oldestCutoffShares(l, maxCutoffShareViews)
	shares := make([]CutoffShareView, 0, len(oldest))
	for _, s := range oldest {
		state := "issued"
		if u, ok := l.unknown[s.ShareSeq]; ok && u.HolderID == s.HolderID {
			state = "unknown"
		}
		shares = append(shares, CutoffShareView{State: state, HolderID: s.HolderID, GatewayID: s.GatewayID,
			GrantID: s.GrantID, ShareSeq: s.ShareSeq, Amount: s.Amount.View()})
	}
	return CutoffSharesStatus{Shares: shares, SharesIssued: len(l.issued), SharesUnknown: len(l.unknown),
		SharesTruncated: len(shares) < len(l.issued)+len(l.unknown),
		Outstanding:     &CutoffOutstanding{CutoffAmountView: l.outstanding.View(), UnsettledRecords: len(l.unsettled)}}
}

// oldestCutoffShares is the k shares (issued and unknown) with the lowest
// ShareSeq, in that order. It keeps the k in a max-heap as it reads the
// shares once, so a large ledger costs one read and no sort of it.
func oldestCutoffShares(l cutoffLedger, k int) []CutoffShare {
	h := cutoffShareMaxHeap(make([]CutoffShare, 0, min(k, len(l.issued)+len(l.unknown))))
	offer := func(s CutoffShare) {
		switch {
		case len(h) < k:
			heap.Push(&h, s)
		case k > 0 && s.ShareSeq < h[0].ShareSeq:
			h[0] = s
			heap.Fix(&h, 0)
		}
	}
	for _, s := range l.issued {
		offer(s)
	}
	for _, s := range l.unknown {
		offer(s)
	}
	out := []CutoffShare(h)
	sort.Slice(out, func(i, j int) bool { return out[i].ShareSeq < out[j].ShareSeq })
	return out
}

// cutoffShareMaxHeap is a container/heap with the highest ShareSeq on top.
type cutoffShareMaxHeap []CutoffShare

func (h cutoffShareMaxHeap) Len() int           { return len(h) }
func (h cutoffShareMaxHeap) Less(i, j int) bool { return h[i].ShareSeq > h[j].ShareSeq }
func (h cutoffShareMaxHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *cutoffShareMaxHeap) Push(x any)        { *h = append(*h, x.(CutoffShare)) }
func (h *cutoffShareMaxHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// cutoffStatus is the ledger and, while it is open, the window, for the
// API.
func (f *placementFSM) cutoffStatus() (CutoffSharesStatus, *CutoffWindowStatus) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	st := f.cutoffSharesStatusLocked()
	if !f.cutoff.window.open {
		return st, nil
	}
	w := f.cutoffWindowStatusLocked()
	return st, &w
}

// proposeCutoffOp writes one share or window op on the leader, once every
// server applies it. The link side calls it; nothing else does.
func (c *Cluster) proposeCutoffOp(ctx context.Context, cmd command) (any, error) {
	if !isCutoffShareOp(cmd.Op) {
		return nil, fmt.Errorf("%w: op %d is not a cut-off op", ErrCutoffShareInvalid, cmd.Op)
	}
	if !c.IsLeader() {
		return nil, ErrNotLeader
	}
	gate, what := cutoffSharesFSMOpsVersion, "cut-off shares"
	if cmd.Op == opRegisterCutoff {
		gate, what = cutoffRegisterFSMOpsVersion, "cut-off registration"
	}
	if err := c.raftServersSupport(gate, what); err != nil {
		return nil, err
	}
	return c.applyLeaderOnlyOp(ctx, cmd)
}

// proposeCutoffShare writes an issue, ack or expiry and answers its result.
func (c *Cluster) proposeCutoffShare(ctx context.Context, op opCode, sc CutoffShareCommand) (cutoffShareApplyResult, error) {
	res, err := c.proposeCutoffOp(ctx, command{Op: op, CutoffShare: &sc})
	if err != nil {
		return cutoffShareApplyResult{}, err
	}
	r, ok := res.(cutoffShareApplyResult)
	if !ok {
		return cutoffShareApplyResult{}, fmt.Errorf("cluster: cut-off share apply answered %T", res)
	}
	return r, nil
}

// cutoffLedgerSnapshot is the ledger in a snapshot, in a stable order.
type cutoffLedgerSnapshot struct {
	Issued    []CutoffShare
	Unknown   []CutoffShare
	Unsettled []CutoffUnsettledRecord
	Window    cutoffWindowSnapshot
	// Outcomes is written only once a register op has stored one, so a
	// snapshot before it keeps its bytes.
	Outcomes []CutoffStoredOutcome `json:",omitempty"`
}

// cutoffSnapshotLocked is the ledger for a snapshot: nil for one never
// written and a closed, empty window, so a cell that never used cut-off
// shares writes the snapshot it wrote before.
func (f *placementFSM) cutoffSnapshotLocked() *cutoffLedgerSnapshot {
	l := &f.cutoff
	w, used := f.cutoffWindowSnapshotLocked()
	if len(l.issued) == 0 && len(l.unknown) == 0 && len(l.unsettled) == 0 && len(l.outcomes) == 0 && !used {
		return nil
	}
	s := &cutoffLedgerSnapshot{Window: w, Outcomes: f.cutoffOutcomesSnapshotLocked()}
	for _, sh := range l.issued {
		s.Issued = append(s.Issued, sh)
	}
	sort.Slice(s.Issued, func(i, j int) bool { return s.Issued[i].ShareSeq < s.Issued[j].ShareSeq })
	for _, sh := range l.unknown {
		s.Unknown = append(s.Unknown, sh)
	}
	sort.Slice(s.Unknown, func(i, j int) bool { return s.Unknown[i].ShareSeq < s.Unknown[j].ShareSeq })
	s.Unsettled = make([]CutoffUnsettledRecord, 0, len(l.unsettled))
	for _, r := range l.unsettled {
		s.Unsettled = append(s.Unsettled, r)
	}
	// By (id, incarnation), with no key built per comparison.
	sort.Slice(s.Unsettled, func(i, j int) bool {
		a, b := &s.Unsettled[i], &s.Unsettled[j]
		return a.SandboxID < b.SandboxID || a.SandboxID == b.SandboxID && a.IncarnationID < b.IncarnationID
	})
	return s
}

// restoreCutoffLocked loads the ledger from a snapshot (nil: none) and
// counts U again from its entries.
func (f *placementFSM) restoreCutoffLocked(s *cutoffLedgerSnapshot) {
	f.cutoff = cutoffLedger{}
	if s != nil {
		l := &f.cutoff
		for _, sh := range s.Issued {
			if l.issued == nil {
				l.issued = make(map[string]CutoffShare, len(s.Issued))
			}
			l.issued[sh.HolderID] = sh
			l.issuedSandboxes += sh.Amount.Sandboxes
			l.outstanding = l.outstanding.add(sh.Amount)
		}
		for _, sh := range s.Unknown {
			if l.unknown == nil {
				l.unknown = make(map[uint64]CutoffShare, len(s.Unknown))
			}
			l.unknown[sh.ShareSeq] = sh
			l.unknownSandboxes += sh.Amount.Sandboxes
			l.outstanding = l.outstanding.add(sh.Amount)
		}
		ids := make(map[string]string)
		for _, r := range s.Unsettled {
			if l.unsettled == nil {
				l.unsettled = make(map[string]CutoffUnsettledRecord, len(s.Unsettled))
			}
			key, u := cutoffUnsettledEntry(r.CutoffShareRecord, r.HolderID, r.ShareSeq, ids)
			l.unsettled[key] = u
			l.outstanding = l.outstanding.add(r.Amount)
		}
		f.restoreCutoffWindowLocked(s.Window)
		f.restoreCutoffOutcomesLocked(s.Outcomes)
	}
	f.setCutoffSharesGaugesLocked()
	f.setCutoffWindowGaugesLocked()
}
