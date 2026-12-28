package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/pkg/models"
)

// Cut-off registration (Phase 3 item 6; the cut-off design note, 9.1, 9.2
// and 9.5): when the link returns, each sandbox a gateway made while cut
// off is put into the cell, or told why not, by one op that decides every
// row from FSM state alone.
//
// A command carries one of two forms:
//
//   - Rows: a worker's batch of journal rows. The worker's route (the
//     worker side, a later PR) hands them to the leader, which checks them
//     (RegisterCutoffRows) and proposes. Apply runs the decision table on
//     each row, stores its outcome under (id, incarnation), and settles the
//     record's spend out of the ledger.
//   - Keep: an admin's keep of one worker's copy after a restore (the
//     cell-generation note, 11.5; `aerolvm unplaced keep`). It is a
//     compare-and-set on what the admin saw in the list, and the only way a
//     copy from an older generation gets into the cell: a row of an older
//     generation in the worker form gets restore_hold and changes nothing.
//
// Only the leader proposes the op, and the forward path refuses it like the
// share ops (isCutoffShareOp), so no worker and no raw forward can send
// either form. The keep runs today: an admin's `aerolvm unplaced keep` of a
// held copy reaches KeepCutoffCopy through DecideUnplaced (keepHeldCopy,
// unplaced_decide.go). Nothing calls RegisterCutoffRows yet: the worker's
// route comes with the worker side, so no cell proposes the rows form
// until then.

const (
	// opRegisterCutoff is a placeholder op code: like the gate below it
	// takes the next free number at this change's merge turn.
	opRegisterCutoff opCode = 73 // put cut-off sandboxes into the cell, or an admin's keep

	// cutoffRegisterFSMOpsVersion is the build that applies
	// opRegisterCutoff and snapshots the stored outcomes. A placeholder:
	// the next free number on this branch; it moves to the next free one
	// on main when this merges.
	cutoffRegisterFSMOpsVersion = 45

	// maxCutoffRegisterRows and maxCutoffRegisterBytes bound one batch
	// (9.1): a worker drains its journal 100 rows at a time.
	maxCutoffRegisterRows  = 100
	maxCutoffRegisterBytes = 256 << 10
)

// The outcomes of the decision table (9.2), one per row. Each is stored
// under (id, incarnation), so a re-sent row gets its first answer.
const (
	CutoffOutcomeNotIssued           = "not_issued"           // 2b: the record's share was never issued to its gateway
	CutoffOutcomeDeleted             = "deleted"              // 3: this exact lifetime was deleted
	CutoffOutcomeDeletedInCut        = "deleted_in_cut"       // 4: deleted on its worker during the cut
	CutoffOutcomeLostToPlaced        = "lost_to_placed"       // 5: the id is a sandbox in the cell
	CutoffOutcomeLostToDeleted       = "lost_to_deleted"      // 5b: the id was deleted in the cut window
	CutoffOutcomeReplacedReservation = "replaced_reservation" // 6: took the place of a reservation that never became a sandbox
	CutoffOutcomeNameDropped         = "name_dropped"         // 7: placed without its name, which another sandbox holds
	CutoffOutcomeOverQuota           = "over_quota"           // 8: placed past its team's quota
	CutoffOutcomeRegistered          = "registered"           // 9: placed

	// CutoffOutcomeRestoreHold is a row of another generation: not stored
	// and not settled. The row goes to the restore flow; only an admin's
	// keep places it.
	CutoffOutcomeRestoreHold = "restore_hold"
)

// The answers to a keep. Every one but "kept" changes nothing.
const (
	CutoffKeepKept              = "kept"
	CutoffKeepGenerationChanged = "generation_changed" // the cell's generation is not the one the admin saw
	CutoffKeepRowChanged        = "row_changed"        // the row's version or incarnation is not the one the admin saw
	CutoffKeepDeleting          = "deleting"           // the row is being deleted
	CutoffKeepDeleted           = "deleted"            // the copy's own lifetime was deleted
	CutoffKeepOtherTenant       = "other_tenant"       // the row belongs to another tenant than the copy
)

// cutoffRegisterRefusedGeneration refuses a whole batch: the worker
// confirmed another generation id than the cell's current one (9.1). It
// changes nothing; the worker confirms the cell's id and sorts its rows
// again.
const cutoffRegisterRefusedGeneration = "generation_changed"

var (
	errCutoffRegisterInvalid = errors.New("cluster: invalid cut-off register command")

	// ErrCutoffGenerationPending answers a batch while this leader holds a
	// generation marker or its id differs from the batch's (9.1): the
	// worker retries once it has confirmed the cell's id.
	ErrCutoffGenerationPending = errors.New("cluster: cut-off registration waits for the cell generation")

	// The leader's answers, by outcome. The worker's own count of its rows
	// (aerolvm_cutoff_registrations_total, design note 12) comes with the
	// worker side.
	cutoffRegisterAnswers = expvar.NewMap("aerolvm_cutoff_register_answers_total")
	cutoffKeeps           = expvar.NewMap("aerolvm_cutoff_keeps_total")
)

// CutoffPlacementView is what a row needs to become a placement, as opPlace
// carries it. Spec is redacted like every spec in the log.
type CutoffPlacementView struct {
	OwnerAPIURL        string                       `json:"owner_api_url"`
	OwnerDataPlaneHost string                       `json:"owner_data_plane_host,omitempty"`
	OwnerRef           string                       `json:"owner_ref,omitempty"`
	Spec               *models.CreateSandboxRequest `json:"spec,omitempty"`
}

// CutoffRegisterRow is one journal row: one sandbox a gateway made from a
// share while cut off, on WorkerID. Generation is the one its record was
// signed under; "" is a record signed before the cell had an id.
type CutoffRegisterRow struct {
	SandboxID     string              `json:"sandbox_id"`
	IncarnationID string              `json:"incarnation_id"`
	WorkerID      string              `json:"worker_id"`
	GatewayID     string              `json:"gateway_id"`
	HolderID      string              `json:"holder_id"`
	ShareSeq      uint64              `json:"share_seq"`
	Generation    string              `json:"generation,omitempty"`
	Amount        CutoffAmount        `json:"amount"`
	DeletedInCut  bool                `json:"deleted_in_cut,omitempty"`
	View          CutoffPlacementView `json:"view"`
}

// CutoffRecordRef names one record.
type CutoffRecordRef struct {
	SandboxID     string `json:"sandbox_id"`
	IncarnationID string `json:"incarnation_id"`
}

// CutoffKeep is an admin's keep of the copy NodeID holds (11.5). Expect is
// what the admin saw in the list; any difference refuses the keep.
type CutoffKeep struct {
	SandboxID     string              `json:"sandbox_id"`
	NodeID        string              `json:"node_id"`
	IncarnationID string              `json:"incarnation_id"`
	View          CutoffPlacementView `json:"view"`
	Expect        CutoffKeepExpect    `json:"expect"`
}

// CutoffKeepExpect is the list's view of the row: the cell generation id,
// and the row's Version and incarnation (0 and "" when there was no row).
type CutoffKeepExpect struct {
	Generation    string `json:"generation"`
	Version       uint64 `json:"version"`
	IncarnationID string `json:"incarnation_id"`
}

// CutoffRegisterCommand carries opRegisterCutoff: Rows or Keep, never
// both. WorkerID is the batch's sender, from its mTLS identity: the leader
// writes it, every row names it, and a worker closes only its own rows.
// Generation is the id the worker confirmed. Closed lists rows the
// worker has closed, whose stored outcomes may go once their shares have
// settled. AuditExpiresUnix and AuditIndexMax are the leader's values for
// the deleted-lifecycle record a row deleted in the cut leaves, as opDelete
// carries them.
type CutoffRegisterCommand struct {
	WorkerID         string              `json:"worker_id,omitempty"`
	Generation       string              `json:"generation,omitempty"`
	Rows             []CutoffRegisterRow `json:"rows,omitempty"`
	Closed           []CutoffRecordRef   `json:"closed,omitempty"`
	AuditExpiresUnix int64               `json:"audit_expires_unix,omitempty"`
	AuditIndexMax    int64               `json:"audit_index_max,omitempty"`
	Keep             *CutoffKeep         `json:"keep,omitempty"`
}

// CutoffRowOutcome is one row's answer. Repeat marks a row that already had
// a stored outcome: the worker acts on it again. DecidedUnix is the apply
// time of the entry that decided it, the same on every answer, so the audit
// record written again for a re-sent row is the same record (9.4). A
// restore_hold answer has none.
type CutoffRowOutcome struct {
	SandboxID     string `json:"sandbox_id"`
	IncarnationID string `json:"incarnation_id"`
	Outcome       string `json:"outcome"`
	NameDropped   bool   `json:"name_dropped,omitempty"`
	OverQuota     bool   `json:"over_quota,omitempty"`
	Repeat        bool   `json:"repeat,omitempty"`
	DecidedUnix   int64  `json:"decided_unix,omitempty"`
}

// CutoffKeepResult is a keep's answer. NameDropped and OverQuota say how a
// kept new row was placed.
type CutoffKeepResult struct {
	Outcome     string `json:"outcome"`
	NameDropped bool   `json:"name_dropped,omitempty"`
	OverQuota   bool   `json:"over_quota,omitempty"`
}

// CutoffRegisterResult is opRegisterCutoff's FSM answer. Refused is set when
// the whole batch was refused, and then nothing changed.
type CutoffRegisterResult struct {
	Refused string             `json:"refused,omitempty"`
	Rows    []CutoffRowOutcome `json:"rows,omitempty"`
	Keep    *CutoffKeepResult  `json:"keep,omitempty"`
}

// unchangedForActionLog: a refused batch, or a refused keep, changed
// nothing (a keep's retry reads row_changed, so it writes no second
// event). A batch that is not refused writes its event: its rows store
// outcomes and its Closed refs may prune them. Decided with the op, at
// cutoffRegisterFSMOpsVersion (see actionLogUnchanged's replay rule).
func (r CutoffRegisterResult) unchangedForActionLog() bool {
	return r.Refused != "" || (r.Keep != nil && r.Keep.Outcome != CutoffKeepKept)
}

// CutoffStoredOutcome is one row's stored outcome, with the share its
// record came from, so retention can tell when that share has settled,
// and the worker that sent it, the only one that may close it.
type CutoffStoredOutcome struct {
	SandboxID     string `json:"sandbox_id"`
	IncarnationID string `json:"incarnation_id"`
	WorkerID      string `json:"worker_id"`
	Outcome       string `json:"outcome"`
	NameDropped   bool   `json:"name_dropped,omitempty"`
	OverQuota     bool   `json:"over_quota,omitempty"`
	HolderID      string `json:"holder_id"`
	ShareSeq      uint64 `json:"share_seq"`
	DecidedUnix   int64  `json:"decided_unix"`
}

func (v CutoffPlacementView) validate() error {
	if strings.TrimSpace(v.OwnerAPIURL) == "" {
		return fmt.Errorf("%w: a placement needs its owner's API URL", errCutoffRegisterInvalid)
	}
	if len(v.OwnerRef) > maxCutoffSandboxIDLen*2 || len(v.OwnerAPIURL) > 2048 || len(v.OwnerDataPlaneHost) > 2048 {
		return fmt.Errorf("%w: a placement field is too long", errCutoffRegisterInvalid)
	}
	if cutoffSpecCarriesSecrets(v.Spec) {
		return fmt.Errorf("%w: a placement's spec carries secrets; it must be redacted, as every spec in the log is", errCutoffRegisterInvalid)
	}
	// A name key must be the view's own owner's (name_key.go): a row may
	// never take, or block, another tenant's name.
	if v.Spec != nil && strings.HasPrefix(strings.TrimSpace(v.Spec.Name), models.SandboxNameOwnerPrefix) {
		if owner, _, ok := DecodeSandboxNameKey(v.Spec.Name); !ok || owner != strings.TrimSpace(v.OwnerRef) {
			return fmt.Errorf("%w: a placement's name is keyed for another owner", errCutoffRegisterInvalid)
		}
	}
	return nil
}

// cutoffViewKeyed is v with its spec's name written as the nameIndex key
// for v's owner, as every proposer writes it (name_key.go): a worker's
// store keeps the user's name. A name that came keyed is decoded first,
// so a key for another owner moves to v's own. A legacy name with the
// prefix that is no key is dropped: it could never be the owner's. Spec
// is copied, never changed in place.
func cutoffViewKeyed(v CutoffPlacementView) CutoffPlacementView {
	if v.Spec == nil {
		return v
	}
	plain := DecodeSpecName(*v.Spec)
	if strings.HasPrefix(strings.TrimSpace(plain.Name), models.SandboxNameOwnerPrefix) {
		plain.Name = ""
	}
	v.Spec = QualifySpecName(&plain, v.OwnerRef)
	return v
}

// cutoffSpecCarriesSecrets reports a spec with any field the service's
// RedactClusterSecrets clears: env, a registry password, a mount's
// credentials. A view has no secret handle and the log never holds a
// plaintext secret, so a copy registers with none.
func cutoffSpecCarriesSecrets(s *models.CreateSandboxRequest) bool {
	if s == nil {
		return false
	}
	if len(s.Env) > 0 || s.Registry != nil && s.Registry.Password != "" {
		return true
	}
	for _, m := range s.Mounts {
		if len(m.Credentials) > 0 {
			return true
		}
	}
	return false
}

func (r CutoffRegisterRow) validate() error {
	switch {
	case !validCutoffName(r.SandboxID, maxCutoffSandboxIDLen) || !validCutoffName(r.IncarnationID, maxCutoffIncarnationIDLen):
		return fmt.Errorf("%w: a row needs a sandbox id and an incarnation", errCutoffRegisterInvalid)
	case !validCutoffName(r.WorkerID, maxCutoffNodeIDLen) || !validCutoffName(r.GatewayID, maxCutoffNodeIDLen):
		return fmt.Errorf("%w: a row needs its worker and gateway", errCutoffRegisterInvalid)
	case !validCutoffHolderID(r.HolderID) || r.ShareSeq == 0:
		return fmt.Errorf("%w: a row needs its share", errCutoffRegisterInvalid)
	case r.Generation != "" && !validCellGenerationID(r.Generation):
		return fmt.Errorf("%w: a row's generation is not an id", errCutoffRegisterInvalid)
	case r.Amount.Sandboxes != 1 || r.Amount.MilliCPU < 0 || r.Amount.MemoryMB < 0 || r.Amount.MilliCPU > maxCutoffRecordMilliCPU:
		return fmt.Errorf("%w: a row is one sandbox", errCutoffRegisterInvalid)
	}
	if r.DeletedInCut {
		return nil
	}
	return r.View.validate()
}

func (k *CutoffKeep) validate() error {
	switch {
	case !validCutoffName(k.SandboxID, maxCutoffSandboxIDLen) || !validCutoffName(k.IncarnationID, maxCutoffIncarnationIDLen):
		return fmt.Errorf("%w: a keep needs a sandbox id and an incarnation", errCutoffRegisterInvalid)
	case !validCutoffName(k.NodeID, maxCutoffNodeIDLen):
		return fmt.Errorf("%w: a keep needs the node that holds the copy", errCutoffRegisterInvalid)
	case !validCellGenerationID(k.Expect.Generation):
		return fmt.Errorf("%w: a keep needs the generation the admin saw", errCutoffRegisterInvalid)
	case (k.Expect.Version == 0) != (k.Expect.IncarnationID == ""):
		return fmt.Errorf("%w: a keep expects a row (a version and an incarnation) or none", errCutoffRegisterInvalid)
	}
	return k.View.validate()
}

func (c *CutoffRegisterCommand) validate() error {
	if c == nil {
		return fmt.Errorf("%w: no command", errCutoffRegisterInvalid)
	}
	if c.Keep != nil {
		if len(c.Rows) > 0 || len(c.Closed) > 0 {
			return fmt.Errorf("%w: a keep carries no rows", errCutoffRegisterInvalid)
		}
		return c.Keep.validate()
	}
	if !validCellGenerationID(c.Generation) {
		return fmt.Errorf("%w: a batch needs the generation its worker confirmed", errCutoffRegisterInvalid)
	}
	if !validCutoffName(c.WorkerID, maxCutoffNodeIDLen) {
		return fmt.Errorf("%w: a batch needs its sender", errCutoffRegisterInvalid)
	}
	if len(c.Rows)+len(c.Closed) == 0 || len(c.Rows) > maxCutoffRegisterRows || len(c.Closed) > maxCutoffRegisterRows {
		return fmt.Errorf("%w: a batch has 1 to %d rows", errCutoffRegisterInvalid, maxCutoffRegisterRows)
	}
	seen := make(map[string]struct{}, len(c.Rows))
	for _, r := range c.Rows {
		if err := r.validate(); err != nil {
			return err
		}
		if r.WorkerID != c.WorkerID {
			return fmt.Errorf("%w: row %s names worker %q, not the sender", errCutoffRegisterInvalid, r.SandboxID, r.WorkerID)
		}
		key := cutoffRecordKey(r.SandboxID, r.IncarnationID)
		if _, dup := seen[key]; dup {
			return fmt.Errorf("%w: a row is listed twice", errCutoffRegisterInvalid)
		}
		seen[key] = struct{}{}
	}
	for _, ref := range c.Closed {
		if !validCutoffName(ref.SandboxID, maxCutoffSandboxIDLen) || !validCutoffName(ref.IncarnationID, maxCutoffIncarnationIDLen) {
			return fmt.Errorf("%w: a closed row needs a sandbox id and an incarnation", errCutoffRegisterInvalid)
		}
	}
	return nil
}

// applyCutoffRegisterLocked runs one register command in log order.
func (f *placementFSM) applyCutoffRegisterLocked(cmd command, log *raft.Log, now int64) any {
	c := cmd.CutoffRegister
	if err := c.validate(); err != nil {
		return err
	}
	if c.Keep != nil {
		res, err := f.keepCutoffCopyLocked(*c.Keep, log, now)
		if err != nil {
			return err
		}
		return CutoffRegisterResult{Keep: &res}
	}
	cur, ok := f.cellGenerationCurrentLocked()
	if !ok || cur.ID != c.Generation {
		return CutoffRegisterResult{Refused: cutoffRegisterRefusedGeneration}
	}
	// Checked before any row changes anything, so a refused batch leaves
	// the FSM as it was.
	if err := f.cutoffClosedByOtherLocked(c.WorkerID, c.Closed); err != nil {
		return err
	}
	out := make([]CutoffRowOutcome, 0, len(c.Rows))
	for _, r := range c.Rows {
		o, err := f.registerCutoffRowLocked(*c, r, cur, log, now)
		if err != nil {
			return err
		}
		out = append(out, o)
	}
	for _, ref := range c.Closed {
		f.pruneCutoffOutcomeLocked(ref)
	}
	f.setCutoffSharesGaugesLocked()
	return CutoffRegisterResult{Rows: out}
}

// cutoffGenerationCurrent says whether a record's generation is the cell's
// current one. A record signed before the cell had an id ("") belongs to
// the bootstrap id, so it is current only while that id is (16.1, P3-5).
func cutoffGenerationCurrent(gen string, cur CellGeneration) bool {
	if gen == "" {
		return cur.Reason == CellGenerationBootstrap
	}
	return gen == cur.ID
}

// registerCutoffRowLocked decides one row (9.2), in the table's order.
func (f *placementFSM) registerCutoffRowLocked(c CutoffRegisterCommand, r CutoffRegisterRow, cur CellGeneration, log *raft.Log, now int64) (CutoffRowOutcome, error) {
	o := CutoffRowOutcome{SandboxID: r.SandboxID, IncarnationID: r.IncarnationID}
	if !cutoffGenerationCurrent(r.Generation, cur) {
		o.Outcome = CutoffOutcomeRestoreHold
		return o, nil
	}
	key := cutoffRecordKey(r.SandboxID, r.IncarnationID)
	if s, ok := f.cutoff.outcomes[key]; ok { // 2
		o.Outcome, o.NameDropped, o.OverQuota, o.Repeat, o.DecidedUnix = s.Outcome, s.NameDropped, s.OverQuota, true, s.DecidedUnix
		return o, nil
	}
	o.DecidedUnix = now
	if !f.cutoffRecordIssuedLocked(r) { // 2b
		o.Outcome = CutoffOutcomeNotIssued
		f.storeCutoffOutcomeLocked(r, o)
		return o, nil
	}
	// A record from a share is proof of a cut, so the window opens here
	// if no ack or expiry has opened it yet: row 4's tombstone needs it.
	f.cutoffSawCutLocked(log.Index)
	existing, exists := f.fullPlacementLocked(r.SandboxID)
	switch {
	case f.deletedLifecycleRetainedLocked(r.SandboxID, r.IncarnationID): // 3
		o.Outcome = CutoffOutcomeDeleted
	case r.DeletedInCut: // 4
		o.Outcome = CutoffOutcomeDeletedInCut
		ownerRef := strings.TrimSpace(r.View.OwnerRef)
		f.retainAuditACLLocked(AuditACL{SandboxID: r.SandboxID, IncarnationID: r.IncarnationID, OwnerRef: ownerRef,
			AuditNodeIDs: []string{r.WorkerID}, ExpiresUnix: c.AuditExpiresUnix, RetainedVersion: log.Index}, c.AuditIndexMax)
		f.recordCutoffTombstoneLocked(r.SandboxID, ownerRef, log.Index)
	case exists && !existing.IsReserved(): // 5: placed, orphaned or deleting
		o.Outcome = CutoffOutcomeLostToPlaced
	case f.cutoffTombstoneMatchLocked(r.SandboxID, r.View.OwnerRef) || f.cutoffDeletedForTenantLocked(r.SandboxID, r.View.OwnerRef): // 5b
		o.Outcome = CutoffOutcomeLostToDeleted
	default: // 6 to 9
		placed, err := f.placeCutoffCopyLocked(r.SandboxID, r.WorkerID, r.IncarnationID, r.View, existing, exists, log, now)
		if err != nil {
			return o, err
		}
		o.NameDropped, o.OverQuota = placed.NameDropped, placed.OverQuota
		switch {
		case exists:
			o.Outcome = CutoffOutcomeReplacedReservation
		case placed.NameDropped:
			o.Outcome = CutoffOutcomeNameDropped
		case placed.OverQuota:
			o.Outcome = CutoffOutcomeOverQuota
		default:
			o.Outcome = CutoffOutcomeRegistered
		}
	}
	f.storeCutoffOutcomeLocked(r, o)
	f.settleCutoffRecordLocked(r)
	return o, nil
}

// cutoffRecordIssuedLocked is row 2b's check, in apply (16.1, P3-2): the
// record's share is issued to its gateway, or expired unacked from it, or
// an ack reported this very record from it. A share that expired between
// the leader's check and this apply still counts: it moved to unknown.
//
// The rule is per record, not per share: once a share is acked, only the
// records its ack reported pass. That is the safer reading, and it makes
// the answer depend on order. The same row registers when it comes before
// the ack, and is not_issued when it comes after an ack that did not
// report it. This comment supersedes row 2b of the cut-off design note,
// which said per share; the note was never committed (#2142).
func (f *placementFSM) cutoffRecordIssuedLocked(r CutoffRegisterRow) bool {
	l := &f.cutoff
	if u, ok := l.unsettled[cutoffRecordKey(r.SandboxID, r.IncarnationID)]; ok {
		return u.HolderID == r.HolderID && u.ShareSeq == r.ShareSeq
	}
	if s, ok := l.issued[r.HolderID]; ok && s.ShareSeq == r.ShareSeq {
		return s.GatewayID == r.GatewayID
	}
	if s, ok := l.unknown[r.ShareSeq]; ok && s.HolderID == r.HolderID {
		return s.GatewayID == r.GatewayID
	}
	return false
}

// cutoffDeletedForTenantLocked is row 5b's second read (round 3, P2-4): a
// retained deleted-lifecycle record for the id under the same tenant, any
// incarnation. An empty tenant on either side matches the id alone.
func (f *placementFSM) cutoffDeletedForTenantLocked(sandboxID, ownerRef string) bool {
	ownerRef = strings.TrimSpace(ownerRef)
	for key := range f.auditACLBySandbox[sandboxID] {
		acl, ok := f.auditACLs[key]
		if !ok {
			continue
		}
		if prev := strings.TrimSpace(acl.OwnerRef); prev == "" || ownerRef == "" || prev == ownerRef {
			return true
		}
	}
	return false
}

// cutoffPlaced says how placeCutoffCopyLocked placed a copy.
type cutoffPlaced struct {
	NameDropped bool
	OverQuota   bool
}

// placeCutoffCopyLocked writes a copy as a placed row on owner with its own
// incarnation, through opPlace's own apply, so every index moves as for any
// create. A reservation that never became a sandbox gives way first (row
// 6): it is cancelled through opCancelReserve's apply, under its own
// incarnation, and the reserving node's late promote then fails its
// incarnation check. A name another sandbox holds is dropped (row 7). A
// team past its quota is placed anyway and flagged (row 8): the sandbox
// already runs.
func (f *placementFSM) placeCutoffCopyLocked(id, owner, incarnation string, v CutoffPlacementView, existing Placement, exists bool, log *raft.Log, now int64) (cutoffPlaced, error) {
	var placed cutoffPlaced
	if exists {
		cancel := command{Op: opCancelReserve, SandboxID: id, ExpectedIncarnationID: existing.IncarnationID}
		if err, _ := f.applyOpLocked(cancel, log, now).(error); err != nil {
			return placed, err
		}
	}
	spec := v.Spec
	if spec != nil && f.validateNameUniqueLocked(id, specName(spec)) != nil {
		cp := *spec
		cp.Name = ""
		spec = &cp
		placed.NameDropped = true
	}
	ownerRef := strings.TrimSpace(v.OwnerRef)
	place := command{Op: opPlace, SandboxID: id, OwnerNodeID: owner, OwnerAPIURL: v.OwnerAPIURL,
		OwnerDataPlaneHost: v.OwnerDataPlaneHost, Spec: spec, IncarnationID: incarnation, OwnerRef: ownerRef}
	// Asked as a marked create would be, but only to flag it: the place
	// itself is unmarked, so nothing refuses it.
	ask := place
	ask.QuotaAdmit = true
	if f.checkTeamQuotasLocked(nil, teamQuotaAsks(ask)) != nil {
		placed.OverQuota = true
	}
	if err, _ := f.applyOpLocked(place, log, now).(error); err != nil {
		return placed, err
	}
	return placed, nil
}

// storeCutoffOutcomeLocked keeps a row's outcome under (id, incarnation).
func (f *placementFSM) storeCutoffOutcomeLocked(r CutoffRegisterRow, o CutoffRowOutcome) {
	l := &f.cutoff
	if l.outcomes == nil {
		l.outcomes = make(map[string]CutoffStoredOutcome)
	}
	l.outcomes[cutoffRecordKey(r.SandboxID, r.IncarnationID)] = CutoffStoredOutcome{SandboxID: r.SandboxID,
		IncarnationID: r.IncarnationID, WorkerID: r.WorkerID, Outcome: o.Outcome, NameDropped: o.NameDropped, OverQuota: o.OverQuota,
		HolderID: r.HolderID, ShareSeq: r.ShareSeq, DecidedUnix: o.DecidedUnix}
}

// settleCutoffRecordLocked takes a decided record's spend out of U (9.5).
// An acked record leaves unsettled with the resources the ack reported; a
// record of an expired share takes its resources off that share, never
// below zero. A record of a share still issued settles nothing here: the
// share counts in full until its ack, and the ack skips any record that
// already has an outcome (16.1, P3-1).
func (f *placementFSM) settleCutoffRecordLocked(r CutoffRegisterRow) {
	l := &f.cutoff
	key := cutoffRecordKey(r.SandboxID, r.IncarnationID)
	if u, ok := l.unsettled[key]; ok {
		delete(l.unsettled, key)
		l.outstanding = l.outstanding.sub(u.Amount)
		return
	}
	if s, ok := l.unknown[r.ShareSeq]; ok && s.HolderID == r.HolderID {
		spent := r.Amount.min(s.Amount)
		s.Amount = s.Amount.sub(spent)
		l.unknown[r.ShareSeq] = s
		l.unknownSandboxes -= spent.Sandboxes
		l.outstanding = l.outstanding.sub(spent)
	}
}

// cutoffClosedByOtherLocked refuses Closed refs to a row another worker
// sent: a worker closes only its own rows. Pruning another's would make
// its re-send after a lost answer read not_issued while its sandbox is
// placed. A ref with no stored outcome closes nothing and is no error.
func (f *placementFSM) cutoffClosedByOtherLocked(worker string, refs []CutoffRecordRef) error {
	for _, ref := range refs {
		if s, ok := f.cutoff.outcomes[cutoffRecordKey(ref.SandboxID, ref.IncarnationID)]; ok && s.WorkerID != worker {
			return fmt.Errorf("%w: worker %q closes row %s of worker %q", errCutoffRegisterInvalid, worker, ref.SandboxID, s.WorkerID)
		}
	}
	return nil
}

// pruneCutoffOutcomeLocked drops a closed row's stored outcome once its
// share has settled: nothing can re-send the row after that, so the
// outcome is bounded by the spend still in the ledger.
func (f *placementFSM) pruneCutoffOutcomeLocked(ref CutoffRecordRef) {
	l := &f.cutoff
	key := cutoffRecordKey(ref.SandboxID, ref.IncarnationID)
	s, ok := l.outcomes[key]
	if !ok {
		return
	}
	if _, open := l.unsettled[key]; open {
		return
	}
	if sh, ok := l.issued[s.HolderID]; ok && sh.ShareSeq == s.ShareSeq {
		return
	}
	if sh, ok := l.unknown[s.ShareSeq]; ok && sh.HolderID == s.HolderID {
		return
	}
	delete(l.outcomes, key)
}

// keepCutoffCopyLocked is the admin's keep (11.5): a compare-and-set on the
// list's view of the row, then the row placed on NodeID with the copy's
// incarnation. A new row, or one only reserved, is placed as a register
// row is; a placed or orphaned row is pointed at NodeID. Either write moves
// the row's Version to this index, above any restore cut.
func (f *placementFSM) keepCutoffCopyLocked(k CutoffKeep, log *raft.Log, now int64) (CutoffKeepResult, error) {
	cur, ok := f.cellGenerationCurrentLocked()
	if !ok || cur.ID != k.Expect.Generation {
		return CutoffKeepResult{Outcome: CutoffKeepGenerationChanged}, nil
	}
	existing, exists := f.fullPlacementLocked(k.SandboxID)
	if exists != (k.Expect.Version != 0) ||
		exists && (existing.Version != k.Expect.Version || strings.TrimSpace(existing.IncarnationID) != k.Expect.IncarnationID) {
		return CutoffKeepResult{Outcome: CutoffKeepRowChanged}, nil
	}
	if exists && strings.TrimSpace(existing.OwnerRef) != strings.TrimSpace(k.View.OwnerRef) {
		// Ids are the cell's, not a tenant's: a copy never takes over
		// another tenant's row, nor its reservation.
		return CutoffKeepResult{Outcome: CutoffKeepOtherTenant}, nil
	}
	if exists && existing.IsDeleting() {
		return CutoffKeepResult{Outcome: CutoffKeepDeleting}, nil
	}
	if f.deletedLifecycleRetainedLocked(k.SandboxID, k.IncarnationID) {
		return CutoffKeepResult{Outcome: CutoffKeepDeleted}, nil
	}
	if !exists || existing.IsReserved() {
		placed, err := f.placeCutoffCopyLocked(k.SandboxID, k.NodeID, k.IncarnationID, k.View, existing, exists, log, now)
		if err != nil {
			return CutoffKeepResult{}, err
		}
		return CutoffKeepResult{Outcome: CutoffKeepKept, NameDropped: placed.NameDropped, OverQuota: placed.OverQuota}, nil
	}
	// A placed or orphaned row: pointed at the node that holds the copy,
	// as opReassign moves an owner, and the copy's incarnation adopted.
	// The row keeps its spec, name, ports and hostnames. The old lifetime
	// ends here, so what was bound to it goes: its volume attachments, as
	// a delete's do (the copy never attached them), and its secret handle,
	// whose ref names the old incarnation, so no node could open it for
	// the copy. A kept copy has no secret in the cell, as a registered one.
	delete(f.moveHandoffs, k.SandboxID)
	if old := strings.TrimSpace(existing.IncarnationID); old != k.IncarnationID {
		f.releaseVolumeAttachmentsForIncarnationLocked(k.SandboxID, old)
	}
	f.releaseOwnerLocked(k.SandboxID, existing)
	recordPlacementAuditNode(&existing, existing.OwnerNodeID)
	setPlacementOwner(&existing, k.NodeID, k.View.OwnerAPIURL, k.View.OwnerDataPlaneHost, log)
	existing.OwnerState = PlacementOwnerStateActive
	existing.OrphanedOwnerNodeID = ""
	existing.OrphanedUnix = 0
	existing.IncarnationID = k.IncarnationID
	existing.SecretRef, existing.SecretVersion, existing.SecretSealGeneration, existing.SecretRecipients = "", 0, 0, nil
	existing.Version = f.version
	existing.UpdatedUnix = now
	if err := f.storePlacementLocked(k.SandboxID, existing); err != nil {
		return CutoffKeepResult{}, err
	}
	f.claimOwnerLocked(k.SandboxID, existing)
	return CutoffKeepResult{Outcome: CutoffKeepKept}, nil
}

// cutoffOutcomesSnapshotLocked is the stored outcomes in a stable order.
func (f *placementFSM) cutoffOutcomesSnapshotLocked() []CutoffStoredOutcome {
	if len(f.cutoff.outcomes) == 0 {
		return nil
	}
	out := make([]CutoffStoredOutcome, 0, len(f.cutoff.outcomes))
	for _, s := range f.cutoff.outcomes {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		return cutoffRecordKey(out[i].SandboxID, out[i].IncarnationID) < cutoffRecordKey(out[j].SandboxID, out[j].IncarnationID)
	})
	return out
}

func (f *placementFSM) restoreCutoffOutcomesLocked(in []CutoffStoredOutcome) {
	f.cutoff.outcomes = nil
	if len(in) == 0 {
		return
	}
	f.cutoff.outcomes = make(map[string]CutoffStoredOutcome, len(in))
	for _, s := range in {
		f.cutoff.outcomes[cutoffRecordKey(s.SandboxID, s.IncarnationID)] = s
	}
}

// CutoffOutcomeEvent is one decided row or keep, for its audit record.
// Source is "register" for a worker's row and "admin_keep" for a keep;
// Actor is the person who kept it. OwnerRef is the copy's tenant, so the
// record is read only within that tenant's lifetime of the id. DecidedUnix
// is the deciding entry's apply time (0 for a keep: the time it is
// written).
type CutoffOutcomeEvent struct {
	Source        string
	Actor         BrakeActor
	SandboxID     string
	IncarnationID string
	OwnerRef      string
	NodeID        string
	Outcome       string
	NameDropped   bool
	OverQuota     bool
	DecidedUnix   int64
}

// Sources of a CutoffOutcomeEvent.
const (
	CutoffSourceRegister  = "register"
	CutoffSourceAdminKeep = "admin_keep"
)

// CutoffOutcomeRecorder writes the audit record of a decided row or a keep
// that lands (the service). A re-sent row's record is written again: the
// answer that carried the first may have been lost with the leader that
// should have written it. Its id and time come from the row's stored
// outcome, so the audit read shows it once (9.4). A refused keep and a
// restore_hold row write none.
type CutoffOutcomeRecorder interface {
	RecordCutoffOutcome(CutoffOutcomeEvent)
}

// proposeCutoffRegister proposes one register command on the leader and
// answers its result. stamp is the action log's event for a keep (nil for
// a worker's batch, which no person makes).
func (c *Cluster) proposeCutoffRegister(ctx context.Context, rc CutoffRegisterCommand, stamp *ActionLogEvent) (CutoffRegisterResult, error) {
	cmd := command{Op: opRegisterCutoff, CutoffRegister: &rc, ActionLogStamp: stamp}
	if b, err := json.Marshal(cmd); err != nil {
		return CutoffRegisterResult{}, err
	} else if len(b) > maxCutoffRegisterBytes {
		return CutoffRegisterResult{}, fmt.Errorf("%w: %d bytes, at most %d", errCutoffRegisterInvalid, len(b), maxCutoffRegisterBytes)
	}
	res, err := c.proposeCutoffOp(ctx, cmd)
	if err != nil {
		return CutoffRegisterResult{}, err
	}
	r, ok := res.(CutoffRegisterResult)
	if !ok {
		return CutoffRegisterResult{}, fmt.Errorf("cluster: cut-off register apply answered %T", res)
	}
	return r, nil
}

// KeepCutoffCopy is an admin's keep of the copy k.NodeID holds, as the
// person by, on the leader (the cell-generation note, 11.5). A refusal is
// an answer, not an error: generation_changed and row_changed mean the list
// is stale.
func (c *Cluster) KeepCutoffCopy(ctx context.Context, by BrakeActor, k CutoffKeep) (CutoffKeepResult, error) {
	by = BrakeActor{Kind: clip(strings.TrimSpace(by.Kind), maxBrakeByLen), ID: clip(strings.TrimSpace(by.ID), maxBrakeByLen),
		Name: clip(strings.TrimSpace(by.Name), maxBrakeByLen)}
	if by.Kind == "" || by.ID == "" {
		return CutoffKeepResult{}, ErrCreateControlActorRequired
	}
	k.View = cutoffViewKeyed(k.View)
	if err := k.validate(); err != nil {
		return CutoffKeepResult{}, err
	}
	// Like every agent route under feed-reset rule 0: while a marker is
	// pending the cell's id is about to change, so no list is current.
	if c.cellGenerationMarkerPending() {
		return CutoffKeepResult{}, ErrCutoffGenerationPending
	}
	// The keep's event, written in its apply when it keeps (a refused keep
	// is unchanged: CutoffRegisterResult.unchangedForActionLog). A stamp
	// may ride any op since the action log's gate, so this needs none of
	// its own.
	ev := ActionLogEvent{Action: ActionLogUnplacedKeep, Actor: clip(by.label(), maxBrakeByLen), ActorKind: by.Kind,
		Target: k.SandboxID, Nodes: []string{k.NodeID}, Status: CutoffKeepKept}
	if call := ActionLogCallFrom(ctx); call != nil {
		ev.CallID, ev.Route, ev.AssertedBy = call.ID, call.Route, call.AssertedBy
	}
	r, err := c.proposeCutoffRegister(ctx, CutoffRegisterCommand{Keep: &k}, c.actionLogStamp(ev, time.Now()))
	if err != nil {
		return CutoffKeepResult{}, err
	}
	if r.Keep == nil {
		return CutoffKeepResult{}, fmt.Errorf("cluster: cut-off keep answered no result")
	}
	cutoffKeeps.Add(r.Keep.Outcome, 1)
	if r.Keep.Outcome == CutoffKeepKept {
		c.logger.Warn("cluster: cut-off copy kept", "sandbox_id", k.SandboxID, "node_id", k.NodeID, "by", by.label())
		if rec, ok := c.currentRecreator().(CutoffOutcomeRecorder); ok {
			rec.RecordCutoffOutcome(CutoffOutcomeEvent{Source: CutoffSourceAdminKeep, Actor: by, SandboxID: k.SandboxID,
				IncarnationID: k.IncarnationID, OwnerRef: strings.TrimSpace(k.View.OwnerRef), NodeID: k.NodeID, Outcome: r.Keep.Outcome,
				NameDropped: r.Keep.NameDropped, OverQuota: r.Keep.OverQuota})
		}
	}
	return *r.Keep, nil
}

// RegisterCutoffRows is the leader's side of a worker's batch (9.1). The
// worker's route passes the worker's own node id, from its mTLS identity,
// as workerID. Before it proposes, the leader:
//
//   - answers ErrCutoffGenerationPending, for the whole batch and before
//     it reads a row, while it holds a generation marker, has not caught
//     up its placement view, or when the batch's id is not its current
//     one;
//   - refuses the batch if a row names another worker;
//   - answers restore_hold for a row of another generation, with no op.
//
// Apply checks the generation again, and the share (row 2b) itself, so a
// change between these checks and the apply cannot place a row. Each
// decided row gets one audit record. The record's signature is not checked
// here yet: records are signed from the placement-record PR on, and apply
// never checks one (key entries stay opaque to it).
func (c *Cluster) RegisterCutoffRows(ctx context.Context, workerID string, rc CutoffRegisterCommand) (CutoffRegisterResult, error) {
	if rc.Keep != nil {
		return CutoffRegisterResult{}, fmt.Errorf("%w: a worker's batch carries no keep", errCutoffRegisterInvalid)
	}
	// The leader writes each name as its owner's key: names are unique
	// per owner, and the worker's store keeps the user's name.
	rows := make([]CutoffRegisterRow, len(rc.Rows))
	for i, r := range rc.Rows {
		r.View = cutoffViewKeyed(r.View)
		rows[i] = r
	}
	rc.Rows = rows
	// The sender is the mTLS identity, whatever the batch says: every row
	// must name it, and it closes only its own rows.
	rc.WorkerID = workerID
	if err := rc.validate(); err != nil {
		return CutoffRegisterResult{}, err
	}
	c.fsm.mu.RLock()
	err := c.fsm.cutoffClosedByOtherLocked(workerID, rc.Closed)
	c.fsm.mu.RUnlock()
	if err != nil {
		return CutoffRegisterResult{}, err
	}
	if !c.IsLeader() {
		return CutoffRegisterResult{}, ErrNotLeader
	}
	if c.cellGenerationMarkerPending() {
		return CutoffRegisterResult{}, ErrCutoffGenerationPending
	}
	if err := c.LeaderReadReady(ctx); err != nil {
		if errors.Is(err, ErrNotLeader) {
			return CutoffRegisterResult{}, err
		}
		return CutoffRegisterResult{}, fmt.Errorf("%w: %w", ErrCutoffGenerationPending, err)
	}
	cur, ok := c.fsm.cellGenerationCurrent()
	if !ok || cur.ID != rc.Generation {
		return CutoffRegisterResult{}, ErrCutoffGenerationPending
	}
	rc.AuditExpiresUnix, rc.AuditIndexMax = auditACLExpiryUnix(c.cfg.AuditDeletedGrace), int64(c.cfg.AuditDeletedIndexMax)
	batch := rc.Rows
	answers := make(map[string]CutoffRowOutcome, len(batch))
	owners := make(map[string]string, len(batch))
	send := make([]CutoffRegisterRow, 0, len(batch))
	for _, r := range batch {
		owners[cutoffRecordKey(r.SandboxID, r.IncarnationID)] = strings.TrimSpace(r.View.OwnerRef)
		if cutoffGenerationCurrent(r.Generation, cur) {
			send = append(send, r)
			continue
		}
		answers[cutoffRecordKey(r.SandboxID, r.IncarnationID)] = CutoffRowOutcome{SandboxID: r.SandboxID,
			IncarnationID: r.IncarnationID, Outcome: CutoffOutcomeRestoreHold}
	}
	if len(send) > 0 || len(rc.Closed) > 0 {
		rc.Rows = send
		res, err := c.proposeCutoffRegister(ctx, rc, nil)
		if err != nil {
			return CutoffRegisterResult{}, err
		}
		if res.Refused != "" {
			// The cell's id moved between the check above and the apply.
			return CutoffRegisterResult{}, ErrCutoffGenerationPending
		}
		rec, _ := c.currentRecreator().(CutoffOutcomeRecorder)
		for _, o := range res.Rows {
			key := cutoffRecordKey(o.SandboxID, o.IncarnationID)
			answers[key] = o
			if rec != nil && o.Outcome != CutoffOutcomeRestoreHold {
				rec.RecordCutoffOutcome(CutoffOutcomeEvent{Source: CutoffSourceRegister, SandboxID: o.SandboxID,
					IncarnationID: o.IncarnationID, OwnerRef: owners[key], NodeID: workerID, Outcome: o.Outcome, NameDropped: o.NameDropped,
					OverQuota: o.OverQuota, DecidedUnix: o.DecidedUnix})
			}
		}
	}
	// Answered in the batch's order.
	out := CutoffRegisterResult{Rows: make([]CutoffRowOutcome, 0, len(batch))}
	for _, r := range batch {
		o := answers[cutoffRecordKey(r.SandboxID, r.IncarnationID)]
		cutoffRegisterAnswers.Add(o.Outcome, 1)
		out.Rows = append(out.Rows, o)
	}
	return out, nil
}
