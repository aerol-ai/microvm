package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hashicorp/raft"
)

// The admin's keep and delete of the rows in `aerolvm unplaced list`
// (plans/cell-generation-id.md, section 11.5; PR C3b). The leader runs
// each row; a row's source says who has the sandbox:
//
//	from a node (a hold)  keep    the holder's view ─► the cut-off keep (a CAS on the list) ─► the holder ends its hold
//	                      delete  the holder destroys its copy with the act token; no cell record
//	from the cell (frozen) keep    opAdminEndFreeze: the freeze ends, the normal failover takes the row
//	                      delete  opAdminEndFreeze with Delete: the row and its lifetime are deleted
//
// Each row is its own compare-and-set on what the list showed: a row that
// changed since answers row_changed and the others go ahead. Only the
// leader acts; the cell's own word never ends a hold, the admin's does.

const (
	// opAdminEndFreeze ends a frozen row's freeze for the admin. 75 is a
	// placeholder, after the held list's 74; it is set to the next free
	// one when this lands.
	opAdminEndFreeze opCode = 75

	// adminEndFreezeFSMOpsVersion is the build that applies
	// opAdminEndFreeze and serves the holder's restore-hold route. Its own
	// constant, so the held list (restoreHoldReportFSMOpsVersion) can land
	// without it. A placeholder like the opcode.
	adminEndFreezeFSMOpsVersion = 49

	// RestoreHoldActionSuffix is the holder's internal route: POST
	// /v1/cluster/nodes/{id}/restore-holds. Only the leader may call it.
	RestoreHoldActionSuffix = "/restore-holds"

	// MaxUnplacedDecideRows bounds one call. Each row may cost the leader
	// a call to its holder and a Raft write; the command pages bigger
	// sets.
	MaxUnplacedDecideRows = 100
)

// The two decisions.
const (
	UnplacedKeep   = "keep"
	UnplacedDelete = "delete"
)

// A row's outcome. A refusal is an answer, not an error: the others in the
// same call go ahead.
const (
	// UnplacedKept: the cell now places the holder's copy on the holder,
	// and the holder's hold ended (admin_keep).
	UnplacedKept = "kept"
	// UnplacedKeptHoldOpen: the cell places the copy on the holder, but
	// the holder did not end its hold yet. Keep the row again: it skips
	// to that last step.
	UnplacedKeptHoldOpen = "kept_hold_open"
	// UnplacedReleased: a frozen row's freeze ended; the normal failover
	// and the owner's watcher take it from here.
	UnplacedReleased = "released"
	// UnplacedDeleted: a frozen row and its lifetime were deleted.
	UnplacedDeleted = "deleted"
	// UnplacedDestroyed: the holder destroyed its copy.
	UnplacedDestroyed = "destroyed"
	// UnplacedAlreadyGone: nothing is left to delete: a retried delete, or
	// a copy a user or a timer deleted first.
	UnplacedAlreadyGone = "already_gone"
	// UnplacedNotFrozen: the cell's row is no longer frozen (another write
	// ended it, or a retried keep).
	UnplacedNotFrozen = "not_frozen"
	// UnplacedHolderUnreachable: the holder did not answer; nothing
	// changed on it.
	UnplacedHolderUnreachable = "holder_unreachable"
	// UnplacedRowChanged and UnplacedGenerationChanged: the list is stale;
	// list again.
	UnplacedRowChanged        = CutoffKeepRowChanged
	UnplacedGenerationChanged = CutoffKeepGenerationChanged
	// UnplacedPending: the holder's release pass has not read the cell for
	// it yet; it may still end on its own.
	UnplacedPending = "pending"
	// UnplacedTwoCopies: another node holds the same sandbox too. Keep one
	// only after deleting the other (11.5).
	UnplacedTwoCopies = "two_copies"
	// UnplacedNoIncarnation: the copy names no lifetime, so the cell
	// cannot adopt it.
	UnplacedNoIncarnation = "no_incarnation"
	// UnplacedDeleting, UnplacedLifetimeDeleted, UnplacedOtherTenant: the
	// cut-off keep's refusals (CutoffKeepDeleting, CutoffKeepDeleted,
	// CutoffKeepOtherTenant).
	UnplacedDeleting        = CutoffKeepDeleting
	UnplacedLifetimeDeleted = "lifetime_deleted"
	UnplacedOtherTenant     = CutoffKeepOtherTenant
	// UnplacedBusy: another keep or delete of the same sandbox is running
	// on the leader; nothing was done. List again when it ends.
	UnplacedBusy = "busy"
	// UnplacedError: the row failed for another reason (Error says why).
	UnplacedError = "error"
)

// Action-log actions: each row's event, with the sandbox (Target), the
// node (Nodes) and the outcome (Status).
const (
	ActionLogUnplacedKeep   = "cluster.unplaced.keep"
	ActionLogUnplacedDelete = "cluster.unplaced.delete"
)

var (
	// ErrUnplacedDecisionInvalid is a keep or delete with a bad shape.
	ErrUnplacedDecisionInvalid = errors.New("cluster: invalid unplaced keep or delete")

	// errAdminEndFreezeNotForwardable refuses opAdminEndFreeze on the
	// forward path: only the leader's admin route proposes it.
	errAdminEndFreezeNotForwardable = errors.New("cluster: an admin's end of a freeze is written only by the leader")

	// unplacedDecisions counts each row's outcome, keyed action_outcome.
	unplacedDecisions = expvar.NewMap("aerolvm_cluster_unplaced_decisions_total")
)

// UnplacedRowRef is one row of the list, as the admin saw it: the values
// each decision compares.
type UnplacedRowRef struct {
	SandboxID string `json:"sandbox_id"`
	NodeID    string `json:"node_id"`
	Source    string `json:"source"`
	Reason    string `json:"reason,omitempty"`
	// IncarnationID is the holder's copy (a node row).
	IncarnationID          string `json:"incarnation_id,omitempty"`
	PlacementVersion       uint64 `json:"placement_version,omitempty"`
	PlacementIncarnationID string `json:"placement_incarnation_id,omitempty"`
}

// Ref is the row as a keep or delete names it: the values the list
// showed, which the leader compares.
func (r UnplacedRow) Ref() UnplacedRowRef {
	return UnplacedRowRef{SandboxID: r.SandboxID, NodeID: r.NodeID, Source: r.Source, Reason: r.Reason,
		IncarnationID: r.IncarnationID, PlacementVersion: r.PlacementVersion, PlacementIncarnationID: r.PlacementIncarnationID}
}

// UnplacedDecision is one keep or delete call: rows of one list, under its
// cell generation id.
type UnplacedDecision struct {
	Action     string           `json:"action"`
	Generation string           `json:"generation"`
	Rows       []UnplacedRowRef `json:"rows"`
}

// UnplacedDecisionRow is one row's answer.
type UnplacedDecisionRow struct {
	SandboxID string `json:"sandbox_id"`
	NodeID    string `json:"node_id"`
	Outcome   string `json:"outcome"`
	Error     string `json:"error,omitempty"`
}

// UnplacedDecisionResult answers a call, row by row in its order.
type UnplacedDecisionResult struct {
	Rows []UnplacedDecisionRow `json:"rows"`
}

// UnplacedDecider is the leader's keep and delete: a server's Cluster.
type UnplacedDecider interface {
	DecideUnplaced(ctx context.Context, by BrakeActor, d UnplacedDecision) (UnplacedDecisionResult, error)
}

var _ UnplacedDecider = (*Cluster)(nil)

func (d UnplacedDecision) validate() error {
	if d.Action != UnplacedKeep && d.Action != UnplacedDelete {
		return fmt.Errorf("%w: action %q", ErrUnplacedDecisionInvalid, d.Action)
	}
	if !validCellGenerationID(d.Generation) {
		return fmt.Errorf("%w: the list's cell generation id", ErrUnplacedDecisionInvalid)
	}
	if len(d.Rows) == 0 || len(d.Rows) > MaxUnplacedDecideRows {
		return fmt.Errorf("%w: %d rows, 1 to %d", ErrUnplacedDecisionInvalid, len(d.Rows), MaxUnplacedDecideRows)
	}
	seen := make(map[string]struct{}, len(d.Rows))
	for _, r := range d.Rows {
		if strings.TrimSpace(r.SandboxID) == "" || strings.TrimSpace(r.NodeID) == "" ||
			len(r.SandboxID) > MaxRestoreHoldField || len(r.NodeID) > MaxRestoreHoldField ||
			len(r.IncarnationID) > MaxRestoreHoldField || len(r.PlacementIncarnationID) > MaxRestoreHoldField {
			return fmt.Errorf("%w: a row needs its sandbox and node", ErrUnplacedDecisionInvalid)
		}
		if r.Source != UnplacedSourceNode && r.Source != UnplacedSourceCell {
			return fmt.Errorf("%w: row %s: source %q", ErrUnplacedDecisionInvalid, r.SandboxID, r.Source)
		}
		if r.Source == UnplacedSourceCell && (r.PlacementVersion == 0 || r.PlacementIncarnationID == "") {
			return fmt.Errorf("%w: row %s: a cell row needs its version and incarnation", ErrUnplacedDecisionInvalid, r.SandboxID)
		}
		key := r.SandboxID + "\x00" + r.NodeID
		if _, dup := seen[key]; dup {
			return fmt.Errorf("%w: row %s on %s is listed twice", ErrUnplacedDecisionInvalid, r.SandboxID, r.NodeID)
		}
		seen[key] = struct{}{}
	}
	return nil
}

// DecideUnplaced keeps or deletes d's rows as the person by, on the
// leader. A whole-call error (not the leader, a marker pending, the
// cell's version) changes nothing; past those checks every row gets an
// answer, in d's order.
func (c *Cluster) DecideUnplaced(ctx context.Context, by BrakeActor, d UnplacedDecision) (UnplacedDecisionResult, error) {
	by = BrakeActor{Kind: clip(strings.TrimSpace(by.Kind), maxBrakeByLen), ID: clip(strings.TrimSpace(by.ID), maxBrakeByLen),
		Name: clip(strings.TrimSpace(by.Name), maxBrakeByLen)}
	if by.Kind == "" || by.ID == "" {
		return UnplacedDecisionResult{}, ErrCreateControlActorRequired
	}
	if err := d.validate(); err != nil {
		return UnplacedDecisionResult{}, err
	}
	if !c.IsLeader() {
		return UnplacedDecisionResult{}, ErrNotLeader
	}
	// While a marker is pending the cell's id is about to change, so no
	// list is current (feed-reset rule 0).
	if c.cellGenerationMarkerPending() {
		return UnplacedDecisionResult{}, ErrCutoffGenerationPending
	}
	if err := c.adminEndFreezeSupported(); err != nil {
		return UnplacedDecisionResult{}, err
	}
	// Every row reads this server's FSM first: it must hold every entry
	// an earlier leader committed.
	if err := c.LeaderReadReady(ctx); err != nil {
		return UnplacedDecisionResult{}, err
	}
	holders := c.fsm.restoreHoldersOf(d.Generation, d.Rows)
	out := UnplacedDecisionResult{Rows: make([]UnplacedDecisionRow, 0, len(d.Rows))}
	for _, r := range d.Rows {
		row := c.decideUnplacedRow(ctx, by, d, r, holders[r.SandboxID])
		row.SandboxID, row.NodeID = r.SandboxID, r.NodeID
		unplacedDecisions.Add(d.Action+"_"+row.Outcome, 1)
		if row.Outcome == UnplacedKept || row.Outcome == UnplacedReleased || row.Outcome == UnplacedDeleted || row.Outcome == UnplacedDestroyed {
			c.logger.Warn("cluster: unplaced row decided by an admin", "action", d.Action, "sandbox_id", r.SandboxID,
				"node_id", r.NodeID, "outcome", row.Outcome, "by", by.label(), "by_kind", by.Kind)
		}
		out.Rows = append(out.Rows, row)
	}
	return out, nil
}

// decideUnplacedRow decides one row, while no other call on this leader
// decides the same sandbox.
func (c *Cluster) decideUnplacedRow(ctx context.Context, by BrakeActor, d UnplacedDecision, r UnplacedRowRef, holders []string) UnplacedDecisionRow {
	if err := ctx.Err(); err != nil {
		return UnplacedDecisionRow{Outcome: UnplacedError, Error: err.Error()}
	}
	if _, busy := c.unplacedBusy.LoadOrStore(r.SandboxID, struct{}{}); busy {
		return UnplacedDecisionRow{Outcome: UnplacedBusy, Error: "another keep or delete of this sandbox is running"}
	}
	defer c.unplacedBusy.Delete(r.SandboxID)
	switch {
	case r.Source == UnplacedSourceCell:
		return c.endFrozenRow(ctx, by, d.Generation, r, d.Action == UnplacedDelete)
	case d.Action == UnplacedKeep:
		return c.keepHeldCopy(ctx, by, d.Generation, r, holders)
	default:
		return c.deleteHeldCopy(ctx, by, d.Generation, r)
	}
}

// adminEndFreezeSupported refuses until the cell's active version is this
// build's (the decision's op and the holder's route are both new here).
// The active version, not a gossip count: opAdminEndFreeze honors it at
// apply time, so the check and the apply read the same value.
func (c *Cluster) adminEndFreezeSupported() error {
	if active := c.fsm.activeFVValue(); active < adminEndFreezeFSMOpsVersion {
		return fmt.Errorf("%w: the active cluster version is %d and the unplaced keep and delete need %d; finalize the rollout that brings it (aerolvm upgrade finalize)",
			ErrClusterVersion, active, adminEndFreezeFSMOpsVersion)
	}
	return nil
}

// restoreHoldersOf maps each node row's sandbox to every node whose list
// under gen names it, read once for the whole call.
func (f *placementFSM) restoreHoldersOf(gen string, rows []UnplacedRowRef) map[string][]string {
	want := make(map[string]struct{}, len(rows))
	for _, r := range rows {
		if r.Source == UnplacedSourceNode {
			want[r.SandboxID] = struct{}{}
		}
	}
	out := make(map[string][]string)
	if len(want) == 0 {
		return out
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	for node, rep := range f.restoreHoldReports {
		if rep.Generation != gen {
			continue
		}
		for _, h := range rep.Rows {
			if _, ok := want[h.SandboxID]; ok {
				out[h.SandboxID] = append(out[h.SandboxID], node)
			}
		}
	}
	return out
}

// keepHeldCopy keeps the copy r.NodeID holds: the holder's view, the
// cut-off keep with the list's CAS, then the holder ends its hold. A
// retry that finds the row already names the copy on the holder skips
// to that last step.
func (c *Cluster) keepHeldCopy(ctx context.Context, by BrakeActor, gen string, r UnplacedRowRef, holders []string) UnplacedDecisionRow {
	if r.Reason == UnplacedPending {
		return UnplacedDecisionRow{Outcome: UnplacedPending}
	}
	if strings.TrimSpace(r.IncarnationID) == "" {
		return UnplacedDecisionRow{Outcome: UnplacedNoIncarnation}
	}
	if c.fsm.placesCopyOn(r.SandboxID, r.NodeID, r.IncarnationID) {
		return c.closeKeptHold(ctx, by, gen, r)
	}
	for _, node := range holders {
		if node != r.NodeID {
			return UnplacedDecisionRow{Outcome: UnplacedTwoCopies, Error: "also held on " + node}
		}
	}
	m, row, ok := c.restoreHolder(r.NodeID)
	if !ok {
		return row
	}
	view, err := c.restoreHoldCall(ctx, m, holdAction(ctx, by, RestoreHoldActionView, gen, r))
	if err != nil {
		return UnplacedDecisionRow{Outcome: UnplacedHolderUnreachable, Error: err.Error()}
	}
	switch view.Outcome {
	case RestoreHoldHeld:
	case RestoreHoldPendingAnswer:
		return UnplacedDecisionRow{Outcome: UnplacedPending}
	default:
		return UnplacedDecisionRow{Outcome: UnplacedRowChanged, Error: "the holder answered " + view.Outcome}
	}
	if view.View == nil {
		return UnplacedDecisionRow{Outcome: UnplacedError, Error: "the holder sent no view"}
	}
	// The owner's addresses are the cell's own record of the node, not
	// the node's word about itself.
	v := *view.View
	v.OwnerAPIURL, v.OwnerDataPlaneHost = m.APIURL, m.DataPlaneHost
	res, err := c.KeepCutoffCopy(ctx, by, CutoffKeep{SandboxID: r.SandboxID, NodeID: r.NodeID, IncarnationID: r.IncarnationID,
		View: v, Expect: CutoffKeepExpect{Generation: gen, Version: r.PlacementVersion, IncarnationID: r.PlacementIncarnationID}})
	if err != nil {
		return UnplacedDecisionRow{Outcome: UnplacedError, Error: err.Error()}
	}
	switch res.Outcome {
	case CutoffKeepKept:
	case CutoffKeepDeleted:
		return UnplacedDecisionRow{Outcome: UnplacedLifetimeDeleted}
	default:
		return UnplacedDecisionRow{Outcome: res.Outcome}
	}
	return c.closeKeptHold(ctx, by, gen, r)
}

// closeKeptHold asks the holder to end its hold now that the cell places
// its copy there. The holder checks that with a strict read of its own.
func (c *Cluster) closeKeptHold(ctx context.Context, by BrakeActor, gen string, r UnplacedRowRef) UnplacedDecisionRow {
	m, row, ok := c.restoreHolder(r.NodeID)
	if !ok {
		row.Outcome = UnplacedKeptHoldOpen
		return row
	}
	res, err := c.restoreHoldCall(ctx, m, holdAction(ctx, by, RestoreHoldActionKept, gen, r))
	switch {
	case err != nil:
		return UnplacedDecisionRow{Outcome: UnplacedKeptHoldOpen, Error: err.Error()}
	case res.Outcome == RestoreHoldClosed:
		return UnplacedDecisionRow{Outcome: UnplacedKept}
	default:
		return UnplacedDecisionRow{Outcome: UnplacedKeptHoldOpen, Error: "the holder answered " + res.Outcome}
	}
}

// deleteHeldCopy has the holder destroy its copy, and writes the call's
// event for the row whatever the answer: a bank's record of the delete
// lives in the cell, not on one node.
func (c *Cluster) deleteHeldCopy(ctx context.Context, by BrakeActor, gen string, r UnplacedRowRef) UnplacedDecisionRow {
	row := c.deleteHeldCopyOnHolder(ctx, by, gen, r)
	ev := ActionLogEvent{Phase: ActionLogPhaseOutcome, Action: ActionLogUnplacedDelete, Actor: clip(by.label(), maxBrakeByLen),
		ActorKind: by.Kind, Target: r.SandboxID, Nodes: []string{r.NodeID}, Status: row.Outcome}
	if call := ActionLogCallFrom(ctx); call != nil {
		ev.CallID, ev.Route, ev.AssertedBy = call.ID, call.Route, call.AssertedBy
	}
	// Logging never refuses an admin call: a cell with no log (a flat
	// cluster) answers ErrActionLogOff, and the delete already ran.
	if err := c.AppendActionLog(ctx, ev); err != nil && !errors.Is(err, ErrActionLogOff) {
		c.logger.Warn("cluster: action log: an unplaced delete's event was not written", "sandbox_id", r.SandboxID,
			"node_id", r.NodeID, "outcome", row.Outcome, "error", err)
	}
	return row
}

func (c *Cluster) deleteHeldCopyOnHolder(ctx context.Context, by BrakeActor, gen string, r UnplacedRowRef) UnplacedDecisionRow {
	if r.Reason == UnplacedPending {
		return UnplacedDecisionRow{Outcome: UnplacedPending}
	}
	m, row, ok := c.restoreHolder(r.NodeID)
	if !ok {
		return row
	}
	res, err := c.restoreHoldCall(ctx, m, holdAction(ctx, by, RestoreHoldActionDelete, gen, r))
	if err != nil {
		return UnplacedDecisionRow{Outcome: UnplacedHolderUnreachable, Error: err.Error()}
	}
	switch res.Outcome {
	case RestoreHoldDestroyed:
		return UnplacedDecisionRow{Outcome: UnplacedDestroyed}
	case RestoreHoldGone:
		return UnplacedDecisionRow{Outcome: UnplacedAlreadyGone}
	case RestoreHoldPendingAnswer:
		return UnplacedDecisionRow{Outcome: UnplacedPending}
	case RestoreHoldNoIncarnation:
		return UnplacedDecisionRow{Outcome: UnplacedNoIncarnation}
	default:
		return UnplacedDecisionRow{Outcome: UnplacedRowChanged, Error: "the holder answered " + res.Outcome}
	}
}

// holdAction is the holder's body for r: the copy, the cell's id, and who
// asks (the admin and the call), which the holder logs on its own side.
func holdAction(ctx context.Context, by BrakeActor, action, gen string, r UnplacedRowRef) RestoreHoldAction {
	a := RestoreHoldAction{Action: action, SandboxID: r.SandboxID, IncarnationID: r.IncarnationID, Generation: gen,
		Actor: clip(by.label(), maxBrakeByLen), ActorKind: by.Kind}
	if call := ActionLogCallFrom(ctx); call != nil {
		a.CallID = call.ID
	}
	return a
}

// restoreHolder is the holder's member record, or the row's answer when
// it cannot be called: not alive, or on a build without the route.
func (c *Cluster) restoreHolder(nodeID string) (Member, UnplacedDecisionRow, bool) {
	if nodeID == c.nodeID {
		return Member{NodeID: c.nodeID, APIURL: c.apiURL, DataPlaneHost: c.dataPlaneHost, Alive: true, FSMOpsVersion: fsmOpsVersion}, UnplacedDecisionRow{}, true
	}
	if c.gossip == nil {
		return Member{}, UnplacedDecisionRow{Outcome: UnplacedHolderUnreachable, Error: "no membership"}, false
	}
	m, ok := c.gossip.lookupMember(nodeID)
	if !ok || !m.Alive {
		return Member{}, UnplacedDecisionRow{Outcome: UnplacedHolderUnreachable, Error: "the node is not alive"}, false
	}
	if m.FSMOpsVersion < adminEndFreezeFSMOpsVersion {
		return Member{}, UnplacedDecisionRow{Outcome: UnplacedHolderUnreachable,
			Error: fmt.Sprintf("the node runs FSM ops version %d; the holder's route needs %d", m.FSMOpsVersion, adminEndFreezeFSMOpsVersion)}, false
	}
	return m, UnplacedDecisionRow{}, true
}

// placesCopyOn reports whether the cell places incarnationID of id on
// nodeID, as a kept copy is.
func (f *placementFSM) placesCopyOn(id, nodeID, incarnationID string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	p, ok := f.placements[id]
	return ok && !p.IsReserved() && !p.IsDeleting() && p.OwnerNodeID == nodeID &&
		strings.TrimSpace(p.IncarnationID) == incarnationID
}

// The holder's side: the internal route's body and answer.

// Actions on the holder.
const (
	// RestoreHoldActionView: the copy's redacted spec and tenant, for the
	// cut-off keep.
	RestoreHoldActionView = "view"
	// RestoreHoldActionKept: end the hold, once a strict read shows the
	// cell places this copy here (admin_keep).
	RestoreHoldActionKept = "kept"
	// RestoreHoldActionDelete: destroy the copy with the act token
	// (admin_delete).
	RestoreHoldActionDelete = "delete"
)

// The holder's answers.
const (
	RestoreHoldHeld          = "held"     // view: the hold is open
	RestoreHoldNotHeld       = "not_held" // no open hold of that copy under the id
	RestoreHoldPendingAnswer = "pending"  // the release pass has not read the cell for it
	RestoreHoldClosed        = "closed"   // kept: the hold ended (now or before)
	RestoreHoldNotPlaced     = "not_kept" // kept: the cell does not place this copy here
	RestoreHoldPlacedHere    = "placed_here"
	RestoreHoldDestroyed     = "destroyed" // delete: the copy is gone
	RestoreHoldGone          = "gone"      // delete: nothing was left to destroy
	// RestoreHoldNoIncarnation: delete: the copy has no lifetime id, so no
	// destroy can keep its audit record.
	RestoreHoldNoIncarnation = "no_incarnation"
)

// RestoreHoldAction is the body of the holder's internal route.
type RestoreHoldAction struct {
	Action        string `json:"action"`
	SandboxID     string `json:"sandbox_id"`
	IncarnationID string `json:"incarnation_id,omitempty"`
	// Generation is the cell's id the list was under: a hold of another
	// id is another decision.
	Generation string `json:"generation"`
	// CallID, Actor and ActorKind are the admin call the cell acts for,
	// as the cell names it. The holder logs them with each answer, so the
	// node's owner has a record that does not depend on the cell's
	// action log.
	CallID    string `json:"call_id,omitempty"`
	Actor     string `json:"actor,omitempty"`
	ActorKind string `json:"actor_kind,omitempty"`
}

// RestoreHoldActionResult is the holder's answer: these three fields and
// nothing more (TestRestoreHoldActionAnswerFields). Hold is the hold's
// own record, when there is one. View is the view's: the copy's tenant
// and its spec as the cell keeps it for every placed sandbox
// (RedactClusterSecrets: no env, no registry password, no mount
// credentials).
type RestoreHoldActionResult struct {
	Outcome string               `json:"outcome"`
	Hold    *RestoreHoldSummary  `json:"hold,omitempty"`
	View    *CutoffPlacementView `json:"view,omitempty"`
}

// RestoreHoldSummary is a hold as the holder answers it: its state, the
// cell's id, the copy, and its times. No sandbox data.
type RestoreHoldSummary struct {
	State         string `json:"state"`
	Generation    string `json:"generation"`
	IncarnationID string `json:"incarnation_id,omitempty"`
	Reason        string `json:"reason"`
	CloseReason   string `json:"close_reason,omitempty"`
	HeldUnix      int64  `json:"held_unix"`
	ClosedUnix    int64  `json:"closed_unix,omitempty"`
}

// RestoreHoldHandler is the holder's side (the service).
type RestoreHoldHandler interface {
	RestoreHoldAction(ctx context.Context, a RestoreHoldAction) (RestoreHoldActionResult, error)
}

// Validate checks a's shape, on the holder before it reads anything.
func (a RestoreHoldAction) Validate() error {
	switch a.Action {
	case RestoreHoldActionView, RestoreHoldActionKept, RestoreHoldActionDelete:
	default:
		return fmt.Errorf("%w: holder action %q", ErrUnplacedDecisionInvalid, a.Action)
	}
	if strings.TrimSpace(a.SandboxID) == "" || !validCellGenerationID(a.Generation) {
		return fmt.Errorf("%w: a holder action needs the sandbox and the cell generation id", ErrUnplacedDecisionInvalid)
	}
	if len(a.SandboxID) > MaxRestoreHoldField || len(a.IncarnationID) > MaxRestoreHoldField ||
		len(a.CallID) > maxBrakeByLen || len(a.Actor) > maxBrakeByLen || len(a.ActorKind) > maxBrakeByLen {
		return fmt.Errorf("%w: a holder action field is too long", ErrUnplacedDecisionInvalid)
	}
	return nil
}

// AttachRestoreHoldHandler wires in the holder's side (the service), for
// the rows a server holds itself.
func (c *Cluster) AttachRestoreHoldHandler(h RestoreHoldHandler) {
	c.restoreHolds.Store(&h)
}

// restoreHoldCall runs a on m: locally when m is this server.
func (c *Cluster) restoreHoldCall(ctx context.Context, m Member, a RestoreHoldAction) (RestoreHoldActionResult, error) {
	if m.NodeID == c.nodeID {
		h := c.restoreHolds.Load()
		if h == nil || *h == nil {
			return RestoreHoldActionResult{}, errors.New("cluster: this server cannot act on its restore holds")
		}
		return (*h).RestoreHoldAction(ctx, a)
	}
	body, err := json.Marshal(a)
	if err != nil {
		return RestoreHoldActionResult{}, err
	}
	// A holder that hangs must not hold the whole call: each row gets its
	// own bound.
	callCtx, cancel := context.WithTimeout(ctx, restoreHoldCallTimeout)
	defer cancel()
	var out RestoreHoldActionResult
	err = c.peerJSON(callCtx, m, http.MethodPost, PublicNodesPath+url.PathEscape(m.NodeID)+RestoreHoldActionSuffix, body, &out)
	return out, err
}

// restoreHoldCallTimeout bounds one call to a holder. A delete destroys a
// sandbox, which may take a while on a busy node. A var for tests.
var restoreHoldCallTimeout = 2 * time.Minute

// The cell's side: opAdminEndFreeze.

// AdminEndFreeze carries opAdminEndFreeze: the admin's end of one frozen
// row's freeze, a compare-and-set on what the list showed (the cell's id,
// the row's Version and incarnation). Delete deletes the row and its
// lifetime instead of releasing it; the Audit and VolumeReclaim fields are
// the leader's values for that delete, as opDelete carries them.
type AdminEndFreeze struct {
	SandboxID     string `json:"sandbox_id"`
	Generation    string `json:"generation"`
	Version       uint64 `json:"version"`
	IncarnationID string `json:"incarnation_id"`
	Delete        bool   `json:"delete,omitempty"`

	AuditExpiresUnix    int64  `json:"audit_expires_unix,omitempty"`
	AuditIndexMax       int64  `json:"audit_index_max,omitempty"`
	VolumeReclaimNodeID string `json:"volume_reclaim_node_id,omitempty"`
	StampUnixNano       int64  `json:"stamp_unix_nano,omitempty"`
}

func (e *AdminEndFreeze) validate() error {
	if e == nil || strings.TrimSpace(e.SandboxID) == "" || !validCellGenerationID(e.Generation) ||
		e.Version == 0 || strings.TrimSpace(e.IncarnationID) == "" {
		return fmt.Errorf("%w: an end of a freeze needs the sandbox, the id, the version and the incarnation", ErrUnplacedDecisionInvalid)
	}
	return nil
}

// AdminEndFreezeResult is the apply's answer: one of released, deleted,
// not_frozen, row_changed, generation_changed, deleting, or below_gate.
type AdminEndFreezeResult struct {
	Outcome string `json:"outcome"`
}

// adminEndFreezeBelowGate: the cell's active version is below the op's
// gate, so no server honors it (the leader checks first; a raw entry
// through an older leader lands here).
const adminEndFreezeBelowGate = "below_gate"

// unchangedForActionLog: only a release or a delete writes the stamp's
// event. Fixed with the op, at adminEndFreezeFSMOpsVersion.
func (r AdminEndFreezeResult) unchangedForActionLog() bool {
	return r.Outcome != UnplacedReleased && r.Outcome != UnplacedDeleted
}

// applyAdminEndFreezeLocked runs one end of a freeze in log order. It reads
// only the command and the FSM (the active version, the cell's id, the
// row), so every server and every replay ends the same.
func (f *placementFSM) applyAdminEndFreezeLocked(cmd command, log *raft.Log, now int64) any {
	e := cmd.AdminEndFreeze
	if err := e.validate(); err != nil {
		return err
	}
	// Honored only once the cell's active version is the op's: a server
	// below it does not know the op, so it changes nothing there either.
	if f.activeVersion == nil || f.activeVersion.FV < adminEndFreezeFSMOpsVersion {
		return AdminEndFreezeResult{Outcome: adminEndFreezeBelowGate}
	}
	cur, ok := f.cellGenerationCurrentLocked()
	if !ok || cur.ID != e.Generation {
		return AdminEndFreezeResult{Outcome: UnplacedGenerationChanged}
	}
	p, exists := f.placements[e.SandboxID]
	if !exists {
		return AdminEndFreezeResult{Outcome: UnplacedRowChanged}
	}
	if p.IsDeleting() {
		return AdminEndFreezeResult{Outcome: UnplacedDeleting}
	}
	// Any write since the restore moved the row past the cut, so a row the
	// list saw frozen and is not frozen now was ended by another write, or
	// by this one's retry: nothing to do.
	if p.IsReserved() || !f.restoredFrozenLocked(p) {
		return AdminEndFreezeResult{Outcome: UnplacedNotFrozen}
	}
	if p.Version != e.Version || strings.TrimSpace(p.IncarnationID) != strings.TrimSpace(e.IncarnationID) {
		return AdminEndFreezeResult{Outcome: UnplacedRowChanged}
	}
	if e.Delete {
		// The same apply as a destroy's opDelete, with its owner and
		// incarnation: the row, its routes, its volumes and the lifetime's
		// deleted record go in this entry, so no failover can move the row
		// between an end of the freeze and the delete.
		// No proposer: the admin's delete destroyed no copy, so the record
		// waits for every node that may hold one (delete_proof_await.go).
		del := command{Op: opDelete, SandboxID: e.SandboxID, ExpectedOwnerNodeID: p.OwnerNodeID, ExpectedOwnerNodeIDSet: true,
			ExpectedIncarnationID: p.IncarnationID, ExpiresUnix: e.AuditExpiresUnix, AuditIndexMax: e.AuditIndexMax,
			VolumeReclaimNodeID: e.VolumeReclaimNodeID, StampUnixNano: e.StampUnixNano, AwaitOwnerConfirm: cmd.AwaitOwnerConfirm,
			AuditAwaitMax: cmd.AuditAwaitMax}
		if res := f.applyOpLocked(del, log, now); res != nil {
			return res
		}
		return AdminEndFreezeResult{Outcome: UnplacedDeleted}
	}
	p.Version = f.version
	p.UpdatedUnix = now
	f.placements[e.SandboxID] = p
	f.recordPlacementChangeLocked(e.SandboxID, false)
	return AdminEndFreezeResult{Outcome: UnplacedReleased}
}

// endFrozenRow ends the freeze of the cell's row r: released to the
// normal failover (keep), or deleted.
func (c *Cluster) endFrozenRow(ctx context.Context, by BrakeActor, gen string, r UnplacedRowRef, del bool) UnplacedDecisionRow {
	e := AdminEndFreeze{SandboxID: r.SandboxID, Generation: gen, Version: r.PlacementVersion,
		IncarnationID: r.PlacementIncarnationID, Delete: del}
	action, status := ActionLogUnplacedKeep, UnplacedReleased
	if del {
		action, status = ActionLogUnplacedDelete, UnplacedDeleted
		e.AuditExpiresUnix, e.AuditIndexMax = auditACLExpiryUnix(c.cfg.AuditDeletedGrace), int64(c.cfg.AuditDeletedIndexMax)
		var stamp command
		stampVolumeReclaims(&stamp, c.VolumeReclaimsReplicated(), c.nodeID)
		e.VolumeReclaimNodeID, e.StampUnixNano = stamp.VolumeReclaimNodeID, stamp.StampUnixNano
	}
	ev := ActionLogEvent{Action: action, Actor: clip(by.label(), maxBrakeByLen), ActorKind: by.Kind, Target: r.SandboxID,
		Nodes: []string{r.NodeID}, Status: status}
	if call := ActionLogCallFrom(ctx); call != nil {
		ev.CallID, ev.Route, ev.AssertedBy = call.ID, call.Route, call.AssertedBy
	}
	await, awaitMax := c.awaitStamp(del)
	res, err := c.applyLeaderOnlyOp(ctx, command{Op: opAdminEndFreeze, AdminEndFreeze: &e, ActionLogStamp: c.actionLogStamp(ev, time.Now()),
		AwaitOwnerConfirm: await, AuditAwaitMax: awaitMax})
	if err != nil {
		return UnplacedDecisionRow{Outcome: UnplacedError, Error: err.Error()}
	}
	out, ok := res.(AdminEndFreezeResult)
	if !ok {
		return UnplacedDecisionRow{Outcome: UnplacedError, Error: fmt.Sprintf("the apply answered %T", res)}
	}
	if out.Outcome == adminEndFreezeBelowGate {
		return UnplacedDecisionRow{Outcome: UnplacedError, Error: ErrClusterVersion.Error()}
	}
	return UnplacedDecisionRow{Outcome: out.Outcome}
}
