package cluster

import (
	"context"
	"strings"

	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// The rollout's per-node action-log events (Phase 4g A2c, decision Q2).
// A rollout command (apply, stop, resume, rollback, finalize) is one admin
// call and logs as one, but the leader's walk then moves each node on its
// own, with no call: about five writes a node. The log keeps one event per
// node, at its end, in the apply that ends it:
//
//	admin ─► POST /v1/cluster/upgrade/... ─► leader: RolloutCommand.Call ─► FSM: rollout.Call
//	walk  ─► opRolloutNode to done or failed ─► stamp: rollout.Call's actor, call id, the node
//	FSM   ─► the node moved ─► in-apply event; a refused or repeated move writes none
//
// The event names the call that last moved the rollout by hand, so a node
// upgraded after a resume is logged under the resume's caller, and a node
// rolled back under the rollback's. Its call id is that call's, so every
// push to a node can carry a call id whose event is already in the log
// (O2): a node's own event comes only at its end, which may be past the
// matcher's grace time.
//
// Cordon, staging and the steps between stay out of the log; the node-local
// upgrade audit (RecordClusterUpgrade) keeps them.

// actionLogOriginFSMOpsVersion: who started a change, kept for the action
// log's readers (Phase 4g A2c). Two things carry it:
//
//   - opRolloutCommand's Call, kept in the rollout record
//     (RolloutRecord.Call). An older server drops the field, so its record
//     would differ from the others'. Only the leader's walk reads it, to
//     stamp a node's end, and the stamp writes the same event on every
//     server (A1's rule), so the leader writes the field only once every
//     Raft server reports this version.
//
// Numbered main+1 at the rebase onto main after #2131 (45). Another PR
// that takes 46 first moves this to the next free version.
const actionLogOriginFSMOpsVersion = 46

// The actions of a node's end event.
const (
	ActionLogRolloutNodeUpgraded   = "rollout.node-upgraded"
	ActionLogRolloutNodeRolledBack = "rollout.node-rolled-back"
	ActionLogRolloutNodeFailed     = "rollout.node-failed"
)

// RolloutCall is the admin call that last moved the rollout by hand: who
// made it and why, as the action log names them. It is bounded like an
// event's fields (boundActionLogEvent) before it reaches Raft.
type RolloutCall struct {
	ID         string `json:"id"`
	Route      string `json:"route,omitempty"`
	Actor      string `json:"actor"`
	ActorKind  string `json:"actor_kind,omitempty"`
	AssertedBy string `json:"asserted_by,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

func (c *RolloutCall) clone() *RolloutCall {
	if c == nil {
		return nil
	}
	cp := *c
	return &cp
}

// rolloutCallFrom is the call a rollout command on this leader keeps in
// the record: ctx's logged call, once every Raft server keeps it, and nil
// otherwise (a flat cluster, a cell before the gate, the walk's own
// events). Only a call the stamp would log counts, so the record never
// names an actor the log does not.
func (c *Cluster) rolloutCallFrom(ctx context.Context) *RolloutCall {
	call := ActionLogCallFrom(ctx)
	if call == nil || !call.InApply || strings.TrimSpace(call.ID) == "" ||
		strings.TrimSpace(call.Action) == "" || strings.TrimSpace(call.Actor) == "" {
		return nil
	}
	if c.actionLogOn() != nil || c.raftServersSupport(actionLogOriginFSMOpsVersion, "the rollout's per-node action log") != nil {
		return nil
	}
	ev := boundActionLogEvent(call.Event(""))
	return &RolloutCall{ID: ev.CallID, Route: ev.Route, Actor: ev.Actor, ActorKind: ev.ActorKind, AssertedBy: ev.AssertedBy, Reason: ev.Reason}
}

// rolloutNodeEndAction is the action of a node's end event for u, or ""
// when u does not end the node: only a compare-and-set move to done or
// failed from another state ends one, so a retried or refused write, and a
// node a join adds already done, log nothing.
func rolloutNodeEndAction(u RolloutNodeUpdate, direction string) string {
	if u.Add != nil || u.ExpectState == "" || u.ExpectState == u.State {
		return ""
	}
	switch u.State {
	case upgradewire.NodeFailed:
		return ActionLogRolloutNodeFailed
	case upgradewire.NodeDone:
		if direction == upgradewire.DirectionRollback {
			return ActionLogRolloutNodeRolledBack
		}
		return ActionLogRolloutNodeUpgraded
	}
	return ""
}

// rolloutNodeStamp is the stamp of u's end event, or nil: u ends no node,
// or the rollout keeps no call (a cell before the gate, or a rollout no
// logged call moved).
func (c *Cluster) rolloutNodeStamp(u RolloutNodeUpdate) *ActionLogEvent {
	if c.fsm == nil {
		return nil
	}
	call, direction, ok := c.fsm.rolloutCall(u.RolloutID)
	if !ok {
		return nil
	}
	action := rolloutNodeEndAction(u, direction)
	if action == "" {
		return nil
	}
	status := u.State
	if u.State == upgradewire.NodeDone && u.Version != "" {
		status += " " + u.Version
	}
	return &ActionLogEvent{Action: action, Actor: call.Actor, ActorKind: call.ActorKind, AssertedBy: call.AssertedBy,
		Reason: call.Reason, Route: call.Route, CallID: call.ID, Target: u.NodeID, Status: status}
}

// rolloutCall is the call the current rollout keeps, and its direction,
// when the rollout is id and keeps one.
func (f *placementFSM) rolloutCall(id string) (RolloutCall, string, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	r := f.rollout
	if r == nil || r.ID != id || r.Call == nil {
		return RolloutCall{}, "", false
	}
	return *r.Call, r.Direction, true
}
