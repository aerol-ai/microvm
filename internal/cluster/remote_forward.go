package cluster

// Where a remote-mode node sends a user's call (BYOC route-wall review
// P0-2, round 2 P0-B and P2).
//
// In remote mode the orchestrator cell names the owner of every sandbox
// and the target of every create: a node id and an address, the link
// address for a node behind the link. A gateway used to forward the
// user's call, its body and its bearer, wherever that answer pointed: to
// a cell node over the link, or to any host and port in the customer's
// network. The cell must never see sandbox data (Phase 4 d), and it must
// not aim this node's dials either. So a remote-mode node sends a user's
// call, a create or a peer read (Agent.ForwardHTTP, Agent.PeerDialMember)
// only to a worker it sees alive in its own data-plane gossip, at the
// address that gossip has for it: the rule a relay keeps
// (dataPlaneWorker). The cell's answer still picks which worker; it never
// picks where the bytes go.
//
// The calls a flat cluster sends to a server (Agent.ForwardToServer: token
// writes, settings writes, operator calls about another node, creates
// with platform volumes, custom domains or a cloud identity) would go to
// the cell, with the caller's credential and body. In remote mode they are
// refused instead, with nothing sent: the customer's operator makes those
// calls on the cell's own API. So are the calls a node routes to the Raft
// leader (RefuseServerCall: evacuate, node-gone, rollouts), whose leader is
// the cell's.
//
// A refusal sends nothing and is counted by reason in
// aerolvm_cluster_remote_forward_refusals_total:
//
//	unknown, dead   503 + Retry-After: this node's gossip can trail what
//	                the cell heard from another gateway by a round
//	role, address   502: the cell's answer is wrong
//	cell            501, code remote_mode_unsupported, no Retry-After: the
//	                call is one only the cell serves, and never goes there;
//	                retrying cannot help, so no client should spin on it. A
//	                user causes it with an ordinary call, so it pages no one
//	cell_target     the same 501, for an owner, a create target or a
//	                snapshot holder the cell named as one of its own nodes:
//	                the cell chose itself as the place for sandbox data,
//	                which an honest cell never does, so it pages
//	                (SandboxdRemoteForwardToCell)
//
// With remote mode off nothing here runs: a flat cluster's servers are in
// the same network, and placement answers are trusted as before.

import (
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/loglimit"
	"github.com/aerol-ai/microvm/pkg/models"
)

// remoteForwardRefusals counts the calls a remote-mode node would not
// send where the cell pointed, by reason (the relay's reasons: unknown,
// role, dead, address; and cell, cell_target).
var remoteForwardRefusals = expvar.NewMap("aerolvm_cluster_remote_forward_refusals_total")

// remoteForwardLog spaces out the refusal lines: a client can repeat a
// refused call as fast as it likes.
var remoteForwardLog loglimit.Limiter

const (
	// remoteForwardCell is the reason for a call only the cell serves.
	remoteForwardCell = "cell"
	// remoteForwardCellTarget is the reason for a call whose owner, create
	// target or snapshot holder the cell named as one of its own nodes.
	remoteForwardCellTarget = "cell_target"
)

// The refusal texts name no node and no address: tenants never see either.
const (
	remoteForwardBehindMessage  = "cluster: the node chosen for this call is not a live worker in this network yet; retry shortly"
	remoteForwardRefusedMessage = "cluster: the orchestrator chose a node that is not a worker in this network; the call was not sent"
	// RemoteModeUnsupportedMessage is the text of every call a remote-mode
	// node refuses because only the cell could serve it.
	RemoteModeUnsupportedMessage = "this call is served only by the orchestrator, and a node in remote mode (SB_CLUSTER_ORCHESTRATOR=remote) never sends a user's call or credential to it; make it on the orchestrator's API"
)

// remoteDataPlaneTarget is the member a remote-mode node may send a call
// to when the cell named (nodeID, internalURL): the worker's own gossip
// entry. The address the cell named must be the worker's link address
// (the cell names every node behind the link by it) or the address the
// worker gossips; anything else is the cell aiming this node's dial.
func remoteDataPlaneTarget(lookup func(string) (Member, bool), nodeID, internalURL string) (Member, error) {
	m, err := dataPlaneWorker(lookup, strings.TrimSpace(nodeID))
	if err != nil {
		return Member{}, err
	}
	switch strings.TrimSpace(internalURL) {
	case linkInternalURL(m.NodeID), strings.TrimSpace(m.InternalURL):
		return m, nil
	}
	return Member{}, &linkRelayError{linkRelayAddress, fmt.Errorf("the address named for worker %s is not the one it gossips", m.NodeID)}
}

// remoteTarget is remoteDataPlaneTarget over this agent's own gossip,
// with a refusal counted and logged. A node this gossip does not hold but
// the link names as one of the cell's is refused with the 501, not as
// unknown: waiting for it to appear would never end (round 2 P2). It is
// counted as cell_target, apart from cell (round 3 N3): every caller
// passes a node the cell chose for sandbox data (an owner, a create
// target, a snapshot holder, a move target), never one a user asked for,
// since a call routed to the Raft leader is refused before it gets here
// (RefuseServerCall). So a hostile owner choice pages.
func (a *Agent) remoteTarget(nodeID, internalURL string) (Member, error) {
	m, err := remoteDataPlaneTarget(a.gossip.lookupMember, nodeID, internalURL)
	if err != nil {
		if remoteRefusalReason(err) == linkRelayUnknown && a.isCellNode(strings.TrimSpace(nodeID)) {
			err = &linkRelayError{remoteForwardCellTarget, fmt.Errorf("node %s is the orchestrator's", nodeID)}
		}
		reason := remoteRefusalReason(err)
		remoteForwardRefusals.Add(reason, 1)
		remoteForwardLog.Warn(a.logger, nodeID, "cluster: refused to send a call where the orchestrator pointed",
			"node_id", nodeID, "reason", reason, "err", err)
	}
	return m, err
}

// OrchestratorRemote reports whether this node's orchestrator is the cell
// (SB_CLUSTER_ORCHESTRATOR=remote).
func (a *Agent) OrchestratorRemote() bool { return a != nil && a.cfg.OrchestratorRemote() }

// DataPlaneWorker is nodeID as this node's own gossip has it, when that
// is a live worker at a usable address: the node a remote-mode sweep may
// ask (round 2 P0-A). The cell's answers name owners; this says what the
// owner is and where. A node gossip holds with role "" is no worker.
func (a *Agent) DataPlaneWorker(nodeID string) (Member, bool) {
	if a == nil || a.gossip == nil {
		return Member{}, false
	}
	m, err := dataPlaneWorker(a.gossip.lookupMember, strings.TrimSpace(nodeID))
	return m, err == nil
}

// DataPlaneWorkers is every DataPlaneWorker but this node.
func (a *Agent) DataPlaneWorkers() []Member {
	if a == nil || a.gossip == nil {
		return nil
	}
	var out []Member
	for _, m := range a.gossip.members() {
		if m.NodeID == a.nodeID {
			continue
		}
		if w, ok := a.DataPlaneWorker(m.NodeID); ok {
			out = append(out, w)
		}
	}
	return out
}

// isCellNode reports whether the link names nodeID as one of the cell's.
func (a *Agent) isCellNode(nodeID string) bool {
	if a == nil || a.link == nil || nodeID == "" {
		return false
	}
	_, ok := a.link.server(nodeID)
	return ok
}

// remoteRefusalReason is err's counted reason.
func remoteRefusalReason(err error) string {
	var re *linkRelayError
	if errors.As(err, &re) {
		return re.reason
	}
	return linkRelayUnknown
}

// writeRemoteForwardRefused answers a call remoteTarget refused, in the
// API's error envelope.
func writeRemoteForwardRefused(w http.ResponseWriter, err error) {
	switch remoteRefusalReason(err) {
	case remoteForwardCell, remoteForwardCellTarget:
		writeRemoteModeUnsupported(w)
	case linkRelayUnknown, linkRelayDead:
		w.Header().Set("Retry-After", strconv.Itoa(CapacityRetryAfterSeconds))
		writeJSON(w, http.StatusServiceUnavailable, models.ErrorResponse{Error: remoteForwardBehindMessage})
	default:
		writeJSON(w, http.StatusBadGateway, models.ErrorResponse{Error: remoteForwardRefusedMessage})
	}
}

// writeRemoteModeUnsupported answers a call only the cell could serve. 501
// and no Retry-After: every SDK retries 502 and 503, and this answer is
// the same however often it is asked.
func writeRemoteModeUnsupported(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotImplemented, models.ErrorResponse{
		Error: RemoteModeUnsupportedMessage,
		Code:  models.ErrorCodeRemoteModeUnsupported,
	})
}

// writeJSON writes body as the API's JSON error envelope.
func writeJSON(w http.ResponseWriter, status int, body models.ErrorResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// RefuseServerCall answers, in remote mode, a call the API would route to
// the Raft leader (evacuate, node-gone, rollouts), and reports whether it
// did. The leader is the cell's, so the call never goes there; refusing it
// here, not in remoteTarget, keeps a user's call to such a route off the
// cell_target count that pages.
func (a *Agent) RefuseServerCall(w http.ResponseWriter, r *http.Request) bool {
	return a != nil && a.refuseServerCall(w, r)
}

// refuseServerCall answers, in remote mode, a call this node would send
// to a server (ForwardToServer), and reports whether it did. Nothing is
// read or sent: in remote mode the servers are the cell.
func (a *Agent) refuseServerCall(w http.ResponseWriter, r *http.Request) bool {
	if !a.cfg.OrchestratorRemote() {
		return false
	}
	remoteForwardRefusals.Add(remoteForwardCell, 1)
	remoteForwardLog.Warn(a.logger, "server-call", "cluster: refused a call that only the orchestrator serves",
		"method", r.Method, "path", r.URL.Path)
	writeRemoteModeUnsupported(w)
	return true
}
