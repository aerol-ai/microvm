package cluster

// Where a remote-mode node sends a user's call (BYOC route-wall review
// P0-2).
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
// A refusal sends nothing and is counted by reason in
// aerolvm_cluster_remote_forward_refusals_total. Unknown and dead answer
// 503 with Retry-After, since this node's gossip can trail what the cell
// heard from another gateway by a round; another role or an address that
// is not the worker's own answer 502, since the cell's answer is wrong.
//
// With remote mode off nothing here runs: a flat cluster's servers are in
// the same network, and placement answers are trusted as before.

import (
	"errors"
	"expvar"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/loglimit"
)

// remoteForwardRefusals counts the calls a remote-mode node would not
// send where the cell pointed, by reason (the relay's reasons: unknown,
// role, dead, address).
var remoteForwardRefusals = expvar.NewMap("aerolvm_cluster_remote_forward_refusals_total")

// remoteForwardLog spaces out the refusal lines: a client can repeat a
// refused call as fast as it likes.
var remoteForwardLog loglimit.Limiter

// The refusal texts name no node and no address: tenants never see either.
const (
	remoteForwardBehindMessage  = "cluster: the node chosen for this call is not a live worker in this network yet; retry shortly"
	remoteForwardRefusedMessage = "cluster: the orchestrator chose a node that is not a worker in this network; the call was not sent"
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
// with a refusal counted and logged.
func (a *Agent) remoteTarget(nodeID, internalURL string) (Member, error) {
	m, err := remoteDataPlaneTarget(a.gossip.lookupMember, nodeID, internalURL)
	if err != nil {
		reason := remoteRefusalReason(err)
		remoteForwardRefusals.Add(reason, 1)
		remoteForwardLog.Warn(a.logger, nodeID, "cluster: refused to send a call where the orchestrator pointed",
			"node_id", nodeID, "reason", reason, "err", err)
	}
	return m, err
}

// remoteRefusalReason is err's counted reason.
func remoteRefusalReason(err error) string {
	var re *linkRelayError
	if errors.As(err, &re) {
		return re.reason
	}
	return linkRelayUnknown
}

// writeRemoteForwardRefused answers a call remoteTarget refused.
func writeRemoteForwardRefused(w http.ResponseWriter, err error) {
	switch remoteRefusalReason(err) {
	case linkRelayUnknown, linkRelayDead:
		w.Header().Set("Retry-After", strconv.Itoa(CapacityRetryAfterSeconds))
		http.Error(w, remoteForwardBehindMessage, http.StatusServiceUnavailable)
	default:
		http.Error(w, remoteForwardRefusedMessage, http.StatusBadGateway)
	}
}
