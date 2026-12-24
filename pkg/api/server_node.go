package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// Server nodes are Aerol's on a remote cell (routetable AerolOnServerNode;
// plans/managed-sandbox-plane.md Phase 5 item 6, follow-up of #1979).
//
// A delete, a Raft removal or a "gone" can take one of the cell's servers
// out of it or fence it. On a remote cell Aerol runs those servers, so a
// call that names one is Aerol's: a fleet ticket, the cell's PAT
// (break-glass), the operator's own token, or a server acting as itself.
// The same routes for the customer's gateways and workers stay their
// admin's. The customer's kill switch is still the link (outbound 443).
//
// Which node is a server depends on the cell's records, not on the call,
// so only the leader decides, after a barrier (cluster.ServerNodeAtLeader):
//
//	customer's call on a follower   sent to the leader with the caller's
//	                                own credential (forwardCallToLeader);
//	                                the leader authenticates it again
//	customer's call on the leader   server: 403 server_node; a gateway,
//	                                worker or unknown node: today's rule
//	ticket                          checked at the leader too, and taken
//	                                only for a server (fleet_ticket.go)
//
// A follower must not decide, nor run the handler first: the handlers
// send their own Raft writes to the leader as this server (for example
// cluster.DeleteNode), and a server acting as itself is Aerol's. So the
// follower sends the whole call, before any handler runs.
//
// Off a remote cell nothing here runs.

var (
	// errAerolServerNode refuses a customer's call that names a server.
	errAerolServerNode = errors.New("on this cell, the servers are Aerol's: this call on a server is for Aerol's fleet manager (a fleet ticket), the cell's admin token or the operator token; your gateways and workers stay yours")
	// errServerNodeToLeader is not a refusal: withAuth sends the call to
	// the leader, which decides.
	errServerNodeToLeader = errors.New("server node rule: decided by the leader")
	// errServerNodeNoLeader: no leader to decide, so nothing ran.
	errServerNodeNoLeader = errors.New("the cell has no leader right now, and only the leader can tell whether this node is one of its servers; retry")
	// errServerNodeNotLeader: the call reached a server that does not
	// lead (the leader changed on the way); one hop only.
	errServerNodeNotLeader = errors.New("the cell's leader changed while this call was on its way; retry")
	// errServerNodeUnknown: the leader could not read its records.
	errServerNodeUnknown = errors.New("the cell's leader could not read whether this node is one of its servers right now; retry")
)

// serverNodeRule applies AerolOnServerNode to a's call on r. The caller is
// not one of Aerol's (aerolOnly took those).
//
// Only a caller that holds fleet.admin is asked about: every one of these
// routes needs it (route_table_test.go pins that), so anyone else is
// refused by the route anyway, and must not make the leader run a Raft
// barrier for nothing. That leaves out the enrollment credential, whose
// own grant already refuses any node that may be a server
// (enrollOwnNodeWrite), and a gateway or worker calling as itself, which
// holds no role and reaches these routes for itself only (nodeGrantSelf).
func (s *Server) serverNodeRule(r *http.Request, a controlplane.Access) error {
	if !a.Can(controlplane.PermFleetAdmin) {
		return nil
	}
	// Read once, so the decision to send and the decision to decide
	// cannot disagree.
	switch self, known := s.leadsCell(); {
	case !known:
		return errServerNodeNoLeader
	case !self && isForwarded(r):
		return errServerNodeNotLeader
	case !self:
		return errServerNodeToLeader
	}
	server, err := s.serverNodeAtLeader(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, cluster.ErrNotLeader):
		return errServerNodeNotLeader
	case err != nil:
		if s.logger != nil {
			s.logger.Warn("server node rule: the leader could not read its records", "route", r.Pattern, "error", err)
		}
		return errServerNodeUnknown
	case server:
		return errAerolServerNode
	}
	return nil
}

// serverNodeAtLeader asks the cluster client whether id is one of the
// cell's servers. A client that cannot say (no cluster, or the Noop a
// cluster-mode service holds before the real client is attached) is an
// error, so the call is refused rather than let through: fail closed.
func (s *Server) serverNodeAtLeader(ctx context.Context, id string) (bool, error) {
	checker, ok := s.cell().(cluster.ServerNodeChecker)
	if !ok {
		return false, errors.New("server node rule: this server holds no Raft view")
	}
	return checker.ServerNodeAtLeader(ctx, strings.TrimSpace(id))
}

// forwardCallToLeader sends a customer's call on a server-node route from
// this follower to the leader, as forwardTicketToLeader does a ticket's.
// This server records and counts nothing for it: the leader does, once.
func (s *Server) forwardCallToLeader(w http.ResponseWriter, r *http.Request) {
	s.forwardToLeader(w, r, writeServerNodeNoLeader)
}

// writeServerNodeNoLeader is the follower's answer when it cannot reach the
// leader: nothing ran.
func writeServerNodeNoLeader(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	writeError(w, http.StatusServiceUnavailable, "the cell's leader cannot be reached from this server right now, and only the leader can tell whether this node is one of its servers; retry")
}
