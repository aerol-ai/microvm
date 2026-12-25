package cluster

import (
	"errors"
	"time"

	"github.com/aerol-ai/microvm/pkg/linkwire"
)

// The cell's link status (pkg/linkwire; plans/managed-sandbox-plane.md
// Phase 5, design Q7): how many gateways hold a link to the leader now,
// and since when. The leader answers from the sessions its link server
// accepted, so the answer is the cell's own witness and needs no Raft
// entry or store row. Each gateway dials every server, so the leader
// sees every linked gateway.

// ErrNoLink is a server that takes no link: SB_CLUSTER_LINK_LISTEN is
// unset, so it is not a remote cell's server.
var ErrNoLink = errors.New("cluster: this server takes no link (SB_CLUSTER_LINK_LISTEN is unset)")

// LinkStatuses is a server's side of the link status. It works only on
// the leader (ErrNotLeader elsewhere): the API forwards there.
type LinkStatuses interface {
	LinkStatus() (linkwire.Status, error)
}

// LinkStatus implements LinkStatuses.
func (c *Cluster) LinkStatus() (linkwire.Status, error) {
	if leading, _ := c.leaderTerm(); !leading {
		return linkwire.Status{}, ErrNotLeader
	}
	if c.link == nil || c.link.server == nil {
		return linkwire.Status{}, ErrNoLink
	}
	n, since := c.link.server.gatewayLinks()
	st := linkwire.Status{LinkedGateways: n}
	if n > 0 {
		since = since.UTC()
		st.LinkedSince = &since
	}
	return st, nil
}

// gatewayLinks counts the gateways that hold an open session to this
// node, and returns when the oldest of those sessions started. A session
// counts only while its own certificate names role ingress and Authorize
// still takes it. accept checked both, so this is a second check: a
// worker or a server never counts, and neither does a gateway deleted
// since the last sweep (recheckSessions) closed its sessions.
func (s *LinkServer) gatewayLinks() (int, time.Time) {
	peers := map[string]bool{}
	var since time.Time
	for _, sess := range s.reg.open() {
		if ExtractPeerRole(sess.leaf) != JoinRoleIngress {
			continue
		}
		if s.cfg.Authorize != nil && s.cfg.Authorize(sess.peerID, sess.leaf) != nil {
			continue
		}
		peers[sess.peerID] = true
		if since.IsZero() || sess.started.Before(since) {
			since = sess.started
		}
	}
	return len(peers), since
}
