package cluster

import (
	"expvar"
	"time"
)

// Liveness for the dead-owner loop (plans/managed-sandbox-plane.md Phase 3
// item 2).
//
// A flat cluster has one view of a node: its own gossip. A remote cell has
// two. The cell's own link to the node (a gateway's session, or a worker's
// capacity pushes, which come through a gateway's entry) is one; the
// liveness reports, in which each gateway names the workers its own gossip
// sees alive, are the other. The leader treats a node behind the link as
// dead only when both lose it:
//
//	own link  reports                            verdict
//	alive     any                                alive (the views disagree: no move)
//	gone      a gateway names it                 alive
//	gone      a gateway that named it lost it    confirmed: moves, even above the brake's share
//	gone      no gateway that named it reports   unheard: held, as D8 says, until a manual release
//
// A flat node gossip shows dead is unconfirmed: there is no second view,
// and the brake's share rule decides (brake.go). One that gossip has
// forgotten while no gateway reports is unheard too, as the dead-owner loop
// left it before (the plan's link rule, M1).
//
// Naming: these are liveness reports, not controlplane.Witness, which is
// the audit witness.

// deathVerdict is the dead-owner loop's judgement of one node.
type deathVerdict int

const (
	// deathNone: the node is alive.
	deathNone deathVerdict = iota
	// deathUnconfirmed: gossip shows it dead and nothing else can say.
	deathUnconfirmed
	// deathConfirmed: its own link and the gateways both lost it.
	deathConfirmed
	// deathUnheard: the cell cannot hear the node either way (D8).
	deathUnheard
)

// livenessViewsDisagree counts the checks that found a node behind the
// link the gateways no longer name while its own link still reaches the
// cell. It is not moved. It rises once per check (about every 5 s) while
// the views disagree.
var livenessViewsDisagree = expvar.NewInt("aerolvm_cluster_liveness_views_disagree_total")

// ownerVerdict judges nodeID for the dead-owner loop. A node behind the
// link is judged by its own link and the liveness reports, never by the
// member list's alive flag, which stands still while the cell is unheard.
func (c *Cluster) ownerVerdict(nodeID string) deathVerdict {
	m, inGossip := c.gossip.lookupMember(nodeID)
	l := c.link
	remote := l != nil && ((inGossip && isLinkInternalURL(m.InternalURL)) || l.witness.holds(nodeID))
	if !remote {
		switch {
		case inGossip && m.Alive:
			return deathNone
		case l != nil && !inGossip && !l.witness.heard():
			return deathUnheard
		}
		return deathUnconfirmed
	}
	verdict := l.witness.verdict(nodeID)
	if verdict == witnessAlive {
		return deathNone
	}
	if c.ownLinkAlive(nodeID, time.Now()) {
		// Only a gateway that lost it is a second view that disagrees. With
		// no gateway reporting, the worker's own pushes, which ride a
		// gateway's entry, run out within their lease on their own.
		if verdict == witnessLost {
			livenessViewsDisagree.Add(1)
		}
		return deathNone
	}
	if verdict == witnessLost {
		return deathConfirmed
	}
	return deathUnheard
}

// ownerAlive is ownerVerdict's "alive", the one test the dead-owner loop
// and its rejoin fence share.
func (c *Cluster) ownerAlive(nodeID string) bool {
	return c.ownerVerdict(nodeID) == deathNone
}

// ownLinkAlive reports whether nodeID reaches this server by itself: a
// gateway's own session, or a worker's capacity push inside its lease.
func (c *Cluster) ownLinkAlive(nodeID string, now time.Time) bool {
	if c.link != nil && c.link.server != nil && c.link.server.IsLinked(nodeID) {
		return true
	}
	return c.capacityLeases.heardWithin(nodeID, now)
}
