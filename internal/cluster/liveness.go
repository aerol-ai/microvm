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
// sees alive, are the other.
//
// The rule on a remote cell (the coordinator's decision for #1960, D8:
// never run a sandbox twice): the default is hold. A node behind the link
// whose own link is down is dead only on positive evidence: every gateway
// that named it in its evidence window has reported without it since,
// without a gap, for linkConfirmAfter (link_sync.go, verdict). An operator
// deleting the node, or calling it gone, is the other positive evidence
// (brake.go). Anything else is unheard, and the brake holds it:
//
//	own link  reports                                         verdict
//	alive     any                                             alive (the views disagree if a gateway lost it)
//	gone      a gateway names it                              alive (a gateway veto; alerted after a while)
//	gone      every gateway that named it, settled, lost it   confirmed: moves, even above the brake's share
//	gone      a gateway that named it went quiet              unheard: held
//	gone      no gateway this server heard named it           unheard: held (it forgot, or restarted)
//	gone      this server heard the cell under one window     unheard: held (a fresh server confirms nothing)
//
// On a remote cell, the only nodes judged by gossip alone are those gossip
// holds at a real address and the Raft servers: the orchestrator nodes.
// A server without the link in a cell whose other servers serve it (a
// voter that missed SB_CLUSTER_LINK_LISTEN) cannot hear the data plane, so
// every other node is unheard on it.
//
// One tick judges each node once (livenessJudge), and the marks, the
// brake's count, its holds, held_nodes and the gauges all read that one
// verdict, so they never disagree.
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
	// deathConfirmed: its own link and every gateway that saw it lost it.
	deathConfirmed
	// deathUnheard: the cell cannot hear the node either way (D8).
	deathUnheard
)

// livenessViewsDisagree counts the checks that found a node behind the
// link a gateway no longer names while its own link still reaches the
// cell. It is not moved. It rises once per tick (about every 5 s) while
// the views disagree.
var livenessViewsDisagree = expvar.NewInt("aerolvm_cluster_liveness_views_disagree_total")

// livenessJudge judges nodes for one dead-owner tick, each node once.
type livenessJudge struct {
	c   *Cluster
	now time.Time
	// servers is the Raft configuration's servers; nil means not read
	// yet (serverSet reads it once, when a verdict needs it).
	servers map[string]bool
	// remote is a remote cell: this server serves the link, or a peer
	// server says it does.
	remote bool
	// tick marks the loop's own judge: it counts the views-disagree checks
	// and the gateway vetoes. A one-off check (the rejoin fence) does not.
	tick    bool
	cache   map[string]deathVerdict
	vetoes  map[string]bool
	servedN int // the control-plane members that serve the link
	missing int // the control-plane members that do not, in a remote cell
}

// newLivenessJudge reads what every verdict of the tick shares: whether
// the cell is remote. servers may be nil: it is read when first needed.
func (c *Cluster) newLivenessJudge(now time.Time, servers map[string]bool, tick bool) *livenessJudge {
	j := &livenessJudge{c: c, now: now, servers: servers, tick: tick, cache: map[string]deathVerdict{}, vetoes: map[string]bool{}}
	j.remote = c.link != nil
	if c.gossip != nil {
		var others int
		for _, m := range c.gossip.currentMemberIndex().controlPlaneSnapshot() {
			if m.NodeID == "" || m.NodeID == c.nodeID || !m.Alive || isLinkInternalURL(m.InternalURL) {
				continue
			}
			others++
			if m.LinkServer {
				j.servedN++
			}
		}
		if j.servedN > 0 {
			j.remote = true
		}
		if j.remote {
			j.missing = others - j.servedN
			if c.link == nil {
				j.missing++ // this server itself
			}
		}
	}
	return j
}

// serverSet is the Raft configuration's servers, read once per judge.
func (j *livenessJudge) serverSet() map[string]bool {
	if j.servers == nil {
		j.servers = j.c.raftServerSet()
	}
	return j.servers
}

// raftServerSet is the Raft configuration's servers, or an empty set
// without Raft.
func (c *Cluster) raftServerSet() map[string]bool {
	out := map[string]bool{}
	if c == nil || c.raft == nil || c.raft.raft == nil {
		return out
	}
	if f := c.raft.raft.GetConfiguration(); f.Error() == nil {
		for _, s := range f.Configuration().Servers {
			out[string(s.ID)] = true
		}
	}
	return out
}

// verdict judges nodeID, once per tick.
func (j *livenessJudge) verdict(nodeID string) deathVerdict {
	if v, ok := j.cache[nodeID]; ok {
		return v
	}
	v := j.judge(nodeID)
	j.cache[nodeID] = v
	return v
}

func (j *livenessJudge) judge(nodeID string) deathVerdict {
	c := j.c
	if c.fsm.isNodeDenied(nodeID) {
		return deathConfirmed // the operator deleted it
	}
	m, inGossip := c.gossip.lookupMember(nodeID)
	if !j.remote {
		if inGossip && m.Alive {
			return deathNone
		}
		return deathUnconfirmed
	}
	// On a remote cell only the orchestrator's own nodes are judged by
	// gossip: those it holds at their own address, or held there lately
	// (the member list drops a dead node on its next refresh), and the
	// Raft servers.
	flat := inGossip && !isLinkInternalURL(m.InternalURL)
	if !inGossip {
		flat = c.brake.wasFlat(nodeID)
	}
	if flat || j.serverSet()[nodeID] {
		if inGossip && m.Alive && !isLinkInternalURL(m.InternalURL) {
			return deathNone
		}
		return deathUnconfirmed
	}
	if c.ownLinkAlive(nodeID, j.now) {
		// Only a gateway that lost it is a second view that disagrees. With
		// no gateway reporting, the worker's own pushes, which ride a
		// gateway's entry, run out within their lease on their own.
		if j.tick && c.link != nil && c.link.witness.verdict(nodeID) == witnessLost {
			livenessViewsDisagree.Add(1)
		}
		return deathNone
	}
	if c.link == nil {
		// A server without the link in a remote cell: it cannot hear the
		// data plane at all.
		return deathUnheard
	}
	switch c.link.witness.verdict(nodeID) {
	case witnessAlive:
		// A gateway names it while its own link is down: a gateway veto.
		// It is not moved, so it is timed for its alert: a worker the
		// cell cannot reach must not strand its sandboxes quietly.
		if j.tick {
			j.vetoes[nodeID] = true
		}
		return deathNone
	case witnessLost:
		return deathConfirmed
	}
	return deathUnheard
}

// ownerVerdict judges nodeID now, alone (the rejoin fence, tests).
func (c *Cluster) ownerVerdict(nodeID string) deathVerdict {
	return c.newLivenessJudge(time.Now(), nil, false).verdict(nodeID)
}

// ownerAlive is ownerVerdict's "alive", the one test the dead-owner loop
// and its rejoin fence share.
func (c *Cluster) ownerAlive(nodeID string) bool {
	return c.ownerVerdict(nodeID) == deathNone
}

// markByVerdict marks nodeID from its verdict: an alive node is cleared
// (alive), an unheard one gets an unheard mark, any other a dead one.
func (c *Cluster) markByVerdict(nodeID string, v deathVerdict, now time.Time, alive func(string)) {
	switch v {
	case deathNone:
		alive(nodeID)
	case deathUnheard:
		c.deadOwners.markUnheard(nodeID, now)
	default:
		c.deadOwners.markDead(nodeID, now)
	}
}

var (
	// deadOwnerGraceSeconds is the dead-owner grace the leader uses.
	deadOwnerGraceSeconds = expvar.NewInt("aerolvm_cluster_dead_owner_grace_seconds")
	// deadOwnerGraceRaised is 1 while that grace is twice the workers' lease,
	// not SB_DEAD_OWNER_GRACE, because the setting is too short.
	deadOwnerGraceRaised = expvar.NewInt("aerolvm_cluster_dead_owner_grace_raised")
	// linkServersMissing is how many servers of a remote cell do not serve
	// the link (no SB_CLUSTER_LINK_LISTEN), as the leader sees it.
	linkServersMissing = expvar.NewInt("aerolvm_cluster_link_servers_missing")
)

// effectiveDeadOwnerGrace is the grace the leader waits on this tick. A
// worker trusts its ownership lease for half its own grace, and the other
// half is the margin for clock rates, the loops' ticks and the time it
// takes to call a node dead (OwnershipLease). Should the cell's grace be
// set below a worker's lease plus that margin (a rollback on the servers
// alone, say), the leader could move a sandbox the worker still runs. So
// on a remote cell, whose workers send their lease with their capacity,
// the leader waits at least twice the longest lease it heard, and says so.
// A flat cluster keeps SB_DEAD_OWNER_GRACE.
func (c *Cluster) effectiveDeadOwnerGrace(remote bool) time.Duration {
	set := DeadOwnerGrace(c.cfg)
	grace := set
	if remote {
		grace = max(grace, 2*c.capacityLeases.longestOwnershipLease())
	}
	raised := grace != set
	deadOwnerGraceSeconds.Set(int64(grace / time.Second))
	deadOwnerGraceRaised.Set(0)
	if raised {
		deadOwnerGraceRaised.Set(1)
	}
	if c.brake != nil && c.brake.setGrace(grace) && raised && c.logger != nil {
		c.logger.Warn("cluster: SB_DEAD_OWNER_GRACE is shorter than twice a worker's ownership lease; the leader waits longer",
			"configured", set, "used", grace)
	}
	return grace
}

// noteLinkServers sets the remote cell's missing-link gauge, and warns when
// it changes to a count above zero. A server without the link cannot hear
// the data plane: as leader it holds every death behind the link.
func (c *Cluster) noteLinkServers(j *livenessJudge) {
	linkServersMissing.Set(int64(j.missing))
	if c.brake != nil && c.brake.setLinkMissing(j.missing) && j.missing > 0 && c.logger != nil {
		c.logger.Warn("cluster: a server of this remote cell does not serve the link (SB_CLUSTER_LINK_LISTEN); set it on every server",
			"servers_missing", j.missing)
	}
}

// ownLinkAlive reports whether nodeID reaches this server by itself: a
// gateway's own session, or a worker's capacity push inside its lease.
func (c *Cluster) ownLinkAlive(nodeID string, now time.Time) bool {
	if c.link != nil && c.link.server != nil && c.link.server.IsLinked(nodeID) {
		return true
	}
	return c.capacityLeases.heardWithin(nodeID, now)
}
