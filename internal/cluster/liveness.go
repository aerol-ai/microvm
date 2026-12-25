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
// is dead only on positive evidence: every gateway that named it in its
// evidence window has reported without it since, without a gap, for
// linkConfirmAfter (link_sync.go, verdict). An operator deleting the node,
// or calling it gone, is the other positive evidence (brake.go). Anything
// else is alive or unheard, and the brake holds an unheard node:
//
//	own link  reports                                         verdict
//	any       every gateway that named it, settled, lost it   confirmed: moves, even above the brake's share
//	alive     anything else                                   alive
//	gone      a gateway names it                              alive (a gateway veto; alerted after a while)
//	gone      a gateway that named it went quiet              unheard: held
//	gone      no gateway this server heard named it           unheard: held (it forgot, or restarted)
//	gone      this server heard the cell under one window     unheard: held (a fresh server confirms nothing)
//
// The gateways' settled absence wins over the node's own link (the views
// disagree, and are counted). The node is then dead for the lease too: the
// peer check that lets its lease reads through (IsLivePeer, livePeer)
// reads this same verdict, so it cannot renew its ownership lease, its
// own fence stops its sandboxes within that lease, and the grace (at least
// twice the lease) runs out after that. One answer for "alive": a node the
// loop keeps can renew, and a node it would move cannot.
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
// link the gateways lost (settled, none names it) while its own link still
// reaches the cell. The gateways win: it is dead, so it cannot renew its
// lease and it moves after the grace. It rises once per tick (about every
// 5 s) while the views disagree.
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
	if v, byGossip := j.gossipVerdict(nodeID); byGossip {
		return v
	}
	witness := witnessUnheard
	if c.link != nil {
		witness = c.link.witness.verdict(nodeID)
	}
	own := c.ownLinkAlive(nodeID, j.now)
	switch {
	case witness == witnessLost:
		// The gateways' settled absence wins over the node's own link (a
		// capacity push still riding a gateway's entry, say): the peer
		// check reads this verdict, so the node cannot renew its lease
		// and fences itself before the grace runs out.
		if own && j.tick {
			livenessViewsDisagree.Add(1)
		}
		return deathConfirmed
	case own:
		return deathNone
	case c.link == nil:
		// A server without the link in a remote cell: it cannot hear the
		// data plane at all.
		return deathUnheard
	case witness == witnessAlive:
		// A gateway names it while its own link is down: a gateway veto.
		// It is not moved, so it is timed for its alert: a worker the
		// cell cannot reach must not strand its sandboxes quietly.
		if j.tick {
			j.vetoes[nodeID] = true
		}
		return deathNone
	}
	return deathUnheard
}

// gossipVerdict is the verdict of a node judged by gossip alone, and
// whether nodeID is one: every node of a flat cluster, and on a remote
// cell the orchestrator's own nodes, those gossip holds at their own
// address, or held there lately (the member list drops a dead node on its
// next refresh), and the Raft servers.
func (j *livenessJudge) gossipVerdict(nodeID string) (deathVerdict, bool) {
	m, inGossip := j.c.gossip.lookupMember(nodeID)
	if !j.remote {
		if inGossip && m.Alive {
			return deathNone, true
		}
		return deathUnconfirmed, true
	}
	flat := inGossip && !isLinkInternalURL(m.InternalURL)
	if !inGossip {
		flat = j.c.brake.wasFlat(nodeID)
	}
	if flat || j.serverSet()[nodeID] {
		if inGossip && m.Alive && !isLinkInternalURL(m.InternalURL) {
			return deathNone, true
		}
		return deathUnconfirmed, true
	}
	return deathNone, false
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

// livePeer is the peer check's answer (IsLivePeer) for a node behind a
// remote cell's link: alive exactly when the dead-owner loop's verdict
// is. A worker's ownership lease is renewed only by reads this check lets
// through, so the two must agree. A worker the loop keeps but the check
// refused would lose its lease and stop its sandboxes, and nothing would
// ever move them. judged is false for a node judged by gossip alone, which
// the member check reads the same way, and off a remote cell.
func (c *Cluster) livePeer(nodeID string) (alive, judged bool) {
	if c == nil || c.gossip == nil || c.fsm == nil {
		return false, false
	}
	j := c.newLivenessJudge(time.Now(), nil, false)
	if _, byGossip := j.gossipVerdict(nodeID); byGossip {
		return false, false
	}
	return j.verdict(nodeID) == deathNone, true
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
	// deadOwnerGraceSeconds is the longest dead-owner grace the leader
	// waits for a node heard within the last hour (deadOwnerGraces).
	deadOwnerGraceSeconds = expvar.NewInt("aerolvm_cluster_dead_owner_grace_seconds")
	// deadOwnerGraceRaised is 1 while that grace is twice a worker's lease,
	// not SB_DEAD_OWNER_GRACE, because the setting is too short.
	deadOwnerGraceRaised = expvar.NewInt("aerolvm_cluster_dead_owner_grace_raised")
	// linkServersMissing is how many servers of a remote cell do not serve
	// the link (no SB_CLUSTER_LINK_LISTEN), as the leader sees it.
	linkServersMissing = expvar.NewInt("aerolvm_cluster_link_servers_missing")
	// deadOwnerMarkerWaits counts the dead-owner ticks that moved nothing
	// because a cell generation marker was pending (reconcileDeadOwners).
	deadOwnerMarkerWaits = expvar.NewInt("aerolvm_cluster_dead_owner_marker_waits_total")
)

// recentLeaseWindow is how long a worker's reported lease counts for the
// nodes this server holds no lease for: a worker that has not reported in
// that long was scaled in or is down, and its own failover reads its own
// lease anyway.
const recentLeaseWindow = time.Hour

// deadOwnerGraces is the grace the leader waits on this tick, for each
// node. A worker trusts its ownership lease for half its own grace, and
// the other half is the margin for clock rates, the loops' ticks and the
// time it takes to call a node dead (OwnershipLease). Should the cell's
// grace be set below a worker's lease plus that margin (a rollback on the
// servers alone, say), the leader could move a sandbox the worker still
// runs. So on a remote cell, whose workers send their lease with their
// capacity, each node waits at least twice its own lease, the one it acts
// on (nodeOwnershipLease), and the leader says so. A node's lease sets
// only its own wait: one worker that once ran with a long grace must not
// slow every other node's failover for good. A node this server holds no
// lease for (it never reported one here) waits twice the longest lease a
// node reported within recentLeaseWindow, the safe side; a node deleted or
// called gone is left out of that, and so is a lease older than the
// window, so a follower that becomes leader brings no old maximum back.
// The gauges show that cell-wide wait. A flat cluster keeps
// SB_DEAD_OWNER_GRACE.
func (c *Cluster) deadOwnerGraces(remote bool, now time.Time) func(nodeID string) time.Duration {
	set := DeadOwnerGrace(c.cfg)
	cell := set
	if remote {
		cell = max(set, 2*c.capacityLeases.longestRecentOwnershipLease(now.Add(-recentLeaseWindow), c.nodeRemoved))
	}
	raised := cell != set
	deadOwnerGraceSeconds.Set(int64(cell / time.Second))
	deadOwnerGraceRaised.Set(0)
	if raised {
		deadOwnerGraceRaised.Set(1)
	}
	if c.brake != nil && c.brake.setGrace(cell) && raised && c.logger != nil {
		c.logger.Warn("cluster: SB_DEAD_OWNER_GRACE is shorter than twice a worker's ownership lease; the leader waits longer",
			"configured", set, "used", cell)
	}
	return func(nodeID string) time.Duration {
		if !remote {
			return set
		}
		if c.capacityLeases.ownershipLeaseOf(nodeID) > 0 {
			return max(set, 2*c.nodeOwnershipLease(nodeID))
		}
		return cell
	}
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
