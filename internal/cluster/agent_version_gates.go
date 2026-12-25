package cluster

// Every version gate on a worker or ingress node goes through one of the
// two methods below, never through a.gossip directly
// (TestAgentGatesReadNoGossipDirectly). In remote mode no orchestrator node
// is in the cell's gossip (controlPlaneMembers reads the link instead), so a
// gate that read gossip alone was always false there on the control
// plane's version, and on the whole cluster's version it saw only the
// cell.

// controlPlaneAtLeast reports whether every orchestrator node this agent
// knows of advertises fv >= v; false while it knows of none.
//
// In remote mode it reads the link's servers (agentLink.serverVersions):
// the last sync answer that named any, kept through a link outage. A gate
// that chose a new path then does not flip back to the old one because
// the link dropped, and the next answer that shows a node below v turns it
// off. An orchestrator node from before the versions were sent reports 0,
// which holds the gate, the same answer as before. Otherwise every server
// is in this node's gossip.
func (a *Agent) controlPlaneAtLeast(v int) bool {
	if a == nil {
		return false
	}
	if a.link != nil {
		return linkServersAtLeast(a.link.serverVersions(), v)
	}
	return a.gossip.controlPlaneAtLeast(v)
}

// liveMembersAtLeast reports whether every live member of the cluster
// advertises fv >= v: the gossip floor (gossipNode.liveMembersAtLeast) and,
// in remote mode, where that floor covers only this cell, every
// orchestrator node too (controlPlaneAtLeast). The usual order upgrades the
// servers first, but a gate must not lean on it: a hand-run upgrade or a
// server rollback breaks that order.
func (a *Agent) liveMembersAtLeast(v int) bool {
	if a == nil || !a.gossip.liveMembersAtLeast(v) {
		return false
	}
	return a.link == nil || a.controlPlaneAtLeast(v)
}

// linkServersAtLeast reports whether every server advertises fv >= v;
// false for none.
func linkServersAtLeast(servers []LinkMember, v int) bool {
	for _, s := range servers {
		if s.FSMOpsVersion < v {
			return false
		}
	}
	return len(servers) > 0
}
