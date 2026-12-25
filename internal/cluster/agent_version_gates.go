package cluster

import (
	"expvar"
	"sync/atomic"
)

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

// agentGate is one version gate a worker or ingress node checks.
type agentGate struct {
	name string
	v    int
	// controlPlane gates read the orchestrator nodes alone; the others
	// read every live member.
	controlPlane bool
	allowed      func(*Agent) bool
}

// agentVersionGates are every agent-side gate: the three that read the
// control plane and the nine that read the whole cluster. The gate expvar
// reports each one, and the remote-mode tests run each one;
// TestAgentVersionGatesListEveryGate fails when an Agent method names a
// gate constant and is not here.
var agentVersionGates = []agentGate{
	{"RestoredConfirmSupported", restoreHoldFSMOpsVersion, true, (*Agent).RestoredConfirmSupported},
	{"RestoreHoldReportSupported", restoreHoldReportFSMOpsVersion, true, (*Agent).RestoreHoldReportSupported},
	{"moveHandoffReplicated", moveHandoffFSMOpsVersion, true, (*Agent).moveHandoffReplicated},
	{"AuditCallerWritesAllowed", auditCallerFSMOpsVersion, false, (*Agent).AuditCallerWritesAllowed},
	{"deletedLifecycleFenceReplicated", deletedLifecycleFenceFSMOpsVersion, false, (*Agent).deletedLifecycleFenceReplicated},
	{"DestroyAtAllowed", destroyAtFSMOpsVersion, false, (*Agent).DestroyAtAllowed},
	{"IdentityAllowed", identityFSMOpsVersion, false, (*Agent).IdentityAllowed},
	{"ServerKeyRingAllowed", ServerKeyRingFSMOpsVersion, false, (*Agent).ServerKeyRingAllowed},
	{"specVersionFenceReplicated", specVersionFenceFSMOpsVersion, false, (*Agent).specVersionFenceReplicated},
	{"SSHSessionOwnerRecordAllowed", sshSessionOwnerRecordFSMOpsVersion, false, (*Agent).SSHSessionOwnerRecordAllowed},
	{"TokenPortsAllowed", tokenPortFSMOpsVersion, false, (*Agent).TokenPortsAllowed},
	{"VolumeReclaimsReplicated", volumeReclaimFSMOpsVersion, false, (*Agent).VolumeReclaimsReplicated},
}

// agentGateSource is the agent the gate expvar reads: the last one built in
// this process (one per process in production). Close clears it.
var agentGateSource atomic.Pointer[Agent]

// aerolvm_agent_version_gates shows whether this node's gates are on, and
// in remote mode the link view they read. Before it, nothing showed a
// gate that stayed off, which is how the remote-mode gates (#2230) hid. It
// is computed on read, from the same helpers the gates use, so it adds no
// work outside a scrape. It is a JSON object, so it shows on /debug/vars
// only: the Prometheus exporter takes numbers and maps of numbers.
func init() {
	expvar.Publish("aerolvm_agent_version_gates", expvar.Func(func() any { return agentGateReport(agentGateSource.Load()) }))
}

// agentGateServer is one orchestrator node in the gate report.
type agentGateServer struct {
	NodeID        string `json:"node_id"`
	FSMOpsVersion int    `json:"fsm_ops_version"`
}

// agentGateReport is the expvar's value for a: "gates" maps each gate to
// 1 (on) or 0 (off), and every gate is 0 with no agent (a server node). An
// agent with a link adds "link_servers", the servers its gates read, and
// "link_view_updated_unix", when that list last came from an answer (0
// before the first).
func agentGateReport(a *Agent) map[string]any {
	gates := make(map[string]int, len(agentVersionGates))
	for _, g := range agentVersionGates {
		gates[g.name] = 0
		if g.allowed(a) {
			gates[g.name] = 1
		}
	}
	out := map[string]any{"gates": gates}
	if a == nil || a.link == nil {
		return out
	}
	servers, updated := a.link.serverView()
	list := make([]agentGateServer, 0, len(servers))
	for _, s := range servers {
		list = append(list, agentGateServer{NodeID: s.NodeID, FSMOpsVersion: s.FSMOpsVersion})
	}
	var at int64
	if !updated.IsZero() {
		at = updated.Unix()
	}
	out["link_servers"] = list
	out["link_view_updated_unix"] = at
	return out
}
