package cluster

import (
	"expvar"
	"sync"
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

// cellFloor is the gossip floor that liveMembersAtLeast compares: the
// lowest fv among the live members this node sees, and 0 while that view
// proves nothing (no live member, or this node alone with peers still to
// join). So liveMembersAtLeast(v) is cellFloor() >= v for every gate
// version (TestGossipCellFloorMatchesTheGate). In remote mode the gossip
// holds only the node's cell.
func (g *gossipNode) cellFloor() int64 {
	if g == nil {
		return 0
	}
	floor, alive := g.currentMemberIndex().featureFloor()
	if alive == 0 || (alive == 1 && len(g.rejoinPeers()) > 0) {
		return 0
	}
	return floor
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

// agentVersionGates are every agent-side gate: the seven that read the
// control plane and the nine that read the whole cluster. The gate expvar
// reports each one, and the remote-mode tests run each one;
// TestAgentVersionGatesListEveryGate fails when an Agent method names a
// gate constant and is not here.
var agentVersionGates = []agentGate{
	{"RestoredConfirmSupported", restoreHoldFSMOpsVersion, true, (*Agent).RestoredConfirmSupported},
	{"RestoreHoldReportSupported", restoreHoldReportFSMOpsVersion, true, (*Agent).RestoreHoldReportSupported},
	{"moveHandoffReplicated", moveHandoffFSMOpsVersion, true, (*Agent).moveHandoffReplicated},
	{"deleteProofReadServed", deleteProofAwaitFSMOpsVersion, true, (*Agent).deleteProofReadServed},
	{"reservationOwnerFenceReplicated", reservationOwnerFenceFSMOpsVersion, true, (*Agent).reservationOwnerFenceReplicated},
	{"CommandCallsStamped", actionLogCommandCallFSMOpsVersion, true, (*Agent).CommandCallsStamped},
	{"CommandCallsTimed", actionLogTimedCallFSMOpsVersion, true, (*Agent).CommandCallsTimed},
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

// The gate expvars read agentGateSource: the last agent built in this
// process (one per process in production). NewAgent sets it and Close
// clears it, both through useAgentGateSource, which agentGateMu keeps in
// step with the gauge's keys. Neither runs on a request path.
var (
	agentGateMu     sync.Mutex
	agentGateSource atomic.Pointer[Agent]
	// aerolvm_agent_version_gate is each gate's value, 1 (on) or 0 (off),
	// keyed by gate: an expvar.Map of numbers, so the Prometheus and OTEL
	// exporters emit one series per gate. It is empty with no agent (a
	// server node, a single node, cluster mode off), so a gate never reads
	// as off where there is none.
	agentGateGauge = expvar.NewMap("aerolvm_agent_version_gate")
	// aerolvm_agent_version_gate_needs is the cluster version each gate
	// waits for, keyed and emptied like the gauge. Together with
	// aerolvm_agent_link_servers_fsm_ops_version it tells a gate the
	// servers hold off from one held off by something else, which the
	// gate alerts in setup/prometheus/sandboxd-alerts.yml read. A rule
	// cannot hold the versions itself: they change with each release.
	agentGateNeeds = expvar.NewMap("aerolvm_agent_version_gate_needs")
	// aerolvm_agent_version_gate_cell_needs is the version each gate needs
	// from the members of the node's own gossip (its cell, in remote
	// mode): its version for a gate on the whole cluster, 0 for one that
	// reads only the servers. Keyed and emptied like the gauge. With
	// aerolvm_agent_cell_fsm_ops_version it tells a gate a node of the
	// cell holds off (SandboxdAgentVersionGatesHeldByCell, expected during
	// a rollout) from a gate that reads the wrong thing
	// (SandboxdAgentVersionGateStuckOff, a bug). Without it the rule could
	// not tell the two apart: every gate needs the servers, only some need
	// the cell.
	agentGateCellNeeds = expvar.NewMap("aerolvm_agent_version_gate_cell_needs")
)

// aerolvm_agent_version_gates is the same gates as one JSON object, with
// the link view they read in remote mode (agentGateReport). Before these
// two, nothing showed a gate that stayed off, which is how the remote-mode
// gates (#2230) hid. Both are computed on read, from the gates' own
// methods, so they add no work outside a scrape. The JSON object shows on
// /debug/vars only: the exporters take numbers and maps of numbers.
func init() {
	expvar.Publish("aerolvm_agent_version_gates", expvar.Func(func() any { return agentGateReport(agentGateSource.Load()) }))
	expvar.Publish("aerolvm_agent_link_servers_fsm_ops_version", expvar.Func(func() any { return agentLinkServersFloor(agentGateSource.Load()) }))
	expvar.Publish("aerolvm_agent_cell_fsm_ops_version", expvar.Func(func() any { return agentCellFloor(agentGateSource.Load()) }))
}

// useAgentGateSource points the gate expvars at a; nil empties the gauge.
func useAgentGateSource(a *Agent) {
	agentGateMu.Lock()
	defer agentGateMu.Unlock()
	useAgentGateSourceLocked(a)
}

func useAgentGateSourceLocked(a *Agent) {
	agentGateSource.Store(a)
	agentGateGauge.Init()
	agentGateNeeds.Init()
	agentGateCellNeeds.Init()
	if a == nil {
		return
	}
	for _, g := range agentVersionGates {
		agentGateGauge.Set(g.name, expvar.Func(func() any { return agentGateValue(g, agentGateSource.Load()) }))
		needs := new(expvar.Int)
		needs.Set(int64(g.v))
		agentGateNeeds.Set(g.name, needs)
		cellNeeds := new(expvar.Int)
		if !g.controlPlane {
			cellNeeds.Set(int64(g.v))
		}
		agentGateCellNeeds.Set(g.name, cellNeeds)
	}
}

// dropAgentGateSource clears the gate expvars' source if it is still a
// (Agent.Close): a newer agent's stays.
func dropAgentGateSource(a *Agent) {
	agentGateMu.Lock()
	defer agentGateMu.Unlock()
	if agentGateSource.Load() == a {
		useAgentGateSourceLocked(nil)
	}
}

// agentGateValue is g on a, as the expvars show it: 1 or 0.
func agentGateValue(g agentGate, a *Agent) int {
	if g.allowed(a) {
		return 1
	}
	return 0
}

// agentLinkServersFloor is aerolvm_agent_link_servers_fsm_ops_version on
// a: the lowest version among the servers its gates read through the link
// (agentLink.serverVersions), and 0 while it knows of none. A gate that
// reads the servers is on exactly when this is at or above the gate's
// version. With no agent or no link it is nil, which neither exporter
// emits (they take numbers only): a node with no link has no servers to
// compare, so the alert sees no series there.
func agentLinkServersFloor(a *Agent) any {
	if a == nil || a.link == nil {
		return nil
	}
	servers := a.link.serverVersions()
	if len(servers) == 0 {
		return 0
	}
	floor := servers[0].FSMOpsVersion
	for _, s := range servers[1:] {
		floor = min(floor, s.FSMOpsVersion)
	}
	return floor
}

// CellServerFloor is the lowest cluster version the cell's servers report
// over the link (agentLinkServersFloor), 0 with none or outside remote
// mode. No gate reads it: the action-log match names it in its warning
// when the cell's reported versions go down below a gate it latched
// (internal/actionlogmatch GateLatch, #2691).
func (a *Agent) CellServerFloor() int {
	floor, _ := agentLinkServersFloor(a).(int)
	return floor
}

// AgentGateVersion is the cluster version that turns the agent gate
// named name on (agentVersionGates), and false for no such gate.
func AgentGateVersion(name string) (int, bool) {
	for _, g := range agentVersionGates {
		if g.name == name {
			return g.v, true
		}
	}
	return 0, false
}

// agentCellFloor is aerolvm_agent_cell_fsm_ops_version on a: the gossip
// floor its gates on the whole cluster compare (gossipNode.cellFloor). A
// gate on the whole cluster is on exactly when this and, in remote mode,
// the link floor are both at or above its version. With no agent it is
// nil, which neither exporter emits.
func agentCellFloor(a *Agent) any {
	if a == nil {
		return nil
	}
	return a.gossip.cellFloor()
}

// agentGateServer is one orchestrator node in the gate report.
type agentGateServer struct {
	NodeID        string `json:"node_id"`
	FSMOpsVersion int    `json:"fsm_ops_version"`
}

// agentGateReport is the JSON expvar's value for a. With no agent it is
// {"agent": false} and nothing else. With one, "agent" is true, "gates"
// maps each gate to 1 or 0, and "cell_fsm_ops_version" is the gossip floor
// (gossipNode.cellFloor). An agent with a link adds "link_servers", the
// servers its gates read, and "link_view_updated_unix", when that list
// last came from an answer (0 before the first).
func agentGateReport(a *Agent) map[string]any {
	if a == nil {
		return map[string]any{"agent": false}
	}
	gates := make(map[string]int, len(agentVersionGates))
	for _, g := range agentVersionGates {
		gates[g.name] = agentGateValue(g, a)
	}
	out := map[string]any{"agent": true, "gates": gates, "cell_fsm_ops_version": a.gossip.cellFloor()}
	if a.link == nil {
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
