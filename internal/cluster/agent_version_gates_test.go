package cluster

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/hashicorp/memberlist"
)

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
// control plane and the nine that read the whole cluster.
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

// lowestAgentGate is the lowest version any agent gate needs: a server
// one below it holds every gate.
func lowestAgentGate() int {
	low := fsmOpsVersion
	for _, g := range agentVersionGates {
		low = min(low, g.v)
	}
	return low
}

// gatesOn lists the gates that are on for a, and those that are off.
func gatesOn(a *Agent) (on, off []string) {
	for _, g := range agentVersionGates {
		if g.allowed(a) {
			on = append(on, g.name)
		} else {
			off = append(off, g.name)
		}
	}
	return on, off
}

// gateAgent is a worker whose cell's gossip holds itself and one more
// worker at cellV. remote gives it a link whose last answer names servers;
// nil servers is a link with no answer yet. A flat agent's gossip holds the
// servers instead.
func gateAgent(cellV int, remote bool, servers []LinkMember) *Agent {
	index := newGossipMemberIndex()
	for _, id := range []string{"wkr-self", "wkr-2"} {
		index.upsert(Member{NodeID: id, Alive: true, Role: config.NodeRoleWorker, InternalURL: "http://" + id, FSMOpsVersion: cellV})
	}
	a := &Agent{nodeID: "wkr-self", gossip: &gossipNode{}}
	if remote {
		a.link = &agentLink{}
		if servers != nil {
			a.link.info.Store(&LinkInfo{NodeID: "orch-1", Servers: servers})
		}
	} else {
		for _, s := range servers {
			index.upsert(Member{NodeID: s.NodeID, Alive: true, Role: config.NodeRoleServer, InternalURL: "http://" + s.NodeID, FSMOpsVersion: s.FSMOpsVersion})
		}
	}
	a.gossip.setMemberIndex(index)
	return a
}

func linkServers(vs ...int) []LinkMember {
	out := make([]LinkMember, 0, len(vs))
	for i, v := range vs {
		out = append(out, LinkMember{NodeID: "orch-" + string(rune('1'+i)), Role: config.NodeRoleServer, FSMOpsVersion: v})
	}
	return out
}

// In remote mode every gate reads the orchestrator nodes from the link's
// last answer; before, the three control-plane gates were always off there
// (no server in the cell's gossip) and the nine others saw only the cell.
func TestAgentGatesReadTheLinkInRemoteMode(t *testing.T) {
	fv, low := fsmOpsVersion, lowestAgentGate()
	for _, tc := range []struct {
		name   string
		cellV  int
		remote bool
		// servers is nil for a link with no answer yet.
		servers []LinkMember
		want    bool
	}{
		{"remote: every server new", fv, true, linkServers(fv, fv), true},
		{"remote: no answer yet", fv, true, nil, false},
		{"remote: an answer that names no server", fv, true, []LinkMember{}, false},
		{"remote: one server below every gate", fv, true, linkServers(fv, low-1), false},
		{"remote: a server from before the versions were sent", fv, true, linkServers(fv, 0), false},
		{"remote: the cell below every gate", low - 1, true, linkServers(fv, fv), false},
		{"flat: every server new", fv, false, linkServers(fv, fv), true},
		{"flat: one server below every gate", fv, false, linkServers(fv, low-1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := gateAgent(tc.cellV, tc.remote, tc.servers)
			for _, g := range agentVersionGates {
				want := tc.want
				if g.controlPlane && tc.cellV < fv {
					// The control-plane gates read the servers alone.
					want = linkServersAtLeast(tc.servers, g.v)
				}
				if got := g.allowed(a); got != want {
					t.Errorf("%s = %v, want %v", g.name, got, want)
				}
			}
		})
	}
	for _, g := range agentVersionGates {
		if g.allowed(nil) {
			t.Errorf("%s on a nil agent = true", g.name)
		}
	}
}

// Each gate turns on at its own version: a server at exactly v allows it,
// one below does not. A gate that checked another gate's version, or the
// cell's alone, fails a row.
func TestAgentGatesTurnOnAtTheirOwnVersion(t *testing.T) {
	for _, g := range agentVersionGates {
		t.Run(g.name, func(t *testing.T) {
			if got := g.allowed(gateAgent(fsmOpsVersion, true, linkServers(fsmOpsVersion, g.v))); !got {
				t.Errorf("a server at v=%d: off, want on", g.v)
			}
			if got := g.allowed(gateAgent(fsmOpsVersion, true, linkServers(fsmOpsVersion, g.v-1))); got {
				t.Errorf("a server at v-1=%d: on, want off", g.v-1)
			}
		})
	}
}

// A gateway keeps the servers its last answers named when the link drops:
// a gate that chose a new path must not flip back mid-stream. The next
// answer replaces them, and before the first there are none.
func TestLinkInfoBookKeepsTheServersThroughAnOutage(t *testing.T) {
	fv := fsmOpsVersion
	b := newLinkInfoBook()
	if got := b.knownServers(); len(got) != 0 {
		t.Fatalf("a fresh book knows %v", got)
	}
	at := time.Now()
	b.put(LinkInfo{NodeID: "orch-1", Servers: linkServers(fv, fv)}, at)
	b.put(LinkInfo{NodeID: "orch-2", Servers: linkServers(fv, fv)}, at.Add(time.Second))
	b.drop("orch-1")
	if !linkServersAtLeast(b.knownServers(), fv) || len(b.knownServers()) != 2 {
		t.Fatalf("one node's sessions ended: known %v, want both servers at %d", b.knownServers(), fv)
	}
	b.drop("orch-2")
	if v := b.view(); len(v.Servers) != 0 {
		t.Fatalf("view after every session ended = %v, want none", v.Servers)
	}
	if !linkServersAtLeast(b.knownServers(), fv) {
		t.Fatalf("the link dropped: known %v, want the last servers kept", b.knownServers())
	}
	b.put(LinkInfo{NodeID: "orch-1", Servers: linkServers(fv, fv-1)}, at.Add(2*time.Second))
	if linkServersAtLeast(b.knownServers(), fv) {
		t.Fatalf("an answer with a server at %d: known %v, want it to replace the kept servers", fv-1, b.knownServers())
	}
	// knownServers hands out a copy.
	b.knownServers()[0].FSMOpsVersion = 0
	if b.knownServers()[0].FSMOpsVersion == 0 {
		t.Fatal("a caller changed the book's servers")
	}
}

// A gateway's gates read its own book, a worker's the last answer from an
// entry. Both keep it through an outage (refreshInfo never stores an
// answer with no servers).
func TestAgentLinkServerVersions(t *testing.T) {
	fv := fsmOpsVersion
	if got := (&agentLink{}).serverVersions(); got != nil {
		t.Fatalf("a worker with no answer: %v", got)
	}
	w := &agentLink{}
	w.info.Store(&LinkInfo{Servers: linkServers(fv)})
	if got := w.serverVersions(); len(got) != 1 || got[0].FSMOpsVersion != fv {
		t.Fatalf("worker = %v", got)
	}
	gw := &agentLink{client: &LinkClient{infos: newLinkInfoBook()}}
	gw.client.infos.put(LinkInfo{NodeID: "orch-1", Servers: linkServers(fv)}, time.Now())
	gw.client.infos.drop("orch-1")
	if got := gw.serverVersions(); len(got) != 1 || got[0].FSMOpsVersion != fv {
		t.Fatalf("gateway after an outage = %v", got)
	}
	// The servers it routes to carry the versions too.
	if got := w.servers(); len(got) != 1 || got[0].FSMOpsVersion != fv {
		t.Fatalf("worker servers = %+v", got)
	}
}

// agentGossipGateCalls names every function that reads a version gate off
// gossip directly (x.gossip.controlPlaneAtLeast or
// x.gossip.liveMembersAtLeast) and is not a Cluster method or one of the
// two Agent methods every agent gate goes through.
func agentGossipGateCalls(fset *token.FileSet, files []*ast.File) []string {
	var bad []string
	for _, f := range files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			recv := ""
			if fn.Recv != nil && len(fn.Recv.List) == 1 {
				t := fn.Recv.List[0].Type
				if s, ok := t.(*ast.StarExpr); ok {
					t = s.X
				}
				if id, ok := t.(*ast.Ident); ok {
					recv = id.Name
				}
			}
			if recv == "Cluster" || (recv == "Agent" && (fn.Name.Name == "controlPlaneAtLeast" || fn.Name.Name == "liveMembersAtLeast")) {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := c.Fun.(*ast.SelectorExpr)
				if !ok || (sel.Sel.Name != "controlPlaneAtLeast" && sel.Sel.Name != "liveMembersAtLeast") {
					return true
				}
				if g, ok := sel.X.(*ast.SelectorExpr); ok && g.Sel.Name == "gossip" {
					name := fn.Name.Name
					if recv != "" {
						name = recv + "." + name
					}
					bad = append(bad, fset.Position(c.Pos()).String()+" "+name+" calls gossip."+sel.Sel.Name)
				}
				return true
			})
		}
	}
	sort.Strings(bad)
	return bad
}

func TestAgentGossipGateCallsFindsEachForm(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      bool
	}{
		{"an agent gate on gossip", "func (a *Agent) G() bool { return a.gossip.controlPlaneAtLeast(3) }", true},
		{"an agent gate on the cluster floor", "func (a *Agent) G() bool { return a.gossip.liveMembersAtLeast(3) }", true},
		{"another receiver name", "func (ag *Agent) G() bool { return ag.gossip.liveMembersAtLeast(3) }", true},
		{"a free function", "func g(a *Agent) bool { return a.gossip.controlPlaneAtLeast(3) }", true},
		{"inside a closure", "func (a *Agent) G() bool { f := func() bool { return a.gossip.liveMembersAtLeast(3) }; return f() }", true},
		{"through the agent's helper", "func (a *Agent) G() bool { return a.controlPlaneAtLeast(3) }", false},
		{"the helper itself", "func (a *Agent) controlPlaneAtLeast(v int) bool { return a.gossip.controlPlaneAtLeast(v) }", false},
		{"a server's gate", "func (c *Cluster) G() bool { return c.gossip.controlPlaneAtLeast(3) }", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "g.go", "package cluster\n"+tc.src+"\n", 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(agentGossipGateCalls(fset, []*ast.File{f})) > 0; got != tc.want {
				t.Fatalf("flagged = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAgentGatesReadNoGossipDirectly: every agent-side version gate goes
// through Agent.controlPlaneAtLeast or Agent.liveMembersAtLeast, so the
// next gate cannot read gossip alone and be off (or see only the cell) in
// remote mode.
func TestAgentGatesReadNoGossipDirectly(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	if bad := agentGossipGateCalls(fset, files); len(bad) > 0 {
		t.Fatalf("read the gate through Agent.controlPlaneAtLeast or Agent.liveMembersAtLeast:\n%s", strings.Join(bad, "\n"))
	}
}

// The remote cell end to end (Raft, the link, a gateway and a worker behind
// it): every agent gate is on at this build's version on both nodes, an
// orchestrator node below every gate turns them off, and a link outage
// leaves them as they were.
func TestRemoteCellAgentGates(t *testing.T) {
	rc := startRemoteCell(t, http.NotFoundHandler())
	writeActiveVersionForTest(t, rc.orch)
	nodes := []struct {
		name string
		a    *Agent
	}{{"gateway", rc.gw}, {"worker", rc.w}}
	waitGates := func(what string, wantOn bool) {
		t.Helper()
		for _, n := range nodes {
			linkWaitLong(t, n.name+": "+what, func() bool {
				on, off := gatesOn(n.a)
				if wantOn {
					return len(off) == 0
				}
				return len(on) == 0
			})
		}
	}
	waitGates("every gate on", true)
	for _, n := range nodes {
		cp := n.a.controlPlaneMembers()
		if len(cp) != 1 || cp[0].FSMOpsVersion != fsmOpsVersion {
			t.Fatalf("%s: link servers %+v, want orch-1 at %d", n.name, cp, fsmOpsVersion)
		}
		if snap := n.a.gossip.currentMemberIndex().controlPlaneSnapshot(); len(snap) != 0 {
			t.Fatalf("%s: a server in the cell's gossip (%+v): the test no longer covers remote mode", n.name, snap)
		}
	}

	// A second orchestrator node below every gate, in the orchestrator's
	// gossip as an old server would be (no Raft address, so no voter
	// join): the next sync answer names it.
	meta, err := json.Marshal(nodeMeta{NodeID: "orch-old", Role: config.NodeRoleServer, InternalURL: "http://127.0.0.1:1", FSMOpsVersion: lowestAgentGate() - 1})
	if err != nil {
		t.Fatal(err)
	}
	rc.orch.gossip.nodes.put(&memberlist.Node{Name: "orch-old", State: memberlist.StateAlive, Meta: meta})
	rc.orch.gossip.refreshMemberIndex()
	waitGates("every gate off beside an old server", false)
	rc.orch.gossip.nodes.remove("orch-old")
	rc.orch.gossip.refreshMemberIndex()
	waitGates("every gate on once the old server is gone", true)

	// The link drops: the orchestrator stops, and the gateway's view of it
	// empties. The gates stay on.
	rc.cut()
	linkWaitLong(t, "the gateway's view empties", func() bool { return len(rc.gw.controlPlaneMembers()) == 0 })
	for i := 0; i < 3; i++ {
		for _, n := range nodes {
			if _, off := gatesOn(n.a); len(off) > 0 {
				t.Fatalf("%s: the link dropped and %v turned off", n.name, off)
			}
		}
		time.Sleep(linkSyncEvery)
	}
}
