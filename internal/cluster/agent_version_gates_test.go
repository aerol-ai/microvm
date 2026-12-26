package cluster

import (
	"encoding/json"
	"expvar"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/hashicorp/memberlist"
)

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
	fset, files := agentSourceFiles(t)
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
	// The gate expvar reads the last agent built in the process.
	if src := agentGateSource.Load(); src != rc.gw && src != rc.w {
		t.Fatalf("the gate expvar reads %p, want the gateway or the worker", src)
	}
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
		// The gate expvar shows the same, from the real link paths: the
		// gateway's answers (put) and the worker's refreshInfo.
		r := readGateExpvar(t, n.a)
		for name, on := range r.Gates {
			if on != 1 {
				t.Errorf("%s: expvar gate %s = %d, want 1", n.name, name, on)
			}
		}
		if r.LinkServers == nil || len(*r.LinkServers) != 1 || (*r.LinkServers)[0].FSMOpsVersion != fsmOpsVersion {
			t.Errorf("%s: expvar %s, want link_servers orch-1 at %d", n.name, r.raw, fsmOpsVersion)
		}
		if r.LinkUpdated == nil || time.Since(time.Unix(*r.LinkUpdated, 0)) > time.Minute {
			t.Errorf("%s: expvar %s, want link_view_updated_unix within the last minute", n.name, r.raw)
		}
		if r.CellFloor == nil || *r.CellFloor != int64(fsmOpsVersion) {
			t.Errorf("%s: expvar %s, want cell_fsm_ops_version %d", n.name, r.raw, fsmOpsVersion)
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
	// The old server is in the orchestrator's gossip, not the cell's: the
	// cell floor stays where it was, and only the link floor drops.
	for _, n := range nodes {
		if got := n.a.gossip.cellFloor(); got != int64(fsmOpsVersion) {
			t.Errorf("%s: cell floor %d beside an old server, want %d", n.name, got, fsmOpsVersion)
		}
	}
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

// agentSourceFiles parses the package's non-test files.
func agentSourceFiles(t *testing.T) (*token.FileSet, []*ast.File) {
	t.Helper()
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
	if len(files) == 0 {
		t.Fatal("no files parsed")
	}
	return fset, files
}

// A session can stay up after its syncs stop, so the book can hold an old
// answer next to a newer one. When the newer answer's node then drops, the
// old answer must not turn a gate back on: only an answer sets known.
func TestLinkInfoBookDropBringsNoOlderAnswerBack(t *testing.T) {
	fv := fsmOpsVersion
	b := newLinkInfoBook()
	at := time.Now()
	// orch-2's session is up, but its syncs stopped after this answer.
	b.put(LinkInfo{NodeID: "orch-2", Servers: linkServers(fv, fv, fv)}, at)
	// orch-1 answers later: orch-3 now runs one version down.
	b.put(LinkInfo{NodeID: "orch-1", Servers: linkServers(fv, fv, fv-1)}, at.Add(time.Second))
	if linkServersAtLeast(b.knownServers(), fv) {
		t.Fatalf("the newer answer has orch-3 at %d: known %v, want the gate off", fv-1, b.knownServers())
	}
	b.drop("orch-1")
	if linkServersAtLeast(b.knownServers(), fv) {
		t.Fatalf("orch-1's sessions ended: known %v, want orch-3 still at %d, not orch-2's older answer", b.knownServers(), fv-1)
	}
	// The next answer still replaces known.
	b.put(LinkInfo{NodeID: "orch-2", Servers: linkServers(fv, fv, fv)}, at.Add(2*time.Second))
	if !linkServersAtLeast(b.knownServers(), fv) {
		t.Fatalf("a new answer with every server at %d: known %v, want the gate on", fv, b.knownServers())
	}
}

// gateConstants are the package-level consts whose name ends in
// FSMOpsVersion: the version gates. (ActiveFSMOpsVersion is a Cluster
// method and a field, not a const, so it never counts.)
func gateConstants(files []*ast.File) map[string]bool {
	consts := map[string]bool{}
	for _, f := range files {
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, s := range g.Specs {
				for _, n := range s.(*ast.ValueSpec).Names {
					if strings.HasSuffix(n.Name, "FSMOpsVersion") {
						consts[n.Name] = true
					}
				}
			}
		}
	}
	return consts
}

// namesAny reports whether body uses one of consts.
func namesAny(body ast.Node, consts map[string]bool) bool {
	named := false
	ast.Inspect(body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && consts[id.Name] {
			named = true
		}
		return !named
	})
	return named
}

// agentTypeName names the type in T or *T, or "".
func agentTypeName(e ast.Expr) string {
	if s, ok := e.(*ast.StarExpr); ok {
		e = s.X
	}
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// agentGateMethods names every Agent method that names a version-gate
// constant. Such a method is a gate a worker or ingress node checks.
func agentGateMethods(files []*ast.File) []string {
	consts := gateConstants(files)
	var out []string
	for _, f := range files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Recv == nil || len(fn.Recv.List) != 1 {
				continue
			}
			if agentTypeName(fn.Recv.List[0].Type) == "Agent" && namesAny(fn.Body, consts) {
				out = append(out, fn.Name.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// agentSideTypes are the types an agent gate reads its versions through.
var agentSideTypes = map[string]bool{"Agent": true, "gossipNode": true, "gossipMemberIndex": true, "agentLink": true, "LinkClient": true, "linkInfoBook": true}

// agentGateHelpers names every function outside Agent and Cluster that
// names a version-gate constant and works on an agent-side type: a method
// of one, or a function that takes one. Such a helper hides its gate from
// agentGateMethods (the Agent method that calls it names no constant), so
// the gate would skip the remote-mode rows.
func agentGateHelpers(files []*ast.File) []string {
	consts := gateConstants(files)
	var out []string
	for _, f := range files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			recv := ""
			if fn.Recv != nil && len(fn.Recv.List) == 1 {
				recv = agentTypeName(fn.Recv.List[0].Type)
			}
			if recv == "Agent" || recv == "Cluster" || !namesAny(fn.Body, consts) {
				continue
			}
			agentSide := agentSideTypes[recv]
			for _, p := range fn.Type.Params.List {
				agentSide = agentSide || agentSideTypes[agentTypeName(p.Type)]
			}
			if agentSide {
				out = append(out, fn.Name.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

func TestAgentGateHelpersFindsEachForm(t *testing.T) {
	const consts = "const fooFSMOpsVersion = 3\n"
	for _, tc := range []struct {
		name, src string
		want      bool
	}{
		{"a helper that takes the agent", "func fooGate(a *Agent) bool { g := a.gossip; return g.liveMembersAtLeast(fooFSMOpsVersion) }", true},
		{"a helper that takes gossip", "func fooGate(g *gossipNode) bool { return g.liveMembersAtLeast(fooFSMOpsVersion) }", true},
		{"a gossip method", "func (g *gossipNode) fooOK() bool { return g.liveMembersAtLeast(fooFSMOpsVersion) }", true},
		{"a link method", "func (l *agentLink) fooOK() bool { return linkServersAtLeast(l.serverVersions(), fooFSMOpsVersion) }", true},
		{"a member-index method", "func (x *gossipMemberIndex) fooOK() bool { return x.featureFloor() >= fooFSMOpsVersion }", true},
		{"an agent by value", "func fooGate(a Agent) bool { return a.liveMembersAtLeast(fooFSMOpsVersion) }", true},
		{"the agent method itself", "func (a *Agent) FooAllowed() bool { return a.liveMembersAtLeast(fooFSMOpsVersion) }", false},
		{"a server's gate", "func (c *Cluster) FooAllowed() bool { return c.gossip.liveMembersAtLeast(fooFSMOpsVersion) }", false},
		{"FSM apply code", "func (f *placementFSM) applyFooLocked() bool { return f.version >= fooFSMOpsVersion }", false},
		{"a function on other types", "func fooView(r *rolloutState) bool { return r.fv >= fooFSMOpsVersion }", false},
		{"an agent helper with no gate", "func agentName(a *Agent) string { return a.nodeID }", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "g.go", "package cluster\n"+consts+tc.src+"\n", 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(agentGateHelpers([]*ast.File{f})) > 0; got != tc.want {
				t.Fatalf("flagged = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAgentGateMethodsFindsEachForm(t *testing.T) {
	const consts = "const fooFSMOpsVersion = 3\nconst fsmOpsVersion = 9\n"
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"an agent gate", "func (a *Agent) G() bool { return a.liveMembersAtLeast(fooFSMOpsVersion) }", []string{"G"}},
		{"a value receiver", "func (a Agent) G() bool { return a.liveMembersAtLeast(fooFSMOpsVersion) }", []string{"G"}},
		{"gossip through a local", "func (a *Agent) G() bool { g := a.gossip; return g.liveMembersAtLeast(fooFSMOpsVersion) }", []string{"G"}},
		{"inside a closure", "func (a *Agent) G() bool { f := func() bool { return a.controlPlaneAtLeast(fooFSMOpsVersion) }; return f() }", []string{"G"}},
		{"a server's gate", "func (c *Cluster) G() bool { return c.gossip.liveMembersAtLeast(fooFSMOpsVersion) }", nil},
		{"the build's own version", "func (a *Agent) M() int { return fsmOpsVersion }", nil},
		{"a member's version field", "func (a *Agent) M(m LinkMember) bool { return m.FSMOpsVersion > 0 }", nil},
		{"the active version", "func (a *Agent) M(c *Cluster) int { return c.ActiveFSMOpsVersion() }", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "g.go", "package cluster\n"+consts+tc.src+"\n", 0)
			if err != nil {
				t.Fatal(err)
			}
			if got := agentGateMethods([]*ast.File{f}); strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("found %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAgentVersionGatesListEveryGate: every Agent method that names a gate
// constant is in agentVersionGates, so the remote rows above run it. A
// gate that reads gossip some way agentGossipGateCalls does not see (a
// local copy of a.gossip, a method value, the member index read by hand)
// is then still off in remote mode, and a row fails. A listed gate must
// name its constant in its own body, so the search cannot go blind
// without this test failing.
// A gate constant may not hide in a helper on an agent-side type
// (agentGateHelpers): the Agent method that calls it would name none.
func TestAgentVersionGatesListEveryGate(t *testing.T) {
	_, files := agentSourceFiles(t)
	for _, name := range agentGateHelpers(files) {
		t.Errorf("%s names a version-gate constant on an agent-side type: name it in the Agent gate method itself, so this test finds the gate", name)
	}
	found := agentGateMethods(files)
	listed := make([]string, 0, len(agentVersionGates))
	for _, g := range agentVersionGates {
		listed = append(listed, g.name)
	}
	sort.Strings(listed)
	for _, name := range found {
		if !slices.Contains(listed, name) {
			t.Errorf("Agent.%s names a version-gate constant: add it to agentVersionGates", name)
		}
	}
	for _, name := range listed {
		if !slices.Contains(found, name) {
			t.Errorf("agentVersionGates lists %s, but no Agent method by that name names a version-gate constant", name)
		}
	}
}

// gateReport is the JSON of aerolvm_agent_version_gates. The link fields
// are pointers so a test can tell "absent" from "empty".
type gateReport struct {
	Agent       *bool              `json:"agent"`
	Gates       map[string]int     `json:"gates"`
	CellFloor   *int64             `json:"cell_fsm_ops_version"`
	LinkServers *[]agentGateServer `json:"link_servers"`
	LinkUpdated *int64             `json:"link_view_updated_unix"`
	// raw is the JSON as read, for failure messages.
	raw string
}

// readGateExpvar reads aerolvm_agent_version_gates as a scrape would, with
// a as its source.
func readGateExpvar(t *testing.T, a *Agent) gateReport {
	t.Helper()
	prev := agentGateSource.Load()
	useAgentGateSource(a)
	defer useAgentGateSource(prev)
	v := expvar.Get("aerolvm_agent_version_gates")
	if v == nil {
		t.Fatal("aerolvm_agent_version_gates is not published")
	}
	var r gateReport
	if err := json.Unmarshal([]byte(v.String()), &r); err != nil {
		t.Fatalf("aerolvm_agent_version_gates = %s: %v", v.String(), err)
	}
	r.raw = v.String()
	return r
}

// The gate expvar lists every gate in agentVersionGates, each with the
// value its own helper gives, in flat and remote mode, on a gateway and a
// worker, and with no agent.
func TestAgentVersionGatesExpvar(t *testing.T) {
	fv, low := fsmOpsVersion, lowestAgentGate()
	answeredAt := time.Unix(1_798_000_000, 0)
	gateway := func(servers []LinkMember) *Agent {
		a := gateAgent(fv, true, nil)
		a.link = &agentLink{client: &LinkClient{infos: newLinkInfoBook()}}
		if servers != nil {
			a.link.client.infos.put(LinkInfo{NodeID: "orch-1", Servers: servers}, answeredAt)
		}
		return a
	}
	worker := func(servers []LinkMember) *Agent {
		a := gateAgent(fv, true, servers)
		if servers != nil {
			a.link.infoAt.Store(answeredAt.Unix())
		}
		return a
	}
	cellBehind := gateAgent(low-1, true, linkServers(fv))
	cellBehind.link.infoAt.Store(answeredAt.Unix())
	for _, tc := range []struct {
		name string
		a    *Agent
		// link is whether the link fields appear; servers and at are
		// their values then. cell is the gossip floor.
		link    bool
		servers []LinkMember
		at      int64
		cell    int64
	}{
		{"no agent (a server)", nil, false, nil, 0, 0},
		{"flat: every server new", gateAgent(fv, false, linkServers(fv, fv)), false, nil, 0, int64(fv)},
		{"flat: one server below every gate", gateAgent(fv, false, linkServers(fv, low-1)), false, nil, 0, int64(low - 1)},
		{"worker: every server new", worker(linkServers(fv, fv)), true, linkServers(fv, fv), answeredAt.Unix(), int64(fv)},
		{"worker: one server below every gate", worker(linkServers(fv, low-1)), true, linkServers(fv, low-1), answeredAt.Unix(), int64(fv)},
		{"worker: no answer yet", worker(nil), true, nil, 0, int64(fv)},
		{"worker: a cell node below every gate", cellBehind, true, linkServers(fv), answeredAt.Unix(), int64(low - 1)},
		{"gateway: every server new", gateway(linkServers(fv, fv)), true, linkServers(fv, fv), answeredAt.Unix(), int64(fv)},
		{"gateway: no answer yet", gateway(nil), true, nil, 0, int64(fv)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := readGateExpvar(t, tc.a)
			if tc.a == nil {
				// No agent: nothing but "agent": false, so no gate reads as off.
				if r.Agent == nil || *r.Agent || r.Gates != nil || r.CellFloor != nil || r.LinkServers != nil || r.LinkUpdated != nil {
					t.Fatalf("no agent: %s, want {\"agent\":false}", r.raw)
				}
				return
			}
			if r.Agent == nil || !*r.Agent {
				t.Errorf("an agent: %s, want \"agent\": true", r.raw)
			}
			if want := tc.a.gossip.cellFloor(); r.CellFloor == nil || *r.CellFloor != want || want != tc.cell {
				t.Errorf("cell_fsm_ops_version in %s, want %d (gossip %d)", r.raw, tc.cell, want)
			}
			if len(r.Gates) != len(agentVersionGates) {
				t.Errorf("%d gates, want the %d in agentVersionGates: %v", len(r.Gates), len(agentVersionGates), r.Gates)
			}
			for _, g := range agentVersionGates {
				want := 0
				if g.allowed(tc.a) {
					want = 1
				}
				if got, ok := r.Gates[g.name]; !ok || got != want {
					t.Errorf("%s = %d (listed %v), want %d", g.name, got, ok, want)
				}
			}
			if !tc.link {
				if r.LinkServers != nil || r.LinkUpdated != nil {
					t.Fatalf("link fields without a link: %s", r.raw)
				}
				return
			}
			if r.LinkServers == nil || r.LinkUpdated == nil {
				t.Fatalf("a link and no link fields: %s", r.raw)
			}
			var want []agentGateServer
			for _, s := range tc.servers {
				want = append(want, agentGateServer{NodeID: s.NodeID, FSMOpsVersion: s.FSMOpsVersion})
			}
			if got := *r.LinkServers; len(got) != len(want) || (len(want) > 0 && !slices.Equal(got, want)) {
				t.Errorf("link_servers = %v, want %v", got, want)
			}
			if *r.LinkUpdated != tc.at {
				t.Errorf("link_view_updated_unix = %d, want %d", *r.LinkUpdated, tc.at)
			}
		})
	}
}

// mapValues reads an expvar.Map of the gate expvars: key -> value.
func mapValues(t *testing.T, name string) map[string]string {
	t.Helper()
	m, ok := expvar.Get(name).(*expvar.Map)
	if !ok {
		t.Fatalf("%s is not an *expvar.Map, so no exporter reads it", name)
	}
	out := map[string]string{}
	m.Do(func(kv expvar.KeyValue) { out[kv.Key] = kv.Value.String() })
	return out
}

// gaugeValues reads aerolvm_agent_version_gate: gate name -> value.
func gaugeValues(t *testing.T) map[string]string {
	t.Helper()
	return mapValues(t, "aerolvm_agent_version_gate")
}

// floorValue reads a floor expvar (aerolvm_agent_link_servers_fsm_ops_version
// or aerolvm_agent_cell_fsm_ops_version) as JSON: "null" where the
// exporters emit no series.
func floorValue(t *testing.T, name string) string {
	t.Helper()
	v := expvar.Get(name)
	if v == nil {
		t.Fatalf("%s is not published", name)
	}
	return v.String()
}

// The cell floor is the number the gossip gate compares: for every gossip
// state and every version a gate can need, liveMembersAtLeast(v) is
// cellFloor() >= v. That is what lets SandboxdAgentVersionGateStuckOff
// call a gate off at or above both floors a bug. The states include the
// boot window (alone, with peers still to join), where the gate is off and
// the floor must read 0, below every gate.
func TestGossipCellFloorMatchesTheGate(t *testing.T) {
	fv, low := fsmOpsVersion, lowestAgentGate()
	index := func(members ...Member) *gossipMemberIndex {
		i := newGossipMemberIndex()
		i.replace(members)
		return i
	}
	self := Member{NodeID: "self", Alive: true, FSMOpsVersion: fv}
	remembered := &gossipPeerCache{last: []string{"10.0.0.9:7946"}}
	for _, tc := range []struct {
		name string
		g    *gossipNode
		want int64
	}{
		{"nil gossip", nil, 0},
		{"no member index yet", &gossipNode{}, 0},
		{"empty index", &gossipNode{memberIndex: newGossipMemberIndex()}, 0},
		{"alone with configured peers to join", &gossipNode{memberIndex: index(self), bootstrapPeers: []string{"10.0.0.2:7946"}}, 0},
		{"alone with remembered peers to rejoin", &gossipNode{memberIndex: index(self), peerCache: remembered}, 0},
		{"alone, configured peer is only itself", &gossipNode{memberIndex: index(self), bootstrapPeers: []string{"10.0.0.1:7946"}, selfGossipAddr: "10.0.0.1:7946"}, int64(fv)},
		{"alone with nowhere to join", &gossipNode{memberIndex: index(self)}, int64(fv)},
		{"two members, both new", &gossipNode{memberIndex: index(self, Member{NodeID: "w2", Alive: true, FSMOpsVersion: fv}), bootstrapPeers: []string{"10.0.0.2:7946"}}, int64(fv)},
		{"a member below every gate", &gossipNode{memberIndex: index(self, Member{NodeID: "w2", Alive: true, FSMOpsVersion: low - 1})}, int64(low - 1)},
		{"a member reporting no version", &gossipNode{memberIndex: index(self, Member{NodeID: "w2", Alive: true})}, 0},
		{"a dead member below every gate", &gossipNode{memberIndex: index(self, Member{NodeID: "w2", Alive: true, FSMOpsVersion: fv}, Member{NodeID: "w3", FSMOpsVersion: low - 1})}, int64(fv)},
		{"alone but for a dead member, with peers to join", &gossipNode{memberIndex: index(self, Member{NodeID: "w3", FSMOpsVersion: fv}), bootstrapPeers: []string{"10.0.0.2:7946"}}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.g.cellFloor(); got != tc.want {
				t.Fatalf("cellFloor() = %d, want %d", got, tc.want)
			}
			versions := []int{1, low - 1, fv, fv + 1}
			for _, g := range agentVersionGates {
				versions = append(versions, g.v)
			}
			for _, v := range versions {
				if gate, floor := tc.g.liveMembersAtLeast(v), tc.g.cellFloor() >= int64(v); gate != floor {
					t.Errorf("v=%d: liveMembersAtLeast = %v, cellFloor %d >= v = %v", v, gate, tc.g.cellFloor(), floor)
				}
			}
		})
	}
	if agentCellFloor(nil) != nil {
		t.Fatal("no agent: a cell floor, want none")
	}
}

// The numeric gauge holds one key per gate in agentVersionGates, each the
// gate's own value, and none with no agent; the needs map holds the same
// keys with each gate's version, and the cell needs map that version for a
// gate on the whole cluster and 0 for a control-plane gate. The link floor
// is the lowest server version a remote agent reads, and no number without
// a link; the cell floor is the gossip floor, and no number with no agent.
// Close empties them only when its agent is still the source.
//
// The two gate alerts compare those numbers. stuck is what
// SandboxdAgentVersionGateStuckOff fires for: a gate off while both floors
// reach what it needs. No real gate is ever there, since a gate reads those
// floors itself; a gate that does lands in stuck and fails here. held is
// what SandboxdAgentVersionGatesHeldByCell fires for: a gate off while the
// link floor reaches its needs and the cell floor does not. Only gates on
// the whole cluster are ever there, while a node in the cell is older or
// the node has not joined its cell. One case per gate puts both floors
// exactly at its version, where a gate that wants more would be stuck.
func TestAgentVersionGateGauge(t *testing.T) {
	fv, low := fsmOpsVersion, lowestAgentGate()
	prev := agentGateSource.Load()
	t.Cleanup(func() { useAgentGateSource(prev) })
	gateway := gateAgent(fv, true, nil)
	gateway.link = &agentLink{client: &LinkClient{infos: newLinkInfoBook()}}
	gateway.link.client.infos.put(LinkInfo{NodeID: "orch-1", Servers: linkServers(fv, low)}, time.Unix(1_798_000_000, 0))
	var wholeCluster []string
	for _, g := range agentVersionGates {
		if !g.controlPlane {
			wholeCluster = append(wholeCluster, g.name)
		}
	}
	// notJoined is a remote worker that knows only itself and still has a
	// peer to join: its cell floor is 0 until it joins.
	notJoined := gateAgent(fv, true, linkServers(fv, fv))
	notJoined.gossip = &gossipNode{bootstrapPeers: []string{"10.0.0.2:7946"}}
	alone := newGossipMemberIndex()
	alone.upsert(Member{NodeID: "wkr-self", Alive: true, Role: config.NodeRoleWorker, FSMOpsVersion: fv})
	notJoined.gossip.setMemberIndex(alone)
	// deadOld is a remote worker whose cell has a dead node on an old
	// build: it does not hold the floor.
	deadOld := gateAgent(fv, true, linkServers(fv, fv))
	deadOld.gossip.currentMemberIndex().upsert(Member{NodeID: "wkr-gone", Alive: false, Role: config.NodeRoleWorker, FSMOpsVersion: low - 1})
	type gaugeCase struct {
		name  string
		a     *Agent
		floor string
		cell  string
		held  []string
	}
	cases := []gaugeCase{
		{"no agent (a server)", nil, "null", "null", nil},
		{"flat: every server new", gateAgent(fv, false, linkServers(fv, fv)), "null", strconv.Itoa(fv), nil},
		{"flat: one server below every gate", gateAgent(fv, false, linkServers(fv, low-1)), "null", strconv.Itoa(low - 1), nil},
		{"remote: every server new", gateAgent(fv, true, linkServers(fv, fv)), strconv.Itoa(fv), strconv.Itoa(fv), nil},
		{"remote: one server below every gate", gateAgent(fv, true, linkServers(fv, low-1)), strconv.Itoa(low - 1), strconv.Itoa(fv), nil},
		{"remote: no answer yet", gateAgent(fv, true, nil), "0", strconv.Itoa(fv), nil},
		{"remote: a cell node below every gate holds the gates on the whole cluster", gateAgent(low-1, true, linkServers(fv)), strconv.Itoa(fv), strconv.Itoa(low - 1), wholeCluster},
		{"remote: not joined to its cell yet", notJoined, strconv.Itoa(fv), "0", wholeCluster},
		{"remote: a dead cell node on an old build holds nothing", deadOld, strconv.Itoa(fv), strconv.Itoa(fv), nil},
		{"gateway: the lower server is the floor", gateway, strconv.Itoa(low), strconv.Itoa(fv), nil},
	}
	// Both floors exactly at each gate's version: that gate and every
	// lower one must be on, so a gate that wants more than its version
	// shows up as stuck.
	for _, g := range agentVersionGates {
		cases = append(cases, gaugeCase{"remote: both floors at " + g.name + "'s version", gateAgent(g.v, true, linkServers(g.v)), strconv.Itoa(g.v), strconv.Itoa(g.v), nil})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useAgentGateSource(tc.a)
			got, needs, cellNeeds := gaugeValues(t), mapValues(t, "aerolvm_agent_version_gate_needs"), mapValues(t, "aerolvm_agent_version_gate_cell_needs")
			floor, cell := floorValue(t, "aerolvm_agent_link_servers_fsm_ops_version"), floorValue(t, "aerolvm_agent_cell_fsm_ops_version")
			if floor != tc.floor || cell != tc.cell {
				t.Errorf("link floor %s and cell floor %s, want %s and %s", floor, cell, tc.floor, tc.cell)
			}
			if tc.a == nil {
				if len(got) != 0 || len(needs) != 0 || len(cellNeeds) != 0 {
					t.Fatalf("no agent: gauge %v, needs %v, cell needs %v, want all empty", got, needs, cellNeeds)
				}
				return
			}
			if len(got) != len(agentVersionGates) || len(needs) != len(agentVersionGates) || len(cellNeeds) != len(agentVersionGates) {
				t.Errorf("%d gauge, %d needs and %d cell needs keys, want the %d gates in agentVersionGates: %v %v %v", len(got), len(needs), len(cellNeeds), len(agentVersionGates), got, needs, cellNeeds)
			}
			var stuck, held []string
			for _, g := range agentVersionGates {
				want := "0"
				if g.allowed(tc.a) {
					want = "1"
				}
				if got[g.name] != want {
					t.Errorf("%s = %q, want %q", g.name, got[g.name], want)
				}
				if needs[g.name] != strconv.Itoa(g.v) {
					t.Errorf("%s needs %q, want %d", g.name, needs[g.name], g.v)
				}
				wantCell := strconv.Itoa(g.v)
				if g.controlPlane {
					wantCell = "0"
				}
				if cellNeeds[g.name] != wantCell {
					t.Errorf("%s needs %q from the cell, want %s", g.name, cellNeeds[g.name], wantCell)
				}
				// The two rules, as PromQL compares the same series.
				f, err := strconv.Atoi(floor)
				if err != nil || got[g.name] != "0" || f < g.v {
					continue
				}
				c, _ := strconv.Atoi(cell)
				cn, _ := strconv.Atoi(cellNeeds[g.name])
				if c >= cn {
					stuck = append(stuck, g.name)
				} else {
					held = append(held, g.name)
				}
			}
			if len(stuck) > 0 {
				t.Errorf("gates SandboxdAgentVersionGateStuckOff would see off while every floor reaches them: %v", stuck)
			}
			if !slices.Equal(held, tc.held) {
				t.Errorf("gates SandboxdAgentVersionGatesHeldByCell would see held by the cell: %v, want %v", held, tc.held)
			}
		})
	}

	a, b := gateAgent(fv, false, linkServers(fv)), gateAgent(fv, false, linkServers(fv))
	useAgentGateSource(b)
	dropAgentGateSource(a)
	if agentGateSource.Load() != b || len(gaugeValues(t)) != len(agentVersionGates) || len(mapValues(t, "aerolvm_agent_version_gate_needs")) != len(agentVersionGates) || len(mapValues(t, "aerolvm_agent_version_gate_cell_needs")) != len(agentVersionGates) {
		t.Fatal("closing an older agent cleared the newer one's gauge")
	}
	dropAgentGateSource(b)
	if agentGateSource.Load() != nil || len(gaugeValues(t)) != 0 || len(mapValues(t, "aerolvm_agent_version_gate_needs")) != 0 || len(mapValues(t, "aerolvm_agent_version_gate_cell_needs")) != 0 {
		t.Fatalf("closing the source agent left %v, %v and %v", gaugeValues(t), mapValues(t, "aerolvm_agent_version_gate_needs"), mapValues(t, "aerolvm_agent_version_gate_cell_needs"))
	}
	if floorValue(t, "aerolvm_agent_cell_fsm_ops_version") != "null" {
		t.Fatal("closing the source agent left a cell floor")
	}
}

// The runbook for SandboxdAgentVersionGateStuckOff names the gates that read
// only the servers: for them the alert means the gate reads the wrong thing.
// A gate added to agentVersionGates as a control-plane gate must be named
// there, and a gate on the whole cluster must not be.
func TestStuckOffRunbookNamesTheServerOnlyGates(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "setup", "runbooks", "cluster-upgrades.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(raw), "\n## Agent version gate stuck off\n")
	if !ok {
		t.Fatal(`cluster-upgrades.md has no "## Agent version gate stuck off" section`)
	}
	section, _, _ = strings.Cut(section, "\n## ")
	for _, g := range agentVersionGates {
		named := strings.Contains(section, "`"+g.name+"`")
		if g.controlPlane && !named {
			t.Errorf("the runbook section does not name %s, a gate that reads only the servers", g.name)
		}
		if !g.controlPlane && named {
			t.Errorf("the runbook section names %s with the gates that read only the servers; it reads the whole cluster", g.name)
		}
	}
}
