package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/version"
	"github.com/aerol-ai/microvm/pkg/capacity"
)

func TestLinkAddresses(t *testing.T) {
	for _, id := range []string{"w-1", "Node_7.zone-a", "x", strings.Repeat("a", 128)} {
		u := linkInternalURL(id)
		if !isLinkInternalURL(u) || validatePeerInternalURL(u) != nil {
			t.Fatalf("%q: %q is not a valid link URL", id, u)
		}
		host := strings.TrimPrefix(u, "https://")
		got, ok := linkNodeFromAddr(host)
		if !ok || got != id {
			t.Fatalf("%q: round trip = %q, %v", id, got, ok)
		}
		// Dials come in with the host as the URL had it; upper case too.
		if got, ok := linkNodeFromAddr(strings.ToUpper(host)); !ok || got != id {
			t.Fatalf("%q: upper-case round trip = %q, %v", id, got, ok)
		}
	}
	for _, addr := range []string{
		"10.0.0.1:7002",
		"77312d31.link.invalid", // no port
		".link.invalid:443",
		"zz.link.invalid:443", // not hex
		"77312d31.link.invalid.example:443",
		"77312d31.example:443",
	} {
		if id, ok := linkNodeFromAddr(addr); ok {
			t.Errorf("%q read as link node %q", addr, id)
		}
	}
	for _, raw := range []string{"https://10.0.0.1:7002", "http://77312d31.link.invalid:443", "https://77312d31.link.invalid:7002", ""} {
		if isLinkInternalURL(raw) {
			t.Errorf("%q read as a link URL", raw)
		}
	}
}

func TestHookLinkDial(t *testing.T) {
	var routed, directTo []string
	direct := 0
	routeErr := error(nil)
	tr := &http.Transport{DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
		direct++
		directTo = append(directTo, addr)
		return nil, errors.New("direct")
	}}
	client := &http.Client{Transport: tr}
	// w-1 is a neighbour this node reaches in its own network.
	local := func(id string) (string, bool) { return "10.1.0.7:7002", id == "w-1" }
	hookLinkDial(client, local, func(_ context.Context, id string) (net.Conn, error) {
		routed = append(routed, id)
		a, b := net.Pipe()
		_ = b.Close()
		return a, routeErr
	})
	hookLinkDial(nil, nil, nil)                                                 // no client: no-op
	hookLinkDial(&http.Client{Transport: http.NewFileTransport(nil)}, nil, nil) // not an *http.Transport: no-op

	host := strings.TrimPrefix(linkInternalURL("orch-1"), "https://")
	if _, err := tr.DialContext(context.Background(), "tcp", host); err != nil {
		t.Fatalf("link dial = %v", err)
	}
	if _, err := tr.DialContext(context.Background(), "tcp", "10.0.0.1:7002"); err == nil || direct != 1 {
		t.Fatalf("direct dial = %v (%d)", err, direct)
	}
	if !slices.Equal(routed, []string{"orch-1"}) {
		t.Fatalf("routed = %v", routed)
	}
	// A neighbour's link address is dialed where this node reaches it,
	// never up the link.
	localBefore := linkLocalDials.Value()
	wHost := strings.TrimPrefix(linkInternalURL("w-1"), "https://")
	if _, err := tr.DialContext(context.Background(), "tcp", wHost); err == nil || !slices.Equal(directTo, []string{"10.0.0.1:7002", "10.1.0.7:7002"}) {
		t.Fatalf("neighbour dial = %v, direct dials %v", err, directTo)
	}
	if !slices.Equal(routed, []string{"orch-1"}) || linkLocalDials.Value() != localBefore+1 {
		t.Fatalf("neighbour went up the link: routed %v", routed)
	}
	// A route error is a dial error: the call can go to the next server.
	routeErr = ErrLinkNotLinked
	_, err := tr.DialContext(context.Background(), "tcp", host)
	if !errors.Is(err, ErrLinkNotLinked) || !neverReachedPeer(err) {
		t.Fatalf("route error = %v, never reached = %v", err, neverReachedPeer(err))
	}
	// So is a refusal read from the status line, before TLS ends.
	refused := fmt.Errorf("tls handshake: %w", &LinkRefusedError{Reason: "not_linked"})
	if !neverReachedPeer(refused) || neverReachedPeer(errors.New("reset after the request")) {
		t.Fatal("neverReachedPeer misreads a link refusal")
	}
}

func TestMergeLinkMembers(t *testing.T) {
	gossip := []Member{{NodeID: "orch-1", Role: config.NodeRoleServer, InternalURL: "https://10.0.0.1:7002", Alive: true}}
	link := []Member{
		{NodeID: "orch-1", Role: config.NodeRoleWorker, InternalURL: linkInternalURL("orch-1"), Alive: true},
		{NodeID: "w-1", Role: config.NodeRoleWorker, InternalURL: linkInternalURL("w-1"), Alive: true},
	}
	if got := mergeLinkMembers(gossip, nil); len(got) != 1 {
		t.Fatalf("merge of nothing = %+v", got)
	}
	got := mergeLinkMembers(slices.Clone(gossip), link)
	if len(got) != 2 || got[0].Role != config.NodeRoleServer || got[1].NodeID != "w-1" {
		t.Fatalf("merge = %+v, want gossip's orch-1 and the link's w-1", got)
	}

	g := &gossipNode{memberIndex: newGossipMemberIndex()}
	g.memberIndex.upsert(gossip[0])
	g.upsertLinkMember(link[0])
	g.upsertLinkMember(link[1])
	if m, _ := g.lookupMember("orch-1"); m.Role != config.NodeRoleServer {
		t.Fatalf("a report replaced a gossip member: %+v", m)
	}
	if m, ok := g.lookupMember("w-1"); !ok || !m.Alive {
		t.Fatalf("link member not upserted: %+v", m)
	}
	// A later link upsert replaces an earlier one.
	g.upsertLinkMember(Member{NodeID: "w-1", Role: config.NodeRoleWorker, InternalURL: linkInternalURL("w-1")})
	if m, _ := g.lookupMember("w-1"); m.Alive {
		t.Fatalf("link member not replaced: %+v", m)
	}
	(&gossipNode{}).upsertLinkMember(link[1]) // no index yet: no-op

	g.linkMembers = func() []Member { return link }
	g.refreshMemberIndex() // nodes table empty: only the link members, gossip still wins on ids it holds
	if m, ok := g.lookupMember("w-1"); !ok || !m.Alive {
		t.Fatalf("refresh dropped the link member: %+v", m)
	}
}

// linkTestCluster is a Cluster with only what the link's orchestrator
// end reads.
func linkTestCluster(t *testing.T, gossip ...Member) (*Cluster, *orchestratorLink) {
	t.Helper()
	g := &gossipNode{memberIndex: newGossipMemberIndex()}
	for _, m := range gossip {
		g.memberIndex.upsert(m)
	}
	l := &orchestratorLink{witness: newLinkWitness(), server: &LinkServer{reg: newLinkRegistry()}}
	l.relay = newLinkRelayDialer(l.server)
	return &Cluster{nodeID: "orch-1", gossip: g, link: l}, l
}

func TestRecordLinkReport(t *testing.T) {
	c, l := linkTestCluster(t,
		Member{NodeID: "orch-2", Role: config.NodeRoleServer, InternalURL: "https://10.0.0.2:7002", Alive: true})
	c.recordLinkReport("gw-1", LinkReport{Members: []LinkMember{
		{NodeID: "orch-1", Role: config.NodeRoleWorker}, // this node
		{NodeID: "orch-2", Role: config.NodeRoleWorker}, // a gossip member
		{NodeID: "gw-1", Role: config.NodeRoleIngress},
		{NodeID: "w-1", Role: config.NodeRoleWorker, APIURL: "http://10.1.0.7:21212", DataPlaneHost: "10.1.0.7"},
	}})
	for _, id := range []string{"orch-1", "orch-2"} {
		if l.witness.reportedWithin(id, time.Hour) {
			t.Fatalf("%s taken from a report", id)
		}
	}
	if m, _ := c.gossip.lookupMember("orch-2"); m.InternalURL != "https://10.0.0.2:7002" {
		t.Fatalf("gossip member replaced: %+v", m)
	}
	for _, id := range []string{"gw-1", "w-1"} {
		m, ok := c.gossip.lookupMember(id)
		if !ok || !m.Alive || m.InternalURL != linkInternalURL(id) {
			t.Fatalf("%s not in the member list at its link address: %+v", id, m)
		}
	}
	// The worker's own addresses come with it: placement needs the API URL
	// (missing_api_url) and writes both in the record.
	if m, _ := c.gossip.lookupMember("w-1"); m.APIURL != "http://10.1.0.7:21212" || m.DataPlaneHost != "10.1.0.7" {
		t.Fatalf("w-1's addresses = %+v", m)
	}
	// A reported link member may be reported again (not a gossip member).
	c.recordLinkReport("gw-1", LinkReport{Members: []LinkMember{{NodeID: "w-1", Role: config.NodeRoleWorker}}})
	if !l.witness.reportedWithin("w-1", time.Second) {
		t.Fatal("second report dropped")
	}
}

// A gateway's report lands in the member index in one rebuild (BYOC M1
// review, core P3 1): every member is there, a denied one is not, an empty
// id is skipped, the gossip member stays, and the control plane and
// feature floor are rebuilt from the whole set.
func TestRecordLinkReportInOneRebuild(t *testing.T) {
	c, l := linkTestCluster(t,
		Member{NodeID: "orch-2", Role: config.NodeRoleServer, InternalURL: "https://10.0.0.2:7002", Alive: true, FSMOpsVersion: fsmOpsVersion})
	c.gossip.memberIndex.denied = func(id string) bool { return id == "w-denied" }
	report := LinkReport{Members: []LinkMember{{NodeID: "w-denied", Role: config.NodeRoleWorker}, {NodeID: "orch-2", Role: config.NodeRoleWorker}}}
	for n := range 2000 {
		report.Members = append(report.Members, LinkMember{NodeID: fmt.Sprintf("w-%04d", n), Role: config.NodeRoleWorker, FSMOpsVersion: fsmOpsVersion})
	}
	c.recordLinkReport("gw-1", report)
	for _, id := range []string{"w-0000", "w-1999"} {
		if m, ok := c.gossip.lookupMember(id); !ok || !m.Alive || m.InternalURL != linkInternalURL(id) {
			t.Fatalf("%s = %+v, %v", id, m, ok)
		}
	}
	if _, ok := c.gossip.lookupMember("w-denied"); ok {
		t.Fatal("a denied node was put in the index")
	}
	if !l.witness.reportedWithin("w-1999", time.Second) {
		t.Fatal("the witness missed the report")
	}
	if m, _ := c.gossip.lookupMember("orch-2"); m.InternalURL != "https://10.0.0.2:7002" {
		t.Fatalf("gossip member replaced: %+v", m)
	}
	if cp := c.gossip.currentMemberIndex().controlPlaneSnapshot(); len(cp) != 1 || cp[0].NodeID != "orch-2" {
		t.Fatalf("control plane = %+v", cp)
	}
	if floor, alive := c.gossip.currentMemberIndex().featureFloor(); alive != 2001 || floor != int64(fsmOpsVersion) {
		t.Fatalf("floor %d over %d alive, want %d over 2001", floor, alive, fsmOpsVersion)
	}
	c.gossip.currentMemberIndex().upsertAll([]Member{{NodeID: ""}}) // nothing to put: no rebuild, no panic
	(*gossipMemberIndex)(nil).upsertAll([]Member{{NodeID: "x"}})
}

func TestClusterLinkAuthorizerAndBrake(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	c, l := linkTestCluster(t,
		Member{NodeID: "w-gossip", Role: config.NodeRoleWorker, InternalURL: "https://10.0.0.5:7002", Alive: true},
		Member{NodeID: "w-gossip-dead", Role: config.NodeRoleWorker, InternalURL: "https://10.0.0.6:7002", Alive: false})
	l.witness.now = func() time.Time { return now }
	allow := c.peerAuthorizer(c.gossip)

	// Nothing reported yet: the cell is unheard, so owners gossip does not
	// hold are left alone; a gossip member is judged by gossip as before.
	if c.ownerVerdict("w-1") != deathUnheard || c.ownerVerdict("w-gossip-dead") == deathUnheard {
		t.Fatal("brake before any report")
	}
	if allow("w-1") || !allow("w-gossip") || allow("w-gossip-dead") {
		t.Fatal("authorizer before any report")
	}

	c.recordLinkReport("gw-1", LinkReport{Members: []LinkMember{{NodeID: "w-1", Role: config.NodeRoleWorker}}})
	if !allow("w-1") || c.ownerVerdict("w-1") != deathNone {
		t.Fatal("a reported worker is refused, or the brake holds while heard")
	}
	// A node no gateway ever named stays unheard however much the cell
	// reports: no one saw it die (#1960 P1).
	if c.ownerVerdict("w-2") != deathUnheard {
		t.Fatal("a node no gateway named is not unheard")
	}
	// A link member that went dead in the index is still let in for the
	// grace, then refused.
	now = now.Add(linkReportAlive + time.Second)
	c.gossip.upsertLinkMember(Member{NodeID: "w-1", Role: config.NodeRoleWorker, InternalURL: linkInternalURL("w-1")})
	if !allow("w-1") {
		t.Fatal("refused within the grace")
	}
	now = now.Add(LinkAuthorizeGrace)
	if allow("w-1") {
		t.Fatal("allowed after the grace")
	}
	// No report for a while: the brake holds for link members and unknown
	// owners alike.
	if c.ownerVerdict("w-1") != deathUnheard || c.ownerVerdict("w-unknown") != deathUnheard || c.ownerVerdict("w-gossip") == deathUnheard {
		t.Fatal("brake after the cut")
	}

	// Without the link nothing changes.
	c.link = nil
	if c.ownerVerdict("w-unknown") == deathUnheard || allow("w-1") || !allow("w-gossip") {
		t.Fatal("link-off behaviour changed")
	}
}

func TestAgentLinkViews(t *testing.T) {
	g := &gossipNode{memberIndex: newGossipMemberIndex()}
	for _, m := range []Member{
		{NodeID: "gw-1", Role: config.NodeRoleIngress, InternalURL: "https://10.1.0.1:7002", Alive: true},
		{NodeID: "gw-2", Role: "ingress,worker", InternalURL: "https://10.1.0.2:7002", Alive: true},
		{NodeID: "gw-dead", Role: config.NodeRoleIngress, InternalURL: "https://10.1.0.3:7002", Alive: false},
		{NodeID: "gw-bad", Role: config.NodeRoleIngress, InternalURL: "http://10.1.0.4:7002", Alive: true},
		{NodeID: "legacy", Role: "", InternalURL: "https://10.1.0.5:7002", Alive: true},
		{NodeID: "w-1", Role: config.NodeRoleWorker, InternalURL: "https://10.1.0.9:7002", Alive: true},
		{NodeID: "w-self", Role: config.NodeRoleWorker, InternalURL: "https://10.1.0.10:7002", Alive: true},
	} {
		g.memberIndex.upsert(m)
	}
	a := &Agent{nodeID: "w-self", gossip: g}
	entries := a.gatewayEntries("7004")
	slices.Sort(entries)
	if !slices.Equal(entries, []string{"10.1.0.1:7004", "10.1.0.2:7004"}) {
		t.Fatalf("entries = %v", entries)
	}
	var ids []string
	for _, m := range a.linkReport().Members {
		ids = append(ids, m.NodeID)
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"gw-1", "gw-2", "gw-bad", "w-1", "w-self"}) {
		t.Fatalf("report = %v", ids)
	}

	l := &agentLink{}
	if v := l.view(); v.NodeID != "" || len(l.servers()) != 0 || l.isServer("orch-1") {
		t.Fatalf("empty link view = %+v", v)
	}
	l.info.Store(&LinkInfo{NodeID: "orch-1", LeaderID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1", Role: "server"}, {NodeID: "orch-2", Role: "server"}}})
	servers := l.servers()
	slices.SortFunc(servers, func(x, y Member) int { return strings.Compare(x.NodeID, y.NodeID) })
	if len(servers) != 2 || servers[0].InternalURL != linkInternalURL("orch-1") || !servers[1].Alive {
		t.Fatalf("servers = %+v", servers)
	}
	if !l.isServer("orch-2") || l.isServer("w-1") {
		t.Fatal("isServer")
	}
	a.link = l
	allow := a.peerAuthorizer(g)
	if !allow("orch-1") || !allow("w-1") || allow("gw-dead") || allow("nobody") {
		t.Fatal("agent authorizer")
	}
	if got := a.controlPlaneMembers(); len(got) != 2 {
		t.Fatalf("controlPlaneMembers in remote mode = %+v", got)
	}
	(*agentLink)(nil).close()
}

func TestStartLinkRefusals(t *testing.T) {
	// Each end needs cluster TLS.
	c := &Cluster{}
	if l, err := c.newOrchestratorLink(config.Config{}, nil, nil, nil); l != nil || err != nil {
		t.Fatalf("link off = %v, %v", l, err)
	}
	if _, err := c.newOrchestratorLink(config.Config{ClusterLinkListenAddr: "127.0.0.1:0"}, nil, nil, nil); err == nil {
		t.Fatal("orchestrator link without TLS")
	}
	if err := c.listenLink("127.0.0.1:0"); err != nil {
		t.Fatalf("listen with the link off = %v", err)
	}
	a := &Agent{}
	if err := a.startAgentLink(config.Config{}, nil); err != nil || a.link != nil {
		t.Fatalf("agent link off = %v", err)
	}
	if err := a.startAgentLink(config.Config{ClusterOrchestratorRemote: true}, nil); err == nil {
		t.Fatal("agent link without TLS")
	}

	// A gateway's setup errors: no orchestrator file, no internal port, and
	// an entry port already taken.
	ct := linkTestTLS(t, map[string]string{"gw-1": JoinRoleIngress})["gw-1"]
	a = &Agent{nodeID: "gw-1", gossip: &gossipNode{memberIndex: newGossipMemberIndex()}, internalClient: &http.Client{Transport: newInternalTransport(ct.clientConfig())}}
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	good := filepath.Join(t.TempDir(), "orchestrator.json")
	if err := os.WriteFile(good, []byte(`{"endpoints":["127.0.0.1:1"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	gateway := config.Config{NodeRole: config.NodeRoleIngress, ClusterOrchestratorRemote: true, ClusterOrchestratorFile: good,
		ClusterInternalListenAddr: "127.0.0.1:7002", ClusterLinkEntryListenAddr: taken.Addr().String()}
	for name, edit := range map[string]func(*config.Config){
		"no file":     func(c *config.Config) { c.ClusterOrchestratorFile = filepath.Join(t.TempDir(), "missing.json") },
		"no port":     func(c *config.Config) { c.ClusterInternalListenAddr = "127.0.0.1:0" },
		"entry taken": func(c *config.Config) {},
	} {
		cfg := gateway
		edit(&cfg)
		if err := a.startAgentLink(cfg, ct); err == nil || a.link != nil {
			t.Fatalf("%s: startAgentLink = %v", name, err)
		}
	}
}

// linkLongWait bounds each wait in the cell test, where gossip, the link
// and the entry's info each take a tick or two.
const linkLongWait = 30 * time.Second

// linkWaitLong is linkWait for the cell test.
func linkWaitLong(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(linkLongWait)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// linkSeen reads the next caller a handler saw. A call that never came
// fails the test within linkLongWait and says which, instead of hanging
// it until the package timeout.
func linkSeen(t *testing.T, seen <-chan string, what string) string {
	t.Helper()
	select {
	case got := <-seen:
		return got
	case <-time.After(linkLongWait):
		t.Fatalf("timed out waiting for %s", what)
		return ""
	}
}

// TestLinkRemoteCell runs the BYOC split end to end on loopback: one
// orchestrator node (a real Cluster with a link listener), and a gateway
// and a worker (real Agents in remote mode) that gossip with each other
// but not with the orchestrator. Only the gateway dials the orchestrator.
//
//	orch-1 ◄──link── gw-1 ◄──gossip──► w-1
//	   │                ▲                 │
//	   └─relay──────────┘◄───entry────────┘
func TestLinkRemoteCell(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a Raft node and two agents")
	}
	// The gateway relays to a worker on its own internal port, so the two
	// need the same port on different addresses: IPv4 and IPv6 loopback.
	probe, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	_ = probe.Close()
	dirs := linkTestTLSDirs(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress, "w-1": JoinRoleWorker})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	ocfg := testClusterConfig(t, "orch-1", true, nil, fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)), t.TempDir())
	ocfg.NodeRole = config.NodeRoleServer
	ocfg.ClusterTLSDir = dirs["orch-1"]
	ocfg.ClusterLinkListenAddr = "127.0.0.1:0"
	orch, closeOrch := newTestClusterFromConfig(t, ocfg)
	defer closeOrch()
	linkWaitLong(t, "orchestrator leader", func() bool { return orch.Leader() == "orch-1" })
	// It serves the link, so it gossips lk: a peer server without the link
	// knows the cell is remote.
	if !orch.gossip.selfMember().LinkServer {
		t.Fatal("the orchestrator node does not gossip that it serves the link")
	}
	orchSeen := make(chan string, 16)
	var gwDenyPolls atomic.Int32
	// Only the gateway and the worker call the orchestrator in this test.
	// A call from any other peer is kept and fails the test at its end:
	// the handler runs off the test's goroutine, so it cannot stop it.
	var strangersMu sync.Mutex
	var strangers []string
	t.Cleanup(func() {
		strangersMu.Lock()
		defer strangersMu.Unlock()
		if len(strangers) > 0 {
			t.Errorf("the orchestrator served calls from unexpected peers: %q", strangers)
		}
	})
	orch.internalServer.SetExtraHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, _ := InternalPeerFromContext(r.Context())
		if peer != "w-1" && peer != "gw-1" {
			strangersMu.Lock()
			strangers = append(strangers, fmt.Sprintf("%q %s %s", peer, r.Method, r.URL.Path))
			strangersMu.Unlock()
		}
		if placementFeedPath(r.URL.Path) {
			// The gateway's own placement feed: not a call this test counts.
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case "/v1/cluster/probe":
			// Only the probes count. Each agent's background calls reach
			// this handler too: the deny mirror polls the deny list at
			// start and every denyMirrorInterval, and in a slow run a poll
			// lands before the probes.
			select {
			case orchSeen <- peer:
			default:
			}
		case PublicInternalDeniedNodesPath:
			if peer == "gw-1" {
				gwDenyPolls.Add(1)
			}
		}
		_, _ = fmt.Fprintf(w, `{"served_by":"orch-1","peer":%q}`, peer)
	}))

	internalPort := pickFreeTCPPort(t)
	entryPort := pickFreeTCPPort(t)
	// The gateway re-reads its orchestrator file often in this test.
	defer func(d time.Duration) { orchestratorFileEvery = d }(orchestratorFileEvery)
	orchestratorFileEvery = 20 * time.Millisecond
	orchFile := filepath.Join(t.TempDir(), "orchestrator.json")
	if err := os.WriteFile(orchFile, []byte(`{"endpoints":["`+orch.link.addr.String()+`"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	agentCfg := func(id, role, host string, peers []string) config.Config {
		return config.Config{
			EnableCluster:                 true,
			NodeID:                        id,
			NodeRole:                      role,
			GossipBindAddr:                "127.0.0.1:0",
			GossipAdvertiseAddr:           "127.0.0.1:0",
			BootstrapPeers:                peers,
			SelfAPIAdvertiseURL:           fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)),
			ClusterRaftCommitTimeout:      2 * time.Second,
			ClusterCapacityGossipInterval: time.Second,
			ClusterTLSDir:                 dirs[id],
			ClusterInternalListenAddr:     net.JoinHostPort(host, fmt.Sprint(internalPort)),
			ClusterOrchestratorRemote:     true,
			ClusterOrchestratorFile:       orchFile,
			ClusterLinkEntryListenAddr:    net.JoinHostPort("127.0.0.1", fmt.Sprint(entryPort)),
		}
	}
	// Agent.Close runs once: memberlist panics on a second Leave.
	newAgent := func(cfg config.Config) (*Agent, func()) {
		testClusterMu.Lock()
		a, err := NewAgent(cfg, logger, nil)
		testClusterMu.Unlock()
		if err != nil {
			t.Fatalf("NewAgent(%s): %v", cfg.NodeID, err)
		}
		guardClusterConfig(t, &a.cfg)
		closeOnce := sync.OnceFunc(func() { _ = a.Close() })
		t.Cleanup(closeOnce)
		return a, closeOnce
	}
	gw, closeGateway := newAgent(agentCfg("gw-1", config.NodeRoleIngress, "127.0.0.1", nil))
	wcfg := agentCfg("w-1", config.NodeRoleWorker, "::1", []string{gw.gossip.ml.LocalNode().Address()})
	wcfg.ClusterOrchestratorFile = "" // a worker never dials the orchestrator
	w, _ := newAgent(wcfg)
	workerSeen := make(chan string, 16)
	var workerPulled atomic.Int32
	w.internalServer.SetExtraHandler(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		peer, _ := InternalPeerFromContext(r.Context())
		if r.URL.Path == "/v1/capacity" {
			workerPulled.Add(1)
		}
		select {
		case workerSeen <- peer:
		default:
		}
		_, _ = io.WriteString(rw, "w-1 here")
	}))

	// The gateway links and reports the worker; the orchestrator lists
	// both at their link addresses.
	linkWaitLong(t, "gateway linked, worker reported", func() bool {
		m, ok := orch.LookupMember("w-1")
		g, gok := orch.LookupMember("gw-1")
		return ok && m.Alive && gok && g.Alive && orch.link.server.IsLinked("gw-1")
	})
	if m, _ := orch.LookupMember("w-1"); m.InternalURL != linkInternalURL("w-1") {
		t.Fatalf("w-1 at %q", m.InternalURL)
	}
	// The witness hears of each new session (a reconnect settles again)
	// and of the gateways the operator removed (no longer namers).
	if orch.link.server.cfg.OnLink == nil || orch.link.witness.removed == nil {
		t.Fatal("the witness is not told of new sessions or removed gateways")
	}
	orch.gone.markGone("gw-9", time.Now())
	if !orch.link.witness.removed("gw-9") || orch.link.witness.removed("gw-1") {
		t.Fatal("the witness's removed check does not read the gone marks")
	}
	orch.gone.forget("gw-9")

	// The worker learns the orchestrator from the gateway's entry, and its
	// calls reach orch-1 as itself.
	linkWaitLong(t, "worker sees the orchestrator", func() bool { return len(w.controlPlaneMembers()) == 1 })
	// A deny poll lands before the probes, as one did in a slow CI run: the
	// probes must still be the only calls the loop reads.
	polls := gwDenyPolls.Load()
	gw.deny.kickPoll()
	linkWaitLong(t, "the gateway's deny poll", func() bool { return gwDenyPolls.Load() > polls })
	for _, a := range []*Agent{w, gw} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		var out struct{ ServedBy, Peer string }
		err := a.doControlPlaneJSON(ctx, http.MethodGet, "/v1/cluster/probe", "/v1/cluster/probe", nil, &out)
		cancel()
		if err != nil {
			t.Fatalf("%s call to the orchestrator: %v", a.nodeID, err)
		}
		if got := linkSeen(t, orchSeen, a.nodeID+"'s probe on the orchestrator"); got != a.nodeID {
			t.Fatalf("orchestrator saw %q, want %q", got, a.nodeID)
		}
	}

	// The worker pushes its capacity through the gateway (Phase 1 item 6);
	// the orchestrator's sweep never pulls it. The gateway owns no
	// sandboxes and pushes nothing.
	if gw.link.push != nil || w.link.push == nil {
		t.Fatalf("pushers: gateway %v, worker %v", gw.link.push != nil, w.link.push != nil)
	}
	pushedBefore := capacityPushes.Value()
	w.SetCapacityPushSource(func() capacity.Snapshot {
		return capacity.Snapshot{HostCPUCores: 16, HostMemoryTotalMB: 4096, CanAdmit: true,
			AvailableCPU: 16, AvailableMemoryMB: 4096, SupportedRuntimes: []string{"docker"}, DefaultRuntime: "docker"}
	})
	linkWaitLong(t, "worker capacity pushed", func() bool {
		ms := orch.capacityLeases.apply([]Member{{NodeID: "w-1", Role: JoinRoleWorker, Alive: true}}, time.Now())
		return !ms[0].CapacityStale && ms[0].Capacity.HostCPUCores == 16
	})
	// Two more rounds: the second carries the first's mark.
	linkWaitLong(t, "worker pushes again", func() bool { return capacityPushes.Value()-pushedBefore >= 3 })
	if n := workerPulled.Load(); n != 0 {
		t.Fatalf("the orchestrator pulled the worker's capacity %d times", n)
	}

	// A create places on the worker behind the gateway, and the target
	// carries the API URL the worker gossips: the placement record holds
	// it, and the cell's gateways route by it. The orchestrator itself
	// still reaches the worker only at its link address. (The BYOC lab
	// found every create refused as missing_api_url before reports carried
	// it.)
	if m, _ := orch.LookupMember("w-1"); m.APIURL != wcfg.SelfAPIAdvertiseURL || m.InternalURL != linkInternalURL("w-1") {
		t.Fatalf("w-1 on the orchestrator = %+v, want API URL %q", m, wcfg.SelfAPIAdvertiseURL)
	}
	// And the build facts it gossips, which the rollout reads: the lab's
	// upgrade hung on a gateway that ran the target, because its link
	// member had no version.
	if m, _ := orch.LookupMember("w-1"); m.Version != version.Version || m.Arch != goruntime.GOARCH || m.FSMOpsVersion != fsmOpsVersion {
		t.Fatalf("w-1 on the orchestrator = %+v, want version %q, arch %q, ops %d", m, version.Version, goruntime.GOARCH, fsmOpsVersion)
	}
	target, err := orch.SelectPlacement(capacity.Request{CPU: 1, MemoryMB: 256, Runtime: "docker"})
	if err != nil || target.NodeID != "w-1" || target.APIURL != wcfg.SelfAPIAdvertiseURL {
		t.Fatalf("placement through the link = %+v, %v", target, err)
	}
	// The gateway forwards that create to the target's InternalURL, which
	// is the worker's link address. It reaches the worker directly, in its
	// own network: no orchestrator session leads to a worker. (The BYOC
	// lab saw "node is not linked: <worker>" on every create before.)
	for len(workerSeen) > 0 {
		<-workerSeen
	}
	gwResp, err := gw.ClientForPeer("w-1").Get(target.InternalURL + "/probe")
	if err != nil {
		t.Fatalf("gateway call to the placed worker at %s: %v", target.InternalURL, err)
	}
	gwBody, _ := io.ReadAll(gwResp.Body)
	gwResp.Body.Close()
	if gwResp.StatusCode != http.StatusOK || string(gwBody) != "w-1 here" {
		t.Fatalf("worker answered the gateway %d %q", gwResp.StatusCode, gwBody)
	}
	if got := linkSeen(t, workerSeen, "the gateway's call on the worker"); got != "gw-1" {
		t.Fatalf("worker saw %q, want the gateway itself", got)
	}

	// The orchestrator reaches the worker through the gateway's relay, with
	// its TLS pinned to w-1 end to end.
	m, _ := orch.LookupMember("w-1")
	resp, err := orch.ClientForPeer("w-1").Get(m.InternalURL + "/probe")
	if err != nil {
		t.Fatalf("orchestrator call to the worker: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "w-1 here" {
		t.Fatalf("worker answered %d %q", resp.StatusCode, body)
	}
	if got := linkSeen(t, workerSeen, "the orchestrator's call on the worker"); got != "orch-1" {
		t.Fatalf("worker saw %q", got)
	}
	// The same relay to the worker's own Raft-apply route: a remote-mode
	// node walls it for the orchestrator (Phase 4 d, route_wall.go), and
	// not for its own gateway.
	refusedBefore := wallRefusals()
	for _, tc := range []struct {
		from   *http.Client
		walled bool
	}{{orch.ClientForPeer("w-1"), true}, {gw.ClientForPeer("w-1"), false}} {
		resp, err := tc.from.Post(m.InternalURL+InternalAPIPath, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("apply on the worker: %v", err)
		}
		resp.Body.Close()
		if walled := resp.StatusCode == http.StatusMisdirectedRequest; walled != tc.walled {
			t.Fatalf("apply on the worker = %d, want walled %v", resp.StatusCode, tc.walled)
		}
	}
	if got := wallRefusals() - refusedBefore; got != 1 {
		t.Fatalf("refusal counter moved by %d, want 1", got)
	}

	// The gateway re-reads its orchestrator file (Phase 2 item 1). A bad
	// file is refused and the link stays; a new endpoint (a forwarder to
	// the same orchestrator node) is dialed and the old one dropped, and
	// calls go on through the new session.
	fwd, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fwd.Close() })
	var fwdConns atomic.Int32
	go func() {
		for {
			c, err := fwd.Accept()
			if err != nil {
				return
			}
			fwdConns.Add(1)
			go func() {
				defer c.Close()
				up, err := net.Dial("tcp", orch.link.addr.String())
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	writeOrch := func(s string) {
		t.Helper()
		if err := os.WriteFile(orchFile, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeOrch(`{"endpoints":[]}`)
	linkWaitLong(t, "bad orchestrator file refused", func() bool { return linkOrchestratorFileBad.Value() == 1 })
	if !orch.link.server.IsLinked("gw-1") {
		t.Fatal("a bad orchestrator file dropped the link")
	}
	writeOrch(`{"endpoints":["` + fwd.Addr().String() + `"]}`)
	linkWaitLong(t, "linked through the new endpoint", func() bool {
		return linkOrchestratorFileBad.Value() == 0 && fwdConns.Load() > 0 && orch.link.server.IsLinked("gw-1") &&
			slices.Equal(gw.link.client.Endpoints(), []string{fwd.Addr().String()})
	})
	linkWaitLong(t, "worker call after the move", func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var out struct{ ServedBy, Peer string }
		return w.doControlPlaneJSON(ctx, http.MethodGet, "/v1/cluster/probe", "/v1/cluster/probe", nil, &out) == nil
	})

	// A linked gateway's own session is its own link (liveness.go).
	if !orch.ownLinkAlive("gw-1", time.Now()) {
		t.Fatal("a linked gateway's session does not count as its own link")
	}

	// The gateway goes: its session ends, and the orchestrator holds the
	// cell as it last heard it rather than calling the worker dead (D8).
	closeGateway()
	linkWaitLong(t, "gateway unlinked", func() bool { return !orch.link.server.IsLinked("gw-1") })
	linkWaitLong(t, "cell unheard", func() bool { return !orch.link.witness.heard() })
	// The worker's capacity pushes rode the gateway's entry, so its own
	// link runs out within its lease; then its death cannot be heard
	// either way, and the brake holds it.
	disagree := livenessViewsDisagree.Value()
	linkWaitLong(t, "worker unheard", func() bool { return orch.ownerVerdict("w-1") == deathUnheard })
	if livenessViewsDisagree.Value() != disagree {
		t.Fatal("a cut with no gateway reporting counted as the views disagreeing")
	}
	orch.gossip.refreshMemberIndex()
	if m, _ := orch.LookupMember("w-1"); !m.Alive {
		t.Fatal("worker counted dead after a cut link")
	}
}

// A gateway or worker dials a link-address node directly only when it is
// a data-plane neighbour its own gossip holds at a real internal address.
func TestAgentLocalPeerAddr(t *testing.T) {
	g := &gossipNode{memberIndex: newGossipMemberIndex()}
	for _, m := range []Member{
		{NodeID: "w-1", Role: config.NodeRoleWorker, InternalURL: "https://10.1.0.7:7002", Alive: true},
		{NodeID: "w-6", Role: config.NodeRoleWorker, InternalURL: "https://[fd00::6]:7002", Alive: true},
		{NodeID: "gw-2", Role: config.NodeRoleIngress, InternalURL: "https://gw-2.cell.svc", Alive: true},
		{NodeID: "orch-1", Role: config.NodeRoleServer, InternalURL: linkInternalURL("orch-1"), Alive: true},
		{NodeID: "orch-9", Role: config.NodeRoleServer, InternalURL: "https://10.9.0.9:7002", Alive: true},
		{NodeID: "w-2", Role: config.NodeRoleWorker, InternalURL: linkInternalURL("w-2"), Alive: true},
		{NodeID: "w-3", Role: config.NodeRoleWorker, InternalURL: "http://10.1.0.8:7002", Alive: true},
		{NodeID: "legacy", Role: "", InternalURL: "https://10.1.0.9:7002", Alive: true},
	} {
		g.memberIndex.upsert(m)
	}
	a := &Agent{nodeID: "gw-1", gossip: g}
	for _, tc := range []struct {
		id, want string
	}{
		{"w-1", "10.1.0.7:7002"},
		{"w-6", "[fd00::6]:7002"},
		{"gw-2", "gw-2.cell.svc:443"},
		{"orch-1", ""}, // an orchestrator node: up the link
		{"orch-9", ""}, // even one gossip holds at a real address
		{"w-2", ""},    // known only by its link address
		{"w-3", ""},    // not an https internal URL
		{"legacy", ""}, // no role: no data-plane node
		{"nobody", ""},
	} {
		got, ok := a.localPeerAddr(tc.id)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("localPeerAddr(%q) = %q, %v; want %q", tc.id, got, ok, tc.want)
		}
	}
}

// A worker's API peer check (IsLivePeer, via LookupMember) takes the
// orchestrator nodes of its link view, as its internal listener does: the
// BYOC lab's decommission stalled because every move the leader asked
// for got 403 "cluster peer not in membership" from the worker.
func TestAgentLookupMemberSeesOrchestratorNodes(t *testing.T) {
	g := &gossipNode{memberIndex: newGossipMemberIndex()}
	g.memberIndex.upsert(Member{NodeID: "gw-1", Role: config.NodeRoleIngress, InternalURL: "https://10.1.0.4:7002", Alive: true})
	// A gossip member with an orchestrator node's id wins over the view.
	g.memberIndex.upsert(Member{NodeID: "orch-3", Role: config.NodeRoleServer, InternalURL: "https://10.1.0.9:7002", Alive: false})
	l := &agentLink{}
	l.info.Store(&LinkInfo{NodeID: "orch-1", LeaderID: "orch-2", Servers: []LinkMember{
		{NodeID: "orch-1", Role: JoinRoleServer}, {NodeID: "orch-2", Role: JoinRoleServer}, {NodeID: "orch-3", Role: JoinRoleServer},
	}})
	a := &Agent{nodeID: "w-1", gossip: g, link: l}

	m, ok := a.LookupMember("orch-2")
	if !ok || !m.Alive || m.InternalURL != linkInternalURL("orch-2") || m.Role != JoinRoleServer {
		t.Fatalf("orch-2 = %+v, %v", m, ok)
	}
	if !IsLivePeer(a, "orch-2") || !IsLivePeer(a, "gw-1") {
		t.Fatal("the leader or a gossip member refused by the peer check")
	}
	if m, _ := a.LookupMember("orch-3"); m.InternalURL != "https://10.1.0.9:7002" || IsLivePeer(a, "orch-3") {
		t.Fatalf("the view overrode gossip: %+v", m)
	}
	for _, id := range []string{"nobody", ""} {
		if _, ok := a.LookupMember(id); ok || IsLivePeer(a, id) {
			t.Fatalf("%q found", id)
		}
	}
	// Not in remote mode: no link, no orchestrator node from anywhere.
	flat := &Agent{nodeID: "w-1", gossip: g}
	if _, ok := flat.LookupMember("orch-2"); ok {
		t.Fatal("a flat agent found an orchestrator node outside gossip")
	}
}
