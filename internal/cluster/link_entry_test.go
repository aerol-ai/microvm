package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
)

// linkCellRig is one orchestrator node serving its internal API, a
// gateway linked to it with an entry, and a worker's TLS material.
type linkCellRig struct {
	tls     map[string]*ClusterTLS
	is      *internalServer
	srv     *LinkServer
	witness *linkWitness
	gw      *LinkClient
	entry   *LinkEntry
	calls   *atomic.Int32
	allowed *atomic.Value // func(string) bool
}

func newLinkCellRig(t *testing.T) *linkCellRig {
	t.Helper()
	rig := &linkCellRig{
		tls: linkTestTLS(t, map[string]string{
			"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress, "w-1": JoinRoleWorker, "w-2": JoinRoleWorker,
		}),
		calls:   &atomic.Int32{},
		allowed: &atomic.Value{},
	}
	rig.allowed.Store(func(string) bool { return true })

	is, err := startInternalServer("127.0.0.1:0", rig.tls["orch-1"], func(context.Context, []byte) error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = is.Close() })
	is.SetPeerAuthorizer(func(id string) bool { return rig.allowed.Load().(func(string) bool)(id) })
	is.SetExtraHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rig.calls.Add(1)
		peer, _ := InternalPeerFromContext(r.Context())
		_, _ = fmt.Fprintf(w, "orch-1 served %s %s", peer, r.URL.Path)
	}))
	rig.is = is

	rig.witness = newLinkWitness()
	srv, addr := startLinkServer(t, rig.tls["orch-1"], LinkServerConfig{
		Handlers: map[string]LinkStreamHandler{
			LinkStreamCall: is.linkCallHandler(),
			LinkStreamSync: linkSyncHandler(func(gw string, r LinkReport) { rig.witness.record(gw, r) }, func() LinkInfo {
				return LinkInfo{NodeID: "orch-1", LeaderID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1", Role: JoinRoleServer}}}
			}),
		},
	})
	rig.srv = srv
	rig.gw = startLinkClient(t, rig.tls["gw-1"], LinkClientConfig{
		Endpoints: []string{addr},
		Report: func() LinkReport {
			return LinkReport{Members: []LinkMember{
				{NodeID: "gw-1", Role: JoinRoleIngress},
				{NodeID: "w-1", Role: JoinRoleWorker},
				{NodeID: "srv-x", Role: JoinRoleServer},
			}}
		},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rig.entry = NewLinkEntry(ln, rig.gw, nil)
	t.Cleanup(func() { _ = rig.entry.Close() })
	linkWait(t, "linked and synced", func() bool {
		return srv.IsLinked("gw-1") && rig.gw.Info().LeaderID == "orch-1" && rig.witness.reportedWithin("w-1", time.Minute)
	})
	return rig
}

// workerClient is worker w's node-pinned client to orch-1 through the
// gateway's entry.
func (rig *linkCellRig) workerClient(w string) (*http.Client, *linkEntryDialer) {
	d := newLinkEntryDialer(func() []string { return []string{rig.entry.Addr().String()} })
	base := &http.Client{Timeout: 10 * time.Second, Transport: newInternalTransport(rig.tls[w].clientConfig())}
	client := ClientForPeer(base, "orch-1")
	tr := client.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) { return d.dialServer(ctx, "orch-1") }
	return client, d
}

func TestLinkWorkerCallsOrchestratorThroughEntry(t *testing.T) {
	rig := newLinkCellRig(t)
	client, _ := rig.workerClient("w-1")
	resp, err := client.Get("https://unused.invalid:7002/v1/cluster/members")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	// The orchestrator authenticated the worker itself, not the gateway.
	if resp.StatusCode != http.StatusOK || string(body) != "orch-1 served w-1 /v1/cluster/members" {
		t.Fatalf("call = %d %q", resp.StatusCode, body)
	}

	// The orchestrator's peer checks still apply to calls over the link.
	rig.allowed.Store(func(id string) bool { return id != "w-1" })
	client2, _ := rig.workerClient("w-1")
	resp, err = client2.Get("https://unused.invalid:7002/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("call from a peer the authorizer refuses = %d, want 403", resp.StatusCode)
	}
	if rig.calls.Load() != 1 {
		t.Fatalf("handler ran %d times", rig.calls.Load())
	}
}

func TestLinkEntryInfoAndRefusals(t *testing.T) {
	rig := newLinkCellRig(t)
	_, d := rig.workerClient("w-1")
	info, err := d.info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.LeaderID != "orch-1" || len(info.Servers) != 1 || info.Servers[0].NodeID != "orch-1" {
		t.Fatalf("info through the entry = %+v", info)
	}

	readRefusal := func(kind, arg string) string {
		t.Helper()
		conn, _, err := d.open(context.Background(), kind, arg)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = conn.Read(make([]byte, 1))
		var refused *LinkRefusedError
		if !errors.As(err, &refused) {
			t.Fatalf("%s %s = %v, want a refusal", kind, arg, err)
		}
		return refused.Reason
	}
	if got := readRefusal(LinkStreamCall, "orch-9"); !strings.Contains(got, "not linked") || !strings.HasPrefix(got, linkGatewayRefused) {
		t.Fatalf("call to an unlinked node: %q", got)
	}
	if got := readRefusal(LinkStreamCall, ""); !strings.Contains(got, "names no orchestrator") {
		t.Fatalf("call with no node: %q", got)
	}
	if got := readRefusal("relay", "w-2"); !strings.Contains(got, "unknown entry kind relay") {
		t.Fatalf("relay through the entry: %q", got)
	}

	// A garbage header gets a refusal too.
	conn, err := net.Dial("tcp", rig.entry.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\n")
	line, _ := readLinkLine(conn)
	_ = conn.Close()
	if !strings.HasPrefix(line, "NO ") {
		t.Fatalf("garbage header answered %q", line)
	}
}

func TestLinkEntryDialerWalk(t *testing.T) {
	// The first entry is down; the second carries the call and is tried
	// first afterwards.
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.Addr().String()
	_ = dead.Close()
	live, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	got := make(chan string, 4)
	go func() {
		for {
			c, err := live.Accept()
			if err != nil {
				return
			}
			line, _ := readLinkLine(c)
			got <- line
			_, _ = io.WriteString(c, "OK\n")
			_ = c.Close()
		}
	}()
	d := newLinkEntryDialer(func() []string { return []string{deadAddr, live.Addr().String()} })
	d.shuffle = func(s []string) {} // keep the given order
	conn, err := d.dialServer(context.Background(), "orch-2")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if line := <-got; line != "AEROLVM-LINK/1 call orch-2" {
		t.Fatalf("entry got %q", line)
	}
	if order := d.order("orch-2"); order[0] != live.Addr().String() {
		t.Fatalf("order after a success = %v", order)
	}

	// Every entry down: the dial errors come back as they are, so the
	// caller can tell the call never left the node.
	d = newLinkEntryDialer(func() []string { return []string{deadAddr} })
	_, err = d.dialServer(context.Background(), "orch-2")
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "dial" || !neverReachedPeer(err) {
		t.Fatalf("all entries down = %v, want a dial error", err)
	}
	d = newLinkEntryDialer(func() []string { return nil })
	if _, err := d.dialServer(context.Background(), "orch-2"); !errors.Is(err, ErrLinkNotLinked) {
		t.Fatalf("no entries = %v", err)
	}
	if _, _, err := d.open(context.Background(), "bad kind", ""); err == nil {
		t.Fatal("a bad kind was sent")
	}
}

func TestLinkEntryAddr(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"https://10.0.0.1:7002", "10.0.0.1:7004", true},
		{"https://gw-1.aerolvm-system.svc:7002/", "gw-1.aerolvm-system.svc:7004", true},
		{"https://[fd00::1]:7002", "[fd00::1]:7004", true},
		{"https://10.0.0.1", "10.0.0.1:7004", true},
		{"HTTPS://10.0.0.1:7002", "10.0.0.1:7004", true},
		{"http://10.0.0.1:7002", "", false},
		{"", "", false},
		{"https://10.0.0.1:7002/x", "", false},
	} {
		got, ok := linkEntryAddr(tc.in, "7004")
		if got != tc.want || ok != tc.ok {
			t.Errorf("linkEntryAddr(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestLinkWitness(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	w := newLinkWitness()
	w.now = func() time.Time { return now }
	if w.heard() {
		t.Fatal("heard before any report")
	}
	changed := w.record("gw-1", LinkReport{Members: []LinkMember{
		{NodeID: "w-1", Role: config.NodeRoleWorker},
		{NodeID: "gw-1", Role: config.NodeRoleIngress},
		{NodeID: "gw-w", Role: "ingress,worker"},
		{NodeID: "s-1", Role: config.NodeRoleServer},
		{NodeID: "m-1", Role: config.NodeRoleMixed},
		{NodeID: "legacy", Role: ""},
		{NodeID: " ", Role: config.NodeRoleWorker},
	}})
	if len(changed) != 3 {
		t.Fatalf("changed = %+v, want the three new data-plane nodes", changed)
	}
	if !w.heard() || !w.reportedWithin("w-1", time.Second) || !w.reportedWithin("gw-w", time.Second) {
		t.Fatal("reported members not seen")
	}
	if w.reportedBy("w-1") != "gw-1" || w.reportedBy("nope") != "" {
		t.Fatalf("reportedBy = %q", w.reportedBy("w-1"))
	}
	// No gateway vouches for an orchestrator node, or a node with no role.
	for _, id := range []string{"s-1", "m-1", "legacy"} {
		if w.reportedWithin(id, time.Hour) {
			t.Fatalf("%s was taken from a gateway report", id)
		}
	}
	view := func() map[string]Member {
		out := map[string]Member{}
		for _, m := range w.members(linkInternalURL) {
			out[m.NodeID] = m
		}
		return out
	}
	got := view()
	if len(got) != 3 || !got["w-1"].Alive || !got["gw-1"].Alive || got["w-1"].InternalURL != linkInternalURL("w-1") {
		t.Fatalf("members = %+v", got)
	}

	// A node's own addresses ride the report into the member list; a new
	// address is a change, and a bad one is dropped while the node stays.
	if c := w.record("gw-1", LinkReport{Members: []LinkMember{{NodeID: "gw-1", Role: config.NodeRoleIngress,
		APIURL: "http://10.1.0.4:21212", DataPlaneHost: "10.1.0.4"}}}); len(c) != 1 {
		t.Fatalf("an address change = %+v", c)
	}
	if m := view()["gw-1"]; m.APIURL != "http://10.1.0.4:21212" || m.DataPlaneHost != "10.1.0.4" || m.InternalURL != linkInternalURL("gw-1") {
		t.Fatalf("gw-1's addresses = %+v", m)
	}
	w.record("gw-1", LinkReport{Members: []LinkMember{{NodeID: "gw-1", Role: config.NodeRoleIngress,
		APIURL: "ftp://10.1.0.4", DataPlaneHost: "a/b"}}})
	if m, ok := view()["gw-1"]; !ok || m.APIURL != "" || m.DataPlaneHost != "" {
		t.Fatalf("bad addresses kept, or the node dropped: %+v", m)
	}

	// A repeat changes nothing; a later report wins for a node, whichever
	// gateway sent it.
	now = now.Add(time.Second)
	if c := w.record("gw-1", LinkReport{Members: []LinkMember{{NodeID: "w-1", Role: config.NodeRoleWorker}}}); len(c) != 0 {
		t.Fatalf("a repeat changed %+v", c)
	}
	if c := w.record("gw-2", LinkReport{Members: []LinkMember{{NodeID: "w-1", Role: "ingress,worker"}}}); len(c) != 1 {
		t.Fatalf("a role change = %+v", c)
	}
	if got := view()["w-1"].Role; got != "ingress,worker" || w.reportedBy("w-1") != "gw-2" {
		t.Fatalf("w-1 from the older report: %q via %q", got, w.reportedBy("w-1"))
	}

	// While gateways report, a node they stop naming dies, then loses
	// authorization, and comes back as a change.
	now = now.Add(linkReportAlive + time.Second)
	w.record("gw-1", LinkReport{Members: []LinkMember{{NodeID: "gw-1", Role: config.NodeRoleIngress}}})
	if got := view(); got["w-1"].Alive || got["gw-w"].Alive || !got["gw-1"].Alive {
		t.Fatalf("liveness while heard: %+v", got)
	}
	if !w.reportedWithin("w-1", LinkAuthorizeGrace) {
		t.Fatal("authorizer grace ended early")
	}
	if c := w.record("gw-1", LinkReport{Members: []LinkMember{{NodeID: "w-1", Role: "ingress,worker"}, {NodeID: "gw-1", Role: config.NodeRoleIngress}}}); len(c) != 1 || c[0].NodeID != "w-1" {
		t.Fatalf("a node back from dead = %+v", c)
	}

	// No report at all: the cell is unheard, not dead (D8). The view
	// holds as of the last report, however long the cut.
	now = now.Add(linkForgetAfter + LinkAuthorizeGrace)
	if w.heard() {
		t.Fatal("still heard after the cut")
	}
	if got := view(); !got["w-1"].Alive || !got["gw-1"].Alive || got["gw-w"].Alive || len(got) != 3 {
		t.Fatalf("view during a cut = %+v", got)
	}
	if w.reportedWithin("w-1", LinkAuthorizeGrace) {
		t.Fatal("authorizer grace never ended")
	}
	// The first report after the cut judges against now again: a node it
	// does not name is dead, and one unnamed past the forget time is gone.
	w.record("gw-1", LinkReport{Members: []LinkMember{{NodeID: "gw-1", Role: config.NodeRoleIngress}}})
	if got := view(); len(got) != 1 || !got["gw-1"].Alive {
		t.Fatalf("view after the cut = %+v", got)
	}
}

func TestLinkInfoBookView(t *testing.T) {
	b := newLinkInfoBook()
	t0 := time.Unix(1_000_000, 0)
	b.put(LinkInfo{NodeID: "o-1", LeaderID: "o-1", LeaderTerm: 4, Servers: []LinkMember{{NodeID: "o-1", Role: "server"}, {NodeID: "o-2", Role: "old"}}}, t0)
	b.put(LinkInfo{NodeID: "o-2", LeaderID: "o-2", LeaderTerm: 5, Servers: []LinkMember{{NodeID: "o-2", Role: "server"}, {NodeID: "o-3", Role: "server"}}}, t0.Add(time.Second))
	b.put(LinkInfo{NodeID: "o-3", Servers: []LinkMember{{NodeID: "o-3", Role: "server"}}}, t0.Add(2*time.Second))
	v := b.view()
	if v.LeaderID != "o-2" || v.LeaderTerm != 5 {
		t.Fatalf("leader = %q in term %d, want the freshest answer that names one, with its term", v.LeaderID, v.LeaderTerm)
	}
	var got []string
	for _, s := range v.Servers {
		got = append(got, s.NodeID+"="+s.Role)
	}
	if !slices.Equal(got, []string{"o-1=server", "o-2=server", "o-3=server"}) {
		t.Fatalf("servers = %v", got)
	}
	b.drop("o-2")
	if v := b.view(); v.LeaderID != "o-1" || v.LeaderTerm != 4 {
		t.Fatalf("leader after o-2 dropped = %q in term %d", v.LeaderID, v.LeaderTerm)
	}
}

func TestLinkSyncMessages(t *testing.T) {
	var buf strings.Builder
	if err := writeLinkJSON(&buf, LinkReport{Members: []LinkMember{{NodeID: "w-1"}}}); err != nil {
		t.Fatal(err)
	}
	var r LinkReport
	if err := readLinkJSON(strings.NewReader(buf.String()), &r); err != nil || len(r.Members) != 1 {
		t.Fatalf("round trip = %+v, %v", r, err)
	}
	if err := readLinkJSON(strings.NewReader(`{"members":[]}`), &r); err == nil {
		t.Fatal("a message with no newline was read")
	}
	if err := readLinkJSON(strings.NewReader(strings.Repeat(" ", linkMaxSyncBytes+2)+"{}\n"), &r); err == nil {
		t.Fatal("a message over the cap was read")
	}
	big := LinkReport{Members: []LinkMember{{NodeID: strings.Repeat("x", linkMaxSyncBytes)}}}
	if err := writeLinkJSON(io.Discard, big); err == nil {
		t.Fatal("a message over the cap was written")
	}
	if err := writeLinkJSON(io.Discard, func() {}); err == nil {
		t.Fatal("an unmarshalable message was written")
	}
}

func TestLinkSyncRefusesWrongNode(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{
		Handlers: map[string]LinkStreamHandler{
			// An answer that names another node is not taken.
			LinkStreamSync: linkSyncHandler(func(string, LinkReport) {}, func() LinkInfo { return LinkInfo{NodeID: "orch-2", LeaderID: "orch-2"} }),
		},
	})
	cli := startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{Endpoints: []string{addr}})
	// Each end registers the session after its own handshake: wait for
	// the gateway's end, the one used below.
	var sess *linkSession
	linkWait(t, "linked", func() bool {
		var ok bool
		sess, ok = cli.reg.get("orch-1")
		return ok && srv.IsLinked("gw-1")
	})
	if _, err := linkSyncOnce(context.Background(), sess, LinkReport{}); err == nil || !strings.Contains(err.Error(), "names node") {
		t.Fatalf("sync with a wrong answer = %v", err)
	}
	if v := cli.Info(); v.LeaderID != "" {
		t.Fatalf("a wrong answer was kept: %+v", v)
	}
}

// cleanLinkAddrs keeps only well-formed addresses: the orchestrator writes
// them in placement records the data plane's gateways route by.
func TestCleanLinkMember(t *testing.T) {
	long := "http://h" + strings.Repeat("a", linkAddrMax) + ":1"
	for _, tc := range []struct {
		api, dp, wantAPI, wantDP string
	}{
		{api: "http://10.1.0.4:21212", dp: "10.1.0.4", wantAPI: "http://10.1.0.4:21212", wantDP: "10.1.0.4"},
		{api: " https://w-1.cell.example/ ", dp: " dp.example:8443 ", wantAPI: "https://w-1.cell.example/", wantDP: "dp.example:8443"},
		{api: "http://[fd00::4]:21212", dp: "fd00::4", wantAPI: "http://[fd00::4]:21212", wantDP: "fd00::4"},
		{api: "ftp://10.1.0.4", dp: "a/b"},
		{api: "http://user:pw@10.1.0.4", dp: "u@h"},
		{api: "http://10.1.0.4/v1", dp: "h?x"},
		{api: "http://10.1.0.4?x=1", dp: "h#x"},
		{api: "http://10.1.0.4#f", dp: "h x"},
		{api: "http://", dp: strings.Repeat("h", linkAddrMax+1)},
		{api: "10.1.0.4:21212"},
		{api: long},
		{api: "http://%zz"},
		{},
	} {
		// The public host follows the data-plane host's rule.
		got := cleanLinkMember(LinkMember{NodeID: "w-1", Role: config.NodeRoleWorker, APIURL: tc.api, DataPlaneHost: tc.dp, PublicHost: tc.dp})
		if got.APIURL != tc.wantAPI || got.DataPlaneHost != tc.wantDP || got.PublicHost != tc.wantDP || got.NodeID != "w-1" || got.Role != config.NodeRoleWorker {
			t.Errorf("cleanLinkMember(%q, %q) = %+v, want %q, %q", tc.api, tc.dp, got, tc.wantAPI, tc.wantDP)
		}
	}

	// The gossip facts: kept when well formed, each bad one dropped alone.
	good := LinkMember{NodeID: "w-1", Role: config.NodeRoleWorker, NodeName: " worker one ", FSMOpsVersion: 31,
		PATScope: "host", Version: " v0.7.13 ", Arch: "arm64", Restarting: true}
	got := cleanLinkMember(good)
	want := LinkMember{NodeID: "w-1", Role: config.NodeRoleWorker, NodeName: "worker one", FSMOpsVersion: 31,
		PATScope: "host", Version: "v0.7.13", Arch: "arm64", Restarting: true}
	if got != want {
		t.Fatalf("good facts = %+v, want %+v", got, want)
	}
	bad := LinkMember{NodeID: "w-1", Role: config.NodeRoleWorker, NodeName: "w\x00", FSMOpsVersion: -4,
		PATScope: "a\nb", Version: strings.Repeat("v", linkTextMax+1), Arch: "arm\x7f", Restarting: true}
	got = cleanLinkMember(bad)
	if got != (LinkMember{NodeID: "w-1", Role: config.NodeRoleWorker, Restarting: true}) {
		t.Fatalf("bad facts = %+v, want each dropped", got)
	}
	if v := strings.Repeat("v", linkTextMax); cleanLinkMember(LinkMember{Version: v}).Version != v {
		t.Fatal("a version of exactly linkTextMax bytes dropped")
	}
}

// A member goes through the link and back with every gossip fact the
// orchestrator reads, at the link address; the addresses it never dials
// and capacity stay behind. The BYOC lab's rollout hung on a B gateway
// that ran the target: its link member had no Version.
func TestLinkMemberRoundTrip(t *testing.T) {
	m := Member{NodeID: "w-1", NodeName: "worker one", Role: config.NodeRoleWorker, APIURL: "http://10.1.0.4:21212",
		DataPlaneHost: "10.1.0.4", PublicHost: "w-1.cell.example", FSMOpsVersion: 31, PATScope: "host",
		Version: "v0.7.13", Arch: "arm64", Restarting: true,
		RaftAddr: "10.1.0.4:7000", GossipAddr: "10.1.0.4:7946", InternalURL: "https://10.1.0.4:7002",
		Alive: true, Voter: true, Leader: true, CapacityStale: true, CapacityUpdatedUnix: 9,
		Capacity: capacity.Snapshot{AvailableCPU: 8}}
	got := linkMemberOf(m).member(linkInternalURL("w-1"), false)
	want := Member{NodeID: "w-1", NodeName: "worker one", Role: config.NodeRoleWorker, APIURL: "http://10.1.0.4:21212",
		DataPlaneHost: "10.1.0.4", PublicHost: "w-1.cell.example", FSMOpsVersion: 31, PATScope: "host",
		Version: "v0.7.13", Arch: "arm64", Restarting: true, InternalURL: linkInternalURL("w-1")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip = %+v\nwant %+v", got, want)
	}
	b, err := json.Marshal(linkMemberOf(m))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"7000", "7946", "7002", "capacity", "voter", "leader"} {
		if strings.Contains(string(b), leak) {
			t.Fatalf("report carries %q: %s", leak, b)
		}
	}
}
