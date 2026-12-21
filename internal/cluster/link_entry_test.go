package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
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
			LinkStreamSync: linkSyncHandler(rig.witness, func() LinkInfo {
				return LinkInfo{NodeID: "orch-1", LeaderID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1", Role: JoinRoleServer, InternalURL: "https://" + is.Addr()}}}
			}),
		},
		OnUnlink: rig.witness.forget,
	})
	rig.srv = srv
	rig.gw = startLinkClient(t, rig.tls["gw-1"], LinkClientConfig{
		Endpoints: []string{addr},
		Report: func() LinkReport {
			return LinkReport{Members: []LinkMember{
				{NodeID: "gw-1", Role: JoinRoleIngress, InternalURL: "https://10.0.0.1:7002"},
				{NodeID: "w-1", Role: JoinRoleWorker, InternalURL: "https://10.0.0.2:7002"},
				{NodeID: "srv-x", Role: JoinRoleServer, InternalURL: "https://10.0.0.3:7002"},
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
		conn, err := d.open(context.Background(), kind, arg)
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
	if got := readRefusal(LinkStreamCall, "orch-9"); !strings.Contains(got, "not linked") {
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
	if order := d.order(); order[0] != live.Addr().String() {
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
	if _, err := d.open(context.Background(), "bad kind", ""); err == nil {
		t.Fatal("a bad kind was sent")
	}
}

func TestLinkEntryAddr(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"https://10.0.0.1:7002", "10.0.0.1:7003", true},
		{"https://gw-1.aerolvm-system.svc:7002/", "gw-1.aerolvm-system.svc:7003", true},
		{"https://[fd00::1]:7002", "[fd00::1]:7003", true},
		{"https://10.0.0.1", "10.0.0.1:7003", true},
		{"http://10.0.0.1:7002", "", false},
		{"", "", false},
		{"https://10.0.0.1:7002/x", "", false},
	} {
		got, ok := linkEntryAddr(tc.in, DefaultLinkEntryPort)
		if got != tc.want || ok != tc.ok {
			t.Errorf("linkEntryAddr(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestLinkWitness(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	w := newLinkWitness()
	w.now = func() time.Time { return now }
	w.record("gw-1", LinkReport{Members: []LinkMember{
		{NodeID: "w-1", Role: config.NodeRoleWorker, InternalURL: "https://10.0.0.2:7002"},
		{NodeID: "gw-1", Role: config.NodeRoleIngress},
		{NodeID: "s-1", Role: config.NodeRoleServer},
		{NodeID: "m-1", Role: config.NodeRoleMixed},
		{NodeID: " ", Role: config.NodeRoleWorker},
	}})
	if !w.reportedWithin("w-1", time.Second) || !w.reportedWithin("gw-1", time.Second) {
		t.Fatal("reported members not seen")
	}
	// No gateway vouches for an orchestrator node.
	if w.reportedWithin("s-1", time.Hour) || w.reportedWithin("m-1", time.Hour) {
		t.Fatal("a server or mixed node was taken from a gateway report")
	}
	ids := func() []string {
		var out []string
		for _, m := range w.members() {
			if !m.Alive {
				t.Fatalf("member %s not alive", m.NodeID)
			}
			out = append(out, m.NodeID)
		}
		return out
	}
	if got := ids(); !slices.Equal(got, []string{"gw-1", "w-1"}) {
		t.Fatalf("members = %v", got)
	}

	// A second gateway's fresher report wins for a node both name.
	now = now.Add(time.Second)
	w.record("gw-2", LinkReport{Members: []LinkMember{{NodeID: "w-1", Role: config.NodeRoleWorker, InternalURL: "https://10.0.0.9:7002"}}})
	for _, m := range w.members() {
		if m.NodeID == "w-1" && m.InternalURL != "https://10.0.0.9:7002" {
			t.Fatalf("w-1 from the older report: %+v", m)
		}
	}

	// Old reports stop counting: first for the member list, then, after
	// the grace, for the authorizer.
	now = now.Add(linkReportAlive + time.Second)
	if got := ids(); len(got) != 0 {
		t.Fatalf("members from stale reports = %v", got)
	}
	if !w.reportedWithin("w-1", LinkAuthorizeGrace) {
		t.Fatal("authorizer grace ended early")
	}
	now = now.Add(LinkAuthorizeGrace)
	if w.reportedWithin("w-1", LinkAuthorizeGrace) {
		t.Fatal("authorizer grace never ended")
	}

	// A gateway that unlinks takes its report with it.
	w.record("gw-3", LinkReport{Members: []LinkMember{{NodeID: "w-3", Role: config.NodeRoleWorker}}})
	w.forget("gw-3")
	if w.reportedWithin("w-3", time.Hour) {
		t.Fatal("report kept after the gateway left")
	}
}

func TestLinkInfoBookView(t *testing.T) {
	b := newLinkInfoBook()
	t0 := time.Unix(1_000_000, 0)
	b.put(LinkInfo{NodeID: "o-1", LeaderID: "o-1", Servers: []LinkMember{{NodeID: "o-1", InternalURL: "https://a:7002"}, {NodeID: "o-2", InternalURL: "https://old:7002"}}}, t0)
	b.put(LinkInfo{NodeID: "o-2", LeaderID: "o-2", Servers: []LinkMember{{NodeID: "o-2", InternalURL: "https://b:7002"}, {NodeID: "o-3", InternalURL: "https://c:7002"}}}, t0.Add(time.Second))
	b.put(LinkInfo{NodeID: "o-3", Servers: []LinkMember{{NodeID: "o-3", InternalURL: "https://c:7002"}}}, t0.Add(2*time.Second))
	v := b.view()
	if v.LeaderID != "o-2" {
		t.Fatalf("leader = %q, want the freshest answer that names one", v.LeaderID)
	}
	var urls []string
	for _, s := range v.Servers {
		urls = append(urls, s.NodeID+"="+s.InternalURL)
	}
	if !slices.Equal(urls, []string{"o-1=https://a:7002", "o-2=https://b:7002", "o-3=https://c:7002"}) {
		t.Fatalf("servers = %v", urls)
	}
	b.drop("o-2")
	if v := b.view(); v.LeaderID != "o-1" {
		t.Fatalf("leader after o-2 dropped = %q", v.LeaderID)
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
			LinkStreamSync: linkSyncHandler(newLinkWitness(), func() LinkInfo { return LinkInfo{NodeID: "orch-2", LeaderID: "orch-2"} }),
		},
	})
	cli := startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{Endpoints: []string{addr}})
	linkWait(t, "linked", func() bool { return srv.IsLinked("gw-1") })
	sess, ok := cli.reg.get("orch-1")
	if !ok {
		t.Fatal("no session")
	}
	if _, err := linkSyncOnce(context.Background(), sess, LinkReport{}); err == nil || !strings.Contains(err.Error(), "names node") {
		t.Fatalf("sync with a wrong answer = %v", err)
	}
	if v := cli.Info(); v.LeaderID != "" {
		t.Fatalf("a wrong answer was kept: %+v", v)
	}
}
