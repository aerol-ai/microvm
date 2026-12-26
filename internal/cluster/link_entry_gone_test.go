package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// fakeEntryGateway is a gateway's link end as its entry sees it: linked
// names the orchestrator nodes it holds a session to. Its current view is
// info, or book's current view when book is set.
type fakeEntryGateway struct {
	info   LinkInfo
	book   *linkInfoBook
	linked map[string]bool
	calls  atomic.Int32
}

func (g *fakeEntryGateway) openRaw(_ context.Context, serverID, _, _ string) (net.Conn, error) {
	g.calls.Add(1)
	if !g.linked[serverID] {
		return nil, fmt.Errorf("%w: %s", ErrLinkNotLinked, serverID)
	}
	a, b := net.Pipe()
	go func() {
		// The node's status, then one payload byte for the caller to read.
		_, _ = io.WriteString(b, "OK\nx")
		_, _ = io.Copy(io.Discard, b)
	}()
	return a, nil
}

func (g *fakeEntryGateway) currentInfo() LinkInfo {
	if g.book != nil {
		return g.book.currentView()
	}
	return g.info
}

func (g *fakeEntryGateway) Linked() []string {
	var out []string
	for id, ok := range g.linked {
		if ok {
			out = append(out, id)
		}
	}
	return out
}

func startFakeEntry(t *testing.T, gw linkEntryGateway) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := newLinkEntry(ln, gw, nil)
	t.Cleanup(func() { _ = e.Close() })
	return e.Addr().String()
}

// TestLinkWorkerLeavesAGatewayWithNoSession is the regression test for a
// worker stranded on a gateway that lost its uplink (BYOC M1 review
// P1-1). Gateway A still takes TCP on its entry but holds no session;
// gateway B holds orch-1. Before: the worker stored A's empty view and
// kept sending every call to A, which refused each one. Now A refuses
// "info" for its own state, the worker asks B, and a call A refuses goes
// to B on the next try.
func TestLinkWorkerLeavesAGatewayWithNoSession(t *testing.T) {
	gwA := &fakeEntryGateway{} // uplink cut: no session, no view
	gwB := &fakeEntryGateway{
		info:   LinkInfo{NodeID: "orch-1", LeaderID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1", Role: JoinRoleServer}}},
		linked: map[string]bool{"orch-1": true},
	}
	addrA, addrB := startFakeEntry(t, gwA), startFakeEntry(t, gwB)
	d := newLinkEntryDialer(func() []string { return []string{addrA, addrB} })
	d.shuffle = func([]string) {} // A first, as for a worker that drew it

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := range 3 {
		info, err := d.info(ctx)
		if err != nil {
			t.Fatalf("info round %d: %v", i, err)
		}
		if len(info.Servers) != 1 || info.Servers[0].NodeID != "orch-1" {
			t.Fatalf("info round %d = %+v; want B's view", i, info)
		}
	}

	// The worker stuck to A while A was good.
	d.mu.Lock()
	d.last, d.lastAt = addrA, d.now()
	d.mu.Unlock()

	// One call, tried as Agent.doControlPlaneBytes tries it.
	call := func() error {
		var err error
		for try := 0; try < linkEntryTries; try++ {
			var conn net.Conn
			conn, err = d.dialServer(ctx, "orch-1")
			if err != nil {
				return err
			}
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			_, err = conn.Read(make([]byte, 1))
			_ = conn.Close()
			if !gatewayRefusal(err) {
				return err
			}
		}
		return err
	}
	if err := call(); err != nil {
		t.Fatalf("call to orch-1 with A first: %v", err)
	}
	if gwA.calls.Load() != 1 || gwB.calls.Load() != 1 {
		t.Fatalf("calls: A %d, B %d; want A refusing once and B carrying it", gwA.calls.Load(), gwB.calls.Load())
	}
	// B is the one to stick to now; A is not tried again.
	for range 3 {
		if err := call(); err != nil {
			t.Fatal(err)
		}
	}
	if gwA.calls.Load() != 1 || gwB.calls.Load() != 4 {
		t.Fatalf("calls after: A %d, B %d; want 1 and 4", gwA.calls.Load(), gwB.calls.Load())
	}
}

// TestLinkEntryRefusesInfoWithoutSession: a gateway with no session, or no
// view yet, refuses "info" as a gateway refusal instead of sending an
// empty view.
func TestLinkEntryRefusesInfoWithoutSession(t *testing.T) {
	view := LinkInfo{Servers: []LinkMember{{NodeID: "orch-1", Role: JoinRoleServer}}}
	for name, gw := range map[string]*fakeEntryGateway{
		"no session":          {info: view},
		"no view":             {linked: map[string]bool{"orch-1": true}},
		"session, stale view": {info: view, linked: map[string]bool{}},
		"neither":             {},
	} {
		t.Run(name, func(t *testing.T) {
			d := newLinkEntryDialer(func() []string { return []string{startFakeEntry(t, gw)} })
			_, err := d.info(context.Background())
			if !gatewayRefusal(err) {
				t.Fatalf("info = %v; want a gateway refusal", err)
			}
		})
	}
}

// TestLinkEntryServesWorkersOnlyCurrentAnswers is the worker's side of
// #2233. Gateway A holds a session to orch-1, but its syncs have failed for
// longer than linkInfoMaxAge, so its book holds only an old answer, naming
// orch-old. Before, A's entry handed that old view to every worker that
// asked it. Now A refuses, and the worker takes B's current view. After a
// single failed sync A still answers: a short hiccup sends no worker away.
func TestLinkEntryServesWorkersOnlyCurrentAnswers(t *testing.T) {
	for _, tc := range []struct {
		name string
		age  time.Duration
		want string
	}{
		{"A's syncs failed past the age", linkInfoMaxAge + 10*time.Second, "orch-1"},
		{"A missed one sync", linkSyncEvery + 2*linkSyncTimeout - 3*time.Second, "orch-old"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bookA, bookB := newLinkInfoBook(), newLinkInfoBook()
			bookA.put(orchAnswer("orch-1", "orch-old", "orch-old"), time.Now().Add(-tc.age))
			bookB.put(orchAnswer("orch-1", "orch-1", "orch-1"), time.Now())
			gwA := &fakeEntryGateway{book: bookA, linked: map[string]bool{"orch-1": true}}
			gwB := &fakeEntryGateway{book: bookB, linked: map[string]bool{"orch-1": true}}
			addrA, addrB := startFakeEntry(t, gwA), startFakeEntry(t, gwB)
			d := newLinkEntryDialer(func() []string { return []string{addrA, addrB} })
			d.shuffle = func([]string) {} // A first

			info, err := d.info(context.Background())
			if err != nil {
				t.Fatalf("info: %v", err)
			}
			if got := viewIDs(info); !slices.Equal(got, []string{tc.want}) {
				t.Fatalf("worker's view = %v, want [%s]", got, tc.want)
			}
		})
	}

	// A alone, past the age: the worker gets a refusal, not the old view,
	// and so keeps its own last good one (refreshInfo).
	bookA := newLinkInfoBook()
	bookA.put(orchAnswer("orch-1", "orch-old", "orch-old"), time.Now().Add(-linkInfoMaxAge-10*time.Second))
	only := newLinkEntryDialer(func() []string {
		return []string{startFakeEntry(t, &fakeEntryGateway{book: bookA, linked: map[string]bool{"orch-1": true}})}
	})
	if info, err := only.info(context.Background()); !gatewayRefusal(err) {
		t.Fatalf("info from only A = %+v, %v; want a gateway refusal", info, err)
	}
}

// TestLinkEntryInfoSkipsAnEmptyView: an older gateway with its uplink cut
// answers "info" with an empty view instead of refusing. The worker asks
// the next gateway, and with none left it reports an error rather than an
// empty view.
func TestLinkEntryInfoSkipsAnEmptyView(t *testing.T) {
	old, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = old.Close() })
	var asked atomic.Int32
	go func() {
		for {
			c, err := old.Accept()
			if err != nil {
				return
			}
			asked.Add(1)
			_, _ = readLinkLine(c)
			_, _ = io.WriteString(c, "OK\n")
			_ = writeLinkJSON(c, LinkInfo{})
			_ = c.Close()
		}
	}()
	good := startFakeEntry(t, &fakeEntryGateway{
		info:   LinkInfo{Servers: []LinkMember{{NodeID: "orch-1", Role: JoinRoleServer}}},
		linked: map[string]bool{"orch-1": true},
	})

	d := newLinkEntryDialer(func() []string { return []string{old.Addr().String(), good} })
	d.shuffle = func([]string) {}
	info, err := d.info(context.Background())
	if err != nil || len(info.Servers) != 1 {
		t.Fatalf("info = %+v, %v; want the good gateway's view", info, err)
	}

	only := newLinkEntryDialer(func() []string { return []string{old.Addr().String()} })
	if _, err := only.info(context.Background()); !errors.Is(err, errLinkEntryNoView) {
		t.Fatalf("info from only the old gateway = %v; want errLinkEntryNoView", err)
	}

	// refreshInfo keeps the last good view over an empty one.
	l := &agentLink{dialer: only}
	l.info.Store(&LinkInfo{Servers: []LinkMember{{NodeID: "orch-1", Role: JoinRoleServer}}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	before := asked.Load()
	go func() {
		defer close(done)
		l.refreshInfo(ctx)
	}()
	linkWait(t, "refreshInfo asked", func() bool { return asked.Load() > before })
	cancel()
	<-done
	if got := l.view(); len(got.Servers) != 1 {
		t.Fatalf("view after an empty answer = %+v; want the last good one", got)
	}
}

// TestLinkEntryDialerOrder: a gateway that refused a target goes last for
// that target only, until linkEntryAvoidFor passes; the gateway to stick
// to is dropped after linkEntryStickFor so workers spread again.
func TestLinkEntryDialerOrder(t *testing.T) {
	d := newLinkEntryDialer(func() []string { return []string{"a", "b", "c"} })
	d.shuffle = func([]string) {}
	now := time.Unix(1_000_000, 0)
	d.now = func() time.Time { return now }
	check := func(target string, want ...string) {
		t.Helper()
		if got := d.order(target); !slices.Equal(got, want) {
			t.Fatalf("order(%q) = %v, want %v", target, got, want)
		}
	}

	d.last, d.lastAt = "c", now
	check("orch-1", "c", "b", "a")
	d.refused("c", "orch-1")
	check("orch-1", "a", "b", "c")
	check("orch-2", "a", "b", "c")
	d.refused("a", "orch-1")
	check("orch-1", "b", "a", "c")
	check("orch-2", "a", "b", "c")

	now = now.Add(linkEntryAvoidFor)
	check("orch-1", "a", "b", "c")
	if len(d.avoid) != 2 {
		t.Fatalf("avoid holds %d entries before a prune", len(d.avoid))
	}
	d.refused("b", "orch-3")
	if len(d.avoid) != 1 {
		t.Fatalf("avoid holds %d entries after a prune; want 1", len(d.avoid))
	}

	d.last, d.lastAt = "b", now
	check("orch-1", "b", "a", "c")
	now = now.Add(linkEntryStickFor + time.Second)
	check("orch-1", "a", "b", "c")
}

// TestAgentCallTriesAnotherGateway: a call a gateway refuses for its own
// state is sent to the same node again (through another gateway in the
// real dialer), so a one-node view still gets through.
func TestAgentCallTriesAnotherGateway(t *testing.T) {
	refuser, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = refuser.Close() })
	go func() {
		for {
			c, err := refuser.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "NO "+linkGatewayRefused+"cluster link: node is not linked: server-1\n")
			go func() {
				_, _ = io.Copy(io.Discard, c)
				_ = c.Close()
			}()
		}
	}()

	rig := newLeaderRig(t, "server-1")
	tr := rig.agent.internalClient.Transport.(*http.Transport)
	next := tr.DialContext
	var dials, refusals atomic.Int32
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			c, err := net.Dial("tcp", refuser.Addr().String())
			if err != nil {
				return nil, err
			}
			return &linkStreamConn{Conn: c, onRefused: func(*LinkRefusedError) { refusals.Add(1) }}, nil
		}
		return next(ctx, network, addr)
	}
	rig.call(t, InternalAPIPath)
	if refusals.Load() != 1 || dials.Load() != 2 {
		t.Fatalf("refusals %d, dials %d; want one refusal and one more dial", refusals.Load(), dials.Load())
	}
	if hits := rig.takeHits(); hits["server-1"] != 1 {
		t.Fatalf("server-1 saw %d leader calls, want 1", hits["server-1"])
	}
}

// TestLinkServersUnlinkedGauge: a gateway counts the orchestrator nodes its
// view names that it holds no session to.
func TestLinkServersUnlinkedGauge(t *testing.T) {
	c := &LinkClient{reg: newLinkRegistry(), infos: newLinkInfoBook()}
	sess := linkPipeSession(t, "orch-1", 0)
	c.reg.put(sess)
	c.infos.put(LinkInfo{NodeID: "orch-1", Servers: []LinkMember{
		{NodeID: "orch-1", Role: JoinRoleServer}, {NodeID: "orch-2", Role: JoinRoleServer}, {NodeID: "orch-3", Role: JoinRoleServer},
	}}, time.Now())
	c.noteUnlinked()
	if got := linkServersUnlinked.Value(); got != 2 {
		t.Fatalf("unlinked = %d, want 2", got)
	}
	// The last session to a node takes its answer with it: the view is
	// empty, and so is the count.
	c.sessionEnded(sess)
	if got := linkServersUnlinked.Value(); got != 0 {
		t.Fatalf("unlinked after the last session ended = %d, want 0", got)
	}
}
