package cluster

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/aerol-ai/microvm/internal/config"
)

// linkLanesOf lists the open sessions peer holds in r, by lane; nil where
// a lane is empty.
func linkLanesOf(r *linkRegistry, peer string) []*linkSession {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*linkSession, len(r.sessions[peer]))
	for i, s := range r.sessions[peer] {
		if s != nil && !s.mux.IsClosed() {
			out[i] = s
		}
	}
	return out
}

func linkLaneCount(r *linkRegistry, peer string) int {
	n := 0
	for _, s := range linkLanesOf(r, peer) {
		if s != nil {
			n++
		}
	}
	return n
}

// linkPipeSession is a session on lane over an in-memory pipe, with a
// live far end so streams open.
func linkPipeSession(t *testing.T, peer string, lane int) *linkSession {
	t.Helper()
	a, b := net.Pipe()
	far, err := yamux.Server(b, linkMuxConfig(nil))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			s, err := far.AcceptStream()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, s) }()
		}
	}()
	mux, err := yamux.Client(a, linkMuxConfig(nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mux.Close(); _ = far.Close() })
	return &linkSession{peerID: peer, lane: lane, mux: mux, started: time.Now()}
}

func linkOpenStreams(t *testing.T, s *linkSession, n int) {
	t.Helper()
	for range n {
		if _, err := s.mux.OpenStream(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLinkLaneALPN(t *testing.T) {
	for lane := 1; lane < MaxLinkLanes; lane++ {
		if got, ok := linkLaneOf([]string{linkAimALPN("orch-1"), linkLaneALPN(lane)}); !ok || got != lane {
			t.Errorf("lane %d read back as %d, %v", lane, got, ok)
		}
	}
	if got, ok := linkLaneOf([]string{linkAimALPN("orch-1"), "http/1.1"}); !ok || got != 0 {
		t.Errorf("no lane = %d, %v; want lane 0", got, ok)
	}
	for _, bad := range []string{"0", "-1", "16", "99", "03", "+3", "x", ""} {
		if _, ok := linkLaneOf([]string{linkLaneALPNPrefix + bad}); ok {
			t.Errorf("lane %q was taken", bad)
		}
	}
}

// The registry holds a peer's sessions by lane: get picks the lane with
// the fewest streams, a newer session replaces only its own lane, and the
// peer is gone only when its last lane is.
func TestLinkRegistryLanes(t *testing.T) {
	openBefore := linkSessionsOpen.Value()
	r := newLinkRegistry()
	if _, ok := r.get("gw-1"); ok {
		t.Fatal("a session in an empty registry")
	}
	s0, s1, s2 := linkPipeSession(t, "gw-1", 0), linkPipeSession(t, "gw-1", 1), linkPipeSession(t, "gw-1", 2)
	r.put(s2) // lanes come up in any order
	r.put(s0)
	r.put(s1)
	if !r.has("gw-1", 0) || !r.has("gw-1", 2) || r.has("gw-1", 3) || r.has("gw-2", 0) {
		t.Fatal("has is wrong")
	}

	// Idle lanes take turns.
	seen := map[int]bool{}
	for range 6 {
		s, ok := r.get("gw-1")
		if !ok {
			t.Fatal("no session")
		}
		seen[s.lane] = true
	}
	if len(seen) != 3 {
		t.Fatalf("idle lanes picked: %v; want all three", seen)
	}
	// The lane with the fewest streams gets the next one.
	linkOpenStreams(t, s0, 2)
	linkOpenStreams(t, s1, 1)
	if s, _ := r.get("gw-1"); s != s2 {
		t.Fatalf("picked lane %d; want lane 2, the idle one", s.lane)
	}
	linkOpenStreams(t, s2, 2)
	if s, _ := r.get("gw-1"); s != s1 {
		t.Fatalf("picked lane %d; want lane 1, the least busy", s.lane)
	}
	// A closed lane is never picked.
	_ = s1.mux.Close()
	for range 4 {
		if s, _ := r.get("gw-1"); s == s1 {
			t.Fatal("picked a closed lane")
		}
	}
	if current, gone := r.drop(s1); !current || gone {
		t.Fatalf("drop lane 1 = %v, %v; want current, not gone", current, gone)
	}
	if r.has("gw-1", 1) || len(r.peers()) != 1 {
		t.Fatal("lane 1 still held, or the peer went with it")
	}

	// A newer session on lane 2 replaces only lane 2.
	n2 := linkPipeSession(t, "gw-1", 2)
	r.put(n2)
	if !s2.mux.IsClosed() || s0.mux.IsClosed() {
		t.Fatal("the replaced lane stayed open, or another lane closed")
	}
	if current, gone := r.drop(s2); current || gone {
		t.Fatalf("drop of a replaced session = %v, %v; want neither", current, gone)
	}
	if current, gone := r.drop(n2); !current || gone {
		t.Fatalf("drop lane 2 = %v, %v", current, gone)
	}
	if current, gone := r.drop(s0); !current || !gone {
		t.Fatalf("drop of the last lane = %v, %v; want current and gone", current, gone)
	}
	if len(r.peers()) != 0 {
		t.Fatal("a peer with no lanes is listed")
	}
	if _, ok := r.get("gw-1"); ok {
		t.Fatal("a session after every lane dropped")
	}
	if current, gone := r.drop(s0); current || gone {
		t.Fatal("a second drop counted")
	}

	// closeAll ends every lane of every peer, and the open count is back.
	r.put(linkPipeSession(t, "gw-1", 0))
	r.put(linkPipeSession(t, "gw-1", 3))
	r.put(linkPipeSession(t, "gw-2", 0))
	r.closeAll()
	if len(r.peers()) != 0 {
		t.Fatal("peers after closeAll")
	}
	if got := linkSessionsOpen.Value(); got != openBefore {
		t.Fatalf("open sessions = %d, want %d", got, openBefore)
	}
}

// A gateway holds the node's lane count of sessions once the node's own
// answer names it, spreads streams over them, redials a lane that drops
// without touching the others, and the node unlinks the gateway only when
// its last lane ends.
func TestLinkClientHoldsLanes(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	var unlinks atomic.Int32
	var linksMu sync.Mutex
	links := map[int]int{} // lane -> sessions opened on it
	linked := func(lane int) int {
		linksMu.Lock()
		defer linksMu.Unlock()
		return links[lane]
	}
	answer := LinkInfo{NodeID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1", Role: JoinRoleServer}}, Lanes: 3}
	srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{
		Lanes: 3,
		Handlers: map[string]LinkStreamHandler{
			LinkStreamCall: echoHandler,
			LinkStreamSync: linkSyncHandler(func(string, LinkReport) {}, func() LinkInfo { return answer }),
		},
		OnLink: func(gw string, lane int) {
			if gw == "gw-1" {
				linksMu.Lock()
				links[lane]++
				linksMu.Unlock()
			}
		},
		OnUnlink: func(string) { unlinks.Add(1) },
	})
	cli := startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{Endpoints: []string{addr}})
	linkWait(t, "three lanes", func() bool {
		return linkLaneCount(srv.reg, "gw-1") == 3 && linkLaneCount(cli.reg, "orch-1") == 3
	})
	// Nothing past the node's count.
	time.Sleep(3 * linkAimSpread)
	if n := len(linkLanesOf(srv.reg, "gw-1")); n != 3 {
		t.Fatalf("the node holds %d lane slots; want 3", n)
	}

	var conns []net.Conn
	for range 6 {
		c, err := cli.Open(context.Background(), "orch-1", LinkStreamCall, "x")
		if err != nil {
			t.Fatal(err)
		}
		if got, err := roundTrip(t, c, "hi", len("gw-1|x|hi")); err != nil || got != "gw-1|x|hi" {
			t.Fatalf("echo = %q, %v", got, err)
		}
		conns = append(conns, c)
	}
	for i, s := range linkLanesOf(cli.reg, "orch-1") {
		if s.mux.NumStreams() == 0 {
			t.Fatalf("lane %d carries none of six streams", i)
		}
	}
	for _, c := range conns {
		_ = c.Close()
	}

	// Lane 1 drops: it comes back, and lanes 0 and 2 are untouched.
	held := linkLanesOf(srv.reg, "gw-1")
	_ = held[1].mux.Close()
	linkWait(t, "lane 1 back", func() bool {
		now := linkLanesOf(srv.reg, "gw-1")
		return len(now) == 3 && now[1] != nil && now[1] != held[1]
	})
	if now := linkLanesOf(srv.reg, "gw-1"); now[0] != held[0] || now[2] != held[2] {
		t.Fatal("a lane drop cut another lane")
	}
	// The node is told of each session and its lane: the witness starts a
	// gateway's run again only on a new lane 0, the one its reports ride.
	if linked(0) != 1 || linked(1) != 2 || linked(2) != 1 {
		t.Fatalf("sessions linked by lane = %d, %d, %d; want 1, 2, 1", linked(0), linked(1), linked(2))
	}
	if unlinks.Load() != 0 {
		t.Fatal("the node unlinked the gateway while it held other lanes")
	}

	_ = cli.Close()
	linkWait(t, "the gateway unlinked", func() bool { return unlinks.Load() == 1 })
	time.Sleep(50 * time.Millisecond)
	if n := unlinks.Load(); n != 1 {
		t.Fatalf("unlinked %d times; want once, after the last lane", n)
	}
}

// A gateway dials lane 1 and up only after the node's own answer names
// lanes, the node refuses a lane past its count at the ClientHello, and a
// node that does not know lanes never takes a lane dial as a session.
func TestLinkLanesNeedTheNodesWord(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "orch-2": JoinRoleServer, "gw-1": JoinRoleIngress})

	t.Run("an answer without lanes keeps one session", func(t *testing.T) {
		srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{Handlers: map[string]LinkStreamHandler{
			LinkStreamSync: linkSyncHandler(func(string, LinkReport) {}, func() LinkInfo {
				return LinkInfo{NodeID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1", Role: JoinRoleServer}}}
			}),
		}})
		cli := startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{Endpoints: []string{addr}})
		linkWait(t, "linked", func() bool { return srv.IsLinked("gw-1") && len(cli.Info().Servers) == 1 })
		time.Sleep(3 * linkAimSpread)
		if n := len(linkLanesOf(srv.reg, "gw-1")); n != 1 {
			t.Fatalf("the node holds %d lane slots; want 1", n)
		}
	})

	t.Run("a lane past the count is refused at the hello", func(t *testing.T) {
		srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{Lanes: 2})
		probe, err := NewLinkClient(LinkClientConfig{TLS: tlsByID["gw-1"], Endpoints: []string{addr}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = probe.Close() })
		s0, err := probe.dial(context.Background(), addr, linkTarget{id: "orch-1"})
		if err != nil || s0.lane != 0 {
			t.Fatalf("lane 0 = %+v, %v", s0, err)
		}
		s1, err := probe.dial(context.Background(), addr, linkTarget{id: "orch-1", lane: 1})
		if err != nil || s1.lane != 1 {
			t.Fatalf("lane 1 = %+v, %v", s1, err)
		}
		linkWait(t, "two lanes", func() bool { return linkLaneCount(srv.reg, "gw-1") == 2 })
		before := linkRefusals("lane")
		if _, err := probe.dial(context.Background(), addr, linkTarget{id: "orch-1", lane: 2}); err == nil {
			t.Fatal("lane 2 of 2 was taken")
		}
		linkWait(t, "the refusal counted", func() bool { return linkRefusals("lane") == before+1 })
		if now := linkLanesOf(srv.reg, "gw-1"); len(now) != 2 || now[0] == nil || now[1] == nil || now[0].mux.IsClosed() {
			t.Fatal("a refused lane cut a held one")
		}
		if _, err := probe.dial(context.Background(), addr, linkTarget{id: "", lane: 1}); err == nil {
			t.Fatal("an unaimed lane dial went out")
		}
	})

	t.Run("a node without lanes never takes a lane dial", func(t *testing.T) {
		// The handshake of a node that knows aims but not lanes: it
		// negotiates no protocol.
		ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsByID["orch-2"].serverConfig())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		served := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			served <- c.(*tls.Conn).Handshake()
		}()
		probe, err := NewLinkClient(LinkClientConfig{TLS: tlsByID["gw-1"], Endpoints: []string{ln.Addr().String()}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = probe.Close() })
		probe.infos.put(LinkInfo{NodeID: "orch-2", Lanes: 4}, time.Now())
		before := linkLanesUnconfirmed.Value()
		_, err = probe.dial(context.Background(), ln.Addr().String(), linkTarget{id: "orch-2", lane: 1})
		if !errors.Is(err, errLinkLaneUnconfirmed) {
			t.Fatalf("lane dial to a node without lanes = %v", err)
		}
		if herr := <-served; herr == nil {
			t.Fatal("the node finished the handshake: it would have taken the session")
		}
		if linkLanesUnconfirmed.Value() != before+1 || probe.infos.lanes("orch-2") != 1 {
			t.Fatalf("unconfirmed %d, lanes %d; want counted and one lane", linkLanesUnconfirmed.Value()-before, probe.infos.lanes("orch-2"))
		}
		probe.infos.put(LinkInfo{NodeID: "orch-2", Lanes: 4}, time.Now())
		if probe.infos.lanes("orch-2") != 4 {
			t.Fatal("the next answer did not bring the lanes back")
		}
	})
}

// The bookkeeping behind lanes: every node's lane 0 first, then lane 1
// and up as far as each node's own answer says; a loop that held a lane
// past 0 waits until an answer names lanes; and the cover loops count
// every lane.
func TestLinkLaneAimOrder(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"gw-1": JoinRoleIngress})
	c, err := NewLinkClient(LinkClientConfig{TLS: tlsByID["gw-1"], Endpoints: []string{"127.0.0.1:1"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := c.aim(linkTarget{id: "orch-1", lane: 1}); ok {
		t.Fatal("a lane past 0 before any answer")
	}
	if got, ok := c.aim(linkTarget{id: "orch-1"}); !ok || got != (linkTarget{id: "orch-1"}) {
		t.Fatalf("lane 0 before any answer = %+v, %v", got, ok)
	}
	c.release(linkTarget{id: "orch-1"})

	servers := []LinkMember{{NodeID: "orch-1"}, {NodeID: "orch-2"}}
	c.infos.put(LinkInfo{NodeID: "orch-1", Servers: servers, Lanes: 2}, time.Now())
	c.infos.put(LinkInfo{NodeID: "orch-2", Servers: servers, Lanes: 3}, time.Now())
	if c.lanesOf("orch-1") != 2 || c.lanesOf("orch-2") != 3 || c.lanesOf("orch-9") != 1 {
		t.Fatal("lanesOf is wrong")
	}
	// A loop goes back to its own lane first.
	if got, ok := c.aim(linkTarget{id: "orch-2", lane: 2}); !ok || got != (linkTarget{id: "orch-2", lane: 2}) {
		t.Fatalf("aim back at the last lane = %+v, %v", got, ok)
	}
	want := []linkTarget{{id: "orch-1"}, {id: "orch-2"}, {id: "orch-1", lane: 1}, {id: "orch-2", lane: 1}}
	for _, w := range want {
		if got, ok := c.aim(linkTarget{}); !ok || got != w {
			t.Fatalf("aim = %+v, %v; want %+v", got, ok, w)
		}
	}
	if got, ok := c.aim(linkTarget{id: "orch-1", lane: 5}); ok {
		t.Fatalf("aimed at %+v with every lane aimed at", got)
	}

	// An id too long to aim at gets one lane whatever its answer says: a
	// lane dial is always aimed.
	long := strings.Repeat("n", 200)
	c.infos.put(LinkInfo{NodeID: long, Lanes: 4}, time.Now())
	if linkAimALPN(long) != "" || c.lanesOf(long) != 1 {
		t.Fatalf("an id that cannot be aimed at has %d lanes", c.lanesOf(long))
	}
	c.infos.drop(long)

	c.infos.endLanes("orch-2")
	if c.lanesOf("orch-2") != 1 || c.lanesOf("orch-1") != 2 {
		t.Fatal("endLanes reached another node")
	}
	c.infos.endLanes("orch-9") // no answer: nothing to end

	// One endpoint loop, so the covers take the other lanes: orch-1's 2
	// and orch-2's 1, less one. (The covers start and fail to dial a
	// closed port until Close.)
	c.mu.Lock()
	c.eps = []string{"127.0.0.1:1"}
	c.reconcileCoversLocked()
	wantCovers, running := c.coverWant, len(c.coverRunning)
	c.mu.Unlock()
	_ = c.Close()
	if wantCovers != 2 || running != 2 {
		t.Fatalf("covers wanted %d, running %d; want 2", wantCovers, running)
	}
}

// A node's answer, and so its lane count, stays while the gateway holds
// any lane to it, and goes with the last one.
func TestLinkClientKeepsTheAnswerWhileALaneIsHeld(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"gw-1": JoinRoleIngress})
	c, err := NewLinkClient(LinkClientConfig{TLS: tlsByID["gw-1"], Endpoints: []string{"127.0.0.1:1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.infos.put(LinkInfo{NodeID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1"}}, Lanes: 3}, time.Now())
	s0, s1 := linkPipeSession(t, "orch-1", 0), linkPipeSession(t, "orch-1", 1)
	c.reg.put(s0)
	c.reg.put(s1)
	c.sessionEnded(s0)
	if !s0.mux.IsClosed() || c.lanesOf("orch-1") != 3 || len(c.Info().Servers) != 1 {
		t.Fatalf("lane 0 ended: lanes %d, servers %v; want the answer kept", c.lanesOf("orch-1"), c.Info().Servers)
	}
	c.sessionEnded(s1)
	if c.lanesOf("orch-1") != 1 || len(c.Info().Servers) != 0 {
		t.Fatalf("last lane ended: lanes %d, servers %v; want the answer gone", c.lanesOf("orch-1"), c.Info().Servers)
	}
}

// A stream cannot open on a session that has ended.
func TestLinkSessionOpenAfterClose(t *testing.T) {
	s := linkPipeSession(t, "orch-1", 2)
	_ = s.mux.Close()
	if _, err := s.open(context.Background(), LinkStreamCall, ""); err == nil || !strings.Contains(err.Error(), "open stream to orch-1") {
		t.Fatalf("open on a closed session = %v", err)
	}
}

func TestNewLinkServerLanes(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer})
	s, err := NewLinkServer(LinkServerConfig{TLS: tlsByID["orch-1"]})
	if err != nil || s.Lanes() != DefaultLinkLanes {
		t.Fatalf("default lanes = %v, %v", s, err)
	}
	if _, err := NewLinkServer(LinkServerConfig{TLS: tlsByID["orch-1"], Lanes: MaxLinkLanes + 1}); err == nil {
		t.Fatal("too many lanes taken")
	}
}

// SB_CLUSTER_LINK_LANES is checked in the config package, which cannot
// import this one: the two bounds must stay the same.
func TestLinkLanesBoundMatches(t *testing.T) {
	if config.MaxLinkLanes != MaxLinkLanes {
		t.Fatalf("config allows %d lanes, the link %d", config.MaxLinkLanes, MaxLinkLanes)
	}
}
