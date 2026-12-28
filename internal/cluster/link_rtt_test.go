package cluster

import (
	"context"
	"expvar"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
)

// delayedConn hands on what each Read got only after delay, so everything
// the far end sends, a ping's answer included, arrives that much later.
type delayedConn struct {
	net.Conn
	delay *atomic.Int64
}

func (c delayedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if d := time.Duration(c.delay.Load()); d > 0 {
		time.Sleep(d)
	}
	return n, err
}

func linkRTTOf(peer string) (float64, bool) {
	v, ok := linkRTT.Get(peer).(*expvar.Float)
	if !ok {
		return 0, false
	}
	return v.Value(), true
}

// TestLinkRTTFollowsTheLink is the regression test for #2050: a gateway's
// round trip to an orchestrator node comes from its keepalive pings, grows
// and falls with the link's delay, and goes away when the gateway holds no
// session to the node. The node ids are this test's own: linkRTT is one
// map for the process.
func TestLinkRTTFollowsTheLink(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-rtt": JoinRoleServer, "gw-rtt": JoinRoleIngress})
	srv, addr := startLinkServer(t, tlsByID["orch-rtt"], LinkServerConfig{
		Handlers: map[string]LinkStreamHandler{LinkStreamCall: echoHandler},
	})
	var delay atomic.Int64
	var dialer net.Dialer
	startLinkClient(t, tlsByID["gw-rtt"], LinkClientConfig{
		Endpoints: []string{addr},
		keepAlive: 20 * time.Millisecond,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return delayedConn{Conn: conn, delay: &delay}, nil
		},
	})
	wait := func(what string, cond func(v float64, ok bool) bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			v, ok := linkRTTOf("orch-rtt")
			if cond(v, ok) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: round trip %v (set %v) after 10 s", what, v, ok)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	wait("a first round trip", func(_ float64, ok bool) bool { return ok })
	delay.Store(int64(150 * time.Millisecond))
	wait("the round trip to grow with the delay", func(v float64, ok bool) bool { return ok && v >= 0.15 })
	delay.Store(0)
	wait("the round trip to fall back", func(v float64, ok bool) bool { return ok && v < 0.1 })
	_ = srv.Close()
	wait("the value to go away with the session", func(_ float64, ok bool) bool { return !ok })
}

// TestLinkRTTIsTheSlowestSession: a node's value is the slowest last ping
// of the gateway's open sessions to it, none before a ping, and none once
// every session has closed.
func TestLinkRTTIsTheSlowestSession(t *testing.T) {
	const peer = "orch-rtt-lanes"
	c := &LinkClient{reg: newLinkRegistry()}
	s0 := linkPipeSession(t, peer, 0)
	s1 := linkPipeSession(t, peer, 1)
	c.reg.put(s0)
	c.reg.put(s1)
	c.publishRTT(peer)
	if v, ok := linkRTTOf(peer); ok {
		t.Fatalf("a value before any ping: %v", v)
	}
	s0.rtt.Store(int64(10 * time.Millisecond))
	s1.rtt.Store(int64(30 * time.Millisecond))
	c.publishRTT(peer)
	if v, _ := linkRTTOf(peer); v != (30 * time.Millisecond).Seconds() {
		t.Fatalf("two sessions at 10 ms and 30 ms: %v, want the slower", v)
	}
	_ = s1.mux.Close()
	c.publishRTT(peer)
	if v, _ := linkRTTOf(peer); v != (10 * time.Millisecond).Seconds() {
		t.Fatalf("after the slow session closed: %v, want the open one's", v)
	}
	_ = s0.mux.Close()
	c.publishRTT(peer)
	if v, ok := linkRTTOf(peer); ok {
		t.Fatalf("no session open, value still %v", v)
	}
}

// TestLinkKeepAliveEndsADeadSession: the gateway's keepalive takes the
// place of yamux's, so it must still end a session whose pings go
// unanswered. The far end of the pipe never reads.
func TestLinkKeepAliveEndsADeadSession(t *testing.T) {
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	cfg := linkClientMuxConfig(nil)
	cfg.ConnectionWriteTimeout = 100 * time.Millisecond
	mux, err := yamux.Client(a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := &LinkClient{reg: newLinkRegistry(), cfg: LinkClientConfig{keepAlive: 10 * time.Millisecond}}
	sess := &linkSession{peerID: "orch-rtt-dead", mux: mux, started: time.Now()}
	done := make(chan struct{})
	go func() {
		c.keepAlive(sess)
		close(done)
	}()
	select {
	case <-mux.CloseChan():
	case <-time.After(5 * time.Second):
		t.Fatal("a session whose pings go unanswered stayed open")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the keepalive did not return once its session ended")
	}
	if v, ok := linkRTTOf("orch-rtt-dead"); ok {
		t.Fatalf("a round trip for a node that never answered: %v", v)
	}
}

// TestLinkClientMuxConfig: a gateway's session runs one keepalive, its
// own, at the interval yamux's had; the orchestrator's end keeps yamux's.
func TestLinkClientMuxConfig(t *testing.T) {
	if linkClientMuxConfig(nil).EnableKeepAlive {
		t.Fatal("a gateway's session runs yamux's keepalive too: two pings a second")
	}
	if !linkMuxConfig(nil).EnableKeepAlive {
		t.Fatal("the orchestrator's end lost yamux's keepalive")
	}
	c, err := NewLinkClient(LinkClientConfig{TLS: &ClusterTLS{}, Endpoints: []string{"127.0.0.1:1"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if c.cfg.keepAlive != linkKeepAliveInterval {
		t.Fatalf("keepalive every %v, want %v", c.cfg.keepAlive, linkKeepAliveInterval)
	}
}
