package cluster

import (
	"bytes"
	"context"
	"expvar"
	"log/slog"
	"net"
	"strings"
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
	// The slower session is on lane 0, read first: a value that took
	// the last session read would show lane 1's 10 ms.
	s0.rtt.Store(int64(30 * time.Millisecond))
	s1.rtt.Store(int64(10 * time.Millisecond))
	c.publishRTT(peer)
	if v, _ := linkRTTOf(peer); v != (30 * time.Millisecond).Seconds() {
		t.Fatalf("lane 0 at 30 ms and lane 1 at 10 ms: %v, want the slower", v)
	}
	_ = s0.mux.Close()
	c.publishRTT(peer)
	if v, _ := linkRTTOf(peer); v != (10 * time.Millisecond).Seconds() {
		t.Fatalf("after the slow session closed: %v, want the open one's", v)
	}
	_ = s1.mux.Close()
	c.publishRTT(peer)
	if v, ok := linkRTTOf(peer); ok {
		t.Fatalf("no session open, value still %v", v)
	}
}

// TestLinkKeepAliveEndsADeadSession: the gateway's keepalive takes the
// place of yamux's, so it must still end a session whose pings go
// unanswered, and say so in the log as yamux's does. The far end of the
// pipe never reads.
func TestLinkKeepAliveEndsADeadSession(t *testing.T) {
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	cfg := linkClientMuxConfig(nil)
	cfg.ConnectionWriteTimeout = 100 * time.Millisecond
	mux, err := yamux.Client(a, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	c := &LinkClient{reg: newLinkRegistry(), cfg: LinkClientConfig{
		keepAlive: 10 * time.Millisecond,
		Logger:    slog.New(slog.NewTextHandler(&logs, nil)),
	}}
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
	// Read after the keepalive returned, so its write is done.
	if got := logs.String(); !strings.Contains(got, "keepalive failed; ending the session") || !strings.Contains(got, "orch-rtt-dead") {
		t.Fatalf("the dead session's end was not logged: %q", got)
	}
}

// TestLinkClientMuxConfig: a gateway's session runs one keepalive, its
// own, with the two numbers that set when yamux's closed a dead link: the
// interval between pings and the time a ping may take
// (ConnectionWriteTimeout). The orchestrator's end keeps yamux's.
func TestLinkClientMuxConfig(t *testing.T) {
	gw, orch := linkClientMuxConfig(nil), linkMuxConfig(nil)
	if gw.EnableKeepAlive {
		t.Fatal("a gateway's session runs yamux's keepalive too: two pings a second")
	}
	if !orch.EnableKeepAlive {
		t.Fatal("the orchestrator's end lost yamux's keepalive")
	}
	if gw.ConnectionWriteTimeout != orch.ConnectionWriteTimeout || orch.ConnectionWriteTimeout != linkWriteTimeout {
		t.Fatalf("a ping may take %v on a gateway, %v on a server, want %v", gw.ConnectionWriteTimeout, orch.ConnectionWriteTimeout, linkWriteTimeout)
	}
	c, err := NewLinkClient(LinkClientConfig{TLS: &ClusterTLS{}, Endpoints: []string{"127.0.0.1:1"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if c.cfg.keepAlive != orch.KeepAliveInterval || orch.KeepAliveInterval != linkKeepAliveInterval {
		t.Fatalf("keepalive every %v, yamux's every %v, want %v", c.cfg.keepAlive, orch.KeepAliveInterval, linkKeepAliveInterval)
	}
}

// TestLinkKeepAliveClosesWhenYamuxsDid pins the dead-link close time
// (#2050): with the same interval and ping timeout, the gateway's own
// keepalive ends a session whose far end went silent when yamux's
// keepalive did. Both run at once, each on a pipe whose far end never
// reads: neither may close before one interval and one timeout have
// passed (a link that stalls for less is never dropped), and ours may not
// close much later than yamux's (a dead link is noticed as fast as before).
func TestLinkKeepAliveClosesWhenYamuxsDid(t *testing.T) {
	// The interval is the larger part, so a keepalive that waits twice
	// it, or not at all, lands outside the bounds below.
	const interval, timeout, slack = 500 * time.Millisecond, 250 * time.Millisecond, 250 * time.Millisecond
	deadPipe := func(cfg *yamux.Config) *yamux.Session {
		a, b := net.Pipe()
		t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
		cfg.KeepAliveInterval, cfg.ConnectionWriteTimeout = interval, timeout
		mux, err := yamux.Client(a, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return mux
	}
	closedAfter := func(mux *yamux.Session, start time.Time, out chan<- time.Duration) {
		select {
		case <-mux.CloseChan():
			out <- time.Since(start)
		case <-time.After(10 * time.Second):
			out <- -1
		}
	}
	yamuxDone, oursDone := make(chan time.Duration, 1), make(chan time.Duration, 1)

	start := time.Now()
	old := deadPipe(linkMuxConfig(nil)) // yamux's keepalive, as before #2050
	go closedAfter(old, start, yamuxDone)
	mux := deadPipe(linkClientMuxConfig(nil))
	c := &LinkClient{reg: newLinkRegistry(), cfg: LinkClientConfig{keepAlive: interval}}
	go c.keepAlive(&linkSession{peerID: "orch-rtt-close", mux: mux, started: start})
	go closedAfter(mux, start, oursDone)

	theirs, ours := <-yamuxDone, <-oursDone
	if theirs < 0 || ours < 0 {
		t.Fatalf("a dead session stayed open: yamux %v, ours %v", theirs, ours)
	}
	if ours < interval+timeout || theirs < interval+timeout {
		t.Fatalf("closed before one interval and one ping timeout (%v): yamux %v, ours %v", interval+timeout, theirs, ours)
	}
	if ours > theirs+slack {
		t.Fatalf("ours closed a dead link at %v, yamux's at %v", ours, theirs)
	}
}
