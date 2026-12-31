package cluster

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
)

// TestLinkRelayToSelfDialsTheListenAddress: a relay to the gateway's own
// id dials loopback only when the internal listener binds every address
// (BYOC M1 review, core P3 5).
func TestLinkRelayToSelfDialsTheListenAddress(t *testing.T) {
	for listen, want := range map[string]string{
		"0.0.0.0:7002":      "127.0.0.1:7002",
		":7002":             "127.0.0.1:7002",
		"[::]:7002":         "127.0.0.1:7002",
		"10.0.0.9:7002":     "10.0.0.9:7002",
		"[fd00::9]:7002":    "[fd00::9]:7002",
		"gw-1.local:7002":   "gw-1.local:7002",
		" 10.0.0.9:7002 ":   "10.0.0.9:7002",
		"127.0.0.1:7002":    "127.0.0.1:7002",
		"[::1]:7002":        "[::1]:7002",
		"192.168.1.20:9002": "192.168.1.20:9002",
	} {
		p, err := newLinkRelayPolicy("gw-1", listen, nil)
		if err != nil {
			t.Fatalf("%q: %v", listen, err)
		}
		if got, err := p.target("gw-1"); err != nil || got != want {
			t.Errorf("listen %q: relay to self = %q, %v; want %q", listen, got, err, want)
		}
	}
}

// TestLinkRelayRouteGoesWithTheNode: a relay route is forgotten when no
// gateway reaches the node, or when the node is deleted, but not when the
// caller gave up (BYOC M1 review, core P3 7).
func TestLinkRelayRouteGoesWithTheNode(t *testing.T) {
	open := &fakeLinkOpener{linked: []string{"gw-1", "gw-2"}, err: &LinkRefusedError{Reason: "unknown node"}}
	d := newLinkRelayDialer(open)
	route := func(id string) string {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.via[id]
	}
	d.via["w-gone"], d.via["w-busy"], d.via["w-deleted"] = "gw-1", "gw-1", "gw-2"

	if _, err := d.dialNode(context.Background(), "w-gone"); err == nil {
		t.Fatal("a relay no gateway can make worked")
	}
	if route("w-gone") != "" {
		t.Fatal("the route of a node no gateway reaches was kept")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.dialNode(ctx, "w-busy"); err == nil {
		t.Fatal("a cancelled relay worked")
	}
	if route("w-busy") != "gw-1" {
		t.Fatal("a cancelled call dropped the route")
	}

	c := &Cluster{link: &orchestratorLink{server: &LinkServer{reg: newLinkRegistry()}, relay: d}}
	c.dropLinkPeer("w-deleted")
	if route("w-deleted") != "" || route("w-busy") != "gw-1" {
		t.Fatalf("after the delete: routes %v", d.via)
	}
	(*linkRelayDialer)(nil).forget("w-1") // no relay dialer: a no-op
}

// TestLinkBusyRefusalsAreBounded: with every stream slot taken, the first
// linkMaxRefusing extra streams wait for their header to be told why; one
// more is closed at once with no reason, not given a goroutine of its own
// (BYOC M1 review, core P3 8).
func TestLinkBusyRefusalsAreBounded(t *testing.T) {
	a, b := net.Pipe()
	near, err := yamux.Server(a, linkMuxConfig(nil))
	if err != nil {
		t.Fatal(err)
	}
	far, err := yamux.Client(b, linkMuxConfig(nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = far.Close(); _ = near.Close() })
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	d := &linkStreamServer{maxStreams: 1, handlers: map[string]LinkStreamHandler{
		LinkStreamCall: func(context.Context, string, string) (func(net.Conn), error) {
			return func(net.Conn) { <-hold }, nil
		},
	}}
	go d.serve(context.Background(), &linkSession{peerID: "gw-1", mux: near, started: time.Now()})

	busy, err := far.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(busy, linkProtocol+" "+LinkStreamCall+"\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := readLinkLine(busy); err != nil || line != "OK" {
		t.Fatalf("the slot's stream = %q, %v", line, err)
	}
	// These never send a header: each holds a refusal for linkHeaderTimeout.
	for range linkMaxRefusing {
		if _, err := far.OpenStream(); err != nil {
			t.Fatal(err)
		}
	}
	extra, err := far.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	_ = extra.SetReadDeadline(time.Now().Add(linkHeaderTimeout / 2))
	if _, err := extra.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("a refusal past the bound = %v, want EOF at once (closed, no reason)", err)
	}
}

// TestLinkAnyReportMakesTheCellHeard pins a known gap (BYOC M1 review,
// core P3 10; closed by Phase 3's per-node brake): the witness keeps one
// clock for the whole cell, so a report that names no worker still makes
// the cell heard, and the D8 pause ends for every worker.
func TestLinkAnyReportMakesTheCellHeard(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	w := newLinkWitness()
	w.now = func() time.Time { return now }
	if w.heard() {
		t.Fatal("heard before any report")
	}
	if changed := w.record("gw-1", LinkReport{}); len(changed) != 0 {
		t.Fatalf("an empty report changed %v", changed)
	}
	if !w.heard() {
		t.Fatal("an empty report did not make the cell heard (the gap moved: update heard's comment)")
	}
	if w.reportedWithin("w-1", time.Minute) {
		t.Fatal("an empty report vouched for a worker")
	}
	now = now.Add(linkReportAlive + time.Second)
	if w.heard() {
		t.Fatal("still heard after linkReportAlive with no report")
	}
	// A cell that was heard once stays so for everHeard: the active
	// version step waits only for the first report after a start.
	if !w.everHeard() || newLinkWitness().everHeard() {
		t.Fatal("everHeard")
	}
}

// TestLinkCoverLoopMovesOnAfterAFailedDial: a cover loop whose endpoint
// is down tries the next one, not the same one forever (BYOC M1 review,
// core P3 3).
func TestLinkCoverLoopMovesOnAfterAFailedDial(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"gw-1": JoinRoleIngress})
	dialed := make(chan string, 8)
	c, err := NewLinkClient(LinkClientConfig{TLS: tlsByID["gw-1"], Endpoints: []string{"127.0.0.1:1"},
		// As a real dialer does, the fake returns when ctx ends. With the
		// sleep below the loop dials without a pause, so it fills dialed
		// once the test stops reading; a plain send then blocks for good,
		// and cancel cannot reach it (go-race, run 52908589482).
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			select {
			case dialed <- addr:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return nil, errors.New("connection refused")
		}})
	if err != nil {
		t.Fatal(err)
	}
	c.cfg.sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	c.mu.Lock()
	c.eps = []string{"down.example:443", "up.example:443"}
	c.coverWant, c.coverRunning = 1, map[int]bool{0: true}
	c.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.run(ctx, "", 0); close(done) }()
	var got []string
	for len(got) < 4 {
		select {
		case ep := <-dialed:
			got = append(got, ep)
		case <-time.After(5 * time.Second):
			t.Fatalf("the cover loop stopped dialing after %v", got)
		}
	}
	// The interleaving that hung CI, every run: the loop fills dialed and
	// waits in the fake dial before the test cancels.
	for deadline := time.Now().Add(5 * time.Second); len(dialed) < cap(dialed); {
		if time.Now().After(deadline) {
			t.Fatalf("the cover loop stopped dialing: %d of %d buffered", len(dialed), cap(dialed))
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the cover loop did not end after cancel: it is blocked in a dial that ignores ctx")
	}
	_ = c.Close()
	want := []string{"down.example:443", "up.example:443", "down.example:443", "up.example:443"}
	if !slices.Equal(got, want) {
		t.Fatalf("cover loop dialed %v, want %v", got, want)
	}
}

// TestLinkStreamOKFailureFreesTheRelay: when the "OK" line cannot be
// written (the opener went away while the gateway dialed the node), the
// conn the relay handler dialed is closed, not leaked (BYOC M1 review,
// core P3 2).
func TestLinkStreamOKFailureFreesTheRelay(t *testing.T) {
	node, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	policy, err := newLinkRelayPolicy("gw-1", node.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	relay := policy.handler()
	opener, stream := net.Pipe()
	dialed := make(chan struct{})
	d := &linkStreamServer{handlers: map[string]LinkStreamHandler{
		LinkStreamRelay: func(ctx context.Context, peer, arg string) (func(net.Conn), error) {
			serve, err := relay(ctx, peer, arg)
			close(dialed)
			// The opener gives up before the answer.
			_ = opener.Close()
			return serve, err
		},
	}}
	done := make(chan struct{})
	go func() { d.handle(context.Background(), "orch-1", stream); close(done) }()
	if _, err := io.WriteString(opener, linkProtocol+" "+LinkStreamRelay+" gw-1\n"); err != nil {
		t.Fatal(err)
	}
	up, err := node.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	<-dialed
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handle did not return after the OK write failed")
	}
	_ = up.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := up.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("the node's side of the relay = %v, want EOF (closed by the gateway)", err)
	}
}
