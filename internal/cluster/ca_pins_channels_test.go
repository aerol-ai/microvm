package cluster

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/hashicorp/raft"
)

// startPinsTestInternal is a node's internal listener (7002).
func startPinsTestInternal(t *testing.T, ct *ClusterTLS) string {
	t.Helper()
	srv, err := startInternalServer("127.0.0.1:0", ct, func(context.Context, []byte) error { return nil }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return "https://" + srv.Addr()
}

// peerClient is a node's base internal client, as New builds it.
func peerClient(ct *ClusterTLS) *http.Client {
	tr := newInternalTransport(ct.clientConfig())
	ct.trackTransport(tr)
	return &http.Client{Timeout: 5 * time.Second, Transport: tr}
}

// call makes one request; any HTTP answer means the TLS handshake passed.
func call(client *http.Client, url string) error {
	resp, err := client.Get(url + "/")
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

// startPinsTestRaft is a node's Raft stream layer, echoing what it reads:
// tracked for the pins and with the Raft peer rule, as setupRaft builds it.
func startPinsTestRaft(t *testing.T, ct *ClusterTLS) *tlsStreamLayer {
	t.Helper()
	layer, err := newRaftStreamLayer(ct, "127.0.0.1:0", nil, ct.serverConfig(), ct.clientConfig(), newRaftPeerPolicy(false, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = layer.Close() })
	go func() {
		for {
			c, err := layer.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return layer
}

// TestCAPinsEveryChannel: a node with pins refuses a peer whose role its
// CA may not sign on every cluster channel, both as the listener and as
// the dialer: the internal listener, Raft, the link listener and its dial,
// and the peer clients that forward creates. The pinned cell's nodes still
// reach one another on each.
func TestCAPinsEveryChannel(t *testing.T) {
	w := newPinWorld(t)
	pins := w.pinsPath(t, cas(w.aerol), cas(w.data))
	orch := w.node(t, w.aerol, "orch-1", JoinRoleServer, pins)
	orch2 := w.node(t, w.aerol, "orch-2", JoinRoleServer, pins)
	gw := w.node(t, w.data, "gw-1", JoinRoleIngress, pins)
	wkr := w.node(t, w.data, "wkr-1", JoinRoleWorker, pins)
	// What Aerol's sub-CA could sign, and a data-plane node claiming to be
	// an orchestrator. None of them would run the cell's pins.
	aerolWkr := w.load(t, w.aerol, "aerol-wkr", JoinRoleWorker)
	aerolGw := w.load(t, w.aerol, "aerol-gw", JoinRoleIngress)
	dpSrv := w.load(t, w.data, "dp-srv", JoinRoleServer)

	t.Run("internal listener", func(t *testing.T) {
		wkrURL, orchURL := startPinsTestInternal(t, wkr), startPinsTestInternal(t, orch)
		for _, tc := range []struct {
			name   string
			caller *ClusterTLS
			url    string
			ok     bool
		}{
			{"gateway to worker", gw, wkrURL, true},
			{"orchestrator to worker", orch, wkrURL, true},
			{"gateway to orchestrator", gw, orchURL, true},
			{"Aerol-signed gateway to worker", aerolGw, wkrURL, false},
			{"Aerol-signed worker to orchestrator", aerolWkr, orchURL, false},
			{"data-plane server to orchestrator", dpSrv, orchURL, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := call(&http.Client{Timeout: 5 * time.Second, Transport: newInternalTransport(tc.caller.clientConfig())}, tc.url)
				if (err == nil) != tc.ok {
					t.Fatalf("call = %v, want ok=%v", err, tc.ok)
				}
			})
		}
	})

	t.Run("peer client", func(t *testing.T) {
		// A gateway forwards a create through ClientForPeer: it never
		// reaches a worker Aerol's sub-CA signed, nor an orchestrator the
		// data plane's CA signed.
		base := peerClient(gw)
		for _, tc := range []struct {
			name, id string
			ct       *ClusterTLS
			refused  bool
		}{
			{"worker", "wkr-1", wkr, false},
			{"Aerol-signed worker", "aerol-wkr", aerolWkr, true},
			{"data-plane server", "dp-srv", dpSrv, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := call(ClientForPeer(base, tc.id), startPinsTestInternal(t, tc.ct))
				if tc.refused != errors.Is(err, ErrCAPinRefused) || (!tc.refused && err != nil) {
					t.Fatalf("forward = %v, want refused=%v", err, tc.refused)
				}
				if !tc.refused && gw.conns.len() == 0 {
					t.Fatal("the pooled connection is not tracked")
				}
			})
		}
	})

	t.Run("raft", func(t *testing.T) {
		layer := startPinsTestRaft(t, orch)
		addr := raft.ServerAddress(layer.listener.Addr().String())
		// Another orchestrator node: a working stream.
		c, err := startPinsTestRaft(t, orch2).Dial(addr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := roundTrip(t, c, "append", 6); err != nil || got != "append" {
			t.Fatalf("orchestrator stream = %q, %v", got, err)
		}
		_ = c.Close()
		// A data-plane certificate claiming the server role is refused by
		// the listener...
		c, err = startPinsTestRaft(t, dpSrv).Dial(addr, 5*time.Second)
		if err == nil {
			_, err = roundTrip(t, c, "append", 6)
			_ = c.Close()
		}
		if err == nil {
			t.Fatal("a data-plane server got a Raft stream")
		}
		// ...and by the dialer.
		if _, err := layer.Dial(raft.ServerAddress(startPinsTestRaft(t, dpSrv).listener.Addr().String()), 5*time.Second); !errors.Is(err, ErrCAPinRefused) {
			t.Fatalf("dial to a data-plane server = %v", err)
		}
		// A gateway the pins allow is still no Raft peer: the Raft rule
		// refuses it after the pins check, on both ends (raft_peer.go).
		c, err = startPinsTestRaft(t, gw).Dial(addr, 5*time.Second)
		if err == nil {
			_, err = roundTrip(t, c, "append", 6)
			_ = c.Close()
		}
		if err == nil {
			t.Fatal("a gateway got a Raft stream")
		}
		if _, err := layer.Dial(raft.ServerAddress(startPinsTestRaft(t, gw).listener.Addr().String()), 5*time.Second); !errors.Is(err, ErrRaftPeerNotServer) {
			t.Fatalf("dial to a gateway = %v", err)
		}
	})

	t.Run("link listener", func(t *testing.T) {
		srv, addr := startLinkServer(t, orch, LinkServerConfig{Handlers: map[string]LinkStreamHandler{LinkStreamCall: echoHandler}})
		before := expvarMapInt(caPinRefusals, JoinRoleIngress)
		startLinkClient(t, aerolGw, LinkClientConfig{Endpoints: []string{addr}})
		startLinkClient(t, gw, LinkClientConfig{Endpoints: []string{addr}})
		linkWait(t, "the gateway linked", func() bool { return srv.IsLinked("gw-1") })
		linkWait(t, "the Aerol-signed gateway refused", func() bool { return expvarMapInt(caPinRefusals, JoinRoleIngress) > before })
		if srv.IsLinked("aerol-gw") {
			t.Fatal("an Aerol-signed gateway holds a link")
		}
	})

	t.Run("link dial", func(t *testing.T) {
		_, addr := startLinkServer(t, dpSrv, LinkServerConfig{Handlers: map[string]LinkStreamHandler{LinkStreamCall: echoHandler}})
		c, err := NewLinkClient(LinkClientConfig{TLS: gw, Endpoints: []string{addr}})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		misses := linkAimMisses.Value()
		if _, err := c.dial(context.Background(), addr, linkTarget{}); !errors.Is(err, ErrCAPinRefused) {
			t.Fatalf("dial to a data-plane server = %v", err)
		}
		// Aimed: a pin refusal is no aim miss.
		if _, err := c.dial(context.Background(), addr, linkTarget{id: "dp-srv"}); !errors.Is(err, ErrCAPinRefused) || errors.Is(err, errLinkAimMissed) {
			t.Fatalf("aimed dial to a data-plane server = %v", err)
		}
		if linkAimMisses.Value() != misses {
			t.Fatal("a pin refusal counted as an aim miss")
		}
	})
}

// TestCAPinsSwapClosesLiveConnections (Addition A): the pins are checked
// at the handshake, so a pins change must also close what is already
// open. After the take-home swap, a gateway's established link to Aerol's
// orchestrator, its pooled peer connection to it, and a customer
// orchestrator's Raft stream from it are all closed within the poll
// bound, and a new handshake is refused; the customer's own links stay.
func TestCAPinsSwapClosesLiveConnections(t *testing.T) {
	old := caPinsEvery
	caPinsEvery = 25 * time.Millisecond
	t.Cleanup(func() { caPinsEvery = old })
	const bound = 2 * time.Second

	w := newPinWorld(t)
	// Midway through the take-home: both orchestrator sub-CAs pinned.
	gwPins := w.pinsPath(t, cas(w.aerol, w.own), cas(w.data))
	ownPins := w.pinsPath(t, cas(w.aerol, w.own), cas(w.data))
	gw := w.node(t, w.data, "gw-1", JoinRoleIngress, gwPins)
	orchOwn := w.node(t, w.own, "orch-own", JoinRoleServer, ownPins)
	orchA := w.load(t, w.aerol, "orch-a", JoinRoleServer)
	for _, ct := range []*ClusterTLS{gw, orchOwn} {
		stop := ct.startPinsWatch()
		t.Cleanup(stop)
	}

	// The links, one from the gateway to each orchestrator.
	srvA, addrA := startLinkServer(t, orchA, LinkServerConfig{Handlers: map[string]LinkStreamHandler{LinkStreamCall: echoHandler}})
	srvOwn, addrOwn := startLinkServer(t, orchOwn, LinkServerConfig{Handlers: map[string]LinkStreamHandler{LinkStreamCall: echoHandler}})
	cliA := startLinkClient(t, gw, LinkClientConfig{Endpoints: []string{addrA}})
	cliOwn := startLinkClient(t, gw, LinkClientConfig{Endpoints: []string{addrOwn}})
	linkWait(t, "both links", func() bool { return srvA.IsLinked("gw-1") && srvOwn.IsLinked("gw-1") })
	ownSession := linkLanesOf(srvOwn.reg, "gw-1")[0]

	// A pooled peer connection from the gateway to Aerol's orchestrator.
	peerA := ClientForPeer(peerClient(gw), "orch-a")
	urlA := startPinsTestInternal(t, orchA)
	if err := call(peerA, urlA); err != nil {
		t.Fatal(err)
	}

	// A Raft stream from Aerol's orchestrator to the customer's.
	raftOwn := startPinsTestRaft(t, orchOwn)
	stream, err := startPinsTestRaft(t, orchA).Dial(raft.ServerAddress(raftOwn.listener.Addr().String()), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if got, err := roundTrip(t, stream, "append", 6); err != nil || got != "append" {
		t.Fatalf("raft stream = %q, %v", got, err)
	}

	closed := caPinClosed.Value()
	w.writePins(t, gwPins, cas(w.own), cas(w.data))
	w.writePins(t, ownPins, cas(w.own), cas(w.data))
	swapped := time.Now()

	// Closed within the bound: the link, both ends...
	deadline := time.Now().Add(bound)
	for srvA.IsLinked("gw-1") || len(cliA.Linked()) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the link to Aerol's orchestrator is open %v after the swap", time.Since(swapped))
		}
		time.Sleep(5 * time.Millisecond)
	}
	// ...the Raft stream...
	_ = stream.SetReadDeadline(time.Now().Add(bound))
	if _, err := stream.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the Raft stream from Aerol's orchestrator is open: %v", err)
	}
	// ...and the pooled peer connection, with no new handshake taken.
	if n := pinClosedSince(closed, 3, bound); n < 3 {
		t.Fatalf("closed %d connections, want the link, the pooled one and the Raft stream", n)
	}
	if err := call(peerA, urlA); !errors.Is(err, ErrCAPinRefused) {
		t.Fatalf("a call to Aerol's orchestrator after the swap = %v", err)
	}
	// A new link handshake is refused, so the redial loop never relinks.
	if _, err := cliA.dial(context.Background(), addrA, linkTarget{}); !errors.Is(err, ErrCAPinRefused) {
		t.Fatalf("a new link to Aerol's orchestrator = %v", err)
	}
	if srvA.IsLinked("gw-1") || len(cliA.Linked()) != 0 {
		t.Fatal("the gateway relinked to Aerol's orchestrator")
	}
	// The customer's own link is the same session.
	if !srvOwn.IsLinked("gw-1") || linkLanesOf(srvOwn.reg, "gw-1")[0] != ownSession || len(cliOwn.Linked()) != 1 {
		t.Fatal("the customer's own link was cut")
	}
}

// pinClosedSince waits up to bound for caPinClosed to move want past
// closed, and returns how far it moved. A sweep closes each connection in
// its loop and counts them all after it, so a peer can see its connection
// closed a moment before the count moves; reading it once right after the
// close failed now and then on CI.
func pinClosedSince(closed, want int64, bound time.Duration) int64 {
	deadline := time.Now().Add(bound)
	for caPinClosed.Value()-closed < want && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	return caPinClosed.Value() - closed
}

// TestPinnedRecordChainsLanes: the link listener answers a lane with a
// config of its own (GetConfigForClient); a lane's connection is tracked
// with its peer's chains too, so a pins change closes every lane, not
// only lane 0.
func TestPinnedRecordChainsLanes(t *testing.T) {
	w := newPinWorld(t)
	pins := w.pinsPath(t, cas(w.aerol), cas(w.data))
	orch := w.node(t, w.aerol, "orch-1", JoinRoleServer, pins)
	gw := w.node(t, w.data, "gw-1", JoinRoleIngress, w.pinsPath(t, cas(w.aerol), cas(w.data)))
	answer := LinkInfo{NodeID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1", Role: JoinRoleServer}}, Lanes: 3}
	srv, addr := startLinkServer(t, orch, LinkServerConfig{
		Lanes: 3,
		Handlers: map[string]LinkStreamHandler{
			LinkStreamCall: echoHandler,
			LinkStreamSync: linkSyncHandler(func(string, LinkReport) {}, func() LinkInfo { return answer }),
		},
	})
	startLinkClient(t, gw, LinkClientConfig{Endpoints: []string{addr}})
	linkWait(t, "three lanes", func() bool { return linkLaneCount(srv.reg, "gw-1") == 3 })
	// Narrow the data plane to a CA the gateway's is not: every lane goes.
	w.writePins(t, pins, cas(w.aerol), cas(newPinCA(t, "another data plane", w.root)))
	orch.currentPins()
	linkWait(t, "every lane closed", func() bool { return linkLaneCount(srv.reg, "gw-1") == 0 })
}

// TestCAPinsSwapClosesLinkCallStreams: a worker behind a gateway calls
// the orchestrator's internal server through the link (a call stream,
// TLS end to end). That stream is tracked like the link itself: a pins
// change that refuses the worker's CA, but not the gateway's, closes the
// worker's stream and leaves the gateway's link up (4h review T1, R4).
func TestCAPinsSwapClosesLinkCallStreams(t *testing.T) {
	w := newPinWorld(t)
	data2 := newPinCA(t, "second data plane", w.root)
	orchPins := w.pinsPath(t, cas(w.aerol), cas(w.data, data2))
	orch := w.node(t, w.aerol, "orch-1", JoinRoleServer, orchPins)
	gw := w.node(t, w.data, "gw-1", JoinRoleIngress, w.pinsPath(t, cas(w.aerol), cas(w.data, data2)))
	wkr := w.load(t, data2, "w-1", JoinRoleWorker)

	is, err := startInternalServer("127.0.0.1:0", orch, func(context.Context, []byte) error { return nil }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = is.Close() })
	srv, addr := startLinkServer(t, orch, LinkServerConfig{Handlers: map[string]LinkStreamHandler{
		LinkStreamCall: is.linkCallHandler(),
		LinkStreamSync: linkSyncHandler(func(string, LinkReport) {}, func() LinkInfo {
			return LinkInfo{NodeID: "orch-1", LeaderID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1", Role: JoinRoleServer}}}
		}),
	}})
	cli := startLinkClient(t, gw, LinkClientConfig{Endpoints: []string{addr}, Report: func() LinkReport {
		return LinkReport{Members: []LinkMember{{NodeID: "gw-1", Role: JoinRoleIngress}, {NodeID: "w-1", Role: JoinRoleWorker}}}
	}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	entry := NewLinkEntry(ln, cli, nil)
	t.Cleanup(func() { _ = entry.Close() })
	linkWait(t, "linked and synced", func() bool { return srv.IsLinked("gw-1") && cli.Info().LeaderID == "orch-1" })

	// The worker's call stream, kept open after one answer.
	d := newLinkEntryDialer(func() []string { return []string{entry.Addr().String()} })
	raw, err := d.dialServer(context.Background(), "orch-1")
	if err != nil {
		t.Fatal(err)
	}
	conn := tls.Client(raw, wkr.clientConfig())
	defer conn.Close()
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: orch-1\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("the worker's call through the link: %v", err)
	}
	_ = resp.Body.Close()

	closed := caPinClosed.Value()
	w.writePins(t, orchPins, cas(w.aerol), cas(w.data))
	orch.currentPins()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the worker's call stream is open after its CA left the pins: %v", err)
	}
	if pinClosedSince(closed, 1, 2*time.Second) < 1 {
		t.Fatal("no tracked connection was closed")
	}
	if !srv.IsLinked("gw-1") {
		t.Fatal("the gateway's link was cut, but its CA is still pinned")
	}
}

// TestCAPinsSwapClosesALinkDialedByName: a link dialed by a host name
// (EndpointSNI) is tracked with the chains the name check found, so a
// pins change closes it as it closes a link dialed by IP, and a new dial
// by name is refused for a CA the pins no longer list.
func TestCAPinsSwapClosesALinkDialedByName(t *testing.T) {
	old := caPinsEvery
	caPinsEvery = 25 * time.Millisecond
	t.Cleanup(func() { caPinsEvery = old })
	const bound = 2 * time.Second

	w := newPinWorld(t)
	pins := w.pinsPath(t, cas(w.aerol, w.own), cas(w.data))
	gw := w.node(t, w.data, "gw-1", JoinRoleIngress, pins)
	stop := gw.startPinsWatch()
	t.Cleanup(stop)
	srv, addr := startLinkServer(t, w.load(t, w.aerol, "orch-a", JoinRoleServer), LinkServerConfig{Handlers: map[string]LinkStreamHandler{LinkStreamCall: echoHandler}})
	const endpoint = "cell-a.link.example:443"
	toSrv := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	cli := startLinkClient(t, gw, LinkClientConfig{Endpoints: []string{endpoint}, Dial: toSrv})
	linkWait(t, "linked by name", func() bool { return srv.IsLinked("gw-1") && len(cli.Linked()) == 1 })

	closed := caPinClosed.Value()
	w.writePins(t, pins, cas(w.own), cas(w.data))
	swapped := time.Now()
	for srv.IsLinked("gw-1") || len(cli.Linked()) != 0 {
		if time.Since(swapped) > bound {
			t.Fatalf("the link dialed by name is open %v after the swap", time.Since(swapped))
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := pinClosedSince(closed, 1, bound); n < 1 {
		t.Fatal("the swap closed no tracked connection")
	}
	if _, err := cli.dial(context.Background(), endpoint, linkTarget{}); !errors.Is(err, ErrCAPinRefused) {
		t.Fatalf("a new dial by name after the swap = %v", err)
	}
}
