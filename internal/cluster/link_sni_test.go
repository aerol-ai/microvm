package cluster

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/egresspolicy"
)

// sniRouter is a TLS passthrough router, as a regional link endpoint runs
// one: it reads the ClientHello's SNI and splices the connection to that
// name's backend, never ending TLS. It keeps each name it saw.
type sniRouter struct {
	addr   string
	routes map[string]string
	mu     sync.Mutex
	seen   []string
}

func startSNIRouter(t *testing.T, routes map[string]string) *sniRouter {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	r := &sniRouter{addr: ln.Addr().String(), routes: routes}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go r.serve(c)
		}
	}()
	return r
}

func (r *sniRouter) serve(c net.Conn) {
	defer c.Close()
	hello, br, err := egresspolicy.PeekClientHelloConn(c, 5*time.Second)
	if err != nil {
		return
	}
	r.mu.Lock()
	r.seen = append(r.seen, hello.ServerName)
	r.mu.Unlock()
	backend, ok := r.routes[hello.ServerName]
	if !ok {
		return
	}
	up, err := net.Dial("tcp", backend)
	if err != nil {
		return
	}
	defer up.Close()
	go func() {
		_, _ = io.Copy(up, br)
		_ = up.Close()
	}()
	_, _ = io.Copy(c, up)
}

func (r *sniRouter) saw() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.seen)
}

// TestLinkThroughAnSNIRouter: two cells' orchestrators behind one router
// that picks the cell by SNI. Each cell's gateway dials its cell's name
// and links to its own orchestrator. A gateway that dials the other
// cell's name reaches that cell and refuses it: its node chains to another
// CA. A dial by IP sends the cluster name, as a gateway of an older build
// does for any endpoint, so the router can send it only to a default cell.
func TestLinkThroughAnSNIRouter(t *testing.T) {
	a, b := newPinWorld(t), newPinWorld(t)
	handlers := map[string]LinkStreamHandler{LinkStreamCall: echoHandler}
	srvA, addrA := startLinkServer(t, a.load(t, a.aerol, "orch-a", JoinRoleServer), LinkServerConfig{Handlers: handlers})
	srvB, addrB := startLinkServer(t, b.load(t, b.aerol, "orch-b", JoinRoleServer), LinkServerConfig{Handlers: handlers})
	router := startSNIRouter(t, map[string]string{
		"cell-a.link.example": addrA,
		"cell-b.link.example": addrB,
		clusterServerName:     addrA,
	})
	toRouter := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, router.addr)
	}
	gwA := a.load(t, a.data, "gw-a", JoinRoleIngress)
	gwB := b.load(t, b.data, "gw-b", JoinRoleIngress)

	for _, tc := range []struct {
		name     string
		gw       *ClusterTLS
		gwID     string
		endpoint string
		srv      *LinkServer
		wantSNI  string
		wantPeer string // "" for a dial the gateway refuses
	}{
		{"cell A by its name", gwA, "gw-a", "cell-a.link.example:443", srvA, "cell-a.link.example", "orch-a"},
		{"cell B by its name", gwB, "gw-b", "cell-b.link.example:443", srvB, "cell-b.link.example", "orch-b"},
		{"cell A's gateway by cell B's name", gwA, "gw-a", "cell-b.link.example:443", srvB, "cell-b.link.example", ""},
		{"by IP: the cluster name", gwB, "gw-b", "192.0.2.10:443", srvA, clusterServerName, ""},
		{"by IP to the default cell", gwA, "gw-a", "192.0.2.10:443", srvA, clusterServerName, "orch-a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli, err := NewLinkClient(LinkClientConfig{TLS: tc.gw, Endpoints: []string{tc.endpoint}, Dial: toRouter})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cli.Close() })
			before := len(router.saw())
			sess, err := cli.dial(context.Background(), tc.endpoint, linkTarget{})
			if got := router.saw()[before:]; !slices.Equal(got, []string{tc.wantSNI}) {
				t.Errorf("the router saw SNI %q, want [%q]", got, tc.wantSNI)
			}
			if tc.wantPeer == "" {
				var unknown x509.UnknownAuthorityError
				if err == nil || !errors.As(err, &unknown) {
					t.Fatalf("dial = %v, want a refusal of the other cell's CA", err)
				}
				if tc.srv.IsLinked(tc.gwID) {
					t.Fatalf("%s linked to the other cell", tc.gwID)
				}
				return
			}
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			if sess.peerID != tc.wantPeer {
				t.Fatalf("linked to %q, want %q", sess.peerID, tc.wantPeer)
			}
			linkWait(t, tc.gwID+" linked", func() bool { return tc.srv.IsLinked(tc.gwID) })
		})
	}
}

// TestLinkByNameKeepsTheRolePins: a gateway with role pins, dialing its
// orchestrator by name, still takes only a server whose CA the
// orchestrator list names, and only a server at all. Through a link dial
// the peer is always an orchestrator node, so the orchestrator list is the
// pin that applies; the data-plane list is the accepting node's, which
// this dial does not change.
func TestLinkByNameKeepsTheRolePins(t *testing.T) {
	w := newPinWorld(t)
	gw := w.node(t, w.data, "gw-1", JoinRoleIngress, w.pinsPath(t, cas(w.aerol), cas(w.data)))
	handlers := map[string]LinkStreamHandler{LinkStreamCall: echoHandler}
	const endpoint = "cell-a.link.example:443"
	for _, tc := range []struct {
		name    string
		node    *ClusterTLS
		id      string
		wantErr func(error) bool // nil: the gateway links
	}{
		{name: "a server from a CA on the orchestrator list", node: w.load(t, w.aerol, "orch-a", JoinRoleServer), id: "orch-a"},
		{name: "a server from a CA not on the list", node: w.load(t, w.own, "orch-own", JoinRoleServer), id: "orch-own",
			wantErr: func(err error) bool { return errors.Is(err, ErrCAPinRefused) }},
		{name: "a server the data-plane CA signed", node: w.load(t, w.data, "orch-d", JoinRoleServer), id: "orch-d",
			wantErr: func(err error) bool { return errors.Is(err, ErrCAPinRefused) }},
		{name: "a gateway answers", node: w.load(t, w.data, "gw-2", JoinRoleIngress), id: "gw-2",
			wantErr: func(err error) bool { return err != nil && strings.Contains(err.Error(), `want "server"`) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, addr := startLinkServer(t, tc.node, LinkServerConfig{Handlers: handlers})
			toSrv := func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			}
			cli, err := NewLinkClient(LinkClientConfig{TLS: gw, Endpoints: []string{endpoint}, Dial: toSrv})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cli.Close() })
			sess, err := cli.dial(context.Background(), endpoint, linkTarget{})
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("dial: %v", err)
				}
				if sess.peerID != tc.id {
					t.Fatalf("linked to %q, want %q", sess.peerID, tc.id)
				}
				return
			}
			if !tc.wantErr(err) {
				t.Fatalf("dial = %v, want a refusal", err)
			}
			if len(cli.Linked()) != 0 {
				t.Fatal("the gateway holds a link to a refused node")
			}
			// The node may hold the session for a moment. The gateway checks
			// the role after the TLS handshake, so a gateway node that
			// answers ("a gateway answers") can finish its side of the
			// handshake and put the session in its registry before dial
			// returns. IsLinked turns false once the node's yamux session
			// reads the gateway's close, which a race build can delay past
			// dial's return. What must hold is that it lets go.
			linkWait(t, "the refused node to drop the gateway's link", func() bool { return !srv.IsLinked("gw-1") })
		})
	}
}
