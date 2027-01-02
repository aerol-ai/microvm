package cluster

import (
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// The 4h review's role findings: with pins, each check that binds a peer
// to a role reads the role the pins vouched for, the certificate's.

// F1: ServerClientForPeer clones a tracked transport; the clone must dial
// with its own config, the one with the server-role check.
func TestServerClientForPeerUnderPins(t *testing.T) {
	w := newPinWorld(t)
	pins := w.pinsPath(t, cas(w.aerol), cas(w.data))
	for _, pinned := range []bool{false, true} {
		node := func(ca *pinCA, id, role string) *ClusterTLS {
			if pinned {
				return w.node(t, ca, id, role, pins)
			}
			return w.load(t, ca, id, role)
		}
		gw := node(w.data, "gw-1", JoinRoleIngress)
		wkr := node(w.data, "wkr-1", JoinRoleWorker)
		orch := node(w.aerol, "orch-1", JoinRoleServer)
		base := peerClient(gw)
		if err := call(ServerClientForPeer(base, "wkr-1"), startPinsTestInternal(t, wkr)); !errors.Is(err, ErrPeerCertNotServer) {
			t.Fatalf("pinned=%v: a server call to a worker = %v, want ErrPeerCertNotServer", pinned, err)
		}
		if err := call(ServerClientForPeer(base, "orch-1"), startPinsTestInternal(t, orch)); err != nil {
			t.Fatalf("pinned=%v: a server call to a server = %v", pinned, err)
		}
		client := ServerClientForPeer(base, "orch-1")
		// Tracked with pins, and by a node that reads ca.crt again (#2797).
		if tracked := client.Transport.(*http.Transport).DialTLSContext != nil; tracked != (pinned || gw.reloads()) {
			t.Fatalf("pinned=%v: the server client's transport is tracked = %v", pinned, tracked)
		}
	}
}

// F2: with pins, a gateway dials a member its gossip names a worker (or a
// gateway) only with a client that requires that role in the certificate,
// so a certificate the orchestrator's CA signed, role server, naming the
// worker is refused: on PeerDialMember and on the forward of a user's call.
func TestDataPlaneDialRequiresTheGossipedRole(t *testing.T) {
	w := newPinWorld(t)
	pins := w.pinsPath(t, cas(w.aerol), cas(w.data))
	gw := w.node(t, w.data, "gw-1", JoinRoleIngress, pins)
	// What the orchestrator's CA can sign: role server, any node ID.
	forged := startPinsTestInternal(t, w.load(t, w.aerol, "wkr-9", JoinRoleServer))
	real := startPinsTestInternal(t, w.load(t, w.data, "wkr-9", JoinRoleWorker))
	realGW := startPinsTestInternal(t, w.load(t, w.data, "gw-2", JoinRoleIngress))
	orch := startPinsTestInternal(t, w.load(t, w.aerol, "orch-1", JoinRoleServer))

	agent := func(dataPlane *dataPlanePeers, wkrURL string) *Agent {
		index := newGossipMemberIndex()
		index.upsert(Member{NodeID: "wkr-9", InternalURL: wkrURL, Alive: true, Role: config.NodeRoleWorker})
		index.upsert(Member{NodeID: "gw-2", InternalURL: realGW, Alive: true, Role: config.NodeRoleIngress})
		index.upsert(Member{NodeID: "orch-1", InternalURL: orch, Alive: true, Role: config.NodeRoleServer})
		return &Agent{
			nodeID: "gw-1", gossip: &gossipNode{memberIndex: index}, internalClient: peerClient(gw),
			mtlsProxies: newProxyCache(nil), dataPlane: dataPlane,
			logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		}
	}
	dial := func(a *Agent, id, url string) error {
		client, base, err := a.PeerDialMember(Member{NodeID: id, InternalURL: url})
		if err != nil {
			return err
		}
		return call(client, base)
	}
	// forwarded reports whether a user's call reached the node: the peer
	// answered, whatever its answer, not the forward's own failure.
	forwarded := func(a *Agent, id, url string) bool {
		rec := httptest.NewRecorder()
		a.ForwardHTTP(Endpoint{NodeID: id, InternalURL: url}, rec, httptest.NewRequest(http.MethodGet, "/v1/sandboxes/sb-1", nil))
		return !strings.Contains(rec.Body.String(), "the forward to another cluster node")
	}

	pinned := agent(newDataPlanePeers(nil, nil), forged)
	if err := dial(pinned, "wkr-9", forged); !errors.Is(err, ErrPeerCertNotGossipedRole) {
		t.Fatalf("a dial to worker wkr-9 at an orchestrator-CA server certificate = %v, want ErrPeerCertNotGossipedRole", err)
	}
	if forwarded(pinned, "wkr-9", forged) {
		t.Fatal("a user's call to worker wkr-9 went to an orchestrator-CA server certificate")
	}
	// The real worker, a real gateway and a server (no role bound) pass.
	pinned = agent(newDataPlanePeers(nil, nil), real)
	for id, url := range map[string]string{"wkr-9": real, "gw-2": realGW, "orch-1": orch} {
		if err := dial(pinned, id, url); err != nil {
			t.Fatalf("a dial to %s = %v", id, err)
		}
		if !forwarded(pinned, id, url) {
			t.Fatalf("a forward to %s did not reach it", id)
		}
	}
	// The role is the one the gossip names: a worker certificate naming
	// gateway gw-2 does not stand for it.
	wrongRole := startPinsTestInternal(t, w.load(t, w.data, "gw-2", JoinRoleWorker))
	if err := dial(pinned, "gw-2", wrongRole); !errors.Is(err, ErrPeerCertNotGossipedRole) {
		t.Fatalf("a dial to gateway gw-2 at a worker certificate = %v", err)
	}
	// A role-bound client that cannot be built fails closed.
	plain := agent(newDataPlanePeers(nil, nil), real)
	plain.internalClient = &http.Client{}
	if _, _, err := plain.PeerDialMember(Member{NodeID: "wkr-9", InternalURL: real}); !errors.Is(err, ErrPeerInternalURLRequired) {
		t.Fatalf("a dial with no TLS client = %v", err)
	}
	// Without pins no role is bound: the dial is as before 4h.
	if p := agent(nil, forged).boundPeers("wkr-9"); p != nil {
		t.Fatal("a node without pins bound a dial to a role")
	}
	// Leaving gossip drops the role-bound clients and proxies.
	d := newDataPlanePeers(nil, nil)
	a := agent(d, real)
	if err := dial(a, "wkr-9", real); err != nil {
		t.Fatal(err)
	}
	a.invalidatePeerClient("wkr-9")
	if _, ok := d.worker.clients.m.Load("wkr-9"); ok {
		t.Fatal("a left worker's role-bound client is still cached")
	}
}

// F2b: with pins, a server reads a peer's role from what it decided (Raft,
// the admitted record) only when the certificate says the same: a data
// plane CA's worker certificate naming a Raft server is no server.
func TestPeerRoleUnderPinsNeedsTheCertificateRole(t *testing.T) {
	w := newPinWorld(t)
	pins := w.pinsPath(t, cas(w.aerol), cas(w.data))
	follower, leaderID := newEgressInmemFollower(t)
	c := &Cluster{nodeID: "eg-raft-follower", fsm: newPlacementFSM(), raft: &raftNode{raft: follower}}
	forged := w.data.leaf(t, leaderID, JoinRoleWorker)
	server := w.aerol.leaf(t, leaderID, JoinRoleServer)

	// Without pins, as before: Raft membership names the server.
	if role := PeerRole(c, leaderID, forged.Leaf); role != JoinRoleServer {
		t.Fatalf("no pins: role = %q", role)
	}
	c.tls = w.node(t, w.aerol, "eg-raft-follower", JoinRoleServer, pins)
	if err := c.tls.checkPeerChains(w.chains(t, forged)); err != nil {
		t.Fatalf("the pins refuse a data-plane worker: %v", err)
	}
	if role := PeerRole(c, leaderID, forged.Leaf); role != "" {
		t.Fatalf("pins: a worker certificate naming Raft server %s reads as %q", leaderID, role)
	}
	if PeerIsServer(c, leaderID, forged.Leaf) {
		t.Fatal("pins: PeerIsServer took a worker certificate")
	}
	if role := PeerRole(c, leaderID, server.Leaf); role != JoinRoleServer {
		t.Fatalf("pins: the real server reads as %q", role)
	}
	// An agent holds no record: the certificate's role, as before.
	if role := PeerRole(&Agent{}, "wkr-1", forged.Leaf); role != JoinRoleWorker {
		t.Fatalf("an agent's answer = %q", role)
	}
}

// The server-only routes (token writes, join writes, the CA key) read the
// role by node ID: with pins, the per-request key check takes a Raft
// server's ID only on a server's certificate.
func TestCheckPeerKeyUnderPinsTakesAServerIDOnlyOnAServerCertificate(t *testing.T) {
	w := newPinWorld(t)
	pins := w.pinsPath(t, cas(w.aerol), cas(w.data))
	follower, leaderID := newEgressInmemFollower(t)
	c := &Cluster{nodeID: "eg-raft-follower", fsm: newPlacementFSM(), raft: &raftNode{raft: follower}}
	forged := w.data.leaf(t, leaderID, JoinRoleWorker)
	server := w.aerol.leaf(t, leaderID, JoinRoleServer)
	worker := w.data.leaf(t, "wkr-1", JoinRoleWorker)

	// Without pins, as before: one CA signs every role.
	if err := c.CheckPeerKey(leaderID, forged.Leaf); err != nil {
		t.Fatalf("no pins: %v", err)
	}
	c.tls = w.node(t, w.aerol, "eg-raft-follower", JoinRoleServer, pins)
	if !c.IsTokenWritePeer(leaderID) {
		t.Fatal("the leader is no token-write peer: the test proves nothing")
	}
	for name, check := range map[string]func(string, *tls.Certificate) error{
		"the internal listener": func(id string, pair *tls.Certificate) error { return c.CheckPeerKey(id, pair.Leaf) },
		"the public API":        func(id string, pair *tls.Certificate) error { return RefusePeerKey(c, id, pair.Leaf) },
	} {
		if err := check(leaderID, &forged); !errors.Is(err, ErrPeerCertNotServer) {
			t.Errorf("%s: a worker certificate naming Raft server %s = %v, want ErrPeerCertNotServer", name, leaderID, err)
		}
		if err := check(leaderID, &server); err != nil {
			t.Errorf("%s: the real server: %v", name, err)
		}
		if err := check("wkr-1", &worker); err != nil {
			t.Errorf("%s: a worker under its own ID: %v", name, err)
		}
	}
	// Before Raft runs there is no server list to read: nothing to refuse.
	if err := (&Cluster{fsm: newPlacementFSM(), tls: c.tls}).CheckPeerKey(leaderID, forged.Leaf); err != nil {
		t.Fatalf("no Raft: %v", err)
	}
}

// J1: the joining side of a join by certificate takes only a server's
// certificate on the join port, from a CA the pins put on the
// orchestrator list when it has pins.
func TestJoinServerCheck(t *testing.T) {
	w := newPinWorld(t)
	pinsFor := func(orch *pinCA) *config.CAPinsFile {
		return &config.CAPinsFile{Orchestrator: []string{orch.pin()}, DataPlane: []string{w.data.pin()}}
	}
	state := func(pair tls.Certificate) tls.ConnectionState {
		return tls.ConnectionState{VerifiedChains: w.chains(t, pair)}
	}
	server := w.aerol.leaf(t, "orch-1", JoinRoleServer)
	for name, tc := range map[string]struct {
		pins *config.CAPinsFile
		cs   tls.ConnectionState
		want error
		text string
	}{
		"a server, no pins":                {nil, state(server), nil, ""},
		"a server, pinned":                 {pinsFor(w.aerol), state(server), nil, ""},
		"a worker answers":                 {nil, state(w.data.leaf(t, "wkr-1", JoinRoleWorker)), ErrPeerCertNotServer, `"worker"`},
		"a gateway answers, pinned":        {pinsFor(w.aerol), state(w.data.leaf(t, "gw-1", JoinRoleIngress)), ErrPeerCertNotServer, `"ingress"`},
		"a server from an unpinned CA":     {pinsFor(w.own), state(server), ErrCAPinRefused, "orchestrator list"},
		"no verified chain":                {nil, tls.ConnectionState{}, nil, "no verified certificate"},
		"a server naming no single role":   {nil, state(w.aerol.leaf(t, "orch-2", JoinRoleServer, JoinRoleWorker)), ErrPeerCertNotServer, `""`},
		"the data-plane CA signs a server": {pinsFor(w.aerol), state(w.data.leaf(t, "orch-3", JoinRoleServer)), ErrCAPinRefused, "orchestrator list"},
	} {
		t.Run(name, func(t *testing.T) {
			err := JoinServerCheck(tc.pins)(tc.cs)
			switch {
			case tc.text == "" && err != nil:
				t.Fatalf("err = %v", err)
			case tc.text != "" && (err == nil || !strings.Contains(err.Error(), tc.text)):
				t.Fatalf("err = %v, want %q", err, tc.text)
			case tc.want != nil && !errors.Is(err, tc.want):
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}
