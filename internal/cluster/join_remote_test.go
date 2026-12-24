package cluster

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/version"
)

// countingDial is a dial-back that reaches nothing and counts its calls:
// a remote join must make none.
func countingDial(n *atomic.Int64) dialFunc {
	return func(context.Context, string, string) (net.Conn, error) {
		n.Add(1)
		return nil, errors.New("unreachable")
	}
}

func TestJoinReach(t *testing.T) {
	var dials atomic.Int64
	src := netip.MustParseAddr("127.0.0.1")
	noLink := &Cluster{joinDial: countingDial(&dials)}
	linked := &Cluster{joinDial: countingDial(&dials), link: &orchestratorLink{}}
	for _, tc := range []struct {
		name    string
		c       *Cluster
		role    string
		wantErr error
	}{
		{name: "remote server refused before the link is asked", c: noLink, role: JoinRoleServer, wantErr: ErrJoinRemoteRole},
		{name: "remote worker on a node with no link listener", c: noLink, role: JoinRoleWorker, wantErr: ErrJoinNoLink},
		{name: "remote server on a linked node", c: linked, role: JoinRoleServer, wantErr: ErrJoinRemoteRole},
		{name: "remote worker", c: linked, role: JoinRoleWorker},
		{name: "remote gateway", c: linked, role: JoinRoleIngress},
	} {
		t.Run(tc.name, func(t *testing.T) {
			results, ok, err := tc.c.joinReach(context.Background(), tc.role, true, &JoinPorts{Gossip: 1}, src)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil && (!ok || results == nil || len(results) != 0) {
				t.Fatalf("results = %v ok=%v, want none and ok", results, ok)
			}
		})
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("a remote join dialled %d times", n)
	}
	// A flat worker on a linked node is refused without a dial (Phase 4a
	// review P1-1); a flat server is still dialled back, on every port.
	if _, _, err := linked.joinReach(context.Background(), JoinRoleWorker, false, nil, src); !errors.Is(err, ErrJoinFlatOnControlOnly) || dials.Load() != 0 {
		t.Fatalf("flat worker on a linked node: err=%v dials=%d", err, dials.Load())
	}
	results, ok, err := linked.joinReach(context.Background(), JoinRoleServer, false, nil, src)
	if err != nil || ok || len(results) != 3 || dials.Load() != 3 {
		t.Fatalf("flat server join: results=%v ok=%v err=%v dials=%d", results, ok, err, dials.Load())
	}
	if _, _, err := noLink.joinReach(context.Background(), JoinRoleWorker, false, &JoinPorts{Gossip: 70000}, src); !errors.Is(err, ErrJoinBadRequest) {
		t.Fatalf("a bad port = %v", err)
	}
}

// testGossipKey is base64 of 32 bytes: a valid SB_GOSSIP_SECRET_KEY.
const testGossipKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="

// TestJoinRemoteNode is Phase 1 item 5 on a real orchestrator node: a
// remote join is never dialled back, and its answer carries the link
// endpoints but none of this side's gossip key or gossip addresses. A flat
// join on the same node still gets the dial-back and the gossip settings.
func TestJoinRemoteNode(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	endpoints := []string{"link.cell-1.example:443", "10.1.0.5:7443"}
	leader, cleanup := newJoinTestCluster(t, "orch-seed", true, nil, joinClusterOpts{
		caDir: writeSharedCAStore(t),
		mutate: func(c *config.Config) {
			c.ClusterLinkListenAddr = "127.0.0.1:0"
			c.ClusterLinkEndpoints = endpoints
			c.ClusterGossipSecretKey = testGossipKey
		},
	})
	defer cleanup()
	waitForLeader(t, leader, 10*time.Second)
	writeTestKeyRing(t, leader)
	if !leader.ServesLink() {
		t.Fatal("a node with SB_CLUSTER_LINK_LISTEN does not say it takes links")
	}
	var dials atomic.Int64
	leader.joinDial = countingDial(&dials)
	ctx := context.Background()
	src := netip.MustParseAddr("203.0.113.9")

	worker, err := leader.CreateJoinToken(ctx, JoinTokenCreateRequest{Role: JoinRoleWorker, Reusable: true})
	if err != nil {
		t.Fatal(err)
	}
	pf, err := leader.JoinPreflight(ctx, PreflightRequest{Token: worker.Token, NodeID: "w-remote", Remote: true}, src)
	if err != nil || !pf.OK || len(pf.DialBack) != 0 || pf.Role != JoinRoleWorker {
		t.Fatalf("remote preflight = %+v, %v", pf, err)
	}

	_, csr := newCSR(t, "w-remote")
	req := JoinRequest{Token: worker.Token, NodeID: "w-remote", CSR: csr, Version: version.Version, FSMOpsVersion: fsmOpsVersion, Remote: true}
	out, err := leader.Join(ctx, req, src)
	if err != nil {
		t.Fatalf("remote join: %v", err)
	}
	if out.GossipKey != "" || out.BootstrapPeers == nil || len(out.BootstrapPeers) != 0 || out.CAKey != "" || out.NodeCert == "" || out.PATToken != "" {
		t.Fatalf("remote answer carries this side's gossip settings or lacks a cert: %+v", out)
	}
	if !slices.Equal(out.LinkEndpoints, endpoints) || len(out.DialBack) != 0 {
		t.Fatalf("remote answer: endpoints %v, dial-back %v", out.LinkEndpoints, out.DialBack)
	}
	assertNoKeyRing(t, "remote answer", out)
	if rec, ok := leader.fsm.admittedNode("w-remote"); !ok || rec.Role != JoinRoleWorker {
		t.Fatalf("admitted = %+v %v", rec, ok)
	}
	if again, err := leader.Join(ctx, req, src); err != nil || !again.Replay || again.GossipKey != "" {
		t.Fatalf("remote retry = %+v, %v", again, err)
	} else {
		assertNoKeyRing(t, "remote retry", again)
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("the remote join dialled the node %d times", n)
	}

	// The orchestrator runs on this side only: a remote server join is
	// refused before the token is used.
	server, err := leader.CreateJoinToken(ctx, JoinTokenCreateRequest{Role: JoinRoleServer, TTL: "30m"})
	if err != nil {
		t.Fatal(err)
	}
	_, scsr := newCSR(t, "s-remote")
	if _, err := leader.Join(ctx, JoinRequest{Token: server.Token, NodeID: "s-remote", CSR: scsr, Version: version.Version, Remote: true}, src); !errors.Is(err, ErrJoinRemoteRole) {
		t.Fatalf("remote server join = %v", err)
	}
	if _, err := leader.JoinPreflight(ctx, PreflightRequest{Token: server.Token, Remote: true}, src); !errors.Is(err, ErrJoinRemoteRole) {
		t.Fatalf("remote server preflight = %v", err)
	}
	if tok, _ := leader.fsm.joinToken(server.ID); len(tok.UsedBy) != 0 {
		t.Fatal("a refused remote join used the token")
	}

	// A worker or gateway join without --remote is refused on an
	// orchestrator node, even one that still serves sandbox routes (this
	// one does), before the token is used and before any dial-back: its
	// answer would carry this side's gossip key and key ring (Phase 4a
	// review P1-1).
	once, err := leader.CreateJoinToken(ctx, JoinTokenCreateRequest{Role: JoinRoleWorker, TTL: "30m"})
	if err != nil {
		t.Fatal(err)
	}
	ports := dialBackListeners(t, 3)
	leader.joinDial = nil
	local := netip.MustParseAddr("127.0.0.1")
	_, fcsr := newCSR(t, "w-flat")
	if _, err := leader.Join(ctx, JoinRequest{Token: once.Token, NodeID: "w-flat", CSR: fcsr, Version: version.Version, FSMOpsVersion: fsmOpsVersion,
		Ports: &JoinPorts{Gossip: ports[0], Internal: ports[1]}}, local); !errors.Is(err, ErrJoinFlatOnControlOnly) {
		t.Fatalf("flat worker join on an orchestrator node = %v", err)
	}
	if _, err := leader.JoinPreflight(ctx, PreflightRequest{Token: once.Token, NodeID: "w-flat"}, local); !errors.Is(err, ErrJoinFlatOnControlOnly) {
		t.Fatalf("flat worker preflight on an orchestrator node = %v", err)
	}
	if tok, _ := leader.fsm.joinToken(once.ID); len(tok.UsedBy) != 0 {
		t.Fatal("a refused flat join used the token")
	}
	if _, ok := leader.fsm.admittedNode("w-flat"); ok {
		t.Fatal("a refused flat join was admitted")
	}

	// A server joins as before: it gets this side's gossip key, peers and
	// key ring (the control ring every orchestrator server shares).
	server2, err := leader.CreateJoinToken(ctx, JoinTokenCreateRequest{Role: JoinRoleServer, TTL: "30m"})
	if err != nil {
		t.Fatal(err)
	}
	_, s2csr := newCSR(t, "s-orch-2")
	srv, err := leader.Join(ctx, JoinRequest{Token: server2.Token, NodeID: "s-orch-2", CSR: s2csr, Version: version.Version, FSMOpsVersion: fsmOpsVersion,
		Ports: &JoinPorts{Raft: ports[0], Gossip: ports[1], Internal: ports[2]}}, local)
	if err != nil || srv.GossipKey != testGossipKey || srv.BootstrapPeers == nil || srv.CAKey == "" || len(srv.LinkEndpoints) != 0 {
		t.Fatalf("server join on an orchestrator node = %+v, %v", srv, err)
	}
	if srv.Credentials.Custody != "file" || srv.Credentials.Key == "" || srv.Credentials.KeyRing == "" {
		t.Fatalf("a server lost the control ring: %+v", srv.Credentials)
	}
}

// TestFlatJoinOffAnOrchestratorNode: a cell with no link listener (a
// normal cell) still dials a flat worker back and hands it the one shared
// ring, as before.
func TestFlatJoinOffAnOrchestratorNode(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	leader, cleanup := newJoinTestCluster(t, "flat-seed", true, nil, joinClusterOpts{
		caDir: writeSharedCAStore(t),
		mutate: func(c *config.Config) {
			c.ClusterGossipSecretKey = testGossipKey
		},
	})
	defer cleanup()
	waitForLeader(t, leader, 10*time.Second)
	writeTestKeyRing(t, leader)
	var dials atomic.Int64
	leader.joinDial = countingDial(&dials)
	ctx := context.Background()
	worker, err := leader.CreateJoinToken(ctx, JoinTokenCreateRequest{Role: JoinRoleWorker, Reusable: true})
	if err != nil {
		t.Fatal(err)
	}
	_, fcsr := newCSR(t, "w-flat")
	var dbe *JoinDialBackError
	if _, err := leader.Join(ctx, JoinRequest{Token: worker.Token, NodeID: "w-flat", CSR: fcsr, Version: version.Version}, netip.MustParseAddr("203.0.113.9")); !errors.As(err, &dbe) || dials.Load() == 0 {
		t.Fatalf("flat join = %v after %d dials", err, dials.Load())
	}
	ports := dialBackListeners(t, 2)
	leader.joinDial = nil
	flat, err := leader.Join(ctx, JoinRequest{Token: worker.Token, NodeID: "w-flat", CSR: fcsr, Version: version.Version,
		Ports: &JoinPorts{Gossip: ports[0], Internal: ports[1]}}, netip.MustParseAddr("127.0.0.1"))
	if err != nil || flat.GossipKey != testGossipKey || len(flat.LinkEndpoints) != 0 || len(flat.DialBack) != 2 {
		t.Fatalf("flat join = %+v, %v", flat, err)
	}
	if flat.Credentials.Custody != "file" || flat.Credentials.Key == "" || flat.Credentials.KeyRing == "" {
		t.Fatalf("flat join lost the key ring: %+v", flat.Credentials)
	}
}

// TestAddServerSecrets pins the one place an answer gets this side's
// secrets: on an orchestrator node (a link listener, or a link server) a
// non-server gets none, whatever its join said; a server, or any node of
// a cell with no link, gets all three.
func TestAddServerSecrets(t *testing.T) {
	dir := t.TempDir()
	base := config.Config{ClusterGossipSecretKey: testGossipKey, CredentialEncryptionKeyPath: filepath.Join(dir, "credential_encryption.key")}
	for _, tc := range []struct {
		name   string
		c      *Cluster
		server bool
		want   bool
	}{
		{"orchestrator node, worker", &Cluster{cfg: withLink(base)}, false, false},
		{"link server only, gateway", &Cluster{cfg: base, link: &orchestratorLink{}}, false, false},
		{"orchestrator node, server", &Cluster{cfg: withLink(base)}, true, true},
		{"normal cell, worker", &Cluster{cfg: base}, false, true},
		{"normal cell, server", &Cluster{cfg: base}, true, true},
	} {
		writeTestKeyRing(t, tc.c)
		out := JoinResponse{GossipKey: "planted", BootstrapPeers: []string{"10.0.0.9:7001"}, Credentials: JoinCredentials{Key: "planted"}}
		tc.c.addServerSecrets(&out, tc.server)
		got := out.GossipKey == testGossipKey && out.Credentials.Key != "" && out.Credentials.KeyRing != "" && out.BootstrapPeers != nil
		none := out.GossipKey == "" && out.Credentials == (JoinCredentials{}) && out.BootstrapPeers != nil && len(out.BootstrapPeers) == 0
		if (tc.want && !got) || (!tc.want && !none) {
			t.Errorf("%s: answer = %+v", tc.name, out)
		}
	}
}

func withLink(c config.Config) config.Config {
	c.ClusterLinkListenAddr = "127.0.0.1:7443"
	return c
}

// writeTestKeyRing puts a server key and its ring file where the join
// answer reads them (credentialBundle), so an answer that carried them
// would show it.
func writeTestKeyRing(t *testing.T, c *Cluster) {
	t.Helper()
	if err := os.WriteFile(c.cfg.CredentialEncryptionKeyPath, []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.cfg.KeyRingPath(), []byte(`{"format":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if b := c.credentialBundle(); b.Key == "" || b.KeyRing == "" {
		t.Fatalf("test ring not readable: %+v", b)
	}
}

// assertNoKeyRing fails when a remote node's answer carries any key ring
// (Phase 4a, D6): neither a key, a ring, a wrapped file nor a custody.
func assertNoKeyRing(t *testing.T, what string, out JoinResponse) {
	t.Helper()
	if out.Credentials != (JoinCredentials{}) {
		t.Fatalf("%s carries a key ring: %+v", what, out.Credentials)
	}
}

// TestJoinRemoteByCert: a remote join by certificate (external-CA mode)
// follows the same rule.
func TestJoinRemoteByCert(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	leader, cleanup := newJoinTestCluster(t, "orch-eca", true, nil, joinClusterOpts{
		mutate: func(c *config.Config) {
			c.ClusterExternalCA = true
			c.ClusterLinkListenAddr = "127.0.0.1:0"
			c.ClusterGossipSecretKey = testGossipKey
		},
	})
	defer cleanup()
	waitForLeader(t, leader, 10*time.Second)
	writeTestKeyRing(t, leader)
	var dials atomic.Int64
	leader.joinDial = countingDial(&dials)
	src := netip.MustParseAddr("203.0.113.9")
	leaf, _ := externalCALeaf(t, "gw-remote", JoinRoleIngress)
	out, err := leader.JoinByCert(context.Background(), leaf, JoinByCertRequest{Version: version.Version, FSMOpsVersion: fsmOpsVersion, Remote: true}, src)
	if err != nil {
		t.Fatal(err)
	}
	if out.Role != JoinRoleIngress || out.GossipKey != "" || len(out.BootstrapPeers) != 0 || out.LinkEndpoints != nil || dials.Load() != 0 {
		t.Fatalf("remote cert join = %+v after %d dials", out, dials.Load())
	}
	assertNoKeyRing(t, "remote cert join", out)
	// A flat gateway cert join on the same node is refused before anything
	// is written (Phase 4a review P1-1); a flat server cert join still gets
	// the ring and the gossip key.
	flatLeaf, _ := externalCALeaf(t, "gw-flat", JoinRoleIngress)
	ports := dialBackListeners(t, 3)
	leader.joinDial = nil
	local := netip.MustParseAddr("127.0.0.1")
	if _, err := leader.JoinByCert(context.Background(), flatLeaf, JoinByCertRequest{Version: version.Version, FSMOpsVersion: fsmOpsVersion,
		Ports: &JoinPorts{Gossip: ports[0], Internal: ports[1]}}, local); !errors.Is(err, ErrJoinFlatOnControlOnly) {
		t.Fatalf("flat gateway cert join on an orchestrator node = %v", err)
	}
	if _, ok := leader.fsm.admittedNode("gw-flat"); ok {
		t.Fatal("a refused flat cert join was admitted")
	}
	srvLeaf, _ := externalCALeaf(t, "srv-flat", JoinRoleServer)
	flat, err := leader.JoinByCert(context.Background(), srvLeaf, JoinByCertRequest{Version: version.Version, FSMOpsVersion: fsmOpsVersion,
		Ports: &JoinPorts{Raft: ports[0], Gossip: ports[1], Internal: ports[2]}}, local)
	if err != nil || flat.Credentials.Key == "" || flat.GossipKey != testGossipKey {
		t.Fatalf("flat server cert join = %+v, %v", flat.Credentials, err)
	}
	srv, _ := externalCALeaf(t, "srv-remote", JoinRoleServer)
	if _, err := leader.JoinByCert(context.Background(), srv, JoinByCertRequest{Version: version.Version, FSMOpsVersion: fsmOpsVersion, Remote: true}, src); !errors.Is(err, ErrJoinRemoteRole) {
		t.Fatalf("remote server cert join = %v", err)
	}
}
