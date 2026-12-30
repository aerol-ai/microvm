package cluster

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"expvar"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/config"
)

// raftTestCA is one cluster CA and node certificates under it, each in its
// own TLS dir as ca.crt, node.crt and node.key, named like pki.go's
// SignNodeCert names them: the cluster server name, node:<id>, and
// role:<role> unless role is "" (a certificate from cluster-sign-node.sh).
type raftTestCA struct {
	t     *testing.T
	cert  *x509.Certificate
	key   *ecdsa.PrivateKey
	certP []byte
}

func newRaftTestCA(t *testing.T) *raftTestCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "raft test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &raftTestCA{t: t, cert: cert, key: key, certP: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca *raftTestCA) dir(nodeID, role string) string {
	ca.t.Helper()
	return ca.dirKey(nodeID, role, nil)
}

// dirKey is dir for the given key (nil: a new one), as a renewal or a
// re-join with the node's kept key signs it.
func (ca *raftTestCA) dirKey(nodeID, role string, key *ecdsa.PrivateKey) string {
	ca.t.Helper()
	names := []string{clusterServerName, nodeIDSANprefix + nodeID}
	if role != "" {
		names = append(names, nodeRoleSANprefix+role)
	}
	return ca.dirWithKey(nodeID, names, nil, key)
}

func (ca *raftTestCA) dirWith(nodeID string, dnsNames []string, uris []*url.URL) string {
	ca.t.Helper()
	return ca.dirWithKey(nodeID, dnsNames, uris, nil)
}

func (ca *raftTestCA) dirWithKey(nodeID string, dnsNames []string, uris []*url.URL, key *ecdsa.PrivateKey) string {
	ca.t.Helper()
	if key == nil {
		var err error
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			ca.t.Fatal(err)
		}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: nodeID},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     dnsNames,
		URIs:         uris,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		ca.t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		ca.t.Fatal(err)
	}
	dir := ca.t.TempDir()
	for name, b := range map[string][]byte{
		tlsCAFile:       ca.certP,
		tlsNodeCertFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		tlsNodeKeyFile:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			ca.t.Fatal(err)
		}
	}
	return dir
}

func loadTestTLS(t *testing.T, dir string) *ClusterTLS {
	t.Helper()
	ct, err := loadClusterTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

// peerTransport is another machine's Raft transport with the TLS dir's
// certificate, which checks nothing about the servers it calls.
func raftPeerTransport(t *testing.T, dir string) *raft.NetworkTransport {
	t.Helper()
	ct := loadTestTLS(t, dir)
	stream, err := newTLSStreamLayer("127.0.0.1:0", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")}, ct.serverConfig(), ct.clientConfig())
	if err != nil {
		t.Fatal(err)
	}
	tr := raft.NewNetworkTransportWithConfig(&raft.NetworkTransportConfig{
		Stream: stream, MaxPool: 2, Timeout: 5 * time.Second, Logger: hclog.NewNullLogger(),
	})
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

const raftTestBigTerm = 1_000_000

// raftCalls makes every Raft call that writes, or asks for a vote, from tr
// to the server at addr: a high-term heartbeat, an entry with a commit
// index, a snapshot and a vote. It returns each call's transport error.
func raftCalls(t *testing.T, tr *raft.NetworkTransport, id raft.ServerID, addr raft.ServerAddress, from, sandboxID string) map[string]error {
	t.Helper()
	hdr := raft.RPCHeader{ProtocolVersion: raft.ProtocolVersionMax, ID: []byte(from), Addr: []byte(tr.LocalAddr())}
	out := map[string]error{}
	var ae raft.AppendEntriesResponse
	out["heartbeat"] = tr.AppendEntries(id, addr, &raft.AppendEntriesRequest{RPCHeader: hdr, Term: raftTestBigTerm}, &ae)
	out["entry"] = tr.AppendEntries(id, addr, &raft.AppendEntriesRequest{
		RPCHeader: hdr, Term: raftTestBigTerm,
		Entries:           []*raft.Log{{Index: ae.LastLog + 1, Term: raftTestBigTerm, Type: raft.LogCommand, Data: mustEncode(t, command{Op: opPlace, SandboxID: sandboxID, OwnerNodeID: from, IncarnationID: "inc-" + sandboxID})}},
		LeaderCommitIndex: ae.LastLog + 1,
	}, &ae)

	donor := newPlacementFSM()
	applyDenyLogAt(t, donor, 1, command{Op: opPlace, SandboxID: sandboxID + "-snap", OwnerNodeID: from, IncarnationID: "inc-snap"})
	snap, err := donor.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	sink := &raftTestSink{}
	if err := snap.Persist(sink); err != nil {
		t.Fatal(err)
	}
	conf := raft.Configuration{Servers: []raft.Server{{Suffrage: raft.Voter, ID: raft.ServerID(from), Address: raft.ServerAddress(tr.LocalAddr())}}}
	var is raft.InstallSnapshotResponse
	out["snapshot"] = tr.InstallSnapshot(id, addr, &raft.InstallSnapshotRequest{
		RPCHeader: hdr, SnapshotVersion: raft.SnapshotVersionMax, Term: raftTestBigTerm,
		LastLogIndex: raftTestBigTerm, LastLogTerm: raftTestBigTerm,
		Configuration: raft.EncodeConfiguration(conf), ConfigurationIndex: 1, Size: int64(sink.Len()),
	}, &is, bytes.NewReader(sink.Bytes()))

	var rv raft.RequestVoteResponse
	out["vote"] = tr.RequestVote(id, addr, &raft.RequestVoteRequest{
		RPCHeader: hdr, Term: raftTestBigTerm, LastLogIndex: raftTestBigTerm, LastLogTerm: raftTestBigTerm,
	}, &rv)
	return out
}

type raftTestSink struct{ bytes.Buffer }

func (*raftTestSink) Close() error  { return nil }
func (*raftTestSink) ID() string    { return "raft-test-snap" }
func (*raftTestSink) Cancel() error { return nil }

// harmlessVote asks the server at addr for a vote at term 0, which any
// server turns down without a change: it shows whether the transport
// takes tr's certificate at all.
func harmlessVote(tr *raft.NetworkTransport, id raft.ServerID, addr raft.ServerAddress, from string) error {
	var rv raft.RequestVoteResponse
	return tr.RequestVote(id, addr, &raft.RequestVoteRequest{
		RPCHeader: raft.RPCHeader{ProtocolVersion: raft.ProtocolVersionMax, ID: []byte(from), Addr: []byte(tr.LocalAddr())},
	}, &rv)
}

func waitForPlacement(t *testing.T, c *Cluster, sandboxID string, max time.Duration) {
	t.Helper()
	for deadline := time.Now().Add(max); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if _, ok := c.fsm.getHot(sandboxID); ok {
			return
		}
	}
	t.Fatalf("%s never reached %s's FSM", sandboxID, c.nodeID)
}

func placeOnLeader(t *testing.T, leader *Cluster, sandboxID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := leader.applyEncodedLocal(ctx, mustEncode(t, command{Op: opPlace, SandboxID: sandboxID, OwnerNodeID: leader.nodeID, IncarnationID: "inc-" + sandboxID})); err != nil {
		t.Fatalf("place %s: %v", sandboxID, err)
	}
}

// Every refusal series exists before any refusal, at 0 (#2074), so
// Prometheus sees a node's first refusal as a rise from 0
// (SandboxdClusterRaftPeerRefused; promtool case in
// setup/prometheus/testdata/sandboxd-cluster-sustained-refusal.test.yaml).
// Run alone, no refusal has made a key yet.
func TestRaftPeerRefusalsSeeded(t *testing.T) {
	for _, reason := range []string{"not_server", "no_node_id", "record_not_server", "no_role", "tombstoned", "wrong_node"} {
		if _, ok := raftPeerRefusals.Get(reason).(*expvar.Int); !ok {
			t.Errorf("no %q series before a refusal", reason)
		}
	}
}

// A worker's or an ingress node's certificate, from the cluster's own CA,
// gets no Raft call through to a server: not a heartbeat, an entry, a
// snapshot or a vote. The server's log, FSM and term stay as they were,
// and the cluster keeps replicating. A server's certificate still gets
// through.
func TestRaftTransportRequiresAServerCertificate(t *testing.T) {
	if testing.Short() {
		t.Skip("three-server cluster")
	}
	ca := newRaftTestCA(t)
	leader, cleanupL := newTestClusterWithTLSDir(t, "rs-ldr", true, nil, ca.dir("rs-ldr", JoinRoleServer))
	defer cleanupL()
	waitForLeader(t, leader, 15*time.Second)
	gossip := []string{leader.gossip.selfGossipAddr}
	fol1, cleanupF1 := newTestClusterWithTLSDir(t, "rs-fol1", false, gossip, ca.dir("rs-fol1", JoinRoleServer))
	defer cleanupF1()
	fol2, cleanupF2 := newTestClusterWithTLSDir(t, "rs-fol2", false, gossip, ca.dir("rs-fol2", JoinRoleServer))
	defer cleanupF2()
	waitForSteadyVoter(t, leader, fol1, 25*time.Second)
	waitForSteadyVoter(t, leader, fol2, 25*time.Second)

	before := expvarMapInt(raftPeerRefusals, "not_server")
	for _, role := range []string{JoinRoleWorker, JoinRoleIngress} {
		from := "rs-" + role
		tr := raftPeerTransport(t, ca.dir(from, role))
		for _, target := range []*Cluster{fol1, leader} {
			for call, err := range raftCalls(t, tr, raft.ServerID(target.nodeID), target.raft.transport.LocalAddr(), from, "sb-"+from) {
				if err == nil {
					t.Errorf("%s's certificate: %s to %s got through", role, call, target.nodeID)
				}
			}
			if _, ok := target.fsm.getHot("sb-" + from); ok {
				t.Errorf("%s's entry reached %s's FSM", role, target.nodeID)
			}
			if _, ok := target.fsm.getHot("sb-" + from + "-snap"); ok {
				t.Errorf("%s's snapshot reached %s's FSM", role, target.nodeID)
			}
			if term := target.raft.raft.CurrentTerm(); term >= raftTestBigTerm {
				t.Errorf("%s's term moved to %d", target.nodeID, term)
			}
		}
	}
	if got := expvarMapInt(raftPeerRefusals, "not_server") - before; got < 16 {
		t.Errorf("not_server refusals rose by %d, want at least 16", got)
	}

	if err := harmlessVote(raftPeerTransport(t, ca.dir("rs-other-server", JoinRoleServer)), raft.ServerID(fol1.nodeID), fol1.raft.transport.LocalAddr(), "rs-other-server"); err != nil {
		t.Fatalf("a server's certificate was refused: %v", err)
	}
	if leader.raft.raft.State() != raft.Leader {
		t.Fatal("the leader lost its lead")
	}
	placeOnLeader(t, leader, "sb-after")
	waitForPlacement(t, fol1, "sb-after", 10*time.Second)
	waitForPlacement(t, fol2, "sb-after", 10*time.Second)
	// Each server's dials are bound to its live Raft configuration.
	for _, c := range []*Cluster{leader, fol1, fol2} {
		for _, want := range []*Cluster{leader, fol1, fol2} {
			if id, ok := c.raft.peers.serverAt(string(want.raft.transport.LocalAddr())); !ok || id != want.nodeID {
				t.Fatalf("%s binds %s to %q, %v", c.nodeID, want.raft.transport.LocalAddr(), id, ok)
			}
		}
	}
}

// A scripted cluster's certificates name no role. Its servers still elect
// and replicate with the switch off, each such handshake is counted, and
// a certificate with no role from a node the cluster admitted as a worker
// is refused: the admitted record wins.
func TestRaftTransportTakesLegacyServerCertificates(t *testing.T) {
	if testing.Short() {
		t.Skip("two-server cluster")
	}
	ca := newRaftTestCA(t)
	legacyBefore := raftLegacyCertPeers.Value()
	leader, cleanupL := newTestClusterWithTLSDir(t, "rl-ldr", true, nil, ca.dir("rl-ldr", ""))
	defer cleanupL()
	waitForLeader(t, leader, 15*time.Second)
	gossip := []string{leader.gossip.selfGossipAddr}
	fol, cleanupF := newTestClusterWithTLSDir(t, "rl-fol", false, gossip, ca.dir("rl-fol", JoinRoleServer))
	defer cleanupF()
	waitForSteadyVoter(t, leader, fol, 25*time.Second)
	placeOnLeader(t, leader, "sb-legacy")
	waitForPlacement(t, fol, "sb-legacy", 10*time.Second)
	if raftLegacyCertPeers.Value() == legacyBefore {
		t.Fatal("the legacy certificate was not counted")
	}

	// Admit rl-wkr as a worker. Its certificate with no role is then
	// refused; before, it was taken as legacy.
	wkrDir := ca.dir("rl-wkr", "")
	tr := raftPeerTransport(t, wkrDir)
	if err := harmlessVote(tr, raft.ServerID(fol.nodeID), fol.raft.transport.LocalAddr(), "rl-wkr"); err != nil {
		t.Fatalf("legacy certificate before the record: %v", err)
	}
	now := time.Now().UnixNano()
	_, tok := testJoinToken(t, JoinRoleWorker, now, time.Hour, true)
	applyOnLeader(t, leader, putTokenCmd(tok, now), admitCmd(tok.ID, "rl-wkr", JoinRoleWorker, testKey("rl-wkr"), now))
	waitForAdmittedRole(t, fol, "rl-wkr", JoinRoleWorker)
	before := expvarMapInt(raftPeerRefusals, "record_not_server")
	// A new transport: the rule runs at the handshake, and the first one's
	// connection is pooled.
	if err := harmlessVote(raftPeerTransport(t, wkrDir), raft.ServerID(fol.nodeID), fol.raft.transport.LocalAddr(), "rl-wkr"); err == nil {
		t.Fatal("a certificate with no role from an admitted worker was taken")
	}
	if expvarMapInt(raftPeerRefusals, "record_not_server") == before {
		t.Fatal("the refusal was not counted as record_not_server")
	}
}

// After a renewal the leader shows a key that a follower's admitted record
// does not name yet. Raft does not match the admitted key, so the follower
// keeps taking the leader's entries and catches up.
func TestRaftTransportTakesALeaderWhoseKeyTheFollowerHasNotSeen(t *testing.T) {
	if testing.Short() {
		t.Skip("two-server cluster")
	}
	ca := newRaftTestCA(t)
	leader, cleanupL := newTestClusterWithTLSDir(t, "rk-ldr", true, nil, ca.dir("rk-ldr", JoinRoleServer))
	defer cleanupL()
	waitForLeader(t, leader, 15*time.Second)
	gossip := []string{leader.gossip.selfGossipAddr}
	fol, cleanupF := newTestClusterWithTLSDir(t, "rk-fol", false, gossip, ca.dir("rk-fol", JoinRoleServer))
	defer cleanupF()
	waitForSteadyVoter(t, leader, fol, 25*time.Second)

	// Both records name keys neither node shows.
	now := time.Now().UnixNano()
	_, tok := testJoinToken(t, JoinRoleServer, now, time.Hour, true)
	applyOnLeader(t, leader, putTokenCmd(tok, now),
		admitCmd(tok.ID, "rk-ldr", JoinRoleServer, testKey("rk-ldr-old"), now),
		admitCmd(tok.ID, "rk-fol", JoinRoleServer, testKey("rk-fol-old"), now))
	// Close the leader's pooled connections, so its next entries need new
	// handshakes against the record.
	leader.raft.transport.CloseStreams()
	for i := 0; i < 3; i++ {
		id := "sb-rekey-" + string(rune('a'+i))
		placeOnLeader(t, leader, id)
		waitForPlacement(t, fol, id, 10*time.Second)
	}
}

// applyOnLeader writes cmds through the leader's Raft, in order.
func applyOnLeader(t *testing.T, leader *Cluster, cmds ...command) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, cmd := range cmds {
		if _, err := leader.applyEncodedLocalResult(ctx, mustEncode(t, cmd)); err != nil {
			t.Fatalf("apply op %d: %v", cmd.Op, err)
		}
	}
}

func waitForAdmittedRole(t *testing.T, c *Cluster, nodeID, role string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if rec, ok := c.fsm.admittedNode(nodeID); ok && rec.Role == role {
			return
		}
	}
	t.Fatalf("%s never saw %s admitted as %s", c.nodeID, nodeID, role)
}

// A worker promoted to server joins again with a server token and the key
// it kept (sandboxd join keeps node.key), so the cluster rewrites its
// admitted record to server in one Raft write, and only then does the join
// service sign the server certificate. Until that write the server
// certificate is refused, as auto-join already keeps an admitted worker out
// of Raft (admittedNonServer). After it, the node reaches Raft as a voter,
// across a leader change, with the switch off and on.
func TestRaftPromotedWorkerReachesRaft(t *testing.T) {
	if testing.Short() {
		t.Skip("three-server cluster")
	}
	for _, strict := range []bool{false, true} {
		t.Run(fmt.Sprintf("SB_CLUSTER_RAFT_REQUIRE_ROLE=%v", strict), func(t *testing.T) {
			ca := newRaftTestCA(t)
			p := fmt.Sprintf("pr%v-", strict)
			mutate := func(c *config.Config) { c.ClusterRaftRequireRole = strict }
			first, cleanupA, err := newTestClusterWithTLSDirCfg(t, p+"a", true, nil, ca.dir(p+"a", JoinRoleServer), mutate)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanupA()
			waitForLeader(t, first, 15*time.Second)
			gossip := []string{first.gossip.selfGossipAddr}
			second, cleanupB, err := newTestClusterWithTLSDirCfg(t, p+"b", false, gossip, ca.dir(p+"b", JoinRoleServer), mutate)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanupB()
			waitForSteadyVoter(t, first, second, 25*time.Second)

			// The node joined as a worker: its record says worker.
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			promo := p + "promo"
			keyHash := CertKeyHash(loadTestTLS(t, ca.dirKey(promo, JoinRoleWorker, key)).selfLeaf())
			now := time.Now().UnixNano()
			_, workerTok := testJoinToken(t, JoinRoleWorker, now, time.Hour, true)
			_, serverTok := testJoinToken(t, JoinRoleServer, now, time.Hour, true)
			applyOnLeader(t, first, putTokenCmd(workerTok, now), admitCmd(workerTok.ID, promo, JoinRoleWorker, keyHash, now), putTokenCmd(serverTok, now))
			waitForAdmittedRole(t, second, promo, JoinRoleWorker)
			serverDir := ca.dirKey(promo, JoinRoleServer, key)
			if err := harmlessVote(raftPeerTransport(t, serverDir), raft.ServerID(second.nodeID), second.raft.transport.LocalAddr(), promo); err == nil {
				t.Fatal("a server certificate was taken while the record says worker")
			}

			// The promotion, then a leader change before the node starts.
			applyOnLeader(t, first, admitCmd(serverTok.ID, promo, JoinRoleServer, keyHash, now+1))
			waitForAdmittedRole(t, second, promo, JoinRoleServer)
			// Accept a late win of a transfer raft timed out (#2123).
			if err := transferAwaitingWin(transferLateWinWait, func() error { return first.raft.raft.LeadershipTransfer().Error() },
				func() bool { return second.raft.raft.State() == raft.Leader }, t.Logf); err != nil {
				t.Fatalf("leadership transfer: %v", err)
			}
			for deadline := time.Now().Add(15 * time.Second); second.raft.raft.State() != raft.Leader; time.Sleep(20 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the second server never took the lead")
				}
			}

			node, cleanupP, err := newTestClusterWithTLSDirCfg(t, promo, false, gossip, serverDir, mutate)
			if err != nil {
				t.Fatalf("the promoted node did not start: %v", err)
			}
			defer cleanupP()
			waitForVoter(t, second, promo, 25*time.Second)
			placeOnLeader(t, second, "sb-promoted")
			waitForPlacement(t, node, "sb-promoted", 10*time.Second)
		})
	}
}

// With SB_CLUSTER_RAFT_REQUIRE_ROLE a server whose own certificate is not
// a server's refuses to start, and a running server refuses a peer
// certificate that names no role. Without it, both are taken.
func TestRaftRequireRoleSwitch(t *testing.T) {
	if testing.Short() {
		t.Skip("cluster")
	}
	ca := newRaftTestCA(t)
	strict := func(c *config.Config) { c.ClusterRaftRequireRole = true }
	for name, role := range map[string]string{"rq-self-legacy": "", "rq-self-worker": JoinRoleWorker} {
		c, cleanup, err := newTestClusterWithTLSDirCfg(t, name, true, nil, ca.dir(name, role), strict)
		if err == nil {
			cleanup()
			t.Fatalf("own certificate with role %q: started under the switch", role)
		}
		if c != nil || !strings.Contains(err.Error(), "SB_CLUSTER_RAFT_REQUIRE_ROLE") {
			t.Fatalf("own certificate with role %q: %v", role, err)
		}
	}

	leader, cleanupL, err := newTestClusterWithTLSDirCfg(t, "rq-ldr", true, nil, ca.dir("rq-ldr", JoinRoleServer), strict)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupL()
	waitForLeader(t, leader, 15*time.Second)
	id, addr := raft.ServerID(leader.nodeID), leader.raft.transport.LocalAddr()
	before := expvarMapInt(raftPeerRefusals, "no_role")
	if err := harmlessVote(raftPeerTransport(t, ca.dir("rq-legacy", "")), id, addr, "rq-legacy"); err == nil {
		t.Fatal("a certificate with no role was taken under the switch")
	}
	if expvarMapInt(raftPeerRefusals, "no_role") == before {
		t.Fatal("the refusal was not counted as no_role")
	}
	if err := harmlessVote(raftPeerTransport(t, ca.dir("rq-server", JoinRoleServer)), id, addr, "rq-server"); err != nil {
		t.Fatalf("a server's certificate was refused: %v", err)
	}

	// The switch is off by default: the same certificate is taken.
	open, cleanupO := newTestClusterWithTLSDir(t, "rq-open", true, nil, ca.dir("rq-open", ""))
	defer cleanupO()
	waitForLeader(t, open, 15*time.Second)
	if err := harmlessVote(raftPeerTransport(t, ca.dir("rq-legacy2", "")), raft.ServerID(open.nodeID), open.raft.transport.LocalAddr(), "rq-legacy2"); err != nil {
		t.Fatalf("a certificate with no role was refused with the switch off: %v", err)
	}
}

// The rule, one handshake at a time.
func TestRaftPeerPolicyRefusal(t *testing.T) {
	now := time.Now()
	cert := func(id string, dns []string, uris ...string) *x509.Certificate {
		c := &x509.Certificate{DNSNames: dns, NotBefore: now.Add(-time.Hour), RawSubjectPublicKeyInfo: []byte("key-" + id)}
		if id != "" {
			c.DNSNames = append(c.DNSNames, nodeIDSANprefix+id)
		}
		for _, u := range uris {
			parsed, err := url.Parse(u)
			if err != nil {
				t.Fatal(err)
			}
			c.URIs = append(c.URIs, parsed)
		}
		return c
	}
	view := &peerTrustView{
		admitted: map[string]AdmittedNode{
			"srv-rec": {NodeID: "srv-rec", Role: JoinRoleServer, KeyHash: testKey("srv-rec-old")},
			"wkr-rec": {NodeID: "wkr-rec", Role: JoinRoleWorker},
		},
		revoked: map[string]int64{CertKeyHash(cert("srv-revoked", nil)): now.Add(time.Hour).UnixNano()},
		cutoffs: map[string]certCutoff{"srv-deleted": {before: now.UnixNano(), expires: now.Add(time.Hour).UnixNano()}},
	}
	servers := func() []raft.Server {
		return []raft.Server{{ID: "srv-a", Address: "10.0.0.1:7000"}, {ID: "srv-b", Address: "10.0.0.2:7000"}}
	}
	for _, tc := range []struct {
		name, dialed string
		leaf         *x509.Certificate
		require      bool
		reason       string
		legacy       bool
	}{
		{name: "no certificate", reason: "no_node_id"},
		{name: "no node id", leaf: cert("", []string{"role:server"}), reason: "no_node_id"},
		{name: "server DNS role", leaf: cert("srv-a", []string{"role:server"})},
		{name: "server URI role", leaf: cert("srv-a", nil, "aerolvm-role:server")},
		{name: "server in both forms", leaf: cert("srv-a", []string{"role:server"}, "aerolvm-role:server")},
		{name: "worker", leaf: cert("w", []string{"role:worker"}), reason: "not_server"},
		{name: "ingress URI", leaf: cert("g", nil, "aerolvm-role:ingress"), reason: "not_server"},
		{name: "unknown role", leaf: cert("x", []string{"role:admin"}), reason: "not_server"},
		{name: "empty role", leaf: cert("x", []string{"role:"}), reason: "not_server"},
		{name: "two roles", leaf: cert("x", []string{"role:server"}, "aerolvm-role:worker"), reason: "not_server"},
		{name: "no role, no record", leaf: cert("old", nil), legacy: true},
		{name: "no role, no record, switch on", leaf: cert("old", nil), require: true, reason: "no_role"},
		{name: "no role, server record with another key", leaf: cert("srv-rec", nil)},
		{name: "no role, server record, switch on", leaf: cert("srv-rec", nil), require: true, reason: "no_role"},
		{name: "server role, no record, switch on", leaf: cert("new", []string{"role:server"}), require: true},
		{name: "server role, server record with another key", leaf: cert("srv-rec", []string{"role:server"})},
		{name: "no role, worker record", leaf: cert("wkr-rec", nil), reason: "record_not_server"},
		{name: "server role, worker record", leaf: cert("wkr-rec", []string{"role:server"}), reason: "record_not_server"},
		{name: "revoked key", leaf: cert("srv-revoked", []string{"role:server"}), reason: "tombstoned"},
		{name: "issued before the node was deleted", leaf: cert("srv-deleted", []string{"role:server"}), reason: "tombstoned"},
		{name: "legacy, revoked key", leaf: cert("srv-revoked", nil), reason: "tombstoned"},
		{name: "dialed the server it names", leaf: cert("srv-a", []string{"role:server"}), dialed: "10.0.0.1:7000"},
		{name: "dialed another server", leaf: cert("srv-b", []string{"role:server"}), dialed: "10.0.0.1:7000", reason: "wrong_node"},
		{name: "dialed an address not in the configuration", leaf: cert("srv-c", []string{"role:server"}), dialed: "10.0.0.9:7000"},
		{name: "accepted from any server", leaf: cert("srv-b", []string{"role:server"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newRaftPeerPolicy(tc.require, func() *peerTrustView { return view }, nil)
			p.setServers(servers)
			reason, legacy, err := p.refusal(ExtractPeerNodeID(tc.leaf), tc.leaf, tc.dialed)
			if reason != tc.reason || legacy != tc.legacy || (err != nil) != (tc.reason != "") {
				t.Fatalf("refusal = %q, legacy %v, %v; want %q, legacy %v", reason, legacy, err, tc.reason, tc.legacy)
			}
			if err != nil && !errors.Is(err, ErrRaftPeerNotServer) && !errors.Is(err, ErrPeerKeyRevoked) {
				t.Fatalf("err = %v", err)
			}
		})
	}

	// With no FSM view and no configuration yet (the stream layer before
	// Raft runs), the certificate alone decides.
	p := newRaftPeerPolicy(false, nil, nil)
	if reason, legacy, err := p.refusal("old", cert("old", nil), "10.0.0.1:7000"); reason != "" || !legacy || err != nil {
		t.Fatalf("before Raft: %q %v %v", reason, legacy, err)
	}
	if reason, _, _ := p.refusal("w", cert("w", []string{"role:worker"}), ""); reason != "not_server" {
		t.Fatalf("before Raft, worker: %q", reason)
	}
	p.setServers(nil) // ignored
	if p.servers.Load() != nil {
		t.Fatal("a nil configuration was kept")
	}
}

// check counts and logs each refusal and each legacy certificate, at most
// one log line a minute per reason and node.
func TestRaftPeerPolicyCheckCountsAndLogs(t *testing.T) {
	var logs bytes.Buffer
	p := newRaftPeerPolicy(false, nil, slog.New(slog.NewTextHandler(&logs, nil)))
	state := func(dns ...string) tls.ConnectionState {
		return tls.ConnectionState{PeerCertificates: []*x509.Certificate{{DNSNames: dns}}}
	}
	refusedBefore, legacyBefore := expvarMapInt(raftPeerRefusals, "not_server"), raftLegacyCertPeers.Value()
	for i := 0; i < 3; i++ {
		if err := p.check(state("node:w1", "role:worker"), ""); !errors.Is(err, ErrRaftPeerNotServer) {
			t.Fatalf("worker: %v", err)
		}
		if err := p.check(state("node:old"), ""); err != nil {
			t.Fatalf("legacy: %v", err)
		}
	}
	if err := p.check(state("node:w2", "role:worker"), ""); err == nil {
		t.Fatal("second worker taken")
	}
	if err := p.check(tls.ConnectionState{}, ""); err == nil {
		t.Fatal("no certificate taken")
	}
	if got := expvarMapInt(raftPeerRefusals, "not_server") - refusedBefore; got != 4 {
		t.Fatalf("not_server rose by %d, want 4", got)
	}
	if got := raftLegacyCertPeers.Value() - legacyBefore; got != 3 {
		t.Fatalf("legacy rose by %d, want 3", got)
	}
	if n := strings.Count(logs.String(), "refused a Raft connection"); n != 3 {
		t.Fatalf("%d refusal lines, want 3 (w1 once, w2, no certificate):\n%s", n, logs.String())
	}
	if n := strings.Count(logs.String(), "names no role"); n != 1 {
		t.Fatalf("%d legacy lines, want 1:\n%s", n, logs.String())
	}

	// The memory of who was logged stays bounded.
	p.logMu.Lock()
	for i := len(p.logged); i < 1024; i++ {
		p.logged[string(rune(i))] = time.Now()
	}
	p.logMu.Unlock()
	_ = p.check(state("node:w1", "role:worker"), "")
	if n := strings.Count(logs.String(), "refused a Raft connection"); n != 4 || len(p.logged) != 1 {
		t.Fatalf("after the reset: %d lines, %d remembered", n, len(p.logged))
	}

	var nilPolicy *raftPeerPolicy
	if err := nilPolicy.check(state("node:w1", "role:worker"), ""); err != nil {
		t.Fatal("a nil policy refused")
	}
	quiet := newRaftPeerPolicy(false, nil, nil)
	if err := quiet.check(state("node:w1", "role:worker"), ""); err == nil {
		t.Fatal("a policy with no logger took a worker")
	}
}

// wrap runs the config's own check first, then the rule; a nil policy
// leaves the config alone.
func TestRaftPeerPolicyWrap(t *testing.T) {
	base := errors.New("chain refused")
	called := false
	cfg := &tls.Config{VerifyConnection: func(tls.ConnectionState) error { called = true; return base }}
	var nilPolicy *raftPeerPolicy
	if nilPolicy.wrap(cfg, "") != cfg {
		t.Fatal("a nil policy changed the config")
	}
	p := newRaftPeerPolicy(false, nil, nil)
	server := tls.ConnectionState{PeerCertificates: []*x509.Certificate{{DNSNames: []string{"node:s", "role:server"}}}}
	if err := p.wrap(cfg, "").VerifyConnection(server); !errors.Is(err, base) || !called {
		t.Fatalf("the config's own check did not run first: %v", err)
	}
	worker := tls.ConnectionState{PeerCertificates: []*x509.Certificate{{DNSNames: []string{"node:w", "role:worker"}}}}
	if err := cfg.VerifyConnection(worker); !errors.Is(err, base) {
		t.Fatalf("wrap changed the original config: %v", err)
	}
	if p.wrap(&tls.Config{}, "").VerifyConnection(server) != nil || p.wrap(&tls.Config{}, "").VerifyConnection(worker) == nil {
		t.Fatal("with no check of its own, the rule alone did not decide")
	}
}

// The Raft stream layer checks both ends: a server's listener refuses a
// worker's certificate, and a dial to an address in the configuration
// takes only the server the configuration names there.
func TestRaftStreamLayerChecksBothEnds(t *testing.T) {
	ca := newRaftTestCA(t)
	local := &net.TCPAddr{IP: net.ParseIP("127.0.0.1")}
	srv := loadTestTLS(t, ca.dir("sl-b", JoinRoleServer))
	listener, err := newRaftStreamLayer(nil, "127.0.0.1:0", local, srv.serverConfig(), srv.clientConfig(), newRaftPeerPolicy(false, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	handshakes := make(chan error, 8)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			handshakes <- conn.(*tls.Conn).Handshake()
			_ = conn.Close()
		}
	}()
	addr := raft.ServerAddress(listener.Addr().String())

	wkr := loadTestTLS(t, ca.dir("sl-w", JoinRoleWorker))
	worker, err := newTLSStreamLayer("127.0.0.1:0", local, wkr.serverConfig(), wkr.clientConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	if conn, err := worker.Dial(addr, 5*time.Second); err == nil {
		_, _ = conn.Read(make([]byte, 1))
		_ = conn.Close()
	}
	if err := <-handshakes; !errors.Is(err, ErrRaftPeerNotServer) {
		t.Fatalf("listener took a worker's certificate: %v", err)
	}

	cli := loadTestTLS(t, ca.dir("sl-a", JoinRoleServer))
	policy := newRaftPeerPolicy(false, nil, nil)
	dialer, err := newRaftStreamLayer(nil, "127.0.0.1:0", local, cli.serverConfig(), cli.clientConfig(), policy)
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()
	for _, tc := range []struct {
		configured string // the ID the configuration gives addr; "" none
		ok         bool
	}{{"", true}, {"sl-b", true}, {"sl-c", false}} {
		if tc.configured != "" {
			id := tc.configured
			policy.setServers(func() []raft.Server { return []raft.Server{{ID: raft.ServerID(id), Address: addr}} })
		}
		conn, err := dialer.Dial(addr, 5*time.Second)
		if (err == nil) != tc.ok {
			t.Fatalf("configured %q: dial err %v", tc.configured, err)
		}
		if err != nil && !errors.Is(err, ErrRaftPeerNotServer) {
			t.Fatalf("configured %q: %v", tc.configured, err)
		}
		if conn != nil {
			_ = conn.Close()
		}
		<-handshakes
	}
}

// A server checks its own certificate before Raft starts: under the
// switch it must name server; without it, any other answer only warns.
func TestCheckOwnRaftCertificate(t *testing.T) {
	ca := newRaftTestCA(t)
	for _, tc := range []struct {
		name    string
		dir     string
		require bool
		wantErr string
		wantLog string
	}{
		{name: "server", dir: ca.dir("own-s", JoinRoleServer), require: true},
		{name: "server URI", dir: ca.dirWith("own-u", []string{clusterServerName, "node:own-u"}, []*url.URL{{Scheme: "aerolvm-role", Opaque: "server"}}), require: true},
		{name: "no role, switch on", dir: ca.dir("own-l", ""), require: true, wantErr: "names no role"},
		{name: "worker, switch on", dir: ca.dir("own-w", JoinRoleWorker), require: true, wantErr: `names role "worker"`},
		{name: "no role, switch off", dir: ca.dir("own-l2", ""), wantLog: "names no role"},
		{name: "worker, switch off", dir: ca.dir("own-w2", JoinRoleWorker), wantLog: "names another role"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			err := checkOwnRaftCertificate(loadTestTLS(t, tc.dir), tc.require, slog.New(slog.NewTextHandler(&logs, nil)))
			if (err != nil) != (tc.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if !strings.Contains(logs.String(), tc.wantLog) || (tc.wantLog == "" && logs.Len() > 0) {
				t.Fatalf("log = %q, want %q", logs.String(), tc.wantLog)
			}
		})
	}
	if err := checkOwnRaftCertificate(loadTestTLS(t, ca.dir("own-q", "")), false, nil); err != nil {
		t.Fatal(err)
	}
	if err := checkOwnRaftCertificate(nil, true, nil); err == nil {
		t.Fatal("no certificate passed under the switch")
	}
}

func TestCertNamesRole(t *testing.T) {
	for _, tc := range []struct {
		cert *x509.Certificate
		want bool
	}{
		{nil, false},
		{&x509.Certificate{DNSNames: []string{"node:a", clusterServerName}}, false},
		{&x509.Certificate{DNSNames: []string{" role:worker"}}, true},
		{&x509.Certificate{URIs: []*url.URL{nil, {Scheme: "node", Opaque: "a"}}}, false},
		{&x509.Certificate{URIs: []*url.URL{{Scheme: "aerolvm-role", Opaque: "server"}}}, true},
		{&x509.Certificate{URIs: []*url.URL{{Scheme: "aerolvm-role", Host: "server"}}}, true}, // unclear: refused as not_server
	} {
		if got := certNamesRole(tc.cert); got != tc.want {
			t.Errorf("certNamesRole(%v) = %v", tc.cert, got)
		}
	}
	var v *peerTrustView
	if _, ok := v.admittedRecord("a"); ok || v.tombstoned("a", &x509.Certificate{}, 0) || (&peerTrustView{}).tombstoned("a", nil, 0) {
		t.Fatal("an empty view refused or found something")
	}
}
