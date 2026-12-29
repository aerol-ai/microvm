package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/version"
)

// TestJoinByCertRolePins: on a pinned orchestrator cell the join port
// refuses a certificate whose CA may not sign the role it names (403,
// role_pin) before anything is admitted; a data-plane node the customer's
// sub-CA signed joins remote with no gossip key, no peers and no key ring;
// token joins stay refused. After the take-home swap Aerol's orchestrator
// certificates are refused and the cluster id, the customer's root, is
// unchanged.
func TestJoinByCertRolePins(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	w := newPinWorld(t)
	// The customer's own orchestrator node, midway through the take-home.
	pins := w.pinsPath(t, cas(w.aerol, w.own), cas(w.data))
	leader, cleanup := newJoinTestCluster(t, "orch-own", true, nil, joinClusterOpts{
		joinAddr: "127.0.0.1:0",
		mutate: func(c *config.Config) {
			c.ClusterExternalCA = true
			c.ClusterTLSDir = w.tlsDir(t, w.own.leaf(t, "orch-own", JoinRoleServer))
			c.ClusterCAPinsFile = pins
			c.ClusterLinkListenAddr = "127.0.0.1:0"
			c.ClusterGossipSecretKey = testGossipKey
		},
	})
	defer cleanup()
	waitForLeader(t, leader, 10*time.Second)
	writeTestKeyRing(t, leader)
	if leader.caPinsStop == nil {
		t.Fatal("no pins watch on a pinned node")
	}
	clusterID := leader.externalCAClusterID()
	if clusterID != w.root.pin() {
		t.Fatalf("cluster id %s, want the root's %s", clusterID, w.root.pin())
	}

	remote, _ := json.Marshal(JoinByCertRequest{Version: version.Version, FSMOpsVersion: fsmOpsVersion, Remote: true})
	post := func(pair tls.Certificate, body []byte) (int, string, JoinResponse) {
		t.Helper()
		client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // the server's check is what is under test
			Certificates:       []tls.Certificate{pair},
		}}}
		resp, err := client.Post("https://"+leader.joinServer.Addr()+JoinByCertPath, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var reason struct {
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(raw, &reason)
		var out JoinResponse
		_ = json.Unmarshal(raw, &out)
		return resp.StatusCode, reason.Reason, out
	}
	refused := func(t *testing.T, pair tls.Certificate, body []byte, id string) {
		t.Helper()
		if code, reason, _ := post(pair, body); code != http.StatusForbidden || reason != "role_pin" {
			t.Fatalf("join = %d %q, want 403 role_pin", code, reason)
		}
		if _, ok := leader.fsm.admittedNode(id); ok {
			t.Fatalf("%s was admitted", id)
		}
	}
	joined := func(t *testing.T, pair tls.Certificate, id, role string) JoinResponse {
		t.Helper()
		code, reason, out := post(pair, remote)
		if code != http.StatusOK || out.NodeID != id || out.Role != role {
			t.Fatalf("join = %d %q %+v", code, reason, out)
		}
		if out.GossipKey != "" || len(out.BootstrapPeers) != 0 || out.ClusterID != clusterID {
			t.Fatalf("a data-plane answer = %+v", out)
		}
		assertNoKeyRing(t, id, out)
		return out
	}

	t.Run("Aerol-signed data plane refused", func(t *testing.T) {
		before := joinAttemptCount("failure", "role_pin")
		refused(t, w.aerol.leaf(t, "aerol-wkr", JoinRoleWorker), remote, "aerol-wkr")
		refused(t, w.aerol.leaf(t, "aerol-gw", JoinRoleIngress), remote, "aerol-gw")
		if joinAttemptCount("failure", "role_pin") != before+2 {
			t.Fatal("role_pin refusals not counted")
		}
	})
	t.Run("data-plane server refused", func(t *testing.T) {
		refused(t, w.data.leaf(t, "dp-srv", JoinRoleServer), remote, "dp-srv")
	})
	t.Run("data plane joins with no secrets", func(t *testing.T) {
		joined(t, w.data.leaf(t, "gw-1", JoinRoleIngress), "gw-1", JoinRoleIngress)
		joined(t, w.data.leaf(t, "wkr-1", JoinRoleWorker), "wkr-1", JoinRoleWorker)
	})
	t.Run("token joins refused", func(t *testing.T) {
		if _, err := leader.CreateJoinToken(context.Background(), JoinTokenCreateRequest{Role: JoinRoleWorker}); !errors.Is(err, ErrExternalCAMode) {
			t.Fatalf("create join token = %v", err)
		}
		if _, err := leader.Join(context.Background(), JoinRequest{Token: "x", NodeID: "wkr-tok", Role: JoinRoleWorker}, netip.MustParseAddr("127.0.0.1")); !errors.Is(err, ErrExternalCAMode) {
			t.Fatalf("token join = %v", err)
		}
	})

	// Aerol's orchestrator joins while its sub-CA is pinned...
	ports := dialBackListeners(t, 3)
	flat, _ := json.Marshal(JoinByCertRequest{Version: version.Version, FSMOpsVersion: fsmOpsVersion,
		Ports: &JoinPorts{Raft: ports[0], Gossip: ports[1], Internal: ports[2]}})
	aerolSrv := w.aerol.leaf(t, "orch-a", JoinRoleServer)
	if code, reason, out := post(aerolSrv, flat); code != http.StatusOK || out.Role != JoinRoleServer {
		t.Fatalf("Aerol's orchestrator before the swap = %d %q %+v", code, reason, out)
	}

	// ...and is refused after the swap, a replay of its own join included.
	w.writePins(t, pins, cas(w.own), cas(w.data))
	refused(t, w.aerol.leaf(t, "orch-a2", JoinRoleServer), flat, "orch-a2")
	if code, reason, _ := post(aerolSrv, flat); code != http.StatusForbidden || reason != "role_pin" {
		t.Fatalf("Aerol's orchestrator rejoining after the swap = %d %q", code, reason)
	}
	out := joined(t, w.data.leaf(t, "gw-2", JoinRoleIngress), "gw-2", JoinRoleIngress)
	if leader.externalCAClusterID() != clusterID || out.ClusterID != clusterID {
		t.Fatalf("cluster id after the swap = %s / %s, want %s", leader.externalCAClusterID(), out.ClusterID, clusterID)
	}
}

func joinAttemptCount(result, reason string) int64 {
	if inner, ok := joinAttempts.Get(result).(*expvar.Map); ok {
		return expvarMapInt(inner, reason)
	}
	return 0
}

// TestPinsRefuseTheStart: New and NewAgent do not start on a pins file
// that refuses the node's own certificate, before any listener opens; a
// pinned agent starts, watches the file, and stops the watch on Close.
func TestPinsRefuseTheStart(t *testing.T) {
	skipRealRaftUnderSkew(t)
	if testing.Short() {
		t.Skip("starts a cluster node")
	}
	w := newPinWorld(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	// The data plane's sub-CA on the orchestrator list: neither node's own
	// certificate passes.
	wrong := w.pinsPath(t, cas(w.data), cas(w.aerol))

	cfg := testClusterConfig(t, "orch-1", true, nil, fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)), t.TempDir())
	cfg.ClusterExternalCA = true
	cfg.ClusterTLSDir = w.tlsDir(t, w.aerol.leaf(t, "orch-1", JoinRoleServer))
	cfg.ClusterCAPinsFile = wrong
	testClusterMu.Lock()
	_, err := New(cfg, logger, nil)
	testClusterMu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "cluster.New: cluster tls: this node's own certificate fails the ca pins file") {
		t.Fatalf("cluster.New = %v", err)
	}

	agentCfg := func(pins string) config.Config {
		c := testClusterConfig(t, "wkr-1", false, nil, fmt.Sprintf("http://127.0.0.1:%d", pickFreeTCPPort(t)), t.TempDir())
		c.NodeRole = config.NodeRoleWorker
		c.RaftBindAddr, c.RaftAdvertiseAddr = "", ""
		c.ClusterExternalCA = true
		c.ClusterTLSDir = w.tlsDir(t, w.data.leaf(t, "wkr-1", JoinRoleWorker))
		c.ClusterCAPinsFile = pins
		return c
	}
	testClusterMu.Lock()
	_, err = NewAgent(agentCfg(wrong), logger, nil)
	testClusterMu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "cluster.NewAgent: cluster tls: this node's own certificate fails the ca pins file") {
		t.Fatalf("cluster.NewAgent = %v", err)
	}

	testClusterMu.Lock()
	a, err := NewAgent(agentCfg(w.pinsPath(t, cas(w.aerol), cas(w.data))), logger, nil)
	testClusterMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	guardClusterConfig(t, &a.cfg)
	if a.caPinsStop == nil || !a.tls.pinned() {
		t.Fatal("a pinned agent has no pins watch")
	}
	if tr, ok := a.internalClient.Transport.(*http.Transport); !ok || tr.DialTLSContext == nil {
		t.Fatal("the agent's peer client is not tracked")
	}
	if a.dataPlane == nil {
		t.Fatal("a pinned agent does not bind its dials to workers and gateways to their roles")
	}
	if a.dataPlane.ingress.clients != &a.ingressClients || a.dataPlane.worker.clients == &a.ingressClients {
		t.Fatal("the data plane's gateway dials do not share the gateway calls' client cache (#2102)")
	}
	testClusterMu.Lock()
	defer testClusterMu.Unlock()
	_ = a.Close()
}
