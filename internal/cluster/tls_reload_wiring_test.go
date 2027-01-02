package cluster

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The wiring of #2797's reload: each place that trusts ca.crt, or hands
// it out, takes the copy in force, not the one read at boot. Each test
// below fails when one place is put back on the boot copy.

// reloadAuditRecorder is a recreator that keeps the upgrade audit records
// it is given.
type reloadAuditRecorder struct {
	mu  sync.Mutex
	evs []UpgradeAuditEvent
}

func (r *reloadAuditRecorder) RecreateSandbox(context.Context, string, models.CreateSandboxRequest, PlacementSecrets, map[int]ExposedPortRoute) error {
	return nil
}

func (r *reloadAuditRecorder) RecordClusterUpgrade(ev UpgradeAuditEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evs = append(r.evs, ev)
}

// waitAnchorRecord waits for one trust-anchor-reload record naming node.
func (r *reloadAuditRecorder) waitAnchorRecord(t *testing.T, node string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		for _, ev := range r.evs {
			if ev.Route == "trust-anchor-reload" && ev.NodeID == node {
				r.mu.Unlock()
				return
			}
		}
		r.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no trust-anchor-reload record for %s: the node's reload timer or its audit hook is not wired", node)
}

// After a renewal, every config, trust and hand-out takes the copy in
// force: the server and client configs (built later), a config built on
// the first renewed pool (it is this node's, so the second renewal swaps
// it), the sub-CA renewal's trust, the CA a join hands out, the join
// listener, and the node certificate renewer's check, which must pass
// once the boot copy has run out.
func TestTLSReloadEveryPlaceTakesTheCopyInForce(t *testing.T) {
	p := newAnchorPKI(t)
	old := p.root(time.Now().Add(3*time.Second), nil, nil)
	dir := p.anchorNode("node-a", old)
	ct, err := loadClusterTLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	boot := ct.roots()
	first := p.root(time.Now().Add(50*time.Hour), nil, nil)
	writeTLSFiles(t, dir, map[string][]byte{tlsCAFile: certsPEMOf(first)})
	if _, err := ct.certificateForHandshake(); err != nil || ct.roots() == boot {
		t.Fatalf("the first renewal was not taken: %v", err)
	}
	pool1 := ct.roots()

	// The configs built after it hold it.
	if got := ct.serverConfig().ClientCAs; got != pool1 {
		t.Fatal("serverConfig is built on another pool than the one in force")
	}
	if got := ct.clientConfig().RootCAs; got != pool1 {
		t.Fatal("clientConfig is built on another pool than the one in force")
	}

	// The sub-CA renewal checks against it, and a join hands it out.
	c := &Cluster{tls: ct}
	if tr, err := c.subCATrust(); err != nil || tr.roots != pool1 {
		t.Fatalf("subCATrust checks against another pool than the one in force: %v", err)
	}
	if _, caPEM, err := c.clusterCACert(); err != nil || !slices.Equal(caPEM, certsPEMOf(first)) {
		t.Fatalf("a join hands out another ca.crt than the one in force: %v", err)
	}

	// The join listener gives each connection the pool in force.
	js, err := startJoinServerWith("127.0.0.1:0", ct, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), joinServerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = js.Close() }()
	if _, ok := js.listener.(*rootsListener); !ok {
		t.Fatal("the join listener does not take the pool in force per connection")
	}

	// A config built on pool1 is this node's: the second renewal swaps it.
	cfg1 := &tls.Config{RootCAs: pool1, ClientCAs: pool1}
	second := p.root(time.Now().Add(100*time.Hour), nil, nil)
	writeTLSFiles(t, dir, map[string][]byte{tlsCAFile: certsPEMOf(second)})
	if _, err := ct.certificateForHandshake(); err != nil || ct.roots() == pool1 {
		t.Fatalf("the second renewal was not taken: %v", err)
	}
	if got := ct.withRoots(cfg1); got.RootCAs != ct.roots() || got.ClientCAs != ct.roots() {
		t.Fatal("a config on the first renewed pool kept it after the second renewal: that pool is not known as this node's")
	}

	// The renewer checks a renewed node certificate under the pool in
	// force: once the boot copy has run out, only that one passes.
	time.Sleep(time.Until(old.NotAfter) + 1500*time.Millisecond)
	certPEM, keyPEM := p.node("node-a", second, p.key)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	r := &certRenewer{tls: ct, nodeID: "node-a", logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, err := r.install(certPEM, leaf.PublicKey); err != nil {
		t.Fatalf("the renewer checked the renewed certificate under another pool than the one in force: %v", err)
	}
}

// A server and an agent that read their TLS files run the reload timer
// and write the audit record of a move, to the recreator attached after
// they started.
func TestTLSReloadWiredOnServersAndAgents(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a raft node")
	}
	p := newAnchorPKI(t)
	old := p.root(time.Now().Add(time.Hour), nil, nil)
	start := func() func() {
		prev := tlsReloadEvery
		tlsReloadEvery = 20 * time.Millisecond
		return func() { tlsReloadEvery = prev }
	}

	t.Run("server", func(t *testing.T) {
		dir := p.anchorNode("srv-1", old)
		restore := start()
		c, cleanup := newJoinTestCluster(t, "srv-1", true, nil, joinClusterOpts{mutate: func(cfg *config.Config) { cfg.ClusterTLSDir = dir }})
		restore()
		defer cleanup()
		if c.tlsReloadStop == nil {
			t.Fatal("a server that reads its TLS files runs no reload timer")
		}
		rec := &reloadAuditRecorder{}
		c.AttachRecreator(rec)
		writeTLSFiles(t, dir, map[string][]byte{tlsCAFile: certsPEMOf(p.root(time.Now().Add(100*time.Hour), nil, nil))})
		rec.waitAnchorRecord(t, "srv-1")
	})

	t.Run("agent", func(t *testing.T) {
		dir := p.anchorNode("wkr-1", old)
		cfg := testClusterConfig(t, "wkr-1", false, nil, "http://127.0.0.1:1", t.TempDir())
		cfg.NodeRole = config.NodeRoleWorker
		cfg.RaftBindAddr, cfg.RaftAdvertiseAddr = "", ""
		cfg.ClusterTLSDir = dir
		restore := start()
		testClusterMu.Lock()
		a, err := NewAgent(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
		testClusterMu.Unlock()
		restore()
		if err != nil {
			t.Fatal(err)
		}
		guardClusterConfig(t, &a.cfg)
		defer func() {
			testClusterMu.Lock()
			defer testClusterMu.Unlock()
			_ = a.Close()
		}()
		if a.tlsReloadStop == nil {
			t.Fatal("an agent that reads its TLS files runs no reload timer")
		}
		rec := &reloadAuditRecorder{}
		a.AttachRecreator(rec)
		writeTLSFiles(t, dir, map[string][]byte{tlsCAFile: certsPEMOf(p.root(time.Now().Add(100*time.Hour), nil, nil))})
		rec.waitAnchorRecord(t, "wkr-1")
	})
}
