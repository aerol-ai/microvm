package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/network/hostport"
	"github.com/aerol-ai/microvm/internal/routedns"
	"github.com/aerol-ai/microvm/internal/testport"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/models"
)

// wholeCaddy is a fake Caddy admin over a whole config tree. It counts
// /load separately from per-object writes, since each of either is a full
// reload in real Caddy.
type wholeCaddy struct {
	mu     sync.Mutex
	emu    http.RoundTripper
	loads  int
	writes int
	plugin bool // built with AerolVM's aerolvm_route plugin (caddymod/)
	// l4Plugin: built with the plugin's layer4 handler too. l4From is the
	// status read it first answers 200 on (0 or 1: the first), standing in
	// for a Caddy that comes up after sandboxd.
	l4Plugin bool
	l4From   int
	l4Gets   int
	// onWrite, when set, sees each config write before it is applied
	// (under mu: set it under mu too).
	onWrite func(*http.Request)
	// l4Down: the first l4Down status reads get no answer (the connection
	// closes), standing in for an edge whose admin API is not up yet.
	l4Down int
}

func (f *wholeCaddy) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.onWrite != nil && r.Method != http.MethodGet {
			f.onWrite(r)
		}
		if r.URL.Path == "/aerolvm/route-upstream" {
			if !f.plugin {
				http.NotFound(w, r)
			}
			return
		}
		if r.URL.Path == "/aerolvm/l4-route" {
			f.l4Gets++
			if f.l4Gets <= f.l4Down {
				if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
					_ = conn.Close()
				}
				return
			}
			if !f.l4Plugin || f.l4Gets < f.l4From {
				http.NotFound(w, r)
			}
			return
		}
		if r.URL.Path == "/load" {
			var root any
			if err := json.NewDecoder(r.Body).Decode(&root); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			f.loads++
			f.emu = caddy.NewConfigEmulator(root)
			return
		}
		if r.Method != http.MethodGet {
			f.writes++
		}
		resp, _ := f.emu.RoundTrip(r)
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})
}

func (f *wholeCaddy) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loads, f.writes
}

func (f *wholeCaddy) config(t *testing.T) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	resp, _ := f.emu.RoundTrip(httptest.NewRequest(http.MethodGet, "http://caddy/config/", nil))
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, resp.Body)
	return buf.String()
}

type recordingHostPorts struct {
	recordingTCPForwarder
	mu         sync.Mutex
	prunes     int
	reconciled []map[int]hostport.Target
	pruneErr   error
}

func (f *recordingHostPorts) PruneUnasserted() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prunes++
	return f.pruneErr
}

func (f *recordingHostPorts) Reconcile(desired map[int]hostport.Target) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reconciled = append(f.reconciled, desired)
	return nil
}

// freeLoopbackPort is an address free for TCP and UDP that the test binds
// later. testport keeps it from another socket in between.
func freeLoopbackPort(t *testing.T) string {
	t.Helper()
	return testport.UDPAddr(t)
}

const baseCaddyConfig = `{"apps":{"http":{"servers":{"srv0":{"routes":[
  {"@id":"api","match":[{"host":["sandbox.test"]}]},
  {"handle":[{"handler":"static_response","body":"Sandbox not found"}]}]}}}}}`

func newRoutingHarness(t *testing.T) (*Service, *wholeCaddy, *recordingHostPorts, IngressRoutingOptions) {
	t.Helper()
	svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{managed: map[string]*models.SandboxRuntimeState{}})
	svc.probeContainerPortFn = func(context.Context, string, int) error { return nil }
	var root any
	_ = json.Unmarshal([]byte(baseCaddyConfig), &root)
	fc := &wholeCaddy{emu: caddy.NewConfigEmulator(root)}
	server := httptest.NewServer(fc.handler())
	t.Cleanup(server.Close)
	svc.cfg.EnableCaddy = true
	svc.cfg.CaddyAdminURL = server.URL
	svc.cfg.CaddyServerID = "srv0"
	svc.cfg.Domain = "sandbox.test"
	svc.cfg.IngressProxyRouting = true
	svc.cfg.AutoReconcile = true
	svc.cfg.RouteDNSAddr = freeLoopbackPort(t)
	svc.caddy = caddy.New(config.Config{
		EnableCaddy: true, CaddyAdminURL: server.URL, CaddyServerID: "srv0",
		Domain: "sandbox.test", HTTPClientTimeout: 5 * time.Second,
	})
	fwd := &recordingHostPorts{}
	opts := IngressRoutingOptions{
		Static:       caddy.StaticRouteSpec{RouteDNSAddr: svc.cfg.RouteDNSAddr, RouterAddr: "127.0.0.1:21213", ToolboxPort: 2280, LocalIP: "127.0.0.1"},
		Forwarder:    fwd,
		RedirectAddr: "127.0.0.1:0",
		ProbeTimeout: 3 * time.Second,
	}
	return svc, fc, fwd, opts
}

// The whole flag-on / flag-off cycle on an owner:
//   - Engaging makes zero Caddy writes: the boot reconcile fills the table.
//   - Commit is ONE load.
//   - Lifecycle afterwards makes zero writes.
//   - Rollback is ONE load that restores the per-sandbox routes.
func TestIngressProxyRoutingOwnerCycle(t *testing.T) {
	svc, fc, fwd, opts := newRoutingHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	allow := true
	// A fixed ID, not a random one. About 1 random ID in 1,850 is all
	// decimal digits (CI drew sb-5530321697392958). Its root host then
	// fits the static map's {id}-{port} rule, so the responder answers
	// NXDOMAIN and Caddy takes the router (TestDerivedPort): the direct
	// answer checked below never comes.
	resp, err := svc.CreateSandboxWithID(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", AllowPublicTraffic: &allow}, "sb-0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fc.config(t), `"sandbox-`+resp.ID+`"`) {
		t.Fatal("flag-off create did not write its Caddy route (harness broken)")
	}
	// The runtime reports it running, as a real restart would find it.
	svc.docker.(*recordingRuntime).managed[resp.ID] = &models.SandboxRuntimeState{
		SandboxID: resp.ID, ContainerID: resp.ID, ContainerIP: "10.0.0.2", Status: models.SandboxStatusStarted,
	}
	_, writesBefore := fc.counts()

	r, err := svc.StartIngressProxyRouting(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	if err := svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Owner.Lookup(resp.ID + ".sandbox.test"); !ok {
		t.Fatal("the boot reconcile did not fill the owner table")
	}
	// The responder answers from it, as Caddy's dynamic upstream asks.
	addrs, err := directResolver(svc.cfg.RouteDNSAddr).LookupHost(ctx, resp.ID+".sandbox.test."+routedns.OwnerZone+".")
	if err != nil || len(addrs) != 1 || addrs[0] != "10.0.0.2" {
		t.Fatalf("responder answer = %v, %v", addrs, err)
	}
	if err := svc.CommitIngressProxyRouting(ctx, r, true); err != nil {
		t.Fatal(err)
	}
	loads, writes := fc.counts()
	if loads != 1 || writes != writesBefore {
		t.Fatalf("engage+commit: loads=%d writes=%d (before %d): want one load, no other write", loads, writes, writesBefore)
	}
	cfg := fc.config(t)
	if strings.Contains(cfg, `"sandbox-`+resp.ID+`"`) || !strings.Contains(cfg, caddy.StaticSandboxRouteID) {
		t.Fatalf("after commit the per-sandbox route must be gone and the static one present:\n%s", cfg)
	}
	if fwd.prunes != 1 {
		t.Fatalf("host-port prunes = %d, want 1 after a complete re-assert", fwd.prunes)
	}
	// The edge audit puts back what the commit installed (#1967): the owner
	// route alone on an owner.
	if st := svc.edgeStatic; st == nil || st.ingress || st.spec.RouterAddr != opts.Static.RouterAddr {
		t.Fatalf("edge audit routes after commit = %+v, want the owner route", st)
	}

	if _, err := svc.ExposePort(ctx, resp.ID, 8080, "http"); err != nil {
		t.Fatal(err)
	}
	if _, w := fc.counts(); w != writesBefore {
		t.Fatalf("expose under the flag wrote Caddy (%d writes)", w-writesBefore)
	}
	if _, ok := r.Owner.Lookup(resp.ID + "-8080.sandbox.test"); !ok {
		t.Fatal("expose under the flag missed the owner table")
	}

	r.Stop()
	if err := svc.RollbackIngressProxyRouting(ctx, fwd); err != nil {
		t.Fatal(err)
	}
	loads, writes = fc.counts()
	if loads != 2 || writes != writesBefore {
		t.Fatalf("rollback: loads=%d writes=%d: want one more load, no other write", loads, writes)
	}
	cfg = fc.config(t)
	if strings.Contains(cfg, caddy.StaticSandboxRouteID) ||
		!strings.Contains(cfg, `"sandbox-`+resp.ID+`"`) || !strings.Contains(cfg, `"sandbox-`+resp.ID+`-port-8080"`) {
		t.Fatalf("after rollback the per-sandbox routes must be back and the static one gone:\n%s", cfg)
	}
	if len(fwd.reconciled) != 1 || len(fwd.reconciled[0]) != 0 {
		t.Fatalf("rollback host-port reconcile = %v, want one empty reconcile", fwd.reconciled)
	}
	if _, isCaddy := svc.publicRoutes().(*caddy.Client); !isCaddy {
		t.Fatal("after rollback route writes must go to Caddy again")
	}
	if svc.edgeStatic != nil {
		t.Fatal("after rollback the edge audit would put the static route back")
	}
}

func TestCommitIngressProxyRoutingSkipsPruneAfterIncompleteReassert(t *testing.T) {
	svc, fc, fwd, opts := newRoutingHarness(t)
	ctx := context.Background()
	r, err := svc.StartIngressProxyRouting(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	if err := svc.CommitIngressProxyRouting(ctx, r, false); err != nil {
		t.Fatal(err)
	}
	if fwd.prunes != 0 {
		t.Fatal("pruned host-port rules after a failed boot reconcile (would cut live sessions)")
	}
	if loads, _ := fc.counts(); loads != 1 {
		t.Fatalf("loads = %d", loads)
	}

	fwd.pruneErr = errors.New("iptables gone")
	if err := svc.CommitIngressProxyRouting(ctx, r, true); err == nil {
		t.Fatal("want the prune error")
	}
	if err := svc.CommitIngressProxyRouting(ctx, nil, true); err != nil {
		t.Fatal(err)
	}
}

// The owner route looks up with the plugin when this Caddy has it, and with
// Caddy's stock source (IPv4 only) when it does not. Asking costs a read,
// never a write: commit stays one load either way.
func TestCommitIngressProxyRoutingPicksTheLookup(t *testing.T) {
	cases := []struct {
		name   string
		plugin bool
		want   []string
		absent string
	}{
		{"release Caddy with the plugin", true, []string{`"source":"aerolvm_route"`, `"fallback":"127.0.0.1:21213"`}, `"source":"a"`},
		{"Caddy without the plugin", false, []string{`"source":"a"`, `"versions":{"ipv4":true}`}, `aerolvm_route`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, fc, _, opts := newRoutingHarness(t)
			fc.plugin = tc.plugin
			ctx := context.Background()
			r, err := svc.StartIngressProxyRouting(ctx, opts)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Stop()
			if err := svc.CommitIngressProxyRouting(ctx, r, true); err != nil {
				t.Fatal(err)
			}
			if loads, writes := fc.counts(); loads != 1 || writes != 0 {
				t.Fatalf("loads=%d writes=%d, want one load and no other write", loads, writes)
			}
			cfg := fc.config(t)
			for _, want := range tc.want {
				if !strings.Contains(cfg, want) {
					t.Errorf("static route missing %s", want)
				}
			}
			if strings.Contains(cfg, tc.absent) {
				t.Errorf("static route has %s", tc.absent)
			}
			if t.Failed() {
				t.Logf("config:\n%s", cfg)
			}
		})
	}
}

func TestStartIngressProxyRoutingRefusals(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(*Service, *IngressRoutingOptions){
		"no caddy":       func(s *Service, _ *IngressRoutingOptions) { s.caddy = caddy.New(config.Config{}) },
		"no domain":      func(s *Service, _ *IngressRoutingOptions) { s.cfg.Domain = "" },
		"no reconcile":   func(s *Service, _ *IngressRoutingOptions) { s.cfg.AutoReconcile = false },
		"no forwarder":   func(_ *Service, o *IngressRoutingOptions) { o.Forwarder = nil },
		"bad redirect":   func(_ *Service, o *IngressRoutingOptions) { o.RedirectAddr = "256.0.0.1:x" },
		"responder addr": func(s *Service, _ *IngressRoutingOptions) { s.cfg.RouteDNSAddr = "256.0.0.1:53" },
		"probe times out": func(s *Service, o *IngressRoutingOptions) {
			o.ProbeTimeout = time.Nanosecond
			s.cfg.RouteDNSAddr = "127.0.0.1:1"
		},
		// The responder binds and answers (the harness gives it a free
		// port), but the timeout has passed before the first probe: no
		// probe may run past ProbeTimeout, so that one gets no time.
		"probe after the timeout": func(_ *Service, o *IngressRoutingOptions) {
			o.ProbeTimeout = time.Nanosecond
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			svc, _, _, opts := newRoutingHarness(t)
			mutate(svc, &opts)
			r, err := svc.StartIngressProxyRouting(ctx, opts)
			if err == nil {
				r.Stop()
				t.Fatal("want a refusal")
			}
			if r != nil {
				t.Fatal("a refusal returned a routing handle")
			}
			if _, isCaddy := svc.publicRoutes().(*caddy.Client); !isCaddy {
				t.Fatal("a refused engage swapped the route writer")
			}
		})
	}

	svc, _, _, opts := newRoutingHarness(t)
	svc.cfg.IngressProxyRouting = false
	if r, err := svc.StartIngressProxyRouting(ctx, opts); r != nil || err != nil {
		t.Fatalf("flag off: %v %v", r, err)
	}
	var nilRouting *IngressRouting
	nilRouting.Stop()
}

// Rollback with Caddy off still hands route writes back to Caddy.
func TestRollbackIngressProxyRoutingWithoutCaddy(t *testing.T) {
	svc, _, _, _ := newRoutingHarness(t)
	svc.setRouteWriter(noopRouteWriter{})
	svc.caddy = caddy.New(config.Config{})
	if err := svc.RollbackIngressProxyRouting(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if _, isCaddy := svc.publicRoutes().(*caddy.Client); !isCaddy {
		t.Fatal("writer not reset")
	}
}

// An ingress-only cluster node:
//   - Both resolver probes pass.
//   - The watcher's full view fills the index, and the responder answers
//     the SNI dial from it.
//   - Commit installs the tls-mux static routes and drops the
//     ingress-sni passthroughs in one load.
func TestIngressProxyRoutingIngressNode(t *testing.T) {
	svc, fc, fwd, opts := newRoutingHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.cfg.EnableCluster = true
	svc.cfg.NodeRole = "ingress"
	svc.cfg.AutoReconcile = false // not a worker: nothing to rebuild locally
	svc.caddy = caddy.New(config.Config{
		EnableCaddy: true, CaddyAdminURL: svc.cfg.CaddyAdminURL, CaddyServerID: "srv0",
		Domain: "sandbox.test", L4TLSListen: ":443", L4TLSFallback: "127.0.0.1:8443", HTTPClientTimeout: 5 * time.Second,
	})
	var root any
	_ = json.Unmarshal([]byte(`{"apps":{"http":{"servers":{"srv0":{"routes":[{"handle":[]}]}}},
	  "layer4":{"servers":{"tls-mux":{"routes":[
	    {"@id":"sandbox-old-ingress-sni","match":[{"tls":{"sni":["old.sandbox.test"]}}]},
	    {"handle":[{"handler":"proxy","upstreams":[{"dial":["127.0.0.1:8443"]}]}]}]}}}}}`), &root)
	fc.mu.Lock()
	fc.emu = caddy.NewConfigEmulator(root)
	fc.mu.Unlock()
	fw := &fakeWatcherCluster{Noop: cluster.NewNoop("ing-1", "", "")}
	svc.AttachCluster(fw)
	opts.SystemResolver = directResolver(svc.cfg.RouteDNSAddr) // as if ~rt.internal routes here

	r, err := svc.StartIngressProxyRouting(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	if r.Ingress == nil || !r.ClusterMode || r.SelfNodeID != "ing-1" {
		t.Fatalf("routing = %+v", r)
	}
	go fw.fn([]cluster.Placement{{SandboxID: "sb1", OwnerNodeID: "w-1", OwnerDataPlaneHost: "10.2.0.7", PublicTraffic: true}}, nil)
	if err := svc.CommitIngressProxyRouting(ctx, r, true); err != nil {
		t.Fatal(err)
	}
	addrs, err := directResolver(svc.cfg.RouteDNSAddr).LookupHost(ctx, "sb1.sandbox.test."+routedns.IngressZone+".")
	if err != nil || len(addrs) != 1 || addrs[0] != "10.2.0.7" {
		t.Fatalf("SNI dial answer = %v, %v; want the owner", addrs, err)
	}
	if loads, _ := fc.counts(); loads != 1 {
		t.Fatalf("loads = %d, want 1", loads)
	}
	cfg := fc.config(t)
	for _, want := range []string{caddy.StaticLoopbackRouteID, caddy.StaticApexSNIRouteID, caddy.StaticSNIRouteID, caddy.StaticSandboxRouteID} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("static route %s missing:\n%s", want, cfg)
		}
	}
	// The edge audit (#1967) puts the tls-mux routes back too.
	if st := svc.edgeStatic; st == nil || !st.ingress {
		t.Fatalf("edge audit routes after an ingress commit = %+v, want the tls-mux routes too", st)
	}
	if strings.Contains(cfg, "sandbox-old-ingress-sni") {
		t.Fatal("the ingress-sni passthrough survived the commit")
	}
	_ = fwd
}

// churnIngressCluster is a dedicated ingress's view of a cluster whose
// sandboxes come and go: the placement feed (for the route index) and the
// placement list (for ReconcileClusterIngress) are the same moving view.
type churnIngressCluster struct {
	fakeWatcherCluster
	mu   sync.Mutex
	view map[string]cluster.Placement
}

func (c *churnIngressCluster) snapshot() []cluster.Placement {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]cluster.Placement, 0, len(c.view))
	for _, p := range c.view {
		out = append(out, p)
	}
	return out
}

func (c *churnIngressCluster) Placements() []cluster.Placement { return c.snapshot() }

func (c *churnIngressCluster) PlacementsForShards(cluster.PlacementShardFilter) []cluster.Placement {
	return c.snapshot()
}

// PlacementViewForShards is the view the reconciler reads, with the
// version it is current to (cluster.Client).
func (c *churnIngressCluster) PlacementViewForShards(filter cluster.PlacementShardFilter) ([]cluster.Placement, uint64) {
	return c.PlacementsForShards(filter), c.PlacementVersion()
}

// put and drop change the view and stream the change, as a create or a
// destroy on some worker does.
func (c *churnIngressCluster) put(p cluster.Placement) {
	c.mu.Lock()
	c.view[p.SandboxID] = p
	c.mu.Unlock()
	if c.fn != nil {
		c.fn(nil, []cluster.PlacementChange{{SandboxID: p.SandboxID, Placement: &p}})
	}
}

func (c *churnIngressCluster) drop(id string) {
	c.mu.Lock()
	delete(c.view, id)
	c.mu.Unlock()
	if c.fn != nil {
		c.fn(nil, []cluster.PlacementChange{{SandboxID: id, Deleted: true}})
	}
}

// newChurnIngress is a dedicated ingress node (domain mode, tls-mux on :443)
// over a fake whole-config Caddy.
func newChurnIngress(t *testing.T) (*Service, *wholeCaddy, IngressRoutingOptions, *churnIngressCluster) {
	t.Helper()
	svc, fc, _, opts := newRoutingHarness(t)
	svc.cfg.EnableCluster = true
	svc.cfg.NodeRole = "ingress"
	svc.cfg.AutoReconcile = false // not a worker: nothing to rebuild locally
	svc.cfg.L4TLSListen = ":443"
	svc.cfg.L4TLSFallback = "127.0.0.1:8443"
	svc.caddy = caddy.New(config.Config{
		EnableCaddy: true, CaddyAdminURL: svc.cfg.CaddyAdminURL, CaddyServerID: "srv0",
		Domain: "sandbox.test", L4TLSListen: ":443", L4TLSFallback: "127.0.0.1:8443", HTTPClientTimeout: 5 * time.Second,
	})
	var root any
	_ = json.Unmarshal([]byte(`{"apps":{"http":{"servers":{"srv0":{"routes":[{"handle":[]}]}}},
	  "layer4":{"servers":{"tls-mux":{"listen":[":443"],"routes":[
	    {"@id":"tls-mux-fallback","handle":[{"handler":"proxy","upstreams":[{"dial":["127.0.0.1:8443"]}]}]}]}}}}}`), &root)
	fc.mu.Lock()
	fc.emu = caddy.NewConfigEmulator(root)
	fc.mu.Unlock()
	cl := &churnIngressCluster{
		fakeWatcherCluster: fakeWatcherCluster{Noop: cluster.NewNoop("ing-1", "", "")},
		view:               map[string]cluster.Placement{},
	}
	svc.AttachCluster(cl)
	opts.SystemResolver = directResolver(svc.cfg.RouteDNSAddr) // as if ~rt.internal routes here
	return svc, fc, opts, cl
}

// churnPlacement is a public sandbox on another node with an http and a tcp
// exposure: with per-sandbox routes, three ingress writes to add and three
// to remove.
func churnPlacement(i int) cluster.Placement {
	return cluster.Placement{
		SandboxID: fmt.Sprintf("sbc%d", i), OwnerNodeID: "w-1", OwnerDataPlaneHost: "10.2.0.7",
		PublicTraffic: true, ExposedPorts: map[int]string{8080: "http", 5432: "tcp"},
		ExposedPortRoutes: map[int]cluster.ExposedPortRoute{
			8080: {Protocol: "http"},
			5432: {Protocol: "tcp", HostPort: 40000 + i},
		},
		Version: uint64(100 + i),
	}
}

// The cluster-bank-flagship failure (UC-230 and UC-266, 2026-11-01) in unit
// form. A dedicated ingress serves every sandbox in the cluster, so with
// per-sandbox routes every create or destroy on ANY worker made it write
// Caddy, and every write reloaded Caddy's whole config, dropping new
// connections (pkg/caddy TestE2EIngressReloadChurn). With the flag engaged,
// the same churn reaches only the route index: the feed updates it, the
// reconcile passes (including the periodic live audit, and the layer4 repair
// every applied pass runs) read Caddy but never write it.
func TestIngressProxyRoutingClusterChurnMakesNoCaddyWrites(t *testing.T) {
	const churn = 12
	t.Run("flag on: zero writes, the index follows the churn", func(t *testing.T) {
		svc, fc, opts, cl := newChurnIngress(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		r, err := svc.StartIngressProxyRouting(ctx, opts)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Stop()
		go cl.fn([]cluster.Placement{}, nil) // the first snapshot: an empty cluster
		if err := svc.CommitIngressProxyRouting(ctx, r, true); err != nil {
			t.Fatal(err)
		}
		loads, writes := fc.counts()
		if loads != 1 {
			t.Fatalf("commit loads = %d, want 1", loads)
		}
		resolve := func(host string) string {
			addrs, _ := directResolver(svc.cfg.RouteDNSAddr).LookupHost(ctx, host+"."+routedns.IngressZone+".")
			return strings.Join(addrs, ",")
		}
		for i := range churn {
			p := churnPlacement(i)
			cl.put(p)
			if i == churn/2 {
				svc.ingressLastFullGCUnix.Store(0) // the live audit runs on this pass
			}
			if err := svc.ReconcileClusterIngress(ctx); err != nil {
				t.Fatalf("reconcile after create %d: %v", i, err)
			}
			if got := resolve(p.SandboxID + ".sandbox.test"); got != "10.2.0.7" {
				t.Fatalf("created %s resolves to %q, want the owner", p.SandboxID, got)
			}
			cl.drop(p.SandboxID)
			if err := svc.ReconcileClusterIngress(ctx); err != nil {
				t.Fatalf("reconcile after destroy %d: %v", i, err)
			}
			// Gone from the index: the local router answers (404).
			if got := resolve(p.SandboxID + ".sandbox.test"); got != opts.Static.LocalIP {
				t.Fatalf("destroyed %s resolves to %q, want the local router at %s", p.SandboxID, got, opts.Static.LocalIP)
			}
		}
		if l, w := fc.counts(); l != loads || w != writes {
			t.Fatalf("%d create/destroy pairs made %d Caddy loads and %d admin writes after commit, want 0 (each one reloads Caddy and drops new connections)", churn, l-loads, w-writes)
		}
	})

	// The control: the same churn on an ingress without the flag writes
	// Caddy on every step. Without it the zero above could mean the churn
	// never reached the ingress at all.
	t.Run("flag off: every churn step writes Caddy", func(t *testing.T) {
		svc, fc, _, cl := newChurnIngress(t)
		svc.cfg.IngressProxyRouting = false
		ctx := context.Background()
		_, before := fc.counts()
		for i := range churn {
			cl.put(churnPlacement(i))
			if err := svc.ReconcileClusterIngress(ctx); err != nil {
				t.Fatalf("reconcile after create %d: %v", i, err)
			}
			_, afterCreate := fc.counts()
			if afterCreate == before {
				t.Fatalf("create %d made no Caddy write without the flag; the control lost its signal", i)
			}
			cl.drop(churnPlacement(i).SandboxID)
			if err := svc.ReconcileClusterIngress(ctx); err != nil {
				t.Fatalf("reconcile after destroy %d: %v", i, err)
			}
			_, afterDestroy := fc.counts()
			if afterDestroy == afterCreate {
				t.Fatalf("destroy %d made no Caddy write without the flag; the control lost its signal", i)
			}
			before = afterDestroy
		}
	})
}

// #1997: a Kubernetes gateway (cluster mode, ingress role) has no system
// resolver route for rt.internal: its only nameserver is the cluster DNS.
// With the plugin's layer4 handler it engages anyway, at once, and the SNI
// route asks the responder itself. Without the handler, the old probe and
// route stay as they were.
func TestIngressProxyRoutingGatewayDial(t *testing.T) {
	cases := []struct {
		name        string
		ingress     bool
		l4Plugin    bool
		l4From      int  // the status read Caddy first answers 200 on
		systemRoute bool // the system resolver routes rt.internal here
		// A chart gateway: SB_INGRESS_DIAL=aerolvm_route and
		// SB_HOSTPORT_FORWARDING=false (no forwarder at all).
		dialOnly     bool
		noForwarder  bool
		l4Down       int
		wantFast     bool // a refusal well inside the probe timeout
		wantEngaged  bool
		wantL4       bool
		wantL4Asked  bool
		probeTimeout time.Duration
	}{
		{name: "a Kubernetes gateway with the release Caddy", ingress: true, l4Plugin: true, wantEngaged: true, wantL4: true, wantL4Asked: true},
		{name: "a Caddy that comes up after sandboxd", ingress: true, l4Plugin: true, l4From: 3, wantEngaged: true, wantL4: true, wantL4Asked: true},
		{name: "a machine install with the release Caddy", ingress: true, l4Plugin: true, systemRoute: true, wantEngaged: true, wantL4: true, wantL4Asked: true},
		{name: "a machine install with a Caddy without the handler", ingress: true, systemRoute: true, wantEngaged: true, wantL4Asked: true},
		{name: "a gateway with a Caddy without the handler", ingress: true, wantL4Asked: true, probeTimeout: 300 * time.Millisecond},
		{name: "a worker never asks", l4Plugin: true, wantEngaged: true},
		{name: "a chart gateway: the handler only, no kernel forwarder", ingress: true, l4Plugin: true, dialOnly: true, noForwarder: true, wantEngaged: true, wantL4: true, wantL4Asked: true},
		{name: "a chart gateway whose edge answers late", ingress: true, l4Plugin: true, l4Down: 3, dialOnly: true, noForwarder: true, wantEngaged: true, wantL4: true, wantL4Asked: true},
		// The system resolver would pass here: the handler-only dial never
		// asks it, and the refusal comes at once, not after the timeout.
		{name: "a chart gateway whose edge lacks the handler", ingress: true, systemRoute: true, dialOnly: true, noForwarder: true, wantL4Asked: true, wantFast: true},
		{name: "a chart gateway whose edge never answers", ingress: true, l4Plugin: true, l4Down: 1 << 30, dialOnly: true, noForwarder: true, wantL4Asked: true, probeTimeout: 500 * time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, fc, fwd, opts := newRoutingHarness(t)
			ctx := context.Background()
			fc.l4Plugin, fc.l4From, fc.l4Down = tc.l4Plugin, tc.l4From, tc.l4Down
			if tc.dialOnly {
				svc.cfg.IngressDial = config.IngressDialL4Route
			}
			if tc.noForwarder {
				svc.cfg.HostPortForwardingOff = true
				opts.Forwarder = nil
			}
			opts.ProbeTimeout = 30 * time.Second
			if tc.probeTimeout > 0 {
				opts.ProbeTimeout = tc.probeTimeout
			}
			opts.SystemResolver = directResolver("127.0.0.1:1") // the cluster DNS: never the responder
			if tc.systemRoute {
				opts.SystemResolver = directResolver(svc.cfg.RouteDNSAddr)
			}
			if tc.ingress {
				svc.cfg.EnableCluster = true
				svc.cfg.NodeRole = "ingress"
				svc.cfg.AutoReconcile = false
				svc.caddy = caddy.New(config.Config{
					EnableCaddy: true, CaddyAdminURL: svc.cfg.CaddyAdminURL, CaddyServerID: "srv0",
					Domain: "sandbox.test", L4TLSListen: ":443", L4TLSFallback: "127.0.0.1:8443", HTTPClientTimeout: 5 * time.Second,
				})
				var root any
				_ = json.Unmarshal([]byte(`{"apps":{"http":{"servers":{"srv0":{"routes":[{"handle":[]}]}}},
				  "layer4":{"servers":{"tls-mux":{"routes":[
				    {"handle":[{"handler":"proxy","upstreams":[{"dial":["127.0.0.1:8443"]}]}]}]}}}}}`), &root)
				fc.mu.Lock()
				fc.emu = caddy.NewConfigEmulator(root)
				fc.mu.Unlock()
				svc.AttachCluster(cluster.NewNoop("gw-1", "", ""))
			}

			start := time.Now()
			r, err := svc.StartIngressProxyRouting(ctx, opts)
			took := time.Since(start)
			fc.mu.Lock()
			asked := fc.l4Gets
			fc.mu.Unlock()
			if (asked > 0) != tc.wantL4Asked {
				t.Fatalf("Caddy asked for the handler %d times, want asked = %v", asked, tc.wantL4Asked)
			}
			if !tc.wantEngaged {
				if err == nil {
					r.Stop()
					t.Fatal("engaged, want a refusal")
				}
				if tc.wantFast && took > 5*time.Second {
					t.Fatalf("the refusal took %v, want it at once", took)
				}
				if !strings.Contains(err.Error(), "release Caddy") {
					t.Fatalf("refusal %q does not say the release Caddy fixes it", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			defer r.Stop()
			// The old wait was the whole probe timeout, 60s by default.
			if took > 10*time.Second {
				t.Fatalf("engaging took %v", took)
			}
			if tc.l4From > 0 && asked < tc.l4From {
				t.Fatalf("engaged after %d status reads, before Caddy had the handler", asked)
			}
			if r.l4Route != tc.wantL4 {
				t.Fatalf("l4Route = %v, want %v", r.l4Route, tc.wantL4)
			}
			if err := svc.CommitIngressProxyRouting(ctx, r, true); err != nil {
				t.Fatal(err)
			}
			// No forwarder: the commit prunes nothing (the harness forwarder
			// was not passed, so it must stay untouched).
			fwd.mu.Lock()
			prunes := fwd.prunes
			fwd.mu.Unlock()
			if tc.noForwarder != (prunes == 0) {
				t.Fatalf("prunes = %d with no forwarder %v", prunes, tc.noForwarder)
			}
			if !tc.ingress {
				return
			}
			cfg := fc.config(t)
			hasL4 := strings.Contains(cfg, `"handler":"aerolvm_route"`) && strings.Contains(cfg, `{l4.aerolvm_route.upstream}`)
			hasSystem := strings.Contains(cfg, `{l4.tls.server_name}.rt.internal:443`)
			if hasL4 != tc.wantL4 || hasSystem == tc.wantL4 || !strings.Contains(cfg, caddy.StaticSNIRouteID) {
				t.Fatalf("SNI route: handler %v, system dial %v; want handler %v\n%s", hasL4, hasSystem, tc.wantL4, cfg)
			}
			// The edge audit (#1967) puts back the same shape.
			if st := svc.edgeStatic; st == nil || st.spec.L4Route != tc.wantL4 {
				t.Fatalf("edge audit spec = %+v, want L4Route %v", st, tc.wantL4)
			}
		})
	}
}

// No change feed (and a first snapshot that never arrives): the index
// falls back to on-miss reads, and commit still goes ahead after the
// bounded wait.
func TestIngressProxyRoutingIngressWithoutFeed(t *testing.T) {
	svc, fc, _, opts := newRoutingHarness(t)
	ctx := context.Background()
	svc.cfg.EnableCluster = true
	svc.cfg.NodeRole = "ingress"
	svc.AttachCluster(cluster.NewNoop("ing-2", "", ""))
	opts.SystemResolver = directResolver(svc.cfg.RouteDNSAddr)
	r, err := svc.StartIngressProxyRouting(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	if err := svc.CommitIngressProxyRouting(ctx, r, true); err != nil {
		t.Fatal(err)
	}
	if loads, _ := fc.counts(); loads != 1 {
		t.Fatalf("loads = %d", loads)
	}

	// The system resolver not routing the zone: refused.
	svc2, _, _, opts2 := newRoutingHarness(t)
	svc2.cfg.EnableCluster = true
	svc2.cfg.NodeRole = "ingress"
	svc2.AttachCluster(cluster.NewNoop("ing-3", "", ""))
	opts2.ProbeTimeout = 200 * time.Millisecond
	opts2.SystemResolver = directResolver("127.0.0.1:1")
	if r2, err := svc2.StartIngressProxyRouting(ctx, opts2); err == nil {
		r2.Stop()
		t.Fatal("want a refusal when *.rt.internal isn't routed to the responder")
	}

	// A snapshot that never comes: commit waits out ProbeTimeout, then goes on.
	svc3, fc3, _, opts3 := newRoutingHarness(t)
	svc3.cfg.EnableCluster = true
	svc3.cfg.NodeRole = "ingress"
	svc3.AttachCluster(&fakeWatcherCluster{Noop: cluster.NewNoop("ing-4", "", "")})
	opts3.SystemResolver = directResolver(svc3.cfg.RouteDNSAddr)
	opts3.ProbeTimeout = 300 * time.Millisecond
	r3, err := svc3.StartIngressProxyRouting(ctx, opts3)
	if err != nil {
		t.Fatal(err)
	}
	defer r3.Stop()
	if err := svc3.CommitIngressProxyRouting(ctx, r3, true); err != nil {
		t.Fatal(err)
	}
	if loads, _ := fc3.counts(); loads != 1 {
		t.Fatalf("loads = %d", loads)
	}
	cctx, ccancel := context.WithCancel(ctx)
	ccancel()
	svc4, _, _, opts4 := newRoutingHarness(t)
	svc4.cfg.EnableCluster = true
	svc4.cfg.NodeRole = "ingress"
	svc4.AttachCluster(&fakeWatcherCluster{Noop: cluster.NewNoop("ing-5", "", "")})
	opts4.SystemResolver = directResolver(svc4.cfg.RouteDNSAddr)
	r4, err := svc4.StartIngressProxyRouting(ctx, opts4)
	if err != nil {
		t.Fatal(err)
	}
	defer r4.Stop()
	if err := svc4.CommitIngressProxyRouting(cctx, r4, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestRollbackIngressProxyRoutingIngressAndFailures(t *testing.T) {
	ctx := context.Background()
	svc, fc, fwd, _ := newRoutingHarness(t)
	svc.cfg.EnableCluster = true
	svc.cfg.NodeRole = "ingress"
	svc.AttachCluster(cluster.NewNoop("ing-r", "", ""))
	if err := svc.RollbackIngressProxyRouting(ctx, fwd); err != nil {
		t.Fatal(err)
	}
	if _, writes := fc.counts(); writes != 0 {
		t.Fatalf("ingress rollback wrote Caddy directly (%d writes)", writes)
	}
	if len(fwd.reconciled) != 1 {
		t.Fatal("host-port rules not removed")
	}

	// Caddy unreachable: the batch can't even read the config.
	svc2, _, _, _ := newRoutingHarness(t)
	svc2.caddy = caddy.New(config.Config{EnableCaddy: true, CaddyAdminURL: "http://127.0.0.1:1", Domain: "sandbox.test", HTTPClientTimeout: time.Second})
	if err := svc2.RollbackIngressProxyRouting(ctx, nil); err == nil {
		t.Fatal("want the batch error")
	}
	// Commit's batch failing is surfaced too.
	r := &IngressRouting{opts: IngressRoutingOptions{Forwarder: &recordingHostPorts{}}, indexSynced: make(chan struct{})}
	if err := svc2.CommitIngressProxyRouting(ctx, r, true); err == nil {
		t.Fatal("want the commit batch error")
	}
}

// Live finding: bootstrap restarts sandboxd back to back, and the previous
// process can still hold the responder port. Engage must wait for it, not
// refuse (a refusal left every node of a live cluster off the flag).
func TestStartIngressProxyRoutingRetriesTheResponderBind(t *testing.T) {
	svc, _, _, opts := newRoutingHarness(t)
	held, err := net.ListenPacket("udp", svc.cfg.RouteDNSAddr)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(600 * time.Millisecond) // the predecessor exits
		_ = held.Close()
	}()
	r, err := svc.StartIngressProxyRouting(context.Background(), opts)
	if err != nil {
		t.Fatalf("engage refused while the port was briefly held: %v", err)
	}
	r.Stop()
}
