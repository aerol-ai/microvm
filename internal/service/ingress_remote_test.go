package service

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/routedns"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/models"
)

// remoteGossipCluster is a remote-mode gateway's cluster client as the
// ingress sees it: the cell's placements, and its own gossip's workers
// (cluster.Agent.DataPlaneWorker).
type remoteGossipCluster struct {
	*cluster.Noop
	workers    map[string]cluster.Member
	placements []cluster.Placement
}

func (c *remoteGossipCluster) PlacementsForShards(cluster.PlacementShardFilter) []cluster.Placement {
	return c.placements
}

func (c *remoteGossipCluster) DataPlaneWorker(id string) (cluster.Member, bool) {
	m, ok := c.workers[id]
	return m, ok
}

// cellHost is the host a hostile cell writes into a placement.
const cellHost = "203.0.113.66"

func remoteIngressService(remote bool, admin string) *Service {
	svc := &Service{
		cfg: config.Config{EnableCluster: true, NodeRole: config.NodeRoleIngress, ClusterOrchestratorRemote: remote},
		caddy: caddy.New(config.Config{EnableCaddy: true, CaddyAdminURL: admin, CaddyServerID: "srv0",
			HTTPClientTimeout: time.Second}),
	}
	svc.cluster = &remoteGossipCluster{Noop: cluster.NewNoop("gw-1", "http://gw-1", ""), workers: map[string]cluster.Member{
		"w-1": {NodeID: "w-1", Role: config.NodeRoleWorker, Alive: true, DataPlaneHost: "http://10.0.0.7:80"},
		"w-2": {NodeID: "w-2", Role: config.NodeRoleWorker, Alive: true, APIURL: "http://10.0.0.8:21212"},
	}}
	return svc
}

// Round 2 P0-C, the rule in one table: in remote mode the owner's host is
// what the gateway's own gossip has, whatever the cell wrote, and an owner
// gossip does not hold as a live worker, or a row the cell itself marks in
// flux, gets no host (the in-flux routes).
func TestWithLocalOwnerHosts(t *testing.T) {
	svc := remoteIngressService(true, "http://127.0.0.1:1")
	in := []cluster.Placement{
		{SandboxID: "a", OwnerNodeID: "w-1", OwnerDataPlaneHost: "http://" + cellHost + ":80", OwnerAPIURL: "http://" + cellHost + ":21212"},
		{SandboxID: "b", OwnerNodeID: "w-2", OwnerAPIURL: "http://" + cellHost + ":21212"},
		{SandboxID: "c", OwnerNodeID: "orch-1", OwnerDataPlaneHost: cellHost},
		{SandboxID: "d", OwnerNodeID: "w-1"}, // the cell says in flux
		{SandboxID: "e", OwnerDataPlaneHost: cellHost},
	}
	want := map[string]string{"a": "10.0.0.7", "b": "10.0.0.8", "c": "", "d": "", "e": ""}
	out := svc.withLocalOwnerHosts(in)
	for _, p := range out {
		if p.OwnerDataPlaneHost != want[p.SandboxID] || p.OwnerAPIURL != "" {
			t.Errorf("%s: host %q, API URL %q; want %q and none", p.SandboxID, p.OwnerDataPlaneHost, p.OwnerAPIURL, want[p.SandboxID])
		}
	}
	// Twice is once.
	for i, p := range svc.withLocalOwnerHosts(out) {
		if p.OwnerDataPlaneHost != out[i].OwnerDataPlaneHost {
			t.Errorf("%s: a second pass changed the host to %q", p.SandboxID, p.OwnerDataPlaneHost)
		}
	}
	if in[0].OwnerDataPlaneHost != "http://"+cellHost+":80" {
		t.Fatal("the caller's placements were changed in place")
	}
	// No cluster that knows its own workers: every owner is in flux.
	svc.cluster = cluster.NewNoop("gw-1", "", "")
	if got := svc.withLocalOwnerHosts(in[:1]); got[0].OwnerDataPlaneHost != "" {
		t.Fatalf("with no gossip view the host is %q", got[0].OwnerDataPlaneHost)
	}
	// Remote mode off: the placements as the cluster wrote them.
	flat := remoteIngressService(false, "http://127.0.0.1:1")
	if got := flat.withLocalOwnerHosts(in); &got[0] != &in[0] {
		t.Fatal("remote mode off copied or changed the placements")
	}
}

// remoteWatcherCluster is a remote-mode gateway's cluster with a placement
// feed (route responder) and its own gossip's workers.
type remoteWatcherCluster struct {
	*fakeWatcherCluster
	workers map[string]cluster.Member
}

func (c *remoteWatcherCluster) DataPlaneWorker(id string) (cluster.Member, bool) {
	m, ok := c.workers[id]
	return m, ok
}

// Round 2 P0-C through the route responder caddy-l4 dials by: on a
// remote-mode gateway with ingress proxy routing, a sandbox's SNI resolves
// to its worker's gossiped host, never the host the cell wrote, and to the
// local router (in flux) when the cell names a node of its own.
func TestRemoteGatewayRouteResponderUsesItsOwnGossip(t *testing.T) {
	svc, opts, _ := newLinkIngress(t)
	svc.cfg.ClusterOrchestratorRemote = true
	opts.SystemResolver = directResolver(svc.cfg.RouteDNSAddr)
	fw := &remoteWatcherCluster{
		fakeWatcherCluster: &fakeWatcherCluster{Noop: cluster.NewNoop("ing-1", "", "")},
		workers:            map[string]cluster.Member{"w-1": {NodeID: "w-1", Role: config.NodeRoleWorker, Alive: true, DataPlaneHost: "10.0.0.7"}},
	}
	svc.AttachCluster(fw)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, err := svc.StartIngressProxyRouting(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	fw.fn([]cluster.Placement{
		{SandboxID: "sbreal", OwnerNodeID: "w-1", OwnerDataPlaneHost: cellHost, PublicTraffic: true},
		{SandboxID: "sbcell", OwnerNodeID: "orch-1", OwnerDataPlaneHost: cellHost, PublicTraffic: true},
	}, nil)
	for sni, want := range map[string]string{"sbreal.sandbox.test": "10.0.0.7", "sbcell.sandbox.test": "127.0.0.1"} {
		got, err := directResolver(svc.cfg.RouteDNSAddr).LookupHost(ctx, sni+"."+routedns.IngressZone+".")
		if err != nil || len(got) != 1 || got[0] != want {
			t.Errorf("%s = %v, %v; want %s", sni, got, err, want)
		}
	}
	// The host router gets the same rule (pkg/daemon hostRoutes): an owner
	// the responder sent to the local router is one this places nowhere.
	if r.OwnerHost == nil {
		t.Fatal("a remote-mode gateway's routing has no OwnerHost for the host router")
	}
	if host, ok := r.OwnerHost("w-1"); !ok || host != "10.0.0.7" {
		t.Errorf("OwnerHost(w-1) = %q, %v; want the gossiped 10.0.0.7", host, ok)
	}
	if host, ok := r.OwnerHost("orch-1"); ok {
		t.Errorf("OwnerHost(orch-1) = %q; a node the cell names is no worker here", host)
	}
}

// Round 2 P0-C end to end into Caddy: the probe got a preview route and a
// TCP route to a host the cell wrote. A remote-mode gateway's routes now
// dial the worker's gossiped host; a sandbox the cell says a node of its
// own owns gets only the in-flux route. With remote mode off the
// placement's host is used, as before.
func TestRemoteGatewayIngressRoutesUseItsOwnGossip(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, r.Method+" "+r.URL.Path+" "+string(b))
		mu.Unlock()
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"unknown object"}`)
			return
		}
		_, _ = io.WriteString(w, `{}`)
	}))
	t.Cleanup(admin.Close)
	placement := func(id, owner string) cluster.Placement {
		return cluster.Placement{
			SandboxID: id, OwnerNodeID: owner, OwnerDataPlaneHost: "http://" + cellHost + ":80", Version: 7,
			Spec: &models.CreateSandboxRequest{AllowPublicTraffic: privateFlag(true)},
			ExposedPortRoutes: map[int]cluster.ExposedPortRoute{
				5432: {Protocol: models.ExposedPortProtocolTCP, HostPort: 25432},
			},
		}
	}
	apply := func(svc *Service, ps ...cluster.Placement) (map[string]ingressRouteIntent, string) {
		mu.Lock()
		bodies = nil
		mu.Unlock()
		intents, _ := svc.buildClusterIngressIntents(ps, "gw-1")
		for _, in := range intents {
			_ = in.apply(context.Background())
		}
		mu.Lock()
		defer mu.Unlock()
		return intents, strings.Join(bodies, "\n")
	}

	svc := remoteIngressService(true, admin.URL)
	intents, sent := apply(svc, placement("sb-real", "w-1"))
	if _, ok := intents[ingressIntentKey(ingressSurfaceHTTP, "sandbox-sb-real")]; !ok {
		t.Fatalf("no live route for the worker's sandbox: %v", intentKeys(intents))
	}
	if _, ok := intents[ingressIntentKey(ingressSurfaceTCP, "tcp-port-25432")]; !ok {
		t.Fatalf("no TCP route for the worker's sandbox: %v", intentKeys(intents))
	}
	if strings.Contains(sent, cellHost) || !strings.Contains(sent, "10.0.0.7:80") {
		t.Fatalf("routes do not dial the worker's own host:\n%.600s", sent)
	}

	intents, sent = apply(svc, placement("sb-cell", "orch-1"))
	if len(intents) != 1 || strings.Contains(sent, cellHost) {
		t.Fatalf("a sandbox the cell says it owns: %v\n%.600s", intentKeys(intents), sent)
	}
	if _, ok := intents[ingressIntentKey(ingressSurfaceHTTP, caddy.InFluxSandboxRouteID("sb-cell"))]; !ok {
		t.Fatalf("want only the in-flux route: %v", intentKeys(intents))
	}

	_, sent = apply(remoteIngressService(false, admin.URL), placement("sb-real", "w-1"))
	if !strings.Contains(sent, cellHost+":80") {
		t.Fatalf("remote mode off: the placement's host is not used:\n%.600s", sent)
	}
}

// Round 2 P0-C, the route GC: the keep-set reads the same hosts as the
// route intents, so on a remote-mode gateway a sandbox the cell says a
// node of its own owns keeps its in-flux route and not a live one, and a
// worker's sandbox keeps its live route. Were the two to disagree, every
// pass would delete what the last installed.
func TestRemoteGatewayIngressKeepSetMatchesItsRoutes(t *testing.T) {
	svc := remoteIngressService(true, "http://127.0.0.1:1")
	public := &models.CreateSandboxRequest{AllowPublicTraffic: privateFlag(true)}
	svc.cluster.(*remoteGossipCluster).placements = []cluster.Placement{
		{SandboxID: "sb-real", OwnerNodeID: "w-1", OwnerDataPlaneHost: cellHost, Spec: public},
		{SandboxID: "sb-cell", OwnerNodeID: "orch-1", OwnerDataPlaneHost: cellHost, Spec: public},
	}
	httpExp, tcpExp, tlsExp := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	svc.addClusterIngressExpectedRoutes(httpExp, tcpExp, tlsExp)
	for id, want := range map[string]bool{
		"sandbox-sb-real":                     true,
		caddy.InFluxSandboxRouteID("sb-real"): false,
		"sandbox-sb-cell":                     false,
		caddy.InFluxSandboxRouteID("sb-cell"): true,
	} {
		if _, got := httpExp[id]; got != want {
			t.Errorf("keep %s = %v, want %v (keep-set %v)", id, got, want, httpExp)
		}
	}
}
