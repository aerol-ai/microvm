package ingressproxy

import (
	"bytes"
	"expvar"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/routedns"
	"github.com/aerol-ai/microvm/internal/scaleobs"
)

func newRouterHandler(res PortResolver, hosts *HostRoutes) http.Handler {
	return newRouterHandlerLog(res, hosts, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func newRouterHandlerLog(res PortResolver, hosts *HostRoutes, logger *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	RegisterRoutes(mux, Deps{
		Resolver:       res,
		Logger:         logger,
		MaxBufferBytes: 1 << 20,
		Hosts:          hosts,
	})
	return mux
}

// misdirectedRise is how much each key of aerolvm_ingress_misdirected_total
// rose while fn ran. It reads the map by its published name, as the
// /v1/metrics exporter does, so a renamed or unpublished map fails here.
func misdirectedRise(t *testing.T, fn func()) map[string]int64 {
	t.Helper()
	read := func() map[string]int64 {
		published, ok := expvar.Get("aerolvm_ingress_misdirected_total").(*expvar.Map)
		if !ok {
			t.Fatal("aerolvm_ingress_misdirected_total is not a published expvar map")
		}
		m := map[string]int64{}
		published.Do(func(kv expvar.KeyValue) { m[kv.Key] = scaleobs.IntValue(kv.Value) })
		return m
	}
	before := read()
	fn()
	rose := map[string]int64{}
	for k, v := range read() {
		if d := v - before[k]; d != 0 {
			rose[k] = d
		}
	}
	return rose
}

func do(h http.Handler, host, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = host
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

// An owner-table hit (wake, masked, mediator) serves through the same wake
// proxy as the path route: the original path goes upstream.
func TestHostRouterOwnerHitServesThroughTheWakeProxy(t *testing.T) {
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_, _ = io.WriteString(w, "sandbox")
	}))
	defer upstream.Close()
	res := &fakeResolver{target: upstream.URL, started: true}
	owner := routedns.NewOwnerTable()
	owner.Set("sb1-8080.d.test", routedns.OwnerTarget{State: routedns.TargetWake, SandboxID: "sb1", GuestPort: 8080})
	h := newRouterHandler(res, &HostRoutes{Owner: owner, ClusterMode: true})

	rr := do(h, "SB1-8080.d.test:443", "/api/items")
	if rr.Code != http.StatusOK || rr.Body.String() != "sandbox" {
		t.Fatalf("owner hit: %d %q", rr.Code, rr.Body.String())
	}
	if res.lastID != "sb1" || res.lastPrt != 8080 || gotPath != "/api/items" {
		t.Fatalf("resolved %s:%d path %q, want sb1:8080 /api/items", res.lastID, res.lastPrt, gotPath)
	}
}

func TestHostRouterAnswers(t *testing.T) {
	owner := routedns.NewOwnerTable()
	owner.Set("moving.d.test", routedns.OwnerTarget{State: routedns.TargetInFlux, SandboxID: "mv", GuestPort: 2280})
	owner.Set("broken.d.test", routedns.OwnerTarget{State: routedns.TargetRouter}) // no id/port
	ingress := routedns.NewIngressIndex()
	ingress.Replace([]cluster.Placement{
		{SandboxID: "remote", OwnerNodeID: "w2", OwnerDataPlaneHost: "10.0.0.2", PublicTraffic: true},
		{SandboxID: "mine", OwnerNodeID: "self", OwnerDataPlaneHost: "10.0.0.1", PublicTraffic: true},
		{SandboxID: "priv", OwnerNodeID: "w2", OwnerDataPlaneHost: "10.0.0.2"},
		{SandboxID: "orph", OwnerDataPlaneHost: "10.0.0.3", PublicTraffic: true},
	}, "d.test")

	// misdirect is the aerolvm_ingress_misdirected_total key a 421 adds 1
	// to, and owner the node its debug line names (none without an index).
	// Every other answer adds nothing and logs no 421 line.
	tests := []struct {
		name      string
		hosts     *HostRoutes
		host      string
		want      int
		retry     bool
		misdirect string
		owner     string
	}{
		{"owner in flux", &HostRoutes{Owner: owner}, "moving.d.test", http.StatusServiceUnavailable, true, "", ""},
		{"owner entry without a target", &HostRoutes{Owner: owner}, "broken.d.test", http.StatusNotFound, false, "", ""},
		{"ingress: owned elsewhere (coalescing)", &HostRoutes{Owner: owner, Ingress: ingress, SelfNodeID: "self"}, "remote.d.test", http.StatusMisdirectedRequest, false, "owned_elsewhere", "w2"},
		{"ingress: owned here, no route", &HostRoutes{Owner: owner, Ingress: ingress, SelfNodeID: "self"}, "mine.d.test", http.StatusNotFound, false, "", ""},
		{"ingress: private", &HostRoutes{Ingress: ingress, SelfNodeID: "self"}, "priv.d.test", http.StatusNotFound, false, "", ""},
		{"ingress: in flux", &HostRoutes{Ingress: ingress, SelfNodeID: "self"}, "orph.d.test", http.StatusServiceUnavailable, true, "", ""},
		{"ingress: unknown (full index)", &HostRoutes{Ingress: ingress, SelfNodeID: "self", ClusterMode: true}, "ghost.d.test", http.StatusNotFound, false, "", ""},
		{"worker in a cluster: bounce", &HostRoutes{Owner: owner, ClusterMode: true}, "ghost.d.test", http.StatusMisdirectedRequest, false, "not_held", ""},
		{"single-node: not found", &HostRoutes{Owner: owner}, "ghost.d.test", http.StatusNotFound, false, "", ""},
		{"empty host", &HostRoutes{Owner: owner, ClusterMode: true}, "", http.StatusNotFound, false, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			h := newRouterHandlerLog(&fakeResolver{}, tc.hosts, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			var rr *httptest.ResponseRecorder
			rose := misdirectedRise(t, func() { rr = do(h, tc.host, "/") })
			wantRise := map[string]int64{}
			wantLine := ""
			if tc.misdirect != "" {
				wantRise[tc.misdirect] = 1
				wantLine = `msg="ingress host answered 421" host=` + tc.host + " reason=" + tc.misdirect
				if tc.owner != "" {
					wantLine += " owner_node=" + tc.owner
				}
				wantLine += "\n"
			}
			if !maps.Equal(rose, wantRise) {
				t.Fatalf("aerolvm_ingress_misdirected_total rose by %v, want %v", rose, wantRise)
			}
			got := logs.String()
			if wantLine == "" && strings.Contains(got, "answered 421") || wantLine != "" && !strings.HasSuffix(got, wantLine) {
				t.Fatalf("log = %q, want a 421 line ending %q", got, wantLine)
			}
			if rr.Code != tc.want {
				t.Fatalf("status = %d, want %d (body %s)", rr.Code, tc.want, rr.Body.String())
			}
			if tc.retry && rr.Header().Get("Retry-After") != "2" {
				t.Fatal("503 must carry Retry-After: 2")
			}
			if tc.want == http.StatusMisdirectedRequest && rr.Header().Get("Connection") != "close" {
				t.Fatal("421 must close the connection so the client reconnects")
			}
		})
	}
}

// On a remote-mode ingress (OwnerHost set), a host the index routes to
// another node gets the route responder's answer. If this node's own
// gossip places the owner, the answer is 421, and the client's new
// connection is spliced to the owner. If not, it is 503 in flux, never a
// 421, which the responder would send straight back here. With OwnerHost
// unset (remote mode off), the 421 stays.
func TestHostRouterRemoteIngressPlacesTheOwner(t *testing.T) {
	ingress := routedns.NewIngressIndex()
	ingress.Replace([]cluster.Placement{
		{SandboxID: "placed", OwnerNodeID: "w1", OwnerDataPlaneHost: "10.0.0.2", PublicTraffic: true},
		{SandboxID: "unseen", OwnerNodeID: "w9", OwnerDataPlaneHost: "10.0.0.9", PublicTraffic: true},
		{SandboxID: "mine", OwnerNodeID: "self", OwnerDataPlaneHost: "10.0.0.1", PublicTraffic: true},
		{SandboxID: "priv", OwnerNodeID: "w9", OwnerDataPlaneHost: "10.0.0.9"},
		{SandboxID: "orph", OwnerDataPlaneHost: "10.0.0.3", PublicTraffic: true},
	}, "d.test")
	var asked []string
	gossip := func(id string) (string, bool) {
		asked = append(asked, id)
		if id == "w1" {
			return "10.0.0.2", true
		}
		return "", false
	}
	for _, tc := range []struct {
		name      string
		ownerHost func(string) (string, bool)
		host      string
		want      int
		wantAsked []string
		unplaced  int64
		misdirect int64 // what aerolvm_ingress_misdirected_total{key="owned_elsewhere"} rises by
	}{
		{"remote: owner placed: 421, the reconnect is spliced", gossip, "placed.d.test", http.StatusMisdirectedRequest, []string{"w1"}, 0, 1},
		{"remote: owner not in its gossip: 503 in flux", gossip, "unseen.d.test", http.StatusServiceUnavailable, []string{"w9"}, 1, 0},
		{"remote: owned here: 404, gossip not asked", gossip, "mine.d.test", http.StatusNotFound, nil, 0, 0},
		{"remote: private: 404, gossip not asked", gossip, "priv.d.test", http.StatusNotFound, nil, 0, 0},
		{"remote: no owner: 503, gossip not asked", gossip, "orph.d.test", http.StatusServiceUnavailable, nil, 0, 0},
		{"remote: unknown host: 404", gossip, "ghost.d.test", http.StatusNotFound, nil, 0, 0},
		{"not remote: the same owner: 421 as before", nil, "unseen.d.test", http.StatusMisdirectedRequest, nil, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			asked = nil
			before := ownerHostUnplaced.Value()
			hosts := &HostRoutes{Ingress: ingress, SelfNodeID: "self", ClusterMode: true, OwnerHost: tc.ownerHost}
			var rr *httptest.ResponseRecorder
			rose := misdirectedRise(t, func() { rr = do(newRouterHandler(&fakeResolver{}, hosts), tc.host, "/") })
			wantRise := map[string]int64{}
			if tc.misdirect > 0 {
				wantRise[misdirectedOwnedElsewhere] = tc.misdirect
			}
			if !maps.Equal(rose, wantRise) {
				t.Fatalf("aerolvm_ingress_misdirected_total rose by %v, want %v", rose, wantRise)
			}
			if rr.Code != tc.want {
				t.Fatalf("status = %d, want %d (body %s)", rr.Code, tc.want, rr.Body.String())
			}
			switch tc.want {
			case http.StatusServiceUnavailable:
				if rr.Header().Get("Retry-After") != "2" || rr.Header().Get("Connection") == "close" {
					t.Fatalf("503 headers = %v, want Retry-After: 2 and the connection kept", rr.Header())
				}
			case http.StatusMisdirectedRequest:
				if rr.Header().Get("Connection") != "close" {
					t.Fatal("421 must close the connection so the client reconnects")
				}
			}
			if !slices.Equal(asked, tc.wantAsked) {
				t.Fatalf("gossip asked for %v, want %v", asked, tc.wantAsked)
			}
			if got := ownerHostUnplaced.Value() - before; got != tc.unplaced {
				t.Fatalf("aerolvm_ingress_owner_unplaced_total rose by %d, want %d", got, tc.unplaced)
			}
		})
	}
}

// At the default info level a 421 is counted but writes no line: the host
// comes from outside traffic, so a line per 421 at info would let any
// client fill the log.
func TestHostRouterMisdirectedLineIsDebugOnly(t *testing.T) {
	var logs bytes.Buffer
	h := newRouterHandlerLog(&fakeResolver{}, &HostRoutes{Owner: routedns.NewOwnerTable(), ClusterMode: true},
		slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})))
	var rr *httptest.ResponseRecorder
	rose := misdirectedRise(t, func() { rr = do(h, "ghost.d.test", "/") })
	if rr.Code != http.StatusMisdirectedRequest {
		t.Fatalf("status = %d, want 421", rr.Code)
	}
	if !maps.Equal(rose, map[string]int64{misdirectedNotHeld: 1}) {
		t.Fatalf("aerolvm_ingress_misdirected_total rose by %v, want not_held +1", rose)
	}
	if strings.Contains(logs.String(), "answered 421") {
		t.Fatalf("info-level log has the 421 line: %q", logs.String())
	}
}

// Flag off (Hosts nil): no catch-all is mounted, so behaviour is exactly as
// before. The wake path route and the TLS ask endpoint keep precedence when
// it IS mounted.
func TestHostRouterMountingAndPrecedence(t *testing.T) {
	off := newRouterHandler(&fakeResolver{}, nil)
	if rr := do(off, "x.d.test", "/"); rr.Code != http.StatusNotFound {
		t.Fatalf("flag off: status %d, want the mux's plain 404", rr.Code)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "wake") }))
	defer upstream.Close()
	on := newRouterHandler(&fakeResolver{target: upstream.URL, started: true}, &HostRoutes{Owner: routedns.NewOwnerTable(), ClusterMode: true})
	if rr := do(on, "anything.d.test", PathPrefix+"/sb1/8080/"); rr.Code != http.StatusOK || rr.Body.String() != "wake" {
		t.Fatalf("wake path route shadowed by the host router: %d %q", rr.Code, rr.Body.String())
	}
	var hosts *HostRoutes
	h := &handlers{deps: Deps{Hosts: hosts}}
	rr := httptest.NewRecorder()
	h.hostRoute(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("nil HostRoutes: %d", rr.Code)
	}
}

func TestRequestHost(t *testing.T) {
	for in, want := range map[string]string{
		"A.B.test:443": "a.b.test", "a.b.test.": "a.b.test", "[::1]:8080": "::1", "plain": "plain",
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Host = in
		if got := requestHost(r); got != want {
			t.Errorf("requestHost(%q) = %q, want %q", in, got, want)
		}
	}
}
