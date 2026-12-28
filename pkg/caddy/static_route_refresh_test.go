package caddy

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// ownerRouteJSON is the owner route commit writes, in the plugin's lookup
// form or the stock one.
func ownerRouteJSON(t *testing.T, c *Client, plugin bool) string {
	t.Helper()
	spec := testSpec
	spec.RouteUpstream = plugin
	raw, err := json.Marshal(c.StaticSandboxRoute(spec))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// olderOwnerRoute is the owner route as a sandboxd before the owner zone
// wrote it: the same route, asking the bare Host.
func olderOwnerRoute(t *testing.T, c *Client, plugin bool) string {
	t.Helper()
	cur := ownerRouteJSON(t, c, plugin)
	old := strings.ReplaceAll(cur, ownerLookupName, "{http.request.host}.")
	if old == cur {
		t.Fatal("the route does not carry the owner lookup name")
	}
	return old
}

func configWithOwnerRoute(route string) string {
	return `{"apps":{"http":{"servers":{"srv0":{"routes":[` + route + `,
	  {"@id":"api","match":[{"host":["d.test"]}]},
	  {"handle":[{"handler":"static_response","body":"Sandbox not found"}]}]}}}}}`
}

func TestRefreshStaticSandboxRoute(t *testing.T) {
	ctx := context.Background()
	shape := New(adminRefreshConfig("http://127.0.0.1:1"))
	plugin, stock := ownerRouteJSON(t, shape, true), ownerRouteJSON(t, shape, false)

	// The caller passes the spec without the lookup form (engage runs
	// before commit asks the Caddy binary), so a current route in either
	// form must stay as it is, and an older one keeps its form.
	for _, tc := range []struct {
		name      string
		cfg       string
		want      string
		wantWrote bool
	}{
		{name: "an older plugin route is brought up to date in place", cfg: configWithOwnerRoute(olderOwnerRoute(t, shape, true)), want: plugin, wantWrote: true},
		{name: "an older stock route is brought up to date in place", cfg: configWithOwnerRoute(olderOwnerRoute(t, shape, false)), want: stock, wantWrote: true},
		{name: "the current plugin route is left alone", cfg: configWithOwnerRoute(plugin), want: plugin},
		{name: "the current stock route is left alone", cfg: configWithOwnerRoute(stock), want: stock},
		{name: "no route: nothing is added before commit", cfg: dynamicConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c := newFullCaddy(t, tc.cfg)
			wrote, err := c.RefreshStaticSandboxRoute(ctx, testSpec)
			if err != nil || wrote != tc.wantWrote {
				t.Fatalf("refresh = %v, %v; want %v", wrote, err, tc.wantWrote)
			}
			wantWrites := 0
			if tc.wantWrote {
				wantWrites = 1
			}
			if loads, writes := f.counts(); loads != 0 || writes != wantWrites {
				t.Fatalf("loads=%d writes=%d, want %d writes", loads, writes, wantWrites)
			}
			ids := f.ids(t, "/apps/http/servers/srv0/routes")
			if tc.cfg == dynamicConfig {
				for _, id := range ids {
					if id == StaticSandboxRouteID {
						t.Fatal("refresh inserted the owner route")
					}
				}
				return
			}
			if ids[0] != StaticSandboxRouteID {
				t.Fatalf("routes %v: the owner route moved", ids)
			}
			f.mu.Lock()
			got, _ := lookup(f.emu.root, splitPath("/apps/http/servers/srv0/routes/0"))
			f.mu.Unlock()
			raw, _ := json.Marshal(got)
			if !sameJSON(raw, []byte(tc.want)) {
				t.Fatalf("owner route after refresh:\n%s\nwant\n%s", raw, tc.want)
			}
		})
	}
}

func adminRefreshConfig(adminURL string) config.Config {
	return config.Config{EnableCaddy: true, CaddyAdminURL: adminURL, CaddyServerID: "srv0", Domain: "d.test", HTTPClientTimeout: 2 * time.Second}
}

// No Caddy listening holds no route: Caddy starts from its Caddyfile.
func TestRefreshStaticSandboxRouteCaddyNotListening(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	wrote, err := New(adminRefreshConfig("http://"+addr)).RefreshStaticSandboxRoute(context.Background(), testSpec)
	if err != nil || wrote {
		t.Fatalf("refresh with no Caddy = %v, %v; want nothing and no error", wrote, err)
	}
	for _, cfg := range []config.Config{
		{CaddyAdminURL: "http://" + addr, Domain: "d.test"},  // Caddy off
		{EnableCaddy: true, CaddyAdminURL: "http://" + addr}, // no domain
	} {
		if wrote, err := New(cfg).RefreshStaticSandboxRoute(context.Background(), testSpec); err != nil || wrote {
			t.Fatalf("refresh on %+v = %v, %v", cfg, wrote, err)
		}
	}
	// An admin URL no request can be built from is an error, not "no Caddy".
	if _, err := New(adminRefreshConfig("http://bad host")).RefreshStaticSandboxRoute(context.Background(), testSpec); err == nil {
		t.Fatal("refresh with a malformed admin URL succeeded")
	}
}

// Every way Caddy can answer badly is an error, so the caller does not
// serve the responder next to a route it could not check.
func TestRefreshStaticSandboxRouteFailures(t *testing.T) {
	shape := New(adminRefreshConfig("http://127.0.0.1:1"))
	old := olderOwnerRoute(t, shape, false)
	for _, tc := range []struct {
		name      string
		get, edit int // statuses; 0 = 200
		short     bool
		wantErr   string
	}{
		{name: "the read fails", get: http.StatusInternalServerError, wantErr: "get static route"},
		{name: "the body is cut short", short: true, wantErr: "read static route"},
		{name: "the write fails", edit: http.StatusBadRequest, wantErr: "refresh static route"},
		{name: "the route went away in between", edit: http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && tc.get != 0:
					w.WriteHeader(tc.get)
				case r.Method == http.MethodGet && tc.short:
					w.Header().Set("Content-Length", "4096")
					_, _ = w.Write([]byte(old[:10]))
				case r.Method == http.MethodGet:
					_, _ = w.Write([]byte(old))
				case tc.edit != 0:
					w.WriteHeader(tc.edit)
				}
			}))
			t.Cleanup(srv.Close)
			wrote, err := New(adminRefreshConfig(srv.URL)).RefreshStaticSandboxRoute(context.Background(), testSpec)
			if wrote {
				t.Fatal("refresh reported a write that did not happen")
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("refresh = %v, want no error", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("refresh error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// A Caddy that keeps dropping the connection is retried, then reported;
// one that recovers is used; a caller that gives up is let go at once.
func TestRefreshStaticSandboxRouteRetries(t *testing.T) {
	// The defaults: a Caddy restarting under the upgrade gets 3 tries,
	// half a second apart, before engage is refused. The cases below
	// shorten the wait only.
	if refreshAttempts != 3 || refreshRetryWait != 500*time.Millisecond {
		t.Fatalf("refresh defaults = %d tries, %v apart; want 3, 500ms", refreshAttempts, refreshRetryWait)
	}
	defer func(n int, w time.Duration) { refreshAttempts, refreshRetryWait = n, w }(refreshAttempts, refreshRetryWait)
	refreshAttempts, refreshRetryWait = 3, 10*time.Millisecond

	dropping := func(t *testing.T, drops int32, next http.Handler) (string, *atomic.Int32) {
		var seen atomic.Int32
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if seen.Add(1) <= drops {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_ = conn.Close()
				}
				return
			}
			next.ServeHTTP(w, r)
		}))
		srv.Start()
		t.Cleanup(srv.Close)
		return srv.URL, &seen
	}

	t.Run("always dropped", func(t *testing.T) {
		url, seen := dropping(t, 100, http.NotFoundHandler())
		_, err := New(adminRefreshConfig(url)).RefreshStaticSandboxRoute(context.Background(), testSpec)
		if err == nil || !IsTransientAdminError(err) || seen.Load() != 3 {
			t.Fatalf("err=%v after %d tries, want a transient error after 3", err, seen.Load())
		}
	})
	t.Run("dropped once, then no route", func(t *testing.T) {
		url, seen := dropping(t, 1, http.NotFoundHandler())
		wrote, err := New(adminRefreshConfig(url)).RefreshStaticSandboxRoute(context.Background(), testSpec)
		if err != nil || wrote || seen.Load() != 2 {
			t.Fatalf("wrote=%v err=%v after %d tries, want nothing after 2", wrote, err, seen.Load())
		}
	})
	t.Run("the write is dropped", func(t *testing.T) {
		old := olderOwnerRoute(t, New(adminRefreshConfig("http://127.0.0.1:1")), true)
		var patches atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(old))
				return
			}
			patches.Add(1)
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = conn.Close()
			}
		}))
		t.Cleanup(srv.Close)
		wrote, err := New(adminRefreshConfig(srv.URL)).RefreshStaticSandboxRoute(context.Background(), testSpec)
		if wrote || err == nil || !IsTransientAdminError(err) || patches.Load() != 3 {
			t.Fatalf("wrote=%v err=%v after %d writes, want a transient error after 3", wrote, err, patches.Load())
		}
	})
	t.Run("the caller gives up while it waits", func(t *testing.T) {
		refreshRetryWait = time.Minute
		url, _ := dropping(t, 100, http.NotFoundHandler())
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := New(adminRefreshConfig(url)).RefreshStaticSandboxRoute(ctx, testSpec)
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 10*time.Second {
			t.Fatalf("err=%v after %v, want the caller's deadline at once", err, time.Since(start))
		}
	})
}

func TestUsesRouteUpstream(t *testing.T) {
	c := New(adminRefreshConfig("http://127.0.0.1:1"))
	if !usesRouteUpstream([]byte(ownerRouteJSON(t, c, true))) || usesRouteUpstream([]byte(ownerRouteJSON(t, c, false))) {
		t.Fatal("usesRouteUpstream does not tell the plugin form from the stock one")
	}
	if usesRouteUpstream([]byte(`not json`)) || usesRouteUpstream([]byte(`{"source":"aerolvm_route"}`)) {
		t.Fatal("usesRouteUpstream matched outside a dynamic_upstreams block")
	}
}

func TestSameJSON(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{`{"a":1,"b":[1,2]}`, `{"b":[1,2],"a":1}`, true},
		{`{"a":1}`, `{"a":2}`, false},
		{`{"a":1}`, `not json`, false},
		{`not json`, `{"a":1}`, false},
	} {
		if got := sameJSON([]byte(tc.a), []byte(tc.b)); got != tc.want {
			t.Fatalf("sameJSON(%s, %s) = %v", tc.a, tc.b, got)
		}
	}
}

// caddymod/testdata/static_sandbox_routes.json is the owner route in both
// lookup forms. caddymod TestOwnerRouteSurvivesCaddysRoundTrip loads it
// into a real Caddy and reads it back, so the refresh's compare holds
// against Caddy's own encoding, not only this package's fakes. After a
// change to the route, record it again with AEROLVM_ROUTE_FIXTURE_RECORD=1.
func TestStaticSandboxRouteFixture(t *testing.T) {
	c := New(adminRefreshConfig("http://127.0.0.1:1"))
	got := map[string]json.RawMessage{
		"plugin": json.RawMessage(ownerRouteJSON(t, c, true)),
		"stock":  json.RawMessage(ownerRouteJSON(t, c, false)),
	}
	path := filepath.Join("..", "..", "caddymod", "testdata", "static_sandbox_routes.json")
	if os.Getenv("AEROLVM_ROUTE_FIXTURE_RECORD") == "1" {
		raw, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]json.RawMessage
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	for form, route := range got {
		if !sameJSON(route, want[form]) {
			t.Fatalf("%s owner route differs from %s (record it again with AEROLVM_ROUTE_FIXTURE_RECORD=1):\n%s", form, path, route)
		}
	}
}

// ingressRoutesJSON is the three tls-mux routes commit writes, in order,
// with the SNI route in the plugin's layer4 form or the resolver dial.
func ingressRoutesJSON(t *testing.T, c *Client, l4 bool) []string {
	t.Helper()
	spec := testSpec
	spec.L4Route = l4
	var out []string
	for _, r := range c.StaticIngressRoutes(spec) {
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(raw))
	}
	return out
}

// selfDialRanges is the self-dial route's range list, whatever it holds.
var selfDialRanges = regexp.MustCompile(`"ranges":\[[^\]]*\]`)

// olderIngressRoutes are the tls-mux routes as an older sandboxd wrote
// them: the self-dial route on LocalIP alone (before it took all of
// loopback), and the SNI route with an older dial (layer4 form: a slower
// refresh; resolver form: no rt.internal zone).
func olderIngressRoutes(t *testing.T, c *Client, l4 bool) []string {
	t.Helper()
	routes := ingressRoutesJSON(t, c, l4)
	older := []string{
		selfDialRanges.ReplaceAllString(routes[0], `"ranges":["127.0.0.1/32"]`),
		routes[1],
		strings.Replace(routes[2], `"refresh":"1s"`, `"refresh":"5s"`, 1),
	}
	if !l4 {
		older[2] = strings.Replace(routes[2], "{l4.tls.server_name}."+RouteDNSZone+":443", "{l4.tls.server_name}:443", 1)
	}
	for i := range routes {
		if i != 1 && older[i] == routes[i] {
			t.Fatalf("route %d: the older form is the current one (fixture broken)", i)
		}
	}
	return older
}

func configWithIngressRoutes(routes ...string) string {
	all := append(append([]string(nil), routes...), `{"handle":[{"handler":"proxy","upstreams":[{"dial":["127.0.0.1:8443"]}]}]}`)
	return `{"apps":{"http":{"servers":{"srv0":{"routes":[{"@id":"api","match":[{"host":["d.test"]}]}]}}},
	  "layer4":{"servers":{"tls-mux":{"listen":[":443"],"routes":[` + strings.Join(all, ",") + `]}}}}}`
}

// #2080: the tls-mux routes are brought up to date in place, each in the
// form it loaded with, and only those that differ; a current set is left
// alone; and nothing is inserted before commit.
func TestRefreshStaticIngressRoutes(t *testing.T) {
	ctx := context.Background()
	_, shape := newFullCaddy(t, dynamicConfig)
	l4, stock := ingressRoutesJSON(t, shape, true), ingressRoutesJSON(t, shape, false)
	oldL4, oldStock := olderIngressRoutes(t, shape, true), olderIngressRoutes(t, shape, false)
	for _, tc := range []struct {
		name      string
		cfg       string
		want      []string // the tls-mux routes after, in order; nil: none
		wantWrote int
	}{
		{"older routes, layer4 form: brought up to date in place", configWithIngressRoutes(oldL4...), l4, 2},
		{"older routes, resolver form: brought up to date in place", configWithIngressRoutes(oldStock...), stock, 2},
		{"only the self-dial route is older", configWithIngressRoutes(oldL4[0], l4[1], l4[2]), l4, 1},
		{"current routes, layer4 form: left alone", configWithIngressRoutes(l4...), l4, 0},
		{"current routes, resolver form: left alone", configWithIngressRoutes(stock...), stock, 0},
		{"no routes: nothing is added before commit", configWithIngressRoutes(), nil, 0},
		{"one route only: the others are not added", configWithIngressRoutes(oldL4[2]), []string{l4[2]}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c := newFullCaddy(t, tc.cfg)
			wrote, err := c.RefreshStaticIngressRoutes(ctx, testSpec)
			if err != nil || wrote != tc.wantWrote {
				t.Fatalf("refresh = %d, %v; want %d", wrote, err, tc.wantWrote)
			}
			if loads, writes := f.counts(); loads != 0 || writes != tc.wantWrote {
				t.Fatalf("loads=%d writes=%d, want %d writes", loads, writes, tc.wantWrote)
			}
			f.mu.Lock()
			got, _ := lookup(f.emu.root, splitPath("/apps/layer4/servers/tls-mux/routes"))
			f.mu.Unlock()
			routes := got.([]any)
			if len(routes) != len(tc.want)+1 {
				t.Fatalf("%d tls-mux routes, want %d and the fallback", len(routes), len(tc.want))
			}
			for i, want := range tc.want {
				raw, _ := json.Marshal(routes[i])
				if !sameJSON(raw, []byte(want)) {
					t.Fatalf("route %d after refresh:\n%s\nwant\n%s", i, raw, want)
				}
			}
			// A second boot writes nothing.
			if wrote, err := c.RefreshStaticIngressRoutes(ctx, testSpec); err != nil || wrote != 0 {
				t.Fatalf("second refresh = %d, %v", wrote, err)
			}
		})
	}
}

// Off where commit gives no tls-mux routes, quiet with no Caddy listening,
// an error when Caddy answers badly, tried again on a dropped connection.
func TestRefreshStaticIngressRoutesEdges(t *testing.T) {
	ctx := context.Background()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	withTLS := func(url string) config.Config {
		cfg := adminRefreshConfig(url)
		cfg.L4TLSListen, cfg.L4TLSFallback = ":443", "127.0.0.1:8443"
		return cfg
	}
	for _, cfg := range []config.Config{
		withTLS("http://" + addr),                                                // Caddy not listening
		adminRefreshConfig("http://" + addr),                                     // no tls-mux listener
		{CaddyAdminURL: "http://" + addr, Domain: "d.test", L4TLSListen: ":443"}, // Caddy off
	} {
		if wrote, err := New(cfg).RefreshStaticIngressRoutes(ctx, testSpec); err != nil || wrote != 0 {
			t.Fatalf("refresh on %+v = %d, %v; want nothing", cfg, wrote, err)
		}
	}

	defer func(n int, w time.Duration) { refreshAttempts, refreshRetryWait = n, w }(refreshAttempts, refreshRetryWait)
	refreshAttempts, refreshRetryWait = 3, 10*time.Millisecond
	shape := New(withTLS("http://127.0.0.1:1"))
	old := olderIngressRoutes(t, shape, true)
	for _, tc := range []struct {
		name    string
		get     int
		drops   int32
		edit    int
		wantErr string
		wrote   int
	}{
		{name: "the read fails", get: http.StatusInternalServerError, wantErr: "get static route " + StaticLoopbackRouteID},
		{name: "the write fails", edit: http.StatusBadRequest, wantErr: "refresh static route " + StaticLoopbackRouteID},
		{name: "dropped once, then written", drops: 1, wrote: 2},
		{name: "always dropped", drops: 100, wantErr: "get static route"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var seen atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if seen.Add(1) <= tc.drops {
					if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
						_ = conn.Close()
					}
					return
				}
				switch {
				case r.Method == http.MethodGet && tc.get != 0:
					w.WriteHeader(tc.get)
				case r.Method == http.MethodGet:
					for i, id := range []string{StaticLoopbackRouteID, StaticApexSNIRouteID, StaticSNIRouteID} {
						if r.URL.Path == "/id/"+id {
							_, _ = w.Write([]byte(old[i]))
						}
					}
				case tc.edit != 0:
					w.WriteHeader(tc.edit)
				}
			}))
			t.Cleanup(srv.Close)
			wrote, err := New(withTLS(srv.URL)).RefreshStaticIngressRoutes(ctx, testSpec)
			if tc.wantErr == "" {
				if err != nil || wrote != tc.wrote {
					t.Fatalf("refresh = %d, %v; want %d", wrote, err, tc.wrote)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("refresh error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestUsesL4Route(t *testing.T) {
	c := New(adminRefreshConfig("http://127.0.0.1:1"))
	sni := func(l4 bool) []byte {
		spec := testSpec
		spec.L4Route = l4
		raw, _ := json.Marshal(c.StaticIngressRoutes(spec)[2])
		return raw
	}
	if !usesL4Route(sni(true)) || usesL4Route(sni(false)) {
		t.Fatal("usesL4Route does not tell the layer4 form from the resolver dial")
	}
	if usesL4Route([]byte(`not json`)) || usesL4Route([]byte(`{"match":[{"handler":"aerolvm_route"}]}`)) {
		t.Fatal("usesL4Route matched outside the route's handlers")
	}
}
