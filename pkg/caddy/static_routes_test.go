package caddy

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// routeStore is a fake Caddy admin: real route lists and /id/ resolution,
// plus a count of mutating calls (each is a full reload in real Caddy).
type routeStore struct {
	mu     sync.Mutex
	lists  map[string][]map[string]any // routes path → routes
	writes int
}

func (s *routeStore) findByID(id string) (string, int) {
	for path, routes := range s.lists {
		for i, r := range routes {
			if r["@id"] == id {
				return path, i
			}
		}
	}
	return "", -1
}

func (s *routeStore) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodGet {
			s.writes++
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/id/"):
			id := strings.TrimPrefix(r.URL.Path, "/id/")
			path, i := s.findByID(id)
			if i < 0 {
				http.NotFound(w, r)
				return
			}
			switch r.Method {
			case http.MethodPatch:
				var route map[string]any
				_ = json.Unmarshal(body, &route)
				s.lists[path][i] = route
			case http.MethodDelete:
				s.lists[path] = append(s.lists[path][:i], s.lists[path][i+1:]...)
			}
		case r.Method == http.MethodGet:
			routes, ok := s.lists[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(routes)
		case r.Method == http.MethodPut:
			slash := strings.LastIndex(r.URL.Path, "/")
			path, idxStr := r.URL.Path[:slash], r.URL.Path[slash+1:]
			idx, err := strconv.Atoi(idxStr)
			if err != nil {
				t.Errorf("bad insert path %s", r.URL.Path)
				return
			}
			var route map[string]any
			_ = json.Unmarshal(body, &route)
			routes := s.lists[path]
			routes = append(routes[:idx], append([]map[string]any{route}, routes[idx:]...)...)
			s.lists[path] = routes
		default:
			http.Error(w, "unexpected", http.StatusTeapot)
		}
	})
}

func (s *routeStore) ids(path string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, r := range s.lists[path] {
		id, _ := r["@id"].(string)
		out = append(out, id)
	}
	return out
}

const (
	httpRoutes = "/config/apps/http/servers/srv0/routes"
	muxRoutes  = "/config/apps/layer4/servers/tls-mux/routes"
)

func newStaticClient(t *testing.T) (*Client, *routeStore) {
	t.Helper()
	store := &routeStore{lists: map[string][]map[string]any{
		httpRoutes: {
			// The real Caddyfile shape: the apex site, then the *.<domain>
			// "Sandbox not found" site. Both carry host matchers; there is no
			// matcher-less catch-all to insert "before".
			{"@id": "apex", "match": []any{map[string]any{"host": []any{"sandbox.test"}}}},
			{"@id": "catch-all", "match": []any{map[string]any{"host": []any{"*.sandbox.test"}}}},
		},
		muxRoutes: {{"@id": tlsFallbackRouteID}},
	}}
	srv := httptest.NewServer(store.handler(t))
	t.Cleanup(srv.Close)
	c := New(config.Config{
		EnableCaddy: true, CaddyAdminURL: srv.URL, CaddyServerID: "srv0", Domain: "sandbox.test",
		L4TLSListen: ":443", L4TLSFallback: "127.0.0.1:8443", HTTPClientTimeout: time.Second,
	})
	return c, store
}

var testSpec = StaticRouteSpec{RouteDNSAddr: "127.0.0.1:53053", RouterAddr: "127.0.0.1:21213", ToolboxPort: 2280, LocalIP: "127.0.0.1"}

// Regression (live cluster-3-mixed-routing): the static route went after the
// *.<domain> catch-all site and every sandbox URL answered 404. It must be
// first; its matcher excludes the apex.
func TestEnsureStaticSandboxRouteGoesFirstOnce(t *testing.T) {
	c, store := newStaticClient(t)
	ctx := context.Background()
	if err := c.EnsureStaticSandboxRoute(ctx, testSpec); err != nil {
		t.Fatal(err)
	}
	if got := store.ids(httpRoutes); strings.Join(got, ",") != StaticSandboxRouteID+",apex,catch-all" {
		t.Fatalf("http routes = %v, want the static route ahead of the *.domain catch-all site", got)
	}
	// Idempotent: a re-install PATCHes in place and never duplicates.
	if err := c.EnsureStaticSandboxRoute(ctx, testSpec); err != nil {
		t.Fatal(err)
	}
	if got := store.ids(httpRoutes); len(got) != 3 {
		t.Fatalf("re-install duplicated the route: %v", got)
	}
}

func TestEnsureStaticIngressRoutesOrder(t *testing.T) {
	c, store := newStaticClient(t)
	ctx := context.Background()
	for i := 0; i < 2; i++ { // second pass: idempotent
		if err := c.EnsureStaticIngressRoutes(ctx, testSpec); err != nil {
			t.Fatal(err)
		}
	}
	want := StaticLoopbackRouteID + "," + StaticApexSNIRouteID + "," + StaticSNIRouteID + "," + tlsFallbackRouteID
	if got := store.ids(muxRoutes); strings.Join(got, ",") != want {
		t.Fatalf("tls-mux routes = %v, want %s (loopback first: it breaks the self-dial loop)", got, want)
	}
}

func TestRemoveStaticRoutes(t *testing.T) {
	c, store := newStaticClient(t)
	ctx := context.Background()
	_ = c.EnsureStaticSandboxRoute(ctx, testSpec)
	_ = c.EnsureStaticIngressRoutes(ctx, testSpec)
	if err := c.RemoveStaticRoutes(ctx); err != nil {
		t.Fatal(err)
	}
	if got := store.ids(httpRoutes); strings.Join(got, ",") != "apex,catch-all" {
		t.Fatalf("http routes after removal = %v", got)
	}
	if got := store.ids(muxRoutes); strings.Join(got, ",") != tlsFallbackRouteID {
		t.Fatalf("tls-mux routes after removal = %v", got)
	}
	if err := c.RemoveStaticRoutes(ctx); err != nil {
		t.Fatalf("removing already-removed routes: %v", err)
	}
}

func TestStaticRoutesRefuseOutsideDomainMode(t *testing.T) {
	c := New(config.Config{EnableCaddy: true, CaddyAdminURL: "http://127.0.0.1:1", HTTPClientTimeout: time.Second})
	if err := c.EnsureStaticSandboxRoute(context.Background(), testSpec); err == nil {
		t.Fatal("static sandbox route installed without a domain")
	}
	if err := c.EnsureStaticIngressRoutes(context.Background(), testSpec); err == nil {
		t.Fatal("static ingress routes installed without domain/tls-mux")
	}
	off := New(config.Config{})
	if off.EnsureStaticSandboxRoute(context.Background(), testSpec) != nil || off.EnsureStaticIngressRoutes(context.Background(), testSpec) != nil || off.RemoveStaticRoutes(context.Background()) != nil {
		t.Fatal("a disabled client must no-op")
	}
}

// The static route's shape is the contract with the responder: a
// fully-qualified A lookup in the owner zone against the responder, the
// map-derived port, and the router as the static fallback.
func TestStaticSandboxRouteShape(t *testing.T) {
	c, _ := newStaticClient(t)
	raw, _ := json.Marshal(c.StaticSandboxRoute(testSpec))
	js := string(raw)
	for _, want := range []string{
		`"source":"a"`, `"name":"{http.request.host}.owner.internal."`, `"port":"{sbport}"`,
		`"addresses":["127.0.0.1:53053"]`, `"dial":"127.0.0.1:21213"`, `"defaults":["2280"]`,
		// The responder answers only A: an AAAA query is a wasted lookup.
		`"versions":{"ipv4":true}`,
		`"not":[{"host":["sandbox.test"]}]`, `"flush_interval":-1`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("static route missing %s:\n%s", want, js)
		}
	}
	re := regexp.MustCompile(SandboxPortHostRegexp)
	if m := re.FindStringSubmatch("sb1-8080.sandbox.test."); m == nil || m[1] != "8080" {
		t.Fatalf("port regexp = %v", m)
	}
	if re.MatchString("sb1.sandbox.test.") {
		t.Fatal("root host must fall to the toolbox-port default")
	}
}

func TestEnsureStaticRouteErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	c := New(config.Config{EnableCaddy: true, CaddyAdminURL: srv.URL, CaddyServerID: "srv0", Domain: "sandbox.test",
		L4TLSListen: ":443", L4TLSFallback: "127.0.0.1:8443", HTTPClientTimeout: time.Second})
	if err := c.EnsureStaticSandboxRoute(context.Background(), testSpec); err == nil {
		t.Fatal("a 500 from the admin API must surface")
	}
	if err := c.RemoveStaticRoutes(context.Background()); err == nil {
		t.Fatal("a 500 on delete must surface")
	}
	// PATCH 404, then the route-list GET fails.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv2.Close()
	c2 := New(config.Config{EnableCaddy: true, CaddyAdminURL: srv2.URL, CaddyServerID: "srv0", Domain: "sandbox.test", HTTPClientTimeout: time.Second})
	if err := c2.EnsureStaticSandboxRoute(context.Background(), testSpec); err == nil {
		t.Fatal("a failed route-list read must surface")
	}
}

// With the plugin, the route's lookup block is exactly the config the
// plugin's own tests decode and provision. A field renamed on one side
// fails here or there, never only in production.
func TestStaticSandboxRouteUsesThePlugin(t *testing.T) {
	c, _ := newStaticClient(t)
	spec := testSpec
	spec.RouteUpstream = true
	route := c.StaticSandboxRoute(spec)
	got, _ := json.Marshal(route["handle"].([]map[string]any)[1]["dynamic_upstreams"])
	want, err := os.ReadFile(filepath.Join("..", "..", "caddymod", "testdata", "static_route_source.json"))
	if err != nil {
		t.Fatal(err)
	}
	var g, w any
	_ = json.Unmarshal(got, &g)
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Fatalf("dynamic_upstreams = %s\nwant (caddymod/testdata/static_route_source.json) %s", got, want)
	}
	// The static upstream stays: Caddy takes it when the plugin's lookup
	// fails (the responder down or slow).
	if js, _ := json.Marshal(route); !strings.Contains(string(js), `"upstreams":[{"dial":"127.0.0.1:21213"}]`) {
		t.Fatalf("the router is no longer the static upstream:\n%s", js)
	}
}

// pluginConsts reads a caddymod file's string constants: it is its own Go
// module, so this module cannot import it.
func pluginConsts(t *testing.T, file string) map[string]string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "..", "caddymod", file), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	consts := map[string]string{}
	ast.Inspect(f, func(n ast.Node) bool {
		if vs, ok := n.(*ast.ValueSpec); ok {
			for i, name := range vs.Names {
				if i < len(vs.Values) {
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						consts[name.Name], _ = strconv.Unquote(lit.Value)
					}
				}
			}
		}
		return true
	})
	return consts
}

// The plugin's names, status paths and placeholder are its constants.
func TestRouteUpstreamMatchesThePlugin(t *testing.T) {
	consts := pluginConsts(t, "routeupstream.go")
	if consts["SourceName"] != routeUpstreamSource || consts["AdminPath"] != routeUpstreamStatusPath {
		t.Fatalf("plugin SourceName=%q AdminPath=%q, want %q and %q",
			consts["SourceName"], consts["AdminPath"], routeUpstreamSource, routeUpstreamStatusPath)
	}
	l4 := pluginConsts(t, "l4route.go")
	if l4["L4AdminPath"] != l4RouteStatusPath || "{"+l4["L4UpstreamPlaceholder"]+"}" != l4RoutePlaceholder {
		t.Fatalf("plugin L4AdminPath=%q L4UpstreamPlaceholder=%q, want %q and %q",
			l4["L4AdminPath"], l4["L4UpstreamPlaceholder"], l4RouteStatusPath, l4RoutePlaceholder)
	}
}

func TestHasRouteUpstream(t *testing.T) {
	probes := []struct {
		name   string
		path   string
		has    func(*Client, context.Context) bool
		answer func(*Client, context.Context) (bool, bool)
	}{
		{"HasRouteUpstream", routeUpstreamStatusPath, (*Client).HasRouteUpstream, (*Client).RouteUpstreamAnswer},
		{"HasL4Route", l4RouteStatusPath, (*Client).HasL4Route, (*Client).L4RouteAnswer},
	}
	cases := []struct {
		name     string
		status   int // what Caddy answers on the status path; 0 = Caddy is down
		want     bool
		answered bool // L4RouteAnswer, RouteUpstreamAnswer: a definite answer about the module
	}{
		{"a Caddy with the plugin", http.StatusOK, true, true},
		{"a stock Caddy", http.StatusNotFound, false, true},
		{"an admin API error reads as no", http.StatusInternalServerError, false, false},
		{"an unreachable Caddy reads as no", 0, false, false},
	}
	for _, p := range probes {
		for _, tc := range cases {
			t.Run(p.name+"/"+tc.name, func(t *testing.T) {
				var gets int
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != p.path || r.Method != http.MethodGet {
						http.Error(w, "unexpected", http.StatusTeapot)
						return
					}
					gets++
					w.WriteHeader(tc.status)
				}))
				if tc.status == 0 {
					srv.Close()
				} else {
					defer srv.Close()
				}
				c := New(config.Config{EnableCaddy: true, CaddyAdminURL: srv.URL, CaddyServerID: "srv0", Domain: "sandbox.test", HTTPClientTimeout: time.Second})
				if got := p.has(c, context.Background()); got != tc.want {
					t.Fatalf("%s = %v, want %v", p.name, got, tc.want)
				}
				if has, answered := p.answer(c, context.Background()); has != tc.want || answered != tc.answered {
					t.Fatalf("%s answer = %v, %v; want %v, %v", p.name, has, answered, tc.want, tc.answered)
				}
				if tc.status != 0 && gets != 2 {
					t.Fatalf("%d status reads, want 2", gets)
				}
			})
		}
		if p.has(New(config.Config{}), context.Background()) {
			t.Fatalf("%s: a disabled client has no plugin", p.name)
		}
		if has, answered := p.answer(New(config.Config{}), context.Background()); has || answered {
			t.Fatalf("%s: a disabled client answered", p.name)
		}
	}
}

// With the plugin's layer4 handler, the SNI route asks the responder itself
// (#1997); without it, the route dials through the system resolver as
// before. The handler block matches the config the plugin's own tests load.
func TestStaticIngressRoutesUseTheL4Handler(t *testing.T) {
	c, _ := newStaticClient(t)
	sniHandle := func(spec StaticRouteSpec) []map[string]any {
		routes := c.StaticIngressRoutes(spec)
		if len(routes) != 3 || routes[2]["@id"] != StaticSNIRouteID {
			t.Fatalf("routes = %v", routes)
		}
		return routes[2]["handle"].([]map[string]any)
	}

	old, _ := json.Marshal(sniHandle(testSpec))
	if want := `[{"handler":"proxy","upstreams":[{"dial":["{l4.tls.server_name}.rt.internal:443"]}]}]`; string(old) != want {
		t.Fatalf("without the handler: %s, want %s", old, want)
	}

	spec := testSpec
	spec.L4Route = true
	handle := sniHandle(spec)
	if len(handle) != 2 {
		t.Fatalf("handle = %v, want the lookup then the proxy", handle)
	}
	got, _ := json.Marshal(handle[0])
	want, err := os.ReadFile(filepath.Join("..", "..", "caddymod", "testdata", "l4_route_handler.json"))
	if err != nil {
		t.Fatal(err)
	}
	var g, w any
	_ = json.Unmarshal(got, &g)
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Fatalf("handler = %s\nwant (caddymod/testdata/l4_route_handler.json) %s", got, want)
	}
	proxy, _ := json.Marshal(handle[1])
	if want := `{"handler":"proxy","upstreams":[{"dial":["{l4.aerolvm_route.upstream}"]}]}`; string(proxy) != want {
		t.Fatalf("proxy = %s, want %s", proxy, want)
	}
	// Routes 0 and 1 do not change with it.
	a, _ := json.Marshal(c.StaticIngressRoutes(testSpec)[:2])
	b, _ := json.Marshal(c.StaticIngressRoutes(spec)[:2])
	if string(a) != string(b) {
		t.Fatalf("routes 0-1 changed with the handler:\n%s\n%s", a, b)
	}
}

// Inside a Batch every request goes to the in-memory config, which knows
// nothing of the plugin. The status read must still reach Caddy.
func TestHasRouteUpstreamInsideABatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case routeUpstreamStatusPath:
			w.WriteHeader(http.StatusOK)
		case "/config/":
			_, _ = io.WriteString(w, `{}`)
		default:
			http.Error(w, "unexpected", http.StatusTeapot)
		}
	}))
	defer srv.Close()
	c := New(config.Config{EnableCaddy: true, CaddyAdminURL: srv.URL, CaddyServerID: "srv0", Domain: "sandbox.test", HTTPClientTimeout: time.Second})
	var got bool
	if err := c.Batch(context.Background(), func() error {
		got = c.HasRouteUpstream(context.Background())
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !got {
		t.Fatal("inside a batch the status read did not reach Caddy")
	}
}
