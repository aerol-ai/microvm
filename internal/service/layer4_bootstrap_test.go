package service

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/caddy"
)

// TestEnsureLayer4ReadyRetriesAfterBootFailure exercises the lazy bootstrap
// guarantee: a failing boot-time call must NOT permanently disable L4
// exposures. The first call fails (caddy unreachable), the second succeeds,
// and steady-state calls go through the atomic fast path without hitting
// caddy.
func TestEnsureLayer4ReadyRetriesAfterBootFailure(t *testing.T) {
	var (
		failNext atomic.Bool
		hits     atomic.Int32
	)
	failNext.Store(true)

	mux := http.NewServeMux()
	// pathExists probe + (when missing) the PUT to create the layer4 app.
	mux.HandleFunc("/config/apps/layer4", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if failNext.Load() {
			http.Error(w, "boot race: caddy not ready", http.StatusServiceUnavailable)
			return
		}
		switch r.Method {
		case http.MethodGet:
			// Simulate a fresh caddy with no layer4 yet so EnsureLayer4 issues
			// the follow-up PUT below.
			http.Error(w, "not found", http.StatusNotFound)
		case http.MethodPut:
			w.WriteHeader(http.StatusOK)
		default:
			t.Fatalf("unexpected method %s on %s", r.Method, r.URL.Path)
		}
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	caddyClient := caddy.New(config.Config{
		CaddyAdminURL:     server.URL,
		EnableCaddy:       true,
		HTTPClientTimeout: 2 * time.Second,
	})
	svc := &Service{
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		caddy:  caddyClient,
	}

	ctx := context.Background()
	if err := svc.EnsureLayer4Ready(ctx); err == nil {
		t.Fatal("first EnsureLayer4Ready should have failed (caddy unavailable)")
	}
	if svc.l4Ready.Load() {
		t.Fatal("ready latch must stay false after a failed bootstrap")
	}

	// Caddy comes up — the next call must succeed and latch.
	failNext.Store(false)
	if err := svc.EnsureLayer4Ready(ctx); err != nil {
		t.Fatalf("retry after caddy recovered: %v", err)
	}
	if !svc.l4Ready.Load() {
		t.Fatal("ready latch must be true after successful bootstrap")
	}

	hitsAfterReady := hits.Load()
	for i := 0; i < 5; i++ {
		if err := svc.EnsureLayer4Ready(ctx); err != nil {
			t.Fatalf("steady-state call %d: %v", i, err)
		}
	}
	if got := hits.Load(); got != hitsAfterReady {
		t.Fatalf("steady-state calls hit caddy %d extra times; expected fast-path skip", got-hitsAfterReady)
	}
}

// TestEnsureLayer4ReadyDisabledCaddyLatchesImmediately verifies that an
// operator who runs sandboxd without caddy doesn't pay the bootstrap cost
// per L4 expose. caddy.Client short-circuits when disabled, returning nil.
func TestEnsureLayer4ReadyDisabledCaddyLatchesImmediately(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	caddyClient := caddy.New(config.Config{
		CaddyAdminURL:     server.URL,
		EnableCaddy:       false,
		HTTPClientTimeout: time.Second,
	})
	svc := &Service{
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		caddy:  caddyClient,
	}
	if err := svc.EnsureLayer4Ready(context.Background()); err != nil {
		t.Fatalf("EnsureLayer4Ready with disabled caddy: %v", err)
	}
	if called {
		t.Fatal("disabled caddy must not contact admin API at all")
	}
	if !svc.l4Ready.Load() {
		t.Fatal("disabled caddy still latches ready (no work to redo)")
	}
}

// TestEnsureLayer4ReadyFallbackProxyProtocolOnlyWithFlag is the regression
// test for CEO review D12 (plans/identity-and-access.md §5.11, §9.5): the
// tls-mux fallback route EnsureLayer4 creates carries "proxy_protocol": "v2"
// only with SB_L4_FALLBACK_PROXY_PROTOCOL on. Off (the default, and every
// binary-only upgrade) it is byte for byte the route this path always wrote,
// because the 8443 site accepts a PROXY header only after install.sh adds
// its listener wrapper. The latch behaves the same either way.
func TestEnsureLayer4ReadyFallbackProxyProtocolOnlyWithFlag(t *testing.T) {
	const want = `{"listen":[":443"],"routes":[{"@id":"tls-mux-fallback","handle":[{"handler":"proxy","upstreams":[{"dial":["127.0.0.1:8443"]}]}]}]}`
	const wantProxy = `{"listen":[":443"],"routes":[{"@id":"tls-mux-fallback","handle":[{"handler":"proxy","proxy_protocol":"v2","upstreams":[{"dial":["127.0.0.1:8443"]}]}]}]}`
	for _, tc := range []struct {
		name string
		flag bool
		want string
	}{
		{name: "flag off: no PROXY header (today's route)", flag: false, want: want},
		{name: "flag on: PROXY v2 to the 8443 site", flag: true, want: wantProxy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu      sync.Mutex
				created string
				puts    int
			)
			mux := http.NewServeMux()
			mux.HandleFunc("/config/apps/layer4", func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					http.Error(w, "not found", http.StatusNotFound)
					return
				}
				w.WriteHeader(http.StatusOK)
			})
			mux.HandleFunc("/config/apps/layer4/servers/tls-mux", func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodGet:
					http.Error(w, "not found", http.StatusNotFound)
				case http.MethodPut:
					body, _ := io.ReadAll(r.Body)
					mu.Lock()
					created, puts = string(body), puts+1
					mu.Unlock()
					w.WriteHeader(http.StatusOK)
				default:
					t.Fatalf("unexpected method %s on %s", r.Method, r.URL.Path)
				}
			})
			server := httptest.NewServer(mux)
			t.Cleanup(server.Close)

			cfg := config.Config{
				CaddyAdminURL:           server.URL,
				EnableCaddy:             true,
				HTTPClientTimeout:       time.Second,
				L4TLSListen:             ":443",
				L4TLSFallback:           "127.0.0.1:8443",
				L4FallbackProxyProtocol: tc.flag,
			}
			svc := &Service{
				logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
				caddy:  caddy.New(cfg),
				cfg:    cfg,
			}
			for i := 0; i < 3; i++ {
				if err := svc.EnsureLayer4Ready(context.Background()); err != nil {
					t.Fatalf("EnsureLayer4Ready %d: %v", i, err)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if puts != 1 {
				t.Fatalf("tls-mux created %d times, want once (the latch must still hold)", puts)
			}
			if strings.TrimSpace(created) != tc.want {
				t.Fatalf("tls-mux server =\n %s\nwant\n %s", created, tc.want)
			}
			if !svc.l4Ready.Load() {
				t.Fatal("a successful bootstrap latches ready")
			}
		})
	}
}

func TestRepairLayer4ReadyBypassesSuccessLatch(t *testing.T) {
	var repairPosts atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/config/apps/layer4", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("unexpected method %s on %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"servers":{}}`)
	})
	mux.HandleFunc("/config/apps/layer4/servers/tls-mux", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"listen":[":443"],"routes":[{"@id":"sandbox-abc-ingress-sni","match":[{"tls":{"sni":["abc.sandbox.example.com"]}}],"handle":[{"handler":"proxy","upstreams":[{"dial":["10.0.0.9:443"]}]}]}]}`)
		case http.MethodPost:
			repairPosts.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			t.Fatalf("unexpected method %s on %s", r.Method, r.URL.Path)
		}
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	caddyClient := caddy.New(config.Config{
		CaddyAdminURL:     server.URL,
		EnableCaddy:       true,
		HTTPClientTimeout: time.Second,
		L4TLSListen:       ":443",
		L4TLSFallback:     "127.0.0.1:8443",
	})
	svc := &Service{
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		caddy:  caddyClient,
		cfg: config.Config{
			L4TLSListen:   ":443",
			L4TLSFallback: "127.0.0.1:8443",
		},
	}
	svc.l4Ready.Store(true)

	if err := svc.RepairLayer4Ready(context.Background()); err != nil {
		t.Fatalf("RepairLayer4Ready: %v", err)
	}
	if got := repairPosts.Load(); got != 1 {
		t.Fatalf("repair posts = %d, want 1", got)
	}
	if !svc.l4Ready.Load() {
		t.Fatal("repair should keep the ready latch true after success")
	}
}

// EnsureLayer4 reads the tls-mux server and, when the fallback is missing or
// out of place, POSTs the whole server back. A route another goroutine
// inserted between that GET and that POST used to be overwritten: the ingress
// reconciler's repair and a lifecycle SNI write share one Caddy. The caddy
// client now holds its admin lock across EnsureLayer4's read-modify-write, so
// the concurrent insert waits for the POST and lands after it.
func TestRepairLayer4ReadyKeepsAConcurrentlyInsertedSNIRoute(t *testing.T) {
	const sniRoute = "sandbox-sb-late-ingress-sni"
	e := newEmulatedCaddy(t, 0)
	// tls-mux lost its fallback: the repair must rewrite the server.
	e.outOfBand(t, http.MethodPatch, "/config/apps/layer4/servers/tls-mux/routes", `[]`)

	svc := newLiveIngressService(t, e)
	ctx := context.Background()

	var (
		hooked    atomic.Bool
		arrived   = make(chan struct{})
		arriveOne sync.Once
		insertErr = make(chan error, 1)
	)
	e.setBefore(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, sniRoute) || r.Method == http.MethodPut {
			arriveOne.Do(func() { close(arrived) })
			return false
		}
		if r.Method != http.MethodGet || r.URL.Path != "/config/apps/layer4/servers/tls-mux" || hooked.Swap(true) {
			return false
		}
		// Read the server as the repair sees it, then give a concurrent
		// lifecycle insert every chance to land before the repair writes.
		stale := httptest.NewRecorder()
		e.apply(stale, r)
		go func() {
			insertErr <- svc.caddy.UpsertSNIPassthroughRoute(ctx, sniRoute, "sb-late.d.test", "10.42.1.108", 443)
		}()
		select {
		case <-arrived:
		case <-time.After(300 * time.Millisecond):
		}
		w.WriteHeader(stale.Code)
		_, _ = w.Write(stale.Body.Bytes())
		return true
	})

	if err := svc.RepairLayer4Ready(ctx); err != nil {
		t.Fatalf("RepairLayer4Ready: %v", err)
	}
	if err := <-insertErr; err != nil {
		t.Fatalf("concurrent SNI insert: %v", err)
	}
	ids := e.tlsMuxRouteIDs(t)
	requireRouteOnce(t, ids, sniRoute)
	if ids[len(ids)-1] != "tls-mux-fallback" {
		t.Fatalf("repair did not put the fallback last: %v", ids)
	}
	if !svc.l4Ready.Load() {
		t.Fatal("a successful repair keeps the ready latch true")
	}
}

// The edge audit (#1967) repairs layer4 through RepairLayer4Ready, not by
// clearing the latch: after the edge restarts alone, tls-mux comes back with
// its fallback while the latch stays set, and the expose path's
// EnsureLayer4Ready stays one atomic load that never reaches Caddy.
func TestEdgeAuditRepairsLayer4WithTheLatchSet(t *testing.T) {
	e, url := newRestartingEdge(t)
	svc := edgeAuditService(t, e, url, false, false)
	ctx := context.Background()
	e.restart()
	if err := svc.AuditEdge(ctx); err != nil {
		t.Fatal(err)
	}
	if cfg := e.config(t); !strings.Contains(cfg, `"tls-mux"`) || !strings.Contains(cfg, "127.0.0.1:8443") {
		t.Fatalf("tls-mux and its fallback not put back:\n%s", cfg)
	}
	if !svc.l4Ready.Load() {
		t.Fatal("the audit cleared the latch")
	}
	e.take()
	if err := svc.EnsureLayer4Ready(ctx); err != nil {
		t.Fatal(err)
	}
	if writes, gets := e.take(); len(writes)+len(gets) != 0 {
		t.Fatalf("the latched fast path reached Caddy: writes %v, gets %v", writes, gets)
	}
}

// Boot's EnsureLayer4Ready failed (the edge's Caddy still starting), so the
// latch stayed unset. Before #2014 nothing put tls-mux in until the first
// TCP or TLS expose: the node's edge served no :443 at all. On a node with
// a TLS listen address the audit now runs that bootstrap, unforced: the
// next pass installs layer4 with tls-mux and its fallback and sets the
// latch, and later passes only read. A Caddy that refuses it keeps the
// latch unset, the pass returns the error and the next pass tries again;
// the owner route, which needs no layer4, is still put back meanwhile.
func TestEdgeAuditBootstrapsLayer4AfterABootFailure(t *testing.T) {
	e, url := newRestartingEdge(t)
	cfg := config.Config{
		EnableCaddy: true, CaddyAdminURL: url, CaddyServerID: "srv0", Domain: "sandbox.test",
		HTTPClientTimeout: 5 * time.Second, L4TLSListen: ":443", L4TLSFallback: "127.0.0.1:8443",
	}
	svc := &Service{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), caddy: caddy.New(cfg), cfg: cfg}
	ctx := context.Background()
	e.setDown(true)
	if err := svc.EnsureLayer4Ready(ctx); err == nil {
		t.Fatal("boot's bootstrap succeeded against an edge that does not answer")
	}
	e.setDown(false)
	// Routing committed on a worker: the owner route only.
	svc.setEdgeStatic(&edgeStaticRoutes{spec: edgeAuditSpec})

	e.setFailWrites("/config/apps/layer4")
	err := svc.AuditEdge(ctx)
	if err == nil || !strings.Contains(err.Error(), "layer4 bootstrap") {
		t.Fatalf("a Caddy refusing layer4: err = %v, want the bootstrap's error", err)
	}
	if svc.l4Ready.Load() {
		t.Fatal("a failed bootstrap set the latch")
	}
	if cfg := e.config(t); !strings.Contains(cfg, caddy.StaticSandboxRouteID) {
		t.Fatalf("the owner route was not put back while layer4 failed:\n%s", cfg)
	}

	e.setFailWrites("")
	if err := svc.AuditEdge(ctx); err != nil {
		t.Fatal(err)
	}
	if !svc.l4Ready.Load() {
		t.Fatal("the audit's bootstrap did not set the latch")
	}
	if cfg := e.config(t); !strings.Contains(cfg, `"tls-mux"`) || !strings.Contains(cfg, "127.0.0.1:8443") {
		t.Fatalf("tls-mux and its fallback not installed:\n%s", cfg)
	}
	e.take()
	if err := svc.AuditEdge(ctx); err != nil {
		t.Fatal(err)
	}
	if err := svc.EnsureLayer4Ready(ctx); err != nil {
		t.Fatal(err)
	}
	if writes, _ := e.take(); len(writes) != 0 {
		t.Fatalf("after the bootstrap, a pass and an expose wrote %v", writes)
	}
}

// The audit's bootstrap and the expose path's share the latch: first
// callers racing after a failed boot install layer4 once, with exactly the
// writes one bootstrap makes.
func TestEdgeAuditBootstrapRacesTheExposePath(t *testing.T) {
	newNode := func(t *testing.T) (*restartingEdge, *Service) {
		e, url := newRestartingEdge(t)
		cfg := config.Config{
			EnableCaddy: true, CaddyAdminURL: url, CaddyServerID: "srv0", Domain: "sandbox.test",
			HTTPClientTimeout: 5 * time.Second, L4TLSListen: ":443", L4TLSFallback: "127.0.0.1:8443",
		}
		return e, &Service{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), caddy: caddy.New(cfg), cfg: cfg}
	}
	e, svc := newNode(t)
	if err := svc.EnsureLayer4Ready(context.Background()); err != nil {
		t.Fatal(err)
	}
	one, _ := e.take()

	e, svc = newNode(t)
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i%2 == 0 {
				errs <- svc.AuditEdge(context.Background())
			} else {
				errs <- svc.EnsureLayer4Ready(context.Background())
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if writes, _ := e.take(); len(writes) != len(one) {
		t.Fatalf("racing first callers wrote %v, want one bootstrap's %v", writes, one)
	}
}
