package service

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/caddy"
)

// restartingEdge is an edge's Caddy admin API that can restart: restart
// puts back the base Caddyfile's config, as a new edge container (or
// systemctl restart caddy) starts from it. It records every write and can
// go down.
type restartingEdge struct {
	mu     sync.Mutex
	emu    http.RoundTripper
	writes []string
	gets   []string
	down   bool
	// failWrites refuses (500) every write to a path with this prefix.
	failWrites string
	// plugin: this Caddy has the aerolvm_route plugin. Its status path
	// answers 200 and a route naming its upstream source goes in. Without
	// it (the default) the status path is 404, as on a stock Caddy, and
	// such a write is refused as an unknown module.
	plugin bool
	// pluginStatus, when set, is what the plugin's status path answers (an
	// admin error).
	pluginStatus int
}

func newRestartingEdge(t *testing.T) (*restartingEdge, string) {
	t.Helper()
	e := &restartingEdge{}
	e.restart()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.down {
			http.Error(w, "edge down", http.StatusBadGateway)
			return
		}
		if r.Method == http.MethodGet {
			e.gets = append(e.gets, r.URL.Path)
			if r.URL.Path == "/aerolvm/route-upstream" {
				switch {
				case e.pluginStatus != 0:
					w.WriteHeader(e.pluginStatus)
				case e.plugin:
					w.WriteHeader(http.StatusOK)
				default:
					http.NotFound(w, r)
				}
				return
			}
		} else {
			if e.failWrites != "" && strings.HasPrefix(r.URL.Path, e.failWrites) {
				http.Error(w, "refused", http.StatusInternalServerError)
				return
			}
			body, _ := io.ReadAll(r.Body)
			if !e.plugin && bytes.Contains(body, []byte(`"aerolvm_route"`)) {
				http.Error(w, `{"error":"loading module: unknown module: http.reverse_proxy.upstreams.aerolvm_route"}`, http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			e.writes = append(e.writes, r.Method+" "+r.URL.Path)
		}
		resp, _ := e.emu.RoundTrip(r)
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(server.Close)
	return e, server.URL
}

func (e *restartingEdge) restart() {
	var root any
	_ = json.Unmarshal([]byte(baseCaddyConfig), &root)
	e.mu.Lock()
	// Caddy-like GETs: a restarted edge answers its old tls-mux path with
	// 400, which the first audit did not expect (#1967 kind lab).
	e.emu = caddy.NewCaddyConfigEmulator(root)
	e.mu.Unlock()
}

func (e *restartingEdge) setDown(down bool) {
	e.mu.Lock()
	e.down = down
	e.mu.Unlock()
}

func (e *restartingEdge) setFailWrites(prefix string) {
	e.mu.Lock()
	e.failWrites = prefix
	e.mu.Unlock()
}

func (e *restartingEdge) setPlugin(plugin bool, status int) {
	e.mu.Lock()
	e.plugin, e.pluginStatus = plugin, status
	e.mu.Unlock()
}

// take returns the writes and GETs since the last take.
func (e *restartingEdge) take() (writes, gets []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	writes, gets = e.writes, e.gets
	e.writes, e.gets = nil, nil
	return writes, gets
}

// config is the whole live config, as GET /config/ returns it.
func (e *restartingEdge) config(t *testing.T) string {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	req := httptest.NewRequest(http.MethodGet, "/config/", nil)
	resp, err := e.emu.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

var edgeAuditSpec = caddy.StaticRouteSpec{RouteDNSAddr: "127.0.0.1:5353", RouterAddr: "127.0.0.1:21213", ToolboxPort: 2280, LocalIP: "127.0.0.1"}

// edgeAuditService is a node's Service whose edge is e: booted, so it holds
// what boot installs (layer4 with tls-mux, the latch set, and the static
// routes when routing), as a running node's edge does.
func edgeAuditService(t *testing.T, e *restartingEdge, url string, routing, ingress bool) *Service {
	t.Helper()
	cfg := config.Config{
		EnableCaddy: true, CaddyAdminURL: url, CaddyServerID: "srv0", Domain: "sandbox.test",
		HTTPClientTimeout: 5 * time.Second, L4TLSListen: ":443", L4TLSFallback: "127.0.0.1:8443",
	}
	svc := &Service{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), caddy: caddy.New(cfg), cfg: cfg}
	ctx := context.Background()
	if err := svc.EnsureLayer4Ready(ctx); err != nil {
		t.Fatal(err)
	}
	if routing {
		// As CommitIngressProxyRouting installs them.
		if err := svc.caddy.EnsureStaticSandboxRoute(ctx, edgeAuditSpec); err != nil {
			t.Fatal(err)
		}
		if ingress {
			if err := svc.caddy.EnsureStaticIngressRoutes(ctx, edgeAuditSpec); err != nil {
				t.Fatal(err)
			}
		}
		svc.setEdgeStatic(&edgeStaticRoutes{spec: edgeAuditSpec, ingress: ingress})
	}
	e.take()
	return svc
}

// After the edge restarts alone, one audit puts back exactly what boot
// installed, with the latch still set; on a whole edge it only reads.
func TestAuditEdgePutsBackWhatBootInstalled(t *testing.T) {
	for _, tc := range []struct {
		name             string
		routing, ingress bool
		wantGets         int
	}{
		{"worker under ingress proxy routing", true, false, 2},
		{"gateway under ingress proxy routing", true, true, 5},
		{"worker without routing (layer4 only)", false, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, url := newRestartingEdge(t)
			svc := edgeAuditService(t, e, url, tc.routing, tc.ingress)
			booted := e.config(t)
			ctx := context.Background()

			repairs := edgeConfigRepairs.Value()
			if err := svc.AuditEdge(ctx); err != nil {
				t.Fatal(err)
			}
			if writes, gets := e.take(); len(writes) != 0 || len(gets) != tc.wantGets {
				t.Fatalf("whole edge: writes %v, gets %v (want none, %d)", writes, gets, tc.wantGets)
			}

			e.restart()
			if e.config(t) == booted {
				t.Fatal("harness: the restart kept the config")
			}
			if err := svc.AuditEdge(ctx); err != nil {
				t.Fatal(err)
			}
			if got := e.config(t); got != booted {
				t.Fatalf("after the audit:\n%s\nwant what boot installed:\n%s", got, booted)
			}
			if !svc.l4Ready.Load() {
				t.Fatal("the audit cleared the latch")
			}
			if got := edgeConfigRepairs.Value() - repairs; got != 1 {
				t.Fatalf("repairs counted %d, want 1", got)
			}
			if writes, _ := e.take(); len(writes) == 0 {
				t.Fatal("the audit wrote nothing")
			}

			if err := svc.AuditEdge(ctx); err != nil {
				t.Fatal(err)
			}
			if writes, _ := e.take(); len(writes) != 0 {
				t.Fatalf("second audit wrote %v", writes)
			}
		})
	}
}

// Before the latch is set, on a node with no TLS listen address, layer4 is
// the expose path's (lazy EnsureLayer4Ready): the audit neither reads nor
// writes it. With one, the audit runs boot's bootstrap instead
// (TestEdgeAuditBootstrapsLayer4AfterABootFailure).
func TestAuditEdgeLeavesLayer4BeforeTheLatch(t *testing.T) {
	e, url := newRestartingEdge(t)
	cfg := config.Config{EnableCaddy: true, CaddyAdminURL: url, CaddyServerID: "srv0", Domain: "sandbox.test", HTTPClientTimeout: 5 * time.Second}
	svc := &Service{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), caddy: caddy.New(cfg), cfg: cfg}
	if err := svc.AuditEdge(context.Background()); err != nil {
		t.Fatal(err)
	}
	if writes, gets := e.take(); len(writes) != 0 || len(gets) != 0 {
		t.Fatalf("writes %v, gets %v: want none", writes, gets)
	}
	if svc.l4Ready.Load() {
		t.Fatal("the audit set the latch")
	}
}

// After a rollback the static routes are not sandboxd's any more: the audit
// must not put them back, and it waits for a rollback in progress.
func TestAuditEdgeAfterRollback(t *testing.T) {
	e, url := newRestartingEdge(t)
	svc := edgeAuditService(t, e, url, true, true)
	ctx := context.Background()

	// A rollback holds the lock while it removes the routes.
	svc.edgeStaticMu.Lock()
	done := make(chan error, 1)
	go func() { done <- svc.AuditEdge(ctx) }()
	select {
	case err := <-done:
		t.Fatalf("the audit ran during a rollback (%v)", err)
	case <-time.After(50 * time.Millisecond):
	}
	svc.edgeStatic = nil
	svc.edgeStaticMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	e.restart()
	if err := svc.AuditEdge(ctx); err != nil {
		t.Fatal(err)
	}
	cfg := e.config(t)
	if strings.Contains(cfg, caddy.StaticSandboxRouteID) || strings.Contains(cfg, caddy.StaticSNIRouteID) {
		t.Fatalf("the audit put back a static route after the rollback:\n%s", cfg)
	}
	if !strings.Contains(cfg, `"tls-mux"`) {
		t.Fatalf("the audit did not put back tls-mux:\n%s", cfg)
	}
}

// The real RollbackIngressProxyRouting against an audit that runs while the
// rollback's batch lands in Caddy, the moment the static routes are gone
// but the rollback has not returned. The rollback clears the record before
// its batch, so that audit finds nothing of routing's to put back. Clearing
// it after the batch instead would let the audit put the owner route back,
// and it would catch every *.domain host after the move to per-sandbox
// routes (review of #1988, round 1, P3-1).
func TestAuditEdgeRacesARealRollback(t *testing.T) {
	e, url := newRestartingEdge(t)
	var (
		svc     *Service
		logs    lockedLog
		started sync.Once
		audited = make(chan error, 1)
	)
	// Batch ends with POST /load (the whole config), which the edge's
	// emulator does not serve: this front applies it as Caddy does, then
	// starts the audit and returns once the audit holds edgeStaticMu. The
	// audit's GETs then wait for the batch to finish (the client's gate).
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodPost && r.URL.Path == "/load" {
			var root any
			if err := json.Unmarshal(body, &root); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			e.mu.Lock()
			e.emu = caddy.NewCaddyConfigEmulator(root)
			e.mu.Unlock()
			started.Do(func() {
				go func() { audited <- svc.AuditEdge(context.Background()) }()
				for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
					if !svc.edgeStaticMu.TryLock() {
						return
					}
					svc.edgeStaticMu.Unlock()
				}
				t.Error("the audit never took edgeStaticMu")
			})
			return
		}
		req, _ := http.NewRequestWithContext(r.Context(), r.Method, url+r.URL.RequestURI(), bytes.NewReader(body))
		req.Header = r.Header.Clone()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(front.Close)

	// An ingress-only single node: the rollback's batch is only the removal.
	svc = edgeAuditService(t, e, front.URL, true, false)
	svc.cfg.NodeRole = config.NodeRoleIngress
	svc.logger = slog.New(slog.NewTextHandler(&logs, nil))
	if err := svc.RollbackIngressProxyRouting(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-audited:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the audit never ran: the rollback sent no /load")
	}
	if strings.Contains(logs.String(), "putting it back") {
		t.Errorf("the audit repaired the edge during the rollback:\n%s", logs.String())
	}
	if cfg := e.config(t); strings.Contains(cfg, caddy.StaticSandboxRouteID) {
		t.Fatalf("the owner static route is back after the rollback:\n%s", cfg)
	}
}

// The owner route's lookup follows the Caddy the edge came back as, not the
// one routing was committed on (#2014 item 3). Before, an edge that came
// back without the aerolvm_route plugin was sent, every minute, a route
// naming that plugin's module, and refused it until sandboxd restarted.
// An admin error on the plugin's status path says nothing about the
// plugin: the route keeps the lookup it had.
func TestAuditEdgeAsksTheRouteLookupAgain(t *testing.T) {
	const pluginSource, stockSource = `"source":"aerolvm_route"`, `"source":"a"`
	for _, tc := range []struct {
		name                    string
		committed, cameBackWith bool
		status                  int
		want                    string
	}{
		{"back without the plugin: stock lookup", true, false, 0, stockSource},
		{"back with the plugin: the plugin's lookup", false, true, 0, pluginSource},
		{"plugin's status path errors: kept", true, true, http.StatusInternalServerError, pluginSource},
		{"no change", true, true, 0, pluginSource},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, url := newRestartingEdge(t)
			e.setPlugin(tc.committed, 0)
			svc := edgeAuditService(t, e, url, false, false)
			spec := edgeAuditSpec
			spec.RouteUpstream = tc.committed
			if err := svc.caddy.EnsureStaticSandboxRoute(context.Background(), spec); err != nil {
				t.Fatal(err)
			}
			svc.setEdgeStatic(&edgeStaticRoutes{spec: spec})
			var logs bytes.Buffer
			svc.logger = slog.New(slog.NewTextHandler(&logs, nil))

			e.restart()
			e.setPlugin(tc.cameBackWith, tc.status)
			for pass := range 3 {
				if err := svc.AuditEdge(context.Background()); err != nil {
					t.Fatalf("pass %d: %v", pass, err)
				}
			}
			cfg := e.config(t)
			if !strings.Contains(cfg, caddy.StaticSandboxRouteID) || !strings.Contains(cfg, tc.want) {
				t.Fatalf("owner route after the audit, want %s:\n%s", tc.want, cfg)
			}
			changed := tc.status == 0 && tc.committed != tc.cameBackWith
			if got := svc.edgeStatic.spec.RouteUpstream; got != (tc.want == pluginSource) {
				t.Fatalf("recorded RouteUpstream = %v after the repair", got)
			}
			if got := strings.Count(logs.String(), "the owner route's lookup follows it"); got != map[bool]int{true: 1}[changed] {
				t.Fatalf("logged the change %d times, want %d:\n%s", got, map[bool]int{true: 1}[changed], logs.String())
			}
		})
	}
}

// An edge that does not answer: the audit returns the error and writes
// nothing; the repair's own failure is returned too.
func TestAuditEdgeErrors(t *testing.T) {
	e, url := newRestartingEdge(t)
	svc := edgeAuditService(t, e, url, true, false)
	ctx := context.Background()

	e.setDown(true)
	if err := svc.AuditEdge(ctx); err == nil || !strings.Contains(err.Error(), "edge audit") {
		t.Fatalf("err = %v, want the read's error", err)
	}
	e.setDown(false)
	if writes, _ := e.take(); len(writes) != 0 {
		t.Fatalf("writes %v while down", writes)
	}

	// A restarted edge that refuses a write: each step's error comes back,
	// and the next audit tries again.
	gateway := edgeAuditService(t, e, url, true, true)
	for _, tc := range []struct{ path, want string }{
		{"/config/apps/layer4", "bootstrap caddy layer4"},
		{"/id/" + caddy.StaticSandboxRouteID, "owner route"},
		{"/id/" + caddy.StaticLoopbackRouteID, "ingress routes"},
	} {
		e.restart()
		e.setFailWrites(tc.path)
		if err := gateway.AuditEdge(ctx); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("writes to %s refused: err = %v, want %q", tc.path, err, tc.want)
		}
	}
	e.setFailWrites("")
	if err := gateway.AuditEdge(ctx); err != nil {
		t.Fatalf("the next audit: %v", err)
	}
}

// A Caddy that is not enabled, and a pure server node, run no audit.
func TestStartEdgeAuditScope(t *testing.T) {
	e, url := newRestartingEdge(t)
	off := &Service{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), caddy: caddy.New(config.Config{}), cfg: config.Config{}}
	if err := off.AuditEdge(context.Background()); err != nil {
		t.Fatal(err)
	}
	server := edgeAuditService(t, e, url, false, false)
	server.cfg.NodeRole = config.NodeRoleServer
	restore := edgeAuditInterval
	edgeAuditInterval = 5 * time.Millisecond
	t.Cleanup(func() { edgeAuditInterval = restore })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	off.StartEdgeAudit(ctx)
	server.StartEdgeAudit(ctx)
	time.Sleep(50 * time.Millisecond)
	if writes, gets := e.take(); len(writes) != 0 || len(gets) != 0 {
		t.Fatalf("an audit ran: writes %v, gets %v", writes, gets)
	}
}

// The loop logs a run of failures once, and the recovery once.
func TestStartEdgeAuditLogsOncePerRun(t *testing.T) {
	e, url := newRestartingEdge(t)
	svc := edgeAuditService(t, e, url, true, false)
	var logs bytes.Buffer
	lw := &lockedWriter{w: &logs}
	svc.logger = slog.New(slog.NewTextHandler(lw, &slog.HandlerOptions{Level: slog.LevelInfo}))
	restore := edgeAuditInterval
	edgeAuditInterval = 5 * time.Millisecond
	t.Cleanup(func() { edgeAuditInterval = restore })

	e.setDown(true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.StartEdgeAudit(ctx)
	count := func(s string) int {
		lw.mu.Lock()
		defer lw.mu.Unlock()
		return strings.Count(logs.String(), s)
	}
	if !waitFor(5*time.Second, func() bool { return count("edge audit failed") == 1 }) {
		t.Fatal("no failure logged")
	}
	time.Sleep(30 * time.Millisecond) // several more failed passes
	// The edge restarts while it is down and comes back with its base
	// config. Restart first: up first, a pass between the two would find
	// the old config whole, log the recovery with no repair, and leave the
	// repair to a later pass (#2148).
	e.restart()
	e.setDown(false)
	if !waitFor(5*time.Second, func() bool { return count("holds what sandboxd installs again") == 1 }) {
		t.Fatal("no recovery logged")
	}
	if got := count("edge audit failed"); got != 1 {
		t.Fatalf("logged %d failures, want 1:\n%s", got, logs.String())
	}
	// The pass that logs the recovery is the one that repaired: AuditEdge
	// logs the repair and writes before it returns nil.
	if got := count("lost what sandboxd installed"); got != 1 {
		t.Fatalf("logged %d repairs, want 1:\n%s", got, logs.String())
	}
	if cfg := e.config(t); !strings.Contains(cfg, `"tls-mux"`) || !strings.Contains(cfg, caddy.StaticSandboxRouteID) {
		t.Fatalf("the recovery was logged, but the edge lacks tls-mux or the owner route:\n%s", cfg)
	}
}
