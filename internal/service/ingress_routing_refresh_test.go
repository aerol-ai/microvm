package service

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/routedns"
	"github.com/aerol-ai/microvm/pkg/caddy"
)

// responderAnswers reports whether the route responder at addr answers
// its probe name within a short wait.
func responderAnswers(addr string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := directResolver(addr).LookupHost(ctx, routedns.ProbeName+".")
	return err == nil
}

// A Caddy that ran on across the restart still holds the owner route an
// older sandboxd wrote. Engaging brings it up to date, in place, with one
// write, and only then does the responder answer anything.
func TestIngressRoutingRefreshesAnOlderOwnerRouteFirst(t *testing.T) {
	svc, fc, _, opts := newRoutingHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	current, err := json.Marshal(svc.caddy.StaticSandboxRoute(opts.Static))
	if err != nil {
		t.Fatal(err)
	}
	newName := "{http.request.host}." + routedns.OwnerZone + "."
	older := strings.ReplaceAll(string(current), newName, "{http.request.host}.")
	req, _ := http.NewRequestWithContext(ctx, http.MethodPut, svc.cfg.CaddyAdminURL+"/config/apps/http/servers/srv0/routes/0", bytes.NewReader([]byte(older)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if !strings.Contains(fc.config(t), `"{http.request.host}."`) {
		t.Fatal("the older route is not in Caddy (harness broken)")
	}

	var refreshes, answeredDuring atomic.Int32
	fc.mu.Lock()
	fc.onWrite = func(r *http.Request) {
		if r.Method == http.MethodPatch && r.URL.Path == "/id/"+caddy.StaticSandboxRouteID {
			refreshes.Add(1)
			if responderAnswers(svc.cfg.RouteDNSAddr) {
				answeredDuring.Add(1)
			}
		}
	}
	fc.mu.Unlock()
	_, writesBefore := fc.counts()
	r, err := svc.StartIngressProxyRouting(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	if refreshes.Load() != 1 || answeredDuring.Load() != 0 {
		t.Fatalf("refreshes=%d, responder answered during %d: want one refresh, before the responder answers", refreshes.Load(), answeredDuring.Load())
	}
	if _, writes := fc.counts(); writes != writesBefore+1 {
		t.Fatalf("engage wrote %d times, want once", writes-writesBefore)
	}
	cfg := fc.config(t)
	if strings.Contains(cfg, `"{http.request.host}."`) || !strings.Contains(cfg, newName) {
		t.Fatalf("owner route after engage still asks the bare Host:\n%s", cfg)
	}
	if !responderAnswers(svc.cfg.RouteDNSAddr) {
		t.Fatal("the responder does not answer after engage")
	}
}

// Steady state writes nothing: the next boot finds the route commit wrote
// and leaves it, in the plugin's lookup form too, although engage does not
// know the Caddy binary's form (commit asks it).
func TestIngressRoutingNextBootWritesNothing(t *testing.T) {
	for _, plugin := range []bool{true, false} {
		t.Run(map[bool]string{true: "plugin", false: "stock"}[plugin], func(t *testing.T) {
			svc, fc, _, opts := newRoutingHarness(t)
			fc.mu.Lock()
			fc.plugin = plugin
			fc.mu.Unlock()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			first, err := svc.StartIngressProxyRouting(ctx, opts)
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.CommitIngressProxyRouting(ctx, first, true); err != nil {
				t.Fatal(err)
			}
			first.Stop()
			if got := strings.Contains(fc.config(t), `"aerolvm_route"`); got != plugin {
				t.Fatalf("commit wrote the plugin form: %v, want %v", got, plugin)
			}

			loads, writes := fc.counts()
			next, err := svc.StartIngressProxyRouting(ctx, opts)
			if err != nil {
				t.Fatal(err)
			}
			defer next.Stop()
			if l, w := fc.counts(); l != loads || w != writes {
				t.Fatalf("the next engage wrote Caddy: loads %d→%d, writes %d→%d", loads, l, writes, w)
			}
		})
	}
}

// A Caddy that answers but cannot be read or written is no place to serve
// the responder next to: engage is refused, and nothing ever answers.
func TestIngressRoutingRefusedWhenTheOwnerRouteCannotBeChecked(t *testing.T) {
	svc, _, _, opts := newRoutingHarness(t)
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(broken.Close)
	svc.caddy = caddy.New(config.Config{EnableCaddy: true, CaddyAdminURL: broken.URL, CaddyServerID: "srv0",
		Domain: "sandbox.test", HTTPClientTimeout: 2 * time.Second})

	r, err := svc.StartIngressProxyRouting(context.Background(), opts)
	if err == nil {
		r.Stop()
		t.Fatal("engage succeeded next to an owner route it could not check")
	}
	if !strings.Contains(err.Error(), "owner's static route") {
		t.Fatalf("engage error = %v", err)
	}
	if responderAnswers(svc.cfg.RouteDNSAddr) {
		t.Fatal("the responder answers after a refused engage")
	}
}

// newIngressRefreshHarness is an ingress-only cluster node (commit gives it
// the tls-mux routes) whose Caddy holds tlsMux as its tls-mux routes.
func newIngressRefreshHarness(t *testing.T, tlsMux ...string) (*Service, *wholeCaddy, IngressRoutingOptions, *fakeWatcherCluster) {
	t.Helper()
	svc, fc, _, opts := newRoutingHarness(t)
	svc.cfg.EnableCluster = true
	svc.cfg.NodeRole = "ingress"
	svc.cfg.AutoReconcile = false
	svc.caddy = caddy.New(config.Config{
		EnableCaddy: true, CaddyAdminURL: svc.cfg.CaddyAdminURL, CaddyServerID: "srv0",
		Domain: "sandbox.test", L4TLSListen: ":443", L4TLSFallback: "127.0.0.1:8443", HTTPClientTimeout: 5 * time.Second,
	})
	routes := append(append([]string(nil), tlsMux...), `{"handle":[{"handler":"proxy","upstreams":[{"dial":["127.0.0.1:8443"]}]}]}`)
	var root any
	if err := json.Unmarshal([]byte(`{"apps":{"http":{"servers":{"srv0":{"routes":[{"handle":[]}]}}},
	  "layer4":{"servers":{"tls-mux":{"listen":[":443"],"routes":[`+strings.Join(routes, ",")+`]}}}}}`), &root); err != nil {
		t.Fatal(err)
	}
	fc.mu.Lock()
	fc.emu = caddy.NewConfigEmulator(root)
	fc.mu.Unlock()
	fw := &fakeWatcherCluster{Noop: cluster.NewNoop("ing-1", "", "")}
	svc.AttachCluster(fw)
	opts.SystemResolver = directResolver(svc.cfg.RouteDNSAddr) // as if ~rt.internal routes here
	return svc, fc, opts, fw
}

// selfDialRanges is the self-dial route's range list, whatever it holds.
var selfDialRanges = regexp.MustCompile(`"ranges":\[[^\]]*\]`)

// #2080: a Caddy that ran on across the restart still holds the tls-mux
// routes an older sandboxd wrote. Engaging brings them up to date, in
// place, before the responder answers anything; before, they kept the
// older form until commit.
func TestIngressRoutingRefreshesOlderTLSMuxRoutesFirst(t *testing.T) {
	shape := caddy.New(config.Config{EnableCaddy: true, Domain: "sandbox.test", L4TLSListen: ":443", L4TLSFallback: "127.0.0.1:8443"})
	var current, older []string
	spec := caddy.StaticRouteSpec{RouteDNSAddr: "x", RouterAddr: "127.0.0.1:21213", ToolboxPort: 2280, LocalIP: "127.0.0.1"}
	for _, r := range shape.StaticIngressRoutes(spec) {
		raw, _ := json.Marshal(r)
		current = append(current, string(raw))
	}
	older = append(older,
		selfDialRanges.ReplaceAllString(current[0], `"ranges":["127.0.0.1/32"]`),
		current[1],
		strings.Replace(current[2], "{l4.tls.server_name}."+caddy.RouteDNSZone+":443", "{l4.tls.server_name}:443", 1))
	if older[0] == current[0] || older[2] == current[2] {
		t.Fatal("the older routes are the current ones (fixture broken)")
	}
	svc, fc, opts, _ := newIngressRefreshHarness(t, older...)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var refreshed []string
	var answeredDuring atomic.Int32
	fc.mu.Lock()
	fc.onWrite = func(r *http.Request) {
		if r.Method == http.MethodPatch {
			refreshed = append(refreshed, strings.TrimPrefix(r.URL.Path, "/id/"))
			if responderAnswers(svc.cfg.RouteDNSAddr) {
				answeredDuring.Add(1)
			}
		}
	}
	fc.mu.Unlock()
	r, err := svc.StartIngressProxyRouting(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	fc.mu.Lock()
	got := strings.Join(refreshed, ",")
	fc.mu.Unlock()
	if got != caddy.StaticLoopbackRouteID+","+caddy.StaticSNIRouteID || answeredDuring.Load() != 0 {
		t.Fatalf("refreshed %q, responder answered during %d: want the two older routes, before the responder answers", got, answeredDuring.Load())
	}
	cfg := fc.config(t)
	if strings.Contains(cfg, "127.0.0.1/32") || !strings.Contains(cfg, "{l4.tls.server_name}."+caddy.RouteDNSZone+":443") {
		t.Fatalf("tls-mux routes after engage still in the older form:\n%s", cfg)
	}
}

// Steady state on an ingress node writes nothing: the next boot finds the
// tls-mux routes commit wrote, in either dial form, and leaves them.
func TestIngressNodeNextBootWritesNothing(t *testing.T) {
	for _, l4 := range []bool{true, false} {
		t.Run(map[bool]string{true: "layer4 handler", false: "resolver dial"}[l4], func(t *testing.T) {
			svc, fc, opts, fw := newIngressRefreshHarness(t)
			fc.mu.Lock()
			fc.plugin, fc.l4Plugin = l4, l4
			fc.mu.Unlock()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			first, err := svc.StartIngressProxyRouting(ctx, opts)
			if err != nil {
				t.Fatal(err)
			}
			go fw.fn(nil, nil)
			if err := svc.CommitIngressProxyRouting(ctx, first, true); err != nil {
				t.Fatal(err)
			}
			first.Stop()
			cfg := fc.config(t)
			if !strings.Contains(cfg, caddy.StaticSNIRouteID) || strings.Contains(cfg, `"handler":"aerolvm_route"`) != l4 {
				t.Fatalf("commit wrote the SNI route in the wrong form (layer4 %v):\n%s", l4, cfg)
			}
			loads, writes := fc.counts()
			next, err := svc.StartIngressProxyRouting(ctx, opts)
			if err != nil {
				t.Fatal(err)
			}
			defer next.Stop()
			if l, w := fc.counts(); l != loads || w != writes {
				t.Fatalf("the next engage wrote Caddy: loads %d→%d, writes %d→%d", loads, l, writes, w)
			}
		})
	}
}

// A tls-mux route Caddy answers for but cannot be read refuses engage,
// as the owner route does; nothing ever answers.
func TestIngressRoutingRefusedWhenTheTLSMuxRoutesCannotBeChecked(t *testing.T) {
	svc, fc, opts, _ := newIngressRefreshHarness(t, `{"@id":"`+caddy.StaticLoopbackRouteID+`","handle":[]}`)
	fc.mu.Lock()
	inner := fc.emu
	fc.emu = tripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/id/"+caddy.StaticLoopbackRouteID {
			return &http.Response{StatusCode: http.StatusInternalServerError, Body: http.NoBody}, nil
		}
		return inner.RoundTrip(r)
	})
	fc.mu.Unlock()
	r, err := svc.StartIngressProxyRouting(context.Background(), opts)
	if err == nil {
		r.Stop()
		t.Fatal("engage succeeded next to tls-mux routes it could not check")
	}
	if !strings.Contains(err.Error(), "tls-mux static routes") {
		t.Fatalf("engage error = %v", err)
	}
	if responderAnswers(svc.cfg.RouteDNSAddr) {
		t.Fatal("the responder answers after a refused engage")
	}
}

type tripFunc func(*http.Request) (*http.Response, error)

func (f tripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
