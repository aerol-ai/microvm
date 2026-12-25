package service

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
