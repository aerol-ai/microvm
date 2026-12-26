//go:build integration

package isolate

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/jsbundle"
)

// realWorkerd is the workerd a real-binary test runs:
// SB_ISOLATE_WORKERD_PATH, or the install path.
func realWorkerd(t *testing.T) string {
	t.Helper()
	workerd := os.Getenv("SB_ISOLATE_WORKERD_PATH")
	if workerd == "" {
		workerd = "/usr/local/bin/workerd"
	}
	if _, err := os.Stat(workerd); err != nil {
		t.Skipf("workerd not available at %s (set SB_ISOLATE_WORKERD_PATH): %v", workerd, err)
	}
	return workerd
}

// TestWorkerFetchGoesThroughItsEgressSlot runs a real workerd group and
// checks where a Worker's plain fetch() goes, for each kind of sandbox: an
// open policy and an allow list reach the host's egress proxy through the
// sandbox's own slot, a denied host and block-all get the policy's 403,
// and a sandbox with no policy gets EGRESS_DENY's 403. The proxy's
// transport is a stand-in, so the test needs no network and sees every
// request that left the group. None of this uses workerd's "internet"
// service, which the config points at the deny socket (#2358): the
// controller gives every Worker it loads a globalOutbound of its own.
func TestWorkerFetchGoesThroughItsEgressSlot(t *testing.T) {
	workerd := realWorkerd(t)
	var mu sync.Mutex
	var upstream []string
	prev := egressTransport
	t.Cleanup(func() { egressTransport = prev })
	egressTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		upstream = append(upstream, r.URL.Host)
		mu.Unlock()
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header),
			Body: io.NopCloser(strings.NewReader("upstream:" + r.URL.Host))}, nil
	})
	seen := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), upstream...)
	}

	h, err := NewHost(HostConfig{WorkerdPath: workerd, GroupKey: "egress", RunDir: shortRunDir(t), StartTimeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	var obsMu sync.Mutex
	observed := map[string]string{}
	h.SetEgressObserver(func(sandboxID, _, destination string) {
		obsMu.Lock()
		observed[destination] = sandboxID
		obsMu.Unlock()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := h.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer h.Stop()

	bundle, err := jsbundle.BuildFromSource("m.js", `export default { async fetch(req) {
  const t = new URL(req.url).searchParams.get("t");
  try {
    const r = await fetch(t);
    return new Response("status=" + r.status + " body=" + await r.text());
  } catch (e) {
    return new Response("throw=" + (e && e.message ? e.message : String(e)));
  }
} };`, "")
	if err != nil {
		t.Fatal(err)
	}
	policies := map[string]*EgressPolicy{
		"sb-open":  {},
		"sb-allow": {Allow: []string{"allowed.test"}},
		"sb-block": {BlockAll: true},
		"sb-none":  nil, // loaded with no policy: no slot, EGRESS_DENY
	}
	for id, p := range policies {
		if err := h.Load(id, bundle); err != nil {
			t.Fatal(err)
		}
		if p != nil {
			if err := h.ClaimEgressPolicy(id, *p); err != nil {
				t.Fatalf("%s: %v", id, err)
			}
		}
	}

	for _, tc := range []struct {
		id, target string
		want       string // the Worker's answer starts with this
		proxied    bool   // the host's egress proxy sent it upstream
	}{
		{"sb-open", "http://open.test/a", "status=200 body=upstream:open.test", true},
		{"sb-allow", "http://allowed.test/b", "status=200 body=upstream:allowed.test", true},
		{"sb-allow", "http://denied.test/c", "status=403", false},
		{"sb-block", "http://blocked.test/d", "status=403", false},
		{"sb-none", "http://none.test/e", "status=403", false},
	} {
		t.Run(tc.id+" "+tc.target, func(t *testing.T) {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://ctrl/?t="+url.QueryEscape(tc.target), nil)
			resp, err := h.Invoke(ctx, tc.id, req)
			if err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if !strings.HasPrefix(string(body), tc.want) {
				t.Fatalf("Worker answered %q, want it to start with %q", body, tc.want)
			}
			host := strings.TrimPrefix(tc.target, "http://")
			host = host[:strings.Index(host, "/")]
			went := false
			for _, u := range seen() {
				went = went || u == host
			}
			if went != tc.proxied {
				t.Fatalf("egress proxy sent %s upstream: %v, want %v (it sent %v)", host, went, tc.proxied, seen())
			}
			if tc.proxied {
				obsMu.Lock()
				by := ""
				for dest, id := range observed {
					if dest == host || strings.HasPrefix(dest, host+":") {
						by = id
					}
				}
				obsMu.Unlock()
				if by != tc.id {
					t.Fatalf("egress for %s was put down to %q, want %q (observed %v)", host, by, tc.id, observed)
				}
			}
		})
	}
}
