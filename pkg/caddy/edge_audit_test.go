package caddy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// MissingEdgeConfig names the parts Caddy does not have: the layer4 app, its
// tls-mux listener (only with a tls listen address), and each static route
// by @id. It reads tls-mux from the layer4 app it already got, since Caddy
// answers a GET of a path under a missing key with 400, and it never writes.
func TestMissingEdgeConfig(t *testing.T) {
	const whole = `{"apps":{
	  "http":{"servers":{"srv0":{"routes":[{"@id":"sandbox-static-owner"}]}}},
	  "layer4":{"servers":{"tls-mux":{"listen":[":443"],"routes":[{"@id":"sandbox-static-sni"}]}}}}}`
	const restarted = `{"apps":{"http":{"servers":{"srv0":{"routes":[{"@id":"api"}]}}}}}`
	const noServers = `{"apps":{"layer4":{}}}`
	const noMux = `{"apps":{"http":{"servers":{"srv0":{"routes":[]}}},"layer4":{"servers":{}}}}`
	ids := []string{"sandbox-static-owner", "sandbox-static-sni"}
	for _, tc := range []struct {
		name     string
		config   string
		listen   string
		layer4   bool
		ids      []string
		want     []string
		wantGets int
	}{
		{"whole", whole, ":443", true, ids, nil, 3},
		{"restarted", restarted, ":443", true, ids, []string{"layer4", "layer4 tls-mux", "sandbox-static-owner", "sandbox-static-sni"}, 3},
		{"tls-mux gone", noMux, ":443", true, nil, []string{"layer4 tls-mux"}, 1},
		{"layer4 without servers", noServers, ":443", true, nil, []string{"layer4 tls-mux"}, 1},
		{"no tls listen: tls-mux not asked", noMux, "", true, nil, nil, 1},
		{"layer4 not asked", restarted, ":443", false, []string{"sandbox-static-owner"}, []string{"sandbox-static-owner"}, 1},
		{"nothing to ask", restarted, ":443", false, nil, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var root any
			if err := json.Unmarshal([]byte(tc.config), &root); err != nil {
				t.Fatal(err)
			}
			emu := NewCaddyConfigEmulator(root)
			var mu sync.Mutex
			var gets, writes int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.Method == http.MethodGet {
					gets++
				} else {
					writes++
				}
				resp, _ := emu.RoundTrip(r)
				w.WriteHeader(resp.StatusCode)
				_, _ = io.Copy(w, resp.Body)
			}))
			t.Cleanup(server.Close)
			c := New(config.Config{EnableCaddy: true, CaddyAdminURL: server.URL, CaddyServerID: "srv0", HTTPClientTimeout: 5 * time.Second, L4TLSListen: tc.listen, L4TLSFallback: "127.0.0.1:8443"})
			got, err := c.MissingEdgeConfig(context.Background(), tc.layer4, tc.ids)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("missing = %q, want %q", got, tc.want)
			}
			mu.Lock()
			defer mu.Unlock()
			if gets != tc.wantGets || writes != 0 {
				t.Fatalf("gets %d, writes %d: want %d, 0", gets, writes, tc.wantGets)
			}
		})
	}
}

// A Caddy that does not answer is an error, never "missing"; a disabled
// client has nothing to check.
func TestMissingEdgeConfigErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	c := New(config.Config{EnableCaddy: true, CaddyAdminURL: server.URL, HTTPClientTimeout: 5 * time.Second})
	if got, err := c.MissingEdgeConfig(context.Background(), true, nil); err == nil {
		t.Fatalf("missing = %q with a failing Caddy, want an error", got)
	}
	if got, err := c.MissingEdgeConfig(context.Background(), false, []string{"sandbox-static-owner"}); err == nil {
		t.Fatalf("static routes: missing = %q with a failing Caddy, want an error", got)
	}
	off := New(config.Config{})
	if got, err := off.MissingEdgeConfig(context.Background(), true, []string{"x"}); err != nil || got != nil {
		t.Fatalf("disabled: %q, %v", got, err)
	}
}
