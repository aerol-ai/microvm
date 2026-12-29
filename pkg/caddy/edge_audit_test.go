package caddy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// MissingEdgeConfig names the parts Caddy does not have: the layer4 app, its
// tls-mux listener (only with a tls listen address), and each static route
// by @id. With a tls listen address it asks tls-mux's listen first and
// reads the layer4 app only when that does not prove it whole; Caddy
// answers a GET of a path under a missing key with 400. It never writes.
func TestMissingEdgeConfig(t *testing.T) {
	const whole = `{"apps":{
	  "http":{"servers":{"srv0":{"routes":[{"@id":"sandbox-static-owner"}]}}},
	  "layer4":{"servers":{"tls-mux":{"listen":[":443"],"routes":[{"@id":"sandbox-static-sni"}]}}}}}`
	const restarted = `{"apps":{"http":{"servers":{"srv0":{"routes":[{"@id":"api"}]}}}}}`
	const noServers = `{"apps":{"layer4":{}}}`
	const noMux = `{"apps":{"http":{"servers":{"srv0":{"routes":[]}}},"layer4":{"servers":{}}}}`
	const muxNoListen = `{"apps":{"layer4":{"servers":{"tls-mux":{"routes":[]}}}}}`
	const (
		listen = "/config/apps/layer4/servers/tls-mux/listen"
		app    = "/config/apps/layer4"
		owner  = "/id/sandbox-static-owner"
		sni    = "/id/sandbox-static-sni"
	)
	ids := []string{"sandbox-static-owner", "sandbox-static-sni"}
	for _, tc := range []struct {
		name     string
		config   string
		listen   string
		layer4   bool
		ids      []string
		want     []string
		wantGets []string
	}{
		{"whole: the layer4 app is not read", whole, ":443", true, ids, nil, []string{listen, owner, sni}},
		{"restarted", restarted, ":443", true, ids, []string{"layer4", "layer4 tls-mux", "sandbox-static-owner", "sandbox-static-sni"}, []string{listen, app, owner, sni}},
		{"tls-mux gone", noMux, ":443", true, nil, []string{"layer4 tls-mux"}, []string{listen, app}},
		{"layer4 without servers", noServers, ":443", true, nil, []string{"layer4 tls-mux"}, []string{listen, app}},
		{"tls-mux without listen: read as before", muxNoListen, ":443", true, nil, nil, []string{listen, app}},
		{"no tls listen: tls-mux not asked", noMux, "", true, nil, nil, []string{app}},
		{"layer4 not asked", restarted, ":443", false, []string{"sandbox-static-owner"}, []string{"sandbox-static-owner"}, []string{owner}},
		{"nothing to ask", restarted, ":443", false, nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var root any
			if err := json.Unmarshal([]byte(tc.config), &root); err != nil {
				t.Fatal(err)
			}
			emu := NewCaddyConfigEmulator(root)
			var mu sync.Mutex
			var gets []string
			var writes int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.Method == http.MethodGet {
					gets = append(gets, r.URL.Path)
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
			if !reflect.DeepEqual(gets, tc.wantGets) || writes != 0 {
				t.Fatalf("gets %q, %d writes: want %q, 0", gets, writes, tc.wantGets)
			}
		})
	}
}

// The healthy edge's layer4 read does not grow with the sandboxes: with a
// tls listen address the audit reads tls-mux's listen, not the layer4 app,
// which holds every tls-mux route and tcp-port server (#2014 item 1). The
// audit runs each minute on every node.
func TestMissingEdgeConfigHealthyReadDoesNotGrow(t *testing.T) {
	read := func(t *testing.T, routes int) int {
		t.Helper()
		mux := map[string]any{"listen": []any{":443"}}
		servers := map[string]any{tlsMuxServerID: mux}
		var rs []any
		for i := range routes {
			rs = append(rs, map[string]any{"@id": fmt.Sprintf("sandbox-sb%06d-tls-8443", i), "match": []any{map[string]any{"tls": map[string]any{"sni": []any{fmt.Sprintf("sb%06d-8443.sandbox.test", i)}}}}})
			servers[fmt.Sprintf("sandbox-tcp-%d", 30000+i)] = map[string]any{"listen": []any{fmt.Sprintf(":%d", 30000+i)}}
		}
		mux["routes"] = rs
		emu := NewCaddyConfigEmulator(map[string]any{"apps": map[string]any{"layer4": map[string]any{"servers": servers}}})
		var mu sync.Mutex
		bytesRead := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			resp, _ := emu.RoundTrip(r)
			body, _ := io.ReadAll(resp.Body)
			mu.Lock()
			bytesRead += len(body)
			mu.Unlock()
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(body)
		}))
		t.Cleanup(server.Close)
		c := New(config.Config{EnableCaddy: true, CaddyAdminURL: server.URL, CaddyServerID: "srv0", HTTPClientTimeout: 5 * time.Second, L4TLSListen: ":443", L4TLSFallback: "127.0.0.1:8443"})
		got, err := c.MissingEdgeConfig(context.Background(), true, nil)
		if err != nil || got != nil {
			t.Fatalf("%d routes: missing %q, %v; want a whole edge", routes, got, err)
		}
		mu.Lock()
		defer mu.Unlock()
		return bytesRead
	}
	small, large := read(t, 1), read(t, 5000)
	t.Logf("a healthy check read %d bytes with 1 route, %d with 5000", small, large)
	if small != large || large > 64 {
		t.Fatalf("a healthy check read %d bytes with 1 route and %d with 5000: want the same few bytes", small, large)
	}
}

// A tls-mux listen read that fails is the audit's error, like the layer4
// read's; a 4xx falls back to reading the layer4 app.
func TestTLSMuxListening(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		want    bool
		wantErr bool
	}{
		{"listening", http.StatusOK, `[":443"]`, true, false},
		{"null", http.StatusOK, `null`, false, false},
		{"empty", http.StatusOK, `[]`, false, false},
		{"not a list", http.StatusOK, `{"x":1}`, false, false},
		{"too big to be a listen list", http.StatusOK, `["` + strings.Repeat("a", tlsMuxListenMax) + `"]`, false, false},
		{"invalid traversal", http.StatusBadRequest, `{"error":"invalid traversal path at: config/apps/layer4"}`, false, false},
		{"caddy error", http.StatusInternalServerError, `{"error":"boom"}`, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			t.Cleanup(server.Close)
			c := New(config.Config{EnableCaddy: true, CaddyAdminURL: server.URL, HTTPClientTimeout: 5 * time.Second, L4TLSListen: ":443"})
			got, err := c.tlsMuxListening(context.Background())
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Fatalf("tlsMuxListening = %v, %v; want %v, error %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
	// Caddy not answering at all.
	server := httptest.NewServer(http.NotFoundHandler())
	url := server.URL
	server.Close()
	c := New(config.Config{EnableCaddy: true, CaddyAdminURL: url, HTTPClientTimeout: 5 * time.Second, L4TLSListen: ":443"})
	if _, err := c.tlsMuxListening(context.Background()); err == nil {
		t.Fatal("no error from a Caddy that does not answer")
	}
	if _, err := c.MissingEdgeConfig(context.Background(), true, nil); err == nil || !strings.Contains(err.Error(), "edge audit") {
		t.Fatalf("MissingEdgeConfig with a Caddy that does not answer: %v", err)
	}
	// An admin URL no request can be made from.
	bad := &Client{enabled: true, baseURL: "http://bad\x7f", httpClient: http.DefaultClient, l4TLSListen: ":443"}
	if got, err := bad.tlsMuxListening(context.Background()); got || err == nil {
		t.Fatalf("tlsMuxListening with a bad admin URL = %v, %v; want false and an error", got, err)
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
