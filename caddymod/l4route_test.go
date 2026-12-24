package caddymod

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/mholt/caddy-l4/layer4"
	_ "github.com/mholt/caddy-l4/modules/l4proxy"
	_ "github.com/mholt/caddy-l4/modules/l4tls"
	"github.com/miekg/dns"
)

// The name the ingress route asks for (pkg/caddy staticSNIHandle).
const l4TestName = "{l4.tls.server_name}.rt.internal."

func newL4Route(t testing.TB, resolver string) *L4Route {
	t.Helper()
	h := &L4Route{Name: l4TestName, Port: "443", Resolver: resolver}
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Cleanup() })
	return h
}

// l4conn is a connection as tls-mux hands it to the route: the tls matcher
// has set the SNI placeholder.
func l4conn(t testing.TB, sni string) *layer4.Connection {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	cx := layer4.WrapConnection(a, nil, nil)
	cx.Replacer().Set("l4.tls.server_name", sni)
	return cx
}

// nextProxy stands in for the stock proxy: it reads the dial address the
// way the proxy does, through the placeholder.
type nextProxy struct {
	calls int
	dial  string
}

func (n *nextProxy) Handle(cx *layer4.Connection) error {
	n.calls++
	n.dial = cx.Replacer().ReplaceAll("{"+L4UpstreamPlaceholder+"}", "")
	return nil
}

func TestL4RouteHandle(t *testing.T) {
	const owner = "sb1.sandbox.test.rt.internal."
	cases := []struct {
		name    string
		sni     string
		zone    map[string]answer
		dial    string // "" = next not called
		noRoute bool   // the error is errNoL4Route
		queries int
	}{
		{"an owner by address", "sb1.sandbox.test", map[string]answer{owner: {ip: "10.2.0.7"}}, "10.2.0.7:443", false, 1},
		// LocalIP: the loopback route hands it to the HTTPS site.
		{"this node", "sb1.sandbox.test", map[string]answer{owner: {ip: "127.0.0.1"}}, "127.0.0.1:443", false, 1},
		{"an owner by name", "sb1.sandbox.test", map[string]answer{owner: {cname: "w-1.nodes.example"}}, "w-1.nodes.example:443", false, 1},
		{"an upper-case SNI", "SB1.Sandbox.TEST", map[string]answer{owner: {ip: "10.2.0.7"}}, "10.2.0.7:443", false, 1},
		// A custom domain this cell does not route: closed, as the failed
		// dial closed it before.
		{"no route", "shop.example.com", nil, "", true, 1},
		{"no A record", "sb1.sandbox.test", map[string]answer{owner: {}}, "", true, 1},
		{"a responder error", "sb1.sandbox.test", map[string]answer{owner: {rcode: dns.RcodeServerFailure}}, "", false, 1},
		{"no SNI", "", nil, "", true, 0},
		{"an SNI DNS cannot carry", strings.Repeat("a", 64) + ".sandbox.test", nil, "", true, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, addr := startResponder(t, tc.zone)
			h := newL4Route(t, addr)
			next := &nextProxy{}
			err := h.Handle(l4conn(t, tc.sni), next)
			switch {
			case tc.dial != "":
				if err != nil || next.calls != 1 || next.dial != tc.dial {
					t.Fatalf("err=%v calls=%d dial=%q, want %q", err, next.calls, next.dial, tc.dial)
				}
			case next.calls != 0:
				t.Fatalf("the proxy ran (dial %q), want the connection closed", next.dial)
			case err == nil:
				t.Fatal("no error, want the connection closed")
			case errors.Is(err, errNoL4Route) != tc.noRoute:
				t.Fatalf("err = %v, errNoL4Route = %v", err, tc.noRoute)
			}
			if got := resp.total(); got != tc.queries {
				t.Fatalf("%d queries, want %d", got, tc.queries)
			}
		})
	}
}

// One lookup per name per refresh: answers and "no route" are reused, an
// error is not, as in the upstream source.
func TestL4RouteCachesAnswers(t *testing.T) {
	resp, addr := startResponder(t, map[string]answer{
		"sb1.sandbox.test.rt.internal.": {ip: "10.2.0.7"},
		"bad.sandbox.test.rt.internal.": {rcode: dns.RcodeServerFailure},
	})
	h := newL4Route(t, addr)
	for _, sni := range []string{"sb1.sandbox.test", "shop.example.com", "bad.sandbox.test"} {
		for range 3 {
			_ = h.Handle(l4conn(t, sni), &nextProxy{})
		}
	}
	for name, want := range map[string]int{
		"sb1.sandbox.test.rt.internal.": 1,
		"shop.example.com.rt.internal.": 1,
		"bad.sandbox.test.rt.internal.": 3,
	} {
		if got := resp.count(name); got != want {
			t.Errorf("%s: %d queries, want %d", name, got, want)
		}
	}
}

func TestL4RouteProvision(t *testing.T) {
	full := func() L4Route { return L4Route{Name: l4TestName, Port: "443", Resolver: "127.0.0.1:53053"} }
	cases := []struct {
		name   string
		change func(*L4Route)
	}{
		{"no name", func(h *L4Route) { h.Name = "" }},
		{"no port", func(h *L4Route) { h.Port = "" }},
		{"no resolver", func(h *L4Route) { h.Resolver = "" }},
		{"a resolver with no port", func(h *L4Route) { h.Resolver = "127.0.0.1" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := full()
			tc.change(&h)
			if err := h.Provision(caddy.Context{}); err == nil {
				_ = h.Cleanup()
				t.Fatal("provisioned, want an error")
			}
		})
	}
	h := full()
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	defer h.Cleanup()
	if h.Refresh != caddy.Duration(defaultRefresh) || h.MaxEntries != defaultMaxEntries {
		t.Fatalf("defaults: refresh %v, max entries %d", h.Refresh, h.MaxEntries)
	}
}

func readL4Status(t *testing.T, method string) (status, int) {
	t.Helper()
	rec := httptest.NewRecorder()
	err := adminL4Route{}.Routes()[0].Handler.ServeHTTP(rec, httptest.NewRequest(method, L4AdminPath, nil))
	var apiErr caddy.APIError
	if errors.As(err, &apiErr) {
		return status{}, apiErr.HTTPStatus
	}
	if err != nil {
		t.Fatal(err)
	}
	var s status
	if err := json.NewDecoder(rec.Body).Decode(&s); err != nil {
		t.Fatal(err)
	}
	return s, rec.Code
}

// Each module counts only its own lookups.
func TestL4AdminStatus(t *testing.T) {
	_, addr := startResponder(t, map[string]answer{
		"sb1.sandbox.test.rt.internal.": {ip: "10.2.0.7"},
		"bad.sandbox.test.rt.internal.": {rcode: dns.RcodeServerFailure},
	})
	h := newL4Route(t, addr)
	before, _ := readL4Status(t, http.MethodGet)
	sourceBefore := readStatus(t)
	for _, sni := range []string{"sb1.sandbox.test", "sb1.sandbox.test", "shop.example.com", "bad.sandbox.test", ""} {
		_ = h.Handle(l4conn(t, sni), &nextProxy{})
	}
	after, code := readL4Status(t, http.MethodGet)
	got := status{
		Entries:  after.Entries,
		Hits:     after.Hits - before.Hits,
		Lookups:  after.Lookups - before.Lookups,
		NotFound: after.NotFound - before.NotFound,
		Errors:   after.Errors - before.Errors,
	}
	if want := (status{Entries: 2, Hits: 1, Lookups: 3, NotFound: 2, Errors: 1}); code != http.StatusOK || got != want {
		t.Fatalf("status %d %+v, want 200 %+v", code, got, want)
	}
	if readStatus(t) != sourceBefore {
		t.Fatal("the handler's lookups moved the upstream source's counters")
	}
	_ = h.Cleanup()
	if s, _ := readL4Status(t, http.MethodGet); s.Entries != 0 {
		t.Fatalf("%d entries after cleanup, want 0", s.Entries)
	}
	if _, code := readL4Status(t, http.MethodPost); code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d, want 405", code)
	}
}

func TestL4ModulesRegistered(t *testing.T) {
	for _, id := range []string{L4HandlerModuleID, L4AdminModuleID} {
		if _, err := caddy.GetModule(id); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
	if routes := (adminL4Route{}).Routes(); len(routes) != 1 || routes[0].Pattern != L4AdminPath {
		t.Fatalf("admin routes = %+v", routes)
	}
}

// testdata/l4_route_handler.json is the handler block sandboxd writes
// (pkg/caddy TestStaticIngressRoutesUseTheL4Handler checks its side against
// the same file). Every field must be one this handler knows.
func TestSandboxdL4RouteConfigLoads(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "l4_route_handler.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if string(fields["handler"]) != `"`+SourceName+`"` || L4HandlerModuleID != "layer4.handlers."+SourceName {
		t.Fatalf("handler = %s, module %s; want %q", fields["handler"], L4HandlerModuleID, SourceName)
	}
	delete(fields, "handler") // Caddy's module key, not a field
	rest, _ := json.Marshal(fields)
	dec := json.NewDecoder(bytes.NewReader(rest))
	dec.DisallowUnknownFields()
	var h L4Route
	if err := dec.Decode(&h); err != nil {
		t.Fatalf("sandboxd's config does not decode: %v", err)
	}
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatalf("sandboxd's config does not provision: %v", err)
	}
	_ = h.Cleanup()
}

// End to end through a real Caddy, in the shape sandboxd writes (#1997): a
// tls-mux route whose handler asks the responder, then the stock proxy
// dialing the placeholder. The SNI reaches its sandbox with no system
// resolver route for rt.internal, and an SNI the responder does not route
// is closed.
func TestL4RouteThroughCaddy(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	sandbox := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "sandbox") }))
	t.Cleanup(sandbox.Close)
	sandboxURL, _ := url.Parse(sandbox.URL)
	resp, dnsAddr := startResponder(t, map[string]answer{"sb1.example.test.rt.internal.": {ip: "127.0.0.1"}})
	adminAddr, muxAddr := freeAddr(t), freeAddr(t)

	cfg := map[string]any{
		"admin":   map[string]any{"listen": adminAddr, "config": map[string]any{"persist": false}},
		"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"level": "ERROR", "writer": map[string]any{"output": "discard"}}}},
		"apps": map[string]any{"layer4": map[string]any{"servers": map[string]any{"tls-mux": map[string]any{
			"listen": []string{muxAddr},
			"routes": []any{map[string]any{
				"match": []any{map[string]any{"tls": map[string]any{}}},
				"handle": []any{
					map[string]any{"handler": SourceName, "name": l4TestName, "port": sandboxURL.Port(), "refresh": "1s", "resolver": dnsAddr},
					map[string]any{"handler": "proxy", "upstreams": []any{map[string]any{"dial": []string{"{" + L4UpstreamPlaceholder + "}"}}}},
				},
			}},
		}}}},
	}
	raw, _ := json.Marshal(cfg)
	if err := caddy.Load(raw, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })

	get := func(sni string) (string, error) {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: sni, InsecureSkipVerify: true}, // the stub sandbox's own cert
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", muxAddr)
			},
			DisableKeepAlives: true,
		}
		defer tr.CloseIdleConnections()
		r, err := (&http.Client{Transport: tr}).Get("https://" + sni + "/")
		if err != nil {
			return "", err
		}
		defer r.Body.Close()
		body, err := io.ReadAll(r.Body)
		return string(body), err
	}
	for range 3 {
		if got, err := get("sb1.example.test"); err != nil || got != "sandbox" {
			t.Fatalf("sb1.example.test: %q, %v; want the sandbox", got, err)
		}
	}
	if resp.count("sb1.example.test.rt.internal.") != 1 {
		t.Fatalf("%d lookups for three connections, want 1 (cached)", resp.count("sb1.example.test.rt.internal."))
	}
	if got, err := get("shop.example.com"); err == nil {
		t.Fatalf("an SNI with no route answered %q, want the connection closed", got)
	}

	r, err := http.Get("http://" + adminAddr + L4AdminPath)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET %s on a Caddy with the handler: %d, want 200", L4AdminPath, r.StatusCode)
	}
}
