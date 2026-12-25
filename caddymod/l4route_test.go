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
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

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
		// The probe's answer (ProbeIP): any loopback address is route 0's.
		{"this node, another loopback address", "sb1.sandbox.test", map[string]answer{owner: {ip: "127.0.0.9"}}, "127.0.0.9:443", false, 1},
		// This node's own non-loopback address (TestMain's 192.0.2.1), as a
		// stale owner address it has since taken: the dial would come back
		// to this route, so it is closed.
		{"this node's own address", "sb1.sandbox.test", map[string]answer{owner: {ip: "192.0.2.1"}}, "", true, 1},
		{"an owner next to this node", "sb1.sandbox.test", map[string]answer{owner: {ip: "192.0.2.2"}}, "192.0.2.2:443", false, 1},
		// The name is resolved and its checked address dialed
		// (TestL4RouteOwnerByName has the rest).
		{"an owner by name", "sb1.sandbox.test", map[string]answer{owner: {cname: "w-1.nodes.example"}}, "10.2.0.8:443", false, 1},
		{"an upper-case SNI", "SB1.Sandbox.TEST", map[string]answer{owner: {ip: "10.2.0.7"}}, "10.2.0.7:443", false, 1},
		// A custom domain this cell does not route: closed, as the failed
		// dial closed it before.
		{"no route", "shop.example.com", nil, "", true, 1},
		{"no A record", "sb1.sandbox.test", map[string]answer{owner: {}}, "", true, 1},
		{"a responder error", "sb1.sandbox.test", map[string]answer{owner: {rcode: dns.RcodeServerFailure}}, "", false, 1},
		{"no SNI", "", nil, "", true, 0},
		{"an SNI DNS cannot carry", strings.Repeat("a", 64) + ".sandbox.test", nil, "", true, 0},
	}
	fakeOwnerNames(t, map[string][]string{"w-1.nodes.example": {"10.2.0.8"}})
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

// The handler dials loopback and any address but this node's own: it is
// looser than the upstream source's sandboxAddress, which also refuses
// loopback, link-local and multicast.
func TestL4Dialable(t *testing.T) {
	// A real interface list holds loopback too: it stays dialable.
	fakeNodeAddrs(t, "127.0.0.1", "::1", "10.0.0.1", "172.17.0.1", "169.254.1.1")
	for ip, want := range map[string]bool{
		"10.0.0.7": true, "172.17.0.2": true, "203.0.113.9": true, "169.254.10.20": true,
		"127.0.0.1": true, "127.0.0.9": true, "::1": true,
		"10.0.0.1": false, "172.17.0.1": false, "169.254.1.1": false, "::ffff:10.0.0.1": false,
	} {
		if got := l4Dialable(net.ParseIP(ip)); got != want {
			t.Errorf("l4Dialable(%s) = %v, want %v", ip, got, want)
		}
	}
	if l4Dialable(nil) {
		t.Error("l4Dialable(nil) = true")
	}
}

// An owner known by name: the responder's CNAME is cached like any answer,
// but the name is resolved on every connection, and the proxy gets the
// first address l4Dialable allows, as an IP literal. A name with only this
// node's own addresses is refused and closed; one that does not resolve is
// an error (closed, counted, not "no route").
func TestL4RouteOwnerByName(t *testing.T) {
	const owner = "sb1.sandbox.test.rt.internal."
	for _, tc := range []struct {
		name    string
		addrs   []string // the name's addresses; nil = not found
		dial    string   // "" = closed
		noRoute bool
		refused int64
		errs    int64
		// cname is the responder's answer when not w-1.nodes.example. A
		// target that reads as an address is never resolved (lookups 0).
		cname   string
		lookups int64
	}{
		{"one address", []string{"10.2.0.8"}, "10.2.0.8:443", false, 0, 0, "", 3},
		// TestMain's 192.0.2.1 is this node's: skipped, the next one dialed.
		{"this node's address first", []string{"192.0.2.1", "10.2.0.8"}, "10.2.0.8:443", false, 0, 0, "", 3},
		{"only this node's address", []string{"192.0.2.1"}, "", true, 1, 0, "", 3},
		{"loopback", []string{"127.0.0.1"}, "127.0.0.1:443", false, 0, 0, "", 3},
		{"an IPv4-mapped address", []string{"::ffff:10.2.0.8"}, "10.2.0.8:443", false, 0, 0, "", 3},
		{"IPv6", []string{"2001:db8::8"}, "[2001:db8::8]:443", false, 0, 0, "", 3},
		{"no address", []string{}, "", true, 1, 0, "", 3},
		{"not found", nil, "", false, 0, 1, "", 3},
		// Review of #2133, P2-1: a CNAME target that reads as an address,
		// with a zone (net.ParseIP refuses it, so the responder answers
		// CNAME, and netip.ParseAddr takes it). Refused, never dialed.
		{"a CNAME to an IPv6 address with a zone", nil, "", true, 1, 0, "2001:db8::5%en0.", 0},
		{"a CNAME to this node's mapped address with a zone", nil, "", true, 1, 0, "::ffff:192.0.2.1%en0.", 0},
		{"a CNAME to this node's mapped address", nil, "", true, 1, 0, "::ffff:192.0.2.1.", 0},
		{"a CNAME to another node's address", nil, "10.2.0.8:443", false, 0, 0, "10.2.0.8.", 0},
		{"a CNAME to another node's mapped address", nil, "10.2.0.8:443", false, 0, 0, "::ffff:10.2.0.8.", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zone := map[string][]string{}
			if tc.addrs != nil {
				zone["w-1.nodes.example"] = tc.addrs
			}
			names := fakeOwnerNames(t, zone)
			cname := "w-1.nodes.example."
			if tc.cname != "" {
				cname = tc.cname
			}
			resp, addr := startResponder(t, map[string]answer{owner: {cname: cname}})
			h := newL4Route(t, addr)
			refused, errs := l4Counters.refused.Load(), l4Counters.errors.Load()
			for i := range 3 {
				next := &nextProxy{}
				err := h.Handle(l4conn(t, "sb1.sandbox.test"), next)
				switch {
				case tc.dial != "":
					if err != nil || next.calls != 1 || next.dial != tc.dial {
						t.Fatalf("connection %d: err=%v calls=%d dial=%q, want %q", i, err, next.calls, next.dial, tc.dial)
					}
				case next.calls != 0:
					t.Fatalf("connection %d: the proxy ran (dial %q), want the connection closed", i, next.dial)
				case err == nil || errors.Is(err, errNoL4Route) != tc.noRoute:
					t.Fatalf("connection %d: err = %v, want closed with errNoL4Route = %v", i, err, tc.noRoute)
				}
			}
			if n := resp.count(owner); n != 1 {
				t.Errorf("%d responder lookups for 3 connections, want 1 (the CNAME is cached)", n)
			}
			if n := names.Load(); n != tc.lookups {
				t.Errorf("%d name lookups for 3 connections, want %d (a name: never cached)", n, tc.lookups)
			}
			if d := l4Counters.refused.Load() - refused; d != 3*tc.refused {
				t.Errorf("refused %d, want %d", d, 3*tc.refused)
			}
			if d := l4Counters.errors.Load() - errs; d != 3*tc.errs {
				t.Errorf("errors %d, want %d", d, 3*tc.errs)
			}
		})
	}
}

// A resolver that does not answer holds the connection for at most
// ownerNameTimeout, then the connection is closed with an error.
func TestL4RouteOwnerNameTimesOut(t *testing.T) {
	prevLookup, prevTimeout := lookupOwnerName, ownerNameTimeout
	lookupOwnerName = func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(5 * time.Second): // no deadline: fail, not hang
			return nil, errors.New("the lookup had no deadline")
		}
	}
	ownerNameTimeout = 50 * time.Millisecond
	t.Cleanup(func() { lookupOwnerName, ownerNameTimeout = prevLookup, prevTimeout })
	start := time.Now()
	_, err := ownerDial(context.Background(), "w-1.nodes.example:443")
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Fatalf("err = %v after %v, want the deadline within ownerNameTimeout", err, time.Since(start))
	}
}

// The real system resolver, as Caddy uses it: localhost resolves without
// the network, to loopback, which the handler dials.
func TestL4RouteResolvesWithTheSystemResolver(t *testing.T) {
	prev := lookupOwnerName
	lookupOwnerName = net.DefaultResolver.LookupNetIP
	t.Cleanup(func() { lookupOwnerName = prev })
	dial, err := ownerDial(context.Background(), "localhost:443")
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(dial)
	if ip, err := netip.ParseAddr(host); err != nil || !ip.IsLoopback() || port != "443" {
		t.Fatalf("localhost:443 dials %q, want a loopback address on 443", dial)
	}
	if _, err := ownerDial(context.Background(), "no-port"); err == nil {
		t.Fatal("an answer without a port: no error")
	}
}

// One lookup per name per refresh: answers and "no route" are reused, an
// error is not, as in the upstream source. A refused answer is reused like
// "no route".
func TestL4RouteCachesAnswers(t *testing.T) {
	resp, addr := startResponder(t, map[string]answer{
		"sb1.sandbox.test.rt.internal.":  {ip: "10.2.0.7"},
		"bad.sandbox.test.rt.internal.":  {rcode: dns.RcodeServerFailure},
		"self.sandbox.test.rt.internal.": {ip: "192.0.2.1"},
	})
	h := newL4Route(t, addr)
	for _, sni := range []string{"sb1.sandbox.test", "shop.example.com", "bad.sandbox.test", "self.sandbox.test"} {
		for range 3 {
			_ = h.Handle(l4conn(t, sni), &nextProxy{})
		}
	}
	for name, want := range map[string]int{
		"sb1.sandbox.test.rt.internal.":  1,
		"shop.example.com.rt.internal.":  1,
		"bad.sandbox.test.rt.internal.":  3,
		"self.sandbox.test.rt.internal.": 1,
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
		"sb1.sandbox.test.rt.internal.":  {ip: "10.2.0.7"},
		"bad.sandbox.test.rt.internal.":  {rcode: dns.RcodeServerFailure},
		"self.sandbox.test.rt.internal.": {ip: "192.0.2.1"},
	})
	h := newL4Route(t, addr)
	before, _ := readL4Status(t, http.MethodGet)
	sourceBefore := readStatus(t)
	for _, sni := range []string{"sb1.sandbox.test", "sb1.sandbox.test", "shop.example.com", "bad.sandbox.test", "", "self.sandbox.test"} {
		_ = h.Handle(l4conn(t, sni), &nextProxy{})
	}
	after, code := readL4Status(t, http.MethodGet)
	got := status{
		Entries:  after.Entries,
		Hits:     after.Hits - before.Hits,
		Lookups:  after.Lookups - before.Lookups,
		NotFound: after.NotFound - before.NotFound,
		Errors:   after.Errors - before.Errors,
		Refused:  after.Refused - before.Refused,
	}
	if want := (status{Entries: 3, Hits: 1, Lookups: 4, NotFound: 2, Errors: 1, Refused: 1}); code != http.StatusOK || got != want {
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

// ownAddress is one of this machine's non-loopback, non-link-local IPv4
// addresses, or "" when it has none.
func ownAddress(t *testing.T) string {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
				return n.IP.String()
			}
		}
	}
	return ""
}

// ingressCaddy loads a real Caddy in the shape sandboxd writes on an
// ingress node: tls-mux on every address, route 0 (an arrival on loopback
// goes to the HTTPS site, whose body is "site") and the SNI route (this
// handler, then the proxy), with the responder answering zone. get
// reaches tls-mux on own, this machine's own non-loopback address, the way
// an outside client does. nodeAddrs is the machine's real list, as in a
// running Caddy (TestMain fakes it).
//
// Linux only: tls-mux binds every address, which on macOS asks the
// firewall. CI's caddy-plugin-tests job runs the tests that use it.
func ingressCaddy(t *testing.T, zone func(own string) map[string]answer) (own string, resp *stubResponder, get func(sni string) (string, error)) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("binds every address; runs on Linux (CI, or a golang container)")
	}
	own = ownAddress(t)
	if own == "" {
		t.Skip("this machine has no non-loopback IPv4 address")
	}
	prev := nodeAddrs
	nodeAddrs = &addrSet{list: net.InterfaceAddrs, now: time.Now}
	t.Cleanup(func() { nodeAddrs = prev })
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())

	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "site") }))
	t.Cleanup(site.Close)
	siteURL, _ := url.Parse(site.URL)
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	_, muxPort, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	resp, dnsAddr := startResponder(t, zone(own))

	cfg := map[string]any{
		"admin":   map[string]any{"listen": freeAddr(t), "config": map[string]any{"persist": false}},
		"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"level": "ERROR", "writer": map[string]any{"output": "discard"}}}},
		"apps": map[string]any{"layer4": map[string]any{"servers": map[string]any{"tls-mux": map[string]any{
			"listen": []string{":" + muxPort},
			"routes": []any{
				map[string]any{
					"match":  []any{map[string]any{"local_ip": map[string]any{"ranges": []string{"127.0.0.0/8", "::1/128"}}}},
					"handle": []any{map[string]any{"handler": "proxy", "upstreams": []any{map[string]any{"dial": []string{siteURL.Host}}}}},
				},
				map[string]any{
					"match": []any{map[string]any{"tls": map[string]any{}}},
					"handle": []any{
						// The port is tls-mux's own, as on a node, where both are 443.
						map[string]any{"handler": SourceName, "name": l4TestName, "port": muxPort, "refresh": "1s", "resolver": dnsAddr},
						map[string]any{"handler": "proxy", "upstreams": []any{map[string]any{"dial": []string{"{" + L4UpstreamPlaceholder + "}"}}}},
					},
				},
			},
		}}}},
	}
	raw, _ := json.Marshal(cfg)
	if err := caddy.Load(raw, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })

	get = func(sni string) (string, error) {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: sni, InsecureSkipVerify: true}, // the stub site's own cert
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(own, muxPort))
			},
			DisableKeepAlives: true,
		}
		defer tr.CloseIdleConnections()
		r, err := (&http.Client{Transport: tr, Timeout: 3 * time.Second}).Get("https://" + sni + "/")
		if err != nil {
			return "", err
		}
		defer r.Body.Close()
		body, err := io.ReadAll(r.Body)
		return string(body), err
	}
	return own, resp, get
}

// wantClosedAtOnce asserts that sni's connection is closed after one
// lookup, with one refusal, and never comes back to tls-mux (a cache hit
// would be the connection's second pass through the route).
func wantClosedAtOnce(t *testing.T, resp *stubResponder, get func(string) (string, error), sni string) {
	t.Helper()
	hits, refused := l4Counters.hits.Load(), l4Counters.refused.Load()
	got, err := get(sni)
	var ne net.Error
	switch {
	case err == nil:
		t.Fatalf("%s answered %q, want the connection closed", sni, got)
	case errors.As(err, &ne) && ne.Timeout():
		t.Fatalf("%s: %v, after the dial came back to tls-mux %d times; want the connection closed at once",
			sni, err, l4Counters.hits.Load()-hits)
	}
	time.Sleep(200 * time.Millisecond) // room for a hop that should not happen
	if n := l4Counters.hits.Load() - hits; n != 0 {
		t.Fatalf("the dial came back to tls-mux %d times, want 0", n)
	}
	if n := l4Counters.refused.Load() - refused; n != 1 {
		t.Fatalf("refused %d, want 1", n)
	}
	if n := resp.count(sni + ".rt.internal."); n != 1 {
		t.Fatalf("%d lookups, want 1", n)
	}
}

// Through a real Caddy (ingressCaddy): an answer that is this machine's
// own address is closed after one lookup and never comes back to tls-mux;
// the loopback answer (LocalIP) still reaches the site through route 0.
func TestL4RouteRefusesThisNodesOwnAddressThroughCaddy(t *testing.T) {
	_, resp, get := ingressCaddy(t, func(own string) map[string]answer {
		return map[string]answer{
			"own.example.test.rt.internal.":  {ip: own},
			"self.example.test.rt.internal.": {ip: "127.0.0.1"},
		}
	})
	if got, err := get("self.example.test"); err != nil || got != "site" {
		t.Fatalf("self.example.test (LocalIP): %q, %v; want the site through route 0", got, err)
	}
	wantClosedAtOnce(t, resp, get, "own.example.test")
}

// The same for an owner known by name (a CNAME, as on the operator's
// Kubernetes clusters), through a real Caddy and its real proxy. A name
// whose address is this machine's own is closed at once; with the check
// gone, the proxy would dial that address and the connection would come
// back to tls-mux again and again. A name whose address is loopback
// reaches the site: the proxy dials the address the handler checked, and
// never looks the name up itself (the system resolver does not know it).
func TestL4RouteRefusesANameForThisNodeThroughCaddy(t *testing.T) {
	own, resp, get := ingressCaddy(t, func(string) map[string]answer {
		return map[string]answer{
			"own.example.test.rt.internal.":  {cname: "w-own.nodes.example.invalid."},
			"self.example.test.rt.internal.": {cname: "w-self.nodes.example.invalid."},
		}
	})
	names := fakeOwnerNames(t, map[string][]string{
		"w-own.nodes.example.invalid":  {own},
		"w-self.nodes.example.invalid": {"127.0.0.1"},
	})
	if got, err := get("self.example.test"); err != nil || got != "site" {
		t.Fatalf("self.example.test (a name for loopback): %q, %v; want the site through route 0", got, err)
	}
	wantClosedAtOnce(t, resp, get, "own.example.test")
	if n := names.Load(); n != 2 {
		t.Fatalf("%d name lookups, want 2 (one per connection)", n)
	}
}
