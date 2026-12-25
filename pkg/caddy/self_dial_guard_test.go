package caddy_test

import (
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/routedns"
	"github.com/aerol-ai/microvm/pkg/caddy"
)

const guardDomain = "sandbox.test"

func guardClient() *caddy.Client {
	return caddy.New(config.Config{
		EnableCaddy: true, CaddyAdminURL: "http://127.0.0.1:1", CaddyServerID: "srv0", Domain: guardDomain,
		L4TLSListen: ":443", L4TLSFallback: "127.0.0.1:8443", HTTPClientTimeout: time.Second,
	})
}

// asJSON round-trips v, so the test reads the routes as Caddy will.
func asJSON(t *testing.T, v any) []map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// firstRoute is the index of the first tls-mux route a connection takes: one
// that arrived on local with this SNI. It reads the three matcher shapes the
// static routes use (local_ip ranges, tls sni, tls with no SNI list), and
// -1 means the server's own fallback.
func firstRoute(t *testing.T, routes []map[string]any, local netip.Addr, sni string) int {
	t.Helper()
	for i, r := range routes {
		sets, _ := r["match"].([]any)
		for _, set := range sets {
			m := set.(map[string]any)
			if lip, ok := m["local_ip"].(map[string]any); ok {
				for _, rg := range lip["ranges"].([]any) {
					if netip.MustParsePrefix(rg.(string)).Contains(local) {
						return i
					}
				}
				continue
			}
			if tlsm, ok := m["tls"].(map[string]any); ok {
				names, has := tlsm["sni"].([]any)
				if !has {
					return i
				}
				for _, n := range names {
					if n.(string) == sni {
						return i
					}
				}
				continue
			}
			t.Fatalf("route %d: a matcher this test cannot read: %v", i, m)
		}
	}
	return -1
}

// loopbackAnswers are the answers the responder gives the SNI route that
// lead back to this node, asked of a real responder: its probe answer,
// LocalIP for a sandbox this node owns, and LocalIP for an unknown platform
// host.
func loopbackAnswers(t *testing.T, localIP string) map[string]netip.Addr {
	t.Helper()
	r := &routedns.Responder{
		Domain: guardDomain, SelfNodeID: "self", LocalIP: net.ParseIP(localIP), ToolboxPort: 2280,
		Owner: routedns.NewOwnerTable(), Ingress: routedns.NewIngressIndex(),
	}
	r.Ingress.Replace([]cluster.Placement{{SandboxID: "sbself", OwnerNodeID: "self", OwnerDataPlaneHost: "10.9.0.1", PublicTraffic: true}}, guardDomain)
	addr := serveResponder(t, r)
	out := map[string]netip.Addr{}
	for label, name := range map[string]string{
		"the probe answer":         routedns.ProbeName,
		"a sandbox on this node":   "sbself." + guardDomain + "." + routedns.IngressZone,
		"an unknown platform host": "nope." + guardDomain + "." + routedns.IngressZone,
	} {
		ip := askA(t, addr, name)
		a, ok := netip.AddrFromSlice(ip)
		if !ok || !(a.Unmap().IsLoopback() || a.Unmap() == netip.MustParseAddr(localIP)) {
			t.Fatalf("%s: answer %v, want loopback or LocalIP", label, ip)
		}
		out[label] = a.Unmap()
	}
	return out
}

// serveResponder serves r on a UDP socket it binds and keeps, and returns
// the socket's address. It used to free a port and let ListenAndServe bind
// it again in a goroutine. That failed on busy CI runners with "connection
// refused" for about a second: another socket can take the freed number
// in between (ListenAndServe also binds TCP on it, and the free check was
// UDP only), and a late goroutine can miss askA's retries. A socket bound
// before the server starts has neither problem: the kernel holds a query
// until the server reads it. askA asks over UDP only, so no TCP socket.
func serveResponder(t *testing.T, r *routedns.Responder) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: r, NotifyStartedFunc: func() { close(started) }}
	done := make(chan error, 1)
	go func() { done <- srv.ActivateAndServe() }()
	// Shutdown before the server has started does nothing, so the cleanup
	// would wait forever: wait for the start here.
	select {
	case <-started:
	case err := <-done:
		_ = pc.Close()
		t.Fatalf("serve the responder: %v", err)
	}
	// Shutdown waits for the serve loop to end and closes pc.
	t.Cleanup(func() { _ = srv.Shutdown(); <-done })
	return pc.LocalAddr().String()
}

// askA returns the A answer for name, or nil (NXDOMAIN, NODATA). The server
// is up (serveResponder), so one query is enough.
func askA(t *testing.T, addr, name string) net.IP {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	c := &dns.Client{Timeout: 10 * time.Second}
	in, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("ask %s: %v", name, err)
	}
	for _, rr := range in.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.A
		}
	}
	return nil
}

// Route 0 covers every loopback address: any loopback answer the SNI route
// dials comes back to tls-mux and goes to the local HTTPS site, never
// through the SNI route again. An outside client never matches it. The
// same holds whether the SNI route dials with Caddy's stock proxy or with
// the plugin's layer4 handler (L4Route): the guard is the match, not the
// handler.
func TestSelfDialGuardCoversLoopback(t *testing.T) {
	c := guardClient()
	for _, tc := range []struct {
		localIP string
		l4      bool
	}{
		{"127.0.0.1", false}, {"127.0.0.2", false}, {"10.0.0.5", false},
		{"127.0.0.1", true}, {"127.0.0.2", true}, {"10.0.0.5", true},
	} {
		localIP := tc.localIP
		name := "LocalIP " + localIP
		if tc.l4 {
			name += ", layer4 handler"
		}
		t.Run(name, func(t *testing.T) {
			routes := asJSON(t, c.StaticIngressRoutes(caddy.StaticRouteSpec{LocalIP: localIP, L4Route: tc.l4, RouteDNSAddr: "127.0.0.1:53053"}))
			if routes[0]["@id"] != caddy.StaticLoopbackRouteID || routes[len(routes)-1]["@id"] != caddy.StaticSNIRouteID {
				t.Fatalf("route order %v %v", routes[0]["@id"], routes[len(routes)-1]["@id"])
			}
			if sni, _ := json.Marshal(routes[len(routes)-1]["handle"]); strings.Contains(string(sni), `"aerolvm_route"`) != tc.l4 {
				t.Fatalf("SNI route handle %s: layer4 handler = %v, want %v", sni, !tc.l4, tc.l4)
			}
			fallback, _ := json.Marshal(routes[0]["handle"])
			apex, _ := json.Marshal(routes[1]["handle"])
			if string(fallback) != string(apex) || !strings.Contains(string(fallback), "127.0.0.1:8443") {
				t.Fatalf("route 0 handle %s, want the local HTTPS site (%s)", fallback, apex)
			}
			local := []netip.Addr{
				netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr(routedns.ProbeIP),
				netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.255.255.254"),
				netip.MustParseAddr("::1"), netip.MustParseAddr(localIP),
			}
			for _, a := range loopbackAnswers(t, localIP) {
				local = append(local, a)
			}
			for _, a := range local {
				for _, sni := range []string{"sb1." + guardDomain, guardDomain, "", "x.example.com"} {
					if got := firstRoute(t, routes, a, sni); got != 0 {
						t.Fatalf("arrival on %s (SNI %q) takes route %d, want route 0", a, sni, got)
					}
				}
			}
			for _, outside := range []string{"203.0.113.9", "10.0.0.7", "::ffff:203.0.113.9", "2001:db8::9", "::2"} {
				a := netip.MustParseAddr(outside).Unmap()
				if got := firstRoute(t, routes, a, "sb1."+guardDomain); got != 2 {
					t.Fatalf("an outside arrival on %s takes route %d, want the SNI route", a, got)
				}
			}
		})
	}
	for in, want := range map[string]string{
		"not-an-ip": "127.0.0.0/8 ::1/128",
		"127.0.0.9": "127.0.0.0/8 ::1/128",
		"::1":       "127.0.0.0/8 ::1/128",
		"fd00::5":   "127.0.0.0/8 ::1/128 fd00::5/128",
		"10.0.0.5":  "127.0.0.0/8 ::1/128 10.0.0.5/32",
	} {
		if got := strings.Join(caddy.SelfDialRanges(in), " "); got != want {
			t.Fatalf("SelfDialRanges(%q) = %s, want %s", in, got, want)
		}
	}
}

// The owner route asks in the owner zone, which the responder answers only
// with a sandbox's own address. Whatever the request's Host, the owner
// route never dials a loopback or node-internal address, and never gets an
// ingress-zone answer.
func TestOwnerRouteAsksTheOwnerZone(t *testing.T) {
	c := guardClient()
	if strings.HasSuffix(caddy.OwnerDNSZone, caddy.RouteDNSZone) || strings.HasSuffix(caddy.RouteDNSZone, caddy.OwnerDNSZone) {
		t.Fatalf("zones %q and %q overlap", caddy.OwnerDNSZone, caddy.RouteDNSZone)
	}
	var name string
	for _, plugin := range []bool{false, true} {
		route := asJSON(t, []any{c.StaticSandboxRoute(caddy.StaticRouteSpec{RouteDNSAddr: "127.0.0.1:53053", RouterAddr: "127.0.0.1:21213", ToolboxPort: 2280, RouteUpstream: plugin})})[0]
		handles := route["handle"].([]any)
		src := handles[1].(map[string]any)["dynamic_upstreams"].(map[string]any)
		name, _ = src["name"].(string)
		if name != "{http.request.host}."+caddy.OwnerDNSZone+"." {
			t.Fatalf("plugin %v: lookup name %q, want the Host in the owner zone", plugin, name)
		}
	}

	r := &routedns.Responder{
		Domain: guardDomain, SelfNodeID: "self", LocalIP: net.ParseIP("127.0.0.1"), ToolboxPort: 2280,
		Owner: routedns.NewOwnerTable(), Ingress: routedns.NewIngressIndex(),
	}
	r.Owner.Set("sb1."+guardDomain, routedns.OwnerTarget{IP: net.ParseIP("10.0.0.5"), Port: 2280})
	r.Ingress.Replace([]cluster.Placement{
		{SandboxID: "sb1", OwnerNodeID: "self", OwnerDataPlaneHost: "10.9.0.1", PublicTraffic: true},
		{SandboxID: "sb2", OwnerNodeID: "node-b", OwnerDataPlaneHost: "10.9.0.2", PublicTraffic: true},
	}, guardDomain)
	addr := serveResponder(t, r)
	hosts := []string{
		"sb1." + guardDomain,
		"sb2." + guardDomain,
		"nope." + guardDomain,
		"sb1." + guardDomain + "." + routedns.IngressZone,
		"sb2." + guardDomain + "." + routedns.IngressZone,
		"nope." + guardDomain + "." + routedns.IngressZone,
		routedns.ProbeName,
		caddy.RouteDNSZone,
		caddy.OwnerDNSZone,
	}
	for _, host := range hosts {
		q := strings.Replace(name, "{http.request.host}", host, 1)
		ip := askA(t, addr, q)
		if host == "sb1."+guardDomain {
			if !ip.Equal(net.ParseIP("10.0.0.5")) {
				t.Fatalf("a sandbox host: %v, want its address", ip)
			}
			continue
		}
		if ip != nil {
			t.Fatalf("Host %q: the owner route got %v, want no answer (the router)", host, ip)
		}
	}
}
