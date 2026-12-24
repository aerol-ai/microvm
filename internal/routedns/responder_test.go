package routedns

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/aerol-ai/microvm/internal/cluster"
)

const testDomain = "sandbox.test"

// startResponder serves r on a random loopback UDP port and returns its
// address plus a log of every name it was asked.
func startResponder(t *testing.T, r *Responder) (string, func() []string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var asked []string
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		mu.Lock()
		for _, q := range m.Question {
			asked = append(asked, q.Name)
		}
		mu.Unlock()
		r.ServeDNS(w, m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), asked...)
	}
}

func query(t *testing.T, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	in, _, err := new(dns.Client).Exchange(m, addr)
	if err != nil {
		t.Fatalf("exchange %s: %v", name, err)
	}
	return in
}

func aOf(m *dns.Msg) string {
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.A.String()
		}
		if c, ok := rr.(*dns.CNAME); ok {
			return "CNAME " + c.Target
		}
	}
	return ""
}

func newTestResponder() *Responder {
	return &Responder{
		Domain: testDomain, SelfNodeID: "self", LocalIP: net.ParseIP("127.0.0.2"), ToolboxPort: 2280,
		Owner: NewOwnerTable(), Ingress: NewIngressIndex(),
	}
}

func TestResponderOwnerAnswers(t *testing.T) {
	r := newTestResponder()
	r.Owner.Set("sb1.sandbox.test", OwnerTarget{IP: net.ParseIP("10.0.0.5"), Port: 2280})
	r.Owner.Set("sb1-8080.sandbox.test", OwnerTarget{IP: net.ParseIP("10.0.0.5"), Port: 8080})
	r.Owner.Set("sb1-9090.sandbox.test", OwnerTarget{IP: net.ParseIP("10.0.0.5"), Port: 7000})   // port mismatch
	r.Owner.Set("wasm-8080.sandbox.test", OwnerTarget{IP: net.ParseIP("127.0.0.1"), Port: 8080}) // loopback upstream
	r.Owner.SetState("sb2-8080.sandbox.test", TargetWake)
	r.Owner.Set("sb3.sandbox.test", OwnerTarget{IP: net.ParseIP("10.0.0.7"), Port: 2280, State: TargetInFlux})
	addr, _ := startResponder(t, r)

	tests := []struct {
		name      string
		host      string
		wantA     string
		wantRcode int
	}{
		{"root host", "sb1.sandbox.test", "10.0.0.5", dns.RcodeSuccess},
		{"port host", "sb1-8080.sandbox.test", "10.0.0.5", dns.RcodeSuccess},
		{"port Caddy would derive differs: fall back", "sb1-9090.sandbox.test", "", dns.RcodeNameError},
		{"loopback upstream (wasm/isolate): fall back", "wasm-8080.sandbox.test", "", dns.RcodeNameError},
		{"serverless stopped: fall back to wake", "sb2-8080.sandbox.test", "", dns.RcodeNameError},
		{"in flux: fall back to the 503", "sb3.sandbox.test", "", dns.RcodeNameError},
		{"unknown", "nope.sandbox.test", "", dns.RcodeNameError},
		{"case and trailing dot", "SB1.Sandbox.Test.", "10.0.0.5", dns.RcodeSuccess},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := query(t, addr, strings.TrimSuffix(tc.host, ".")+"."+OwnerZone, dns.TypeA)
			if in.Rcode != tc.wantRcode || aOf(in) != tc.wantA {
				t.Fatalf("rcode=%s A=%q, want %s %q", dns.RcodeToString[in.Rcode], aOf(in), dns.RcodeToString[tc.wantRcode], tc.wantA)
			}
			if !in.Authoritative || in.RecursionAvailable {
				t.Fatalf("answer must be authoritative and non-recursive: aa=%v ra=%v", in.Authoritative, in.RecursionAvailable)
			}
			// Regression (live cluster-3-mixed-routing): an owner negative
			// must NOT claim the platform domain's SOA. A mis-scoped system
			// resolver once fed that SOA to Caddy's ACME zone lookup and
			// no cert issued.
			if len(in.Ns) != 0 {
				t.Fatalf("owner negative carries an authority record (would claim a zone it doesn't own): %v", in.Ns)
			}
		})
	}
	if in := query(t, addr, "sb1.sandbox.test."+OwnerZone, dns.TypeAAAA); in.Rcode != dns.RcodeSuccess || len(in.Answer) != 0 {
		t.Fatalf("AAAA for an IPv4 target should be NODATA, got rcode=%s answers=%v", dns.RcodeToString[in.Rcode], in.Answer)
	}
}

func TestResponderIngressAnswers(t *testing.T) {
	r := newTestResponder()
	r.Ingress.Replace([]cluster.Placement{
		{SandboxID: "sbA", OwnerNodeID: "w1", OwnerDataPlaneHost: "10.1.0.1", PublicTraffic: true,
			ExposedPorts: map[int]string{8080: "http", 5432: "tcp"}, CustomHostnames: []string{"app.customer.com"}},
		{SandboxID: "sbSelf", OwnerNodeID: "self", OwnerDataPlaneHost: "10.1.0.9", PublicTraffic: true},
		{SandboxID: "sbDNS", OwnerNodeID: "w2", OwnerDataPlaneHost: "w2.internal.example", PublicTraffic: true},
		{SandboxID: "sbOrphan", OwnerNodeID: "", OwnerDataPlaneHost: "10.1.0.3", PublicTraffic: true,
			CustomHostnames: []string{"orphan.customer.com"}},
		{SandboxID: "sbPrivate", OwnerNodeID: "w1", OwnerDataPlaneHost: "10.1.0.1", PublicTraffic: false},
	}, testDomain)
	addr, _ := startResponder(t, r)

	tests := []struct {
		name      string
		sni       string
		want      string
		wantRcode int
	}{
		{"root host to owner", "sbA.sandbox.test", "10.1.0.1", dns.RcodeSuccess},
		{"http port host to owner", "sbA-8080.sandbox.test", "10.1.0.1", dns.RcodeSuccess},
		{"custom domain to owner (owner terminates)", "app.customer.com", "10.1.0.1", dns.RcodeSuccess},
		{"owner is self: local listener", "sbSelf.sandbox.test", "127.0.0.2", dns.RcodeSuccess},
		{"owner host is a DNS name: CNAME", "sbDNS.sandbox.test", "CNAME w2.internal.example.", dns.RcodeSuccess},
		{"orphaned platform host: local 503 (1A)", "sbOrphan.sandbox.test", "127.0.0.2", dns.RcodeSuccess},
		{"orphaned custom host: close, no ACME on ingress (T5)", "orphan.customer.com", "", dns.RcodeNameError},
		{"private: local router answers 404", "sbPrivate.sandbox.test", "127.0.0.2", dns.RcodeSuccess},
		{"tcp port is not an SNI route", "sbA-5432.sandbox.test", "127.0.0.2", dns.RcodeSuccess},
		{"unknown platform host: local router", "ghost.sandbox.test", "127.0.0.2", dns.RcodeSuccess},
		{"unknown custom host: close", "evil.example.org", "", dns.RcodeNameError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := query(t, addr, tc.sni+"."+IngressZone, dns.TypeA)
			if in.Rcode != tc.wantRcode || aOf(in) != tc.want {
				t.Fatalf("rcode=%s answer=%q, want %s %q", dns.RcodeToString[in.Rcode], aOf(in), dns.RcodeToString[tc.wantRcode], tc.want)
			}
			// Negatives in the zone this responder owns keep an SOA whose
			// minimum is the 1s TTL, so the system resolver re-asks quickly.
			if tc.want == "" {
				soa, ok := func() (*dns.SOA, bool) {
					if len(in.Ns) == 0 {
						return nil, false
					}
					s, ok := in.Ns[0].(*dns.SOA)
					return s, ok
				}()
				if !ok || soa.Hdr.Name != dns.Fqdn(IngressZone) || soa.Minttl != answerTTL {
					t.Fatalf("ingress negative needs an %s SOA with minttl=%d: %v", IngressZone, answerTTL, in.Ns)
				}
			}
		})
	}
}

// BYOC route-wall review round 2 P0-C: on a remote-mode gateway the cell
// writes the placements, so the owner's host comes from the gateway's own
// gossip (OwnerHost), never the row. An owner gossip does not know is in
// flux: the local router for a platform host, a close for a custom one.
func TestResponderIngressOwnerHostFromGossip(t *testing.T) {
	const cellHost = "203.0.113.66"
	r := newTestResponder()
	r.OwnerHost = func(nodeID string) (string, bool) {
		host, ok := map[string]string{"w1": "10.0.0.7", "w2": "w2.internal.example"}[nodeID]
		return host, ok
	}
	r.Ingress.Replace([]cluster.Placement{
		{SandboxID: "sbA", OwnerNodeID: "w1", OwnerDataPlaneHost: cellHost, PublicTraffic: true, CustomHostnames: []string{"app.customer.com"}},
		{SandboxID: "sbDNS", OwnerNodeID: "w2", OwnerDataPlaneHost: cellHost, PublicTraffic: true},
		{SandboxID: "sbCell", OwnerNodeID: "orch-1", OwnerDataPlaneHost: cellHost, PublicTraffic: true, CustomHostnames: []string{"cell.customer.com"}},
		{SandboxID: "sbSelf", OwnerNodeID: "self", OwnerDataPlaneHost: cellHost, PublicTraffic: true},
	}, testDomain)
	addr, _ := startResponder(t, r)
	for _, tc := range []struct {
		sni, want string
		rcode     int
	}{
		{"sbA.sandbox.test", "10.0.0.7", dns.RcodeSuccess},
		{"app.customer.com", "10.0.0.7", dns.RcodeSuccess},
		{"sbDNS.sandbox.test", "CNAME w2.internal.example.", dns.RcodeSuccess},
		{"sbCell.sandbox.test", "127.0.0.2", dns.RcodeSuccess},
		{"cell.customer.com", "", dns.RcodeNameError},
		{"sbSelf.sandbox.test", "127.0.0.2", dns.RcodeSuccess},
	} {
		in := query(t, addr, tc.sni+"."+IngressZone, dns.TypeA)
		if in.Rcode != tc.rcode || aOf(in) != tc.want {
			t.Errorf("%s: rcode=%s answer=%q, want %s %q", tc.sni, dns.RcodeToString[in.Rcode], aOf(in), dns.RcodeToString[tc.rcode], tc.want)
		}
	}
}

// A brand-new sandbox the index hasn't seen: one control-plane read per
// host no matter how many connections arrive, and a miss is remembered.
func TestResponderOnMissSingleFlightAndNegativeCache(t *testing.T) {
	r := newTestResponder()
	var calls atomic.Int32
	gate := make(chan struct{})
	r.Miss = func(_ context.Context, id string) (cluster.Placement, bool) {
		calls.Add(1)
		<-gate
		if id == "sbnew" { // hosts are case-insensitive; real IDs are lowercase
			return cluster.Placement{SandboxID: "sbnew", OwnerNodeID: "w9", OwnerDataPlaneHost: "10.9.9.9", PublicTraffic: true,
				ExposedPorts: map[int]string{3000: "http"}}, true
		}
		return cluster.Placement{}, false
	}
	var wg sync.WaitGroup
	results := make([]IngressEntry, 20)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], _ = r.lookupIngress("sbnew-3000.sandbox.test")
		}(i)
	}
	time.Sleep(50 * time.Millisecond)
	close(gate)
	wg.Wait()
	for i, e := range results {
		if e.OwnerHost != "10.9.9.9" {
			t.Fatalf("result %d = %+v, want the looked-up owner", i, e)
		}
	}
	// "sbnew-3000" is tried first (not found), then "sbnew": 2 reads, not 40.
	if n := calls.Load(); n > 2 {
		t.Fatalf("on-miss reads = %d for 20 concurrent connections, want at most 2 (single-flight)", n)
	}
	if _, ok := r.Ingress.Lookup("sbnew.sandbox.test"); !ok {
		t.Fatal("on-miss result was not cached into the index")
	}

	// Negative cache: an unknown host is read once per TTL.
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	r.NegativeTTL = 2 * time.Second
	before := calls.Load()
	for i := 0; i < 5; i++ {
		if _, ok := r.lookupIngress("ghost.sandbox.test"); ok {
			t.Fatal("unknown host resolved")
		}
	}
	if got := calls.Load() - before; got != 1 {
		t.Fatalf("reads for a repeated unknown host = %d, want 1 (negative cache)", got)
	}
	now = now.Add(3 * time.Second)
	r.lookupIngress("ghost.sandbox.test")
	if got := calls.Load() - before; got != 2 {
		t.Fatalf("after the negative TTL, reads = %d, want 2", got)
	}
	// Custom hosts never trigger an on-miss read (no ID in them).
	before = calls.Load()
	r.lookupIngress("some.customer.com")
	if calls.Load() != before {
		t.Fatal("a custom host triggered an on-miss read")
	}
}

// The spike worried that a Caddy-style resolver leaks sandbox hostnames to
// public DNS on NXDOMAIN. It resolves the way Caddy's dynamic upstream does
// (pure Go, every dial overridden to the responder) and checks every dial
// went to the responder. With a fully-qualified name (trailing dot) there is
// no search-domain expansion either.
func TestCaddyStyleResolverNeverLeavesTheResponder(t *testing.T) {
	r := newTestResponder()
	r.Owner.Set("sb1.sandbox.test", OwnerTarget{IP: net.ParseIP("10.0.0.5"), Port: 2280})
	addr, asked := startResponder(t, r)
	var dials []string
	var mu sync.Mutex
	res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		dials = append(dials, address)
		mu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, "udp", addr) // like Caddy's resolver option
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if ips, err := res.LookupIPAddr(ctx, "sb1.sandbox.test."+OwnerZone+"."); err != nil || len(ips) != 1 || ips[0].IP.String() != "10.0.0.5" {
		t.Fatalf("hit: ips=%v err=%v", ips, err)
	}
	if _, err := res.LookupIPAddr(ctx, "missing.sandbox.test."+OwnerZone+"."); err == nil {
		t.Fatal("miss resolved")
	}
	for _, name := range asked() {
		if name != "sb1.sandbox.test."+OwnerZone+"." && name != "missing.sandbox.test."+OwnerZone+"." {
			t.Fatalf("responder saw an unexpected name %q (search-domain expansion)", name)
		}
	}
	// Every dial went to our responder: Go passes the resolv.conf server as
	// the "address", but the override ignores it, so nothing leaves.
	mu.Lock()
	defer mu.Unlock()
	if len(dials) == 0 {
		t.Fatal("resolver never dialed")
	}
}

func TestDerivedPort(t *testing.T) {
	for host, want := range map[string]int{
		"sb1.sandbox.test":        2280,
		"sb1-8080.sandbox.test":   8080,
		"sb-4af25-3000.x.y":       3000,
		"app.customer.com":        2280,
		"sb-1234567890.sandbox.t": 1234567890, // matches the map regex; responder then refuses (mismatch)
	} {
		if got := DerivedPort(host, 2280); got != want {
			t.Errorf("DerivedPort(%q) = %d, want %d", host, got, want)
		}
	}
}

// listenUDPAndTCP binds UDP and TCP on one free loopback port and keeps both.
// Freeing a probe port and binding it again races every other process on the
// host: on a busy CI runner a port the kernel gave out as free for UDP was
// often in use for TCP, ListenAndServe failed its TCP bind, and the test saw
// only "did not answer".
func listenUDPAndTCP(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	var busy []net.Listener
	defer func() {
		for _, ln := range busy {
			_ = ln.Close()
		}
	}()
	for range 100 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if pc, err := net.ListenPacket("udp", ln.Addr().String()); err == nil {
			return pc, ln
		}
		// That number is in use for UDP. Keep the TCP side until we return,
		// so the kernel does not hand out the same number again.
		busy = append(busy, ln)
	}
	t.Fatal("no loopback port free for both UDP and TCP")
	return nil, nil
}

// The serving half of ListenAndServe, on sockets the test holds from the
// start. The bind half (busy port, released ports) has its own tests in
// tables_test.go.
func TestResponderListenAndServe(t *testing.T) {
	r := newTestResponder()
	r.Owner.Set("sb1.sandbox.test", OwnerTarget{IP: net.ParseIP("10.0.0.5"), Port: 2280})
	pc, ln := listenUDPAndTCP(t)
	addr := pc.LocalAddr().String()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.serve(ctx, pc, ln) }()
	// Both sockets are bound already, so the kernel queues a query until
	// the servers read it: no wait for start-up is needed.
	for _, network := range []string{"udp", "tcp"} {
		m := new(dns.Msg)
		m.SetQuestion("sb1.sandbox.test."+OwnerZone+".", dns.TypeA)
		c := &dns.Client{Net: network, Timeout: 10 * time.Second}
		in, _, err := c.Exchange(m, addr)
		if err != nil || aOf(in) != "10.0.0.5" {
			t.Fatalf("%s: answer %v, err %v", network, in, err)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ListenAndServe: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ListenAndServe did not stop on cancel")
	}
}
