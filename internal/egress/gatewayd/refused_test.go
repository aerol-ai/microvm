package gatewayd

import (
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/egress/dnsfilter"
	"github.com/aerol-ai/microvm/internal/egress/proxy"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
)

// Every way a gateway turns away a caller it cannot place adds one to that
// reason in DeniedCounts, which the heartbeat carries to sandboxd's
// aerolvm_egress_denied_total: a caller that is no sandbox it serves
// (unknown_source) on each listener of each mode, and a connection a
// per-binary rule covers whose program it cannot name (binary_unknown).
// A caller that is no sandbox gets no audit event: there is no sandbox
// to file it under. A sandbox the gateway serves still gets one for its
// own denial (dns_not_allowed), so the guard on the sandbox ID drops only
// the first kind.
func TestGatewayCountsEveryRefusedCaller(t *testing.T) {
	podMode := func(t *testing.T) *running {
		r := startExplicit(t, t.TempDir())
		waitListening(t, r)
		return r
	}
	transparent := func(t *testing.T) *running {
		r := startDaemon(t, t.TempDir(), egress.NewMemBackend())
		if err := r.client.SetBridges(context.Background(), []egress.Bridge{{Name: "lo", GatewayIP: lo}}); err != nil {
			t.Fatal(err)
		}
		if st, err := r.client.Ready(context.Background()); err != nil || len(st.Listeners) != 3 {
			t.Fatalf("Ready = %+v, %v", st, err)
		}
		return r
	}
	// perBinary is a sandbox at lo whose rule for api.example.com names a
	// program. Neither test gateway can trace one (no procid socket).
	perBinary := &egress.Spec{ID: "sb-bin", IP: lo, AllowOut: []string{"api.example.com"},
		Rules: []egresspolicy.RuleSpec{{Host: "api.example.com", Ports: []uint16{443}, Binaries: []string{"/usr/bin/git"}}}}
	// allowsPyPI is a sandbox at lo whose rules allow pypi.org only.
	allowsPyPI := &egress.Spec{ID: "sb-dns", IP: lo, AllowOut: []string{"pypi.org"}}
	connect := func(target string) func(*testing.T, *running) {
		return func(t *testing.T, r *running) {
			if code := proxyConnect(t, r.cfg.ProxyPort, target); code != 403 {
				t.Fatalf("CONNECT %s = %d, want 403", target, code)
			}
		}
	}
	lookup := func(network, name string, rcode int) func(*testing.T, *running) {
		return func(t *testing.T, r *running) {
			m := new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeA)
			resp, _, err := (&dns.Client{Net: network, Timeout: 2 * time.Second}).Exchange(m,
				net.JoinHostPort("127.0.0.1", strconv.Itoa(int(r.cfg.DNSPort))))
			if err != nil || resp.Rcode != rcode {
				t.Fatalf("DNS over %s for %s = %v, %v; want rcode %d", network, name, resp, err, rcode)
			}
		}
	}
	// redirected is a connection the firewall sent to the proxy (the test
	// daemon says its original destination was :443), with a TLS hello.
	redirected := func(t *testing.T, r *running) {
		c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(r.cfg.ProxyPort))))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		tc := tls.Client(c, &tls.Config{ServerName: "api.example.com", InsecureSkipVerify: true}) //nolint:gosec // the gateway refuses before any certificate
		if err := tc.Handshake(); err == nil {
			t.Fatal("the gateway completed a handshake it should refuse")
		}
	}

	for _, tc := range []struct {
		name   string
		start  func(*testing.T) *running
		spec   *egress.Spec // the caller's sandbox; nil: it is none
		call   func(*testing.T, *running)
		reason string
	}{
		{"pod mode, proxy, no sandbox", podMode, nil, connect("pypi.org:443"), proxy.ReasonUnknownSource},
		{"pod mode, DNS over UDP, no sandbox", podMode, nil, lookup("udp", "pypi.org", dns.RcodeRefused), dnsfilter.ReasonUnknownSrc},
		{"pod mode, DNS over TCP, no sandbox", podMode, nil, lookup("tcp", "pypi.org", dns.RcodeRefused), dnsfilter.ReasonUnknownSrc},
		{"pod mode, a program a rule names", podMode, perBinary, connect("api.example.com:443"), proxy.ReasonBinaryUnknown},
		{"pod mode, a name the sandbox's rules do not allow", podMode, allowsPyPI, lookup("udp", "evil.example", dns.RcodeNameError), dnsfilter.ReasonNotAllowed},
		{"transparent, proxy, no sandbox", transparent, nil, redirected, proxy.ReasonUnknownSource},
		{"transparent, DNS, no sandbox", transparent, nil, lookup("udp", "pypi.org", dns.RcodeRefused), dnsfilter.ReasonUnknownSrc},
		{"transparent, a program a rule names", transparent, perBinary, redirected, proxy.ReasonBinaryUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.start(t)
			if tc.spec != nil {
				if err := r.client.Attach(context.Background(), *tc.spec); err != nil {
					t.Fatal(err)
				}
			}
			r.d.hub.TakeAllForTest()
			before := r.d.DeniedCounts()
			tc.call(t, r)
			// The gateway counts in its own goroutine, after it answered.
			deadline := time.Now().Add(5 * time.Second)
			for r.d.DeniedCounts()[tc.reason] == before[tc.reason] && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			after := r.d.DeniedCounts()
			for reason, n := range after {
				want := before[reason]
				if reason == tc.reason {
					want++
				}
				if n != want {
					t.Errorf("DeniedCounts()[%q] = %d, want %d (before %v, after %v)", reason, n, want, before, after)
				}
			}
			if _, ok := after[tc.reason]; !ok {
				t.Errorf("%s was never counted: %v", tc.reason, after)
			}
			// The audit event follows the count in the same call.
			for tc.spec != nil && r.d.hub.Len() == 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			audits := 0
			for _, ev := range r.d.hub.TakeAllForTest() {
				if ev.Kind == "audit" {
					audits++
					if ev.SandboxID == "" {
						t.Errorf("an audit event names no sandbox: %+v", ev)
					}
				}
			}
			if want := map[bool]int{true: 1, false: 0}[tc.spec != nil]; audits != want {
				t.Errorf("%d audit events, want %d", audits, want)
			}
		})
	}
}
