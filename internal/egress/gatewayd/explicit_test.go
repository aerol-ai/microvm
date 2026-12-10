package gatewayd

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/egress/operator"
)

// startExplicit starts a pod-mode gateway: no kernel table, its proxy and DNS
// filter on lo.
func startExplicit(t *testing.T, stateDir string) *running {
	t.Helper()
	sockDir, _ := os.MkdirTemp("", "egx")
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	be := egress.NewMemBackend()
	cfg := Config{
		SocketPath: filepath.Join(sockDir, "gw.sock"), StateDir: stateDir,
		DNSPort: freePort(t), ProxyPort: freePort(t), DNSQPS: 1000,
		DNSUpstreams:      []string{"127.0.0.1:1"},
		HeartbeatInterval: time.Hour, FlowReadInterval: time.Hour, SnapshotDebounce: 10 * time.Millisecond,
		AuditBuffer: 100, LearnMax: 64,
		Explicit: true, ListenAddr: lo,
	}
	d, err := New(cfg, Deps{Backend: be}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := socketListener(cfg.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{d: d, be: be, client: egress.NewClient(cfg.SocketPath), cfg: cfg, cancel: cancel, done: make(chan error, 1)}
	go func() { r.done <- d.Serve(ctx, ln) }()
	t.Cleanup(func() { r.stop(t) })
	return r
}

func proxyConnect(t *testing.T, port uint16, target string) int {
	t.Helper()
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// waitListening waits for the explicit listeners Serve binds at start.
func waitListening(t *testing.T, r *running) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st, err := r.client.Ready(context.Background())
		if err == nil && len(st.Listeners) == 3 {
			return st.Listeners
		}
		if time.Now().After(deadline) {
			t.Fatalf("explicit listeners never bound: %+v %v", st, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A pod-mode gateway listens on its own address from the start, decides
// every flow in memory by the source address, and reports each decision
// with the sandbox's ID.
func TestExplicitGatewayEndToEnd(t *testing.T) {
	r := startExplicit(t, t.TempDir())
	ctx := context.Background()
	addrs := waitListening(t, r)
	want := []string{
		"proxy:127.0.0.1:" + strconv.Itoa(int(r.cfg.ProxyPort)),
		"tcp:127.0.0.1:" + strconv.Itoa(int(r.cfg.DNSPort)),
		"udp:127.0.0.1:" + strconv.Itoa(int(r.cfg.DNSPort)),
	}
	if fmt.Sprint(addrs) != fmt.Sprint(want) {
		t.Fatalf("listeners = %v, want %v", addrs, want)
	}
	// Before any attach the source is no sandbox: refused.
	if code := proxyConnect(t, r.cfg.ProxyPort, "pypi.org:443"); code != 403 {
		t.Fatalf("unknown source = %d, want 403", code)
	}
	if resp := dnsQuery(t, r.cfg.DNSPort, "pypi.org"); resp.Rcode != dns.RcodeRefused {
		t.Fatalf("unknown source DNS rcode %d, want REFUSED", resp.Rcode)
	}
	// sandboxd sends no bridges in pod mode; an empty list must not close
	// the explicit listeners.
	if err := r.client.SetBridges(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if got := waitListening(t, r); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("listeners after SetBridges(nil) = %v", got)
	}
	if err := r.client.Attach(ctx, egress.Spec{ID: "sb-pod", IP: lo, AllowOut: []string{"pypi.org"}}); err != nil {
		t.Fatal(err)
	}
	evCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	events, err := r.client.Subscribe(evCtx)
	if err != nil {
		t.Fatal(err)
	}
	if code := proxyConnect(t, r.cfg.ProxyPort, "evil.example:443"); code != 403 {
		t.Fatalf("refused host = %d, want 403", code)
	}
	select {
	case ev := <-events:
		if ev.Kind != "audit" || ev.Result != "denied" || ev.SandboxID != "sb-pod" || ev.Destination != "evil.example:443" {
			t.Fatalf("event = %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the denial never reached the event stream")
	}
	if resp := dnsQuery(t, r.cfg.DNSPort, "evil.example"); resp.Rcode != dns.RcodeNameError {
		t.Fatalf("denied name rcode %d, want NXDOMAIN", resp.Rcode)
	}
	// A hold is enforced in memory: there is no kernel table to do it.
	if err := r.client.SetBlocked(ctx, "sb-pod", egress.BlockHold, true); err != nil {
		t.Fatal(err)
	}
	if code := proxyConnect(t, r.cfg.ProxyPort, "pypi.org:443"); code != 403 {
		t.Fatalf("held = %d, want 403", code)
	}
	if err := r.client.Detach(ctx, "sb-pod", lo, egress.AddressFreed); err != nil {
		t.Fatal(err)
	}
	if code := proxyConnect(t, r.cfg.ProxyPort, "pypi.org:443"); code != 403 {
		t.Fatalf("detached = %d, want 403", code)
	}
}

// A restarted explicit gateway binds its own address again and keeps
// every restored sandbox shut until sandboxd's Sync, as the transparent
// one does; bridges in its snapshot are not bound.
func TestExplicitGatewayRestart(t *testing.T) {
	state := t.TempDir()
	r := startExplicit(t, state)
	ctx := context.Background()
	waitListening(t, r)
	if err := r.client.Attach(ctx, egress.Spec{ID: "sb-pod", IP: lo, AllowOut: []string{"pypi.org"}}); err != nil {
		t.Fatal(err)
	}
	r.stop(t)

	r2 := startExplicit(t, state)
	waitListening(t, r2)
	if _, ok := r2.d.Gateway().Source(lo); !ok {
		t.Fatal("the restored sandbox is missing")
	}
	if code := proxyConnect(t, r2.cfg.ProxyPort, "pypi.org:443"); code != 403 {
		t.Fatalf("before sandboxd's Sync = %d, want 403 (restart block)", code)
	}
}

func TestExplicitGatewayBindFailure(t *testing.T) {
	sockDir, _ := os.MkdirTemp("", "egx")
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	taken, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	port, _ := strconv.Atoi(taken.Addr().(*net.TCPAddr).AddrPort().String()[len("127.0.0.1:"):])
	cfg := Config{
		SocketPath: filepath.Join(sockDir, "gw.sock"), StateDir: t.TempDir(),
		DNSPort: freePort(t), ProxyPort: uint16(port), DNSQPS: 1000,
		HeartbeatInterval: time.Hour, FlowReadInterval: time.Hour, SnapshotDebounce: time.Hour,
		AuditBuffer: 10, LearnMax: 8, Explicit: true, ListenAddr: lo,
	}
	d, err := New(cfg, Deps{Backend: egress.NewMemBackend()}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := socketListener(cfg.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Serve(context.Background(), ln); err == nil {
		t.Fatal("a proxy port another socket holds must stop the explicit gateway")
	}
}

func TestExplicitModeFromEnv(t *testing.T) {
	for _, tc := range []struct {
		mode, listen string
		explicit     bool
		addr         netip.Addr
		wantErr      bool
	}{
		{"", "", false, netip.Addr{}, false},
		{"transparent", "", false, netip.Addr{}, false},
		{"explicit", "", true, netip.IPv4Unspecified(), false},
		{"EXPLICIT", "10.0.0.7", true, netip.MustParseAddr("10.0.0.7"), false},
		{"explicit", "::1", false, netip.Addr{}, true},
		{"explicit", "nope", false, netip.Addr{}, true},
		{"redirect", "", false, netip.Addr{}, true},
	} {
		t.Run(tc.mode+"/"+tc.listen, func(t *testing.T) {
			t.Setenv("SB_EGRESS_GATEWAY_MODE", tc.mode)
			t.Setenv("SB_EGRESS_LISTEN_ADDR", tc.listen)
			cfg, err := FromEnv()
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if cfg.Explicit != tc.explicit || cfg.ListenAddr != tc.addr {
				t.Fatalf("cfg = explicit %v listen %v", cfg.Explicit, cfg.ListenAddr)
			}
			if cfg.Explicit && cfg.ProcidSocket != "" {
				t.Fatal("an explicit gateway has no executable lookups")
			}
		})
	}
}

// Run picks the in-memory backend in explicit mode, whatever the host's
// kernel backend is.
func TestRunExplicitNeedsNoKernel(t *testing.T) {
	orig := productionKernel
	t.Cleanup(func() { productionKernel = orig })
	productionKernel = func() (egress.Backend, egress.ConntrackFlusher) { return &failingBackend{}, nil }
	sockDir, _ := os.MkdirTemp("", "egx")
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	err := Run(ctx, Config{
		SocketPath: filepath.Join(sockDir, "gw.sock"), StateDir: t.TempDir(),
		DNSPort: freePort(t), ProxyPort: freePort(t), DNSQPS: 10,
		HeartbeatInterval: time.Hour, FlowReadInterval: time.Hour, SnapshotDebounce: time.Hour,
		AuditBuffer: 10, LearnMax: 8, Explicit: true, ListenAddr: lo,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("an explicit gateway must run without the kernel table: %v", err)
	}
}

// A pod-mode gateway is strict: a tenant's allow CIDR over a cluster range
// never opens it, because the gateway dials from the worker pod, inside
// the cluster's private network. Through Run (the operator-file path), and
// through New and an operator reload with a guard that is not strict.
func TestExplicitGatewayRefusesPrivateRangesWhateverTheRules(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sockDir, _ := os.MkdirTemp("", "egx")
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	cfg := Config{
		SocketPath: filepath.Join(sockDir, "gw.sock"), StateDir: t.TempDir(),
		DNSPort: freePort(t), ProxyPort: freePort(t), DNSQPS: 10, DNSUpstreams: []string{"127.0.0.1:1"},
		HeartbeatInterval: time.Hour, FlowReadInterval: time.Hour, SnapshotDebounce: time.Hour,
		AuditBuffer: 10, LearnMax: 8, Explicit: true, ListenAddr: lo,
		// Run checks the control socket's peer (SO_PEERCRED on Linux):
		// this test process is the sandboxd it answers.
		PeerUIDs: []uint32{uint32(os.Getuid())},
	}
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil))) }()
	r := &running{client: egress.NewClient(cfg.SocketPath), cfg: cfg}
	defer r.client.Close()
	waitListening(t, r)
	if err := r.client.Attach(ctx, egress.Spec{ID: "sb-pod", IP: lo, AllowOut: []string{"10.96.0.0/12", "203.0.113.0/24"}}); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"10.96.0.1:443", "10.96.0.10:53", "10.100.4.2:10250"} {
		if code := proxyConnect(t, cfg.ProxyPort, target); code != 403 {
			t.Errorf("CONNECT %s with a tenant CIDR over it = %d, want 403", target, code)
		}
	}
	cancel()
	<-done

	// New with a guard that is not strict, and a reload of the same.
	r2 := startExplicit(t, t.TempDir())
	waitListening(t, r2)
	op, err := operator.Parse([]byte("version: 1\ninternal_zone:\n  suffixes: [corp.internal]\n  cidrs: [10.0.0.0/8]\n"))
	if err != nil {
		t.Fatal(err)
	}
	r2.d.SetOperator(op)
	if err := r2.client.Attach(context.Background(), egress.Spec{ID: "sb-pod", IP: lo, AllowOut: []string{"10.96.0.0/12"}}); err != nil {
		t.Fatal(err)
	}
	if code := proxyConnect(t, r2.cfg.ProxyPort, "10.96.0.1:443"); code != 403 {
		t.Fatalf("after a reload = %d, want 403", code)
	}
}

func TestGuardOf(t *testing.T) {
	if guardOf(nil, false).Strict || !guardOf(nil, true).Strict {
		t.Fatal("the container gateway's guard is not strict; the pod-mode one is")
	}
}
