package gatewayd

import (
	"context"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/egress/operator"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
)

var lo = netip.MustParseAddr("127.0.0.1")

// Test ports come from [testPortMin, testPortMax): below the kernel's
// ephemeral range (32768-60999 on Linux, 49152-65535 on macOS).
const testPortMin, testPortMax = 20000, 32768

var (
	testPortsMu sync.Mutex
	testPorts   = map[uint16]bool{}
)

// freePort hands out a port for the code under test to bind, which it
// binds by number and often more than once: UDP and TCP DNS on one
// number, a move to the wildcard and back, a restart on the same ports.
// A port the kernel picked for a port-0 listener is a bad choice: once
// released, any process on the host can be given it again for its own
// port-0 socket or outgoing connection, and only TCP was ever checked,
// so the UDP DNS bind and the rebinds failed with "address already in
// use" (CI runs 38782285751, 38881018767, 39122269226). The kernel never
// hands out a port below its ephemeral range, so one found free there,
// on the wildcard and loopback for TCP and UDP, stays free unless
// something binds that exact number. A port is not handed out twice while a test holds
// it, so a test that asks for new ports gets new ones.
func freePort(t *testing.T) uint16 {
	t.Helper()
	testPortsMu.Lock()
	defer testPortsMu.Unlock()
	for range 1000 {
		p := uint16(testPortMin + rand.IntN(testPortMax-testPortMin))
		if testPorts[p] || !portFree(p) {
			continue
		}
		testPorts[p] = true
		t.Cleanup(func() {
			testPortsMu.Lock()
			delete(testPorts, p)
			testPortsMu.Unlock()
		})
		return p
	}
	t.Fatalf("no free port in [%d, %d)", testPortMin, testPortMax)
	return 0
}

// portFree reports whether p can be bound for TCP and UDP on the wildcard
// and on 127.0.0.1, the addresses the code under test binds. On Linux the
// wildcard alone would do: it fails while any address holds the port. On
// macOS it does not: a wildcard bind succeeds while another process holds
// the port on 127.0.0.1, such as a test run in another worktree.
func portFree(p uint16) bool {
	for _, host := range []string{"0.0.0.0", "127.0.0.1"} {
		addr := net.JoinHostPort(host, strconv.Itoa(int(p)))
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			return false
		}
		pc, err := net.ListenPacket("udp4", addr)
		_ = ln.Close()
		if err != nil {
			return false
		}
		_ = pc.Close()
	}
	return true
}

// TestPortFreeSeesALoopbackHolder: a port another socket holds on
// 127.0.0.1 is not free, on macOS too.
func TestPortFreeSeesALoopbackHolder(t *testing.T) {
	p := freePort(t)
	for _, network := range []string{"tcp4", "udp4"} {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(p)))
		var c io.Closer
		var err error
		if network == "tcp4" {
			c, err = net.Listen(network, addr)
		} else {
			c, err = net.ListenPacket(network, addr)
		}
		if err != nil {
			t.Fatal(err)
		}
		if portFree(p) {
			t.Errorf("port %d held on 127.0.0.1 (%s) reported free", p, network)
		}
		_ = c.Close()
	}
}

type running struct {
	d      *Daemon
	be     *egress.MemBackend
	client *egress.Client
	cfg    Config
	cancel context.CancelFunc
	done   chan error
}

func startDaemon(t *testing.T, stateDir string, be *egress.MemBackend) *running {
	t.Helper()
	return startDaemonOn(t, stateDir, be, freePort(t), freePort(t))
}

// startDaemonOn starts a daemon on given ports; the ports are part of the nft
// layout, so a restart on the same ones keeps it and new ones replace it.
func startDaemonOn(t *testing.T, stateDir string, be *egress.MemBackend, dnsPort, proxyPort uint16) *running {
	t.Helper()
	sockDir, _ := os.MkdirTemp("", "egd")
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	cfg := Config{
		SocketPath: filepath.Join(sockDir, "gw.sock"), StateDir: stateDir,
		DNSPort: dnsPort, ProxyPort: proxyPort, DNSQPS: 1000,
		DNSUpstreams:      []string{"127.0.0.1:1"},
		HeartbeatInterval: time.Hour, FlowReadInterval: time.Hour, SnapshotDebounce: 10 * time.Millisecond,
		AuditBuffer: 100, LearnMax: 64,
	}
	d, err := New(cfg, Deps{Backend: be, OriginalDst: func(c net.Conn) (netip.AddrPort, error) {
		return netip.AddrPortFrom(netip.MustParseAddr("93.184.216.34"), 443), nil
	}}, nil)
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

func (r *running) stop(t *testing.T) {
	if r.cancel == nil {
		return
	}
	r.cancel()
	r.cancel = nil
	r.client.Close()
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not stop")
	}
}

func dnsQuery(t *testing.T, port uint16, name string) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	resp, _, err := (&dns.Client{Timeout: 2 * time.Second}).Exchange(m, net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		t.Fatalf("dns %s: %v", name, err)
	}
	return resp
}

func TestDaemonEndToEnd(t *testing.T) {
	r := startDaemon(t, t.TempDir(), egress.NewMemBackend())
	ctx := context.Background()
	if err := r.client.SetBridges(ctx, []egress.Bridge{{Name: "lo", GatewayIP: lo}}); err != nil {
		t.Fatal(err)
	}
	st, err := r.client.Ready(ctx)
	if err != nil || !st.Layout || len(st.Listeners) != 3 {
		t.Fatalf("Ready = %+v, %v", st, err)
	}
	if err := r.client.Attach(ctx, egress.Spec{ID: "sb", IP: lo, AllowOut: []string{"pypi.org"}}); err != nil {
		t.Fatal(err)
	}
	evCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	events, err := r.client.Subscribe(evCtx)
	if err != nil {
		t.Fatal(err)
	}
	if resp := dnsQuery(t, r.cfg.DNSPort, "evil.example"); resp.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode %d, want NXDOMAIN", resp.Rcode)
	}
	select {
	case ev := <-events:
		if ev.Kind != "audit" || ev.Result != "denied" || ev.Reason != "dns_not_allowed" || ev.SandboxID != "sb" {
			t.Fatalf("event = %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("denial never reached the event stream")
	}
	if got := r.d.DeniedCounts()["dns_not_allowed"]; got != 1 {
		t.Fatalf("denied counter = %d", got)
	}
	// Proxy denial on the bound proxy listener: an unlisted SNI.
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(r.cfg.ProxyPort))))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("not tls"))
	buf := make([]byte, 8)
	_ = c.SetReadDeadline(time.Now().Add(6 * time.Second))
	n, _ := c.Read(buf)
	_ = c.Close()
	if n == 0 || buf[0] != 0x15 {
		t.Fatalf("proxy must alert, got %x", buf[:n])
	}
}

func TestDaemonProbe(t *testing.T) {
	r := startDaemon(t, t.TempDir(), egress.NewMemBackend())
	ctx := context.Background()
	if err := r.client.SetBridges(ctx, []egress.Bridge{{Name: "lo", GatewayIP: lo}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.client.Probe(ctx, egress.ProbeRequest{Bridge: "lo", Source: lo, Begin: true}); err != nil {
		t.Fatal(err)
	}
	if !r.be.Has(egress.SetFQDNSrc, egress.Elem{Src: lo}) {
		t.Fatal("probe source must be redirected for the window")
	}
	dnsQuery(t, r.cfg.DNSPort, "aerolvm-probe.invalid")
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(r.cfg.ProxyPort))))
	if err == nil {
		_ = c.Close()
	}
	res, err := r.client.Probe(ctx, egress.ProbeRequest{Bridge: "lo", Source: lo, Wait: time.Second})
	if err != nil || !res.DNSSeen || !res.ProxySeen {
		t.Fatalf("probe = %+v, %v", res, err)
	}
	if r.be.Has(egress.SetFQDNSrc, egress.Elem{Src: lo}) {
		t.Fatal("probe source must be detached after the window")
	}
	if _, err := r.client.Probe(ctx, egress.ProbeRequest{Source: netip.MustParseAddr("fd00::1"), Begin: true}); err == nil {
		t.Fatal("IPv6 probe source must be refused")
	}
	// A probe nobody answers times out with nothing seen.
	if _, err := r.client.Probe(ctx, egress.ProbeRequest{Source: netip.MustParseAddr("169.254.250.1"), Begin: true}); err != nil {
		t.Fatal(err)
	}
	res, err = r.client.Probe(ctx, egress.ProbeRequest{Source: netip.MustParseAddr("169.254.250.1"), Wait: 50 * time.Millisecond})
	if err != nil || res.DNSSeen || res.ProxySeen {
		t.Fatalf("silent probe = %+v, %v", res, err)
	}
}

// TestDaemonRestartRestoresSnapshot covers D13 + S5: the restarted gateway
// rebinds its bridges from the snapshot and holds every sandbox
// restart-blocked (in memory only) until sandboxd's Sync.
func TestDaemonRestartRestoresSnapshot(t *testing.T) {
	state := t.TempDir()
	be := egress.NewMemBackend()
	r := startDaemon(t, state, be)
	ctx := context.Background()
	if err := r.client.SetBridges(ctx, []egress.Bridge{{Name: "lo", GatewayIP: lo}}); err != nil {
		t.Fatal(err)
	}
	if err := r.client.Attach(ctx, egress.Spec{ID: "sb", IP: lo, AllowOut: []string{"pypi.org"}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	r.stop(t)
	if _, ok, err := egress.LoadSnapshot(filepath.Join(state, "snapshot.json")); !ok || err != nil {
		t.Fatalf("snapshot not written: %v %v", ok, err)
	}
	r2 := startDaemonOn(t, state, be, r.cfg.DNSPort, r.cfg.ProxyPort)
	if !r2.d.Gateway().IsBlocked("sb") {
		t.Fatal("restored sandbox must be restart-blocked until Sync")
	}
	if be.Has(egress.SetBlockedSrc, egress.Elem{Src: lo}) {
		t.Fatal("restart block must not reach the kernel")
	}
	if st, err := r2.client.Ready(ctx); err != nil || len(st.Listeners) != 3 {
		t.Fatalf("listeners not rebound from the snapshot: %+v %v", st, err)
	}
	if err := r2.client.Sync(ctx, []egress.Spec{{ID: "sb", IP: lo, AllowOut: []string{"pypi.org"}}}, syncToken(t, r2.client)); err != nil {
		t.Fatal(err)
	}
	if r2.d.Gateway().IsBlocked("sb") {
		t.Fatal("Sync must lift the restart block")
	}
}

// TestDaemonTableLossRebuild covers CEO D17: a deleted table is rebuilt in
// one batch with the in-memory state re-applied, and the heartbeat reports it.
func TestDaemonTableLossRebuild(t *testing.T) {
	be := egress.NewMemBackend()
	r := startDaemon(t, t.TempDir(), be)
	ctx := context.Background()
	if err := r.client.Attach(ctx, egress.Spec{ID: "sb", IP: lo, AllowOut: []string{"pypi.org"}}); err != nil {
		t.Fatal(err)
	}
	be.DropLayout()
	r.d.heartbeat()
	if !be.Has(egress.SetFQDNSrc, egress.Elem{Src: lo}) {
		t.Fatal("rebuild must re-apply the attached sandboxes")
	}
	var hb egress.Event
	for _, e := range r.d.Events().TakeAllForTest() {
		if e.Kind == "heartbeat" {
			hb = e
		}
	}
	if hb.LayoutOK || !hb.LayoutLostSeen || hb.FQDNSandboxes != 1 {
		t.Fatalf("heartbeat = %+v", hb)
	}
	// Totals for sandboxd's monotonic counters ride every heartbeat, tagged
	// with this process's start so a restart is unambiguous (P1-12).
	if hb.GatewayStart.IsZero() || hb.Denied == nil {
		t.Fatalf("heartbeat must carry totals and the gateway start: %+v", hb)
	}
	// sandboxd's authoritative Sync acknowledges the loss it covered.
	if err := r.client.Sync(context.Background(), r.d.Gateway().Specs(), syncToken(t, r.client)); err != nil {
		t.Fatal(err)
	}
	r.d.heartbeat()
	for _, e := range r.d.Events().TakeAllForTest() {
		if e.Kind == "heartbeat" && (!e.LayoutOK || e.LayoutLostSeen) {
			t.Fatalf("after ack: %+v", e)
		}
	}
}

func TestDaemonFlowReads(t *testing.T) {
	be := egress.NewMemBackend()
	r := startDaemon(t, t.TempDir(), be)
	ctx := context.Background()
	if err := r.client.Attach(ctx, egress.Spec{ID: "sb", IP: lo, AllowOut: []string{"pypi.org"}}); err != nil {
		t.Fatal(err)
	}
	learnIP := netip.MustParseAddr("127.0.0.2")
	if err := r.d.Gateway().Attach(egress.Spec{ID: "ln", IP: learnIP, Learn: true}); err != nil {
		t.Fatal(err)
	}
	dst := netip.MustParseAddr("203.0.113.7")
	// Packets a little after the attach: the read places a packet only
	// when it is surely inside one holder's time (50 ms clock slack).
	time.Sleep(100 * time.Millisecond)
	at := time.Now()
	be.Refresh(egress.SetRejectedFlows, egress.Elem{Src: lo, Dst: dst, Port: 9000}, at)
	be.Refresh(egress.SetLearnFlows, egress.Elem{Src: learnIP, Dst: dst, Port: 5432}, at)
	r.d.readFlows()
	r.d.readFlows() // a second read must not duplicate the audit event
	var rejects int
	for _, e := range r.d.Events().TakeAllForTest() {
		if e.Reason == "firewall_reject" && e.Destination == "203.0.113.7:9000" {
			rejects++
		}
	}
	if rejects != 1 {
		t.Fatalf("firewall_reject events = %d, want 1", rejects)
	}
	raw, err := r.client.Learned(ctx, "ln")
	if err != nil || len(raw) == 0 {
		t.Fatalf("learned = %s, %v", raw, err)
	}
	r.d.saveNow()
	if _, err := os.Stat(filepath.Join(r.cfg.StateDir, "learn", "ln.json")); err != nil {
		t.Fatalf("per-sandbox recording file (S9): %v", err)
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("SB_EGRESS_DNS_PORT", "5353")
	t.Setenv("SB_EGRESS_PROXY_PORT", "15081")
	t.Setenv("SB_EGRESS_DNS_UPSTREAMS", "10.0.0.2, 10.0.0.3:5353")
	t.Setenv("SB_EGRESS_DNS_QPS", "12.5")
	t.Setenv("SB_EGRESS_LEARNED_MAX", "7")
	t.Setenv("SB_EGRESS_INSPECT_MAX_BODY_BYTES", "1048576")
	cfg, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DNSPort != 5353 || cfg.ProxyPort != 15081 || cfg.DNSQPS != 12.5 || cfg.LearnedMax != 7 || cfg.InspectMaxBody != 1<<20 {
		t.Fatalf("cfg = %+v", cfg)
	}
	if len(cfg.DNSUpstreams) != 2 || cfg.DNSUpstreams[0] != "10.0.0.2:53" || cfg.DNSUpstreams[1] != "10.0.0.3:5353" {
		t.Fatalf("upstreams = %v", cfg.DNSUpstreams)
	}
	if cfg.Traces.Enabled || cfg.Traces.ServiceName != "aerolvm-egress-gateway" {
		t.Fatalf("traces default off: %+v", cfg.Traces)
	}
	// sandboxd's tracing env turns the gateway's on too, endpoint alone
	// included, so one env file traces both processes (P1-15).
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://otel:4318")
	t.Setenv("SB_OTEL_TRACES_SAMPLE_RATIO", "0.5")
	if cfg, err = FromEnv(); err != nil || !cfg.Traces.Enabled || cfg.Traces.Endpoint != "http://otel:4318" || cfg.Traces.SampleRatio != 0.5 {
		t.Fatalf("traces = %+v err=%v", cfg.Traces, err)
	}
	t.Setenv("SB_OTEL_TRACES_ENABLED", "false")
	if cfg, _ = FromEnv(); cfg.Traces.Enabled {
		t.Fatal("an explicit false wins over the endpoint")
	}
	for name, val := range map[string]string{
		"SB_EGRESS_DNS_PORT":               "nope",
		"SB_EGRESS_PROXY_PORT":             "0",
		"SB_EGRESS_DNS_QPS":                "-1",
		"SB_EGRESS_LEARNED_MAX":            "x",
		"SB_EGRESS_INSPECT_MAX_BODY_BYTES": "0",
		"SB_OTEL_TRACES_ENABLED":           "maybe",
		"SB_OTEL_TRACES_SAMPLE_RATIO":      "2",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, val)
			if _, err := FromEnv(); err == nil {
				t.Fatalf("%s=%s: want error", name, val)
			}
		})
	}
	t.Setenv("SB_EGRESS_PROXY_PORT", "5353")
	if _, err := FromEnv(); err == nil {
		t.Fatal("equal ports must be refused")
	}
}

func TestSocketListenerAndGuard(t *testing.T) {
	if _, err := socketListener(""); err == nil {
		t.Fatal("no path and no activation must error")
	}
	dir, _ := os.MkdirTemp("", "egs")
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "sub", "gw.sock")
	ln, err := socketListener(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %v, %v (want 0600, CEO D22)", st.Mode().Perm(), err)
	}
	if g, up, err := fromOperatorFile(""); err != nil || g.Zone != nil || up != nil {
		t.Fatal("no operator file = zero guard")
	}
	if _, _, err := fromOperatorFile(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("a missing operator file must fail the gateway start")
	}
	op := filepath.Join(dir, "op.yaml")
	_ = os.WriteFile(op, []byte("version: 1\ndeny_cidrs: [10.99.0.0/16]\n"), 0o600)
	// The file's deny_cidrs, then the cloud metadata endpoints every floor
	// carries.
	if g, _, err := fromOperatorFile(op); err != nil || len(g.DenyFloor) != 1+len(egresspolicy.MetadataPrefixes) || g.DenyFloor[0].String() != "10.99.0.0/16" {
		t.Fatalf("operator guard = %+v, %v", g, err)
	}
	if safeName("a/b.c") != "a_b_c" {
		t.Fatal("safeName")
	}
}

// TestLogDecisionFields (P1-15): every gateway decision logs sandbox_id,
// reason, rule and mode at debug, and costs nothing when debug is off.
func TestLogDecisionFields(t *testing.T) {
	var buf strings.Builder
	d := &Daemon{log: slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	d.logDecision("proxy", "sb-1", false, "evil.example:443", "sni_not_allowed", "", egress.ModeAllowlist)
	for _, want := range []string{`"sandbox_id":"sb-1"`, `"reason":"sni_not_allowed"`, `"rule":""`, `"mode":"allowlist"`, `"path":"proxy"`} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("log %s missing %s", buf.String(), want)
		}
	}
	buf.Reset()
	d.log = slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	d.logDecision("dns", "sb-1", false, "evil.example", "host_not_allowed", "", egress.ModeAllowlist)
	if buf.Len() != 0 {
		t.Fatal("decisions must not log above debug")
	}
}

// TestDaemonNodeWide (§5.10 PC-2): bridges with subnets bring the operator
// floor; sandboxd's endpoints fill the control-port guard over the UDS.
func TestDaemonNodeWide(t *testing.T) {
	be := egress.NewMemBackend()
	r := startDaemon(t, t.TempDir(), be)
	r.d.floor = []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	ctx := context.Background()
	br := egress.Bridge{Name: "lo", GatewayIP: lo, Subnet: netip.MustParsePrefix("127.0.0.0/8")}
	if err := r.client.SetBridges(ctx, []egress.Bridge{br}); err != nil {
		t.Fatal(err)
	}
	if be.Len(egress.SetDenyFloor) != 1 {
		t.Fatalf("floor elements = %d, want 1", be.Len(egress.SetDenyFloor))
	}
	eps := []netip.AddrPort{netip.MustParseAddrPort("10.0.0.5:21212"), netip.MustParseAddrPort("10.0.0.6:7002")}
	if err := r.client.SetNodeControl(ctx, eps); err != nil {
		t.Fatal(err)
	}
	if be.Len(egress.SetNodeControl) != 2 {
		t.Fatalf("control elements = %d, want 2", be.Len(egress.SetNodeControl))
	}
	if err := r.client.SetNodeControl(ctx, nil); err != nil || be.Len(egress.SetNodeControl) != 0 {
		t.Fatalf("an empty list clears the guard: %v %d", err, be.Len(egress.SetNodeControl))
	}
	// A pool is guarded whole: one element per port, whatever addresses
	// in it come and go; the floor is rewritten with it, unchanged.
	pool := egress.ControlPool{Prefix: netip.MustParsePrefix("127.16.0.0/16"), Ports: []uint16{21212, 22}}
	if err := r.client.SetNodeControlPools(ctx, egress.NodeControl{Endpoints: eps, Pools: []egress.ControlPool{pool}}); err != nil {
		t.Fatal(err)
	}
	whole := egress.Elem{Src: netip.MustParseAddr("127.0.0.0"), SrcEnd: netip.MustParseAddr("127.255.255.255"),
		Dst: netip.MustParseAddr("127.16.0.0"), DstEnd: netip.MustParseAddr("127.16.255.255"), Port: 22}
	if be.Len(egress.SetNodeControl) != 4 || !be.Has(egress.SetNodeControl, whole) || be.Len(egress.SetDenyFloor) != 1 {
		t.Fatalf("pools: control %d floor %d", be.Len(egress.SetNodeControl), be.Len(egress.SetDenyFloor))
	}
	if nw := r.d.Gateway().NodeWideState(); len(nw.ControlPools) != 1 || !nw.ControlKnown {
		t.Fatalf("pools not remembered: %+v", nw)
	}
	// An older sandboxd's push (no pools) drops them.
	if err := r.client.SetNodeControl(ctx, eps); err != nil || be.Len(egress.SetNodeControl) != 2 || be.Has(egress.SetNodeControl, whole) {
		t.Fatalf("legacy push: %v %d", err, be.Len(egress.SetNodeControl))
	}
}

// TestDaemonLayoutMigrationKeepsSandboxesShut (review finding 11): a gateway
// that starts with another layout (here, other ports) replaces the table but
// carries its sources over, blocked, so no attached sandbox runs unfiltered
// before sandboxd's Sync; the Sync lifts the block.
func TestDaemonLayoutMigrationKeepsSandboxesShut(t *testing.T) {
	state := t.TempDir()
	be := egress.NewMemBackend()
	r := startDaemon(t, state, be)
	ctx := context.Background()
	spec := egress.Spec{ID: "sb", IP: lo, AllowOut: []string{"pypi.org", "10.1.0.0/16"}}
	if err := r.client.SetBridges(ctx, []egress.Bridge{{Name: "lo", GatewayIP: lo, Subnet: netip.MustParsePrefix("127.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	if err := r.client.Attach(ctx, spec); err != nil {
		t.Fatal(err)
	}
	if err := r.client.SetNodeControl(ctx, []netip.AddrPort{netip.MustParseAddrPort("10.0.0.5:21212")}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	r.stop(t)
	r2 := startDaemon(t, state, be) // new ports: a new layout
	for _, set := range []string{egress.SetFQDNSrc, egress.SetBlockedSrc} {
		if !be.Has(set, egress.Elem{Src: lo}) {
			t.Fatalf("%s must carry the source through the migration", set)
		}
	}
	if be.Len(egress.SetAllowCIDR) == 0 || be.Len(egress.SetNodeControl) == 0 {
		t.Fatalf("per-source CIDRs and the node-wide guard must be carried: allow_cidr=%d node_control=%d",
			be.Len(egress.SetAllowCIDR), be.Len(egress.SetNodeControl))
	}
	if !r2.d.Gateway().IsBlocked("sb") {
		t.Fatal("restored sandbox must stay blocked until Sync")
	}
	if err := r2.client.Sync(ctx, []egress.Spec{spec}, syncToken(t, r2.client)); err != nil {
		t.Fatal(err)
	}
	if be.Has(egress.SetBlockedSrc, egress.Elem{Src: lo}) || r2.d.Gateway().IsBlocked("sb") {
		t.Fatal("Sync must lift the migration block")
	}
}

// TestLayoutLossAckIsGenerational (review finding 12): only a Sync that began
// after the latest loss clears it; a loss detected while that Sync ran stays
// reported for the next one.
func TestLayoutLossAckIsGenerational(t *testing.T) {
	be := egress.NewMemBackend()
	r := startDaemon(t, t.TempDir(), be)
	be.DropLayout()
	r.d.heartbeat() // loss 1
	gen := r.d.layoutLossGen()
	be.DropLayout()
	r.d.heartbeat() // loss 2, detected "during" a Sync that started at gen
	r.d.layoutSynced(gen)
	r.d.statsMu.Lock()
	lost := r.d.layoutLost
	r.d.statsMu.Unlock()
	if !lost {
		t.Fatal("a loss detected after the Sync started must stay reported")
	}
	r.d.layoutSynced(r.d.layoutLossGen())
	r.d.statsMu.Lock()
	lost = r.d.layoutLost
	r.d.statsMu.Unlock()
	if lost {
		t.Fatal("a Sync covering the latest loss must clear it")
	}
}

// TestOperatorReloadReachesTheGateway (review finding 7): a reloaded operator
// file reaches the running gateway: the node-wide floor is rewritten, the
// applied hash is reported, and proxied streams to a newly denied range
// close.
func TestOperatorReloadReachesTheGateway(t *testing.T) {
	be := egress.NewMemBackend()
	r := startDaemon(t, t.TempDir(), be)
	ctx := context.Background()
	if err := r.client.SetBridges(ctx, []egress.Bridge{{Name: "lo", GatewayIP: lo, Subnet: netip.MustParsePrefix("127.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	if err := r.client.Attach(ctx, egress.Spec{ID: "sb", IP: lo, AllowOut: []string{"pypi.org"}}); err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	defer c2.Close()
	tc := r.d.Gateway().Track("sb", "pypi.org", 443, c1)
	tc.AddDst(netip.MustParseAddrPort("10.50.0.7:443"))
	floorBefore := be.Len(egress.SetDenyFloor)
	op, err := operator.Parse([]byte("version: 1\ndeny_cidrs: [10.50.0.0/16]\n"))
	if err != nil {
		t.Fatal(err)
	}
	r.d.SetOperator(op)
	if r.d.OperatorHash() != op.Hash() {
		t.Fatal("the applied operator hash must be reported")
	}
	if be.Len(egress.SetDenyFloor) <= floorBefore {
		t.Fatal("the node-wide deny floor must be rewritten")
	}
	if _, err := c2.Write([]byte("x")); err == nil {
		t.Fatal("a stream into the newly denied range must close")
	}
	r.d.heartbeat()
	var hb egress.Event
	for _, e := range r.d.Events().TakeAllForTest() {
		if e.Kind == "heartbeat" {
			hb = e
		}
	}
	if hb.OperatorHash != op.Hash() {
		t.Fatalf("heartbeat operator hash = %q", hb.OperatorHash)
	}
}

// syncToken reads the gateway's sync token, as sandboxd does before a full
// Sync.
func syncToken(t *testing.T, c *egress.Client) egress.SyncToken {
	t.Helper()
	tok, err := c.SyncToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// TestRefreshFloorReachesTheGateway (review R4): when the deny-floor file
// changes, the gateway's node-wide set gets the new address, a proxied
// stream into it closes, and the operator file in force (here none) keeps
// its say.
func TestRefreshFloorReachesTheGateway(t *testing.T) {
	prev := egresspolicy.FileFloor()
	t.Cleanup(func() { egresspolicy.SetFileFloor(prev) })
	be := egress.NewMemBackend()
	r := startDaemon(t, t.TempDir(), be)
	ctx := context.Background()
	if err := r.client.SetBridges(ctx, []egress.Bridge{{Name: "lo", GatewayIP: lo, Subnet: netip.MustParsePrefix("127.0.0.0/8")}}); err != nil {
		t.Fatal(err)
	}
	if err := r.client.Attach(ctx, egress.Spec{ID: "sb", IP: lo, AllowOut: []string{"api.example"}}); err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	defer c2.Close()
	tc := r.d.Gateway().Track("sb", "api.example", 443, c1)
	tc.AddDst(netip.MustParseAddrPort("203.0.113.44:443"))
	floorBefore := be.Len(egress.SetDenyFloor)
	egresspolicy.SetFileFloor([]netip.Prefix{netip.MustParsePrefix("203.0.113.44/32")})
	r.d.RefreshFloor(nil)
	if be.Len(egress.SetDenyFloor) <= floorBefore {
		t.Fatal("the node-wide deny floor must get the new address")
	}
	if !slices.Contains(r.d.denyFloor(), netip.MustParsePrefix("203.0.113.44/32")) {
		t.Fatalf("floor = %v", r.d.denyFloor())
	}
	if _, err := c2.Write([]byte("x")); err == nil {
		t.Fatal("a stream into the new floor address must close")
	}
}
