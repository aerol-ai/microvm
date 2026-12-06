package kubepod

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/podtrust"
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
)

// gatewayAt is an EgressConfig whose gateway answers at addr, or err.
func gatewayAt(addr string, err error) *EgressConfig {
	return &EgressConfig{Addr: func(context.Context) (netip.Addr, error) {
		if err != nil {
			return netip.Addr{}, err
		}
		return netip.MustParseAddr(addr), nil
	}}
}

// recGate records what the driver tells a create's or start's observer, in
// order, and when the hand-over ran.
type recGate struct {
	mu       sync.Mutex
	events   []string
	readyErr error
}

func (g *recGate) add(s string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.events = append(g.events, s)
}
func (g *recGate) AddressKnown(ip string)     { g.add("known " + ip) }
func (g *recGate) ReleasingAddress(ip string) { g.add("releasing " + ip) }
func (g *recGate) AddressReady(context.Context) error {
	g.add("ready")
	return g.readyErr
}

var _ sbruntime.AddressGate = (*recGate)(nil)

func (g *recGate) got() []string { g.mu.Lock(); defer g.mu.Unlock(); return slices.Clone(g.events) }
func (g *recGate) handOver() func(context.Context, *Pod, string, string, string, map[string]string) error {
	return func(context.Context, *Pod, string, string, string, map[string]string) error {
		g.add("adopt")
		return nil
	}
}

func envOf(p *Pod, container, name string) (string, bool) {
	for _, c := range append(append([]Container(nil), p.Spec.InitContainers...), p.Spec.Containers...) {
		if c.Name != container {
			continue
		}
		for _, e := range c.Env {
			if e.Name == name {
				return e.Value, true
			}
		}
	}
	return "", false
}

// A gateway-routed pod is pointed at the gateway: its proxy, for toolboxd,
// and the gateway as its only DNS server. Neither is secret.
func TestCreatePointsThePodAtTheGateway(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(runningKubelet)
	d := newTestDriver(t, f, func(c *Config) { c.Egress = gatewayAt("10.96.0.40", nil) })
	mustCreate(t, d)
	p := f.get(testNS, testPod)
	if v, ok := envOf(p, sandboxContainer, podtrust.EgressProxyEnv); !ok || v != "http://10.96.0.40:3128" {
		t.Fatalf("%s = %q (%v)", podtrust.EgressProxyEnv, v, ok)
	}
	if _, ok := envOf(p, initContainer, podtrust.EgressProxyEnv); ok {
		t.Error("the init container got the proxy setting")
	}
	if p.Spec.DNSPolicy != "None" || p.Spec.DNSConfig == nil || !slices.Equal(p.Spec.DNSConfig.Nameservers, []string{"10.96.0.40"}) {
		t.Fatalf("dns = %q %+v", p.Spec.DNSPolicy, p.Spec.DNSConfig)
	}
	kept, err := os.ReadFile(d.specs.path(testPod))
	if err != nil || !strings.Contains(string(kept), "http://10.96.0.40:3128") {
		t.Fatalf("the kept spec lacks the gateway: %v", err)
	}
}

// Without a gateway, nothing of it is in the pod: the cluster's DNS and
// network, as before.
func TestCreateWithoutGatewayLeavesThePodAlone(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(runningKubelet)
	d := newTestDriver(t, f, nil)
	mustCreate(t, d)
	p := f.get(testNS, testPod)
	if _, ok := envOf(p, sandboxContainer, podtrust.EgressProxyEnv); ok || p.Spec.DNSPolicy != "" || p.Spec.DNSConfig != nil {
		t.Fatalf("a pod with no gateway got egress settings: %+v", p.Spec)
	}
	if d.NetRulesEnabled() {
		t.Fatal("no gateway: network rules cannot hold")
	}
}

// A pod with nowhere to send its traffic is not made.
func TestCreateRefusedWhenTheGatewayCannotBeFound(t *testing.T) {
	for name, eg := range map[string]*EgressConfig{
		"lookup fails": gatewayAt("", errors.New("no such host")),
		"IPv6 answer":  gatewayAt("fd00::40", nil),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeAPI(t)
			d := newTestDriver(t, f, func(c *Config) { c.Egress = eg })
			if _, err := d.Create(context.Background(), testReq, testID, "tok", nil); err == nil || !strings.Contains(err.Error(), "egress gateway") {
				t.Fatalf("Create = %v, want the gateway's address named", err)
			}
			if n := f.count(""); n != 0 || hasSpec(d, testID) {
				t.Fatalf("a refused create made %d calls (spec kept: %v)", n, hasSpec(d, testID))
			}
		})
	}
}

// The address is attached before the adopt starts the sandbox's command,
// and let go when the hand-over fails.
func TestCreateWaitsForTheAddressBeforeTheAdopt(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(runningKubelet)
	d := newTestDriver(t, f, func(c *Config) { c.Egress = gatewayAt("10.96.0.40", nil) })
	g := &recGate{}
	d.handOverFn = g.handOver()
	ctx := sbruntime.WithAddressObserver(context.Background(), g)
	st, err := d.Create(ctx, testReq, testID, "tok", nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"known " + st.ContainerIP, "ready", "adopt"}; !slices.Equal(g.got(), want) {
		t.Fatalf("events = %v, want %v", g.got(), want)
	}

	f2 := newFakeAPI(t)
	f2.setKubelet(runningKubelet)
	d2 := newTestDriver(t, f2, func(c *Config) { c.Egress = gatewayAt("10.96.0.40", nil) })
	g2 := &recGate{}
	d2.handOverFn = func(context.Context, *Pod, string, string, string, map[string]string) error {
		g2.add("adopt")
		return errors.New("adopt refused")
	}
	if _, err := d2.Create(sbruntime.WithAddressObserver(context.Background(), g2), testReq, testID, "tok", nil); err == nil {
		t.Fatal("a failed hand-over must fail the create")
	}
	ev := g2.got()
	if len(ev) != 4 || ev[2] != "adopt" || !strings.HasPrefix(ev[3], "releasing ") || ev[3][len("releasing "):] != ev[0][len("known "):] {
		t.Fatalf("events = %v, want known, ready, adopt, releasing the same address", ev)
	}
}

// A start makes a new pod at a new address, pointed at the gateway as it is
// now, and attaches that address before the adopt; a stop and a destroy let
// the address go before the pod is deleted.
func TestStartStopDestroyAndTheGateway(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(runningKubelet)
	addr := "10.96.0.40"
	var mu sync.Mutex
	d := newTestDriver(t, f, func(c *Config) {
		c.Egress = &EgressConfig{Addr: func(context.Context) (netip.Addr, error) {
			mu.Lock()
			defer mu.Unlock()
			return netip.MustParseAddr(addr), nil
		}, ProxyPort: 8128, Enforced: true}
	})
	if !d.NetRulesEnabled() {
		t.Fatal("an enforced gateway holds network rules")
	}
	st := mustCreate(t, d)
	g := &recGate{}
	ctx := sbruntime.WithAddressObserver(context.Background(), g)
	if err := d.Stop(ctx, testPod); err != nil {
		t.Fatal(err)
	}
	if want := []string{"releasing " + st.ContainerIP}; !slices.Equal(g.got(), want) {
		t.Fatalf("stop events = %v, want %v", g.got(), want)
	}
	// The Service moved while the sandbox was stopped.
	mu.Lock()
	addr = "10.96.7.7"
	mu.Unlock()
	g2 := &recGate{}
	d.handOverFn = g2.handOver()
	st2, err := d.StartWithIdentityEnv(sbruntime.WithAddressObserver(context.Background(), g2), testPod, testID, "tok", nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"known " + st2.ContainerIP, "ready", "adopt"}; !slices.Equal(g2.got(), want) {
		t.Fatalf("start events = %v, want %v", g2.got(), want)
	}
	p := f.get(testNS, testPod)
	if v, _ := envOf(p, sandboxContainer, podtrust.EgressProxyEnv); v != "http://10.96.7.7:8128" || p.Spec.DNSConfig.Nameservers[0] != "10.96.7.7" {
		t.Fatalf("the started pod points at %q / %v, want the gateway's new address", v, p.Spec.DNSConfig.Nameservers)
	}
	if n := strings.Count(strings.Join(envNames(p), ","), podtrust.EgressProxyEnv); n != 1 {
		t.Fatalf("the proxy setting appears %d times in the rebuilt pod", n)
	}
	g3 := &recGate{}
	if err := d.Destroy(sbruntime.WithAddressObserver(context.Background(), g3), &models.Sandbox{ID: testID}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"releasing " + st2.ContainerIP}; !slices.Equal(g3.got(), want) {
		t.Fatalf("destroy events = %v, want %v", g3.got(), want)
	}
}

func envNames(p *Pod) []string {
	var out []string
	for _, c := range p.Spec.Containers {
		for _, e := range c.Env {
			out = append(out, e.Name)
		}
	}
	return out
}

// A start whose gateway cannot be found makes no pod.
func TestStartRefusedWhenTheGatewayCannotBeFound(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(runningKubelet)
	var fail bool
	d := newTestDriver(t, f, func(c *Config) {
		c.Egress = &EgressConfig{Addr: func(context.Context) (netip.Addr, error) {
			if fail {
				return netip.Addr{}, errors.New("no such host")
			}
			return netip.MustParseAddr("10.96.0.40"), nil
		}}
	})
	mustCreate(t, d)
	if err := d.Stop(context.Background(), testPod); err != nil {
		t.Fatal(err)
	}
	fail = true
	before := f.count("POST ")
	if _, err := d.Start(context.Background(), testPod); err == nil || !strings.Contains(err.Error(), "egress gateway") {
		t.Fatalf("Start = %v, want the gateway named", err)
	}
	if f.count("POST ") != before {
		t.Fatal("a start with no gateway made a pod")
	}
}

func TestNewChecksEgress(t *testing.T) {
	f := newFakeAPI(t)
	for name, eg := range map[string]*EgressConfig{
		"no address": {},
		"bad port":   {Addr: gatewayAt("10.96.0.40", nil).Addr, ProxyPort: 70000},
	} {
		cfg := testConfig(t)
		cfg.Egress = eg
		if _, err := New(cfg, f.client(), nil); err == nil {
			t.Errorf("%s: New accepted it", name)
		}
	}
	cfg := testConfig(t)
	cfg.Egress = gatewayAt("10.96.0.40", nil)
	d, err := New(cfg, f.client(), nil)
	if err != nil || d.cfg.Egress.ProxyPort != defaultEgressProxyPort {
		t.Fatalf("New = %v, proxy port %d", err, d.cfg.Egress.ProxyPort)
	}
}

func TestGatewayAddr(t *testing.T) {
	ctx := context.Background()
	if a, err := GatewayAddr(" 10.96.0.40 ", nil)(ctx); err != nil || a != netip.MustParseAddr("10.96.0.40") {
		t.Fatalf("an address is used as it is: %v %v", a, err)
	}
	answers := [][]netip.Addr{
		{netip.MustParseAddr("fd00::1"), netip.MustParseAddr("::ffff:10.96.0.41")},
		nil,
		{netip.MustParseAddr("10.96.0.42")},
	}
	errs := []error{nil, errors.New("SERVFAIL"), nil}
	calls := 0
	addr := GatewayAddr("aerolvm-egress.aerolvm.svc", func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "aerolvm-egress.aerolvm.svc" {
			t.Errorf("looked up %q", host)
		}
		i := calls
		calls++
		return answers[i], errs[i]
	})
	for i, want := range []string{"10.96.0.41", "10.96.0.41", "10.96.0.42"} {
		a, err := addr(ctx)
		if err != nil || a.String() != want {
			t.Fatalf("call %d = %v %v, want %s (the last good one while a lookup fails)", i, a, err, want)
		}
	}
	none := GatewayAddr("gw.svc", func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("fd00::1")}, nil
	})
	if _, err := none(ctx); err == nil || !strings.Contains(err.Error(), "no IPv4") {
		t.Fatalf("only IPv6: %v", err)
	}
	failing := GatewayAddr("gw.svc", func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no such host") })
	if _, err := failing(ctx); err == nil || !strings.Contains(err.Error(), "gw.svc") {
		t.Fatalf("never found: %v", err)
	}
	// The system resolver, offline: localhost is answered from the hosts
	// file.
	if a, err := GatewayAddr("localhost", nil)(ctx); err != nil || !a.IsLoopback() {
		t.Fatalf("localhost = %v %v", a, err)
	}
}

func TestPodIP(t *testing.T) {
	if podIP(nil) != "" || podIP(&Pod{}) != "" || podIP(podOf("w", testID)) != "10.244.9.9" {
		t.Fatal("podIP")
	}
}

// A pod whose address could not be attached is never adopted: nothing of
// the sandbox runs, the address is let go, and the pod is removed. At
// create and at start alike.
func TestNoAdoptWhenTheAttachFails(t *testing.T) {
	f := newFakeAPI(t)
	f.setKubelet(runningKubelet)
	f.setGoneAfter(1)
	d := newTestDriver(t, f, func(c *Config) { c.Egress = gatewayAt("10.96.0.40", nil) })
	g := &recGate{readyErr: errors.New("gateway down")}
	d.handOverFn = g.handOver()
	if _, err := d.Create(sbruntime.WithAddressObserver(context.Background(), g), testReq, testID, "tok", nil); !errors.Is(err, g.readyErr) {
		t.Fatalf("Create = %v, want the attach's error", err)
	}
	ev := g.got()
	if slices.Contains(ev, "adopt") || len(ev) != 3 || ev[1] != "ready" || !strings.HasPrefix(ev[2], "releasing ") {
		t.Fatalf("create events = %v, want known, ready, releasing and no adopt", ev)
	}
	if len(f.deleteCalls()) != 1 || hasSpec(d, testID) {
		t.Fatalf("the pod was not undone: deletes %v, spec kept %v", f.deleteCalls(), hasSpec(d, testID))
	}

	// At start: a created, stopped sandbox whose new pod cannot be attached.
	f2 := newFakeAPI(t)
	f2.setKubelet(runningKubelet)
	d2 := newTestDriver(t, f2, func(c *Config) { c.Egress = gatewayAt("10.96.0.40", nil) })
	mustCreate(t, d2)
	if err := d2.Stop(context.Background(), testPod); err != nil {
		t.Fatal(err)
	}
	g2 := &recGate{readyErr: errors.New("gateway down")}
	d2.handOverFn = g2.handOver()
	if _, err := d2.StartWithIdentityEnv(sbruntime.WithAddressObserver(context.Background(), g2), testPod, testID, "tok", nil); !errors.Is(err, g2.readyErr) {
		t.Fatalf("Start = %v, want the attach's error", err)
	}
	if slices.Contains(g2.got(), "adopt") {
		t.Fatalf("start events = %v: adopted after a failed attach", g2.got())
	}
	if !hasSpec(d2, testID) {
		t.Fatal("a failed start must keep the stopped sandbox's spec")
	}
}

// The refusal's text in pod mode names what pod mode needs, never the host
// firewall: no gateway, a NetworkPolicy not marked enforced, and nothing
// while the rules hold.
func TestNetRulesOffReasonNamesPodModeSettings(t *testing.T) {
	addr := func(context.Context) (netip.Addr, error) { return netip.MustParseAddr("10.96.0.40"), nil }
	for _, tc := range []struct {
		name   string
		egress *EgressConfig
		want   []string
	}{
		{"no gateway", nil, []string{"SB_KUBEPOD_EGRESS_SERVICE", "Helm chart"}},
		{"not enforced", &EgressConfig{Addr: addr, ProxyPort: 3128}, []string{"NetworkPolicy", "networkPolicy.enabled=true", "podMode.networkPolicyEnforced=true", "SB_KUBEPOD_EGRESS_ENFORCED"}},
		{"enforced", &EgressConfig{Addr: addr, ProxyPort: 3128, Enforced: true}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newTestDriver(t, newFakeAPI(t), func(c *Config) { c.Egress = tc.egress })
			got := d.NetRulesOffReason()
			if tc.want == nil {
				if got != "" {
					t.Fatalf("rules hold, reason %q", got)
				}
				return
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("reason %q lacks %q", got, w)
				}
			}
			if strings.Contains(got, "firewall") || strings.Contains(got, "SB_ENABLE_NETWORK_RULES") {
				t.Errorf("reason %q sends the operator to the host firewall", got)
			}
		})
	}
}
