package service

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

// gatewayPodDriver is the kubepod driver as pod mode's egress sees it: a
// plain runtime.Runtime (no host rules: not a ContainerRuntime) that gives
// each pod an address, reports it and waits on the attach before the adopt
// (runtime.NotifyAddressReady), adopts nothing when the attach failed, and
// lets the address go before a pod is deleted. It records, at each adopt,
// whether the gateway held the pod's address for its own sandbox.
type gatewayPodDriver struct {
	enforced bool
	// heldBy reports the sandbox the gateway holds ip for.
	heldBy func(ip string) (string, bool)

	mu   sync.Mutex
	next int
	// nextIP, when set, is the next pod's address: the cluster handing a
	// freed address to a new pod.
	nextIP    string
	ips       map[string]string // ref -> current pod address
	reqs      []models.CreateSandboxRequest
	atAdopt   []bool // the gateway held the address for this sandbox at its adopt
	adopted   []string
	destroyed []string
	stopErr   error
	// silent reports no address, as a driver with no gate would.
	silent bool
}

var (
	_ runtime.Runtime            = (*gatewayPodDriver)(nil)
	_ runtime.EnvIdentityStarter = (*gatewayPodDriver)(nil)
	_ runtime.NetRulesReporter   = (*gatewayPodDriver)(nil)
	_ runtime.NetRulesExplainer  = (*gatewayPodDriver)(nil)
)

func (d *gatewayPodDriver) newPod(ctx context.Context, ref string) (*models.SandboxRuntimeState, error) {
	d.mu.Lock()
	ip := d.nextIP
	d.nextIP = ""
	if ip == "" {
		d.next++
		ip = fmt.Sprintf("10.244.0.%d", d.next)
	}
	silent := d.silent
	d.mu.Unlock()
	if !silent {
		if err := runtime.NotifyAddressReady(ctx, ip); err != nil {
			// Nothing adopted: the address goes back with the pod.
			runtime.NotifyReleasingAddress(ctx, ip)
			return nil, err
		}
	}
	owner, ok := d.heldBy(ip)
	d.mu.Lock()
	d.ips[ref] = ip
	d.atAdopt = append(d.atAdopt, ok && owner == ref)
	d.adopted = append(d.adopted, ref)
	d.mu.Unlock()
	return &models.SandboxRuntimeState{SandboxID: ref, ContainerID: ref, ContainerIP: ip, Status: models.SandboxStatusStarted}, nil
}

func (d *gatewayPodDriver) Create(ctx context.Context, req models.CreateSandboxRequest, id, _ string, _ []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	d.mu.Lock()
	d.reqs = append(d.reqs, req)
	d.mu.Unlock()
	return d.newPod(ctx, id)
}

func (d *gatewayPodDriver) StartWithIdentityEnv(ctx context.Context, ref, _, _ string, _ runtime.AdoptEnvLoader) (*models.SandboxRuntimeState, error) {
	return d.newPod(ctx, ref)
}

func (d *gatewayPodDriver) Start(ctx context.Context, ref string) (*models.SandboxRuntimeState, error) {
	return d.newPod(ctx, ref)
}

func (d *gatewayPodDriver) Stop(ctx context.Context, ref string) error {
	d.mu.Lock()
	ip, stopErr := d.ips[ref], d.stopErr
	if stopErr == nil {
		delete(d.ips, ref)
	}
	d.mu.Unlock()
	// The address is let go before the delete, which may then fail.
	runtime.NotifyReleasingAddress(ctx, ip)
	return stopErr
}

func (d *gatewayPodDriver) Destroy(ctx context.Context, sb *models.Sandbox) error {
	if sb == nil {
		return nil
	}
	d.mu.Lock()
	d.destroyed = append(d.destroyed, sb.ID)
	ip := d.ips[sb.ID]
	delete(d.ips, sb.ID)
	d.mu.Unlock()
	runtime.NotifyReleasingAddress(ctx, ip)
	return nil
}

func (d *gatewayPodDriver) Inspect(_ context.Context, ref string) (*models.SandboxRuntimeState, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if ip, ok := d.ips[ref]; ok {
		return &models.SandboxRuntimeState{SandboxID: ref, ContainerID: ref, ContainerIP: ip, Status: models.SandboxStatusStarted}, nil
	}
	return nil, fmt.Errorf("pod %s: %w", ref, runtime.ErrInstanceNotFound)
}

func (d *gatewayPodDriver) ListManaged(context.Context) (map[string]*models.SandboxRuntimeState, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := map[string]*models.SandboxRuntimeState{}
	for ref, ip := range d.ips {
		out[ref] = &models.SandboxRuntimeState{SandboxID: ref, ContainerID: ref, ContainerIP: ip, Status: models.SandboxStatusStarted}
	}
	return out, nil
}

func (d *gatewayPodDriver) CreateSnapshot(context.Context, string, string) (string, error) {
	return "", models.ErrRuntimeNotImplemented
}
func (d *gatewayPodDriver) Resize(context.Context, string, models.ResizeSandboxRequest) error {
	return models.ErrRuntimeNotImplemented
}
func (d *gatewayPodDriver) Ping(context.Context) error                { return nil }
func (d *gatewayPodDriver) RemoveImage(context.Context, string) error { return nil }
func (d *gatewayPodDriver) NetRulesEnabled() bool                     { return d.enforced }

// podRulesOffReason is the fake driver's refusal text, as the kubepod
// driver's names pod mode's settings.
const podRulesOffReason = "in pod mode the rules hold only while the NetworkPolicy keeps every sandbox pod on the egress gateway"

func (d *gatewayPodDriver) NetRulesOffReason() string {
	if d.enforced {
		return ""
	}
	return podRulesOffReason
}

func (d *gatewayPodDriver) lastReq() models.CreateSandboxRequest {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.reqs[len(d.reqs)-1]
}

func (d *gatewayPodDriver) lastAtAdopt() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.atAdopt[len(d.atAdopt)-1]
}

func (d *gatewayPodDriver) adoptedCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.adopted)
}

func (d *gatewayPodDriver) ip(ref string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ips[ref]
}

func (d *gatewayPodDriver) set(f func(d *gatewayPodDriver)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f(d)
}

// newPodService is a pod-mode service whose sandboxes go out through api
// (SB_KUBEPOD_EGRESS_SERVICE set), its NetworkPolicy in force or not.
func newPodService(t *testing.T, enforced bool, api egress.API, heldBy func(ip string) (string, bool)) (*Service, *gatewayPodDriver) {
	t.Helper()
	svc, _, _ := newServiceRuntimeHarnessAtPath(t, filepath.Join(t.TempDir(), "state.db"), &recordingRuntime{})
	svc.admitter = nil
	svc.cfg.ContainerEngine = models.ContainerEngineKubepod
	svc.cfg.Kubepod.EgressService = "10.96.0.40"
	svc.cfg.Kubepod.EgressEnforced = enforced
	svc.cfg.EgressFQDNEnabled = true
	svc.SetEgressGateway(api, nil)
	pod := &gatewayPodDriver{enforced: enforced, heldBy: heldBy, ips: map[string]string{}}
	svc.SetKubepodRuntime(pod)
	return svc, pod
}

// newPodGatewayService is newPodService over the recording fake gateway.
func newPodGatewayService(t *testing.T, enforced bool) (*Service, *fakeGateway, *gatewayPodDriver) {
	t.Helper()
	gw := newFakeGateway()
	gw.events = make(chan egress.Event)
	svc, pod := newPodService(t, enforced, gw, func(ip string) (string, bool) {
		gw.mu.Lock()
		defer gw.mu.Unlock()
		for id, s := range gw.attached {
			if s.IP.String() == ip {
				return id, true
			}
		}
		return "", false
	})
	return svc, gw, pod
}

// realGateway is the gateway's own state (egress.Gateway, in memory) behind
// sandboxd's client calls: what holds an address, who owns it, which
// blocks are on. The recording fake answers the rest.
type realGateway struct {
	*fakeGateway
	gw *egress.Gateway
}

func newRealGateway(t *testing.T) *realGateway {
	t.Helper()
	g := egress.New(egress.Options{Backend: egress.NewMemBackend()})
	if err := g.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	f := newFakeGateway()
	f.events = make(chan egress.Event)
	return &realGateway{fakeGateway: f, gw: g}
}

func (r *realGateway) Attach(_ context.Context, s egress.Spec) error {
	if err := r.fakeGateway.attachErr; err != nil {
		return err
	}
	return r.gw.Attach(s)
}
func (r *realGateway) Update(ctx context.Context, s egress.Spec) error { return r.Attach(ctx, s) }
func (r *realGateway) Detach(_ context.Context, id string, ip netip.Addr, held bool) error {
	r.mu.Lock()
	r.detached = append(r.detached, id)
	r.detachHeld = append(r.detachHeld, held)
	r.mu.Unlock()
	return r.gw.Detach(id, ip, held)
}
func (r *realGateway) SetBlocked(_ context.Context, id string, reason egress.BlockReason, on bool) error {
	return r.gw.SetBlocked(id, reason, on)
}
func (r *realGateway) SyncToken(context.Context) (egress.SyncToken, error) {
	return r.gw.SyncToken(), nil
}
func (r *realGateway) Sync(_ context.Context, specs []egress.Spec, tok egress.SyncToken) error {
	return r.gw.SyncFrom(tok, specs)
}

func (r *realGateway) heldBy(ip string) (string, bool) {
	s, ok := r.gw.Source(netip.MustParseAddr(ip))
	return s.Spec.ID, ok
}

func newPodRealGatewayService(t *testing.T) (*Service, *realGateway, *gatewayPodDriver) {
	t.Helper()
	rg := newRealGateway(t)
	svc, pod := newPodService(t, true, rg, rg.heldBy)
	return svc, rg, pod
}

func (f *fakeGateway) spec(id string) (egress.Spec, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.attached[id]
	return s, ok
}

func (f *fakeGateway) blockOf(id string) egress.BlockReason {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.blocked[id]
}

func mustGet(t *testing.T, svc *Service, id string) *models.Sandbox {
	t.Helper()
	sb, err := svc.store.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return sb
}

// Every pod is attached at its pod address with its policy before toolboxd
// starts its command; the pod itself gets none of the policy.
func TestPodEgressCreateAttachesBeforeTheAdopt(t *testing.T) {
	ctx := context.Background()
	svc, gw, pod := newPodGatewayService(t, true)
	for _, tc := range []struct {
		name  string
		req   models.CreateSandboxRequest
		allow []string
		shut  bool
	}{
		{"no policy", models.CreateSandboxRequest{Image: "alpine"}, nil, false},
		{"hostnames", models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org", "git.example:22"}}, []string{"pypi.org", "git.example:22"}, false},
		{"addresses only", models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"203.0.113.0/24"}, NetworkDenyOut: []string{"0.0.0.0/0"}}, []string{"203.0.113.0/24"}, false},
		{"learn mode", models.CreateSandboxRequest{Image: "alpine", NetworkEgressMode: models.NetworkEgressModeLearn}, nil, false},
		{"block-all", models.CreateSandboxRequest{Image: "alpine", NetworkBlockAll: true}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sb, err := svc.CreateSandbox(ctx, tc.req)
			if err != nil {
				t.Fatalf("CreateSandbox: %v", err)
			}
			spec, ok := gw.spec(sb.ID)
			if !ok || spec.IP != netip.MustParseAddr(pod.ip(sb.ID)) || !slices.Equal(spec.AllowOut, tc.allow) {
				t.Fatalf("attached = %+v (%v), want %v at %s", spec, ok, tc.allow, pod.ip(sb.ID))
			}
			if spec.Learn != (tc.req.NetworkEgressMode == models.NetworkEgressModeLearn) || (spec.Blocked&egress.BlockAll != 0) != tc.shut {
				t.Fatalf("learn = %v, blocked = %v", spec.Learn, spec.Blocked)
			}
			if !pod.lastAtAdopt() {
				t.Fatal("the pod's command would have started before its address was the sandbox's at the gateway")
			}
			r := pod.lastReq()
			if r.NetworkBlockAll || r.NetworkAllowOut != nil || r.NetworkDenyOut != nil || r.NetworkEgressMode != "" {
				t.Fatalf("the driver got the policy: %+v", r)
			}
			if st := svc.EgressStatus(ctx, mustGet(t, svc, sb.ID)); hasEgressConfig(mustGet(t, svc, sb.ID)) && st != EgressStatusActive {
				t.Fatalf("egress status = %q", st)
			}
		})
	}
}

// What the gateway cannot hold for a pod is refused before any work.
func TestPodEgressRefusesWhatTheGatewayCannotHold(t *testing.T) {
	svc, _, pod := newPodGatewayService(t, true)
	for name, req := range map[string]models.CreateSandboxRequest{
		"byte limits":   {Image: "alpine", NetworkBytesOutLimit: 1 << 20},
		"binaries":      {Image: "alpine", NetworkAllowOut: []string{"pypi.org"}, NetworkEgressRules: []models.EgressRule{{Host: "pypi.org", Ports: []uint16{443}, Binaries: []string{"/usr/bin/pip"}}}},
		"inspection":    {Image: "alpine", NetworkAllowOut: []string{"api.example"}, NetworkEgressRules: []models.EgressRule{{Host: "api.example", Inspect: true, Methods: []string{"GET"}}}},
		"withheld keys": {Image: "alpine", Env: map[string]string{"TOKEN": "x"}, EgressWithheldEnv: []string{"TOKEN"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := svc.CreateSandbox(context.Background(), req)
			if !errors.Is(err, ErrPodEgressUnsupported) || !errors.Is(err, models.ErrRuntimeNotImplemented) {
				t.Fatalf("CreateSandbox = %v, want 501 not supported in pod mode", err)
			}
		})
	}
	if len(pod.reqs) != 0 {
		t.Fatal("a refused create reached the driver")
	}
}

// With the NetworkPolicy not in force, traffic that ignores the proxy is not
// stopped, so no rule would hold: refused, as on a node whose firewall is
// off. A create with no policy still goes through the gateway.
func TestPodEgressUnenforcedRefusesRules(t *testing.T) {
	svc, gw, _ := newPodGatewayService(t, false)
	_, err := svc.CreateSandbox(context.Background(), models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if !errors.Is(err, ErrNetworkPolicyUnenforced) || !errors.Is(err, models.ErrRuntimeNotImplemented) {
		t.Fatalf("CreateSandbox = %v, want network_policy_unenforced", err)
	}
	// The text is pod mode's: a worker pod has no host firewall to turn on.
	if msg := err.Error(); msg != "network_allow_out refused: "+podRulesOffReason ||
		strings.Contains(msg, "SB_ENABLE_NETWORK_RULES") {
		t.Fatalf("refusal = %q, want the pod driver's reason", msg)
	}
	sb, err := svc.CreateSandbox(context.Background(), models.CreateSandboxRequest{Image: "alpine"})
	if err != nil || !gw.isAttached(sb.ID) {
		t.Fatalf("a create with no policy: %v, attached %v", err, gw.isAttached(sb.ID))
	}
}

// A create whose attach fails starts nothing: no adopt, no row, nothing left
// at the gateway, and a 503. A failover replay too: an unattached address
// may still be another sandbox's at the gateway.
func TestPodEgressAttachFailureStartsNothing(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"create":          context.Background(),
		"failover replay": context.WithValue(context.Background(), storedSpecReplayKey{}, true),
	} {
		t.Run(name, func(t *testing.T) {
			svc, gw, pod := newPodGatewayService(t, true)
			gw.attachErr = errors.New("gateway down")
			for _, req := range []models.CreateSandboxRequest{{Image: "alpine"}, {Image: "alpine", NetworkBlockAll: true}} {
				if _, err := svc.CreateSandbox(ctx, req); !errors.Is(err, ErrEgressGatewayUnavailable) {
					t.Fatalf("CreateSandbox(block-all %v) = %v, want gateway unavailable", req.NetworkBlockAll, err)
				}
			}
			if pod.adoptedCount() != 0 {
				t.Fatalf("a pod was adopted after its attach failed (%d)", pod.adoptedCount())
			}
			if rows, _ := svc.store.List(context.Background()); len(rows) != 0 {
				t.Fatalf("rows left: %d", len(rows))
			}
		})
	}
}

// B2's paths, against the gateway's own state: an address the gateway
// still holds for an earlier sandbox (its stop's detach failed, its end
// went unheard, a policy update raced its stop) is taken over before the
// new pod's command runs, whatever the new pod's policy: open, block-all,
// or a held start.
func TestPodEgressTakesOverAStaleAddress(t *testing.T) {
	ctx := context.Background()
	svc, rg, pod := newPodRealGatewayService(t)
	stale := func(ip string) {
		t.Helper()
		if err := rg.gw.Attach(egress.Spec{ID: "sb-earlier", IP: netip.MustParseAddr(ip), AllowOut: []string{"pypi.org"}}); err != nil {
			t.Fatal(err)
		}
	}
	owner := func(ip string) egress.Source {
		t.Helper()
		src, ok := rg.gw.Source(netip.MustParseAddr(ip))
		if !ok {
			t.Fatalf("the gateway holds nothing at %s", ip)
		}
		return src
	}

	stale("10.244.7.1")
	pod.set(func(d *gatewayPodDriver) { d.nextIP = "10.244.7.1" })
	shut, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkBlockAll: true})
	if err != nil {
		t.Fatal(err)
	}
	if src := owner("10.244.7.1"); src.Spec.ID != shut.ID || src.Blocked&egress.BlockAll == 0 || !pod.lastAtAdopt() {
		t.Fatalf("block-all create at a reused address: held for %s, blocked %v", src.Spec.ID, src.Blocked)
	}

	stale("10.244.7.2")
	pod.set(func(d *gatewayPodDriver) { d.nextIP = "10.244.7.2" })
	open, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine"})
	if err != nil {
		t.Fatal(err)
	}
	if src := owner("10.244.7.2"); src.Spec.ID != open.ID || src.Blocked != 0 || !pod.lastAtAdopt() {
		t.Fatalf("open create at a reused address: held for %s, blocked %v", src.Spec.ID, src.Blocked)
	}

	// A held start: the stopped sandbox has a hold on record.
	if _, err := svc.StopSandbox(ctx, open.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.recordHoldOnly(ctx, open.ID, egressHoldApplyFailed); err != nil {
		t.Fatal(err)
	}
	stale("10.244.7.3")
	pod.set(func(d *gatewayPodDriver) { d.nextIP = "10.244.7.3" })
	if _, err := svc.StartSandbox(ctx, open.ID); err != nil {
		t.Fatal(err)
	}
	if src := owner("10.244.7.3"); src.Spec.ID != open.ID || src.Blocked&egress.BlockHold == 0 || !pod.lastAtAdopt() {
		t.Fatalf("held start at a reused address: held for %s, blocked %v", src.Spec.ID, src.Blocked)
	}
	if _, ok := rg.gw.Source(netip.MustParseAddr("10.244.7.2")); ok {
		t.Fatal("the stopped pod's old address is still held")
	}
}

// Leaving block-all opens a pod the gateway held shut; entering it shuts it
// at once: the gateway's own block state, not a missing entry.
func TestPodEgressBlockAllShutsAndOpens(t *testing.T) {
	ctx := context.Background()
	svc, rg, pod := newPodRealGatewayService(t)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkBlockAll: true})
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr(pod.ip(sb.ID))
	for i, step := range []struct {
		req  models.NetworkPolicyRequest
		shut bool
	}{
		{models.NetworkPolicyRequest{NetworkAllowOut: []string{"pypi.org"}}, false},
		{models.NetworkPolicyRequest{NetworkBlockAll: true}, true},
		{models.NetworkPolicyRequest{NetworkBlockAll: true}, true},
		{models.NetworkPolicyRequest{}, false},
	} {
		if _, err := svc.UpdateNetworkPolicy(ctx, sb.ID, step.req); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		src, ok := rg.gw.Source(ip)
		if !ok || src.Spec.ID != sb.ID || (src.Blocked != 0) != step.shut {
			t.Fatalf("step %d: held %v for %s, blocked %v, want shut %v", i, ok, src.Spec.ID, src.Blocked, step.shut)
		}
	}
}

// A stop whose pod delete fails leaves the pod running: it is attached
// again, so it keeps its egress.
func TestPodEgressFailedStopAttachesAgain(t *testing.T) {
	ctx := context.Background()
	svc, rg, pod := newPodRealGatewayService(t)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	pod.set(func(d *gatewayPodDriver) { d.stopErr = errors.New("the API server timed out") })
	if _, err := svc.StopSandbox(ctx, sb.ID); err == nil {
		t.Fatal("the stop should fail")
	}
	if src, ok := rg.gw.Source(netip.MustParseAddr(pod.ip(sb.ID))); !ok || src.Spec.ID != sb.ID || src.Blocked != 0 {
		t.Fatalf("after a failed stop: held %v for %s, blocked %v", ok, src.Spec.ID, src.Blocked)
	}
}

// A stop detaches the address before the pod goes; a start attaches the new
// pod's address before its command starts; a destroy detaches again.
func TestPodEgressStopStartDestroy(t *testing.T) {
	ctx := context.Background()
	svc, gw, pod := newPodGatewayService(t, true)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	first := pod.ip(sb.ID)
	if _, err := svc.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	if gw.isAttached(sb.ID) {
		t.Fatal("a stopped pod's address is still attached")
	}
	if _, err := svc.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	spec, ok := gw.spec(sb.ID)
	if !ok || spec.IP.String() == first || spec.IP.String() != pod.ip(sb.ID) || !slices.Equal(spec.AllowOut, []string{"pypi.org"}) {
		t.Fatalf("after start: %+v %v (pod at %s, was %s)", spec, ok, pod.ip(sb.ID), first)
	}
	if !pod.lastAtAdopt() {
		t.Fatal("the started pod's command would have run before the attach")
	}
	if err := svc.DestroySandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	if gw.isAttached(sb.ID) {
		t.Fatal("a destroyed pod is still attached")
	}
}

// A start whose attach fails starts nothing: the sandbox stays stopped (not
// an error), held, and a start once the gateway answers attaches it and
// lifts the hold.
func TestPodEgressStartAttachFailure(t *testing.T) {
	ctx := context.Background()
	svc, gw, pod := newPodGatewayService(t, true)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	adopted := pod.adoptedCount()
	gw.mu.Lock()
	gw.attachErr = errors.New("gateway down")
	gw.mu.Unlock()
	if _, err := svc.StartSandbox(ctx, sb.ID); !errors.Is(err, ErrEgressGatewayUnavailable) {
		t.Fatalf("StartSandbox = %v, want gateway unavailable", err)
	}
	if pod.adoptedCount() != adopted || gw.isAttached(sb.ID) {
		t.Fatal("a start whose attach failed adopted the pod")
	}
	if row := mustGet(t, svc, sb.ID); row.Status != models.SandboxStatusStopped {
		t.Fatalf("status = %s, want stopped", row.Status)
	}
	gw.mu.Lock()
	gw.attachErr = nil
	gw.mu.Unlock()
	if _, err := svc.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	spec, ok := gw.spec(sb.ID)
	if !ok || spec.IP.String() != pod.ip(sb.ID) || gw.blockOf(sb.ID)&egress.BlockHold != 0 {
		t.Fatalf("after the retry: %+v %v block %v", spec, ok, gw.blockOf(sb.ID))
	}
	if st := svc.EgressStatus(ctx, mustGet(t, svc, sb.ID)); st != EgressStatusActive {
		t.Fatalf("egress status = %q, want active", st)
	}
}

// A live policy change on a running pod changes what the gateway enforces,
// at once and idempotently.
func TestPodEgressLivePolicyUpdate(t *testing.T) {
	ctx := context.Background()
	svc, gw, pod := newPodGatewayService(t, true)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	ip := pod.ip(sb.ID)
	for i, step := range []struct {
		req   models.NetworkPolicyRequest
		allow []string
		shut  bool
	}{
		{models.NetworkPolicyRequest{NetworkAllowOut: []string{"github.com"}}, []string{"github.com"}, false},
		{models.NetworkPolicyRequest{NetworkAllowOut: []string{"github.com"}}, []string{"github.com"}, false},
		{models.NetworkPolicyRequest{NetworkBlockAll: true}, nil, true},
		{models.NetworkPolicyRequest{}, nil, false},
		{models.NetworkPolicyRequest{NetworkAllowOut: []string{"203.0.113.0/24"}}, []string{"203.0.113.0/24"}, false},
	} {
		if _, err := svc.UpdateNetworkPolicy(ctx, sb.ID, step.req); err != nil {
			t.Fatalf("step %d: UpdateNetworkPolicy: %v", i, err)
		}
		spec, ok := gw.spec(sb.ID)
		if !ok || spec.IP.String() != ip || !slices.Equal(spec.AllowOut, step.allow) || (spec.Blocked&egress.BlockAll != 0) != step.shut {
			t.Fatalf("step %d: attached %v %+v, want %v shut %v", i, ok, spec, step.allow, step.shut)
		}
		st, err := svc.store.GetEgressState(ctx, sb.ID)
		if err != nil || st.HoldReason != "" || st.Installed != nil {
			t.Fatalf("step %d: egress state %+v %v: want no hold and no unfinished transition", i, st, err)
		}
	}
	// What a pod cannot have is refused on a live update too.
	if _, err := svc.UpdateNetworkPolicy(ctx, sb.ID, models.NetworkPolicyRequest{NetworkAllowOut: []string{"api.example"},
		NetworkEgressRules: []models.EgressRule{{Host: "api.example", Inspect: true, Methods: []string{"GET"}}}}); !errors.Is(err, ErrPodEgressUnsupported) {
		t.Fatalf("an inspect rule on a pod = %v, want 501", err)
	}
	// A stopped pod's change is stored and applied by its start.
	if _, err := svc.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateNetworkPolicy(ctx, sb.ID, models.NetworkPolicyRequest{NetworkAllowOut: []string{"pypi.org"}}); err != nil {
		t.Fatal(err)
	}
	if gw.isAttached(sb.ID) {
		t.Fatal("a stopped pod was attached by a policy change")
	}
	if _, err := svc.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	if spec, ok := gw.spec(sb.ID); !ok || !slices.Equal(spec.AllowOut, []string{"pypi.org"}) {
		t.Fatalf("after start: %+v %v", spec, ok)
	}
}

// A full Sync hands the gateway every running pod, a shut one as shut.
func TestPodEgressSyncCarriesEveryPod(t *testing.T) {
	ctx := context.Background()
	svc, gw, _ := newPodGatewayService(t, true)
	open, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine"})
	if err != nil {
		t.Fatal(err)
	}
	shut, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkBlockAll: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.ResyncEgressGateway(ctx); err != nil {
		t.Fatal(err)
	}
	gw.mu.Lock()
	last := gw.synced[len(gw.synced)-1]
	gw.mu.Unlock()
	got := map[string]egress.BlockReason{}
	for _, s := range last {
		got[s.ID] = s.Blocked
	}
	if b, ok := got[open.ID]; !ok || b != 0 {
		t.Fatalf("synced %v: want %s open", got, open.ID)
	}
	if b, ok := got[shut.ID]; !ok || b&egress.BlockAll == 0 {
		t.Fatalf("synced %v: want %s shut", got, shut.ID)
	}
	if gw.bridges != nil {
		t.Fatalf("a pod-mode gateway got bridges: %v", gw.bridges)
	}
}

func TestPodEgressNetworkLimitsRefused(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newPodGatewayService(t, true)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetNetworkLimits(ctx, sb.ID, 0, 1<<20); !errors.Is(err, ErrPodEgressUnsupported) {
		t.Fatalf("SetNetworkLimits = %v, want 501", err)
	}
}

// What decides a sandbox's gateway path, and the record of what a pod has
// installed.
func TestGatewayRoutedAndPodRecords(t *testing.T) {
	svc, _, _ := newPodGatewayService(t, true)
	pod := func(m func(*models.Sandbox)) *models.Sandbox {
		sb := &models.Sandbox{ID: "sb-x", Engine: models.ContainerEngineKubepod}
		if m != nil {
			m(sb)
		}
		return sb
	}
	blockAll := pod(func(s *models.Sandbox) { s.NetworkBlockAll = true })
	badPolicy := pod(func(s *models.Sandbox) { s.NetworkAllowOut = []string{"not a host!"} })
	for name, tc := range map[string]struct {
		sb         *models.Sandbox
		routed     bool
		shut       bool
		hostRuled  bool
		withGWBits bool
	}{
		"pod, no policy":   {pod(nil), true, false, false, true},
		"pod, block-all":   {blockAll, true, true, false, true},
		"pod, bad policy":  {badPolicy, true, true, false, true},
		"container, CIDRs": {&models.Sandbox{ID: "sb-c", NetworkAllowOut: []string{"10.0.0.0/8"}}, false, false, true, false},
		"container, names": {&models.Sandbox{ID: "sb-c", NetworkAllowOut: []string{"pypi.org"}}, true, false, true, true},
	} {
		if got := svc.gatewayRouted(tc.sb); got != tc.routed {
			t.Errorf("%s: gatewayRouted = %v, want %v", name, got, tc.routed)
		}
		if isPodSandbox(tc.sb) && podShut(tc.sb) != tc.shut {
			t.Errorf("%s: podShut = %v, want %v", name, podShut(tc.sb), tc.shut)
		}
		if got := svc.hasHostRules(tc.sb); got != tc.hostRuled {
			t.Errorf("%s: hasHostRules = %v", name, got)
		}
		if got := svc.installedOf(tc.sb); got.Gateway != tc.withGWBits || isPodSandbox(tc.sb) && len(got.CIDR) != 0 {
			t.Errorf("%s: installedOf = %+v", name, got)
		}
	}
	off, _, _ := newPodGatewayService(t, true)
	off.cfg.Kubepod.EgressService = ""
	if off.gatewayRouted(pod(nil)) || off.installedOf(pod(func(s *models.Sandbox) { s.NetworkAllowOut = []string{"10.0.0.0/8"} })).Gateway {
		t.Error("without the pod gateway a pod is not the gateway's")
	}
	if cr, ok := svc.egressRuntimeFor(pod(nil)); cr != nil || !ok {
		t.Error("a pod's egress has no host-rule runtime")
	}
	if err := podEgressUnsupported(&models.CreateSandboxRequest{}); err != nil {
		t.Errorf("nothing asked: %v", err)
	}
	if r := podDriverRequest(models.CreateSandboxRequest{Image: "a", NetworkBlockAll: true, NetworkAllowOut: []string{"x"}, NetworkDenyOut: []string{"y"},
		NetworkEgressMode: "learn", EgressProfiles: []string{"p"}, NetworkEgressRules: []models.EgressRule{{Host: "x"}}}); r.Image != "a" || r.NetworkBlockAll ||
		r.NetworkAllowOut != nil || r.NetworkDenyOut != nil || r.NetworkEgressMode != "" || r.EgressProfiles != nil || r.NetworkEgressRules != nil {
		t.Errorf("podDriverRequest kept policy: %+v", r)
	}
	badPolicy.ContainerIP = "10.244.9.6"
	if spec, ok := svc.egressSpecFor(badPolicy, true); !ok || spec.Blocked != egress.BlockAll|egress.BlockHold || spec.AllowOut != nil {
		t.Errorf("a pod whose policy does not compile is held shut: %+v %v", spec, ok)
	}
}

// The start gate: nothing reported, nothing done; then the attach, once;
// its failure is the driver's; its release detaches.
func TestPodStartGate(t *testing.T) {
	ctx := context.Background()
	svc, gw, _ := newPodGatewayService(t, true)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	g := &podStartGate{s: svc, ctx: ctx, sb: *mustGet(t, svc, sb.ID)}
	if err := g.AddressReady(ctx); err != nil || g.ran {
		t.Fatalf("the gate ran with no address: %v", err)
	}
	g.AddressKnown("10.244.9.9")
	if err := g.AddressReady(ctx); err != nil {
		t.Fatal(err)
	}
	if spec, ok := gw.spec(sb.ID); !ok || spec.IP.String() != "10.244.9.9" || !g.ran {
		t.Fatalf("gate attach: %+v %v", spec, ok)
	}
	if err := g.AddressReady(ctx); err != nil { // once only
		t.Fatal(err)
	}
	g.ReleasingAddress("10.244.9.9")
	if gw.isAttached(sb.ID) {
		t.Fatal("the gate's release did not detach")
	}
	gw.mu.Lock()
	gw.attachErr = errors.New("gateway down")
	gw.mu.Unlock()
	g2 := &podStartGate{s: svc, ctx: ctx, sb: *mustGet(t, svc, sb.ID)}
	g2.AddressKnown("10.244.9.10")
	if err := g2.AddressReady(ctx); !errors.Is(err, ErrEgressGatewayUnavailable) {
		t.Fatalf("a failed attach = %v, want gateway unavailable", err)
	}
}

// A pod with no row yet and no policy is attached as it is.
func TestPodEgressOnStartWithoutTheStore(t *testing.T) {
	ctx := context.Background()
	svc, gw, _ := newPodGatewayService(t, true)
	sb := &models.Sandbox{ID: "sb-gone", Engine: models.ContainerEngineKubepod, ContainerIP: "10.244.9.8", Status: models.SandboxStatusStarted}
	if err := svc.enforcePodEgressOnStart(ctx, sb); err != nil || !gw.isAttached("sb-gone") {
		t.Fatalf("a pod with no row: %v, attached %v", err, gw.isAttached("sb-gone"))
	}
}

// applyPodPolicy's failures are reported for the caller to hold on.
func TestApplyPodPolicyFailures(t *testing.T) {
	ctx := context.Background()
	svc, gw, _ := newPodGatewayService(t, true)
	svc.egressReady.Store(true)
	pod := &models.Sandbox{ID: "sb-apply", Engine: models.ContainerEngineKubepod, ContainerIP: "10.244.9.7", Status: models.SandboxStatusStarted}
	if err := svc.applyPodPolicy(ctx, &models.Sandbox{ID: "sb-noip", Engine: models.ContainerEngineKubepod}); err != nil {
		t.Fatalf("no address: %v", err)
	}
	gw.mu.Lock()
	gw.attachErr = errors.New("gateway down")
	gw.mu.Unlock()
	if err := svc.applyPodPolicy(ctx, pod); !errors.Is(err, errEgressAttach) {
		t.Fatalf("a failed attach = %v, want errEgressAttach", err)
	}
	gw.mu.Lock()
	gw.attachErr = nil
	gw.mu.Unlock()
	svc.SetEgressGateway(&blockFailingGateway{gw}, nil)
	if err := svc.applyPodPolicy(ctx, pod); err == nil || !strings.Contains(err.Error(), "open the pod") {
		t.Fatalf("a failed lift of block-all = %v", err)
	}
	if !slices.Contains(svc.egressBlocksPending.list(), "sb-apply") {
		t.Fatal("the failed lift is not left pending for the retry")
	}
}

// blockFailingGateway refuses every block write.
type blockFailingGateway struct{ *fakeGateway }

func (g *blockFailingGateway) SetBlocked(context.Context, string, egress.BlockReason, bool) error {
	return errors.New("gateway block write failed")
}

// A start whose driver reports no address is enforced after the start.
func TestPodEgressStartWithoutAGate(t *testing.T) {
	ctx := context.Background()
	svc, gw, pod := newPodGatewayService(t, true)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	pod.set(func(d *gatewayPodDriver) { d.silent = true })
	if _, err := svc.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	if spec, ok := gw.spec(sb.ID); !ok || spec.IP.String() != pod.ip(sb.ID) {
		t.Fatalf("after a start with no gate: %+v %v", spec, ok)
	}
	// And when that late attach fails, the pod is stopped again.
	if _, err := svc.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	gw.mu.Lock()
	gw.attachErr = errors.New("gateway down")
	gw.mu.Unlock()
	if _, err := svc.StartSandbox(ctx, sb.ID); !errors.Is(err, ErrEgressGatewayUnavailable) {
		t.Fatalf("a late attach that fails = %v", err)
	}
	if pod.ip(sb.ID) != "" {
		t.Fatal("the pod was left running unattached")
	}
	// Not marked failed: a retry once the gateway answers starts it.
	if row := mustGet(t, svc, sb.ID); row.Status != models.SandboxStatusStopped || row.LastError != "" {
		t.Fatalf("row after a late attach that failed: status %s, last_error %q; want it as the stop left it", row.Status, row.LastError)
	}
}

// A lost gateway table holds every running pod, re-syncs, and re-attaches
// them: pods have no host-rule runtime, and are recovered all the same.
func TestPodEgressLayoutLossRecovers(t *testing.T) {
	ctx := context.Background()
	svc, gw, pod := newPodGatewayService(t, true)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	svc.onEgressLayoutLost(ctx)
	spec, ok := gw.spec(sb.ID)
	if !ok || spec.IP.String() != pod.ip(sb.ID) || gw.blockOf(sb.ID)&egress.BlockHold != 0 {
		t.Fatalf("after recovery: %+v %v block %v", spec, ok, gw.blockOf(sb.ID))
	}
}

// The early attach as a gate: no address reported, nothing to wait for; a
// caller that gives up gets an error; a pod the runtime made at another
// address than it reported fails the create (and needs no DROP: the
// gateway refuses the address it does not know).
func TestEarlyAttachGateEdges(t *testing.T) {
	svc, _, _ := newPodGatewayService(t, true)
	e := svc.newEarlyEgressAttach(context.Background(), nil, models.Sandbox{ID: "sb-edge", Engine: models.ContainerEngineKubepod})
	if err := e.AddressReady(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.done = make(chan struct{})
	e.ip = "10.244.9.1"
	e.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := e.AddressReady(ctx); !errors.Is(err, ErrEgressGatewayUnavailable) {
		t.Fatalf("a caller that gave up = %v", err)
	}
	close(e.done)
	if err := e.AddressReady(context.Background()); err == nil {
		t.Fatal("an attach that did not attach must fail the gate")
	}
	if _, err := e.finish(&models.Sandbox{ID: "sb-edge", ContainerIP: "10.244.9.2"}); !errors.Is(err, errEgressAddressMismatch) {
		t.Fatalf("finish at another address = %v", err)
	}
}

// A pod PUT needs the gateway; and without pod egress nothing enforces a
// pod's policy, so only a change that clears it gets through.
func TestPodPolicyUpdateWithoutAGateway(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newPodGatewayService(t, true)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine"})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetEgressGateway(nil, nil)
	if _, err := svc.UpdateNetworkPolicy(ctx, sb.ID, models.NetworkPolicyRequest{NetworkAllowOut: []string{"pypi.org"}}); !errors.Is(err, models.ErrRuntimeNotImplemented) {
		t.Fatalf("a pod PUT with no gateway client = %v, want 501", err)
	}
	svc.cfg.Kubepod.EgressService = ""
	if _, err := svc.UpdateNetworkPolicy(ctx, sb.ID, models.NetworkPolicyRequest{}); err != nil {
		t.Fatalf("clearing a pod's policy with no gateway: %v", err)
	}
}

// A pod's pending gateway blocks are re-applied with its block-all block.
func TestPodBlocksReapplied(t *testing.T) {
	ctx := context.Background()
	svc, rg, pod := newPodRealGatewayService(t)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkBlockAll: true})
	if err != nil {
		t.Fatal(err)
	}
	unlock := svc.egressHoldLocks.lock(sb.ID)
	err = svc.reapplyBlocksLocked(ctx, sb.ID)
	unlock()
	if err != nil {
		t.Fatal(err)
	}
	if src, ok := rg.gw.Source(netip.MustParseAddr(pod.ip(sb.ID))); !ok || src.Blocked&egress.BlockAll == 0 {
		t.Fatalf("a block-all pod after a block re-apply: %v %v", ok, src.Blocked)
	}
}
