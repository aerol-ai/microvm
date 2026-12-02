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
// each pod a new address, reports it and waits on the attach before the
// adopt (runtime.NotifyAddressReady), and lets the address go before a pod
// is deleted. It records whether the gateway held the pod's address when
// its command would have started.
type gatewayPodDriver struct {
	gw       *fakeGateway
	enforced bool

	mu        sync.Mutex
	next      int
	ips       map[string]string // ref -> current pod address
	reqs      []models.CreateSandboxRequest
	atAdopt   []bool // the gateway held the sandbox at the adopt
	released  []string
	adoptErr  error
	destroyed []string
	// silent reports no address, as a driver with no gate would.
	silent bool
}

var (
	_ runtime.Runtime            = (*gatewayPodDriver)(nil)
	_ runtime.EnvIdentityStarter = (*gatewayPodDriver)(nil)
	_ runtime.NetRulesReporter   = (*gatewayPodDriver)(nil)
)

func newGatewayPodDriver(gw *fakeGateway, enforced bool) *gatewayPodDriver {
	return &gatewayPodDriver{gw: gw, enforced: enforced, ips: map[string]string{}}
}

func (d *gatewayPodDriver) newPod(ctx context.Context, ref string) (*models.SandboxRuntimeState, error) {
	d.mu.Lock()
	d.next++
	ip := fmt.Sprintf("10.244.0.%d", d.next)
	d.ips[ref] = ip
	silent := d.silent
	d.mu.Unlock()
	if !silent {
		runtime.NotifyAddressReady(ctx, ip)
	}
	attached := d.gw.isAttached(ref)
	d.mu.Lock()
	d.atAdopt = append(d.atAdopt, attached)
	err := d.adoptErr
	d.mu.Unlock()
	if err != nil {
		runtime.NotifyReleasingAddress(ctx, ip)
		return nil, err
	}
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

func (d *gatewayPodDriver) release(ctx context.Context, ref string) {
	d.mu.Lock()
	ip := d.ips[ref]
	delete(d.ips, ref)
	if ip != "" {
		d.released = append(d.released, ip)
	}
	d.mu.Unlock()
	runtime.NotifyReleasingAddress(ctx, ip)
}

func (d *gatewayPodDriver) Stop(ctx context.Context, ref string) error {
	d.release(ctx, ref)
	return nil
}

func (d *gatewayPodDriver) Destroy(ctx context.Context, sb *models.Sandbox) error {
	if sb == nil {
		return nil
	}
	d.mu.Lock()
	d.destroyed = append(d.destroyed, sb.ID)
	d.mu.Unlock()
	d.release(ctx, sb.ID)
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

func (d *gatewayPodDriver) ip(ref string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ips[ref]
}

// newPodGatewayService is a pod-mode service whose sandboxes go out through
// the egress gateway (SB_KUBEPOD_EGRESS_SERVICE), and whose NetworkPolicy is
// in force or not.
func newPodGatewayService(t *testing.T, enforced bool) (*Service, *fakeGateway, *gatewayPodDriver) {
	t.Helper()
	svc, _, _ := newServiceRuntimeHarnessAtPath(t, filepath.Join(t.TempDir(), "state.db"), &recordingRuntime{})
	svc.admitter = nil
	svc.cfg.ContainerEngine = models.ContainerEngineKubepod
	svc.cfg.Kubepod.EgressService = "10.96.0.40"
	svc.cfg.Kubepod.EgressEnforced = enforced
	svc.cfg.EgressFQDNEnabled = true
	gw := newFakeGateway()
	gw.events = make(chan egress.Event)
	svc.SetEgressGateway(gw, nil)
	pod := newGatewayPodDriver(gw, enforced)
	svc.SetKubepodRuntime(pod)
	return svc, gw, pod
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

// Every pod but a block-all one is attached at its pod address with its
// policy, before toolboxd starts its command; the pod itself gets none of
// the policy.
func TestPodEgressCreateAttachesBeforeTheAdopt(t *testing.T) {
	ctx := context.Background()
	svc, gw, pod := newPodGatewayService(t, true)
	for _, tc := range []struct {
		name  string
		req   models.CreateSandboxRequest
		allow []string
	}{
		{"no policy", models.CreateSandboxRequest{Image: "alpine"}, nil},
		{"hostnames", models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org", "git.example:22"}}, []string{"pypi.org", "git.example:22"}},
		{"addresses only", models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"203.0.113.0/24"}, NetworkDenyOut: []string{"0.0.0.0/0"}}, []string{"203.0.113.0/24"}},
		{"learn mode", models.CreateSandboxRequest{Image: "alpine", NetworkEgressMode: models.NetworkEgressModeLearn}, nil},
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
			if spec.Learn != (tc.req.NetworkEgressMode == models.NetworkEgressModeLearn) {
				t.Fatalf("learn = %v", spec.Learn)
			}
			if !pod.lastAtAdopt() {
				t.Fatal("the pod's command would have started before its address was attached")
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

func mustGet(t *testing.T, svc *Service, id string) *models.Sandbox {
	t.Helper()
	sb, err := svc.store.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return sb
}

// A block-all pod is never attached: the gateway refuses an address it does
// not know, which is block-all.
func TestPodEgressBlockAllIsNeverAttached(t *testing.T) {
	svc, gw, pod := newPodGatewayService(t, true)
	sb, err := svc.CreateSandbox(context.Background(), models.CreateSandboxRequest{Image: "alpine", NetworkBlockAll: true})
	if err != nil {
		t.Fatal(err)
	}
	if gw.isAttached(sb.ID) {
		t.Fatal("a block-all pod was attached")
	}
	if r := pod.lastReq(); r.NetworkBlockAll {
		t.Fatal("the driver got block-all: a pod has no firewall to hold it")
	}
	if svc.gatewayRouted(mustGet(t, svc, sb.ID)) {
		t.Fatal("a block-all pod is not the gateway's")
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
	if _, err := svc.CreateSandbox(context.Background(), models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}}); !errors.Is(err, ErrNetworkPolicyUnenforced) {
		t.Fatalf("CreateSandbox = %v, want network_policy_unenforced", err)
	}
	sb, err := svc.CreateSandbox(context.Background(), models.CreateSandboxRequest{Image: "alpine"})
	if err != nil || !gw.isAttached(sb.ID) {
		t.Fatalf("a create with no policy: %v, attached %v", err, gw.isAttached(sb.ID))
	}
}

// A create whose attach fails is rolled back: no row, no pod, nothing left
// at the gateway.
func TestPodEgressAttachFailureRollsBack(t *testing.T) {
	svc, gw, pod := newPodGatewayService(t, true)
	gw.attachErr = errors.New("gateway down")
	_, err := svc.CreateSandbox(context.Background(), models.CreateSandboxRequest{Image: "alpine"})
	if !errors.Is(err, ErrEgressGatewayUnavailable) {
		t.Fatalf("CreateSandbox = %v, want gateway unavailable", err)
	}
	if len(pod.destroyed) != 1 {
		t.Fatalf("destroys = %v, want the pod removed", pod.destroyed)
	}
	if rows, _ := svc.store.List(context.Background()); len(rows) != 0 {
		t.Fatalf("rows left: %d", len(rows))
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

// A start whose attach fails still starts, shut and held; the hold's retry
// attaches it and lifts the hold.
func TestPodEgressStartAttachFailureHolds(t *testing.T) {
	ctx := context.Background()
	svc, gw, pod := newPodGatewayService(t, true)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	gw.mu.Lock()
	gw.attachErr = errors.New("gateway down")
	gw.mu.Unlock()
	if _, err := svc.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("a start whose attach fails must still start, held: %v", err)
	}
	if gw.isAttached(sb.ID) || gw.blockOf(sb.ID)&egress.BlockHold == 0 {
		t.Fatalf("attached %v, block %v: want shut and held", gw.isAttached(sb.ID), gw.blockOf(sb.ID))
	}
	if st := svc.EgressStatus(ctx, mustGet(t, svc, sb.ID)); st != EgressStatusUnavailable {
		t.Fatalf("egress status = %q, want unavailable", st)
	}
	gw.mu.Lock()
	gw.attachErr = nil
	gw.mu.Unlock()
	svc.egressReady.Store(true)
	svc.retryEgressHolds(ctx)
	spec, ok := gw.spec(sb.ID)
	if !ok || spec.IP.String() != pod.ip(sb.ID) || gw.blockOf(sb.ID)&egress.BlockHold != 0 {
		t.Fatalf("after the retry: %+v %v block %v", spec, ok, gw.blockOf(sb.ID))
	}
	if st := svc.EgressStatus(ctx, mustGet(t, svc, sb.ID)); st != EgressStatusActive {
		t.Fatalf("egress status = %q, want active", st)
	}
}

// A live policy change on a running pod changes what the gateway holds, at
// once and idempotently; block-all detaches, and leaving it attaches again.
func TestPodEgressLivePolicyUpdate(t *testing.T) {
	ctx := context.Background()
	svc, gw, pod := newPodGatewayService(t, true)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	ip := pod.ip(sb.ID)
	for i, step := range []struct {
		req      models.NetworkPolicyRequest
		attached bool
		allow    []string
	}{
		{models.NetworkPolicyRequest{NetworkAllowOut: []string{"github.com"}}, true, []string{"github.com"}},
		{models.NetworkPolicyRequest{NetworkAllowOut: []string{"github.com"}}, true, []string{"github.com"}},
		{models.NetworkPolicyRequest{NetworkBlockAll: true}, false, nil},
		{models.NetworkPolicyRequest{NetworkBlockAll: true}, false, nil},
		{models.NetworkPolicyRequest{}, true, nil},
		{models.NetworkPolicyRequest{NetworkAllowOut: []string{"203.0.113.0/24"}}, true, []string{"203.0.113.0/24"}},
	} {
		if _, err := svc.UpdateNetworkPolicy(ctx, sb.ID, step.req); err != nil {
			t.Fatalf("step %d: UpdateNetworkPolicy: %v", i, err)
		}
		spec, ok := gw.spec(sb.ID)
		if ok != step.attached || ok && (spec.IP.String() != ip || !slices.Equal(spec.AllowOut, step.allow)) {
			t.Fatalf("step %d: attached %v %+v, want %v %v", i, ok, spec, step.attached, step.allow)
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

// A full Sync hands the gateway every running pod but the block-all ones.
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
	var ids []string
	for _, s := range last {
		ids = append(ids, s.ID)
	}
	if !slices.Contains(ids, open.ID) || slices.Contains(ids, shut.ID) {
		t.Fatalf("synced %v: want %s and not %s", ids, open.ID, shut.ID)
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
	for name, tc := range map[string]struct {
		sb   *models.Sandbox
		want bool
	}{
		"pod, no policy":   {pod(nil), true},
		"pod, block-all":   {pod(func(s *models.Sandbox) { s.NetworkBlockAll = true }), false},
		"pod, bad policy":  {pod(func(s *models.Sandbox) { s.NetworkAllowOut = []string{"not a host!"} }), false},
		"container, CIDRs": {&models.Sandbox{ID: "sb-c", NetworkAllowOut: []string{"10.0.0.0/8"}}, false},
		"container, names": {&models.Sandbox{ID: "sb-c", NetworkAllowOut: []string{"pypi.org"}}, true},
	} {
		if got := svc.gatewayRouted(tc.sb); got != tc.want {
			t.Errorf("%s: gatewayRouted = %v, want %v", name, got, tc.want)
		}
	}
	off, _, _ := newPodGatewayService(t, true)
	off.cfg.Kubepod.EgressService = ""
	if off.gatewayRouted(pod(nil)) {
		t.Error("without the pod gateway a pod is not the gateway's")
	}
	if svc.hasHostRules(pod(nil)) {
		t.Error("a pod has no host rules")
	}
	if got := installedOf(pod(func(s *models.Sandbox) { s.NetworkAllowOut = []string{"10.0.0.0/8"} })); !got.Gateway || len(got.CIDR) != 0 {
		t.Errorf("installedOf(pod with CIDRs) = %+v, want the gateway only", got)
	}
	if got := installedOf(pod(func(s *models.Sandbox) { s.NetworkBlockAll = true })); got.Gateway || len(got.CIDR) != 0 {
		t.Errorf("installedOf(block-all pod) = %+v, want nothing", got)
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
}

// A pod start whose driver reports no address (none here) still enforces
// the stored policy after the start; the gate's release detaches.
func TestPodStartGate(t *testing.T) {
	ctx := context.Background()
	svc, gw, _ := newPodGatewayService(t, true)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	g := &podStartGate{s: svc, ctx: ctx, sb: *mustGet(t, svc, sb.ID)}
	g.AddressReady(ctx) // nothing reported: nothing done
	if g.ran {
		t.Fatal("the gate ran with no address")
	}
	g.AddressKnown("10.244.9.9")
	g.AddressReady(ctx)
	if spec, ok := gw.spec(sb.ID); !ok || spec.IP.String() != "10.244.9.9" || !g.ran {
		t.Fatalf("gate attach: %+v %v", spec, ok)
	}
	g.AddressReady(ctx) // once only
	g.ReleasingAddress("10.244.9.9")
	if gw.isAttached(sb.ID) {
		t.Fatal("the gate's release did not detach")
	}
}

// The store cannot say what to enforce: the start goes on shut.
func TestPodEgressOnStartWithoutTheStore(t *testing.T) {
	ctx := context.Background()
	svc, gw, _ := newPodGatewayService(t, true)
	sb := &models.Sandbox{ID: "sb-gone", Engine: models.ContainerEngineKubepod, ContainerIP: "10.244.9.8", Status: models.SandboxStatusStarted}
	svc.enforcePodEgressOnStart(ctx, sb) // no row: the stored policy is the one given
	if !gw.isAttached("sb-gone") {
		t.Fatal("a pod with no row and no policy is attached as it is")
	}
}

// applyPodPolicy's failures are reported for the caller to hold on: a
// failed attach as errEgressAttach, a failed detach of a block-all pod;
// a pod with no address yet has nothing to apply.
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
	svc.SetEgressGateway(&detachFailingGateway{gw}, nil)
	shut := *pod
	shut.NetworkBlockAll = true
	if err := svc.applyPodPolicy(ctx, &shut); err == nil || !strings.Contains(err.Error(), "leave the egress gateway") {
		t.Fatalf("a failed detach = %v", err)
	}
}

// A failover replay never refuses its stored spec: a pod whose attach fails
// comes up held, shut by the gateway, and the hold's retry attaches it.
func TestPodEgressReplayAttachFailureHolds(t *testing.T) {
	svc, gw, _ := newPodGatewayService(t, true)
	gw.mu.Lock()
	gw.attachErr = errors.New("gateway down")
	gw.mu.Unlock()
	replay := context.WithValue(context.Background(), storedSpecReplayKey{}, true)
	sb, err := svc.CreateSandbox(replay, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatalf("a replay must not be refused: %v", err)
	}
	if gw.isAttached(sb.ID) || gw.blockOf(sb.ID)&egress.BlockHold == 0 {
		t.Fatalf("attached %v, block %v: want held", gw.isAttached(sb.ID), gw.blockOf(sb.ID))
	}
	if st, _ := svc.store.GetEgressState(context.Background(), sb.ID); st.HoldReason != egressHoldUnavailable {
		t.Fatalf("hold = %q", st.HoldReason)
	}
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
	pod.mu.Lock()
	pod.silent = true
	pod.mu.Unlock()
	if _, err := svc.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	if spec, ok := gw.spec(sb.ID); !ok || spec.IP.String() != pod.ip(sb.ID) {
		t.Fatalf("after a start with no gate: %+v %v", spec, ok)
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
// caller that gives up stops waiting; a pod the runtime made at another
// address than it reported fails the create (and needs no DROP: the
// gateway refuses the address it does not know).
func TestEarlyAttachGateEdges(t *testing.T) {
	svc, _, _ := newPodGatewayService(t, true)
	e := svc.newEarlyEgressAttach(context.Background(), nil, models.Sandbox{ID: "sb-edge", Engine: models.ContainerEngineKubepod})
	e.AddressReady(context.Background())
	e.mu.Lock()
	e.done = make(chan struct{})
	e.ip = "10.244.9.1"
	e.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.AddressReady(ctx)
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
