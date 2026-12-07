package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/models"
)

// parkRules is the guest firewall for the parked-claim egress tests: it
// records every call (fakeNetRules), fails the first failApply policy
// installs, fails every policy clear with clearErr, and calls seen first on
// each install and clear, so a test reads what the claim had done by then.
type parkRules struct {
	fakeNetRules
	failApply int
	clearErr  error
	seen      func(op, ip string)
}

func (r *parkRules) ApplyEgressPolicy(ip string, allow, deny []string) error {
	if r.seen != nil {
		r.seen("policy", ip)
	}
	_ = r.fakeNetRules.ApplyEgressPolicy(ip, allow, deny)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failApply > 0 {
		r.failApply--
		return errors.New("iptables: resource busy (fake)")
	}
	return nil
}

func (r *parkRules) ClearEgressPolicy(ip string, allow, deny []string) error {
	if r.seen != nil {
		r.seen("clear-policy", ip)
	}
	_ = r.fakeNetRules.ClearEgressPolicy(ip, allow, deny)
	return r.clearErr
}

// callsWith lists the recorded calls that start with prefix.
func (r *parkRules) callsWith(prefix string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, c := range r.calls {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

// policyCall is the call fakeNetRules records for op on ip with the lists.
func policyCall(op, ip string, allow, deny []string) string {
	return op + " " + ip + " " + strings.Join(allow, ",") + " " + strings.Join(deny, ",")
}

// What a Kubernetes worker's SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT writes into
// a create with no egress policy (service.applyPrivateDefault): the private
// ranges plus a cluster range (SB_EGRESS_PRIVATE_DEFAULT_CIDRS), and the
// cluster DNS Service's address, which sits in a denied range, opened.
var (
	k8sPrivateDeny   = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"}
	k8sResolverAllow = []string{"172.20.0.10/32"}
)

// A create with an address egress policy takes a parked VM, and the claim
// puts the policy on the VM's guest IP after the slot is the sandbox's and
// before the VM gets anything of the sandbox's (the env, the identity), so
// no program of the sandbox's runs without it. Block-all and hostname
// policies boot cold, as the KVM warm pool's do, and leave the parked VM
// alone. Destroy clears what the claim installed.
func TestNitroParkedClaimInstallsEgress(t *testing.T) {
	for _, tc := range []struct {
		name        string
		allow, deny []string
		blockAll    bool
		// cold is the skip reason of a create the claim must not serve.
		cold string
	}{
		{name: "the private-range default of a Kubernetes worker", allow: k8sResolverAllow, deny: k8sPrivateDeny},
		{name: "the private-range default with no resolver to open", deny: k8sPrivateDeny},
		{name: "a create's own allow list", allow: []string{"1.1.1.0/24"}, deny: []string{"0.0.0.0/0"}},
		{name: "a create's own deny list", deny: []string{"203.0.113.0/24"}},
		{name: "no egress policy"},
		{name: "block all", blockAll: true, cold: "egress_block_all"},
		{name: "a hostname in the allow list", allow: []string{"pypi.org"}, cold: "egress_not_cidr"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newParkFixture(t, 4)
			rules := &parkRules{}
			pf.d.SetNetRules(rules)
			p := pf.park(t, entry(1))
			vmID := p.readyIDs()[0]
			sock := pf.socketOf(vmID)
			const id = "sb-egress"
			// What the claim had done when the policy went on.
			var opsAtInstall []string
			var slotAtInstall *TapSlot
			rules.seen = func(op, _ string) {
				if op == "policy" && opsAtInstall == nil {
					opsAtInstall = pf.dial.opsOf(sock)
					slotAtInstall, _ = pf.tap.Get(context.Background(), id)
				}
			}
			req := parkedShape(map[string]string{"K": "v"})
			req.NetworkAllowOut, req.NetworkDenyOut, req.NetworkBlockAll = tc.allow, tc.deny, tc.blockAll
			hits, skips := counter(metricNitroParkHits), parkSkips(tc.cold)
			ctx, timing := createtiming.With(context.Background())

			state, err := pf.create(t, ctx, id, req)
			if err != nil {
				t.Fatalf("Create: %v", err)
			}

			if tc.cold != "" {
				if got := parkSkips(tc.cold) - skips; got != 1 || state.ContainerID == pf.vm(vmID).apiSocket {
					t.Fatalf("skips[%s] +%d, state %+v: the create took the parked VM", tc.cold, got, state)
				}
				if ready := p.readyIDs(); !slices.Equal(ready, []string{vmID}) {
					t.Fatalf("the pool changed: %v", ready)
				}
				if ops := pf.dial.opsOf(sock); !slices.Equal(ops, []string{"ping"}) {
					t.Fatalf("the parked VM got %v from a create it does not serve", ops)
				}
				return
			}
			if got := counter(metricNitroParkHits) - hits; got != 1 || state.ContainerID != pf.vm(vmID).apiSocket {
				t.Fatalf("hits +%d, state %+v: the create did not take the parked VM", got, state)
			}
			if len(tc.allow)+len(tc.deny) == 0 {
				if calls := rules.callsWith(""); len(calls) != 0 || hasStage(timing, "fc_egress", "") {
					t.Fatalf("a create with no policy changed the firewall: %v", calls)
				}
				return
			}
			want := policyCall("policy", state.ContainerIP, tc.allow, tc.deny)
			if got := rules.callsWith("policy "); !slices.Equal(got, []string{want}) {
				t.Fatalf("policy installs %v, want [%s]", got, want)
			}
			if !slices.Equal(opsAtInstall, []string{"ping", "ping"}) {
				t.Fatalf("the guest had %v when its rules went on; want only the boot's and the claim's pings (no env, no identity)", opsAtInstall)
			}
			if slotAtInstall == nil || slotAtInstall.GuestIP != state.ContainerIP {
				t.Fatalf("the rules went on before the slot was the sandbox's: %+v", slotAtInstall)
			}
			if ops := pf.dial.opsOf(sock); !slices.Equal(ops, []string{"ping", "ping", "post_resume", "set_env", "adopt"}) {
				t.Fatalf("claim ops %v", ops)
			}
			if !hasStage(timing, "fc_egress", "") {
				t.Fatalf("no fc_egress stage: %+v", timing.Stages())
			}
			// The stored row's lists are the request's: Destroy clears what
			// the claim installed.
			if err := pf.d.Destroy(ctx, &models.Sandbox{ID: id, Runtime: models.RuntimeFirecrackerNitro,
				NetworkAllowOut: tc.allow, NetworkDenyOut: tc.deny}); err != nil {
				t.Fatalf("Destroy: %v", err)
			}
			if got := rules.callsWith("clear-policy "); !slices.Equal(got, []string{policyCall("clear-policy", state.ContainerIP, tc.allow, tc.deny)}) {
				t.Fatalf("Destroy cleared %v", got)
			}
		})
	}
}

// A claim whose egress install fails never serves its VM: the VM is ended
// before it got the env or the identity, the rules that may have gone on
// its guest IP are cleared with the VM down and before the slot goes back,
// and the create boots cold, with its own install. When that fails too,
// nothing is left. A clear that fails is logged and the slot still goes
// back, as on the cold path.
func TestNitroParkedClaimEgressInstallFails(t *testing.T) {
	for _, tc := range []struct {
		name string
		// failApply: 1, the claim's install fails; 2, the cold boot's too.
		failApply int
		clearErr  error
	}{
		{name: "the claim's install fails, so the create boots cold", failApply: 1},
		{name: "the cold boot's install fails too", failApply: 2},
		{name: "the clear fails too", failApply: 1, clearErr: errors.New("iptables: gone (fake)")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newParkFixture(t, 4)
			var logs bytes.Buffer
			pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
			rules := &parkRules{failApply: tc.failApply, clearErr: tc.clearErr}
			pf.d.SetNetRules(rules)
			p := pf.park(t, entry(1))
			vmID := p.readyIDs()[0]
			vm := pf.vm(vmID)
			sock := pf.socketOf(vmID)
			parkedIP := vm.parkedSlotIP(pf)
			const id = "sb-egress-fail"
			// What the failed claim's unwind had done when it cleared the
			// parked VM's rules.
			var cleared, downAtClear bool
			var removesAtClear int
			var slotAtClear *TapSlot
			pf.host.mu.Lock()
			removesBefore := pf.host.removeCalls
			pf.host.mu.Unlock()
			rules.seen = func(op, ip string) {
				if op != "clear-policy" || ip != parkedIP || cleared {
					return
				}
				cleared, downAtClear = true, vm.shutdown
				pf.host.mu.Lock()
				removesAtClear = pf.host.removeCalls
				pf.host.mu.Unlock()
				slotAtClear, _ = pf.tap.Get(context.Background(), id)
			}
			req := parkedShape(map[string]string{"SECRET": "s3"})
			req.NetworkAllowOut, req.NetworkDenyOut = k8sResolverAllow, k8sPrivateDeny
			hits, fails := counter(metricNitroParkHits), counter(metricNitroParkClaimFails)

			state, err := pf.create(t, context.Background(), id, req)

			if got := counter(metricNitroParkClaimFails) - fails; got != 1 || counter(metricNitroParkHits) != hits {
				t.Fatalf("claim fails +%d, hits +%d; want one failed claim and no hit", got, counter(metricNitroParkHits)-hits)
			}
			if ops := pf.dial.opsOf(sock); !slices.Equal(ops, []string{"ping", "ping"}) {
				t.Fatalf("the parked VM got %v after its install failed; it must get no env and no identity", ops)
			}
			if !vm.shutdown || !vm.cleaned {
				t.Fatalf("the parked VM was kept (shutdown %v, cleaned %v)", vm.shutdown, vm.cleaned)
			}
			if !cleared {
				t.Fatalf("the parked VM's rules were not cleared: %v", rules.callsWith(""))
			}
			if !downAtClear || removesAtClear <= removesBefore || slotAtClear == nil || slotAtClear.GuestIP != parkedIP {
				t.Fatalf("the clear ran out of order: VM down %v, TAP removes %d -> %d, slot held %+v; want after the VM and its TAP, before the slot",
					downAtClear, removesBefore, removesAtClear, slotAtClear)
			}
			if len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 0 || len(p.readyIDs()) != 0 {
				t.Fatal("the failed VM's slot or the VM itself went back to the pool")
			}
			if _, ok := pf.d.budget.holding(vmID); ok {
				t.Fatal("the failed VM's share was kept")
			}
			if tc.clearErr != nil && !strings.Contains(logs.String(), "egress rules not cleared") {
				t.Fatalf("a failed clear was not logged: %s", logs.String())
			}
			if tc.failApply == 2 {
				if err == nil || !strings.Contains(err.Error(), "egress policy") {
					t.Fatalf("err = %v, want the cold boot's egress failure", err)
				}
				pf.d.budget.mu.Lock()
				held := len(pf.d.budget.held)
				pf.d.budget.mu.Unlock()
				if s, _ := pf.tap.Get(context.Background(), id); s != nil || held != 0 {
					t.Fatalf("a failed claim and a failed cold boot left a slot (%v) or %d shares", s, held)
				}
				return
			}
			if err != nil {
				t.Fatalf("the create did not boot cold: %v", err)
			}
			if state.ContainerID == vm.apiSocket || state.ContainerIP == parkedIP {
				t.Fatalf("the create was served by the VM whose rules failed: %+v", state)
			}
			want := []string{policyCall("policy", parkedIP, k8sResolverAllow, k8sPrivateDeny), policyCall("policy", state.ContainerIP, k8sResolverAllow, k8sPrivateDeny)}
			if got := rules.callsWith("policy "); !slices.Equal(got, want) {
				t.Fatalf("installs %v, want the failed claim's and the cold boot's %v", got, want)
			}
		})
	}
}

// The M2 EKS run m2e-1207b: the parked pool as values-nitro.yaml sets it,
// and the bench's create (integration-tests/k8s/m2-eks/vm-bench.sh), after
// every field the service fills in on the way to the driver: the default
// disk (m2-nitro-1201a), the image's own registry ref (m2-nitro-1202) and
// the private-range egress default the chart turns on (m2e-1207b, 0 of 20
// claims, every one skipped as "egress"). Now it takes a parked VM, with
// its rules on before its env. TestPlainNitroCreateMatchesParkedVM in
// internal/service runs the same create through the service itself.
func TestNitroParkedClaimOfTheEKSRun(t *testing.T) {
	const image = "public.ecr.aws/docker/library/alpine:3.20"
	entries := []config.NitroParkedPoolEntry{{Image: image, VCPUs: 1, MemoryMB: 512, Count: 2}}
	var req models.CreateSandboxRequest
	if err := json.Unmarshal([]byte(`{"image":"`+image+`","runtime":"firecracker-nitro","cpu":1,"memory_mb":512}`), &req); err != nil {
		t.Fatal(err)
	}
	req.DiskGB = models.DefaultDiskGB                                                                 // normalizeCreateRequest
	req.Env = map[string]string{}                                                                     // normalizeCreateRequest
	req.ImageDistributionMode, req.ImageRegistryRef = models.ImageDistributionExternalRegistry, image // NormalizeCreateImageDistribution
	req.NetworkDenyOut, req.NetworkAllowOut = k8sPrivateDeny, k8sResolverAllow                        // applyPrivateDefault
	if reason := NitroParkedServes(entries[0], req); reason != "" {
		t.Fatalf("the bench's create is skipped as %q", reason)
	}

	pf := newParkFixture(t, 4)
	rules := &parkRules{}
	pf.d.SetNetRules(rules)
	p := pf.park(t, entries...)
	if len(p.readyIDs()) != 2 {
		t.Fatalf("parked %v, want 2", p.readyIDs())
	}
	vmID := pf.order[0]
	hits := counter(metricNitroParkHits)
	ctx, timing := createtiming.With(context.Background())
	state, err := pf.create(t, ctx, "sb-eks-bench", req)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if got := counter(metricNitroParkHits) - hits; got != 1 || !hasStage(timing, "fc_parked", "hit") || state.ContainerID != pf.vm(vmID).apiSocket {
		t.Fatalf("hits +%d, stages %+v: the bench's create did not take a parked VM", got, timing.Stages())
	}
	if got := rules.callsWith("policy "); !slices.Equal(got, []string{policyCall("policy", state.ContainerIP, k8sResolverAllow, k8sPrivateDeny)}) {
		t.Fatalf("installs %v", got)
	}
}

// NitroParkedServes is the driver's own answer: the claim's skip reasons,
// "shape" for an image or shape the entry does not park, and "entry" for an
// entry the pool refuses to start with.
func TestNitroParkedServes(t *testing.T) {
	e := entry(1)
	for _, tc := range []struct {
		name, want string
		e          config.NitroParkedPoolEntry
		edit       func(*models.CreateSandboxRequest)
	}{
		{"the parked shape", "", e, func(*models.CreateSandboxRequest) {}},
		{"the parked shape with the default disk named", "", e, func(r *models.CreateSandboxRequest) { r.DiskGB = models.DefaultDiskGB }},
		{"the private-range default", "", e, func(r *models.CreateSandboxRequest) {
			r.NetworkAllowOut, r.NetworkDenyOut = k8sResolverAllow, k8sPrivateDeny
		}},
		{"another memory size", "shape", e, func(r *models.CreateSandboxRequest) { r.MemoryMB = 1024 }},
		{"another image", "shape", e, func(r *models.CreateSandboxRequest) { r.Image = "alpine:3.20" }},
		{"block all", "egress_block_all", e, func(r *models.CreateSandboxRequest) { r.NetworkBlockAll = true }},
		{"an overlay", "overlay", e, func(r *models.CreateSandboxRequest) { r.OverlaySizeGB = 1 }},
		{"an entry with a snapshot image", "entry", config.NitroParkedPoolEntry{Image: "aerolvm-snapshot/abc:latest", VCPUs: 1, MemoryMB: 512}, func(*models.CreateSandboxRequest) {}},
	} {
		req := parkedShape(nil)
		tc.edit(&req)
		if got := NitroParkedServes(tc.e, req); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
