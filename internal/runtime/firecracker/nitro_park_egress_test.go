package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/models"
)

// parkRules is the guest firewall for the parked pool's tests. It records
// every call (fakeNetRules) and keeps what each address holds, as the block
// sets and the policy rules would (blocked, released, the lists), so a test
// compares where a claim leaves an address with where a cold create leaves
// one. It fails the first failApply policy installs, every lift with
// failLift, every block with failBlock, every forget of a block with
// forgetErr (the block stays) and every policy clear with clearErr, and
// calls seen first on each block, lift, clear and install, so a test reads
// what the claim had done by then.
type parkRules struct {
	fakeNetRules
	failApply int
	failLift  error
	failBlock error
	forgetErr error
	clearErr  error
	seen      func(op, ip string)
	state     map[string]*ipRules
}

// ipRules is what one address holds.
type ipRules struct {
	blocked, released bool
	lists             map[string]bool
}

func newParkRules() *parkRules { return &parkRules{state: map[string]*ipRules{}} }

func (r *parkRules) see(op, ip string) {
	if r.seen != nil {
		r.seen(op, ip)
	}
}

// at is ip's entry. Callers hold r.mu.
func (r *parkRules) at(ip string) *ipRules {
	st := r.state[ip]
	if st == nil {
		st = &ipRules{lists: map[string]bool{}}
		r.state[ip] = st
	}
	return st
}

func listsKey(allow, deny []string) string {
	return strings.Join(allow, ",") + "|" + strings.Join(deny, ",")
}

func (r *parkRules) BlockAllEgress(ip string) error {
	r.see("block-egress", ip)
	_ = r.rec("block-egress", ip)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failBlock != nil {
		return r.failBlock
	}
	st := r.at(ip)
	st.blocked, st.released = true, false
	return nil
}

func (r *parkRules) LiftBlockAllEgress(ip string) error {
	r.see("lift-egress", ip)
	_ = r.rec("lift-egress", ip)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failLift != nil {
		return r.failLift
	}
	if st := r.at(ip); st.blocked {
		st.released = true
	}
	return nil
}

func (r *parkRules) ClearBlockAllEgress(ip string) error {
	r.see("clear-egress", ip)
	_ = r.rec("clear-egress", ip)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.forgetErr != nil {
		return r.forgetErr
	}
	st := r.at(ip)
	st.blocked, st.released = false, false
	return nil
}

// ApplyEgressPolicy counts a failed install as half done: its lists are on
// the address until they are cleared.
func (r *parkRules) ApplyEgressPolicy(ip string, allow, deny []string) error {
	r.see("policy", ip)
	_ = r.rec("policy", ip, allow, deny)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.at(ip).lists[listsKey(allow, deny)] = true
	if r.failApply > 0 {
		r.failApply--
		return errors.New("iptables: resource busy (fake)")
	}
	return nil
}

func (r *parkRules) ClearEgressPolicy(ip string, allow, deny []string) error {
	r.see("clear-policy", ip)
	_ = r.rec("clear-policy", ip, allow, deny)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.clearErr != nil {
		return r.clearErr
	}
	delete(r.at(ip).lists, listsKey(allow, deny))
	return nil
}

// effective is what ip's traffic meets: "blocked" or "open", and the lists
// on it.
func (r *parkRules) effective(ip string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.at(ip)
	s := "open"
	if st.blocked && !st.released {
		s = "blocked"
	}
	var lists []string
	for k := range st.lists {
		lists = append(lists, k)
	}
	sort.Strings(lists)
	return strings.Join(append([]string{s}, lists...), " ")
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

// A parked VM's address is blocked before the VM starts, and stays blocked
// while it waits: the block is the only firewall call made for it until a
// claim.
func TestNitroParkedVMIsBlockedBeforeItStarts(t *testing.T) {
	pf := newParkFixture(t, 4)
	var atStart []string
	pf.vmErr = func(v *fakeVMM) { v.onStart = func() { atStart = pf.rules.callsWith("") } }
	p := pf.park(t, entry(1))
	vmID := p.readyIDs()[0]
	ip := pf.vm(vmID).parkedSlotIP(pf)
	if want := []string{"block-egress " + ip}; !slices.Equal(atStart, want) {
		t.Fatalf("firewall calls when the VM started: %v, want %v", atStart, want)
	}
	if got := pf.rules.effective(ip); got != "blocked" {
		t.Fatalf("the parked address is %q while it waits, want blocked", got)
	}
	if calls := pf.rules.callsWith(""); len(calls) != 1 {
		t.Fatalf("firewall calls while parked: %v", calls)
	}
}

// A create with an address egress policy, or none, takes a parked VM. The
// claim puts the policy on the VM's guest IP while the park block still
// holds it, after the slot is the sandbox's, and only then lifts the block,
// all before the VM gets anything of the sandbox's (the env, the identity).
// The address ends as a cold create of the same request leaves its own.
// Block-all and hostname policies boot cold and leave the parked VM, still
// blocked, alone. Destroy clears what the claim installed.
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
			p := pf.park(t, entry(1))
			vmID := p.readyIDs()[0]
			sock := pf.socketOf(vmID)
			ip := pf.vm(vmID).parkedSlotIP(pf)
			const id = "sb-egress"
			// What the claim had done at the install and at the lift.
			var opsAtInstall, opsAtLift, installsAtLift []string
			var slotAtInstall *TapSlot
			pf.rules.seen = func(op, at string) {
				switch {
				case op == "policy" && at == ip && opsAtInstall == nil:
					opsAtInstall = pf.dial.opsOf(sock)
					slotAtInstall, _ = pf.tap.Get(context.Background(), id)
				case op == "lift-egress" && at == ip && opsAtLift == nil:
					opsAtLift = pf.dial.opsOf(sock)
					installsAtLift = append([]string{}, pf.rules.callsWith("policy "+ip+" ")...)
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
				if got := pf.rules.effective(ip); got != "blocked" {
					t.Fatalf("the parked VM's address is %q, want still blocked", got)
				}
				return
			}
			if got := counter(metricNitroParkHits) - hits; got != 1 || state.ContainerID != pf.vm(vmID).apiSocket {
				t.Fatalf("hits +%d, state %+v: the create did not take the parked VM", got, state)
			}
			hasLists := len(tc.allow)+len(tc.deny) > 0
			want := policyCall("policy", ip, tc.allow, tc.deny)
			if hasLists {
				if got := pf.rules.callsWith("policy "); !slices.Equal(got, []string{want}) {
					t.Fatalf("policy installs %v, want [%s]", got, want)
				}
				if !slices.Equal(opsAtInstall, []string{"ping", "ping"}) {
					t.Fatalf("the guest had %v when its rules went on; want only the boot's and the claim's pings (no env, no identity)", opsAtInstall)
				}
				if slotAtInstall == nil || slotAtInstall.GuestIP != ip {
					t.Fatalf("the rules went on before the slot was the sandbox's: %+v", slotAtInstall)
				}
			} else if got := pf.rules.callsWith("policy "); len(got) != 0 {
				t.Fatalf("a create with no policy installed %v", got)
			}
			if got := pf.rules.callsWith("lift-egress "); !slices.Equal(got, []string{"lift-egress " + ip}) {
				t.Fatalf("lifts %v, want one, on %s", got, ip)
			}
			if wantInstalls := map[bool]int{true: 1, false: 0}[hasLists]; len(installsAtLift) != wantInstalls {
				t.Fatalf("the block lifted with %v installed; the create's rules go on first", installsAtLift)
			}
			if !slices.Equal(opsAtLift, []string{"ping", "ping"}) {
				t.Fatalf("the guest had %v when the block lifted; want no env and no identity yet", opsAtLift)
			}
			if ops := pf.dial.opsOf(sock); !slices.Equal(ops, []string{"ping", "ping", "post_resume", "set_env", "adopt"}) {
				t.Fatalf("claim ops %v", ops)
			}
			if !hasStage(timing, "fc_egress", "") {
				t.Fatalf("no fc_egress stage: %+v", timing.Stages())
			}
			// Where a cold create of the same request leaves its address.
			cold := newParkFixture(t, 4)
			coldState, err := cold.create(t, context.Background(), "sb-cold", req)
			if err != nil {
				t.Fatalf("cold Create: %v", err)
			}
			if got, want := pf.rules.effective(ip), cold.rules.effective(coldState.ContainerIP); got != want {
				t.Fatalf("a claimed sandbox's address holds %q, a cold one's %q", got, want)
			}
			// The stored row's lists are the request's: Destroy clears what
			// the claim installed, the park block's sets included.
			if err := pf.d.Destroy(ctx, &models.Sandbox{ID: id, Runtime: models.RuntimeFirecrackerNitro,
				NetworkAllowOut: tc.allow, NetworkDenyOut: tc.deny}); err != nil {
				t.Fatalf("Destroy: %v", err)
			}
			if got := pf.rules.callsWith("clear-policy "); !slices.Equal(got, []string{policyCall("clear-policy", ip, tc.allow, tc.deny)}) {
				t.Fatalf("Destroy cleared %v", got)
			}
			if got := pf.rules.effective(ip); got != "open" || len(pf.rules.callsWith("clear-egress "+ip)) != 1 {
				t.Fatalf("after Destroy the address holds %q (forgets %v)", got, pf.rules.callsWith("clear-egress "))
			}
		})
	}
}

// A claim that fails at the install, the lift, the env or the identity
// never serves its VM: the VM is ended, every rule on its guest IP (the
// lists it got, exactly, and the park block) is cleared with the VM down
// and before the slot goes back, and the create boots cold, with its own
// install. When that fails too, nothing is left. A clear that fails is
// logged and the slot still goes back, as on the cold path.
func TestNitroParkedClaimEgressFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		// failApply: 1, the claim's install fails; 2, the cold boot's too.
		failApply int
		failLift  error
		clearErr  error
		// refuse makes the parked guest refuse that op.
		refuse string
		// wantOps is what the parked guest got before it was ended.
		wantOps []string
	}{
		{name: "the claim's install fails", failApply: 1, wantOps: []string{"ping", "ping"}},
		{name: "the cold boot's install fails too", failApply: 2, wantOps: []string{"ping", "ping"}},
		{name: "the clear fails too", failApply: 1, clearErr: errors.New("iptables: gone (fake)"), wantOps: []string{"ping", "ping"}},
		{name: "the lift fails", failLift: errors.New("nft: busy (fake)"), wantOps: []string{"ping", "ping"}},
		{name: "the guest refuses the env after the install", refuse: "set_env", wantOps: []string{"ping", "ping", "post_resume", "set_env"}},
		{name: "the guest refuses the identity after the install", refuse: "adopt", wantOps: []string{"ping", "ping", "post_resume", "set_env", "adopt"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newParkFixture(t, 4)
			var logs bytes.Buffer
			pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
			p := pf.park(t, entry(1))
			vmID := p.readyIDs()[0]
			vm := pf.vm(vmID)
			sock := pf.socketOf(vmID)
			parkedIP := vm.parkedSlotIP(pf)
			pf.rules.failApply, pf.rules.failLift, pf.rules.clearErr = tc.failApply, tc.failLift, tc.clearErr
			if tc.refuse != "" {
				pf.dial.refuse[sock] = tc.refuse
			}
			const id = "sb-egress-fail"
			// What the failed claim's unwind had done when it cleared the
			// parked VM's park block.
			var cleared, downAtClear bool
			var removesAtClear int
			var slotAtClear *TapSlot
			pf.host.mu.Lock()
			removesBefore := pf.host.removeCalls
			pf.host.mu.Unlock()
			pf.rules.seen = func(op, ip string) {
				if op != "clear-egress" || ip != parkedIP || cleared {
					return
				}
				cleared, downAtClear = true, vm.shutdown && !vm.cleaned
				pf.host.mu.Lock()
				removesAtClear = pf.host.removeCalls
				pf.host.mu.Unlock()
				slotAtClear, _ = pf.tap.Get(context.Background(), id)
			}
			req := parkedShape(map[string]string{"SECRET": "s3"})
			req.NetworkAllowOut, req.NetworkDenyOut = k8sResolverAllow, k8sPrivateDeny
			hits, fails, stuck := counter(metricNitroParkHits), counter(metricNitroParkClaimFails), counter(metricNitroParkStuck)

			state, err := pf.create(t, context.Background(), id, req)

			if got := counter(metricNitroParkClaimFails) - fails; got != 1 || counter(metricNitroParkHits) != hits {
				t.Fatalf("claim fails +%d, hits +%d; want one failed claim and no hit", got, counter(metricNitroParkHits)-hits)
			}
			if ops := pf.dial.opsOf(sock); !slices.Equal(ops, tc.wantOps) {
				t.Fatalf("the parked VM got %v, want %v", ops, tc.wantOps)
			}
			if !vm.shutdown || !vm.cleaned {
				t.Fatalf("the parked VM was kept (shutdown %v, cleaned %v)", vm.shutdown, vm.cleaned)
			}
			// Exactly the lists the claim installed come off the parked IP.
			if got, want := pf.rules.callsWith("clear-policy "+parkedIP+" "), []string{policyCall("clear-policy", parkedIP, k8sResolverAllow, k8sPrivateDeny)}; !slices.Equal(got, want) {
				t.Fatalf("clears on the parked IP %v, want %v", got, want)
			}
			if !cleared {
				t.Fatalf("the park block was not cleared: %v", pf.rules.callsWith(""))
			}
			if !downAtClear || removesAtClear <= removesBefore || slotAtClear == nil || slotAtClear.GuestIP != parkedIP {
				t.Fatalf("the clear ran out of order: VM down %v, TAP removes %d -> %d, slot held %+v; want after the VM and its TAP, before the slot",
					downAtClear, removesBefore, removesAtClear, slotAtClear)
			}
			if tc.clearErr == nil {
				if got := pf.rules.effective(parkedIP); got != "open" {
					t.Fatalf("the parked IP still holds %q", got)
				}
				if len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 0 {
					t.Fatal("the failed VM's slot was not given back")
				}
			} else {
				// An address that will not clear keeps its slot, back under
				// its parked owner, out of the pool: no create gets it.
				if !strings.Contains(logs.String(), "could not be cleared") || counter(metricNitroParkStuck)-stuck != 1 {
					t.Fatalf("a failed clear was not held (stuck +%d): %s", counter(metricNitroParkStuck)-stuck, logs.String())
				}
				if owners := pf.tap.ownersWith(nitroParkedTapPrefix); !slices.Equal(owners, []string{nitroParkedTapOwner(vmID)}) {
					t.Fatalf("the uncleared slot is held by %v, want its parked owner", owners)
				}
			}
			if len(p.readyIDs()) != 0 {
				t.Fatal("the failed VM went back to the pool")
			}
			if _, ok := pf.d.budget.holding(vmID); ok {
				t.Fatal("the failed VM's share was kept")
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
				t.Fatalf("the create was served by the VM whose claim failed: %+v", state)
			}
			if got := pf.rules.callsWith("policy " + state.ContainerIP + " "); !slices.Equal(got, []string{policyCall("policy", state.ContainerIP, k8sResolverAllow, k8sPrivateDeny)}) {
				t.Fatalf("the cold boot installed %v", got)
			}
		})
	}
}

// A VM that neither Shutdown nor Kill ends may still run, so it gives back
// nothing it uses: its address is blocked again with the create's lists
// off, its TAP device and run dir stay, its slot goes back to its parked
// owner (the next boot's sweep frees that, and the block), and its share
// to its stuck owner. A claim's create then boots cold on a slot of its
// own, or fails when the slot could not go back.
func TestNitroParkedVMThatWillNotStop(t *testing.T) {
	stubborn := func(v *parkVMM) {
		v.fakeVMM.shutdownErr = errors.New("shutdown: helper gone (fake)")
		v.fakeVMM.killErr = errors.New("kill: helper gone (fake)")
	}
	t.Run("a claim that fails after the lift", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		var logs bytes.Buffer
		pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
		p := pf.park(t, entry(1))
		vmID := p.readyIDs()[0]
		vm := pf.vm(vmID)
		ip := vm.parkedSlotIP(pf)
		stubborn(vm)
		pf.dial.refuse[pf.socketOf(vmID)] = "set_env"
		pf.host.mu.Lock()
		removes := pf.host.removeCalls
		pf.host.mu.Unlock()
		req := parkedShape(map[string]string{"K": "v"})
		req.NetworkAllowOut, req.NetworkDenyOut = k8sResolverAllow, k8sPrivateDeny

		state, err := pf.create(t, context.Background(), "sb-stuck", req)
		if err != nil || state.ContainerIP == ip {
			t.Fatalf("the create did not boot cold on a slot of its own: %+v %v", state, err)
		}
		if got := pf.rules.effective(ip); got != "blocked" {
			t.Fatalf("the stuck VM's address holds %q, want the park block alone", got)
		}
		if got := pf.rules.callsWith("clear-egress " + ip); len(got) != 0 {
			t.Fatalf("the stuck VM's block was forgotten: %v", got)
		}
		if owners := pf.tap.ownersWith(nitroParkedTapOwner(vmID)); len(owners) != 1 {
			t.Fatalf("the stuck VM's slot is held by %v, want its parked owner", owners)
		}
		if h, ok := pf.d.budget.holding(nitroStuckOwner(vmID)); !ok || h.parked {
			t.Fatalf("the stuck VM's share %+v %v, want under its stuck owner, not parked", h, ok)
		}
		if h, ok := pf.d.budget.holding("sb-stuck"); !ok || h.vcpus != 1 {
			t.Fatalf("the cold sandbox's share %+v %v", h, ok)
		}
		pf.host.mu.Lock()
		if pf.host.removeCalls != removes {
			t.Fatal("the stuck VM's TAP device was removed while it may still run")
		}
		pf.host.mu.Unlock()
		if vm.cleaned || !strings.Contains(logs.String(), "a VM did not stop") {
			t.Fatalf("cleaned %v; logs %s", vm.cleaned, logs.String())
		}
		// The next boot frees what it kept: the slot and the park block.
		if n := pf.d.SweepNitroParked(context.Background()); n != 1 {
			t.Fatalf("swept %d", n)
		}
		if got := pf.rules.effective(ip); got != "open" {
			t.Fatalf("after the sweep the address holds %q", got)
		}
	})
	t.Run("its slot cannot go back: the create fails", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		p := pf.park(t, entry(1))
		vmID := p.readyIDs()[0]
		stubborn(pf.vm(vmID))
		pf.dial.refuse[pf.socketOf(vmID)] = "adopt"
		spawns := pf.spawns()
		pf.rules.seen = func(op, _ string) {
			if op == "block-egress" {
				pf.tap.mu.Lock()
				pf.tap.transferErr = errors.New("store busy (fake)")
				pf.tap.mu.Unlock()
			}
		}
		_, err := pf.create(t, context.Background(), "sb-stuck", parkedShape(nil))
		if !errors.Is(err, errParkedVMStuck) || pf.spawns() != spawns {
			t.Fatalf("err = %v, spawns +%d; want the create to fail without a cold boot", err, pf.spawns()-spawns)
		}
		if s, _ := pf.tap.Get(context.Background(), "sb-stuck"); s == nil {
			t.Fatal("the slot the stuck VM uses was released")
		}
	})
	t.Run("a boot that fails after the VM started", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		pf.vmErr = func(v *fakeVMM) {
			v.shutdownErr, v.killErr = errors.New("shutdown (fake)"), errors.New("kill (fake)")
		}
		pf.dialAll(true)
		p := pf.park(t, entry(1))
		if len(p.readyIDs()) != 0 {
			t.Fatal("a VM whose handshake failed was parked")
		}
		vmID := pf.order[0]
		owner := nitroParkedTapOwner(vmID)
		s, _ := pf.tap.Get(context.Background(), owner)
		if s == nil || pf.rules.effective(s.GuestIP) != "blocked" {
			t.Fatalf("the stuck VM's slot %+v or its block was given back", s)
		}
		if _, ok := pf.d.budget.holding(nitroStuckOwner(vmID)); !ok {
			t.Fatal("the stuck VM's share was given back")
		}
		if pf.vm(vmID).cleaned {
			t.Fatal("the stuck VM's run dir was removed")
		}
	})
	t.Run("each step of keeping it fails: logged, and it goes on", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		var logs bytes.Buffer
		pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
		p := pf.park(t, entry(1))
		vm := p.take(p.targets[0].key)
		stubborn(pf.vm(vm.id))
		pf.rules.failBlock = errors.New("nft: busy (fake)")
		if _, err := pf.d.budget.reserve(nitroStuckOwner(vm.id), 1, 1); err != nil {
			t.Fatal(err)
		}
		pf.d.endParkedVM(vm, vm.id, nitroParkedTapOwner(vm.id))
		for _, want := range []string{"could not be blocked again", "share not moved"} {
			if !strings.Contains(logs.String(), want) {
				t.Errorf("no %q in %s", want, logs.String())
			}
		}
	})
	t.Run("its lists cannot come off: logged", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		var logs bytes.Buffer
		pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
		p := pf.park(t, entry(1))
		vm := p.take(p.targets[0].key)
		stubborn(pf.vm(vm.id))
		vm.egress = &parkedEgress{allow: k8sResolverAllow, deny: k8sPrivateDeny}
		pf.rules.clearErr = errors.New("nft: gone (fake)")
		pf.d.endParkedVM(vm, vm.id, nitroParkedTapOwner(vm.id))
		if !strings.Contains(logs.String(), "egress lists not cleared") || pf.rules.effective(vm.slot.GuestIP) == "open" {
			t.Fatalf("address %q; logs %s", pf.rules.effective(vm.slot.GuestIP), logs.String())
		}
	})
	t.Run("a parked VM ended directly", func(t *testing.T) {
		pf := newParkFixture(t, 4)
		p := pf.park(t, entry(1))
		vm := p.take(p.targets[0].key)
		stubborn(pf.vm(vm.id))
		if !pf.d.endParkedVM(vm, vm.id, nitroParkedTapOwner(vm.id)) {
			t.Fatal("a parked VM's slot is its parked owner's: nothing of a sandbox's is held")
		}
		if s, _ := pf.tap.Get(context.Background(), nitroParkedTapOwner(vm.id)); s == nil || pf.rules.effective(s.GuestIP) != "blocked" {
			t.Fatalf("slot %+v released or unblocked", s)
		}
	})
}

// No parked VM boots while the node's egress floor or node guard is not
// installed (a fresh node, before the daemon installs them; or an install
// that failed): nothing is allocated, nothing is backed off, and the wait
// is logged once. The first refill after they are in fills the pool.
func TestNitroParkedPoolWaitsForTheNodeNetwork(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"not installed yet", errors.New("egress deny floor for Firecracker guests: not installed yet")},
		{"the floor install failed", errors.New("egress deny floor for Firecracker guests: iptables: chain missing")},
		{"the node guard install failed", errors.New("node guard for Firecracker guests: nft: busy")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newParkFixture(t, 4)
			var logs bytes.Buffer
			pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
			pf.setNet(tc.err)
			p, err := pf.d.newNitroParkPool([]config.NitroParkedPoolEntry{entry(2)}, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			pf.d.parked = p
			spawnFails := counter(metricNitroParkSpawnFails)
			p.refill(context.Background())
			p.refill(context.Background())
			pf.d.budget.mu.Lock()
			held := len(pf.d.budget.held)
			pf.d.budget.mu.Unlock()
			if pf.spawns() != 0 || pf.rootfs.builds() != 0 || len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 0 || held != 0 || len(pf.rules.callsWith("")) != 0 {
				t.Fatalf("booted before the node's network was ready: spawns %d, builds %d, slots %v, shares %d, firewall %v",
					pf.spawns(), pf.rootfs.builds(), pf.tap.ownersWith(nitroParkedTapPrefix), held, pf.rules.callsWith(""))
			}
			if len(p.retryAt) != 0 || len(p.fails) != 0 || counter(metricNitroParkSpawnFails) != spawnFails {
				t.Fatalf("waiting was counted as a failed boot: fails %v, retry %v", p.fails, p.retryAt)
			}
			if n := strings.Count(logs.String(), "waiting for the node's egress floor"); n != 1 {
				t.Fatalf("the wait was logged %d times over two refills: %s", n, logs.String())
			}
			pf.setNet(nil)
			p.refill(context.Background())
			if len(p.readyIDs()) != 2 || !strings.Contains(logs.String(), "are in; filling") {
				t.Fatalf("ready %v after the network came up; logs %s", p.readyIDs(), logs.String())
			}
		})
	}
}

// The boot-time sweep clears the park block of every address an earlier
// sandboxd's parked VMs left, with their slots.
func TestSweepNitroParkedClearsTheParkBlock(t *testing.T) {
	pf := newParkFixture(t, 4)
	id, _ := newNitroParkedID()
	s, err := pf.tap.Allocate(context.Background(), nitroParkedTapOwner(id), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_ = pf.rules.BlockAllEgress(s.GuestIP)
	if n := pf.d.SweepNitroParked(context.Background()); n != 1 {
		t.Fatalf("swept %d", n)
	}
	if got := pf.rules.effective(s.GuestIP); got != "open" || len(pf.rules.callsWith("clear-egress "+s.GuestIP)) != 1 {
		t.Fatalf("the leftover address holds %q", got)
	}
	// A slot whose address will not clear is not freed: it is held, out of
	// the pool, and logged (TestNitroParkedFailedForgetKeepsTheSlot).
	var logs bytes.Buffer
	pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
	if _, err := pf.tap.Allocate(context.Background(), nitroParkedTapOwner(id), time.Now()); err != nil {
		t.Fatal(err)
	}
	pf.rules.clearErr = errors.New("nft: gone (fake)")
	if n := pf.d.SweepNitroParked(context.Background()); n != 0 || !strings.Contains(logs.String(), "could not be cleared") ||
		len(pf.tap.ownersWith(nitroParkedTapOwner(id))) != 1 {
		t.Fatalf("swept %d; owners %v; logs %s", n, pf.tap.ownersWith(nitroParkedTapPrefix), logs.String())
	}
}

// A request with block-all never reaches the claim (nitroParkKeyOrReason).
// Were one to, the claim would keep the address blocked rather than lift.
func TestNitroParkedClaimKeepsBlockAll(t *testing.T) {
	pf := newParkFixture(t, 4)
	p := pf.park(t, entry(1))
	vm := p.take(p.targets[0].key)
	ip := vm.slot.GuestIP
	req := parkedShape(nil)
	req.NetworkBlockAll = true
	if _, err := pf.d.adoptParked(context.Background(), vm, req, "sb-blocked", "tok"); err != nil {
		t.Fatalf("adoptParked: %v", err)
	}
	if got := pf.rules.effective(ip); got != "blocked" || len(pf.rules.callsWith("lift-egress ")) != 0 {
		t.Fatalf("a block-all claim left the address %q", got)
	}
	// Block-all goes on as block-all (applyCreateEgress), not as lists.
	if got, want := pf.rules.callsWith(""), []string{"block-egress " + ip, "block-egress " + ip}; !slices.Equal(got, want) {
		t.Fatalf("firewall calls %v, want the park block and the claim's block-all %v", got, want)
	}
}

// A park block that cannot go on fails the boot before the VM starts, and
// gives everything back.
func TestNitroParkedBootFailsWithoutTheBlock(t *testing.T) {
	pf := newParkFixture(t, 4)
	pf.rules.failBlock = errors.New("nft: busy (fake)")
	p := pf.park(t, entry(1))
	if len(p.readyIDs()) != 0 || pf.vm(pf.order[0]).started {
		t.Fatal("a VM started without its park block")
	}
	pf.d.budget.mu.Lock()
	held := len(pf.d.budget.held)
	pf.d.budget.mu.Unlock()
	if len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 0 || held != 0 || len(pf.rules.callsWith("clear-egress ")) != 1 {
		t.Fatalf("slots %v, shares %d, clears %v", pf.tap.ownersWith(nitroParkedTapPrefix), held, pf.rules.callsWith("clear-egress "))
	}
	// A clear that fails in that unwind keeps the slot out of the pool,
	// held, and gives the share back.
	var logs bytes.Buffer
	pf.d.logger = slog.New(slog.NewTextHandler(&logs, nil))
	pf.rules.clearErr = errors.New("nft: gone (fake)")
	p.mu.Lock()
	p.retryAt = map[nitroParkKey]time.Time{}
	p.mu.Unlock()
	p.refill(context.Background())
	pf.d.budget.mu.Lock()
	held = len(pf.d.budget.held)
	pf.d.budget.mu.Unlock()
	if !strings.Contains(logs.String(), "could not be cleared") || len(pf.tap.ownersWith(nitroParkedTapPrefix)) != 1 || held != 0 {
		t.Fatalf("slots %v, shares %d; logs %s", pf.tap.ownersWith(nitroParkedTapPrefix), held, logs.String())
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
	if got := pf.rules.callsWith("policy "); !slices.Equal(got, []string{policyCall("policy", state.ContainerIP, k8sResolverAllow, k8sPrivateDeny)}) {
		t.Fatalf("installs %v", got)
	}
	if got := pf.rules.effective(state.ContainerIP); got != "open "+listsKey(k8sResolverAllow, k8sPrivateDeny) {
		t.Fatalf("the sandbox's address holds %q", got)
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
