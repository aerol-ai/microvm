package firecracker

import (
	"context"
	"errors"
	"expvar"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// orderedRules records, for each rule call, how far the VM and the TAP
// slot had got: the resumes the client had seen and the slot releases the
// pool had done.
type orderedRules struct {
	*fakeNetRules
	f      *driverFixture
	events []string
}

func (r *orderedRules) mark(op string) {
	r.f.pool.mu.Lock()
	released := r.f.pool.release
	r.f.pool.mu.Unlock()
	r.events = append(r.events, op+" resumes="+strconv.Itoa(len(r.f.client.vmStates))+" releases="+strconv.Itoa(released))
}

func (r *orderedRules) ApplyEgressPolicy(ip string, a, d []string) error {
	r.mark("policy")
	return r.fakeNetRules.ApplyEgressPolicy(ip, a, d)
}

func (r *orderedRules) ClearEgressPolicy(ip string, a, d []string) error {
	r.mark("clear-policy")
	return r.fakeNetRules.ClearEgressPolicy(ip, a, d)
}

// The private-range default every create gets with
// SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT (the chart's default).
var privateDefault = models.CreateSandboxRequest{
	Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1, TemplateID: "tpl-warm",
	NetworkDenyOut:  []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"},
	NetworkAllowOut: []string{"10.96.0.10/32"},
}

func warmEgressFixture(t *testing.T) (*driverFixture, *fakeWarmPool, *orderedRules) {
	t.Helper()
	f := newDriverFixture(t)
	pool, _ := stageWarmFixture(t, f)
	stageWarmTemplate(t, f, false)
	rules := &orderedRules{fakeNetRules: &fakeNetRules{}, f: f}
	f.driver.SetNetRules(rules)
	return f, pool, rules
}

// A create with a CIDR egress policy takes a warm VM (before: every such
// create took the cold path, so on Kubernetes, where the chart turns the
// private-range default on, the pool served none: M2 (a), run
// m2a-pod-1201b, 0 hits of 20). The policy is on the slot's guest IP
// before the VM's first resume, and the stage shows what it cost.
func TestCreate_WarmHitAppliesEgressBeforeResume(t *testing.T) {
	f, pool, rules := warmEgressFixture(t)
	ctx, timing := createtiming.With(context.Background())
	if _, err := f.driver.Create(ctx, privateDefault, "sb-warm-egress", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(pool.acquireCalls) != 1 {
		t.Fatalf("pool asked %d times, want once", len(pool.acquireCalls))
	}
	var hit, egress bool
	for _, st := range timing.Stages() {
		hit = hit || (st.Name == "fc_warm" && st.Desc == "hit")
		egress = egress || st.Name == "fc_egress"
	}
	if !hit || !egress {
		t.Fatalf("stages %+v, want fc_warm=hit and fc_egress", timing.Stages())
	}
	want := "policy 172.16.0.6 10.96.0.10/32 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16"
	if !slices.Contains(rules.calls, want) {
		t.Fatalf("rule calls %v, want %q", rules.calls, want)
	}
	if len(rules.events) != 1 || rules.events[0] != "policy resumes=0 releases=0" {
		t.Fatalf("rule order %v, want the policy before the first resume", rules.events)
	}
	if len(f.client.vmStates) != 1 || f.client.vmStates[0] != firecracker.VMStateResumed {
		t.Fatalf("vm states %v", f.client.vmStates)
	}
}

// A create with no policy is unchanged: no rule call, no fc_egress stage.
func TestCreate_WarmHitWithoutEgressRecordsNoRules(t *testing.T) {
	f, _, rules := warmEgressFixture(t)
	ctx, timing := createtiming.With(context.Background())
	req := privateDefault
	req.NetworkDenyOut, req.NetworkAllowOut = nil, nil
	if _, err := f.driver.Create(ctx, req, "sb-warm-plain", "tok", nil); err != nil {
		t.Fatal(err)
	}
	if len(rules.calls) != 0 {
		t.Fatalf("rule calls %v, want none", rules.calls)
	}
	for _, st := range timing.Stages() {
		if st.Name == "fc_egress" {
			t.Fatalf("an fc_egress stage with no policy: %+v", timing.Stages())
		}
	}
}

// Block-all and a hostname policy still take the cold path, and say so:
// a log line and aerolvm_firecracker_warm_skips_total.
func TestCreate_WarmSkipsSayWhy(t *testing.T) {
	cases := []struct {
		name, reason string
		edit         func(*models.CreateSandboxRequest)
		noSnapshot   bool
	}{
		{name: "block-all", reason: "egress_block_all", edit: func(r *models.CreateSandboxRequest) { r.NetworkBlockAll = true }},
		{name: "hostname policy", reason: "egress_not_cidr", edit: func(r *models.CreateSandboxRequest) {
			r.NetworkAllowOut, r.NetworkDenyOut = []string{"api.example.com"}, nil
		}},
		{name: "template without a snapshot", reason: "no_snapshot", edit: func(*models.CreateSandboxRequest) {}, noSnapshot: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, pool, _ := warmEgressFixture(t)
			if tc.noSnapshot {
				f.driver.SetTemplateResolver(&fakeTemplateResolver{rootfsPath: f.kernel})
			}
			before := warmSkipCount(tc.reason)
			req := privateDefault
			tc.edit(&req)
			_, _ = f.driver.Create(context.Background(), req, "sb-skip", "tok", nil)
			if len(pool.acquireCalls) != 0 {
				t.Fatalf("pool asked %d times, want none", len(pool.acquireCalls))
			}
			if got := warmSkipCount(tc.reason); got != before+1 {
				t.Fatalf("skips[%s] %d -> %d, want +1", tc.reason, before, got)
			}
		})
	}
}

func warmSkipCount(reason string) int64 {
	if v, ok := warmSkips.Get(reason).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// A claim that fails after its rules went on clears them with the VM down
// and before the TAP slot is released: a slot released first could go to
// another sandbox, whose identical rules the clear would then remove.
func TestCreate_WarmRollbackClearsEgressBeforeReleasingTheSlot(t *testing.T) {
	f, pool, rules := warmEgressFixture(t)
	f.client.patchVMErr = errors.New("synthetic resume failure")
	if _, err := f.driver.Create(context.Background(), privateDefault, "sb-warm-rb", "tok", nil); err == nil {
		t.Fatal("Create succeeded with a failing resume")
	}
	if len(pool.releaseCalls) != 1 {
		t.Fatalf("warm pool releases %v, want one", pool.releaseCalls)
	}
	want := []string{"policy resumes=0 releases=0", "clear-policy resumes=1 releases=0"}
	if !slices.Equal(rules.events, want) {
		t.Fatalf("rule order %v, want %v", rules.events, want)
	}
	f.pool.mu.Lock()
	defer f.pool.mu.Unlock()
	if f.pool.release != 1 {
		t.Fatalf("TAP slot releases %d, want 1 (after the clear)", f.pool.release)
	}
	if _, held := f.pool.slots["sb-warm-rb"]; held {
		t.Fatal("the failed claim kept its TAP slot")
	}
}

// realWarmHandle puts the pool's real handle type (warmHandle) in the
// fixture, so its Shutdown does what production's does.
func realWarmHandle(t *testing.T, f *driverFixture, pool *fakeWarmPool) {
	t.Helper()
	base := &fakeVMM{apiSocket: pool.slot.APISocket, runDir: pool.slot.RunDir}
	pool.handle = &warmHandle{handle: base, driver: f.driver, slotID: pool.slot.ID, tapName: "fctap-warm", tapOwner: pool.slot.ID}
}

// A sandbox that took a warm VM, then stops and starts: the stop keeps its
// TAP slot (before: the warm handle's Shutdown released it, and the start
// failed with "tap slot missing").
func TestStopStartAfterAWarmClaim(t *testing.T) {
	f, pool, _ := warmEgressFixture(t)
	realWarmHandle(t, f, pool)
	ctx := context.Background()
	if _, err := f.driver.Create(ctx, privateDefault, "sb-claimed", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := f.driver.Stop(ctx, "sb-claimed"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	f.pool.mu.Lock()
	_, held := f.pool.slots["sb-claimed"]
	f.pool.mu.Unlock()
	if !held {
		t.Fatal("the stop released the claimed sandbox's TAP slot")
	}
	st, err := f.driver.StartWithIdentity(ctx, "sb-claimed", "sb-claimed", "tok")
	if err != nil {
		t.Fatalf("Start after a warm claim: %v", err)
	}
	if st.ContainerIP != "172.16.0.6" {
		t.Fatalf("started on %s, want the claimed slot's 172.16.0.6", st.ContainerIP)
	}
}

// Destroying a sandbox that took a warm VM clears the rules on its guest
// IP and then releases its TAP slot (before: the warm handle's Shutdown
// released the slot first, Destroy found no slot, and the rules stayed for
// the next sandbox on that IP).
func TestDestroyAfterAWarmClaimClearsRulesThenReleases(t *testing.T) {
	f, pool, rules := warmEgressFixture(t)
	realWarmHandle(t, f, pool)
	ctx := context.Background()
	if _, err := f.driver.Create(ctx, privateDefault, "sb-claimed-d", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	sb := &models.Sandbox{ID: "sb-claimed-d", NetworkAllowOut: privateDefault.NetworkAllowOut, NetworkDenyOut: privateDefault.NetworkDenyOut}
	if err := f.driver.Destroy(ctx, sb); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	want := []string{"policy resumes=0 releases=0", "clear-policy resumes=1 releases=0"}
	if !slices.Equal(rules.events, want) {
		t.Fatalf("rule order %v, want %v", rules.events, want)
	}
	f.pool.mu.Lock()
	defer f.pool.mu.Unlock()
	if _, held := f.pool.slots["sb-claimed-d"]; held || f.pool.release != 1 {
		t.Fatalf("TAP slot held=%v releases=%d, want released once", held, f.pool.release)
	}
}

// A slot still in the pool gives its TAP slot back on Shutdown; a claimed
// one leaves it to its sandbox.
func TestWarmHandleShutdownReleasesOnlyAnUnclaimedSlot(t *testing.T) {
	for _, tc := range []struct {
		owner    string
		releases int
	}{{"vmms-a", 1}, {"sb-a", 0}} {
		f := newDriverFixture(t)
		wh := &warmHandle{handle: &fakeVMM{}, driver: f.driver, slotID: "vmms-a", tapName: "fctap-a", tapOwner: "vmms-a"}
		wh.setTapOwner(tc.owner)
		if err := wh.Shutdown(context.Background(), 0); err != nil {
			t.Fatal(err)
		}
		if f.pool.release != tc.releases || f.tapHost.removeCalls != 1 {
			t.Errorf("owner %s: releases %d, TAP removes %d; want %d and 1", tc.owner, f.pool.release, f.tapHost.removeCalls, tc.releases)
		}
	}
}

// A rule install that fails fails the claim before the VM runs, and the
// rollback still clears (a partial install) and releases the slot.
func TestCreate_WarmEgressFailureFailsTheClaim(t *testing.T) {
	f, pool, rules := warmEgressFixture(t)
	rules.err = errors.New("iptables: resource busy")
	_, err := f.driver.Create(context.Background(), privateDefault, "sb-warm-ipt", "tok", nil)
	if err == nil || !strings.Contains(err.Error(), "warm egress policy") {
		t.Fatalf("Create: %v, want the warm egress policy error", err)
	}
	if len(f.client.vmStates) != 0 {
		t.Fatalf("the VM was resumed (%v) with its rules not in place", f.client.vmStates)
	}
	if len(pool.releaseCalls) != 1 || len(rules.events) != 2 || rules.events[1] != "clear-policy resumes=0 releases=0" {
		t.Fatalf("warm releases %v, rule order %v", pool.releaseCalls, rules.events)
	}
	f.pool.mu.Lock()
	defer f.pool.mu.Unlock()
	if f.pool.release != 1 {
		t.Fatalf("TAP slot releases %d, want 1", f.pool.release)
	}
}

// A rollback whose slot release fails still clears the rules first and
// only logs the failed release (the TAP pool's own sweep frees the slot).
func TestCreate_WarmRollbackWithAFailedSlotRelease(t *testing.T) {
	f, pool, rules := warmEgressFixture(t)
	f.client.patchVMErr = errors.New("synthetic resume failure")
	f.pool.relErr = errors.New("database is locked")
	if _, err := f.driver.Create(context.Background(), privateDefault, "sb-warm-relerr", "tok", nil); err == nil || !strings.Contains(err.Error(), "synthetic resume failure") {
		t.Fatalf("Create: %v, want the resume error, not the release's", err)
	}
	if len(pool.releaseCalls) != 1 || len(rules.events) != 2 {
		t.Fatalf("warm releases %v, rule order %v", pool.releaseCalls, rules.events)
	}
	f.pool.mu.Lock()
	defer f.pool.mu.Unlock()
	if f.pool.release != 1 {
		t.Fatalf("TAP slot release tries %d, want 1", f.pool.release)
	}
}

// The bugs main has without any egress policy (review of #1541): a sandbox
// that took a warm VM with no policy is a warm claim on main too. Its stop
// released its TAP slot (the warm handle's Shutdown), so its start failed
// with "tap slot missing".
func TestStopStartAfterAWarmClaimWithNoPolicy(t *testing.T) {
	f, pool, _ := warmEgressFixture(t)
	realWarmHandle(t, f, pool)
	ctx := context.Background()
	req := privateDefault
	req.NetworkDenyOut, req.NetworkAllowOut = nil, nil
	if _, err := f.driver.Create(ctx, req, "sb-np", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(pool.acquireCalls) != 1 {
		t.Fatal("not a warm claim")
	}
	if err := f.driver.Stop(ctx, "sb-np"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	st, err := f.driver.StartWithIdentity(ctx, "sb-np", "sb-np", "tok")
	if err != nil {
		t.Fatalf("Start after a warm claim with no policy: %v", err)
	}
	if st.ContainerIP != "172.16.0.6" {
		t.Fatalf("started on %s, want the claimed slot's 172.16.0.6", st.ContainerIP)
	}
}

// Same claim with no policy at create, and a policy the sandbox got later
// (its row carries the lists Destroy clears). On main its Destroy found no
// TAP slot (the warm handle's Shutdown had released it), so it cleared no
// rule on the guest IP, and they stayed for the next sandbox there.
func TestDestroyAfterAWarmClaimClearsALaterPolicy(t *testing.T) {
	f, pool, rules := warmEgressFixture(t)
	realWarmHandle(t, f, pool)
	ctx := context.Background()
	req := privateDefault
	req.NetworkDenyOut, req.NetworkAllowOut = nil, nil
	if _, err := f.driver.Create(ctx, req, "sb-np2", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := f.driver.Destroy(ctx, &models.Sandbox{ID: "sb-np2", NetworkDenyOut: []string{"10.0.0.0/8"}}); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if !slices.Contains(rules.calls, "clear-policy 172.16.0.6  10.0.0.0/8") {
		t.Fatalf("no clear on the guest IP: %v", rules.calls)
	}
	f.pool.mu.Lock()
	defer f.pool.mu.Unlock()
	if _, held := f.pool.slots["sb-np2"]; held || f.pool.release != 1 {
		t.Fatalf("TAP slot held=%v releases=%d, want released once", held, f.pool.release)
	}
}
