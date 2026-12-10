package service

// Regression tests from the fourth review of PR #622: each reproduces a
// finding against the reviewed head (4fdb667c) and passes with its fix.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

func TestFirstRemovalKeepsTheInstalledGateway(t *testing.T) {
	svc, fake, rt := newPolicyHarness(t)
	gw := &flakyBlocksGateway{fakeGateway: fake, detachErr: errors.New("detach unavailable")}
	svc.SetEgressGateway(gw, nil)
	ctx := context.Background()
	sb := seedPolicySandbox(t, svc, models.Sandbox{NetworkAllowOut: []string{"pypi.org"}})
	if err := svc.attachSandboxEgress(ctx, sb, rt); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateNetworkPolicy(ctx, sb.ID, models.NetworkPolicyRequest{NetworkBlockAll: true}); !errors.Is(err, ErrEgressApplyFailedHeld) {
		t.Fatalf("setup: %v", err)
	}
	st, err := svc.store.GetEgressState(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("after failed first removal: installed=%+v hold=%q", st.Installed, st.HoldReason)
	gw.detachErr = nil
	if err := svc.reapplyStoredPolicy(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateNetworkPolicy(ctx, sb.ID, models.NetworkPolicyRequest{NetworkAllowOut: []string{"1.1.1.0/24"}}); err != nil {
		t.Fatal(err)
	}
	st, err = svc.store.GetEgressState(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if fake.isAttached(sb.ID) && st.HoldReason == "" {
		t.Fatal("failed removal, retry, and later CIDR-only PUT all settled with the old hostname gateway still attached and unheld")
	}
}

type quotaHookRuntime struct {
	*policyRuntime
	onBlock func()
}

func (r *quotaHookRuntime) ApplyNetworkBlockAll(ip string) error {
	r.onBlock()
	return r.policyRuntime.ApplyNetworkBlockAll(ip)
}

func TestFullSyncKeepsAQuotaBlockWrittenBeforeItsFlag(t *testing.T) {
	svc, fake, rt := newPolicyHarness(t)
	real := egress.New(egress.Options{Backend: egress.NewMemBackend()})
	if err := real.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	gw := &newerHoldSyncGateway{fakeGateway: fake, real: real}
	svc.SetEgressGateway(gw, nil)
	ctx := context.Background()
	sb := seedPolicySandbox(t, svc, models.Sandbox{NetworkAllowOut: []string{"pypi.org"}, NetworkBytesOutLimit: 100, NetworkBytesOut: 200})
	if err := svc.attachSandboxEgress(ctx, sb, rt); err != nil {
		t.Fatal(err)
	}
	// Force a legal concurrent Sync at the runtime boundary: the real
	// quota path has acknowledged SetBlocked but not yet stored its flag.
	svc.docker = &quotaHookRuntime{policyRuntime: rt, onBlock: func() {
		if !real.IsBlocked(sb.ID) {
			t.Fatal("setup: quota was not installed")
		}
		if err := svc.ResyncEgressGateway(ctx); err != nil {
			t.Fatal(err)
		}
	}}
	svc.applyNetworkQuotaState(ctx, sb, false, true)
	stored, err := svc.store.Get(ctx, sb.ID)
	if err != nil || !stored.NetworkQuotaExceeded {
		t.Fatalf("quota flag: %+v, %v", stored, err)
	}
	if !real.IsBlocked(sb.ID) {
		t.Fatal("quota path completed with database quota flag set but its acknowledged gateway block removed by Sync")
	}
}

type detachRetryGateway struct {
	*newerHoldSyncGateway
	detachErr error
	// held is each Detach call's held flag, failed ones included.
	held []bool
}

func (g *detachRetryGateway) Detach(_ context.Context, id string, ip netip.Addr, held bool) error {
	g.mu.Lock()
	g.held = append(g.held, held)
	g.mu.Unlock()
	if g.detachErr != nil {
		return g.detachErr
	}
	return g.real.Detach(id, ip, held)
}

func (g *detachRetryGateway) RetainLearned(ctx context.Context, ids []string) error {
	g.real.RetainBlocks(ids)
	return g.fakeGateway.RetainLearned(ctx, ids)
}

func TestDestroyDetachFailureIsRetried(t *testing.T) {
	svc, fake, rt := newPolicyHarness(t)
	real := egress.New(egress.Options{Backend: egress.NewMemBackend()})
	if err := real.Bootstrap(); err != nil {
		t.Fatal(err)
	}
	gw := &detachRetryGateway{newerHoldSyncGateway: &newerHoldSyncGateway{fakeGateway: fake, real: real}, detachErr: errors.New("temporary detach transaction failure")}
	svc.SetEgressGateway(gw, nil)
	ctx := context.Background()
	sb := seedPolicySandbox(t, svc, models.Sandbox{NetworkAllowOut: []string{"pypi.org"}, AuditIncarnationID: "review4-gc"})
	if err := svc.attachSandboxEgress(ctx, sb, rt); err != nil {
		t.Fatal(err)
	}
	if err := svc.DestroySandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.store.Get(ctx, sb.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("sandbox was not destroyed: %v", err)
	}
	gw.detachErr = nil
	// The gateway and event stream stayed healthy; a transient detach
	// failure should still be collected by the normal supervisor.
	svc.egressRetainedAt.Store(0)
	loop, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	svc.SuperviseEgressGateway(loop, time.Millisecond)
	fake.mu.Lock()
	retains := fake.retains
	fake.mu.Unlock()
	if len(real.Specs()) != 0 {
		t.Fatalf("destroyed sandbox remains attached after recovery and retention; specs=%v retains=%d", real.Specs(), retains)
	}
}

// TestTerminalDetachSaysTheAddressMayBeGone: only a detach made while the
// sandbox surely still has its address says so (the gateway then keeps the
// sandbox's flows there). A destroy on a runtime that frees the address
// inside its own call (Docker's IPAM, no ReleasingAddress) detaches only
// afterwards, and a failed detach is retried later: neither may vouch for
// the address, which may be another sandbox's by then.
func TestTerminalDetachSaysTheAddressMayBeGone(t *testing.T) {
	ctx := context.Background()
	t.Run("the runtime frees the address itself", func(t *testing.T) {
		svc, gw, rt := newPolicyHarness(t)
		sb := seedPolicySandbox(t, svc, models.Sandbox{NetworkAllowOut: []string{"pypi.org"}, AuditIncarnationID: "freed-itself"})
		if err := svc.attachSandboxEgress(ctx, sb, rt); err != nil {
			t.Fatal(err)
		}
		if err := svc.DestroySandbox(ctx, sb.ID); err != nil {
			t.Fatal(err)
		}
		if held := gw.heldFor(sb.ID); len(held) == 0 || slices.Contains(held, egress.AddressHeld) {
			t.Fatalf("detach held flags %v, want only %v", held, egress.AddressFreed)
		}
	})
	t.Run("a failed detach is retried as freed", func(t *testing.T) {
		svc, fake, _ := newPolicyHarness(t)
		real := egress.New(egress.Options{Backend: egress.NewMemBackend()})
		if err := real.Bootstrap(); err != nil {
			t.Fatal(err)
		}
		gw := &detachRetryGateway{newerHoldSyncGateway: &newerHoldSyncGateway{fakeGateway: fake, real: real}, detachErr: errors.New("temporary detach transaction failure")}
		svc.SetEgressGateway(gw, nil)
		sb := &models.Sandbox{ID: "sb-retried", ContainerIP: policyIP}
		svc.detachSandboxEgress(ctx, sb, sb.ContainerIP, egress.AddressHeld)
		if len(svc.egressDetachPending.snapshot()) != 1 {
			t.Fatal("a failed detach must be kept for a retry")
		}
		gw.detachErr = nil
		svc.retryTerminalDetaches(ctx)
		if len(svc.egressDetachPending.snapshot()) != 0 {
			t.Fatal("the retry must land")
		}
		gw.mu.Lock()
		held := slices.Clone(gw.held)
		gw.mu.Unlock()
		if !slices.Equal(held, []bool{egress.AddressHeld, egress.AddressFreed}) {
			t.Fatalf("detach held flags %v, want the call's %v then the retry's %v", held, egress.AddressHeld, egress.AddressFreed)
		}
	})
}

// TestDestroyDetachesALeftoverGatewayAttachment: a transition that didn't
// finish can leave a gateway attachment under a non-gateway policy; the
// installed record says so, and destroy detaches it.
func TestDestroyDetachesALeftoverGatewayAttachment(t *testing.T) {
	ctx := context.Background()
	svc, fake, rt := newPolicyHarness(t)
	sb := seedPolicySandbox(t, svc, models.Sandbox{NetworkAllowOut: []string{"pypi.org"}, AuditIncarnationID: "leftover-gw"})
	if err := svc.attachSandboxEgress(ctx, sb, rt); err != nil {
		t.Fatal(err)
	}
	// The stored policy moved to CIDR; the gateway entry wasn't removed.
	if err := svc.store.WriteNetworkPolicy(ctx, sb.ID, store.NetworkPolicyWrite{AllowOut: []string{"8.8.8.0/24"}}); err != nil {
		t.Fatal(err)
	}
	if err := svc.store.SetInstalledEgress(ctx, sb.ID, store.InstalledEgress{Gateway: true, CIDR: []store.CIDRRules{{Allow: []string{"8.8.8.0/24"}}}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := svc.DestroySandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	if fake.isAttached(sb.ID) {
		t.Fatal("destroy must detach a gateway attachment the installed record names")
	}
}

// TestTerminalDetachRetry: a failed terminal detach is retried until it
// lands. Only a newer successful attach of the same sandbox cancels it: a
// row that still says started is no evidence (the stop path detaches before
// it writes stopped, review 5 finding 4).
func TestTerminalDetachRetry(t *testing.T) {
	ctx := context.Background()
	svc, fake, _ := newPolicyHarness(t)
	gw := &flakyBlocksGateway{fakeGateway: fake, detachErr: fmt.Errorf("%w: detach failed", egress.ErrUnavailable)}
	svc.SetEgressGateway(gw, nil)
	ip := netip.MustParseAddr(policyIP)
	detachedIDs := func() []string {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		return slices.Clone(fake.detached)
	}
	svc.egressDetachPending.add("gone", detachIntent{ip: ip})
	svc.retryTerminalDetaches(ctx)
	if _, ok := svc.egressDetachPending.snapshot()["gone"]; !ok {
		t.Fatal("a detach that still fails stays pending")
	}
	gw.detachErr = nil
	svc.retryTerminalDetaches(ctx)
	if !slices.Contains(detachedIDs(), "gone") || len(svc.egressDetachPending.snapshot()) != 0 {
		t.Fatalf("the retry must detach a destroyed sandbox: detached=%v pending=%v", detachedIDs(), svc.egressDetachPending.snapshot())
	}

	// A started row with no newer attach: the detach still runs.
	live := seedPolicySandbox(t, svc, models.Sandbox{ID: "live", NetworkAllowOut: []string{"pypi.org"}})
	svc.noteAttached(live.ID)
	svc.egressDetachPending.add(live.ID, detachIntent{ip: ip, after: svc.attachSeq(live.ID)})
	svc.retryTerminalDetaches(ctx)
	if !slices.Contains(detachedIDs(), live.ID) {
		t.Fatal("a row that still says started must not cancel the detach")
	}

	// An attach after the failed detach owns the entry: no detach.
	again := seedPolicySandbox(t, svc, models.Sandbox{ID: "again", NetworkAllowOut: []string{"pypi.org"}})
	svc.noteAttached(again.ID)
	svc.egressDetachPending.add(again.ID, detachIntent{ip: ip, after: svc.attachSeq(again.ID)})
	svc.noteAttached(again.ID)
	svc.retryTerminalDetaches(ctx)
	if slices.Contains(detachedIDs(), again.ID) || len(svc.egressDetachPending.snapshot()) != 0 {
		t.Fatalf("a newer attach owns its entry: detached=%v pending=%v", detachedIDs(), svc.egressDetachPending.snapshot())
	}
}
