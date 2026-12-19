package service

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	"github.com/aerol-ai/microvm/pkg/models"
)

func TestRefuseFirewallIPv6(t *testing.T) {
	for _, tc := range []struct {
		name        string
		allow, deny []string
		field       string // "" = accepted
	}{
		{name: "IPv4 only", allow: []string{"10.0.0.0/8"}, deny: []string{"0.0.0.0/0"}},
		{name: "hostnames are not ours", allow: []string{"pypi.org", "*.example.com:8443"}},
		{name: "IPv6 deny", deny: []string{"10.0.0.0/8", " 2001:db8::/32 "}, field: egresspolicy.FieldDenyOut},
		{name: "IPv6 allow", allow: []string{"2001:db8::/32"}, field: egresspolicy.FieldAllowOut},
		{name: "IPv4-mapped", allow: []string{"::ffff:10.0.0.0/104"}, field: egresspolicy.FieldAllowOut},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := refuseFirewallIPv6(tc.allow, tc.deny)
			if tc.field == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			var ee *egresspolicy.EntryError
			if !errors.As(err, &ee) || ee.Field != tc.field || !errors.Is(err, egresspolicy.ErrInvalid) {
				t.Fatalf("err = %v, want an invalid %s entry", err, tc.field)
			}
			if !strings.Contains(err.Error(), strings.TrimSpace(ee.Entry)) {
				t.Fatalf("the message must name the entry: %v", err)
			}
		})
	}
}

// TestFirewallIPv6IsTheCallersError (F8 review P1): an IPv6 network the
// host firewall would get is a 400 that names it, on create, on a policy
// change and on start, never the host firewall's retryable 503. Gateway
// mode keeps it: the gateway checks addresses itself.
func TestFirewallIPv6IsTheCallersError(t *testing.T) {
	ctx := context.Background()
	v6 := "2001:db8::/32"
	refused := func(t *testing.T, what string, err error) {
		t.Helper()
		if !errors.Is(err, egresspolicy.ErrInvalid) || errors.Is(err, models.ErrHostFirewallUnavailable) || !strings.Contains(err.Error(), v6) {
			t.Fatalf("%s: err = %v, want a 400 that names %s", what, err, v6)
		}
	}

	t.Run("create", func(t *testing.T) {
		svc, _, rt := newPolicyHarness(t)
		for _, req := range []models.CreateSandboxRequest{
			{Image: "alpine", NetworkDenyOut: []string{v6}},
			{Image: "alpine", NetworkAllowOut: []string{"10.0.0.0/8", v6}},
		} {
			_, err := svc.CreateSandbox(ctx, req)
			refused(t, "container create", err)
		}
		if rt.createCalls != 0 {
			t.Fatalf("a refused create reached the driver %d times", rt.createCalls)
		}
		if c := svc.Capacity(); c.SandboxesActive != 0 {
			t.Fatalf("admission not released: %+v", c)
		}
		// Gateway mode: the driver gets block-all and no lists.
		if _, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine",
			NetworkAllowOut: []string{"pypi.org"}, NetworkDenyOut: []string{v6}}); err != nil {
			t.Fatalf("gateway mode: %v", err)
		}
		if got := rt.lastCreateReq; !got.NetworkBlockAll || len(got.NetworkDenyOut) != 0 {
			t.Fatalf("gateway-mode driver request = %+v", got)
		}
	})

	t.Run("firecracker create", func(t *testing.T) {
		svc, _, rt := newPolicyHarness(t)
		svc.cfg.EnableFirecracker = true
		svc.admitter = nil
		svc.SetFirecrackerRuntime(firewalledFC{rt})
		_, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, Image: "docker://alpine",
			NetworkDenyOut: []string{v6}})
		refused(t, "firecracker create", err)
		if rt.createCalls != 0 {
			t.Fatal("a refused create reached the driver")
		}
	})

	t.Run("update", func(t *testing.T) {
		svc, _, rt := newPolicyHarness(t)
		seedPolicySandbox(t, svc, models.Sandbox{NetworkAllowOut: []string{"10.0.0.0/8"}})
		for _, req := range []models.NetworkPolicyRequest{
			{NetworkDenyOut: []string{v6}},
			{NetworkAllowOut: []string{v6}},
		} {
			_, err := svc.UpdateNetworkPolicy(ctx, "sb-pol", req)
			refused(t, "update", err)
		}
		if rt.blockCalls != 0 || len(rt.applied) != 0 {
			t.Fatal("a refused update must not touch the firewall")
		}
		if row, _ := svc.store.Get(ctx, "sb-pol"); len(row.NetworkAllowOut) != 1 || len(row.NetworkDenyOut) != 0 {
			t.Fatalf("a refused update was stored: %+v", row)
		}
		if _, err := svc.UpdateNetworkPolicy(ctx, "sb-pol", models.NetworkPolicyRequest{
			NetworkAllowOut: []string{"pypi.org"}, NetworkDenyOut: []string{v6}}); err != nil {
			t.Fatalf("gateway mode: %v", err)
		}
	})

	t.Run("start", func(t *testing.T) {
		base := &recordingRuntime{startState: &models.SandboxRuntimeState{
			ContainerID: "ctr-v6-new", ContainerIP: "10.0.0.89", Status: models.SandboxStatusStarted}}
		svc, st, _ := newServiceRuntimeHarness(t, base)
		fw := &egressFailRuntime{recordingRuntime: base}
		svc.docker = fw
		now := time.Now().UTC()
		if err := st.Create(ctx, &models.Sandbox{
			ID: "sb-v6", Image: "alpine:3.20", Status: models.SandboxStatusStopped,
			Runtime: models.RuntimeDocker, ContainerID: "ctr-v6-old",
			NetworkDenyOut: []string{v6},
			CPU:            1, MemoryMB: 256, CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		_, err := svc.StartSandbox(ctx, "sb-v6")
		refused(t, "start", err)
		if fw.applyEgressCalls != 0 {
			t.Fatal("a stored IPv6 network reached the firewall")
		}
		if len(base.stopRefs) != 1 {
			t.Fatalf("Stop refs = %v, want the run stopped again", base.stopRefs)
		}
	})
}
