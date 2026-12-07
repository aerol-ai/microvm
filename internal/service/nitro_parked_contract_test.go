package service

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/runtime/firecracker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The contract between this service and the Nitro parked pool. A parked VM
// serves a create only when the request the driver gets matches the VM's
// image and shape and carries nothing the claim cannot do after the boot
// (firecracker nitroParkKeyOrReason). Every create passes through steps
// that fill fields in first: normalizeCreateRequest (the default disk),
// NormalizeCreateImageDistribution (the image's own registry ref), the
// egress defaults (the private-range deny list a Kubernetes worker turns
// on). Three live runs found one each, after the pool had been built and
// shipped: m2-nitro-1201a, m2-nitro-1202 and m2e-1207b, 0 claims each.
//
// So each plain create here goes through the real service, and the request
// its driver got is held to the driver's own answer
// (firecracker.NitroParkedServes). A step that starts to fill in a field
// the pool keys on fails this test, not a paid run.
func TestPlainNitroCreateMatchesParkedVM(t *testing.T) {
	const image = "public.ecr.aws/docker/library/alpine:3.20"
	// The pool values-nitro.yaml sets on the M2 EKS run.
	parked := config.NitroParkedPoolEntry{Image: image, VCPUs: 1, MemoryMB: 512, Count: 2}
	plain := models.CreateSandboxRequest{Image: image, Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512}
	for _, tc := range []struct {
		name string
		// k8s turns on SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT with a cluster
		// range, as the chart's worker pod does.
		k8s  bool
		req  models.CreateSandboxRequest
		want string
	}{
		{name: "a default install", req: plain},
		{name: "a Kubernetes worker", k8s: true, req: plain},
		{name: "a Kubernetes worker, no cpu named", k8s: true, req: models.CreateSandboxRequest{Image: image, Runtime: models.RuntimeFirecrackerNitro, MemoryMB: 512}},
		{name: "a Kubernetes worker, the default disk named", k8s: true, req: func() models.CreateSandboxRequest { r := plain; r.DiskGB = models.DefaultDiskGB; return r }()},
		{name: "a Kubernetes worker, the create's own address list", k8s: true, req: func() models.CreateSandboxRequest {
			r := plain
			r.NetworkAllowOut, r.NetworkDenyOut = []string{"1.1.1.0/24"}, []string{"0.0.0.0/0"}
			return r
		}()},
		// The pool stays exact: these are other shapes, or what only a
		// boot can do.
		{name: "no memory named: the default is another shape", k8s: true, req: models.CreateSandboxRequest{Image: image, Runtime: models.RuntimeFirecrackerNitro, CPU: 1}, want: "shape"},
		{name: "another disk", k8s: true, req: func() models.CreateSandboxRequest { r := plain; r.DiskGB = 4; return r }(), want: "shape"},
		{name: "block all", k8s: true, req: func() models.CreateSandboxRequest { r := plain; r.NetworkBlockAll = true; return r }(), want: "egress_block_all"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, rt := newNitroContractService(t, tc.k8s)
			if _, err := svc.CreateSandbox(context.Background(), cloneCreate(tc.req)); err != nil {
				t.Fatalf("CreateSandbox: %v", err)
			}
			got := rt.lastCreateReq
			if reason := firecracker.NitroParkedServes(parked, got); reason != tc.want {
				t.Fatalf("the driver got %+v; a parked VM answers %q, want %q", got, reason, tc.want)
			}
			// On Kubernetes the default reached the driver: the claim, not
			// the key, is what handles it.
			if tc.k8s && len(tc.req.NetworkAllowOut)+len(tc.req.NetworkDenyOut) == 0 && !tc.req.NetworkBlockAll &&
				(!slices.Contains(got.NetworkDenyOut, "100.64.0.0/10") || !slices.Equal(got.NetworkAllowOut, []string{"172.20.0.10/32"})) {
				t.Fatalf("the private-range default did not reach the driver: allow %v deny %v", got.NetworkAllowOut, got.NetworkDenyOut)
			}
		})
	}
}

// A cluster create is normalized on the router and the owner before the
// owner's local create (clustercreate.CreateOnSelectedNode); a failover
// recreate replays the stored spec with the defaults skipped. Both still
// hand the driver a create a parked VM serves, and the replay keeps the
// egress lists the first create stored even with the flag turned off
// since: a recreated sandbox, parked or cold, keeps its rules.
func TestClusterNitroCreateMatchesParkedVM(t *testing.T) {
	const image = "public.ecr.aws/docker/library/alpine:3.20"
	parked := config.NitroParkedPoolEntry{Image: image, VCPUs: 1, MemoryMB: 512, Count: 2}
	ctx := context.Background()
	svc, rt := newNitroContractService(t, true)

	// The owner's steps (the one function CreateOnSelectedNode runs), then
	// the local create under the reservation's ID.
	req := models.CreateSandboxRequest{Image: image, Runtime: models.RuntimeFirecrackerNitro, CPU: 1, MemoryMB: 512}
	if err := svc.NormalizeOwnerCreate(ctx, &req, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	stored := cloneCreate(req) // what the placement's spec carries
	if _, err := svc.CreateSandboxWithID(ctx, req, "sb-cluster-create"); err != nil {
		t.Fatalf("CreateSandboxWithID: %v", err)
	}
	first := rt.lastCreateReq
	if reason := firecracker.NitroParkedServes(parked, first); reason != "" {
		t.Fatalf("the owner's create is skipped as %q: %+v", reason, first)
	}

	// The operator turns the default off; the sandbox fails over and the
	// next owner replays its stored spec.
	svc.blockPrivateDefault.Store(nil)
	if _, err := svc.CreateSandboxWithID(contextWithStoredSpecReplay(ctx), stored, "sb-cluster-replay"); err != nil {
		t.Fatalf("replay: %v", err)
	}
	replayed := rt.lastCreateReq
	if reason := firecracker.NitroParkedServes(parked, replayed); reason != "" {
		t.Fatalf("the replay is skipped as %q: %+v", reason, replayed)
	}
	if !slices.Equal(replayed.NetworkAllowOut, first.NetworkAllowOut) || !slices.Equal(replayed.NetworkDenyOut, first.NetworkDenyOut) || len(first.NetworkDenyOut) == 0 {
		t.Fatalf("the replay's lists %v %v, want the first create's %v %v", replayed.NetworkAllowOut, replayed.NetworkDenyOut, first.NetworkAllowOut, first.NetworkDenyOut)
	}
}

// newNitroContractService is a service with a firewalled Firecracker
// driver, as on a Nitro worker; k8s turns the private-range default on with
// the cluster's DNS Service address as the resolver and a cluster range.
func newNitroContractService(t *testing.T, k8s bool) (*Service, *policyRuntime) {
	t.Helper()
	withResolvConfs(t, "nameserver 172.20.0.10\n")
	svc, _, rt := newPolicyHarness(t)
	svc.cfg.EnableFirecracker = true
	svc.admitter = nil
	svc.SetFirecrackerRuntime(firewalledFC{rt})
	if k8s {
		svc.cfg.EgressPrivateDefaultCIDRs = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}
		svc.EnableBlockPrivateByDefault()
	}
	return svc, rt
}

// The parked pool's gate opens only once the egress deny floor and the node
// guard are both recorded as installed on the Firecracker runtime: not
// before anything is recorded (the pool starts before the daemon installs
// them), not on a failed install, not on another runtime's record.
func TestNitroParkNetworkReady(t *testing.T) {
	ok := map[string]error{models.RuntimeFirecracker: nil}
	failed := map[string]error{models.RuntimeFirecracker: errors.New("iptables: chain missing")}
	otherOnly := map[string]error{models.ContainerEngineContainerd: nil}
	for _, tc := range []struct {
		name         string
		floor, guard map[string]error
		want         string
	}{
		{name: "nothing installed yet", want: "egress deny floor for Firecracker guests: not installed yet"},
		{name: "the floor alone", floor: ok, want: "node guard for Firecracker guests: not installed yet"},
		{name: "the guard alone", guard: ok, want: "egress deny floor for Firecracker guests: not installed yet"},
		{name: "another runtime's floor", floor: otherOnly, guard: ok, want: "egress deny floor for Firecracker guests: not installed yet"},
		{name: "the floor install failed", floor: failed, guard: ok, want: "egress deny floor for Firecracker guests: iptables: chain missing"},
		{name: "the guard install failed", floor: ok, guard: failed, want: "node guard for Firecracker guests: iptables: chain missing"},
		{name: "no guest firewall", floor: map[string]error{models.RuntimeFirecracker: runtime.ErrEgressFloorUnavailable}, guard: ok, want: "egress deny floor"},
		{name: "both installed", floor: ok, guard: ok},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := newNitroContractService(t, false)
			if tc.floor != nil {
				svc.egressFloor.status.Store(&tc.floor)
			}
			if tc.guard != nil {
				svc.nodeGuard.status.Store(&tc.guard)
			}
			err := svc.NitroParkNetworkReady()
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("not ready: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// NormalizeOwnerCreate stops at the first step that refuses the create, as
// CreateOnSelectedNode did when it made the calls itself.
func TestNormalizeOwnerCreateRefusals(t *testing.T) {
	now := time.Now().UTC()
	past := now.Add(-time.Hour)
	for _, tc := range []struct {
		name string
		req  models.CreateSandboxRequest
		want string
	}{
		{"an unknown distribution mode", models.CreateSandboxRequest{Image: "alpine:3.20", ImageDistributionMode: "carrier-pigeon"}, "carrier-pigeon"},
		{"an unknown failover policy", models.CreateSandboxRequest{Image: "alpine:3.20", Failover: &models.Failover{Policy: "sometimes"}}, "invalid failover"},
		{"destroy_at in the past", models.CreateSandboxRequest{Image: "alpine:3.20", Lifecycle: &models.Lifecycle{DestroyAt: &past}}, "invalid lifecycle"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := newNitroContractService(t, false)
			req := tc.req
			if err := svc.NormalizeOwnerCreate(context.Background(), &req, now); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}
