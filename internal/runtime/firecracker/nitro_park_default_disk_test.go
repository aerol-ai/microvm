package firecracker

import (
	"context"
	"encoding/json"
	"expvar"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/models"
)

func parkSkips(reason string) int64 {
	if v, ok := metricNitroParkSkips.Get(reason).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// The M2 Nitro live check (run m2-nitro-1201a): sandboxd with
// SB_FIRECRACKER_NITRO_PARKED_POOL as below, and the kit's claim create
// (integration-tests/k8s/m2/spb_sandboxd.py claim()), which names no
// disk_gb. The service gives such a create the default disk
// (normalizeCreateRequest: models.DefaultDiskGB) before the driver sees
// it, so the driver gets disk 10 while the entry said none. Before, the
// entry was keyed with disk 0 and no claim ever matched: the pool filled
// (2 VMs in 2.0 s) and 0 of 3 claims hit. Now an entry with no disk_gb
// parks VMs of the default size, and the claim takes one.
func TestNitroParkedClaimOfTheLiveCheck(t *testing.T) {
	var entries []config.NitroParkedPoolEntry
	if err := json.Unmarshal([]byte(`[{"image":"alpine:3.20","vcpus":1,"memory_mb":384,"count":2}]`), &entries); err != nil {
		t.Fatal(err)
	}
	var req models.CreateSandboxRequest
	if err := json.Unmarshal([]byte(`{"image":"alpine:3.20","runtime":"firecracker-nitro","memory_mb":384,"cpu":1,"env":{"SPB_PARKED":"claim-0"}}`), &req); err != nil {
		t.Fatal(err)
	}
	if req.DiskGB != 0 {
		t.Fatalf("the kit's body names a disk (%d); this test is about one that names none", req.DiskGB)
	}
	req.DiskGB = models.DefaultDiskGB // what the service's normalizeCreateRequest does

	pf := newParkFixture(t, 4)
	p := pf.park(t, entries...)
	if len(p.readyIDs()) != 2 {
		t.Fatalf("parked %v, want 2", p.readyIDs())
	}
	pf.rootfs.mu.Lock()
	floor := pf.rootfs.reqs[0].MinSizeMiB
	pf.rootfs.mu.Unlock()
	if floor != models.DefaultDiskGB*1024 {
		t.Fatalf("a parked VM's disk floor is %d MiB, want the default create's %d", floor, models.DefaultDiskGB*1024)
	}
	hits, skips := counter(metricNitroParkHits), parkSkips("shape")
	ctx, timing := createtiming.With(context.Background())
	if _, err := pf.create(t, ctx, "sb-live-claim", req); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if got := counter(metricNitroParkHits) - hits; got != 1 || !hasStage(timing, "fc_parked", "hit") {
		t.Fatalf("hits +%d, stages %+v: the live check's claim did not take a parked VM", got, timing.Stages())
	}
	if parkSkips("shape") != skips {
		t.Fatal("the claim counted as a shape skip")
	}
}

// A create a parked VM cannot serve says why, in the log and in
// aerolvm_nitro_pool_skips_total: the shape the pool does not park, and
// the private-range egress default a Kubernetes worker gives every create
// (worker.blockPrivateByDefault).
func TestNitroParkedSkipsSayWhy(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		req          models.CreateSandboxRequest
	}{
		{"another disk", "shape", models.CreateSandboxRequest{Image: parkImage, CPU: 1, MemoryMB: 512, DiskGB: 4}},
		{"private-range default", "egress", models.CreateSandboxRequest{Image: parkImage, CPU: 1, MemoryMB: 512,
			NetworkDenyOut: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"}}},
		{"overlay", "overlay", models.CreateSandboxRequest{Image: parkImage, CPU: 1, MemoryMB: 512, OverlaySizeGB: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newParkFixture(t, 4)
			pf.park(t, entry(1))
			before := parkSkips(tc.reason)
			// The fixture has no host firewall, so the egress case's cold
			// boot then fails; the skip comes first either way.
			if _, err := pf.create(t, context.Background(), "sb-skip", tc.req); err != nil && tc.reason != "egress" {
				t.Fatalf("Create: %v", err)
			}
			if got := parkSkips(tc.reason) - before; got != 1 {
				t.Fatalf("skips[%s] +%d, want +1", tc.reason, got)
			}
		})
	}
}

// The key's reasons, one per excluded field; a disk of 0 is the default.
func TestNitroParkKeyOrReason(t *testing.T) {
	base := models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 384}
	if key, reason := nitroParkKeyOrReason(base); reason != "" || key.diskGB != models.DefaultDiskGB {
		t.Fatalf("no disk: %+v %q, want disk %d", key, reason, models.DefaultDiskGB)
	}
	for want, edit := range map[string]func(*models.CreateSandboxRequest){
		"no_image":       func(r *models.CreateSandboxRequest) { r.Image = " " },
		"template":       func(r *models.CreateSandboxRequest) { r.TemplateID = "tpl" },
		"registry":       func(r *models.CreateSandboxRequest) { r.Registry = &models.RegistryAuth{Username: "u"} },
		"snapshot_image": func(r *models.CreateSandboxRequest) { r.Image = "aerolvm-snapshot/abc:latest" },
		"overlay":        func(r *models.CreateSandboxRequest) { r.OverlaySizeGB = 1 },
		"egress":         func(r *models.CreateSandboxRequest) { r.NetworkBlockAll = true },
	} {
		req := base
		edit(&req)
		if _, reason := nitroParkKeyOrReason(req); reason != want {
			t.Errorf("reason %q, want %q", reason, want)
		}
	}
}
