package firecracker

import (
	"context"
	"encoding/json"
	"expvar"
	"strings"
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
	// What the service's NormalizeCreateImageDistribution does to a plain
	// registry image (pinned by TestNormalizeGivesAPlainImageItsOwnRef in
	// internal/service). With it, run m2-nitro-1202 skipped every claim as
	// "registry": the key took the image's own name for a registry copy.
	req.ImageDistributionMode, req.ImageRegistryRef = models.ImageDistributionExternalRegistry, req.Image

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
// aerolvm_nitro_pool_skips_total: the shape the pool does not park, an
// overlay, block-all (every hostname policy reaches the driver so) and
// lists that are not an address policy. The private-range default a
// Kubernetes worker gives every create is served (nitro_park_egress_test.go).
func TestNitroParkedSkipsSayWhy(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		req          models.CreateSandboxRequest
	}{
		{"another disk", "shape", models.CreateSandboxRequest{Image: parkImage, CPU: 1, MemoryMB: 512, DiskGB: 4}},
		{"block all", "egress_block_all", models.CreateSandboxRequest{Image: parkImage, CPU: 1, MemoryMB: 512, NetworkBlockAll: true}},
		{"a hostname in the list", "egress_not_cidr", models.CreateSandboxRequest{Image: parkImage, CPU: 1, MemoryMB: 512,
			NetworkAllowOut: []string{"pypi.org"}}},
		{"overlay", "overlay", models.CreateSandboxRequest{Image: parkImage, CPU: 1, MemoryMB: 512, OverlaySizeGB: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf := newParkFixture(t, 4)
			pf.park(t, entry(1))
			before := parkSkips(tc.reason)
			// The fixture has no host firewall, so an egress case's cold
			// boot then fails; the skip comes first either way.
			if _, err := pf.create(t, context.Background(), "sb-skip", tc.req); err != nil && !strings.HasPrefix(tc.reason, "egress") {
				t.Fatalf("Create: %v", err)
			}
			if got := parkSkips(tc.reason) - before; got != 1 {
				t.Fatalf("skips[%s] +%d, want +1", tc.reason, got)
			}
		})
	}
}

// The key's reasons, one per excluded field; a disk of 0 is the default.
// A plain registry image as the service hands it over (its own name as
// ImageRegistryRef) is served; a registry copy or a pinned digest is not.
func TestNitroParkKeyOrReason(t *testing.T) {
	base := models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 384}
	if key, reason := nitroParkKeyOrReason(base); reason != "" || key.diskGB != models.DefaultDiskGB {
		t.Fatalf("no disk: %+v %q, want disk %d", key, reason, models.DefaultDiskGB)
	}
	for _, tc := range []struct {
		name, want string
		edit       func(*models.CreateSandboxRequest)
	}{
		{"plain registry image, as normalized", "", func(r *models.CreateSandboxRequest) {
			r.ImageDistributionMode, r.ImageRegistryRef = models.ImageDistributionExternalRegistry, r.Image
		}},
		{"registry ref, no mode", "", func(r *models.CreateSandboxRequest) { r.ImageRegistryRef = r.Image }},
		{"no image", "no_image", func(r *models.CreateSandboxRequest) { r.Image = " " }},
		{"template", "template", func(r *models.CreateSandboxRequest) { r.TemplateID = "tpl" }},
		{"registry credentials", "registry", func(r *models.CreateSandboxRequest) { r.Registry = &models.RegistryAuth{Username: "u"} }},
		{"AOCR copy", "registry", func(r *models.CreateSandboxRequest) {
			r.ImageDistributionMode, r.ImageRegistryRef = models.ImageDistributionAOCR, r.Image
		}},
		{"digest-pinned image", "registry", func(r *models.CreateSandboxRequest) {
			// The tag no longer decides what runs.
			r.Image = "alpine@sha256:" + strings.Repeat("a", 64)
			r.ImageDistributionMode, r.ImageRegistryRef = models.ImageDistributionExternalRegistry, "alpine:3.20"
		}},
		{"snapshot image", "snapshot_image", func(r *models.CreateSandboxRequest) { r.Image = "aerolvm-snapshot/abc:latest" }},
		{"overlay", "overlay", func(r *models.CreateSandboxRequest) { r.OverlaySizeGB = 1 }},
		{"block all", "egress_block_all", func(r *models.CreateSandboxRequest) { r.NetworkBlockAll = true }},
		{"block all with lists", "egress_block_all", func(r *models.CreateSandboxRequest) {
			r.NetworkBlockAll, r.NetworkDenyOut = true, []string{"10.0.0.0/8"}
		}},
		{"the private-range default", "", func(r *models.CreateSandboxRequest) {
			r.NetworkDenyOut = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"}
			r.NetworkAllowOut = []string{"10.100.0.10/32"}
		}},
		{"an address allow list", "", func(r *models.CreateSandboxRequest) {
			r.NetworkAllowOut, r.NetworkDenyOut = []string{"1.1.1.0/24"}, []string{"0.0.0.0/0"}
		}},
		{"a hostname", "egress_not_cidr", func(r *models.CreateSandboxRequest) { r.NetworkAllowOut = []string{"pypi.org"} }},
		{"a wildcard", "egress_not_cidr", func(r *models.CreateSandboxRequest) { r.NetworkAllowOut = []string{"*.example.com"} }},
		{"an entry that does not parse", "egress_not_cidr", func(r *models.CreateSandboxRequest) { r.NetworkDenyOut = []string{"bad entry"} }},
	} {
		req := base
		tc.edit(&req)
		if _, reason := nitroParkKeyOrReason(req); reason != tc.want {
			t.Errorf("%s: reason %q, want %q", tc.name, reason, tc.want)
		}
	}
}
