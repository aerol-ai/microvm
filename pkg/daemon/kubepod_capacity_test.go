package daemon

import (
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The capacity a pod-mode worker reports (M4 PR 10): never its own
// machine's free memory or disk, and with a quota, exactly the quota.
func TestPodModeCapacity(t *testing.T) {
	// CPUs: the cgroup left a fraction; a quota replaces it (it is not
	// the quota's), so the budget counts the quota's whole cores.
	machine := capacity.HostInfo{CPUCores: 8, CPUs: 8.5, MemoryTotalMB: 16384, SupportedRuntimes: []string{"gvisor"}}
	limits := capacity.Limits{
		CPUReservationRatio: 0.9, MemoryReservationRatio: 0.85, DiskReservationRatio: 0.8,
		DiskFloorRatio: 0.1, MemoryFloorRatio: 0.05, RSSWatermarkRatio: 0.1,
		CPUOverProvisionFactor: 10, MemoryOverProvisionFactor: 10,
	}
	probe := fixedMemProbe(1024)
	pod := func(cpu, mem int) config.Config {
		return config.Config{ContainerEngine: models.ContainerEngineKubepod, Kubepod: config.KubepodConfig{QuotaCPU: cpu, QuotaMemoryMB: mem}}
	}
	cases := []struct {
		name       string
		cfg        config.Config
		wantHost   capacity.HostInfo
		wantLimits capacity.Limits
		wantProbe  bool
	}{
		{"another engine: unchanged", config.Config{ContainerEngine: models.ContainerEngineContainerd}, machine, limits, true},
		{"pod mode, no quota: the machine's numbers, no floors",
			pod(0, 0), machine,
			capacity.Limits{CPUReservationRatio: 0.9, MemoryReservationRatio: 0.85, DiskReservationRatio: 0.8,
				CPUOverProvisionFactor: 10, MemoryOverProvisionFactor: 10},
			false},
		{"pod mode, a quota: the quota is the whole budget",
			pod(24, 98304),
			capacity.HostInfo{CPUCores: 24, MemoryTotalMB: 98304, SupportedRuntimes: []string{"gvisor"}},
			capacity.Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1, DiskReservationRatio: 0.8,
				CPUOverProvisionFactor: 1, MemoryOverProvisionFactor: 1},
			false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host, got, p := podModeCapacity(tc.cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), machine, limits, probe)
			if host.CPUCores != tc.wantHost.CPUCores || host.CPUs != tc.wantHost.CPUs || host.MemoryTotalMB != tc.wantHost.MemoryTotalMB || len(host.SupportedRuntimes) != 1 {
				t.Fatalf("host = %+v, want %+v", host, tc.wantHost)
			}
			if got != tc.wantLimits {
				t.Fatalf("limits = %+v, want %+v", got, tc.wantLimits)
			}
			if (p != nil) != tc.wantProbe {
				t.Fatalf("memory probe kept = %v, want %v", p != nil, tc.wantProbe)
			}
		})
	}
}

// With a quota a pod-mode worker admits exactly the quota, and a parked
// warm-pool pod counts against it until a create takes it back
// (capacity.ParkReclaimer), as with the containerd pool.
func TestPodModeQuotaCountsParkedPods(t *testing.T) {
	cfg := config.Config{ContainerEngine: models.ContainerEngineKubepod, Kubepod: config.KubepodConfig{QuotaCPU: 4, QuotaMemoryMB: 4096}}
	machine := capacity.HostInfo{CPUCores: 64, MemoryTotalMB: 262144, SupportedRuntimes: []string{"gvisor"}}
	limits := capacity.Limits{CPUReservationRatio: 0.9, MemoryReservationRatio: 0.85, MemoryFloorRatio: 0.05,
		CPUOverProvisionFactor: 10, MemoryOverProvisionFactor: 10}
	host, l, p := podModeCapacity(cfg, nil, machine, limits, fixedMemProbe(1)) // 1 MB free on the machine: no matter
	a := capacity.New(host, l, p)
	two := capacity.Request{CPU: 2, MemoryMB: 2048, Runtime: "gvisor"}

	// Two parked pods fill the quota.
	for _, id := range []string{"park:a", "park:b"} {
		if err := a.Admit(id, two); err != nil {
			t.Fatalf("park %s: %v", id, err)
		}
		a.SetParkReclaimable(id, true)
	}
	// No reclaimer yet: a create finds the quota full, never the machine's
	// 64 cores times an over-provision factor.
	if err := a.Admit("sb-1", two); !errors.Is(err, capacity.ErrCapacityExceeded) {
		t.Fatalf("create over a full quota = %v, want ErrCapacityExceeded", err)
	}
	var reclaimed []string
	a.AddParkReclaimer(func(slots int) int {
		n := 0
		for _, id := range []string{"park:a", "park:b"} {
			if n == slots {
				break
			}
			a.Release(id)
			reclaimed = append(reclaimed, id)
			n++
		}
		return n
	})
	if err := a.Admit("sb-1", two); err != nil {
		t.Fatalf("create with a parked pod to take back: %v", err)
	}
	if len(reclaimed) != 1 {
		t.Fatalf("reclaimed %v, want one parked pod", reclaimed)
	}
	// The quota is full again (sb-1 + park:b): nothing over it is admitted.
	if err := a.Admit("sb-2", capacity.Request{CPU: 0.5, MemoryMB: 64, Runtime: "gvisor"}); err == nil && len(reclaimed) != 2 {
		t.Fatalf("a create past the quota was admitted without taking back the last parked pod")
	}
}
