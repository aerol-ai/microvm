package daemon

import (
	"fmt"
	"log/slog"

	"github.com/aerol-ai/microvm/internal/config"
	cntr "github.com/aerol-ai/microvm/internal/runtime/containerd"
	"github.com/aerol-ai/microvm/pkg/capacity"
)

// capacityFromCgroupParent sizes admission from the cgroup that holds the
// sandboxes when one is configured (C7, SB_CONTAINERD_CGROUP_PARENT), not
// from the machine. On a Kubernetes worker the machine has more CPUs and
// memory than the pod may use, and admission sized from them accepted more
// than the pod could hold (Kubernetes Phase 0, finding F3). The free-memory
// probe also reads the room left under that cgroup's limit, so the floor
// sees the pod filling up, not only the machine.
//
// Without a cgroup parent nothing changes: on a VM, sandboxes do not run
// under sandboxd's group. The operator's explicit SB_HOST_* overrides are
// applied after this and still win. A limit that cannot be read stops the
// boot, as C7's own check does: admission sized from the machine is the
// bug this fixes.
//
// With SB_FIRECRACKER_SNAPSHOT_IO_CGROUP on, the probe reads the group's
// working set: its inactive file pages count as free. The snapshot I/O
// helper's cgroup is under the sandboxes' (the chart sets the setting only
// with Firecracker on KVM), so the page cache of every stop and start would
// otherwise read as memory in use and refuse creates the kernel has room
// for. Off, the probe is the one it was before the setting.
func capacityFromCgroupParent(cfg config.Config, logger *slog.Logger, host capacity.HostInfo, probe capacity.MemProbe) (capacity.HostInfo, capacity.MemProbe, error) {
	if cfg.ContainerdCgroupParent == "" {
		return host, probe, nil
	}
	l, err := capacity.ReadCgroupLimit(cntr.CgroupRoot, cfg.ContainerdCgroupParent)
	if err != nil {
		return host, probe, fmt.Errorf("read the limits of the sandboxes' cgroup %s: %w", cfg.ContainerdCgroupParent, err)
	}
	clamped := host.ClampedTo(l)
	logger.Info("capacity sized from the sandboxes' cgroup, not the machine",
		"cgroup_parent", cfg.ContainerdCgroupParent,
		"cgroup_cpus", l.CPUs,
		"cgroup_memory_mb", l.MemoryBytes>>20,
		"machine_cpu_cores", host.CPUCores,
		"machine_memory_mb", host.MemoryTotalMB,
		"cpu_cores", clamped.CPUCores,
		"cpus", clamped.CPUs,
		"memory_mb", clamped.MemoryTotalMB,
	)
	if cfg.FirecrackerSnapshotIOCgroup && l.MemoryBytes > 0 {
		logger.Info("capacity: free memory under the sandboxes' cgroup counts its inactive page cache as free (SB_FIRECRACKER_SNAPSHOT_IO_CGROUP)",
			"cgroup", l.MemoryPath)
		return clamped, capacity.NewCgroupWorkingSetProbe(cntr.CgroupRoot, l, probe), nil
	}
	return clamped, capacity.NewCgroupMemProbe(cntr.CgroupRoot, l, probe), nil
}

// withHostOverrides applies the operator's SB_HOST_CPU_CORES and
// SB_HOST_MEMORY_MB after the cgroup's numbers, and they win. A CPU
// override also clears the cgroup's fraction (HostInfo.CPUs), which the
// budget would otherwise count instead of the operator's cores.
func withHostOverrides(cfg config.Config, host capacity.HostInfo) capacity.HostInfo {
	if cfg.HostCPUCoresOverride > 0 {
		host.CPUCores, host.CPUs = cfg.HostCPUCoresOverride, 0
	}
	if cfg.HostMemoryMBOverride > 0 {
		host.MemoryTotalMB = cfg.HostMemoryMBOverride
	}
	return host
}
