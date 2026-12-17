package daemon

import (
	"log/slog"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
)

// podModeCapacity is a pod-mode worker's capacity (M4 PR 10). Its sandboxes
// are pods the cluster schedules on other machines, so nothing about the
// worker pod's own machine says whether one more fits:
//
//   - the live memory floor and the disk floor read the worker's machine
//     and its state volume, and are off (no memory probe here; the caller
//     wires no disk probe), and so is the Firecracker RSS watermark;
//   - with a quota (SB_KUBEPOD_QUOTA_*: the operator sets it from the
//     pool's quota) the worker reports the quota as its capacity, and the
//     quota is the whole budget: no reservation share is held back and
//     nothing is over-provisioned. Each sandbox pod asks for its CPU and
//     memory as requests equal to limits, so a budget over the quota would
//     only make pods the cluster cannot schedule.
//
// Parked warm-pool pods are real pods too: each holds a park reservation
// in the admitter, against the same budget, and a create takes one back
// when the worker is full (capacity.ParkReclaimer), as with the containerd
// pool. Without a quota the machine's numbers and the configured ratios
// stay as they were (single-node pod mode). Every other engine is
// unchanged.
func podModeCapacity(cfg config.Config, logger *slog.Logger, host capacity.HostInfo, limits capacity.Limits, probe capacity.MemProbe) (capacity.HostInfo, capacity.Limits, capacity.MemProbe) {
	if !cfg.PodMode() {
		return host, limits, probe
	}
	limits.MemoryFloorRatio = 0
	limits.DiskFloorRatio = 0
	limits.RSSWatermarkRatio = 0
	k := cfg.Kubepod
	if k.HasQuota() {
		host.CPUCores, host.CPUs = k.QuotaCPU, 0 // the quota, not a cgroup's fraction
		host.MemoryTotalMB = k.QuotaMemoryMB
		limits.CPUReservationRatio = 1
		limits.MemoryReservationRatio = 1
		limits.CPUOverProvisionFactor = 1
		limits.MemoryOverProvisionFactor = 1
	}
	if logger != nil {
		logger.Info("pod mode: capacity is what the worker may place, not its own machine",
			"quota", k.HasQuota(), "cpu_cores", host.CPUCores, "memory_mb", host.MemoryTotalMB,
			"memory_floor", "off", "disk_floor", "off")
	}
	return host, limits, nil
}
