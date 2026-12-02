// Package kubepodpool is pod mode's warm pool (plans/security-gaps-m1-m4.md
// §6.2, "Warm pool"): sandbox pods made ahead of demand, each one running
// toolboxd parked, waiting for a create to adopt it. The queue is
// dockerpool's, as the containerd pool's is; what is pod mode's own is the
// spawner and the claim (internal/runtime/kubepod warm.go).
//
// A pod cannot change its image, RuntimeClass, size or non-root rule once
// it runs, and a claim makes no Kubernetes write. So a parked pod serves
// only a create that would have made the same pod: the key names the
// image and runtime, and its Variant the size and the non-root rule.
package kubepodpool

import (
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/internal/pool/dockerpool"
	"github.com/aerol-ai/microvm/pkg/models"
)

type (
	Pool          = dockerpool.Pool
	ParkedSlot    = dockerpool.ParkedSlot
	Spawner       = dockerpool.Spawner
	SpawnerHandle = dockerpool.SpawnerHandle
	Key           = dockerpool.Key
	ParkShape     = dockerpool.ParkShape
)

// ErrNoSlot is an empty queue for a key.
var ErrNoSlot = dockerpool.ErrNoSlot

// metrics is the pool's own series: aerolvm_kubepod_pool_hits_total,
// _misses_total, _refills_total, _orphans_total, _spawn_fails_total and
// the _parked gauge. Its events count into the shared
// aerolvm_docker_pool_* series too, as the containerd pool's do, which the
// warm-pool dashboards read.
var metrics = dockerpool.NewMetricFamily("aerolvm_kubepod_pool")

// New is an empty pod-mode warm pool.
func New(logger *slog.Logger) *Pool {
	p := dockerpool.New(logger)
	p.SetMetricFamily(metrics)
	return p
}

// Variant is what a parked pod is made with, past its image and runtime,
// that a claim cannot change: its size (CPU, memory, disk, as the pod's
// requests and limits) and whether it must run as a non-root user.
type Variant struct {
	CPUMilli int64
	MemoryMB int
	DiskGB   int
	NonRoot  bool
}

// VariantOf is the variant of a create of this size, filled in and
// rounded the way the kubepod driver renders a pod (cpuQuantity,
// memoryQuantity), so a create and the pod it would get have one key.
func VariantOf(cpu float64, memoryMB, diskGB int, nonRoot bool) Variant {
	if cpu <= 0 {
		cpu = models.DefaultCPU
	}
	milli := int64(math.Round(cpu * 1000))
	if milli < 1 {
		milli = 1
	}
	if memoryMB <= 0 {
		memoryMB = models.DefaultMemoryMB
	}
	if diskGB < 0 {
		diskGB = 0
	}
	return Variant{CPUMilli: milli, MemoryMB: memoryMB, DiskGB: diskGB, NonRoot: nonRoot}
}

// String is the key's Variant: "c1000m-m1024-d10", with "-nonroot" for a
// pod that must not run as root.
func (v Variant) String() string {
	s := fmt.Sprintf("c%dm-m%d-d%d", v.CPUMilli, v.MemoryMB, v.DiskGB)
	if v.NonRoot {
		s += "-nonroot"
	}
	return s
}

// ParseVariant reads back what String wrote, and nothing else.
func ParseVariant(s string) (Variant, error) {
	var v Variant
	rest, nonRoot := strings.CutSuffix(s, "-nonroot")
	v.NonRoot = nonRoot
	parts := strings.Split(rest, "-")
	if len(parts) != 3 {
		return v, fmt.Errorf("kubepodpool: variant %q is not c<milli>m-m<MiB>-d<GiB>", s)
	}
	num := func(p, prefix, suffix string) (int64, error) {
		n, ok := strings.CutPrefix(p, prefix)
		if ok {
			n, ok = strings.CutSuffix(n, suffix)
		}
		if !ok {
			return 0, fmt.Errorf("kubepodpool: variant %q: %q", s, p)
		}
		return strconv.ParseInt(n, 10, 64)
	}
	cpu, err := num(parts[0], "c", "m")
	if err != nil || cpu < 1 {
		return v, fmt.Errorf("kubepodpool: variant %q: bad CPU", s)
	}
	mem, err := num(parts[1], "m", "")
	if err != nil || mem < 1 || mem > math.MaxInt32 {
		return v, fmt.Errorf("kubepodpool: variant %q: bad memory", s)
	}
	disk, err := num(parts[2], "d", "")
	if err != nil || disk < 0 || disk > math.MaxInt32 {
		return v, fmt.Errorf("kubepodpool: variant %q: bad disk", s)
	}
	v.CPUMilli, v.MemoryMB, v.DiskGB = cpu, int(mem), int(disk)
	if v.String() != s {
		// Leading zeros or a sign: not a string String writes.
		return Variant{}, fmt.Errorf("kubepodpool: variant %q is not in its canonical form", s)
	}
	return v, nil
}

// KeyOf is the pool key of a create: its image, the runtime it resolves
// to, and its variant.
func KeyOf(req models.CreateSandboxRequest, runtime string) Key {
	k := dockerpool.KeyFromRequest(req, runtime)
	k.Variant = VariantOf(req.CPU, req.MemoryMB, req.DiskGB, req.RequireNonRootUser).String()
	return k
}

// ShapeOf is the capacity a slot of k holds: its variant's size, so each
// parked pod reserves what it really asks the cluster for
// (dockerpool.RefillConfig.ShapeOf). A key with no readable variant holds
// the service's default size.
func ShapeOf(k Key) ParkShape {
	v, err := ParseVariant(k.Variant)
	if err != nil {
		v = VariantOf(0, 0, models.DefaultDiskGB, false)
	}
	return ParkShape{CPU: float64(v.CPUMilli) / 1000, MemoryMB: v.MemoryMB, DiskGB: v.DiskGB, Runtime: k.Runtime}
}
