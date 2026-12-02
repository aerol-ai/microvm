package daemon

import (
	"context"
	"log/slog"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/pool/dockerpool"
	"github.com/aerol-ai/microvm/internal/pool/kubepodpool"
	"github.com/aerol-ai/microvm/internal/runtime/kubepod"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// parkedSweepEvery is how often a pod-mode worker with no warm pool looks
// for the parked pods of a run that had one (kubepod SweepParked): an
// in-memory pass over the watch's view, no API call.
const parkedSweepEvery = 30 * time.Second

// wireKubepodWarmPool starts pod mode's warm pool on d
// (SB_KUBEPOD_POOL_ENABLED; plans/security-gaps-m1-m4.md §6.2 "Warm pool",
// M4 PR 9), and returns it; nil, with nothing started, when it is off.
//
// It is the containerd pool's pattern (containerd_warm_wiring.go): the
// dockerpool queue and refill ticker, each parked pod holding a park:<slot>
// capacity reservation (capacity.ParkGate) that a create reclaims when the
// node is full, and that a claim hands to the sandbox. Each parked pod
// reserves its own size (kubepodpool.ShapeOf): pod mode keys by size.
//
// Boot cost: no API call here. The refill parks in the background.
func wireKubepodWarmPool(ctx context.Context, cfg config.Config, logger *slog.Logger, d *kubepod.Driver, svc *service.Service, admitter *capacity.Admitter) *kubepodpool.Pool {
	p := cfg.Kubepod.Pool
	if !p.Enabled || d == nil {
		return nil
	}
	pool := kubepodpool.New(logger)
	pool.SetDefaultDepth(p.Depth)
	pool.SetMaxImages(p.MaxImages)
	pool.SetIdleTTL(p.IdleTTL)

	runtime := d.DefaultRuntime()
	// Pinned images park at the size a create that names none gets, and
	// with the create policy's non-root rule as it is now; a create of
	// another size or rule teaches the pool its own kind on a miss.
	pinReq := models.CreateSandboxRequest{
		CPU: models.DefaultCPU, MemoryMB: models.DefaultMemoryMB, DiskGB: models.DefaultDiskGB,
		RequireNonRootUser: svc.NonRootRequired(runtime),
	}
	def := kubepodpool.ShapeOf(kubepodpool.KeyOf(pinReq, runtime))
	gate := &capacity.ParkGate{
		Admitter:   admitter,
		GuardShape: capacity.Request{CPU: def.CPU, MemoryMB: def.MemoryMB, DiskGB: def.DiskGB, Runtime: def.Runtime},
	}
	pool.SetParkReleaser(gate.ReleasePark)
	pool.SetParkReadyNotifier(gate.MarkParkReady)
	if admitter != nil {
		admitter.AddParkReclaimer(pool.Reclaim)
	}
	var gw kubepod.ParkGateway
	if cfg.PodEgress() {
		// Each parked pod's address is held shut at the egress gateway.
		gw = svc
	}
	d.SetWarmPool(pool, gw)
	for _, image := range p.Images {
		req := pinReq
		req.Image = image
		pool.PinTarget(kubepodpool.KeyOf(req, runtime))
	}
	spawner := d.WarmSpawner()
	pool.SetSpawner(spawner)
	start := cfg.Kubepod.StartTimeout
	if start <= 0 {
		start = 3 * time.Minute
	}
	refill := dockerpool.RefillConfig{
		RefillInterval: p.RefillInterval,
		// A park waits for its pod to run (scheduling and the image pull),
		// then holds its address and proves it.
		SpawnTimeout: start + 30*time.Second,
		IdleTTL:      p.IdleTTL,
		ParkShape:    def,
		ShapeOf:      kubepodpool.ShapeOf,
	}
	go dockerpool.RunRefill(ctx, pool, refill, spawner, gate, logger)
	logger.Info("pod mode: warm pool on",
		"depth", p.Depth, "images", p.Images, "max_images", p.MaxImages, "idle_ttl", p.IdleTTL,
		"refill_interval", p.RefillInterval, "runtime", runtime, "egress_gateway", gw != nil)
	return pool
}
