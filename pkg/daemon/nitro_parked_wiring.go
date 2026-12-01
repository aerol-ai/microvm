package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// nitroParkedPool is the Firecracker driver's parked pool (internal/runtime/
// firecracker nitro_park.go) as the boot wiring drives it.
type nitroParkedPool interface {
	SweepNitroParked(ctx context.Context) int
	StartNitroParkedPool(ctx context.Context, entries []config.NitroParkedPoolEntry, interval time.Duration) error
	StopNitroParkedPool(ctx context.Context) int
}

// nitroParkedDrainWait bounds the shutdown's wait for parked VMs to end.
const nitroParkedDrainWait = 15 * time.Second

// wireNitroParkedPool runs on a Nitro node only: a KVM node has no parked
// pool and none of this runs there. It first frees what an earlier
// sandboxd's parked VMs left (their TAP slots and run dirs; nothing when
// none were parked), then starts the pool when
// SB_FIRECRACKER_NITRO_PARKED_POOL lists shapes. stop ends the parked VMs
// at shutdown; it is never nil.
func wireNitroParkedPool(ctx context.Context, cfg config.Config, logger *slog.Logger, pool nitroParkedPool) (stop func(), err error) {
	stop = func() {}
	if cfg.FirecrackerBackend != config.FirecrackerBackendNitro {
		return stop, nil
	}
	pool.SweepNitroParked(ctx)
	if len(cfg.FirecrackerNitroParkedPool) == 0 {
		return stop, nil
	}
	if err := pool.StartNitroParkedPool(ctx, cfg.FirecrackerNitroParkedPool, cfg.FirecrackerNitroParkedPoolRefillInterval); err != nil {
		return nil, fmt.Errorf("firecracker nitro parked pool: %w", err)
	}
	count := 0
	for _, e := range cfg.FirecrackerNitroParkedPool {
		count += e.Count
	}
	logger.Info("firecracker nitro parked pool enabled", "shapes", len(cfg.FirecrackerNitroParkedPool), "vms", count,
		"refill_interval", cfg.FirecrackerNitroParkedPoolRefillInterval)
	return func() {
		drainCtx, cancel := context.WithTimeout(context.Background(), nitroParkedDrainWait)
		defer cancel()
		if n := pool.StopNitroParkedPool(drainCtx); n > 0 {
			logger.Info("firecracker nitro parked pool drained on shutdown", "vms", n)
		}
	}, nil
}
