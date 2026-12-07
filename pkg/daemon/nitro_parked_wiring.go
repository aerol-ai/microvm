package daemon

import (
	"context"
	"expvar"
	"fmt"
	"log/slog"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// nitroParkedPool is the Firecracker driver's parked pool (internal/runtime/
// firecracker nitro_park.go) as the boot wiring drives it.
type nitroParkedPool interface {
	SweepNitroParked(ctx context.Context) int
	SetNitroParkGate(ready func() error)
	NetRulesEnabled() bool
	StartNitroParkedPool(ctx context.Context, entries []config.NitroParkedPoolEntry, interval time.Duration) error
	StopNitroParkedPool(ctx context.Context) int
}

// metricNitroParkOff is 1 while SB_FIRECRACKER_NITRO_PARKED_POOL is set but
// the pool is off because the guest firewall did not come up at start.
var metricNitroParkOff = expvar.NewInt("aerolvm_nitro_pool_off")

// nitroParkNetwork answers whether the node's egress deny floor and node
// guard are installed for Firecracker guests (*service.Service).
type nitroParkNetwork interface {
	NitroParkNetworkReady() error
}

// nitroParkedDrainWait bounds the shutdown's wait for parked VMs to end.
const nitroParkedDrainWait = 15 * time.Second

// wireNitroParkedPool runs on a Nitro node only: a KVM node has no parked
// pool and none of this runs there. It first frees what an earlier
// sandboxd's parked VMs left (their TAP slots, their addresses' park block
// and their run dirs; nothing when none were parked; and, with no guest
// firewall on this start, no slot: it cannot clear their addresses, so it
// holds them, in aerolvm_nitro_pool_stuck), then starts the pool
// when SB_FIRECRACKER_NITRO_PARKED_POOL lists shapes. stop ends the parked
// VMs at shutdown; it is never nil.
//
// The pool is started here, before the daemon installs the egress deny
// floor and the node guard (wireEgressOperator, wireNodeGuard), but boots
// no VM until net reports both installed: the gate is wired first, and the
// driver refuses to start a pool without one. A gate, not a later spot in
// Run, so it holds on every boot of the pool, not only the first (a floor
// the supervisor finds broken later stops new parked boots too), and no
// reordering of Run can open it.
func wireNitroParkedPool(ctx context.Context, cfg config.Config, logger *slog.Logger, pool nitroParkedPool, net nitroParkNetwork) (stop func(), err error) {
	stop = func() {}
	if cfg.FirecrackerBackend != config.FirecrackerBackendNitro {
		return stop, nil
	}
	pool.SweepNitroParked(ctx)
	if len(cfg.FirecrackerNitroParkedPool) == 0 {
		return stop, nil
	}
	// The config refuses the pool with SB_ENABLE_NETWORK_RULES=false. A
	// firewall that failed to come up at start (wireFirecrackerEgress, not
	// fatal) leaves the node without one too: it then runs without the
	// pool, as nothing could hold a parked VM shut, rather than not at all.
	// Its creates boot cold, and those with an egress policy are refused
	// (501) as on any node without the firewall.
	if !pool.NetRulesEnabled() {
		metricNitroParkOff.Set(1)
		logger.Error("firecracker nitro parked pool: OFF; the guest firewall did not come up at start, so no VM can be parked shut; creates boot cold (aerolvm_nitro_pool_off=1)",
			"shapes", len(cfg.FirecrackerNitroParkedPool))
		return stop, nil
	}
	metricNitroParkOff.Set(0)
	pool.SetNitroParkGate(net.NitroParkNetworkReady)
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
