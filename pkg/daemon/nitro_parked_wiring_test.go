package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/network/tap"
	"github.com/aerol-ai/microvm/internal/service"
)

type fakeParkedPool struct {
	calls    []string
	startErr error
	entries  []config.NitroParkedPoolEntry
	interval time.Duration
	drained  int
	gate     func() error
	// noFirewall: the guest firewall did not come up.
	noFirewall bool
}

func (f *fakeParkedPool) NetRulesEnabled() bool { return !f.noFirewall }

func (f *fakeParkedPool) SweepNitroParked(context.Context) int {
	f.calls = append(f.calls, "sweep")
	return 0
}

func (f *fakeParkedPool) SetNitroParkGate(ready func() error) {
	f.calls = append(f.calls, "gate")
	f.gate = ready
}

// fakeParkNetwork is the service's answer to the pool's gate.
type fakeParkNetwork struct{ err error }

func (n fakeParkNetwork) NitroParkNetworkReady() error { return n.err }

func (f *fakeParkedPool) StartNitroParkedPool(_ context.Context, entries []config.NitroParkedPoolEntry, interval time.Duration) error {
	f.calls = append(f.calls, "start")
	f.entries, f.interval = entries, interval
	return f.startErr
}

func (f *fakeParkedPool) StopNitroParkedPool(context.Context) int {
	f.calls = append(f.calls, "stop")
	return f.drained
}

// The parked pool's boot wiring (eng review D21): a KVM node runs none of
// it; a Nitro node always frees what an earlier sandboxd's parked VMs left,
// and starts the pool only when shapes are configured, with the service's
// floor gate set first; a pool that cannot start stops the daemon;
// shutdown drains the parked VMs.
func TestWireNitroParkedPool(t *testing.T) {
	entries := []config.NitroParkedPoolEntry{{Image: "python:3.12-slim", VCPUs: 1, MemoryMB: 512, Count: 2}}
	for _, tc := range []struct {
		name     string
		backend  string
		entries  []config.NitroParkedPoolEntry
		startErr error
		// noFirewall: the guest firewall did not come up at start.
		noFirewall bool
		wantOff    int64
		wantCalls  []string // after stop() runs
		wantErr    string
		wantLog    string
	}{
		{name: "kvm node: nothing", backend: config.FirecrackerBackendKVM, entries: entries},
		{name: "nitro, pool off: the sweep only", backend: config.FirecrackerBackendNitro, wantCalls: []string{"sweep"}},
		{name: "nitro, pool on", backend: config.FirecrackerBackendNitro, entries: entries,
			wantCalls: []string{"sweep", "gate", "start", "stop"}, wantLog: "drained on shutdown"},
		{name: "nitro, the pool cannot start", backend: config.FirecrackerBackendNitro, entries: entries,
			startErr: errors.New("needs SB_TOOLBOX_BINARY_PATH"), wantCalls: []string{"sweep", "gate", "start"}, wantErr: "needs SB_TOOLBOX_BINARY_PATH"},
		{name: "nitro, the firewall did not come up: sandboxd runs without the pool", backend: config.FirecrackerBackendNitro, entries: entries,
			noFirewall: true, wantCalls: []string{"sweep"}, wantLog: "OFF; the guest firewall did not come up", wantOff: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			pool := &fakeParkedPool{startErr: tc.startErr, drained: 2, noFirewall: tc.noFirewall}
			metricNitroParkOff.Set(-1)
			cfg := config.Config{FirecrackerBackend: tc.backend, FirecrackerNitroParkedPool: tc.entries,
				FirecrackerNitroParkedPoolRefillInterval: 7 * time.Second}
			floorErr := errors.New("egress deny floor for Firecracker guests: not installed yet")
			stop, err := wireNitroParkedPool(context.Background(), cfg, slog.New(slog.NewTextHandler(&logs, nil)), pool, fakeParkNetwork{err: floorErr})
			if slices.Contains(pool.calls, "gate") && (pool.gate == nil || !errors.Is(pool.gate(), floorErr)) {
				t.Fatal("the pool's gate is not the service's answer")
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
			} else {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				stop()
			}
			if tc.backend == config.FirecrackerBackendNitro && len(tc.entries) > 0 && metricNitroParkOff.Value() != tc.wantOff {
				t.Fatalf("aerolvm_nitro_pool_off = %d, want %d", metricNitroParkOff.Value(), tc.wantOff)
			}
			if !slices.Equal(pool.calls, tc.wantCalls) {
				t.Fatalf("calls %v, want %v", pool.calls, tc.wantCalls)
			}
			if slices.Contains(pool.calls, "start") && (len(pool.entries) != 1 || pool.interval != 7*time.Second) {
				t.Fatalf("started with %+v every %s", pool.entries, pool.interval)
			}
			if tc.wantLog != "" && !strings.Contains(logs.String(), tc.wantLog) {
				t.Fatalf("logs %q lack %q", logs.String(), tc.wantLog)
			}
		})
	}
}

// The service answers the parked pool's gate.
var _ nitroParkNetwork = (*service.Service)(nil)

// Run starts the parked pool before it installs the egress deny floor and
// the node guard, so the pool must wait on the service's own record of
// both: Run hands it the service, not some other answer, and still
// installs both later on. Wherever the pool's wiring moves to, the gate
// holds (the driver refuses to start a pool without one).
func TestRunGatesTheParkedPoolOnTheNodesFloor(t *testing.T) {
	src, err := os.ReadFile("daemon.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, want := range []string{
		"wireNitroParkedPool(ctx, cfg, logger, fcDriver, svc)",
		"wireEgressOperator(ctx, cfg, svc, logger)",
		"wireNodeGuard(ctx, cfg, svc)",
	} {
		if strings.Count(text, want) != 1 {
			t.Errorf("daemon.go has %d of %q, want 1", strings.Count(text, want), want)
		}
	}
}

// The TAP pool adapter lists the parked pool's slots by owner prefix, with
// their names, so the driver can remove the TAP devices, and frees one
// only while its owner holds it under the listed TAP.
func TestFirecrackerPoolAdapter_ListOwnerPrefix(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	pool := tap.New(st)
	if err := pool.Seed(ctx, tap.SeedConfig{BaseCIDR: "172.21.0.0/29", PoolSize: 2}, time.Now()); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	adapter := &firecrackerPoolAdapter{inner: pool}
	const owner = "nitro-parked:nitropark-0123456789abcdef"
	parked, err := adapter.Allocate(ctx, owner, time.Now())
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	listed, err := adapter.ListOwnerPrefix(ctx, "nitro-parked:")
	if err != nil || len(listed) != 1 || listed[owner] == nil || listed[owner].TapName != parked.TapName {
		t.Fatalf("listed %+v err=%v, want %s under %s", listed, err, parked.TapName, owner)
	}
	if s, _ := adapter.Get(ctx, owner); s == nil {
		t.Fatal("listing freed the slot")
	}
	if _, err := adapter.ListOwnerPrefix(ctx, "sb-"); err == nil {
		t.Fatal("a prefix a sandbox ID can start with was taken")
	}
	// The sweep's free: not under another TAP name, then under its own.
	if freed, err := adapter.ReleaseIfOwned(ctx, owner, parked.TapName+"x"); err != nil || freed {
		t.Fatalf("freed=%v err=%v under the wrong TAP", freed, err)
	}
	if freed, err := adapter.ReleaseIfOwned(ctx, owner, parked.TapName); err != nil || !freed {
		t.Fatalf("freed=%v err=%v, want the slot freed", freed, err)
	}
	if s, _ := adapter.Get(ctx, owner); s != nil {
		t.Fatal("the slot is still held")
	}
}
