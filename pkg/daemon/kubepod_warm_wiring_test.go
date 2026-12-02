package daemon

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/pool/kubepodpool"
	"github.com/aerol-ai/microvm/internal/runtime/kubepod"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

func TestWireKubepodWarmPool(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	newDriver := func(t *testing.T, cfg config.Config) *kubepod.Driver {
		t.Helper()
		d, err := kubepod.New(kubepod.Config{
			Namespace: cfg.Kubepod.Namespace, WorkerID: cfg.NodeID, RuntimeClasses: cfg.Kubepod.RuntimeClasses,
			ToolboxImage: cfg.Kubepod.ToolboxImage, SpecDir: cfg.Kubepod.SpecDir, WorkerCAConfigMap: cfg.Kubepod.WorkerCAConfigMap,
			ClientCertificate: certOf(t, cfg),
		}, fakeKubeAPI(t), logger)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}

	t.Run("off: nothing", func(t *testing.T) {
		cfg := podModeConfig(t)
		if pool := wireKubepodWarmPool(context.Background(), cfg, logger, newDriver(t, cfg), nil, nil); pool != nil {
			t.Fatal("a pool with the setting off")
		}
		cfg.Kubepod.Pool.Enabled = true
		if pool := wireKubepodWarmPool(context.Background(), cfg, logger, nil, nil, nil); pool != nil {
			t.Fatal("a pool with no driver")
		}
	})

	t.Run("on: pins, capacity, refill", func(t *testing.T) {
		cfg := podModeConfig(t)
		cfg.Kubepod.EgressService = "10.96.0.40"
		cfg.Kubepod.Pool = config.KubepodPool{Enabled: true, Depth: 1, MaxImages: 4, RefillInterval: 5 * time.Millisecond, Images: []string{"python:3.12"}}
		d := newDriver(t, cfg)
		admitter := capacity.New(
			capacity.HostInfo{CPUCores: 8, MemoryTotalMB: 16384, DiskTotalGB: 100, SupportedRuntimes: []string{models.RuntimeGvisor}},
			capacity.Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1, DiskReservationRatio: 1},
			nil,
		)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		pool := wireKubepodWarmPool(ctx, cfg, logger, d, newTestServiceForWiring(t, cfg), admitter)
		if pool == nil {
			t.Fatal("no pool")
		}
		want := kubepodpool.KeyOf(models.CreateSandboxRequest{Image: "python:3.12", CPU: models.DefaultCPU, MemoryMB: models.DefaultMemoryMB, DiskGB: models.DefaultDiskGB}, models.RuntimeGvisor)
		targets := pool.ListTargets()
		if len(targets) != 1 || targets[0].KeyString() != want.KeyString() {
			t.Fatalf("pinned = %+v, want %+v", targets, want)
		}
		// The fake API refuses every pod: the refill runs, and its parks fail.
		deadline := time.Now().Add(5 * time.Second)
		for pool.Metrics().Stats().SpawnFail == 0 {
			if time.Now().After(deadline) {
				t.Fatal("the refill never ran")
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
}

func certOf(t *testing.T, cfg config.Config) func() (*tls.Certificate, error) {
	t.Helper()
	cert := &certReloader{certFile: cfg.Kubepod.ClientCertFile, keyFile: cfg.Kubepod.ClientKeyFile}
	return func() (*tls.Certificate, error) { return cert.GetCertificate(nil) }
}
