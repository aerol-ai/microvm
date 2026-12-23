package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	cntr "github.com/aerol-ai/microvm/internal/runtime/containerd"
	"github.com/aerol-ai/microvm/pkg/capacity"
)

type slotProviderRecorder struct {
	fn func() []capacity.SlotPool
}

func (r *slotProviderRecorder) SetLocalSlotPoolsProvider(fn func() []capacity.SlotPool) { r.fn = fn }

func TestRegisterSlotPoolsProvider(t *testing.T) {
	pools := func(context.Context) []capacity.SlotPool {
		return []capacity.SlotPool{{Name: capacity.SlotPoolContainerNetns, Free: 7}}
	}
	worker := config.Config{NodeRole: config.NodeRoleWorker}

	rec := &slotProviderRecorder{}
	registerSlotPoolsProvider(worker, rec, pools)
	if rec.fn == nil || rec.fn()[0].Free != 7 {
		t.Fatal("a worker's cluster client must get the slot pool provider")
	}

	server := &slotProviderRecorder{}
	registerSlotPoolsProvider(config.Config{NodeRole: config.NodeRoleServer}, server, pools)
	if server.fn != nil {
		t.Fatal("a node that cannot own sandboxes has no pools to advertise")
	}
	// A client without the hook and a nil source are both left alone.
	registerSlotPoolsProvider(worker, struct{}{}, pools)
	none := &slotProviderRecorder{}
	registerSlotPoolsProvider(worker, none, nil)
	if none.fn != nil {
		t.Fatal("nil pool source must not register a provider")
	}
}

type pushSourceRecorder struct {
	fn func() capacity.Snapshot
}

func (r *pushSourceRecorder) SetCapacityPushSource(fn func() capacity.Snapshot) { r.fn = fn }

// Only a worker behind the link pushes its capacity; everything else is
// pulled, or owns no sandboxes.
func TestRegisterCapacityPushSource(t *testing.T) {
	snap := func() capacity.Snapshot { return capacity.Snapshot{HostCPUCores: 8} }
	remote := func(role string) config.Config {
		return config.Config{NodeRole: role, ClusterOrchestratorRemote: true}
	}
	for _, tc := range []struct {
		name string
		cfg  config.Config
		src  func() capacity.Snapshot
		want bool
	}{
		{"remote worker", remote(config.NodeRoleWorker), snap, true},
		{"remote gateway and worker", remote("ingress,worker"), snap, true},
		{"remote gateway", remote(config.NodeRoleIngress), snap, false},
		{"flat worker", config.Config{NodeRole: config.NodeRoleWorker}, snap, false},
		{"no source", remote(config.NodeRoleWorker), nil, false},
	} {
		rec := &pushSourceRecorder{}
		registerCapacityPushSource(tc.cfg, rec, tc.src)
		if got := rec.fn != nil; got != tc.want || (got && rec.fn().HostCPUCores != 8) {
			t.Fatalf("%s: registered = %v, want %v", tc.name, got, tc.want)
		}
	}
	registerCapacityPushSource(remote(config.NodeRoleWorker), struct{}{}, snap) // no hook: left alone
}

// A pool bigger than one bridge can hold is a configuration the operator
// must hear about at boot: the slots past 1023 can never be realized.
func TestWireContainerdNativeNetnsPoolWarnsPastBridgeLimit(t *testing.T) {
	for _, tc := range []struct {
		size int
		warn bool
	}{{maxBridgePorts, false}, {maxBridgePorts + 1, true}} {
		var buf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&buf, nil))
		cfg := config.Config{
			ContainerEngine:                  "containerd",
			ContainerdNativeNetnsPoolEnabled: true,
			ContainerdNetnsPoolDepth:         4,
			ContainerdNetnsPoolSize:          tc.size,
		}
		driver := cntr.New(cntr.FromDaemonConfig(cfg), nil, testLogger())
		// Empty CNI paths fail the wiring after the warning and the seed.
		if pool, err := wireContainerdNativeNetnsPool(context.Background(), cfg, logger, openDaemonTestStore(t), driver); err == nil {
			if pool != nil {
				pool.Stop()
			}
			t.Fatal("want cni config error (empty CNI paths)")
		}
		if got := strings.Contains(buf.String(), "bridge_port_limit"); got != tc.warn {
			t.Fatalf("size %d: warned=%t, want %t; log=%s", tc.size, got, tc.warn, buf.String())
		}
	}
}

type snapshotFormatRecorder struct {
	fn func() string
}

func (r *snapshotFormatRecorder) SetLocalSnapshotFormatProvider(fn func() string) { r.fn = fn }

// A worker with Firecracker on overlays its snapshot format on its own
// lease, as /v1/capacity does for peers. A server, a worker without
// Firecracker, a client without the hook and a nil source are left alone.
func TestRegisterSnapshotFormatProvider(t *testing.T) {
	format := func() string { return "v9.0.0" }
	worker := config.Config{NodeRole: config.NodeRoleWorker, EnableFirecracker: true}
	rec := &snapshotFormatRecorder{}
	registerSnapshotFormatProvider(worker, rec, format)
	if rec.fn == nil || rec.fn() != "v9.0.0" {
		t.Fatal("a Firecracker worker's cluster client must get the snapshot format provider")
	}
	for name, cfg := range map[string]config.Config{
		"a server":                     {NodeRole: config.NodeRoleServer, EnableFirecracker: true},
		"a worker without Firecracker": {NodeRole: config.NodeRoleWorker},
	} {
		none := &snapshotFormatRecorder{}
		registerSnapshotFormatProvider(cfg, none, format)
		if none.fn != nil {
			t.Fatalf("%s got a snapshot format provider", name)
		}
	}
	registerSnapshotFormatProvider(worker, struct{}{}, format)
	none := &snapshotFormatRecorder{}
	registerSnapshotFormatProvider(worker, none, nil)
	if none.fn != nil {
		t.Fatal("a nil format source must not register a provider")
	}
}
