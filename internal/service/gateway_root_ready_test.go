package service

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
)

// A new cell's worker takes no traffic and no placement until it pins the
// gateways' root and holds an approval key; then it latches, and a later
// empty mount does not take it out (#2467).
func TestWorkerWaitsForTheGatewayRoot(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	rc.st.setGateways(gw)
	var logs syncBuffer
	rc.worker.logger = slog.New(slog.NewTextHandler(&logs, nil))
	rc.workerRoots.set(func(f *rootConfigMap) { f.lag = true }) // kubelet has not synced the worker's mount
	gw.gatewaySigningPass(context.Background())

	// The root is in the ConfigMap, not yet in the worker's mount.
	reason := rc.worker.gatewayRootWait()
	if !strings.Contains(reason, "pins no gateway root yet") {
		t.Fatalf("with an empty mount: %q", reason)
	}
	if snap := rc.worker.Capacity(); snap.CanAdmit || !slices.Contains(snap.Reasons, reason) {
		t.Fatalf("heartbeat with an empty mount: can_admit %v, reasons %q", snap.CanAdmit, snap.Reasons)
	}

	// The mount catches up. The approval keys come with the read the
	// check starts; many callers at once (probes and heartbeats) log the
	// latch once.
	rc.workerRoots.sync()
	var wg sync.WaitGroup
	deadline := time.Now().Add(15 * time.Second)
	var waits []string
	var mu sync.Mutex
	for range 8 {
		wg.Go(func() {
			for {
				r := rc.worker.gatewayRootWait()
				if r == "" || time.Now().After(deadline) {
					mu.Lock()
					waits = append(waits, r)
					mu.Unlock()
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		})
	}
	wg.Wait()
	for _, r := range waits {
		if r != "" {
			t.Fatalf("still waiting after the mount caught up: %q", r)
		}
	}
	if n := strings.Count(logs.String(), "it reports ready and takes placements now"); n != 1 {
		t.Fatalf("logged the latch %d times:\n%s", n, logs.String())
	}
	if snap := rc.worker.Capacity(); !snap.CanAdmit || len(snap.Reasons) != 0 {
		t.Fatalf("heartbeat once ready: can_admit %v, reasons %q", snap.CanAdmit, snap.Reasons)
	}

	// Latched: a mount that goes empty later does not take it out.
	if err := os.WriteFile(rc.workerRoots.mount, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if roots := rc.worker.gatewayRoots(); len(roots) != 0 {
		t.Fatalf("the emptied mount still lists %d roots", len(roots))
	}
	if r := rc.worker.gatewayRootWait(); r != "" {
		t.Fatalf("after the latch: %q", r)
	}
}

// The root pinned but no approval key yet: the worker still waits.
func TestWorkerWaitsForAnApprovalKey(t *testing.T) {
	rc := newRemoteCell(t)
	gw := rc.gateway("gw-1")
	// The pass publishes the root to the mounts. Then neither the cell
	// nor a gateway has a key for the worker's read.
	gw.gatewaySigningPass(context.Background())
	rc.st.setRecord(cluster.GatewayKeys{})
	rc.st.setGateways()
	if roots := rc.worker.gatewayRoots(); len(roots) != 1 {
		t.Fatalf("the worker pins %d roots", len(roots))
	}
	for i := 0; i < 3; i++ {
		if r := rc.worker.gatewayRootWait(); !strings.Contains(r, "holds no gateway approval key yet") {
			t.Fatalf("with a root and no key: %q", r)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if rc.worker.gatewayRootReady.ready.Load() {
		t.Fatal("latched with no approval key")
	}
}

// Only a remote cell's worker that mounts the root waits. A gateway, a
// machine-install remote worker (no root file), a flat cluster's worker
// and a single node never do, and read no file for it.
func TestGatewayRootWaitOnlyOnARemoteWorker(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "roots")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "no-such-file")
	for _, tc := range []struct {
		name  string
		cfg   config.Config
		gated bool
	}{
		{name: "remote worker", gated: true,
			cfg: config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker, ClusterOrchestratorRemote: true, GatewayRootFile: empty}},
		{name: "remote worker, mount not there yet", gated: true,
			cfg: config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker, ClusterOrchestratorRemote: true, GatewayRootFile: missing}},
		{name: "remote gateway",
			cfg: config.Config{EnableCluster: true, NodeRole: config.NodeRoleIngress, ClusterOrchestratorRemote: true, GatewayRootFile: empty}},
		{name: "remote worker with no root file",
			cfg: config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker, ClusterOrchestratorRemote: true, GatewayRootFile: " "}},
		{name: "flat cluster worker",
			cfg: config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker, GatewayRootFile: empty}},
		{name: "single node",
			cfg: config.Config{GatewayRootFile: empty}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := testTokenService(t, time.Hour)
			s.cfg = tc.cfg
			var logs bytes.Buffer
			s.logger = slog.New(slog.NewTextHandler(&logs, nil))
			got := s.gatewayRootWait()
			if (got != "") != tc.gated || s.gatewayRootGated() != tc.gated {
				t.Fatalf("gatewayRootWait = %q, gated %v; want gated %v", got, s.gatewayRootGated(), tc.gated)
			}
			if !tc.gated && logs.Len() != 0 {
				t.Fatalf("a node that does not wait logged:\n%s", logs.String())
			}
		})
	}
}

// syncBuffer is a bytes.Buffer many goroutines may log to.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}
