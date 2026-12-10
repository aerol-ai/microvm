package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

func TestCapacityRequestFromSandboxIncludesAllPlacementAxes(t *testing.T) {
	sb := &models.Sandbox{
		CPU:      2,
		MemoryMB: 4096,
		DiskGB:   50,
		Runtime:  "gvisor",
		GPUs:     &models.GPURequest{Vendor: models.GPUVendorNVIDIA, Count: 2},
	}

	got := capacityRequestFromSandbox(sb)

	if got.CPU != 2 || got.MemoryMB != 4096 || got.DiskGB != 50 || got.Runtime != "gvisor" || got.GPUs != 2 || got.GPUVendor != "nvidia" {
		t.Fatalf("capacity request = %+v, want all CPU/memory/disk/runtime/GPU axes populated", got)
	}
}

func TestCapacityRequestFirecrackerOverlayCountsAsDisk(t *testing.T) {
	create := capacityRequestFromCreate(models.CreateSandboxRequest{
		CPU: 1, MemoryMB: 512, DiskGB: 5,
		Runtime:       models.RuntimeFirecracker,
		OverlaySizeGB: 20,
	})
	if create.DiskGB != 25 {
		t.Fatalf("create capacity DiskGB = %d, want 25", create.DiskGB)
	}

	sb := &models.Sandbox{
		CPU: 1, MemoryMB: 512, DiskGB: 5,
		Runtime:       models.RuntimeFirecracker,
		OverlaySizeGB: 20,
	}
	got := capacityRequestFromSandbox(sb)
	if got.DiskGB != 25 {
		t.Fatalf("sandbox capacity DiskGB = %d, want 25", got.DiskGB)
	}

	docker := capacityRequestFromCreate(models.CreateSandboxRequest{
		CPU: 1, MemoryMB: 512, DiskGB: 5,
		Runtime:       models.RuntimeDocker,
		OverlaySizeGB: 20,
	})
	if docker.DiskGB != 5 {
		t.Fatalf("docker capacity DiskGB = %d, want overlay ignored", docker.DiskGB)
	}
}

func TestCreateSandboxRejectsPureServerClusterNode(t *testing.T) {
	svc := New(
		config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		nil, nil, nil, nil, nil, nil, nil,
	)

	_, err := svc.CreateSandbox(context.Background(), models.CreateSandboxRequest{Image: "alpine"})
	if !errors.Is(err, cluster.ErrNoPlacementTarget) {
		t.Fatalf("CreateSandbox error = %v, want ErrNoPlacementTarget", err)
	}
}

func TestCreateSandboxRejectsInvalidLargeClusterTopology(t *testing.T) {
	svc := New(
		config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		nil, nil, nil, nil, nil, nil, nil,
	)
	svc.AttachCluster(&topologyCluster{
		Noop: cluster.NewNoop("node-01", "http://node-01", ""),
		members: []cluster.Member{
			{NodeID: "server-1", Role: config.NodeRoleServer, Alive: true},
			{NodeID: "server-2", Role: config.NodeRoleServer, Alive: true},
			{NodeID: "server-3", Role: config.NodeRoleServer, Alive: true},
			{NodeID: "worker-1", Role: config.NodeRoleWorker, Alive: true},
			{NodeID: "worker-2", Role: config.NodeRoleWorker, Alive: true},
			{NodeID: "worker-3", Role: config.NodeRoleWorker, Alive: true},
			{NodeID: "worker-4", Role: config.NodeRoleWorker, Alive: true},
			{NodeID: "worker-5", Role: config.NodeRoleWorker, Alive: true},
			{NodeID: "worker-6", Role: config.NodeRoleWorker, Alive: true},
			{NodeID: "ingress-1", Role: config.NodeRoleIngress, Alive: true},
			{NodeID: "edge-1", Role: "worker,ingress", Alive: true},
		},
	})

	_, err := svc.CreateSandbox(context.Background(), models.CreateSandboxRequest{Image: "alpine"})
	if !errors.Is(err, cluster.ErrInvalidTopology) {
		t.Fatalf("CreateSandbox error = %v, want ErrInvalidTopology", err)
	}
}

func TestClusterTopologyRequiresShardAwareIngressForLargeIngressTier(t *testing.T) {
	members := []cluster.Member{
		{NodeID: "server-1", Role: config.NodeRoleServer, Alive: true},
		{NodeID: "server-2", Role: config.NodeRoleServer, Alive: true},
		{NodeID: "server-3", Role: config.NodeRoleServer, Alive: true},
		{NodeID: "worker-1", Role: config.NodeRoleWorker, Alive: true},
		{NodeID: "worker-2", Role: config.NodeRoleWorker, Alive: true},
		{NodeID: "worker-3", Role: config.NodeRoleWorker, Alive: true},
	}
	for i := 0; i < cluster.MaxReplicatedIngressRouteNodes+1; i++ {
		members = append(members, cluster.Member{
			NodeID: fmt.Sprintf("ingress-%02d", i),
			Role:   config.NodeRoleIngress,
			Alive:  true,
		})
	}

	svc := New(
		config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		nil, nil, nil, nil, nil, nil, nil,
	)
	svc.AttachCluster(&topologyCluster{Noop: cluster.NewNoop("worker-1", "http://worker-1", ""), members: members})

	err := svc.ClusterTopologyError()
	if !errors.Is(err, cluster.ErrInvalidTopology) {
		t.Fatalf("ClusterTopologyError = %v, want ErrInvalidTopology", err)
	}
	if clusterTopologyOK.Value() != 0 {
		t.Fatalf("aerolvm_cluster_topology_ok = %d during a violation, want 0 (the alert reads this)", clusterTopologyOK.Value())
	}

	svc.cfg.ClusterShardAwareIngress = true
	if err := svc.ClusterTopologyError(); err != nil {
		t.Fatalf("ClusterTopologyError with shard-aware ingress = %v, want nil", err)
	}
	if clusterTopologyOK.Value() != 1 {
		t.Fatalf("aerolvm_cluster_topology_ok = %d once the opt-in is set, want 1", clusterTopologyOK.Value())
	}
}

type topologyCluster struct {
	*cluster.Noop
	members []cluster.Member
}

func (c *topologyCluster) Members() []cluster.Member {
	return c.members
}

func (c *topologyCluster) LocalMembers() []cluster.Member { return c.Members() }

// A large cluster with a mixed-role node: the create's refusal and the
// health page count the node and name none (both reach callers who must not
// see node names), and the reconcile loop's line names it for the operator.
func TestInvalidTopologyNamesMixedNodesOnlyInTheLog(t *testing.T) {
	svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{managed: map[string]*models.SandboxRuntimeState{}})
	var logs bytes.Buffer
	svc.logger = slog.New(slog.NewTextHandler(&logs, nil))
	svc.cfg.EnableCluster = true
	svc.AttachCluster(&topologyCluster{
		Noop: cluster.NewNoop("node-01", "http://node-01", ""),
		members: []cluster.Member{
			{NodeID: "server-1", Role: config.NodeRoleServer, Alive: true},
			{NodeID: "server-2", Role: config.NodeRoleServer, Alive: true},
			{NodeID: "server-3", Role: config.NodeRoleServer, Alive: true},
			{NodeID: "worker-1", Role: config.NodeRoleWorker, Alive: true},
			{NodeID: "worker-2", Role: config.NodeRoleWorker, Alive: true},
			{NodeID: "worker-3", Role: config.NodeRoleWorker, Alive: true},
			{NodeID: "worker-4", Role: config.NodeRoleWorker, Alive: true},
			{NodeID: "worker-5", Role: config.NodeRoleWorker, Alive: true},
			{NodeID: "worker-6", Role: config.NodeRoleWorker, Alive: true},
			{NodeID: "ingress-1", Role: config.NodeRoleIngress, Alive: true},
			{NodeID: "edge-hybrid-7", Role: "worker,ingress", Alive: true},
		},
	})
	ctx := context.Background()

	err := svc.ClusterTopologyError()
	if !errors.Is(err, cluster.ErrInvalidTopology) || !strings.Contains(err.Error(), "mixed=1") || strings.Contains(err.Error(), "edge-hybrid-7") {
		t.Fatalf("ClusterTopologyError = %v, want the count and no node id", err)
	}
	health, herr := svc.Health(ctx)
	if herr != nil || health.ClusterTopology == "" || strings.Contains(health.ClusterTopology, "edge-hybrid-7") {
		t.Fatalf("Health = %+v (%v), want the topology error without the node id", health.ClusterTopology, herr)
	}
	if rerr := svc.Reconcile(ctx); rerr != nil {
		t.Fatalf("Reconcile: %v", rerr)
	}
	if !strings.Contains(logs.String(), "cluster topology violation") || !strings.Contains(logs.String(), "mixed_nodes=edge-hybrid-7") {
		t.Fatalf("log = %q, want the topology line naming edge-hybrid-7", logs.String())
	}
}
