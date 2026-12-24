package service

import (
	"context"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// stubStaleCluster is a Noop wrapper that returns a fixed non-self owner for
// every sandbox. Used to drive reconcileStaleOwnership through its destroy
// branch without standing up a real raft node in this test.
type stubStaleCluster struct {
	*cluster.Noop
	otherNode string
	otherURL  string
}

func (s *stubStaleCluster) OwnerOf(_ string) (cluster.OwnerInfo, error) {
	return cluster.OwnerInfo{NodeID: s.otherNode, APIURL: s.otherURL, IsSelf: false}, nil
}

func (s *stubStaleCluster) AuthoritativePlacementsByIDs(_ context.Context, ids []string) (map[string]cluster.Placement, error) {
	out := make(map[string]cluster.Placement, len(ids))
	for _, id := range ids {
		out[id] = cluster.Placement{
			SandboxID: id, OwnerNodeID: s.otherNode, OwnerAPIURL: s.otherURL, IncarnationID: "inc-" + id,
		}
	}
	return out, nil
}

type recordingOwnershipCluster struct {
	*cluster.Noop
	placements map[string]cluster.Placement
	asserted   [][]cluster.LocalSandboxState
}

func (r *recordingOwnershipCluster) PlacementOf(id string) (cluster.Placement, bool) {
	p, ok := r.placements[id]
	return p, ok
}

func (r *recordingOwnershipCluster) AssertOwnership(_ context.Context, local []cluster.LocalSandboxState) error {
	cp := append([]cluster.LocalSandboxState(nil), local...)
	r.asserted = append(r.asserted, cp)
	for _, st := range local {
		r.placements[st.ID] = cluster.Placement{
			SandboxID:           st.ID,
			OwnerNodeID:         r.SelfNodeID(),
			OwnerAPIURL:         r.SelfAPIURL(),
			Spec:                st.Spec,
			ExposedPortRoutes:   st.ExposedPorts,
			ExposedPorts:        legacyPortProtocols(st.ExposedPorts),
			State:               cluster.PlacementStatePlaced,
			OwnerState:          cluster.PlacementOwnerStateActive,
			OrphanedOwnerNodeID: "",
		}
	}
	return nil
}

func legacyPortProtocols(routes map[int]cluster.ExposedPortRoute) map[int]string {
	if len(routes) == 0 {
		return nil
	}
	out := make(map[int]string, len(routes))
	for port, route := range routes {
		out[port] = route.Protocol
	}
	return out
}

func TestSpecFromSandboxPreservesFirecrackerTemplateFields(t *testing.T) {
	svc := &Service{}
	spec, err := svc.specFromSandbox(context.Background(), &models.Sandbox{
		ID:            "sb-fc-spec",
		Image:         "alpine:3.20",
		Runtime:       models.RuntimeFirecracker,
		TemplateID:    "tpl-fast",
		OverlaySizeGB: 8,
		CPU:           2,
		MemoryMB:      1024,
		DiskGB:        10,
		Env:           map[string]string{"A": "B"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if spec == nil {
		t.Fatal("specFromSandbox returned nil")
	}
	if spec.Runtime != models.RuntimeFirecracker || spec.TemplateID != "tpl-fast" || spec.OverlaySizeGB != 8 {
		t.Fatalf("spec firecracker fields = runtime:%q template:%q overlay:%d, want firecracker/tpl-fast/8",
			spec.Runtime, spec.TemplateID, spec.OverlaySizeGB)
	}
}

func TestOwnershipReplayStoppedFirecrackerClearsRecreateFailover(t *testing.T) {
	ctx := context.Background()
	svc := &Service{cfg: config.Config{EnableCluster: true}}
	recorder := &recordingOwnershipCluster{
		Noop: cluster.NewNoop("self", "http://self", ""),
		placements: map[string]cluster.Placement{
			"sb-fc-stopped": {
				SandboxID:       "sb-fc-stopped",
				OwnerNodeID:     "self",
				State:           cluster.PlacementStatePlaced,
				OwnerState:      cluster.PlacementOwnerStateActive,
				OwnerAPIURL:     "http://self",
				Spec:            &models.CreateSandboxRequest{Runtime: models.RuntimeFirecracker, TemplateID: "tpl-fast", OverlaySizeGB: 4, Failover: &models.Failover{Policy: models.FailoverPolicyRecreate}},
				ExposedPorts:    nil,
				CustomHostnames: nil,
			},
		},
	}
	svc.AttachCluster(recorder)

	now := time.Now().UTC()
	sb := &models.Sandbox{
		ID:            "sb-fc-stopped",
		Image:         "alpine:3.20",
		Status:        models.SandboxStatusStopped,
		Runtime:       models.RuntimeFirecracker,
		TemplateID:    "tpl-fast",
		OverlaySizeGB: 4,
		Failover:      &models.Failover{Policy: models.FailoverPolicyRecreate},
		CPU:           1,
		MemoryMB:      256,
		DiskGB:        1,
		Env:           map[string]string{},
		CreatedAt:     now,
		UpdatedAt:     now,
		LastActiveAt:  now,
	}
	count, err := svc.assertClusterOwnership(ctx, []*models.Sandbox{sb}, map[string]*models.SandboxRuntimeState{})
	if err != nil {
		t.Fatalf("assertClusterOwnership: %v", err)
	}
	if count != 1 || len(recorder.asserted) != 1 || len(recorder.asserted[0]) != 1 {
		t.Fatalf("asserted = %+v count=%d, want one stopped firecracker replay", recorder.asserted, count)
	}
	spec := recorder.asserted[0][0].Spec
	if spec == nil {
		t.Fatal("replayed spec is nil")
	}
	if spec.ShouldRecreateOnFailover() {
		t.Fatalf("stopped firecracker replay kept recreate failover: %+v", spec.Failover)
	}
	if spec.TemplateID != "tpl-fast" || spec.OverlaySizeGB != 4 {
		t.Fatalf("replayed firecracker fields = template:%q overlay:%d", spec.TemplateID, spec.OverlaySizeGB)
	}
}

// TestReplayReservationsThenStaleOwnershipReleasesCapacity is the boot-time
// interaction test for the rejoin-after-outage case: a node returns to find
// the cluster has reassigned one of its sandboxes to a peer. ReplayReservations
// re-Reserves capacity for the local row at boot (it can't yet know about the
// reassignment), but the next Reconcile must spot the stale ownership, destroy
// the local copy, and free the admitter so the host isn't permanently
// over-reserved by a sandbox someone else now owns.
func TestReplayReservationsThenStaleOwnershipReleasesCapacity(t *testing.T) {
	ctx := context.Background()
	svc, admitter, st := newCapacityHarness(t, nil, nil)

	// Local row for a sandbox the cluster has already reassigned to "node-b".
	const sandboxID = "sb-reassigned"
	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID:                 sandboxID,
		Image:              "ubuntu:22.04",
		Status:             models.SandboxStatusStarted,
		ContainerID:        "ctr-reassigned",
		ContainerIP:        "10.0.0.20",
		CPU:                2,
		MemoryMB:           2048,
		Runtime:            models.RuntimeDocker,
		AuditIncarnationID: "inc-" + sandboxID,
		CreatedAt:          now,
		UpdatedAt:          now,
		LastActiveAt:       now,
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// Boot step 1: ReplayReservations re-Reserves capacity for the local row.
	svc.ReplayReservations(ctx)
	if snap := admitter.Snapshot(); snap.SandboxesActive != 1 || snap.ReservedCPU != 2 {
		t.Fatalf("after replay: active=%d cpu=%v, want 1 / 2", snap.SandboxesActive, snap.ReservedCPU)
	}

	// Now attach a cluster client that reports the sandbox as owned by a peer.
	svc.AttachCluster(&stubStaleCluster{
		Noop:      cluster.NewNoop("self", "http://self", ""),
		otherNode: "node-b",
		otherURL:  "http://node-b",
	})

	// Boot step 2: first Reconcile must destroy the stale local copy and
	// release its admitter slot — otherwise capacity stays double-billed
	// across this node and the new owner forever.
	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	snap := admitter.Snapshot()
	if snap.SandboxesActive != 0 {
		t.Fatalf("admitter still holds reservation after stale destroy: %+v", snap)
	}
	if snap.ReservedCPU != 0 || snap.ReservedMemoryMB != 0 {
		t.Fatalf("admitter accounting not zeroed: cpu=%v mem=%v", snap.ReservedCPU, snap.ReservedMemoryMB)
	}
	if _, err := st.Get(ctx, sandboxID); err == nil {
		t.Fatal("local row should be deleted after stale-ownership destroy")
	}
}

func TestReconcileStaleOwnershipPreservesCurrentLifecycleSecrets(t *testing.T) {
	ctx := context.Background()
	runtime := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, runtime)
	svc.cfg.EnableCluster = true
	const sandboxID = "sb-reassigned-secrets"
	incarnationID := "inc-" + sandboxID
	peer := &stubStaleCluster{
		Noop: cluster.NewNoop("self", "http://self", ""), otherNode: "node-b", otherURL: "http://node-b",
	}
	svc.AttachCluster(peer)

	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID: sandboxID, Image: "alpine", Status: models.SandboxStatusStarted,
		Runtime: models.RuntimeDocker, ContainerID: "ctr-" + sandboxID,
		AuditIncarnationID: incarnationID, CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	handle, err := svc.putClusterSecretsForRecipientsAndIncarnation(ctx, sandboxID, models.CreateSandboxRequest{
		Env: map[string]string{"TOKEN": "must-survive"},
	}, []string{"self", "node-b"}, incarnationID)
	if err != nil {
		t.Fatal(err)
	}

	svc.reconcileStaleOwnership(ctx)
	if _, err := st.Get(ctx, sandboxID); err == nil {
		t.Fatal("stale local sandbox row was not removed")
	}
	if len(runtime.destroyIDs) != 1 || runtime.destroyIDs[0] != sandboxID {
		t.Fatalf("runtime destroys = %v", runtime.destroyIDs)
	}
	rec, err := st.GetClusterSecret(ctx, handle.Ref)
	if err != nil || rec == nil || rec.SealGeneration != handle.SealGeneration {
		t.Fatalf("active lifecycle secret was deleted: rec=%+v err=%v", rec, err)
	}
	if tomb, err := st.ClusterSecretTombGenerationForIncarnation(ctx, sandboxID, incarnationID); err != nil || tomb != 0 {
		t.Fatalf("active lifecycle was tombstoned: generation=%d err=%v", tomb, err)
	}
	if outbox, err := st.GetSecretDeleteOutboxForIncarnation(ctx, sandboxID, incarnationID); err != nil || outbox != nil {
		t.Fatalf("stale owner enqueued peer deletion: outbox=%+v err=%v", outbox, err)
	}
	opened, err := svc.provider().Open(secrets.ContextWithIncarnationID(ctx, incarnationID), sandboxID, secrets.Handle{
		Ref: handle.Ref, Version: handle.Version, SealGeneration: handle.SealGeneration,
	}, "self")
	if err != nil || opened.Env["TOKEN"] != "must-survive" {
		t.Fatalf("preserved secret cannot open: %+v err=%v", opened, err)
	}
}

// TestReconcileStaleOwnershipKeepsLocalSandboxWhenSelfOwns guards the negative
// case: a normally-owned sandbox must NOT be touched by reconcileStaleOwnership
// even when a cluster client is attached. Without this guard, every Reconcile
// would destroy every sandbox in cluster mode.
func TestReconcileStaleOwnershipKeepsLocalSandboxWhenSelfOwns(t *testing.T) {
	ctx := context.Background()
	const sandboxID = "sb-mine"
	const containerID = "ctr-mine"
	// Pre-populate the runtime's managed map so reconcile's "container gone"
	// branch does NOT fire — we want the test to isolate stale-ownership behaviour.
	svc, admitter, st := newCapacityHarness(t, map[string]*models.SandboxRuntimeState{
		sandboxID: {
			SandboxID:   sandboxID,
			ContainerID: containerID,
			ContainerIP: "10.0.0.30",
			Status:      models.SandboxStatusStarted,
		},
	}, nil)

	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID:           sandboxID,
		Image:        "ubuntu:22.04",
		Status:       models.SandboxStatusStarted,
		ContainerID:  containerID,
		ContainerIP:  "10.0.0.30",
		CPU:          1,
		MemoryMB:     1024,
		Runtime:      models.RuntimeDocker,
		CreatedAt:    now,
		UpdatedAt:    now,
		LastActiveAt: now,
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	admitter.Reserve(sandboxID, capacity.Request{CPU: 1, MemoryMB: 1024})

	// Noop cluster reports self for every id.
	svc.AttachCluster(cluster.NewNoop("self", "http://self", ""))

	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if _, err := st.Get(ctx, sandboxID); err != nil {
		t.Fatalf("self-owned sandbox was destroyed by reconcileStaleOwnership: %v", err)
	}
	if snap := admitter.Snapshot(); snap.SandboxesActive != 1 {
		t.Fatalf("admitter lost the reservation: %+v", snap)
	}
}

func TestReconcileBackfillsMissingPlacementForManagedLocalSandbox(t *testing.T) {
	ctx := context.Background()
	const sandboxID = "sb-local-missing-placement"
	const containerID = "ctr-local-missing-placement"
	svc, _, st := newCapacityHarness(t, map[string]*models.SandboxRuntimeState{
		sandboxID: {
			SandboxID:   sandboxID,
			ContainerID: containerID,
			ContainerIP: "10.0.0.41",
			Status:      models.SandboxStatusStarted,
		},
	}, nil)
	svc.cfg.EnableCluster = true
	// A fresh row with no placement is placed only when the post-delete
	// grace proves it was never deleted (settleUnplacedRow); 1h is the
	// SB_AUDIT_DELETED_GRACE default.
	svc.cfg.AuditDeletedGrace = time.Hour
	recorder := &recordingOwnershipCluster{
		Noop:       cluster.NewNoop("self", "http://self", ""),
		placements: map[string]cluster.Placement{},
	}
	svc.AttachCluster(recorder)

	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID:           sandboxID,
		Image:        "ubuntu:22.04",
		Status:       models.SandboxStatusStarted,
		ContainerID:  containerID,
		ContainerIP:  "10.0.0.41",
		CPU:          1,
		MemoryMB:     1024,
		Runtime:      models.RuntimeDocker,
		CreatedAt:    now,
		UpdatedAt:    now,
		LastActiveAt: now,
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("first Reconcile: %v", err)
	}
	if len(recorder.asserted) != 1 || len(recorder.asserted[0]) != 1 {
		t.Fatalf("AssertOwnership calls = %+v, want one local sandbox replay", recorder.asserted)
	}
	if got := recorder.asserted[0][0]; got.ID != sandboxID || got.Spec == nil || got.Spec.Image != "ubuntu:22.04" {
		t.Fatalf("replayed state = %+v", got)
	}

	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("second Reconcile: %v", err)
	}
	if len(recorder.asserted) != 1 {
		t.Fatalf("ownership replay was not idempotent; calls = %d", len(recorder.asserted))
	}
}

// refusingLeaderCluster is node-n's cluster while the raft leader refuses
// leader reads: it won an election and its term's barrier has not returned
// (cluster.LeaderReadReady).
type refusingLeaderCluster struct {
	*cluster.Noop
	asked int
}

func (c *refusingLeaderCluster) AuthoritativePlacementsByIDs(context.Context, []string) (map[string]cluster.Placement, error) {
	c.asked++
	return nil, cluster.ErrLeaderReadNotReady
}

// Right after an election the new leader's copy can name a sandbox's owner
// from before a failover, and this sweep destroys a local copy whose
// placement names another owner. The leader refuses that read until its
// term's barrier returns (cluster.LeaderReadReady); this pins the other
// half: a refused read keeps the running copy, runtime and row, for the
// next pass to decide.
func TestReconcileStaleOwnershipKeepsTheCopyWhileTheLeaderIsNotReady(t *testing.T) {
	ctx := context.Background()
	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	svc.cfg.EnableCluster = true
	refusing := &refusingLeaderCluster{Noop: cluster.NewNoop("node-n", "http://node-n", "")}
	svc.AttachCluster(refusing)
	now := time.Now().UTC()
	if err := st.Create(ctx, &models.Sandbox{
		ID: "sb-window", Image: "alpine", Status: models.SandboxStatusStarted,
		Runtime: models.RuntimeDocker, ContainerID: "ctr-sb-window", ContainerIP: "10.0.0.9",
		AuditIncarnationID: "inc-sb-window", CreatedAt: now.Add(-3 * time.Hour), UpdatedAt: now, LastActiveAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	svc.reconcileStaleOwnership(ctx)

	if refusing.asked == 0 {
		t.Fatal("the sweep never asked the leader")
	}
	if len(rt.destroyIDs) != 0 {
		t.Fatalf("destroyed %v on a refused leader read", rt.destroyIDs)
	}
	if _, err := st.Get(ctx, "sb-window"); err != nil {
		t.Fatalf("the row is gone after a refused leader read: %v", err)
	}
}
