package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	storepkg "github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

func TestCov98RestartAndFlushWriteErrors(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	at := time.Now().Add(time.Hour)
	cov97Seed(t, st, &models.Sandbox{
		ID: "sb-restart", Runtime: models.RuntimeDocker, Status: models.SandboxStatusStopped,
		StatusReason: models.StatusReasonCrashed, Lifecycle: models.Lifecycle{RestartOnFailure: true},
	})
	cov97Seed(t, st, &models.Sandbox{
		ID: "sb-retry", Runtime: models.RuntimeDocker, Status: models.SandboxStatusStopped,
		StatusReason: models.StatusReasonCrashed, Lifecycle: models.Lifecycle{RestartOnFailure: true},
		RestartAt: &at, RestartFailures: 1,
	})
	cov97Seed(t, st, &models.Sandbox{
		ID: "sb-fleet", Runtime: models.RuntimeDocker, Status: models.SandboxStatusStopped,
		FleetSuspended: true, LastError: "from-start",
	})
	cov97Seed(t, st, &models.Sandbox{
		ID: "sb-restore", Runtime: models.RuntimeDocker, Status: models.SandboxStatusStarted,
		FleetSuspended: true, OwnerRef: "team:acme",
	})
	cov97Seed(t, st, &models.Sandbox{
		ID: "sb-wasmq", Runtime: models.RuntimeWasm, Status: models.SandboxStatusStarted,
		NetworkQuotaExceeded: true,
	})
	// Reads above have the rows. Every later update of them fails, which is
	// the branch that logs the write and leaves the row as it was.
	coverage97Exec(t, st, `CREATE TRIGGER cov98_abort_sandbox_update BEFORE UPDATE ON sandboxes BEGIN SELECT RAISE(ABORT, 'cov98'); END`)

	svc := &Service{store: st, logger: cov98Logger()}
	svc.scheduleRestartAfterFailure(ctx, "sb-restart")
	svc.retryRestartAfterError(ctx, "sb-retry", errors.New("start failed"))
	svc.dropFleetMarkFromFlush(ctx, "sb-fleet")
	svc.putBackFlushStop(ctx, &models.Sandbox{
		ID: "sb-fleet", StatusReason: models.StatusReasonCrashed, LastError: "original",
	})
	if err := svc.RestoreByOwner(ctx, "team:acme"); err == nil {
		t.Fatal("clearing the fleet mark")
	}
	if err := svc.UpdateTags(ctx, "sb-restart", map[string]string{"k": "v"}); err == nil {
		t.Fatal("tags")
	}
	wasm := &models.Sandbox{ID: "sb-wasmq", Runtime: models.RuntimeWasm, NetworkQuotaExceeded: true}
	svc.applyNetworkQuotaState(ctx, wasm, true, false)
	svc.applyNetworkQuotaState(ctx, wasm, false, false)
	// A lifecycle timer has already run out, so the pending restart is
	// cancelled, and that write fails.
	old := time.Now().Add(-time.Hour)
	soon := time.Now().Add(-time.Minute)
	cov97Seed(t, st, &models.Sandbox{
		ID: "sb-timer", Runtime: models.RuntimeDocker, Status: models.SandboxStatusStopped,
		StatusReason: models.StatusReasonCrashed, Lifecycle: models.Lifecycle{RestartOnFailure: true, DestroyAtAge: time.Second},
		RestartAt: &soon, CreatedAt: old, UpdatedAt: old, LastActiveAt: old,
	})
	svc.restartIfDue(ctx, "sb-timer")
	svc.dropConversionRestore(ctx, "sb-restart")

	closed := closedStoreForTest(t)
	closedSvc := &Service{store: closed, logger: cov98Logger(), wasmCheckpointPusher: failingWasmCheckpointPusher{}}
	closedSvc.scheduleRestartAfterFailure(ctx, "missing")
	closedSvc.restartIfDue(ctx, "missing")
	closedSvc.restoreCompatStateAfterRecreate(ctx, "sb", map[string]string{"daytona": "{}"})
	closedSvc.reclaimWasmCheckpointPush(ctx, storepkg.WasmCheckpointPushRecord{
		ID: 1, SandboxID: "sb", IncarnationID: "inc", RegistryRef: "reg/ref", Digest: "sha256:abc",
	}, "retention")
}

func TestCov98RestartRecordedAfterStart(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	svc.logger = cov98Logger()
	past := time.Now().Add(-time.Minute)
	cov97Seed(t, st, &models.Sandbox{
		ID: "sb-started", Image: "alpine:3.20", Runtime: models.RuntimeDocker,
		Status: models.SandboxStatusStopped, StatusReason: models.StatusReasonCrashed,
		Lifecycle: models.Lifecycle{RestartOnFailure: true}, RestartAt: &past,
	})
	// The start's own updates leave last_restarted_at alone. Only the
	// "it restarted" write sets it, and that write is what fails.
	coverage97Exec(t, st, `CREATE TRIGGER cov98_mark_restart BEFORE UPDATE OF last_restarted_at ON sandboxes
		WHEN NEW.last_restarted_at IS NOT NULL BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	svc.restartIfDue(ctx, "sb-started")
}

func TestCov98SecretPushErrorDuringRefresh(t *testing.T) {
	const id = "sb-pusherr"
	inc := "inc-" + id
	st := openSealTestStore(t)
	seedClusterSecretRow(t, st, id, []string{"node-a", "node-b"})
	cl := newCov96OutboxCluster("node-a", "node-a", "node-b")
	cl.placements[id] = cluster.Placement{
		SandboxID: id, OwnerNodeID: "node-a", IncarnationID: inc,
		SecretSealGeneration: 1, State: cluster.PlacementStatePlaced,
		SecretRecipients: []string{"node-a", "node-b"},
	}
	cov96OutboxHolder(t, id, inc, 1, time.Time{}, "node-a", "node-b")
	// A holder with no local row, and one whose ref is not a secret ref.
	// Both are probed; neither can be pushed.
	for _, extra := range []string{"sb-norow", "sb-badref"} {
		extraInc := "inc-" + extra
		cl.placements[extra] = cluster.Placement{
			SandboxID: extra, OwnerNodeID: "node-a", IncarnationID: extraInc,
			SecretSealGeneration: 1, State: cluster.PlacementStatePlaced,
			SecretRecipients: []string{"node-a", "node-b"},
		}
		cov96OutboxHolder(t, extra, extraInc, 1, time.Time{}, "node-a", "node-b")
	}
	seedClusterSecretRow(t, st, "sb-badref", []string{"node-a", "node-b"})
	coverage97Exec(t, st, `UPDATE cluster_secrets SET version = 99 WHERE sandbox_id = 'sb-badref'`)
	svc := &Service{
		cfg:     config.Config{EnableCluster: true, NodeID: "node-a", SecretRecipientBackupCount: 2},
		store:   st,
		cluster: cl,
		logger:  cov98Logger(),
		testSecretPeerPusher: &fakePeerPusher{
			probeStrict: true,
			pushErr:     errors.New("push"),
			acked:       []string{"node-b"},
		},
	}
	svc.refreshSecretHolderPossession(context.Background())
}

func TestCov98DiskStopReasonWrite(t *testing.T) {
	ctx := context.Background()
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	svc.logger = cov98Logger()
	cov97Seed(t, st, &models.Sandbox{
		ID: "sb-disk", Image: "alpine:3.20", Runtime: models.RuntimeDocker,
		Status: models.SandboxStatusStarted, ContainerID: "ctr-sb-disk", DiskGB: 1,
	})
	coverage97Exec(t, st, `CREATE TRIGGER cov98_disk_reason BEFORE UPDATE OF last_error ON sandboxes
		WHEN NEW.last_error LIKE '%wrote%' BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	row, err := st.Get(ctx, "sb-disk")
	if err != nil {
		t.Fatal(err)
	}
	svc.stopForDiskLimit(ctx, row, 10<<30)
}

func TestCov98DeleteWriteErrors(t *testing.T) {
	ctx := context.Background()

	// The checkpoint rows delete; the KV wipe is what fails.
	kv := cov98Store(t)
	if err := kv.PutWasmStateKV(ctx, "sb-wasm", "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	coverage97Exec(t, kv, `CREATE TRIGGER cov98_abort_kv BEFORE DELETE ON wasm_state_kv BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	kvSvc := &Service{store: kv, logger: cov98Logger(), wasmCheckpointPusher: failingWasmCheckpointPusher{}}
	if err := kvSvc.cleanupWasmSandboxArtifacts(ctx, &models.Sandbox{ID: "sb-wasm", Runtime: models.RuntimeWasm}); err == nil {
		t.Fatal("kv wipe")
	}

	// The imported snapshot is dropped, then the row delete fails.
	mv := cov98Store(t)
	cov97Seed(t, mv, &models.Sandbox{
		ID: "sb-moved", Runtime: models.RuntimeFirecracker, Status: models.SandboxStatusStopped,
		StatusReason: statusReasonMovedIn,
	})
	coverage97Exec(t, mv, `CREATE TRIGGER cov98_abort_delete BEFORE DELETE ON sandboxes BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	mover := &fakeMoverRuntime{fakeCapacityRuntime: &fakeCapacityRuntime{}}
	mvSvc := &Service{store: mv, logger: cov98Logger(), firecracker: mover}
	if err := mvSvc.dropImportLocked(ctx, "sb-moved", ""); err == nil {
		t.Fatal("delete imported row")
	}

	pushes := cov98Store(t)
	id, err := pushes.InsertWasmCheckpointPush(ctx, "sb-push", "inc", "reg/ref", "sha256:abc")
	if err != nil {
		t.Fatal(err)
	}
	coverage97Exec(t, pushes, `CREATE TRIGGER cov98_abort_push BEFORE DELETE ON wasm_checkpoint_pushes BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	pushSvc := &Service{store: pushes, logger: cov98Logger(), wasmCheckpointPusher: failingWasmCheckpointPusher{}}
	pushSvc.reclaimWasmCheckpointPush(ctx, storepkg.WasmCheckpointPushRecord{
		ID: id, SandboxID: "sb-push", IncarnationID: "inc", RegistryRef: "reg/ref", Digest: "sha256:abc",
	}, "retention")

	ports := cov98Store(t)
	cov97Seed(t, ports, &models.Sandbox{ID: "sb-port", Runtime: models.RuntimeDocker})
	coverage97Exec(t, ports, `CREATE TRIGGER cov98_abort_port BEFORE INSERT ON exposed_ports BEGIN SELECT RAISE(ABORT, 'cov98'); END`)
	portSvc := &Service{store: ports, logger: cov98Logger(), routeWriter: noopRouteWriter{}}
	if err := portSvc.exposeGatedHTTPPort(ctx, &models.Sandbox{ID: "sb-port"}, models.ExposedPort{
		SandboxID: "sb-port", Port: 8080, Protocol: models.ExposedPortProtocolHTTP, Visibility: models.ExposedPortVisibilityPublic,
	}, nil); err == nil {
		t.Fatal("gated expose")
	}
}
