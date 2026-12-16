package service

import (
	"bytes"
	"context"
	"errors"
	"expvar"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// cov98Holder is a container runtime whose hold lift fails, so a release
// stops before it rewrites the store.
type cov98Holder struct {
	*recordingRuntime
	clearErr error
}

func (h *cov98Holder) ClearEgressHold(string) error { return h.clearErr }
func (h *cov98Holder) ApplyEgressHold(string) error { return nil }

func TestCov98SmallBranches(t *testing.T) {
	ctx := context.Background()

	// The operator gauges are published at init and only run when read.
	_ = expvar.Get("aerolvm_egress_operator_config_load_failures_total").String()
	_ = expvar.Get("aerolvm_egress_operator_gateway_drift").String()

	// A zero batch size is the "use the default" path; an empty op list
	// does not start a worker.
	if err := runIngressOpsBatched(ctx, nil, 1, 0); err != nil {
		t.Fatal(err)
	}

	// No exporter and no witness: the loops must not start.
	bare := &Service{logger: cov98Logger(), secretAuditFile: &fileAuditSink{}}
	bare.startSecretAuditExportLoop()
	bare.startSecretAuditWitnessLoop()

	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := bare.VerifySecretAuditChain(gone); err == nil {
		t.Fatal("cancelled verify")
	}

	// A cluster client that is neither a signing feed nor a signing server
	// has nothing to refresh.
	signed := &Service{cfg: config.Config{EnableCluster: true}, logger: cov98Logger()}
	signed.AttachCluster(cluster.NewNoop("node-a", "http://127.0.0.1:1", "127.0.0.1"))
	signed.StartServerSigningUpkeep(ctx)
	_ = signed.nodeControlEndpoints()

	// Public traffic is allowed, serverless is on, but the sandbox is not
	// stopped, so wake reconstruction has nothing to arm.
	allow := true
	signed.cfg.EnableServerless = true
	signed.ReconstructWakeArmedIfNeeded(ctx, &models.Sandbox{
		ID: "sb-live", Status: models.SandboxStatusStarted,
		Lifecycle:          models.Lifecycle{Serverless: true},
		AllowPublicTraffic: &allow,
	})

	// A full unbuffered kick channel takes the default arm of the select.
	st := &egressSelfTest{kick: make(chan struct{})}
	st.next = time.Now()
	signed.egressSelfTest.Store(st)
	signed.requestEgressSelfTests()
	signed.kickEgressSelfTest()

	// The second load is the fast path; the first fills the set.
	open := &Service{store: cov98Store(t), logger: cov98Logger()}
	if err := open.loadRuleClears(ctx); err != nil {
		t.Fatal(err)
	}
	if err := open.loadRuleClears(ctx); err != nil {
		t.Fatal(err)
	}

	// Flush gives up when the caller leaves before the coalesce window.
	co := &caddyCoalescer{tick: time.Hour, pending: map[coalesceKey]pendingOp{}}
	flushed, flushCancel := context.WithCancel(ctx)
	flushCancel()
	if err := co.Flush(flushed, "sb", 80, func() error { return nil }); err == nil {
		t.Fatal("flush should observe the cancelled caller")
	}

	// A missing queue reports nothing waiting.
	qctx, qcancel := context.WithCancel(ctx)
	queues := open.newEventQueues(qctx)
	if queues.pending("absent") != 0 {
		t.Fatal("pending")
	}
	qcancel()
	queues.wait()

	// The lease table is already at its cap and nothing in it has expired,
	// so a new sandbox cannot be installed.
	leases := &auditOwnershipLeases{entries: make(map[string]auditOwnershipLease, auditOwnershipLeaseMaxEntries)}
	later := time.Now().Add(time.Hour)
	for i := 0; i < auditOwnershipLeaseMaxEntries; i++ {
		leases.entries[strconv.Itoa(i)] = auditOwnershipLease{expiresAt: later}
	}
	if leases.put("one-more", auditOwnershipLease{expiresAt: later}, time.Now()) {
		t.Fatal("lease table accepted a sandbox past its cap")
	}
}

func TestCov98IdempotencySweepRace(t *testing.T) {
	svc := &Service{store: cov98Store(t), logger: cov98Logger()}
	var ready, run sync.WaitGroup
	ready.Add(32)
	run.Add(1)
	svc.idempotencySweepAt.Store(time.Now().Add(-time.Second).UnixNano())
	for i := 0; i < 32; i++ {
		go func() {
			ready.Done()
			run.Wait()
			svc.maybeSweepIdempotentRequests()
		}()
	}
	ready.Wait()
	run.Done()
	time.Sleep(20 * time.Millisecond)
}

func TestCov98SnapshotChainGaps(t *testing.T) {
	svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	ctx := context.Background()
	// A resolvable snapshot committed under its own name with no image of
	// its own is the chain's end: the name itself is what would start.
	if err := st.CreateSnapshot(ctx, &models.SandboxSnapshot{
		Name: "keep-me", OwnerRef: "", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.resolveSnapshotChain(ctx, "keep-me", ""); err != nil {
		t.Fatal(err)
	}
	// A caller with an owner, naming a snapshot tag this node has not
	// committed, is refused rather than treated as a plain image.
	if _, _, err := svc.resolveSnapshotChain(userCtx("acme"), "aerolvm-snapshot/abc:latest", ""); err == nil {
		t.Fatal("scoped missing snapshot tag")
	}
}

func TestCov98StartEventAndHold(t *testing.T) {
	ctx := context.Background()
	bare := &Service{logger: cov98Logger()}
	if err := bare.handleStartEvent(ctx, &models.Sandbox{ID: "sb-none", Runtime: models.RuntimeDocker, ContainerID: "c"}); err == nil {
		t.Fatal("no runtime")
	}

	rt := &recordingRuntime{}
	svc, st, _ := newServiceRuntimeHarness(t, rt)
	sb := &models.Sandbox{
		ID: "sb-start", Status: models.SandboxStatusStopped, Runtime: models.RuntimeDocker,
		ContainerID: "c1", ContainerIP: "10.1.0.1",
		NetworkQuotaExceeded: true, NetworkBytesInLimit: 1, NetworkBytesIn: 2,
	}
	cov97Seed(t, st, sb)
	rt.setRunning("c1", "sb-start", "10.1.0.2")
	if err := svc.handleStartEvent(ctx, sb); err != nil {
		t.Fatal(err)
	}

	if err := st.SetEgressHold(ctx, "sb-start", "layout", time.Now()); err != nil {
		t.Fatal(err)
	}
	hold := &cov98Holder{recordingRuntime: &recordingRuntime{}, clearErr: errors.New("clear")}
	if err := svc.releaseEgressHoldLocked(ctx, sb, hold, "layout"); err == nil {
		t.Fatal("hold lift")
	}
}

func TestCov98KeyRingSuccess(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/server.ring"
	key := bytes.Repeat([]byte{9}, 32)
	if err := secrets.WriteKeyRingFile(path, secrets.KeyRingFile{Ring: []secrets.RingEntry{secrets.LegacyRingEntry(key)}}); err != nil {
		t.Fatal(err)
	}
	svc := &Service{cfg: config.Config{CredentialKeyRingPath: path}, logger: cov98Logger()}
	ring, err := svc.serverKeyRing()
	if err != nil || len(ring) != 1 {
		t.Fatalf("ring: %v %v", ring, err)
	}
}
