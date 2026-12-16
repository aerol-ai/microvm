package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// cov98ErrCluster refuses the placement deletes a public-traffic cleanup
// issues, so those errors are recorded instead of dropped.
type cov98ErrCluster struct {
	*cluster.Noop
}

func (c *cov98ErrCluster) RemoveExposedPort(context.Context, string, int) error {
	return errors.New("placement port")
}

func (c *cov98ErrCluster) RemoveCustomDomain(context.Context, string, string) error {
	return errors.New("placement hostname")
}

// cov98LeafRoutes fails the deletes a disabled-public cleanup walks after
// the sandbox route itself succeeded.
type cov98LeafRoutes struct {
	noopRouteWriter
	port bool
}

func (w *cov98LeafRoutes) DeletePortRoute(context.Context, string, int) error {
	if w.port {
		return errors.New("port route")
	}
	return nil
}

func TestCov98EgressDirectBranches(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	svc := &Service{store: st, logger: cov98Logger(), cfg: config.Config{
		EgressFQDNEnabled: true,
		DBPath:            t.TempDir() + "/state.db",
	}}

	closed := cov98Store(t)
	_ = closed.Close()
	closedSvc := &Service{store: closed, logger: cov98Logger()}
	if _, err := closedSvc.localEgressSpecs(ctx); err == nil {
		t.Fatal("listing sandboxes on a closed store")
	}
	closedSvc.retryUnappliedPolicies(ctx)
	closedSvc.holdUnapplied(ctx, &models.Sandbox{ID: "sb-hold", Runtime: models.RuntimeDocker, Status: models.SandboxStatusStarted}, egressHoldApplyFailed)

	stopped := &models.Sandbox{ID: "sb-stopped", Status: models.SandboxStatusStopped, Runtime: models.RuntimeDocker, NetworkAllowOut: []string{"example.com"}}
	started := &models.Sandbox{ID: "sb-started", Status: models.SandboxStatusStarted, Runtime: models.RuntimeDocker, ContainerIP: "10.0.0.9", NetworkAllowOut: []string{"example.com"}}
	cov97Seed(t, st, stopped)
	cov97Seed(t, st, started)
	now := time.Now()
	for _, id := range []string{stopped.ID, started.ID} {
		if err := st.SetEgressHoldRanked(ctx, id, egressHoldApplyFailed, map[string]int{egressHoldApplyFailed: 1}, now); err != nil {
			t.Fatal(err)
		}
	}
	// Stopped skips the apply; a started hostname policy waits for a gateway.
	svc.retryUnappliedPolicies(ctx)
	if !svc.needsGateway(ctx, started) {
		t.Fatal("hostname policy needs the gateway")
	}
	svc.shutStoppedGuest(nil, &models.Sandbox{Runtime: models.RuntimeFirecracker, ContainerIP: "10.0.0.8", NetworkAllowOut: []string{"example.com"}})
	if err := svc.liftStartedGuest(nil, &models.Sandbox{Runtime: models.RuntimeFirecracker, ContainerIP: "10.0.0.8"}); err != nil {
		t.Fatal(err)
	}
	svc.reconcileSandboxEgress(ctx, &models.Sandbox{ID: "sb", ContainerIP: ""})

	// Stopped rows are skipped on both passes of a table-loss recovery.
	svc.onEgressLayoutLost(ctx)

	ctx2, cancel := context.WithCancel(context.Background())
	cancel()
	svc.SuperviseEgressGateway(ctx2, 0)

	bad := newFakeGateway()
	bad.tokErr = errors.New("sync token")
	svc.egressWired.Store(&egressWiring{api: bad})
	svc.onEgressLayoutLost(ctx)

	plain := &Service{logger: cov98Logger()}
	plain.egressWired.Store(&egressWiring{api: egress.Noop{}})
	plain.consumeEgressEvents(ctx)

	live := &Service{logger: cov98Logger()}
	live.egressWired.Store(&egressWiring{api: newFakeGateway()})
	ectx, ecancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		live.consumeEgressEvents(ectx)
	}()
	time.Sleep(1200 * time.Millisecond)
	ecancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("egress event consumer did not stop")
	}

	pod := &models.Sandbox{Status: models.SandboxStatusStarted, Engine: models.ContainerEngineKubepod}
	if ran, err := svc.applyPolicyTransition(ctx, pod, store.InstalledEgress{}, pod); err != nil || !ran {
		t.Fatalf("pod without a gateway = %v %v", ran, err)
	}
	if err := svc.applyContainerPolicy(ctx, store.InstalledEgress{}, &models.Sandbox{}); err != nil {
		t.Fatal(err)
	}
}

func TestCov98IdentityStaleRefresh(t *testing.T) {
	svc := &Service{logger: cov98Logger(), cfg: config.Config{IdentityIssuerURL: "https://id.example"}}
	svc.identity.keysReady.Store(true)
	svc.identity.signer.Store(&identitySigner{loadedAt: time.Now().Add(-time.Minute)})
	svc.identity.refreshMu.Lock()
	defer svc.identity.refreshMu.Unlock()
	got, err := svc.currentIdentityKeys(context.Background())
	if err != nil || got == nil {
		t.Fatalf("stale refresh in flight = %+v %v", got, err)
	}
}

func TestCov98RevokeAlreadyRevoked(t *testing.T) {
	svc := &Service{logger: cov98Logger()}
	svc.keyCustody.revoked.Store(true)
	svc.revokeKey(context.Background(), errors.New("again"))
}

func TestCov98MoveTimersStopped(t *testing.T) {
	var m moveTimers
	m.stopped = true
	m.after(time.Hour, func() { t.Fatal("stopped timers must not run") })
}

func TestCov98EventQueueEdges(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	svc := &Service{logger: cov98Logger()}
	q := svc.newEventQueues(ctx)
	q.dropped(docker.DockerEvent{SandboxID: "sb", Action: "die"}, 3)
	cancel()
	svc.feedEvents(ctx, nil, q)
}

func TestCov98L4SecondConnection(t *testing.T) {
	svc := &Service{logger: cov98Logger()}
	svc.testL4ActivityInterval = time.Hour
	rel1, ok := svc.tryAcquireL4Active("sb")
	if !ok {
		t.Fatal("first connection")
	}
	rel2, ok := svc.tryAcquireL4Active("sb")
	if !ok {
		t.Fatal("second connection")
	}
	rel2()
	rel1()
}

func TestCov98PublicTrafficCleanup(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	sb := &models.Sandbox{
		ID: "sb-pub", Status: models.SandboxStatusStopped, Runtime: models.RuntimeDocker,
		ExposedPorts:  []models.ExposedPort{{Port: 8080, Protocol: models.ExposedPortProtocolHTTP}},
		CustomDomains: []models.CustomDomain{{Hostname: "app.example"}},
	}
	cov97Seed(t, st, sb)
	hostOnly := &models.Sandbox{ID: "sb-pub", CustomDomains: []models.CustomDomain{{Hostname: "app.example"}}}

	routes := &cov98LeafRoutes{port: true}
	svc := &Service{store: st, logger: cov98Logger(), caddy: &caddy.Client{}, routeWriter: routes}
	if err := svc.syncSandboxPublicRouteHeld(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := svc.syncSandboxPublicRouteHeld(ctx, &models.Sandbox{ID: "sb-pub"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.cleanupPublicTrafficDisabledIngressState(ctx, sb); err == nil {
		t.Fatal("port route delete should fail")
	}

	routes.port = false
	svc.AttachCluster(&cov98ErrCluster{Noop: cluster.NewNoop("self", "http://self", "")})
	if err := svc.cleanupPublicTrafficDisabledIngressState(ctx, sb); err == nil {
		t.Fatal("cluster port delete should fail")
	}

	svc.ClearClusterForTest()
	_ = st.Close()
	if err := svc.cleanupPublicTrafficDisabledIngressState(ctx, hostOnly); err == nil {
		t.Fatal("closed store should fail the hostname delete")
	}

	svc.store = cov98Store(t)
	svc.AttachCluster(&cov98ErrCluster{Noop: cluster.NewNoop("self", "http://self", "")})
	if err := svc.cleanupPublicTrafficDisabledIngressState(ctx, hostOnly); err == nil {
		t.Fatal("cluster hostname delete should fail")
	}
}

func TestCov98RecordIsolateEgress(t *testing.T) {
	ctx := context.Background()
	st := cov98Store(t)
	_ = st.Close()
	svc := &Service{store: st, logger: cov98Logger()}
	sb := &models.Sandbox{ID: "iso", Runtime: models.RuntimeIsolate}
	if err := svc.recordCreateEgressState(ctx, sb, resolvedEgress{}, "", nil, []string{"SECRET"}, false); err == nil {
		t.Fatal("closed store should fail the profile write and the undo")
	}
}
