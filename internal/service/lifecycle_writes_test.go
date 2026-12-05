package service

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	isolateruntime "github.com/aerol-ai/microvm/internal/runtime/isolate"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/jsbundle"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A lifecycle step (a start, a stop, a runtime event, a reconcile pass, a
// resize) reads the row, calls the runtime and then records the outcome.
// The tests below change the row from another writer while the step is in
// the runtime call, and check that the step's write keeps that change.
// Before, each step wrote the whole row back from its own read.

// gatedLoadHost holds the first bundle load until released.
type gatedLoadHost struct {
	*restartHost
	inLoad   chan struct{}
	loadGate chan struct{}
	once     sync.Once
}

func (h *gatedLoadHost) Load(id string, b *jsbundle.Bundle) error {
	h.once.Do(func() {
		close(h.inLoad)
		<-h.loadGate
	})
	return h.restartHost.Load(id, b)
}

type gatedLoadHosts struct{ h *gatedLoadHost }

func (p gatedLoadHosts) Acquire(context.Context) (isolateruntime.GroupHost, bool) { return p.h, true }
func (gatedLoadHosts) SpawnGroup(context.Context, isolateruntime.JailSpec) (isolateruntime.GroupHost, error) {
	return nil, errors.New("no spawn in this test")
}

// hookRuntime is a container runtime whose calls can run a step of the
// test while the service waits on them.
type hookRuntime struct {
	*recordingRuntime
	onStop   func()
	onResize func()
	onList   func()
}

func (r *hookRuntime) Stop(ctx context.Context, ref string) error {
	if r.onStop != nil {
		r.onStop()
	}
	return r.recordingRuntime.Stop(ctx, ref)
}

func (r *hookRuntime) Resize(context.Context, string, models.ResizeSandboxRequest) error {
	if r.onResize != nil {
		r.onResize()
	}
	return nil
}

func (r *hookRuntime) ListManaged(ctx context.Context) (map[string]*models.SandboxRuntimeState, error) {
	if r.onList != nil {
		r.onList()
	}
	return r.recordingRuntime.ListManaged(ctx)
}

func newHookService(t *testing.T) (*Service, *hookRuntime) {
	t.Helper()
	rt := &hookRuntime{recordingRuntime: &recordingRuntime{}}
	svc, _, _ := newServiceRuntimeHarnessAtPath(t, t.TempDir()+"/state.db", rt)
	return svc, rt
}

func startedDockerRow(t *testing.T, svc *Service, id string) {
	t.Helper()
	now := time.Now().UTC()
	if err := svc.store.Create(context.Background(), &models.Sandbox{
		ID: id, Image: "alpine:3.20", Status: models.SandboxStatusStarted, ContainerID: "ctr-" + id, ContainerIP: "10.0.0.9",
		Runtime: models.RuntimeDocker, CPU: 1, MemoryMB: 256, DiskGB: 5, CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	}); err != nil {
		t.Fatal(err)
	}
}

// wantKept checks the row still has what the other writers put there.
func wantKept(t *testing.T, svc *Service, id string, tags map[string]string, inLimit int64) *models.Sandbox {
	t.Helper()
	sb := rowStatus(t, svc, id)
	if sb.Tags["team"] != tags["team"] {
		t.Errorf("tags written during the step were lost: %v, want %v", sb.Tags, tags)
	}
	if sb.NetworkBytesInLimit != inLimit {
		t.Errorf("byte limit written during the step was lost: %d, want %d", sb.NetworkBytesInLimit, inLimit)
	}
	return sb
}

// A policy change made while an isolate's start loads its bundle is kept in
// the row, and is the one the isolate enforces. Before, the start wrote its
// earlier read back over it: the row said the old policy while the isolate
// enforced the new one, and the next restart brought the old one back.
// Tags and byte limits written in the same window were lost the same way.
func TestStartKeepsChangesMadeDuringIt(t *testing.T) {
	ctx := context.Background()
	svc, _ := restartedIsolateService(t)
	row := isolateRow("sb-1", models.SandboxStatusStopped)
	row.NetworkAllowOut = []string{"a.example.com"}
	if err := svc.store.Create(ctx, row); err != nil {
		t.Fatal(err)
	}
	host := &gatedLoadHost{restartHost: &restartHost{loaded: map[string]bool{}}, inLoad: make(chan struct{}), loadGate: make(chan struct{})}
	driver := isolateruntime.New(isolateruntime.Config{}, nil)
	driver.SetBundleResolver(restartBundles{})
	driver.SetHostSupervisor(gatedLoadHosts{h: host})
	driver.SetWarmPool(gatedLoadHosts{h: host})
	svc.SetIsolateRuntime(driver)
	svc.AdoptIsolateSandboxes(ctx)

	done := make(chan error, 1)
	go func() {
		_, err := svc.StartSandbox(ctx, "sb-1")
		done <- err
	}()
	<-host.inLoad
	if _, err := svc.UpdateNetworkPolicy(ctx, "sb-1", models.NetworkPolicyRequest{NetworkAllowOut: []string{"b.example.com"}}); err != nil {
		t.Fatalf("policy change: %v", err)
	}
	tags := map[string]string{"team": "blue"}
	if err := svc.UpdateTags(ctx, "sb-1", tags); err != nil {
		t.Fatal(err)
	}
	if err := svc.store.SetNetworkLimits(ctx, "sb-1", 4096, 0); err != nil {
		t.Fatal(err)
	}
	close(host.loadGate)
	if err := <-done; err != nil {
		t.Fatalf("start: %v", err)
	}

	sb := wantKept(t, svc, "sb-1", tags, 4096)
	if sb.Status != models.SandboxStatusStarted {
		t.Fatalf("status %s, want started", sb.Status)
	}
	p, _ := host.policy("sb-1")
	if !slices.Equal(sb.NetworkAllowOut, []string{"b.example.com"}) || !slices.Equal(p.Allow, []string{"b.example.com"}) {
		t.Fatalf("row allows %v and the isolate enforces %v, want both [b.example.com]", sb.NetworkAllowOut, p.Allow)
	}
}

// A stop keeps what other writers changed while the runtime stopped the
// sandbox: tags, a byte limit and a resize. Before, the stop wrote its
// earlier read back, and a resize's new size was lost from the row while
// admission counted it.
func TestStopKeepsChangesMadeDuringIt(t *testing.T) {
	ctx := context.Background()
	svc, rt := newHookService(t)
	startedDockerRow(t, svc, "sb-1")
	tags := map[string]string{"team": "blue"}
	rt.onStop = func() {
		rt.onStop = nil
		if err := svc.UpdateTags(ctx, "sb-1", tags); err != nil {
			t.Error(err)
		}
		if err := svc.store.SetNetworkLimits(ctx, "sb-1", 4096, 0); err != nil {
			t.Error(err)
		}
		if _, err := svc.ResizeSandbox(ctx, "sb-1", models.ResizeSandboxRequest{MemoryMB: 512}); err != nil {
			t.Error(err)
		}
	}
	if _, err := svc.StopSandbox(ctx, "sb-1"); err != nil {
		t.Fatal(err)
	}
	sb := wantKept(t, svc, "sb-1", tags, 4096)
	if sb.Status != models.SandboxStatusStopped || sb.StatusReason != models.StatusReasonUserStop {
		t.Fatalf("row %s %q, want stopped user_stop", sb.Status, sb.StatusReason)
	}
	if sb.MemoryMB != 512 {
		t.Fatalf("memory %d MB, want the resize's 512", sb.MemoryMB)
	}
}

// A resize keeps a stop that ran while the runtime resized the sandbox.
// Resize holds only its own lock, and before it wrote its whole read back:
// the row said started for a stopped sandbox.
func TestResizeKeepsAStopMadeDuringIt(t *testing.T) {
	ctx := context.Background()
	svc, rt := newHookService(t)
	startedDockerRow(t, svc, "sb-1")
	rt.onResize = func() {
		rt.onResize = nil
		if _, err := svc.StopSandbox(ctx, "sb-1"); err != nil {
			t.Error(err)
		}
	}
	if _, err := svc.ResizeSandbox(ctx, "sb-1", models.ResizeSandboxRequest{MemoryMB: 512}); err != nil {
		t.Fatal(err)
	}
	sb := rowStatus(t, svc, "sb-1")
	if sb.Status != models.SandboxStatusStopped || sb.StatusReason != models.StatusReasonUserStop {
		t.Fatalf("row %s %q after a stop during the resize, want stopped user_stop", sb.Status, sb.StatusReason)
	}
	if sb.MemoryMB != 512 {
		t.Fatalf("memory %d MB, want 512", sb.MemoryMB)
	}
}

// A reconcile pass reads every row, then asks the runtimes and writes each
// row: a change made in between is kept. Lifecycle settings are written
// under the lifecycle lock, which reconcile does not take.
func TestReconcileKeepsChangesMadeDuringAPass(t *testing.T) {
	ctx := context.Background()
	svc, rt := newHookService(t)
	startedDockerRow(t, svc, "sb-1")
	rt.managed = map[string]*models.SandboxRuntimeState{
		"sb-1": {SandboxID: "sb-1", ContainerID: "ctr-sb-1", ContainerIP: "10.0.0.9", Status: models.SandboxStatusStarted},
	}
	tags := map[string]string{"team": "blue"}
	active := time.Now().UTC().Add(time.Minute).Round(time.Millisecond)
	rt.onList = func() {
		rt.onList = nil
		if err := svc.UpdateTags(ctx, "sb-1", tags); err != nil {
			t.Error(err)
		}
		if err := svc.store.SetNetworkLimits(ctx, "sb-1", 4096, 0); err != nil {
			t.Error(err)
		}
		if _, err := svc.UpdateLifecycle(ctx, "sb-1", models.Lifecycle{StopIfIdleFor: time.Hour}); err != nil {
			t.Error(err)
		}
		if err := svc.store.Touch(ctx, "sb-1", active); err != nil {
			t.Error(err)
		}
	}
	if err := svc.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	sb := wantKept(t, svc, "sb-1", tags, 4096)
	if sb.Lifecycle.StopIfIdleFor != time.Hour {
		t.Errorf("lifecycle written during the pass was lost: %v", sb.Lifecycle.StopIfIdleFor)
	}
	if !sb.LastActiveAt.Equal(active) {
		t.Errorf("activity time written during the pass was lost: %v, want %v", sb.LastActiveAt, active)
	}
}

// The runtime's exit and start events read the row before they tear down
// or rebuild what the sandbox had: a change made in between is kept.
func TestRuntimeEventsKeepChangesMadeBeforeTheirWrite(t *testing.T) {
	ctx := context.Background()
	svc, rt := newHookService(t)
	startedDockerRow(t, svc, "sb-1")
	tags := map[string]string{"team": "blue"}

	read := rowStatus(t, svc, "sb-1")
	if err := svc.UpdateTags(ctx, "sb-1", tags); err != nil {
		t.Fatal(err)
	}
	if err := svc.markSandboxStopped(ctx, read, docker.DockerEvent{Action: "die", SandboxID: "sb-1", ExitCode: 3}); err != nil {
		t.Fatal(err)
	}
	if sb := rowStatus(t, svc, "sb-1"); sb.Status != models.SandboxStatusStopped || sb.Tags["team"] != "blue" {
		t.Fatalf("after the exit event: %s, tags %v", sb.Status, sb.Tags)
	}

	read = rowStatus(t, svc, "sb-1")
	if err := svc.store.SetNetworkLimits(ctx, "sb-1", 4096, 0); err != nil {
		t.Fatal(err)
	}
	rt.inspect = map[string]*models.SandboxRuntimeState{
		"ctr-sb-1": {SandboxID: "sb-1", ContainerID: "ctr-sb-1", ContainerIP: "10.0.0.10", Status: models.SandboxStatusStarted},
	}
	if err := svc.handleStartEvent(ctx, read); err != nil {
		t.Fatal(err)
	}
	sb := wantKept(t, svc, "sb-1", tags, 4096)
	if sb.Status != models.SandboxStatusStarted || sb.ContainerIP != "10.0.0.10" {
		t.Fatalf("after the start event: %s at %q", sb.Status, sb.ContainerIP)
	}
}

// A start gives the isolate's egress proxy the policy stored when it takes
// the policy lock, not the one in the caller's earlier read: a change that
// finished in between is what the sandbox enforces.
func TestMediatedStartPutsInThePolicyStoredNow(t *testing.T) {
	ctx := context.Background()
	svc, host := restartedIsolateService(t)
	row := isolateRow("sb-1", models.SandboxStatusStopped)
	row.NetworkAllowOut = []string{"a.example.com"}
	if err := svc.store.Create(ctx, row); err != nil {
		t.Fatal(err)
	}
	svc.AdoptIsolateSandboxes(ctx)
	read := rowStatus(t, svc, "sb-1")
	if _, err := svc.UpdateNetworkPolicy(ctx, "sb-1", models.NetworkPolicyRequest{NetworkAllowOut: []string{"b.example.com"}}); err != nil {
		t.Fatal(err)
	}
	if err := svc.enforceMediatedEgressOnStart(ctx, read); err != nil {
		t.Fatal(err)
	}
	// The driver hands a stopped isolate's proxy its policy with the
	// bundle, as the start's next step does.
	if _, err := svc.isolate.Start(ctx, svc.runtimeRef(read)); err != nil {
		t.Fatal(err)
	}
	p, _ := host.policy("sb-1")
	if !slices.Equal(p.Allow, []string{"b.example.com"}) {
		t.Fatalf("the start put in %v, want the stored [b.example.com]", p.Allow)
	}
	if !slices.Equal(read.NetworkAllowOut, []string{"b.example.com"}) {
		t.Fatalf("the start's copy still says %v", read.NetworkAllowOut)
	}
}

// A sandbox destroyed while a reconcile pass runs is skipped by the pass,
// not written back. Before, the pass's whole-row write inserted the row
// again for a sandbox that no longer exists.
func TestReconcileDoesNotBringBackARowDestroyedDuringThePass(t *testing.T) {
	ctx := context.Background()
	svc, rt := newHookService(t)
	startedDockerRow(t, svc, "sb-gone")
	startedDockerRow(t, svc, "sb-kept")
	rt.managed = map[string]*models.SandboxRuntimeState{
		"sb-gone": {SandboxID: "sb-gone", ContainerID: "ctr-sb-gone", ContainerIP: "10.0.0.9", Status: models.SandboxStatusStarted},
		"sb-kept": {SandboxID: "sb-kept", ContainerID: "ctr-sb-kept", ContainerIP: "10.0.0.9", Status: models.SandboxStatusStopped},
	}
	rt.onList = func() {
		rt.onList = nil
		if err := svc.store.Delete(ctx, "sb-gone"); err != nil {
			t.Error(err)
		}
	}
	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if _, err := svc.store.Get(ctx, "sb-gone"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the destroyed row came back: %v", err)
	}
	if sb := rowStatus(t, svc, "sb-kept"); sb.Status != models.SandboxStatusStopped || sb.StatusReason != models.StatusReasonReconcile {
		t.Fatalf("the pass stopped early: sb-kept is %s %q", sb.Status, sb.StatusReason)
	}
}

// A start is activity: it moves last_active_at to the start. A restart on
// failure is not, so it keeps the stored time, including one written while
// the restart ran that is newer than what the restart read.
func TestStartRecordsActivityAndARestartKeepsTheStoredTime(t *testing.T) {
	ctx := context.Background()
	old := time.Now().UTC().Add(-2 * time.Hour).Round(time.Second)
	newer := time.Now().UTC().Add(-time.Minute).Round(time.Second)
	stoppedRow := func(t *testing.T, svc *Service) {
		t.Helper()
		private := false
		if err := svc.store.Create(ctx, &models.Sandbox{
			ID: "sb-1", Image: "alpine:3.20", Status: models.SandboxStatusStopped, StatusReason: models.StatusReasonCrashed,
			ContainerID: "ctr-sb-1", Runtime: models.RuntimeDocker, CPU: 1, MemoryMB: 256, DiskGB: 5,
			AllowPublicTraffic: &private, CreatedAt: old, UpdatedAt: old, LastActiveAt: old,
		}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("start", func(t *testing.T) {
		svc, _ := newHookService(t)
		stoppedRow(t, svc)
		began := time.Now().UTC().Add(-time.Second)
		if _, err := svc.StartSandbox(ctx, "sb-1"); err != nil {
			t.Fatal(err)
		}
		if got := rowStatus(t, svc, "sb-1").LastActiveAt; got.Before(began) {
			t.Fatalf("last_active_at = %v after a start at %v: the start was not recorded as activity", got, began)
		}
	})

	t.Run("restart", func(t *testing.T) {
		svc, _ := newHookService(t)
		stoppedRow(t, svc)
		svc.routeWriter = &hookRoutes{publicRouteWriter: svc.caddy, onDelete: func() {
			if err := svc.store.Touch(ctx, "sb-1", newer); err != nil {
				t.Error(err)
			}
		}}
		unlock, err := svc.lifecycleLocks.lockCtx(ctx, "sb-1")
		if err != nil {
			t.Fatal(err)
		}
		_, err = svc.startSandboxLocked(ctx, "sb-1", startForRestart)
		unlock()
		if err != nil {
			t.Fatal(err)
		}
		if got := rowStatus(t, svc, "sb-1").LastActiveAt; !got.Equal(newer) {
			t.Fatalf("last_active_at = %v after a restart, want the %v written during it", got, newer)
		}
	})
}
