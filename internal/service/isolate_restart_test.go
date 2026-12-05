package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime"
	isolateruntime "github.com/aerol-ai/microvm/internal/runtime/isolate"
	"github.com/aerol-ai/microvm/pkg/jsbundle"
	"github.com/aerol-ai/microvm/pkg/models"
)

// restartHost is a workerd group host for a restarted sandboxd's driver.
type restartHost struct {
	mu     sync.Mutex
	loaded map[string]bool
	egress map[string]isolateruntime.EgressPolicy
}

func (h *restartHost) Load(id string, _ *jsbundle.Bundle) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.loaded[id] = true
	return nil
}

func (h *restartHost) Unload(id string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.loaded, id)
	return len(h.loaded)
}

func (h *restartHost) LoadedCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.loaded)
}

func (h *restartHost) Invoke(context.Context, string, *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(""))}, nil
}

func (h *restartHost) Stop() error { return nil }

func (h *restartHost) holds(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.loaded[id]
}

// SetEgressPolicy records the policy the host's egress proxy enforces for
// a sandbox.
func (h *restartHost) SetEgressPolicy(id string, p isolateruntime.EgressPolicy) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.egress == nil {
		h.egress = map[string]isolateruntime.EgressPolicy{}
	}
	h.egress[id] = p
}

func (h *restartHost) policy(id string) (isolateruntime.EgressPolicy, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.egress[id]
	return p, ok
}

// restartHosts hands out its one host from the warm pool, so no jail is
// built; a spawn is never reached.
type restartHosts struct{ host *restartHost }

func (p restartHosts) Acquire(context.Context) (isolateruntime.GroupHost, bool) { return p.host, true }

func (restartHosts) SpawnGroup(context.Context, isolateruntime.JailSpec) (isolateruntime.GroupHost, error) {
	return nil, errors.New("no spawn in this test")
}

type restartBundles struct{}

func (restartBundles) Resolve(context.Context, string, string) (*jsbundle.Bundle, error) {
	return &jsbundle.Bundle{MainModule: "main.js", Modules: map[string]string{"main.js": "export default {}"}, Digest: "abc"}, nil
}

// restartedIsolateService is a service right after a sandboxd restart: a
// new isolate driver that knows no sandbox yet.
func restartedIsolateService(t *testing.T) (*Service, *restartHost) {
	t.Helper()
	svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
	svc.cfg.EnableIsolate = true
	host := &restartHost{loaded: map[string]bool{}}
	driver := isolateruntime.New(isolateruntime.Config{}, nil)
	driver.SetBundleResolver(restartBundles{})
	driver.SetHostSupervisor(restartHosts{host: host})
	driver.SetWarmPool(restartHosts{host: host})
	svc.SetIsolateRuntime(driver)
	return svc, host
}

func createIsolateRow(t *testing.T, svc *Service, id string, status models.SandboxStatus) {
	t.Helper()
	now := time.Now().UTC()
	if err := svc.store.Create(context.Background(), &models.Sandbox{
		ID: id, Name: id, Image: "sha256:abc", ModuleRef: "sha256:abc", ModuleDigest: "abc",
		Runtime: models.RuntimeIsolate, Status: status, TenantID: "acme", AuditIncarnationID: "inc-" + id,
		CPU: 1, MemoryMB: 128, CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	}); err != nil {
		t.Fatal(err)
	}
}

// A stopped isolate sandbox outlives a sandboxd restart: the boot step
// registers it with the new driver, so reconcile keeps its row, and its
// next start loads its bundle on a group host. Before, the boot step took
// back only started sandboxes; the driver then answered "no such sandbox"
// for a stopped one, and the first reconcile deleted it.
func TestStoppedIsolateSandboxOutlivesARestart(t *testing.T) {
	ctx := context.Background()
	svc, host := restartedIsolateService(t)
	createIsolateRow(t, svc, "sb-stopped", models.SandboxStatusStopped)
	createIsolateRow(t, svc, "sb-started", models.SandboxStatusStarted)

	svc.AdoptIsolateSandboxes(ctx)
	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	for _, id := range []string{"sb-stopped", "sb-started"} {
		if _, err := svc.store.Get(ctx, id); err != nil {
			t.Fatalf("reconcile after the restart removed %s: %v", id, err)
		}
	}
	if sb, _ := svc.store.Get(ctx, "sb-stopped"); sb.Status != models.SandboxStatusStopped {
		t.Fatalf("the stopped sandbox after reconcile: %s", sb.Status)
	}

	sb, err := svc.StartSandbox(ctx, "sb-stopped")
	if err != nil || sb.Status != models.SandboxStatusStarted {
		t.Fatalf("its next start: %+v %v", sb, err)
	}
	if !host.holds("sb-stopped") {
		t.Fatal("the start did not load its bundle on a group host")
	}
}

// A start of an isolate sandbox the driver does not know fails with an
// error the caller can read. Before, the driver answered no state and no
// error, and the start read the start time from that nil state.
func TestStartOfAnUnknownIsolateSandboxFails(t *testing.T) {
	ctx := context.Background()
	svc, _ := restartedIsolateService(t)
	createIsolateRow(t, svc, "sb-unknown", models.SandboxStatusStopped)

	_, err := svc.StartSandbox(ctx, "sb-unknown")
	if !errors.Is(err, runtime.ErrInstanceNotFound) {
		t.Fatalf("start of a sandbox the driver does not know: %v", err)
	}
}

// nilStartRuntime answers a start with no state and no error, as the
// isolate driver once did for a sandbox it did not know.
type nilStartRuntime struct{ *recordingRuntime }

func (nilStartRuntime) Start(context.Context, string) (*models.SandboxRuntimeState, error) {
	return nil, nil
}

// Whatever the driver, a start that gets no state and no error is a start
// of a sandbox the runtime does not have: it fails, and undoes what it set
// up, as any failed start does.
func TestStartWithNoRuntimeStateFails(t *testing.T) {
	ctx := context.Background()
	svc, _, admitter := newServiceRuntimeHarness(t, &recordingRuntime{})
	svc.cfg.EnableIsolate = true
	svc.SetIsolateRuntime(nilStartRuntime{&recordingRuntime{}})
	createIsolateRow(t, svc, "sb-x", models.SandboxStatusStopped)

	_, err := svc.StartSandbox(ctx, "sb-x")
	if !errors.Is(err, runtime.ErrInstanceNotFound) {
		t.Fatalf("start with no runtime state: %v", err)
	}
	if snap := admitter.Snapshot(); snap.ReservedMemoryMB != 0 {
		t.Fatalf("the failed start kept its admission: %d MB reserved", snap.ReservedMemoryMB)
	}
}
