package isolate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aerol-ai/microvm/pkg/jsbundle"
	"github.com/aerol-ai/microvm/pkg/models"
)

func TestServeExecRejectsAMethodThatIsNotAToken(t *testing.T) {
	// http.NewRequest rejects a method with a space before any sandbox
	// lookup, so a caller cannot turn METHOD= into a request line.
	d := New(Config{}, nil)
	body, _ := json.Marshal(models.ExecRequest{Command: "/hook", Env: map[string]string{"METHOD": "NOT A METHOD"}})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/exec", bytes.NewReader(body))
	d.ServeToolbox(context.Background(), "sb-1", "", rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s, want 400", rec.Code, rec.Body.String())
	}
}

func TestCreateRejectsAGroupKeyTheJailCannotName(t *testing.T) {
	d := newCreateDriver(t, GroupPerTenant, &fakeSupervisor{})
	_, err := d.Create(context.Background(), models.CreateSandboxRequest{ModuleRef: "a.js", TenantID: "not a key"}, "sb-1", "", nil)
	if err == nil {
		t.Fatal("created a sandbox whose tenant is not a group-key")
	}
}

func TestUpdateEgressPolicyWhenTheGroupIsGone(t *testing.T) {
	// A reload that has not run yet still names the group. If that group
	// was dropped without marking the sandbox for reload, the update has
	// nowhere to push and must keep the record anyway.
	sup := &fakeSupervisor{}
	d := newCreateDriver(t, GroupPerTenant, sup)
	ctx := context.Background()
	if _, err := d.Create(ctx, models.CreateSandboxRequest{ModuleRef: "a.js", TenantID: "acme"}, "sb-1", "", nil); err != nil {
		t.Fatal(err)
	}
	d.groupsMu.Lock()
	delete(d.groups, "acme")
	d.groupsMu.Unlock()
	if err := d.UpdateEgressPolicy("sb-1", true, nil, nil, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	block := d.byID["sb-1"].egress.BlockAll
	d.mu.Unlock()
	if !block {
		t.Fatal("the record did not keep the update")
	}
}

func TestReloadLoadFailureReleasesTheGroup(t *testing.T) {
	sup := &fakeSupervisor{}
	d := newCreateDriver(t, GroupPerTenant, sup)
	ctx := context.Background()
	if _, err := d.Create(ctx, models.CreateSandboxRequest{ModuleRef: "a.js", TenantID: "acme"}, "sb-1", "", nil); err != nil {
		t.Fatal(err)
	}
	sup.hosts[0].loadErr = errors.New("load down")
	d.mu.Lock()
	d.byID["sb-1"].needsReload = true
	d.mu.Unlock()
	if _, err := d.Start(ctx, "sb-1"); err == nil {
		t.Fatal("start reloaded a bundle the host refused")
	}
}

func TestReloadWithoutASupervisor(t *testing.T) {
	d := newCreateDriver(t, GroupPerTenant, &fakeSupervisor{})
	ctx := context.Background()
	if _, err := d.Create(ctx, models.CreateSandboxRequest{ModuleRef: "a.js", TenantID: "acme"}, "sb-1", "", nil); err != nil {
		t.Fatal(err)
	}
	d.supervisor = nil
	d.mu.Lock()
	d.byID["sb-1"].needsReload = true
	d.mu.Unlock()
	if _, err := d.Start(ctx, "sb-1"); err == nil {
		t.Fatal("reloaded with no host supervisor")
	}
}

func TestReloadRejectsATenantThatIsNoLongerAGroupKey(t *testing.T) {
	d := newCreateDriver(t, GroupPerTenant, &fakeSupervisor{})
	ctx := context.Background()
	if _, err := d.Create(ctx, models.CreateSandboxRequest{ModuleRef: "a.js", TenantID: "acme"}, "sb-1", "", nil); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.byID["sb-1"].needsReload = true
	d.byID["sb-1"].tenantID = "not a key"
	d.mu.Unlock()
	if _, err := d.Start(ctx, "sb-1"); err == nil {
		t.Fatal("reloaded under a tenant the jail cannot name")
	}
}

type failingBundleResolver struct{}

func (failingBundleResolver) Resolve(context.Context, string, string) (*jsbundle.Bundle, error) {
	return nil, errors.New("bundle store down")
}

func TestReloadWhenTheBundleCannotBeResolved(t *testing.T) {
	d := newCreateDriver(t, GroupPerTenant, &fakeSupervisor{})
	ctx := context.Background()
	if _, err := d.Create(ctx, models.CreateSandboxRequest{ModuleRef: "a.js", TenantID: "acme"}, "sb-1", "", nil); err != nil {
		t.Fatal(err)
	}
	d.SetBundleResolver(failingBundleResolver{})
	d.mu.Lock()
	d.byID["sb-1"].needsReload = true
	d.mu.Unlock()
	if _, err := d.Start(ctx, "sb-1"); err == nil {
		t.Fatal("reloaded a bundle the resolver refused")
	}
}

func TestNilSupervisorIgnoresALearnObserver(t *testing.T) {
	var s *workerdSupervisor
	s.SetLearnObserver(nil)
}

func TestHostSupervisorLogFileInAWorkerPod(t *testing.T) {
	// In a worker pod the hosts' cgroup must not hold the container's log
	// pipes, so the supervisor points them at a file under the run dir.
	s := newWorkerdSupervisor(Config{
		HostsCgroupRoot: t.TempDir(),
		RunDir:          t.TempDir(),
	}, slog.New(slog.DiscardHandler))
	if s.hostsCgroup == nil {
		t.Fatal("no hosts cgroup")
	}
}

func TestSpawnGroupStartFailure(t *testing.T) {
	s := newWorkerdSupervisor(Config{
		WorkerdPath: "/no/such/workerd",
		RunDir:      t.TempDir(),
	}, slog.New(slog.DiscardHandler))
	if _, err := s.SpawnGroup(context.Background(), JailSpec{GroupKey: "acme"}); err == nil {
		t.Fatal("spawned a group whose workerd binary does not exist")
	}
}

func TestCloseListenerForAPortThatWasNeverOpened(t *testing.T) {
	d := New(Config{}, nil)
	ctx := context.Background()
	if _, err := d.EnsureHTTPListener(ctx, "sb-3", 8080); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		d.net.mu.Lock()
		d.net.closeListenerLocked("sb-3", 8080)
		d.net.mu.Unlock()
	})
	// The sandbox has a listener map; this port is not in it.
	d.net.closeListenerLocked("sb-3", 9)
}
