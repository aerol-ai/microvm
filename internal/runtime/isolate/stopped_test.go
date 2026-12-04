package isolate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// hostSupervisor hands out one given host, so a test can gate its Load.
type hostSupervisor struct{ host *fakeGroupHost }

func (s hostSupervisor) SpawnGroup(context.Context, JailSpec) (GroupHost, error) { return s.host, nil }

// countingHost counts the requests its sandboxes' handlers answer.
func countingHost() (*fakeGroupHost, func() int) {
	h := newFakeGroupHost()
	var mu sync.Mutex
	n := 0
	h.invokeFn = func(context.Context, string, *http.Request) (*http.Response, error) {
		mu.Lock()
		n++
		mu.Unlock()
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Header: make(http.Header)}, nil
	}
	return h, func() int {
		mu.Lock()
		defer mu.Unlock()
		return n
	}
}

func reap(d *Driver) {
	d.groupsMu.Lock()
	for _, g := range d.groups {
		g.lastUsed = time.Now().Add(-2 * time.Hour)
	}
	d.groupsMu.Unlock()
	d.reapIdleGroups(time.Hour)
}

func status(t *testing.T, d *Driver, id string) models.SandboxStatus {
	t.Helper()
	st, err := d.Inspect(context.Background(), id)
	if err != nil || st == nil {
		t.Fatalf("inspect %s: %+v %v", id, st, err)
	}
	return st.Status
}

func execRequest(t *testing.T) *http.Request {
	t.Helper()
	body, _ := json.Marshal(models.ExecRequest{Command: "/"})
	return httptest.NewRequest(http.MethodPost, "/process/execute", bytes.NewReader(body))
}

// A stopped sandbox is not loaded or run on demand: an exec (the toolbox)
// and a request (HTTP ingress) are refused, its handler does not run, and
// the driver keeps reporting it stopped, so reconcile does not mark its
// row started. Only Start loads it, through the service's start (with its
// admission and quota checks). Before, an exec or a request reloaded it
// and ran its handler, and the driver then reported it started.
func TestStoppedSandboxIsNotRunOnDemand(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		// stop leaves sb-1 stopped, as this run or the boot step does.
		stop func(t *testing.T, d *Driver)
	}{
		{name: "stopped in this run, its bundle still loaded", stop: func(t *testing.T, d *Driver) {
			if _, err := d.Create(ctx, models.CreateSandboxRequest{ModuleRef: "a.js", TenantID: "acme"}, "sb-1", "", nil); err != nil {
				t.Fatal(err)
			}
			if err := d.Stop(ctx, "sb-1"); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "stopped, then its group reaped", stop: func(t *testing.T, d *Driver) {
			if _, err := d.Create(ctx, models.CreateSandboxRequest{ModuleRef: "a.js", TenantID: "acme"}, "sb-1", "", nil); err != nil {
				t.Fatal(err)
			}
			if err := d.Stop(ctx, "sb-1"); err != nil {
				t.Fatal(err)
			}
			reap(d)
		}},
		{name: "stopped before a sandboxd restart", stop: func(t *testing.T, d *Driver) {
			d.registerForReload(&models.Sandbox{ID: "sb-1", Runtime: models.RuntimeIsolate, TenantID: "acme",
				ModuleRef: "a.js", Status: models.SandboxStatusStopped})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host, invoked := countingHost()
			d := New(Config{JailUID: 1000, JailGID: 1000, JailChrootBase: "/srv/jail"}, nil)
			d.SetBundleResolver(stubResolver{})
			d.SetHostSupervisor(hostSupervisor{host: host})
			tc.stop(t, d)
			loadsBefore := host.LoadedCount()

			if _, err := d.InvokeHTTP(ctx, "sb-1", httptest.NewRequest(http.MethodGet, "/", nil)); !errors.Is(err, ErrSandboxNotRunning) {
				t.Fatalf("invoke of a stopped sandbox: %v", err)
			}
			rec := httptest.NewRecorder()
			if err := d.guestHTTPProxy("sb-1", 8080, rec, httptest.NewRequest(http.MethodGet, "/", nil)); !errors.Is(err, ErrSandboxNotRunning) {
				t.Fatalf("a request to a stopped sandbox: %v", err)
			}
			// The ingress mediator Caddy dials answers 409, not 502.
			d.net.SyncAllowedPorts("sb-1", []int{8080})
			rec = httptest.NewRecorder()
			d.net.serveHTTP("sb-1", 8080, rec, httptest.NewRequest(http.MethodGet, "/", nil))
			if rec.Code != http.StatusConflict {
				t.Fatalf("a request through the mediator to a stopped sandbox = %d %s, want 409", rec.Code, rec.Body)
			}
			rec = httptest.NewRecorder()
			d.ServeToolbox(ctx, "sb-1", "", rec, execRequest(t))
			if rec.Code != http.StatusConflict {
				t.Fatalf("exec on a stopped sandbox = %d %s, want 409", rec.Code, rec.Body)
			}
			if n := invoked(); n != 0 {
				t.Fatalf("the stopped sandbox's handler ran %d times", n)
			}
			if host.LoadedCount() != loadsBefore {
				t.Fatalf("a refused call loaded the bundle: %d loaded, was %d", host.LoadedCount(), loadsBefore)
			}
			if got := status(t, d, "sb-1"); got != models.SandboxStatusStopped {
				t.Fatalf("after the refused calls the driver reports %s", got)
			}

			// A start loads it, and then it answers.
			if st, err := d.Start(ctx, "sb-1"); err != nil || st.Status != models.SandboxStatusStarted {
				t.Fatalf("start: %+v %v", st, err)
			}
			if _, err := d.InvokeHTTP(ctx, "sb-1", httptest.NewRequest(http.MethodGet, "/", nil)); err != nil {
				t.Fatalf("invoke after the start: %v", err)
			}
			if n := invoked(); n != 1 {
				t.Fatalf("handler ran %d times after the start, want 1", n)
			}
		})
	}
}

// A started sandbox whose group the idle reaper stopped is still started:
// the reap only frees the group's process. The driver keeps reporting it
// started, so reconcile keeps its row started, and its next exec or request
// loads it again. Before, the reap marked it stopped: reconcile then wrote
// the row stopped, and the next request ran it anyway.
func TestIdleReapedSandboxStaysStartedAndLoadsOnDemand(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, d *Driver)
	}{
		{name: "reaped in this run", setup: func(t *testing.T, d *Driver) {
			if _, err := d.Create(ctx, models.CreateSandboxRequest{ModuleRef: "a.js", TenantID: "acme"}, "sb-1", "", nil); err != nil {
				t.Fatal(err)
			}
			reap(d)
		}},
		{name: "running before a sandboxd restart, its isolate gone", setup: func(t *testing.T, d *Driver) {
			d.registerForReload(&models.Sandbox{ID: "sb-1", Runtime: models.RuntimeIsolate, TenantID: "acme",
				ModuleRef: "a.js", Status: models.SandboxStatusStarted})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sup := &fakeSupervisor{}
			d := newCreateDriver(t, GroupPerTenant, sup)
			tc.setup(t, d)
			d.mu.Lock()
			needs := d.byID["sb-1"].needsReload
			d.mu.Unlock()
			if !needs {
				t.Fatal("not marked for a reload")
			}
			if got := status(t, d, "sb-1"); got != models.SandboxStatusStarted {
				t.Fatalf("the driver reports %s for a started sandbox with no isolate", got)
			}
			spawns := sup.spawnCount()
			if _, err := d.InvokeHTTP(ctx, "sb-1", httptest.NewRequest(http.MethodGet, "/", nil)); err != nil {
				t.Fatalf("invoke: %v", err)
			}
			rec := httptest.NewRecorder()
			d.ServeToolbox(ctx, "sb-1", "", rec, execRequest(t))
			if rec.Code != http.StatusOK {
				t.Fatalf("exec = %d %s", rec.Code, rec.Body)
			}
			if sup.spawnCount() != spawns+1 {
				t.Fatalf("spawns = %d, want one more than %d (the reload)", sup.spawnCount(), spawns)
			}
			if got := status(t, d, "sb-1"); got != models.SandboxStatusStarted {
				t.Fatalf("after the reload: %s", got)
			}
		})
	}
}

// A stop that lands while a request reloads the sandbox wins: the reload
// does not write the sandbox back to started, and the request is refused.
// Before, the reload set it started at its end, over the stop.
func TestStopDuringAnOnDemandReloadWins(t *testing.T) {
	ctx := context.Background()
	host := newFakeGroupHost()
	d := New(Config{JailUID: 1000, JailGID: 1000, JailChrootBase: "/srv/jail"}, nil)
	d.SetBundleResolver(stubResolver{})
	d.SetHostSupervisor(hostSupervisor{host: host})
	d.registerForReload(&models.Sandbox{ID: "sb-1", Runtime: models.RuntimeIsolate, TenantID: "acme",
		ModuleRef: "a.js", Status: models.SandboxStatusStarted})
	host.inLoad = make(chan struct{})
	host.loadGate = make(chan struct{})

	done := make(chan error, 1)
	go func() {
		_, err := d.InvokeHTTP(ctx, "sb-1", httptest.NewRequest(http.MethodGet, "/", nil))
		done <- err
	}()
	<-host.inLoad
	if err := d.Stop(ctx, "sb-1"); err != nil {
		t.Fatal(err)
	}
	close(host.loadGate)
	if err := <-done; !errors.Is(err, ErrSandboxNotRunning) {
		t.Fatalf("the request that raced the stop: %v", err)
	}
	if got := status(t, d, "sb-1"); got != models.SandboxStatusStopped {
		t.Fatalf("after the reload the driver reports %s, want the stop's stopped", got)
	}
}

// A reload with no lifecycle lock (an exec or a request) that races a
// destroy leaves nothing on the group: not the sandbox's member id, which
// kept the group from its last-member teardown, and not its loaded bundle.
// Before, both stayed until the idle reaper or a restart.
func TestReloadRacingADestroyLeavesNothingOnTheGroup(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		// sibling: another sandbox shares the group, so it must stay up.
		sibling bool
		// duringLoad: the destroy lands while the bundle loads; otherwise
		// while it resolves, before the group is taken.
		duringLoad bool
	}{
		{name: "destroyed while the bundle resolves, alone on its group"},
		{name: "destroyed while the bundle loads, alone on its group", duringLoad: true},
		{name: "destroyed while the bundle resolves, beside another sandbox", sibling: true},
		{name: "destroyed while the bundle loads, beside another sandbox", sibling: true, duringLoad: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := newFakeGroupHost()
			d := New(Config{JailUID: 1000, JailGID: 1000, JailChrootBase: "/srv/jail"}, nil)
			d.SetBundleResolver(stubResolver{})
			d.SetHostSupervisor(hostSupervisor{host: host})
			if tc.sibling {
				if _, err := d.Create(ctx, models.CreateSandboxRequest{ModuleRef: "a.js", TenantID: "acme"}, "sb-2", "", nil); err != nil {
					t.Fatal(err)
				}
			}
			d.registerForReload(&models.Sandbox{ID: "sb-1", Runtime: models.RuntimeIsolate, TenantID: "acme",
				ModuleRef: "a.js", Status: models.SandboxStatusStarted})

			var err error
			if tc.duringLoad {
				host.inLoad = make(chan struct{})
				host.loadGate = make(chan struct{})
				done := make(chan error, 1)
				go func() {
					_, err := d.InvokeHTTP(ctx, "sb-1", httptest.NewRequest(http.MethodGet, "/", nil))
					done <- err
				}()
				<-host.inLoad
				if derr := d.Destroy(ctx, &models.Sandbox{ID: "sb-1"}); derr != nil {
					t.Fatal(derr)
				}
				close(host.loadGate)
				err = <-done
			} else {
				d.SetBundleResolver(destroyingResolver{d: d})
				_, err = d.InvokeHTTP(ctx, "sb-1", httptest.NewRequest(http.MethodGet, "/", nil))
			}
			if err == nil {
				t.Fatal("a request to a sandbox destroyed while it reloaded answered")
			}

			host.mu.Lock()
			holds, stopped := host.loaded["sb-1"], host.stopped
			host.mu.Unlock()
			if holds {
				t.Fatal("the destroyed sandbox's bundle stayed loaded on the group")
			}
			d.groupsMu.Lock()
			g := d.groups["acme"]
			var member bool
			if g != nil {
				_, member = g.members["sb-1"]
			}
			d.groupsMu.Unlock()
			if member {
				t.Fatal("the destroyed sandbox stayed a member of the group")
			}
			if tc.sibling {
				if g == nil || stopped {
					t.Fatalf("the group of the other sandbox went down: group %v, stopped %v", g, stopped)
				}
			} else if g != nil || !stopped {
				t.Fatalf("the emptied group was not torn down: group %v, stopped %v", g, stopped)
			}
		})
	}
}
