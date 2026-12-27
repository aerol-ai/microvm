package service

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/caddy"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

// rollbackRuntime is recordingRuntime with the parts of a real driver the
// start's rollback leans on: a stop on an ended context fails, as a Docker
// or containerd call does, and the stop-time clears of an address are
// recorded, in order with the stop (calls). applyPolicyErr fails the
// start's egress apply, and clearErr the address's rule clear. A slowStop
// takes all the time its context gives it, and then stops; afterSlowStop,
// if set, runs as it ends.
type rollbackRuntime struct {
	*recordingRuntime
	applyPolicyErr error
	clearErr       error
	slowStop       bool
	afterSlowStop  func()
	ruleClears     []string
	policyClears   []string
	calls          []string // "stop", "rules:<ip>", "policy:<ip>"
}

func (r *rollbackRuntime) Stop(ctx context.Context, ref string) error {
	if r.slowStop {
		<-ctx.Done()
		if r.afterSlowStop != nil {
			r.afterSlowStop()
		}
	} else if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	r.calls = append(r.calls, "stop")
	r.mu.Unlock()
	return r.recordingRuntime.Stop(ctx, ref)
}

func (r *rollbackRuntime) ApplyEgressPolicy(string, []string, []string) error {
	return r.applyPolicyErr
}

func (r *rollbackRuntime) ClearNetworkRules(ip string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ruleClears = append(r.ruleClears, ip)
	r.calls = append(r.calls, "rules:"+ip)
	return r.clearErr
}

func (r *rollbackRuntime) ClearEgressPolicy(ip string, _, _ []string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.policyClears = append(r.policyClears, ip)
	r.calls = append(r.calls, "policy:"+ip)
	return nil
}

// clearedAfterStop reports whether ip's rules and policy were both cleared
// after the last stop: never before it, which would run the sandbox
// unfiltered until it ends.
func (r *rollbackRuntime) clearedAfterStop(ip string) bool {
	last := -1
	for i, c := range r.calls {
		if c == "stop" {
			last = i
		}
	}
	after := r.calls[last+1:]
	return last >= 0 && slices.Contains(after, "rules:"+ip) && slices.Contains(after, "policy:"+ip)
}

// rollbackCaddy is routeAdminCaddyFake with one route's writes and deletes
// refused (500) while failID is set; onFail runs as it refuses a write.
// While hangDeletes is set, every other route delete gets no answer until
// its caller gives up. A read of the config (reconcile's route GC) finds
// it empty.
type rollbackCaddy struct {
	*routeAdminCaddyFake
	mu          sync.Mutex
	failID      string
	onFail      func()
	hangDeletes bool
}

func (c *rollbackCaddy) setFail(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failID = id
}

func (c *rollbackCaddy) setHangDeletes(hang bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hangDeletes = hang
}

// seedRoute puts an HTTP route in place, as an earlier start or stop left it.
func (c *rollbackCaddy) seedRoute(id string) {
	c.routeAdminCaddyFake.mu.Lock()
	defer c.routeAdminCaddyFake.mu.Unlock()
	c.httpRouteIDs[id] = struct{}{}
}

func (c *rollbackCaddy) handler(t *testing.T) http.Handler {
	inner := c.routeAdminCaddyFake.handler(t)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		fail, onFail, hang := c.failID, c.onFail, c.hangDeletes
		c.mu.Unlock()
		if fail != "" && r.URL.Path == "/id/"+fail && (r.Method == http.MethodPatch || r.Method == http.MethodDelete) {
			if onFail != nil && r.Method == http.MethodPatch {
				onFail()
			}
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		if hang && r.Method == http.MethodDelete {
			<-r.Context().Done()
			return
		}
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("{}"))
			return
		}
		inner.ServeHTTP(w, r)
	})
}

// withRollbackCaddy points svc at a fake Caddy admin API.
func withRollbackCaddy(t *testing.T, svc *Service, serverless bool) *rollbackCaddy {
	t.Helper()
	fake := &rollbackCaddy{routeAdminCaddyFake: newRouteAdminCaddyFake()}
	server := httptest.NewServer(fake.handler(t))
	t.Cleanup(server.Close)
	svc.cfg = config.Config{Runtime: models.RuntimeDocker, ToolboxPort: 4321, EnableCaddy: true, CaddyAdminURL: server.URL,
		CaddyServerID: "srv0", Domain: "sandbox.example.com", HTTPClientTimeout: time.Second, EnableServerless: serverless}
	svc.caddy = caddy.New(svc.cfg)
	return fake
}

// refuseStarted makes the store refuse to write id started, until heal.
func refuseStarted(t *testing.T, dbPath, id string) (heal func()) {
	t.Helper()
	db, err := sql.Open("sqlite3", sqliteDSNForTest(dbPath))
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TRIGGER refuse_started BEFORE UPDATE OF status ON sandboxes
		WHEN NEW.id = '` + id + `' AND NEW.status = 'started'
		BEGIN SELECT RAISE(ABORT, 'run state write refused'); END;`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	return func() {
		if _, err := db.Exec(`DROP TRIGGER refuse_started`); err != nil {
			t.Fatalf("drop trigger: %v", err)
		}
	}
}

// refuseFailed makes the store refuse to write id's failure (status
// error), until heal.
func refuseFailed(t *testing.T, dbPath, id string) (heal func()) {
	t.Helper()
	db, err := sql.Open("sqlite3", sqliteDSNForTest(dbPath))
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TRIGGER refuse_failed BEFORE UPDATE OF status ON sandboxes
		WHEN NEW.id = '` + id + `' AND NEW.status = 'error'
		BEGIN SELECT RAISE(ABORT, 'failure write refused'); END;`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	return func() {
		if _, err := db.Exec(`DROP TRIGGER refuse_failed`); err != nil {
			t.Fatalf("drop trigger: %v", err)
		}
	}
}

// A start that fails after its runtime started the sandbox stops it again
// and gives back all it took: the run, the egress on its new address, the
// routes it published, its mounts and its admission. The row records the
// failure, and a second start works. The route writes and the run-state
// write used to return with the sandbox running behind a stopped row,
// admission held and mounts mounted: a Caddy admin error was enough.
func TestStartFailureAfterRuntimeStartRollsBack(t *testing.T) {
	const (
		oldIP = "10.0.0.40"
		newIP = "10.0.0.75"
		port  = 8080
		host  = "app.example.org"
	)
	type plantArgs struct {
		id     string
		dbPath string
		fake   *rollbackCaddy
		rt     *rollbackRuntime
		cancel context.CancelFunc
	}
	cases := []struct {
		name string
		// plant makes the start fail, and returns the fix the second start
		// runs with.
		plant func(t *testing.T, a plantArgs) (heal func())
		// wantErr is in the start's error and the row's last_error; empty
		// for a failure whose text depends on timing.
		wantErr string
		// routesIn: the start reached its route writes.
		routesIn bool
		// stopFails: the rollback's stop fails too.
		stopFails bool
		// serverless: the row is an armed serverless sandbox.
		serverless bool
		// routesKept: the rollback's route deletes get no answer, so the
		// routes they were to remove stay.
		routesKept bool
		// rowRefused: the store refuses the row's failure write, so the
		// row stays as it was and the rollback logs the failed write.
		rowRefused bool
	}{
		{
			name: "egress apply fails",
			plant: func(_ *testing.T, a plantArgs) func() {
				a.rt.applyPolicyErr = errors.New("iptables refused")
				return func() { a.rt.applyPolicyErr = nil }
			},
			wantErr: "apply egress policy on start: iptables refused",
		},
		{
			name: "public route write fails",
			plant: func(_ *testing.T, a plantArgs) func() {
				a.fake.setFail(caddy.SandboxRouteID(a.id))
				return func() { a.fake.setFail("") }
			},
			wantErr:  "patch caddy route failed: 500",
			routesIn: true,
		},
		{
			// The run may still be going: it keeps its rules, mounts and
			// admission, as after a failed stop, and the row records the
			// failure. A refused route delete is logged.
			name: "the stop fails too",
			plant: func(_ *testing.T, a plantArgs) func() {
				a.fake.setFail(caddy.SandboxRouteID(a.id))
				a.rt.stopErr = errors.New("engine busy")
				return func() { a.fake.setFail(""); a.rt.stopErr = nil }
			},
			wantErr:   "patch caddy route failed: 500",
			routesIn:  true,
			stopFails: true,
		},
		{
			name: "port route write fails after the public route",
			plant: func(_ *testing.T, a plantArgs) func() {
				a.fake.setFail(caddy.PortRouteID(a.id, port))
				return func() { a.fake.setFail("") }
			},
			wantErr:  "patch caddy route failed: 500",
			routesIn: true,
		},
		{
			name: "run-state write fails",
			plant: func(t *testing.T, a plantArgs) func() {
				return refuseStarted(t, a.dbPath, a.id)
			},
			wantErr:  "run state write refused",
			routesIn: true,
		},
		{
			// The caller's context ends during the start (a wake's budget,
			// a client gone): the rollback still runs to the end.
			name: "the caller's context ends during the start",
			plant: func(_ *testing.T, a plantArgs) func() {
				a.fake.mu.Lock()
				a.fake.failID, a.fake.onFail = caddy.PortRouteID(a.id, port), a.cancel
				a.fake.mu.Unlock()
				return func() { a.fake.setFail("") }
			},
			routesIn: true,
		},
		{
			// A stop that takes its whole budget (a VM writing a large
			// snapshot) leaves the route deletes and the row write their
			// own. The stop's budget is cut short; when it ends, the
			// normal budget is back for the contexts made after the stop,
			// so the steps after it do not have to fit in a short one
			// under load (#2442).
			name: "a slow stop",
			plant: func(t *testing.T, a plantArgs) func() {
				restore := createRollbackTimeout
				createRollbackTimeout = 200 * time.Millisecond
				t.Cleanup(func() { createRollbackTimeout = restore })
				a.fake.setFail(caddy.PortRouteID(a.id, port))
				a.rt.slowStop = true
				a.rt.afterSlowStop = func() { createRollbackTimeout = restore }
				return func() { a.fake.setFail(""); a.rt.slowStop = false }
			},
			wantErr:  "patch caddy route failed: 500",
			routesIn: true,
		},
		{
			// Route deletes that get no answer (a Caddy that is
			// struggling, likely when a route write is what failed the
			// start) use all the steps' budget. The row write has its own,
			// and still records the failed start (#2442).
			name: "slow route deletes",
			plant: func(t *testing.T, a plantArgs) func() {
				restore := createRollbackTimeout
				createRollbackTimeout = 800 * time.Millisecond
				t.Cleanup(func() { createRollbackTimeout = restore })
				a.fake.setFail(caddy.PortRouteID(a.id, port))
				a.fake.setHangDeletes(true)
				return func() { a.fake.setFail(""); a.fake.setHangDeletes(false) }
			},
			wantErr:    "patch caddy route failed: 500",
			routesIn:   true,
			routesKept: true,
		},
		{
			// The store refuses the failure write: the row stays as it
			// was, and the rollback says so in the log (#2442).
			name: "the row write is refused too",
			plant: func(t *testing.T, a plantArgs) func() {
				a.fake.setFail(caddy.SandboxRouteID(a.id))
				healRow := refuseFailed(t, a.dbPath, a.id)
				return func() { a.fake.setFail(""); healRow() }
			},
			wantErr:    "patch caddy route failed: 500",
			routesIn:   true,
			rowRefused: true,
		},
		{
			// Its stop left a wake route, which the start's route replaced:
			// the rollback puts it back, as a stop leaves it.
			name: "an armed serverless sandbox gets its wake route back",
			plant: func(t *testing.T, a plantArgs) func() {
				return refuseStarted(t, a.dbPath, a.id)
			},
			wantErr:    "run state write refused",
			routesIn:   true,
			serverless: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := "sb-start-rollback"
			dbPath := filepath.Join(t.TempDir(), "state.db")
			base := &recordingRuntime{startState: &models.SandboxRuntimeState{SandboxID: id, ContainerID: "ctr-new", ContainerIP: newIP, Status: models.SandboxStatusStarted}}
			rt := &rollbackRuntime{recordingRuntime: base}
			svc, st, _ := newServiceRuntimeHarnessAtPath(t, dbPath, rt)
			logs := &syncWriter{}
			svc.logger = slog.New(slog.NewTextHandler(logs, nil))
			fake := withRollbackCaddy(t, svc, tc.serverless)
			// A mount leaves the sandbox's mount folder; the rollback's
			// unmount is what removes it.
			mountRoot := filepath.Join(t.TempDir(), "mounts")
			mgr, err := mounts.New(slog.New(slog.NewTextHandler(io.Discard, nil)), mounts.Config{RootDir: mountRoot, CredDir: filepath.Join(t.TempDir(), "cred"), WaitTimeout: time.Second})
			if err != nil {
				t.Fatalf("mounts.New: %v", err)
			}
			t.Cleanup(mgr.Close)
			svc.mounts = mgr
			mountDir := filepath.Join(mountRoot, id)
			if err := os.MkdirAll(filepath.Join(mountDir, "0"), 0o700); err != nil {
				t.Fatal(err)
			}

			ctx := context.Background()
			now := time.Now().UTC()
			seed := &models.Sandbox{
				ID: id, Image: "alpine:3.20", Status: models.SandboxStatusStopped, StatusReason: models.StatusReasonUserStop,
				Runtime: models.RuntimeDocker, ContainerID: "ctr-new", ContainerIP: oldIP, CPU: 1, MemoryMB: 256, DiskGB: 5,
				NetworkAllowOut: []string{"10.1.0.0/16"},
				CreatedAt:       now, UpdatedAt: now, LastActiveAt: now,
			}
			if tc.serverless {
				seed.Lifecycle.Serverless, seed.WakeArmed = true, true
				fake.seedRoute(caddy.WakePortRouteID(id, port))
			}
			if err := st.Create(ctx, seed); err != nil {
				t.Fatalf("seed sandbox: %v", err)
			}
			if err := st.UpsertPort(ctx, models.ExposedPort{SandboxID: id, Port: port, Protocol: models.ExposedPortProtocolHTTP, PublicURL: "https://" + id + "-8080.sandbox.example.com", CreatedAt: now}); err != nil {
				t.Fatalf("UpsertPort: %v", err)
			}
			// A custom domain's own route: only the delete of all the
			// public routes takes it, not the root route's delete.
			if err := st.AddCustomDomain(ctx, id, host, 0); err != nil {
				t.Fatalf("AddCustomDomain: %v", err)
			}
			customRoute := caddy.IngressCustomDomainHTTPRouteID(id, host)
			fake.seedRoute(customRoute)

			startCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			heal := tc.plant(t, plantArgs{id: id, dbPath: dbPath, fake: fake, rt: rt, cancel: cancel})
			// A failed start must not leave the sandbox in the warm cache.
			svc.warmCacheSet(id)

			_, err = svc.StartSandbox(startCtx, id)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("StartSandbox() error = %v, want %q", err, tc.wantErr)
			}
			if !slices.Equal(base.startRefs, []string{"ctr-new"}) || !slices.Equal(base.stopRefs, []string{"ctr-new"}) {
				t.Fatalf("runtime starts %v, stops %v; want the run started once and stopped once", base.startRefs, base.stopRefs)
			}
			got, err := st.Get(ctx, id)
			if err != nil {
				t.Fatalf("store.Get: %v", err)
			}
			if tc.rowRefused {
				if got.Status != models.SandboxStatusStopped || got.LastError != "" {
					t.Fatalf("row after a refused failure write: status %q, last_error %q; want it as it was", got.Status, got.LastError)
				}
				if out := logs.String(); !strings.Contains(out, "start: the failed start is not recorded on the row") || !strings.Contains(out, "failure write refused") {
					t.Fatalf("the refused row write is not in the log:\n%s", out)
				}
			} else if got.Status != models.SandboxStatusError || got.LastError == "" || !strings.Contains(got.LastError, tc.wantErr) {
				t.Fatalf("row after the failed start: status %q, last_error %q; want error with %q", got.Status, got.LastError, tc.wantErr)
			}
			if svc.warmCacheHit(id) {
				t.Fatal("the failed start left the sandbox in the warm cache")
			}
			mode, reason := svc.consumeExpectedStopReason(id)
			_, mountErr := os.Stat(mountDir)
			active := svc.Capacity().SandboxesActive

			if tc.stopFails {
				// Clearing the rules of a run that may still go would leave
				// it unfiltered; unmounting would pull its mounts away.
				switch {
				case mode != stopModeInvoluntary:
					t.Fatalf("expected stop after a failed stop: %v; want it dropped, so a later exit is a crash", mode)
				case len(rt.ruleClears) != 0 || len(rt.policyClears) != 0:
					t.Fatalf("clears after a failed stop: rules %v, policy %v; want none", rt.ruleClears, rt.policyClears)
				case mountErr != nil:
					t.Fatalf("mount folder after a failed stop: %v; want it kept", mountErr)
				case active != 1:
					t.Fatalf("active sandboxes after a failed stop = %d, want its admission kept", active)
				}
			} else {
				wantMode := stopModeManual
				if tc.serverless {
					wantMode = stopModeLifecycle
				}
				switch {
				case mode != wantMode || reason != models.StatusReasonUserStop:
					t.Fatalf("expected stop = %v %q, want %v %q: its exit event must not be taken for a crash", mode, reason, wantMode, models.StatusReasonUserStop)
				case !errors.Is(mountErr, os.ErrNotExist):
					t.Fatalf("mount folder after the failed start: %v; want it unmounted and removed", mountErr)
				case active != 0:
					t.Fatalf("active sandboxes after the failed start = %d, want the admission released", active)
				case !tc.routesKept && (fake.hasHTTPRoute(caddy.SandboxRouteID(id)) || fake.hasHTTPRoute(caddy.PortRouteID(id, port))):
					t.Fatal("a route of the failed start is left, dialing a stopped sandbox")
				case tc.routesIn && !tc.routesKept && fake.hasHTTPRoute(customRoute):
					t.Fatal("the custom domain's route is left, dialing a stopped sandbox")
				case tc.serverless && !fake.hasHTTPRoute(caddy.WakePortRouteID(id, port)):
					t.Fatal("the armed sandbox lost its wake route: the next request cannot wake it")
				case !rt.clearedAfterStop(newIP):
					// The rules went in at the new address (Docker's may
					// differ from the row's), and come off it once the run
					// ended, as a stop takes them off.
					t.Fatalf("calls %v: want the rules at %s cleared after the stop", rt.calls, newIP)
				}
			}

			// A retry starts it.
			heal()
			started, err := svc.StartSandbox(ctx, id)
			if err != nil {
				t.Fatalf("second StartSandbox() error = %v", err)
			}
			if started.Status != models.SandboxStatusStarted || started.ContainerIP != newIP || started.LastError != "" {
				t.Fatalf("second start = status %q ip %q last_error %q, want started at %s with no error", started.Status, started.ContainerIP, started.LastError, newIP)
			}
			if !fake.hasHTTPRoute(caddy.SandboxRouteID(id)) || !(fake.hasHTTPRoute(caddy.PortRouteID(id, port)) || fake.hasHTTPRoute(caddy.WakePortRouteID(id, port))) {
				t.Fatal("second start: routes not published")
			}
			if c := svc.Capacity(); c.SandboxesActive != 1 {
				t.Fatalf("capacity after the second start = %+v, want it admitted once", c)
			}
			if len(base.stopRefs) != 1 {
				t.Fatalf("runtime stops after the second start = %v, want only the rollback's", base.stopRefs)
			}
		})
	}
}

// listingVM drops a VM from its listing once it is stopped, as the
// Firecracker driver does.
type listingVM struct {
	*recordingRuntime
}

func (r *listingVM) Stop(ctx context.Context, ref string) error {
	err := r.recordingRuntime.Stop(ctx, ref)
	r.mu.Lock()
	delete(r.managed, ref)
	r.mu.Unlock()
	return err
}

// A start of a sandbox whose row already says started (a retry, the second
// of two concurrent calls) did not begin its run: every runtime answers a
// start of a running sandbox with that run. A route or run-state failure
// in it leaves the sandbox running, as before the call. Stopping it took a
// healthy sandbox down over one Caddy error (review of #1783).
func TestStartOfStartedSandboxKeepsItsRun(t *testing.T) {
	const ip, port = "10.0.0.75", 8080
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, dbPath, id string, fake *rollbackCaddy) error
	}{
		{"route write fails", func(_ *testing.T, _, id string, fake *rollbackCaddy) error {
			fake.setFail(caddy.SandboxRouteID(id))
			return nil
		}},
		{"run-state write fails", func(t *testing.T, dbPath, id string, _ *rollbackCaddy) error {
			refuseStarted(t, dbPath, id)
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const id = "sb-dup"
			dbPath := filepath.Join(t.TempDir(), "state.db")
			rt := &recordingRuntime{startState: &models.SandboxRuntimeState{SandboxID: id, ContainerID: "ctr-1", ContainerIP: ip, Status: models.SandboxStatusStarted}}
			svc, st, _ := newServiceRuntimeHarnessAtPath(t, dbPath, rt)
			fake := withRollbackCaddy(t, svc, false)
			ctx := context.Background()
			now := time.Now().UTC()
			public := true
			if err := st.Create(ctx, &models.Sandbox{ID: id, Image: "alpine:3.20", Status: models.SandboxStatusStopped, Runtime: models.RuntimeDocker,
				ContainerID: "ctr-1", ContainerIP: ip, CPU: 1, MemoryMB: 256, DiskGB: 5, AllowPublicTraffic: &public,
				CreatedAt: now, UpdatedAt: now, LastActiveAt: now}); err != nil {
				t.Fatalf("seed: %v", err)
			}
			if err := st.UpsertPort(ctx, models.ExposedPort{SandboxID: id, Port: port, Protocol: models.ExposedPortProtocolHTTP, PublicURL: "https://x", CreatedAt: now}); err != nil {
				t.Fatalf("UpsertPort: %v", err)
			}
			if _, err := svc.StartSandbox(ctx, id); err != nil {
				t.Fatalf("first start: %v", err)
			}
			_ = tc.plant(t, dbPath, id, fake)
			if _, err := svc.StartSandbox(ctx, id); err == nil {
				t.Fatal("the second start: want its error")
			}
			got, _ := st.Get(ctx, id)
			if len(rt.stopRefs) != 0 || got.Status != models.SandboxStatusStarted || got.LastError != "" {
				t.Fatalf("a running sandbox was taken down by a second start: stops %v, row %s %q", rt.stopRefs, got.Status, got.LastError)
			}
			if svc.Capacity().SandboxesActive != 1 || !fake.hasHTTPRoute(caddy.SandboxRouteID(id)) || !fake.hasHTTPRoute(caddy.PortRouteID(id, port)) {
				t.Fatalf("a running sandbox lost its admission or routes: active %d", svc.Capacity().SandboxesActive)
			}
		})
	}
}

// The same for a Firecracker VM, and then a reconcile pass, which reaps a
// Firecracker row in error with no VM, its disk with it: the rolled-back
// VM was gone and its row said error.
func TestStartOfStartedFirecrackerSandboxKeepsItsRun(t *testing.T) {
	const id, ip, port = "sb-vm", "10.0.0.76", 8080
	base := &recordingRuntime{
		startState: &models.SandboxRuntimeState{SandboxID: id, ContainerID: id, ContainerIP: ip, Status: models.SandboxStatusStarted},
		managed:    map[string]*models.SandboxRuntimeState{},
	}
	svc, st, _ := newServiceRuntimeHarnessAtPath(t, filepath.Join(t.TempDir(), "state.db"), &recordingRuntime{})
	fake := withRollbackCaddy(t, svc, false)
	svc.firecracker = &listingVM{recordingRuntime: base}
	svc.admitter = capacity.New(capacity.HostInfo{CPUCores: 8, MemoryTotalMB: 16384,
		SupportedRuntimes: []string{models.RuntimeDocker, models.RuntimeFirecracker}},
		capacity.Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1}, nil)
	ctx := context.Background()
	now := time.Now().UTC()
	public := true
	if err := st.Create(ctx, &models.Sandbox{ID: id, Name: id, AuditIncarnationID: "inc-1", Image: "alpine:3.20", Status: models.SandboxStatusStopped,
		Runtime: models.RuntimeFirecracker, CPU: 1, MemoryMB: 256, DiskGB: 5, AllowPublicTraffic: &public,
		CreatedAt: now, UpdatedAt: now, LastActiveAt: now}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if err := st.UpsertPort(ctx, models.ExposedPort{SandboxID: id, Port: port, Protocol: models.ExposedPortProtocolHTTP, PublicURL: "https://x", CreatedAt: now}); err != nil {
		t.Fatalf("UpsertPort: %v", err)
	}
	if _, err := svc.StartSandbox(ctx, id); err != nil {
		t.Fatalf("first start: %v", err)
	}
	running := &models.SandboxRuntimeState{SandboxID: id, ContainerID: id, ContainerIP: ip, Status: models.SandboxStatusStarted}
	base.mu.Lock()
	base.managed[id] = running
	base.mu.Unlock()
	base.setInspect(id, running)

	fake.setFail(caddy.SandboxRouteID(id))
	if _, err := svc.StartSandbox(ctx, id); err == nil {
		t.Fatal("the second start: want the Caddy error")
	}
	if got, _ := st.Get(ctx, id); len(base.stopRefs) != 0 || got.Status != models.SandboxStatusStarted {
		t.Fatalf("a running VM was stopped by a second start: stops %v, row %s", base.stopRefs, got.Status)
	}
	fake.setFail("")
	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if _, err := st.Get(ctx, id); err != nil || len(base.destroyIDs) != 0 {
		t.Fatalf("after reconcile: row %v, destroyed %v; want the VM kept", err, base.destroyIDs)
	}
}

// A restart on failure that meets one Caddy error is rolled back to the
// stopped row it was, so its backoff goes on; the rollback's stop is
// expected, so its exit event neither names a program exit nor ends the
// restarts. Before, the row went to error, which ends the restarts, and
// the exit (toolboxd ends 0 on SIGTERM) was recorded as program_exited.
func TestRestartRollbackKeepsTheRestart(t *testing.T) {
	const ip, port = "10.0.0.78", 8080
	for _, engine := range []string{models.ContainerEngineDocker, models.ContainerEngineContainerd} {
		t.Run(engine, func(t *testing.T) {
			const id = "sb-rof"
			rt := &recordingRuntime{startState: &models.SandboxRuntimeState{SandboxID: id, ContainerID: "ctr-rof", ContainerIP: ip, Status: models.SandboxStatusStarted}}
			svc, st, _ := newServiceRuntimeHarnessAtPath(t, filepath.Join(t.TempDir(), "state.db"), rt)
			if engine == models.ContainerEngineContainerd {
				svc.containerd = rt
			}
			fake := withRollbackCaddy(t, svc, false)
			var delays []time.Duration
			now := time.Now().UTC()
			svc.restartClock = func() time.Time { return now }
			svc.restartAfterFunc = func(d time.Duration, _ func()) restartTimer {
				delays = append(delays, d)
				return stoppedTimer{}
			}
			ctx := context.Background()
			public, code := true, 137
			if err := st.Create(ctx, &models.Sandbox{ID: id, Image: "alpine:3.20", Status: models.SandboxStatusStopped,
				StatusReason: models.StatusReasonCrashed, ExitCode: &code, Runtime: models.RuntimeDocker, Engine: engine,
				ContainerID: "ctr-rof", ContainerIP: ip, CPU: 1, MemoryMB: 256, DiskGB: 5, AllowPublicTraffic: &public,
				Lifecycle: models.Lifecycle{RestartOnFailure: true}, CreatedAt: now, UpdatedAt: now, LastActiveAt: now}); err != nil {
				t.Fatalf("seed: %v", err)
			}
			if err := st.UpsertPort(ctx, models.ExposedPort{SandboxID: id, Port: port, Protocol: models.ExposedPortProtocolHTTP, PublicURL: "https://x", CreatedAt: now}); err != nil {
				t.Fatalf("UpsertPort: %v", err)
			}
			if err := st.ScheduleRestart(ctx, id, 1, now.Add(-time.Second)); err != nil {
				t.Fatalf("ScheduleRestart: %v", err)
			}
			const cause = "patch caddy route failed: 500"
			check := func(when string) {
				t.Helper()
				row, err := st.Get(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				if !restartPending(row) || row.StatusReason != models.StatusReasonCrashed || !strings.Contains(row.LastError, cause) {
					t.Fatalf("%s: status %s reason %q restart_at %v last_error %q; want the restart still pending, the crash's reason, and the Caddy error",
						when, row.Status, row.StatusReason, row.RestartAt, row.LastError)
				}
			}

			fake.setFail(caddy.SandboxRouteID(id))
			svc.restartIfDue(ctx, id)
			if len(rt.stopRefs) != 1 || len(delays) != 1 {
				t.Fatalf("after the restart met the Caddy error: stops %v, backoffs %v; want the run stopped and the next restart armed", rt.stopRefs, delays)
			}
			check("after the rollback")

			// Caddy is back, and the rollback stop's exit arrives.
			fake.setFail("")
			if err := svc.handleDockerEvent(ctx, docker.DockerEvent{SandboxID: id, ContainerID: "ctr-rof", Action: "die", ExitCode: 0, Time: time.Now()}); err != nil {
				t.Fatalf("die event: %v", err)
			}
			check("after the exit event")

			now = now.Add(10 * time.Minute)
			svc.restartIfDue(ctx, id)
			if row, _ := st.Get(ctx, id); row.Status != models.SandboxStatusStarted || row.StatusReason != models.StatusReasonRestarted {
				t.Fatalf("the next restart: status %s reason %q, want started by the restart", row.Status, row.StatusReason)
			}
		})
	}
}

// stoppedTimer is a restart timer that never fires.
type stoppedTimer struct{}

func (stoppedTimer) Stop() bool { return true }

// A confidential guest's start that fails after its boot opened its egress
// (here its route sync) undoes the boot's gate: the guest is shut again
// and the gateway lets it go, as the stop left them.
func TestConfidentialKMSStartRouteFailureUndoesTheGate(t *testing.T) {
	svc, b := newBootingFC(t)
	ctx := paymentsCtx()
	req := kmsCreateRequest(b.f)
	req.NetworkBlockAll = true
	resp, err := svc.CreateSandbox(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StopSandbox(ctx, resp.ID); err != nil {
		t.Fatal(err)
	}
	// Caddy refuses everything: the private sandbox's route delete fails
	// after the boot.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	svc.cfg.EnableCaddy, svc.cfg.CaddyAdminURL, svc.cfg.CaddyServerID = true, server.URL, "srv0"
	svc.cfg.Domain, svc.cfg.HTTPClientTimeout = "sandbox.example.com", time.Second
	svc.caddy = caddy.New(svc.cfg)

	if _, err := svc.StartSandbox(ctx, resp.ID); err == nil {
		t.Fatal("a start whose route sync failed started")
	}
	b.emu.Lock()
	shut, boots := b.blocked, len(b.boots)
	b.emu.Unlock()
	if boots != 2 || !shut || b.gw.isAttached(resp.ID) { // the create's boot and the start's
		t.Fatalf("after the rollback: boots %d, shut %v, attached %v; want the boot's gate undone", boots, shut, b.gw.isAttached(resp.ID))
	}
	if st, _ := statusOf(t, svc, resp.ID); st != models.SandboxStatusStopped {
		t.Fatalf("status %s: a Firecracker row must stay stopped, or reconcile reaps its disk", st)
	}

	svc.caddy = nil
	if _, err := svc.StartSandbox(ctx, resp.ID); err != nil {
		t.Fatalf("the retry: %v", err)
	}
}

// A pod whose rollback stop fails may still run, and the stop let its
// address go at the gateway before the delete failed. The rollback attaches
// it again, so the pod does not run unfiltered.
func TestPodRollbackStopFailureReattaches(t *testing.T) {
	ctx := context.Background()
	svc, gw, pod := newPodGatewayService(t, true)
	sb, err := svc.CreateSandbox(ctx, models.CreateSandboxRequest{Image: "alpine", NetworkAllowOut: []string{"pypi.org"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	// Caddy refuses everything: the private sandbox's route delete fails
	// after the pod started. Then the pod's delete fails too.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	svc.cfg.EnableCaddy, svc.cfg.CaddyAdminURL, svc.cfg.CaddyServerID = true, server.URL, "srv0"
	svc.cfg.Domain, svc.cfg.HTTPClientTimeout = "sandbox.example.com", time.Second
	svc.caddy = caddy.New(svc.cfg)
	pod.set(func(d *gatewayPodDriver) { d.stopErr = errors.New("api server down") })

	if _, err := svc.StartSandbox(ctx, sb.ID); err == nil {
		t.Fatal("a start whose route sync failed started")
	}
	ip := pod.ip(sb.ID)
	spec, ok := gw.spec(sb.ID)
	if ip == "" || !ok || spec.IP.String() != ip {
		t.Fatalf("after a failed rollback stop: pod at %q, attached %v %+v; want the pod that may still run attached again", ip, ok, spec)
	}
	if row := mustGet(t, svc, sb.ID); row.Status != models.SandboxStatusError || row.LastError == "" {
		t.Fatalf("row after the failed start: status %s, last_error %q; want error with the cause", row.Status, row.LastError)
	}
}

// leaveStartedAddress takes a failed start's egress off the address the
// runtime gave it, as a stop takes it off for that runtime.
func TestLeaveStartedAddress(t *testing.T) {
	const (
		oldIP = "10.0.0.40"
		ip    = "10.0.0.75"
	)
	allow := []string{"10.1.0.0/16"}
	cases := []struct {
		name     string
		sb       models.Sandbox
		holder   bool // another sandbox is started on ip
		clearErr error

		wantRuleClears, wantPolicyClears, wantBlocks []string
	}{
		{
			// The VM keeps its slot and address while stopped: a
			// gateway-mode guest is shut, as a stop shuts it, and nothing
			// is cleared.
			name:       "firecracker gateway guest is shut",
			sb:         models.Sandbox{Runtime: models.RuntimeFirecracker, ContainerIP: ip, NetworkAllowOut: []string{"pypi.org"}},
			wantBlocks: []string{ip},
		},
		{
			name: "no address: nothing to clear",
			sb:   models.Sandbox{Runtime: models.RuntimeDocker, NetworkAllowOut: allow},
		},
		{
			name:             "container address cleared",
			sb:               models.Sandbox{Runtime: models.RuntimeDocker, ContainerIP: ip, NetworkAllowOut: allow},
			wantRuleClears:   []string{ip},
			wantPolicyClears: []string{ip},
		},
		{
			// A refused clear is logged; the policy rules still come off.
			name:             "rule clear fails",
			sb:               models.Sandbox{Runtime: models.RuntimeDocker, ContainerIP: ip, NetworkAllowOut: allow},
			clearErr:         errors.New("iptables busy"),
			wantRuleClears:   []string{ip},
			wantPolicyClears: []string{ip},
		},
		{
			// The address went to another sandbox: its rules stay, as an
			// exit event leaves them.
			name:   "another sandbox holds the address",
			sb:     models.Sandbox{Runtime: models.RuntimeDocker, ContainerIP: ip, NetworkAllowOut: allow},
			holder: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := &rollbackRuntime{recordingRuntime: &recordingRuntime{}, clearErr: tc.clearErr}
			svc, st, _ := newServiceRuntimeHarnessAtPath(t, filepath.Join(t.TempDir(), "state.db"), rt)
			ctx := context.Background()
			now := time.Now().UTC()
			row := func(id string, status models.SandboxStatus, addr string) *models.Sandbox {
				sb := tc.sb
				sb.ID, sb.Image, sb.Status, sb.ContainerIP = id, "alpine:3.20", status, addr
				sb.CPU, sb.MemoryMB, sb.DiskGB = 1, 256, 5
				sb.CreatedAt, sb.UpdatedAt, sb.LastActiveAt = now, now, now
				return &sb
			}
			// The row still has the address the failed start replaced.
			if err := st.Create(ctx, row("sb-leave", models.SandboxStatusStopped, oldIP)); err != nil {
				t.Fatalf("seed sandbox: %v", err)
			}
			if tc.holder {
				if err := st.Create(ctx, row("sb-holder", models.SandboxStatusStarted, ip)); err != nil {
					t.Fatalf("seed holder: %v", err)
				}
			}
			started := tc.sb
			started.ID = "sb-leave"

			svc.leaveStartedAddress(ctx, rt, &started)

			if !slices.Equal(rt.ruleClears, tc.wantRuleClears) || !slices.Equal(rt.policyClears, tc.wantPolicyClears) || !slices.Equal(rt.applyNetworkBlockAllCalls, tc.wantBlocks) {
				t.Fatalf("rule clears %v, policy clears %v, blocks %v; want %v, %v, %v",
					rt.ruleClears, rt.policyClears, rt.applyNetworkBlockAllCalls, tc.wantRuleClears, tc.wantPolicyClears, tc.wantBlocks)
			}
		})
	}
}

// The status a start's rollback leaves: never error for a Firecracker,
// WASM or isolate row, which reconcile would reap with its disk once the
// rolled-back run is gone; and stopped for a restart on failure, whose
// backoff an error ends.
func TestRolledBackStatus(t *testing.T) {
	svc := &Service{}
	for _, tc := range []struct {
		name    string
		runtime string
		status  models.SandboxStatus
		cause   startCause
		want    models.SandboxStatus
	}{
		{"container start", models.RuntimeDocker, models.SandboxStatusStopped, startRequested, models.SandboxStatusError},
		{"container restart", models.RuntimeDocker, models.SandboxStatusStopped, startForRestart, models.SandboxStatusStopped},
		{"firecracker row in error", models.RuntimeFirecracker, models.SandboxStatusError, startRequested, models.SandboxStatusStopped},
		{"firecracker row started", models.RuntimeFirecracker, models.SandboxStatusStarted, startRequested, models.SandboxStatusStopped},
		{"wasm row in error", models.RuntimeWasm, models.SandboxStatusError, startRequested, models.SandboxStatusStopped},
		{"isolate row in error", models.RuntimeIsolate, models.SandboxStatusError, startRequested, models.SandboxStatusStopped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sb := &models.Sandbox{ID: "sb", Runtime: tc.runtime, Status: tc.status}
			if got := svc.rolledBackStatus(sb, svc.failedStartStatus(sb), tc.cause); got != tc.want {
				t.Fatalf("rolledBackStatus = %s, want %s", got, tc.want)
			}
		})
	}
}
