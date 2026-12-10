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
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

// rollbackRuntime is recordingRuntime with the parts of a real driver the
// start's rollback leans on: a stop on an ended context fails, as a Docker
// or containerd call does, and the stop-time clears of an address are
// recorded. applyPolicyErr fails the start's egress apply, and clearErr
// the address's rule clear.
type rollbackRuntime struct {
	*recordingRuntime
	applyPolicyErr error
	clearErr       error
	ruleClears     []string
	policyClears   []string
}

func (r *rollbackRuntime) Stop(ctx context.Context, ref string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.recordingRuntime.Stop(ctx, ref)
}

func (r *rollbackRuntime) ApplyEgressPolicy(string, []string, []string) error {
	return r.applyPolicyErr
}

func (r *rollbackRuntime) ClearNetworkRules(ip string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ruleClears = append(r.ruleClears, ip)
	return r.clearErr
}

func (r *rollbackRuntime) ClearEgressPolicy(ip string, _, _ []string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.policyClears = append(r.policyClears, ip)
	return nil
}

// rollbackCaddy is routeAdminCaddyFake with one route's writes and deletes
// refused (500) while failID is set; onFail runs as it refuses a write.
type rollbackCaddy struct {
	*routeAdminCaddyFake
	mu     sync.Mutex
	failID string
	onFail func()
}

func (c *rollbackCaddy) setFail(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failID = id
}

func (c *rollbackCaddy) handler(t *testing.T) http.Handler {
	inner := c.routeAdminCaddyFake.handler(t)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		fail, onFail := c.failID, c.onFail
		c.mu.Unlock()
		if fail != "" && r.URL.Path == "/id/"+fail && (r.Method == http.MethodPatch || r.Method == http.MethodDelete) {
			if onFail != nil && r.Method == http.MethodPatch {
				onFail()
			}
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		inner.ServeHTTP(w, r)
	})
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
	)
	cases := []struct {
		name string
		// plant makes the start fail, and returns the fix the second start
		// runs with.
		plant func(t *testing.T, id string, fake *rollbackCaddy, rt *rollbackRuntime, db *sql.DB, cancel context.CancelFunc) (heal func())
		// wantErr is in the start's error and the row's last_error; empty
		// for a failure whose text depends on timing.
		wantErr string
	}{
		{
			name: "egress apply fails",
			plant: func(_ *testing.T, _ string, _ *rollbackCaddy, rt *rollbackRuntime, _ *sql.DB, _ context.CancelFunc) func() {
				rt.applyPolicyErr = errors.New("iptables refused")
				return func() { rt.applyPolicyErr = nil }
			},
			wantErr: "apply egress policy on start: iptables refused",
		},
		{
			name: "public route write fails",
			plant: func(_ *testing.T, id string, fake *rollbackCaddy, _ *rollbackRuntime, _ *sql.DB, _ context.CancelFunc) func() {
				fake.setFail(caddy.SandboxRouteID(id))
				return func() { fake.setFail("") }
			},
			wantErr: "patch caddy route failed: 500",
		},
		{
			// A stop that fails, and a route delete Caddy refuses, are
			// logged: the rest of the rollback still runs.
			name: "the stop fails too",
			plant: func(_ *testing.T, id string, fake *rollbackCaddy, rt *rollbackRuntime, _ *sql.DB, _ context.CancelFunc) func() {
				fake.setFail(caddy.SandboxRouteID(id))
				rt.stopErr = errors.New("engine busy")
				return func() { fake.setFail(""); rt.stopErr = nil }
			},
			wantErr: "patch caddy route failed: 500",
		},
		{
			name: "port route write fails after the public route",
			plant: func(_ *testing.T, id string, fake *rollbackCaddy, _ *rollbackRuntime, _ *sql.DB, _ context.CancelFunc) func() {
				fake.setFail(caddy.PortRouteID(id, port))
				return func() { fake.setFail("") }
			},
			wantErr: "patch caddy route failed: 500",
		},
		{
			name: "run-state write fails",
			plant: func(t *testing.T, id string, _ *rollbackCaddy, _ *rollbackRuntime, db *sql.DB, _ context.CancelFunc) func() {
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
			},
			wantErr: "run state write refused",
		},
		{
			// The caller's context ends during the start (a wake's budget,
			// a client gone): the rollback still runs to the end.
			name: "the caller's context ends during the start",
			plant: func(_ *testing.T, id string, fake *rollbackCaddy, _ *rollbackRuntime, _ *sql.DB, cancel context.CancelFunc) func() {
				fake.mu.Lock()
				fake.failID, fake.onFail = caddy.PortRouteID(id, port), cancel
				fake.mu.Unlock()
				return func() { fake.setFail("") }
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := "sb-start-rollback"
			dbPath := filepath.Join(t.TempDir(), "state.db")
			base := &recordingRuntime{startState: &models.SandboxRuntimeState{SandboxID: id, ContainerID: "ctr-new", ContainerIP: newIP, Status: models.SandboxStatusStarted}}
			rt := &rollbackRuntime{recordingRuntime: base}
			svc, st, _ := newServiceRuntimeHarnessAtPath(t, dbPath, rt)
			fake := &rollbackCaddy{routeAdminCaddyFake: newRouteAdminCaddyFake()}
			server := httptest.NewServer(fake.handler(t))
			t.Cleanup(server.Close)
			svc.cfg = config.Config{Runtime: models.RuntimeDocker, ToolboxPort: 4321, EnableCaddy: true, CaddyAdminURL: server.URL, CaddyServerID: "srv0", Domain: "sandbox.example.com", HTTPClientTimeout: time.Second}
			svc.caddy = caddy.New(svc.cfg)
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
			if err := st.Create(ctx, &models.Sandbox{
				ID: id, Image: "alpine:3.20", Status: models.SandboxStatusStopped, Runtime: models.RuntimeDocker,
				ContainerID: "ctr-new", ContainerIP: oldIP, CPU: 1, MemoryMB: 256, DiskGB: 5,
				NetworkAllowOut: []string{"10.1.0.0/16"},
				CreatedAt:       now, UpdatedAt: now, LastActiveAt: now,
			}); err != nil {
				t.Fatalf("seed sandbox: %v", err)
			}
			if err := st.UpsertPort(ctx, models.ExposedPort{SandboxID: id, Port: port, Protocol: models.ExposedPortProtocolHTTP, PublicURL: "https://" + id + "-8080.sandbox.example.com", CreatedAt: now}); err != nil {
				t.Fatalf("UpsertPort: %v", err)
			}
			db, err := sql.Open("sqlite3", sqliteDSNForTest(dbPath))
			if err != nil {
				t.Fatalf("sql.Open: %v", err)
			}
			t.Cleanup(func() { _ = db.Close() })

			startCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			heal := tc.plant(t, id, fake, rt, db, cancel)

			_, err = svc.StartSandbox(startCtx, id)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("StartSandbox() error = %v, want %q", err, tc.wantErr)
			}
			if !slices.Equal(base.startRefs, []string{"ctr-new"}) || !slices.Equal(base.stopRefs, []string{"ctr-new"}) {
				t.Fatalf("runtime starts %v, stops %v; want the run started once and stopped once", base.startRefs, base.stopRefs)
			}
			if _, err := os.Stat(mountDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("mount folder after the failed start: %v; want it unmounted and removed", err)
			}
			if c := svc.Capacity(); c.SandboxesActive != 0 || c.ReservedCPU != 0 || c.ReservedMemoryMB != 0 {
				t.Fatalf("capacity after the failed start = %+v, want the admission released", c)
			}
			got, err := st.Get(ctx, id)
			if err != nil {
				t.Fatalf("store.Get: %v", err)
			}
			if got.Status != models.SandboxStatusError || got.LastError == "" || !strings.Contains(got.LastError, tc.wantErr) {
				t.Fatalf("row after the failed start: status %q, last_error %q; want error with %q", got.Status, got.LastError, tc.wantErr)
			}
			if fake.hasHTTPRoute(caddy.SandboxRouteID(id)) || fake.hasHTTPRoute(caddy.PortRouteID(id, port)) {
				t.Fatal("a route of the failed start is left, dialing a stopped sandbox")
			}
			// The rules went in at the new address (Docker's may differ
			// from the row's), and come off it as a stop takes them off.
			if !slices.Contains(rt.ruleClears, newIP) || !slices.Contains(rt.policyClears, newIP) {
				t.Fatalf("clears at the new address: rules %v, policy %v; want %s in both", rt.ruleClears, rt.policyClears, newIP)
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
			if !fake.hasHTTPRoute(caddy.SandboxRouteID(id)) || !fake.hasHTTPRoute(caddy.PortRouteID(id, port)) {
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
