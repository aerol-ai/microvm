package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime"
	isolateruntime "github.com/aerol-ai/microvm/internal/runtime/isolate"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	"github.com/aerol-ai/microvm/pkg/jsbundle"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
)

// lostBundles fails every resolve: the node lost the sandbox's bundle.
type lostBundles struct{}

func (lostBundles) Resolve(context.Context, string, string) (*jsbundle.Bundle, error) {
	return nil, errors.New("bundle sha256:abc not found")
}

// restartIsolate gives svc a new isolate driver over host, as a sandboxd
// restart does, and runs the boot step that registers the isolate rows.
func restartIsolate(ctx context.Context, svc *Service, host *restartHost, bundles isolateruntime.BundleResolver) {
	driver := isolateruntime.New(isolateruntime.Config{}, nil)
	driver.SetBundleResolver(bundles)
	driver.SetHostSupervisor(restartHosts{host: host})
	driver.SetWarmPool(restartHosts{host: host})
	svc.SetIsolateRuntime(driver)
	svc.AdoptIsolateSandboxes(ctx)
}

func isolateRow(id string, status models.SandboxStatus) *models.Sandbox {
	now := time.Now().UTC()
	return &models.Sandbox{
		ID: id, Name: id, Image: "sha256:abc", ModuleRef: "sha256:abc", ModuleDigest: "abc",
		Runtime: models.RuntimeIsolate, Status: status, TenantID: "acme", AuditIncarnationID: "inc-" + id,
		CPU: 1, MemoryMB: 128, CreatedAt: now, UpdatedAt: now, LastActiveAt: now,
	}
}

func rowStatus(t *testing.T, svc *Service, id string) *models.Sandbox {
	t.Helper()
	sb, err := svc.store.Get(context.Background(), id)
	if err != nil {
		t.Fatalf("row %s: %v", id, err)
	}
	return sb
}

// A start of a stopped isolate sandbox that fails leaves it stopped, with
// the error in last_error, as for Firecracker and WASM (start_failure.go).
// So a sandboxd restart before the next reconcile pass keeps it: the boot
// step registers stopped rows. Before, the failed start wrote it in error;
// the boot step skipped it and the first pass deleted it.
func TestFailedStartKeepsAStoppedIsolateSandbox(t *testing.T) {
	ctx := context.Background()
	svc, host := restartedIsolateService(t)
	createIsolateRow(t, svc, "sb-1", models.SandboxStatusStopped)
	restartIsolate(ctx, svc, host, lostBundles{})

	if _, err := svc.StartSandbox(ctx, "sb-1"); err == nil {
		t.Fatal("the start of a sandbox whose bundle is lost answered nil")
	}
	if sb := rowStatus(t, svc, "sb-1"); sb.Status != models.SandboxStatusStopped || !strings.Contains(sb.LastError, "not found") {
		t.Fatalf("after the failed start: status %s, last error %q", sb.Status, sb.LastError)
	}
	if snap := svc.admitter.Snapshot(); snap.ReservedMemoryMB != 0 {
		t.Fatalf("the failed start kept its admission: %d MB", snap.ReservedMemoryMB)
	}

	// sandboxd restarts before any reconcile pass, and the bundle is back.
	restartIsolate(ctx, svc, host, restartBundles{})
	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if sb := rowStatus(t, svc, "sb-1"); sb.Status != models.SandboxStatusStopped {
		t.Fatalf("after the restart and a reconcile pass: %s", sb.Status)
	}
	sb, err := svc.StartSandbox(ctx, "sb-1")
	if err != nil || sb.Status != models.SandboxStatusStarted || sb.LastError != "" {
		t.Fatalf("the next start: %+v %v", sb, err)
	}
	if !host.holds("sb-1") {
		t.Fatal("the start did not load the bundle")
	}
}

// A stopped isolate sandbox with an egress policy starts again, and its
// isolate runs under that policy. Before, the start refused it ("runtime
// isolate does not support egress filtering"): it looked for host firewall
// rules, which an isolate does not use. Its own egress proxy enforces the
// policy, as it does from create.
func TestStoppedIsolateWithAnEgressPolicyStartsAgain(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		policy func(sb *models.Sandbox)
		check  func(p isolateruntime.EgressPolicy) bool
	}{
		{name: "an allow list", policy: func(sb *models.Sandbox) { sb.NetworkAllowOut = []string{"api.example.com"} },
			check: func(p isolateruntime.EgressPolicy) bool {
				return !p.BlockAll && slices.Equal(p.Allow, []string{"api.example.com"})
			}},
		{name: "block-all", policy: func(sb *models.Sandbox) { sb.NetworkBlockAll = true },
			check: func(p isolateruntime.EgressPolicy) bool { return p.BlockAll }},
		{name: "a deny list", policy: func(sb *models.Sandbox) { sb.NetworkDenyOut = []string{"10.0.0.0/8"} },
			check: func(p isolateruntime.EgressPolicy) bool {
				return !p.BlockAll && len(p.Allow) == 0 && slices.Equal(p.Deny, []string{"10.0.0.0/8"})
			}},
	} {
		for _, when := range []string{"stopped before a restart", "stopped in this run"} {
			t.Run(tc.name+", "+when, func(t *testing.T) {
				svc, host := restartedIsolateService(t)
				status := models.SandboxStatusStopped
				if when == "stopped in this run" {
					status = models.SandboxStatusStarted
				}
				row := isolateRow("sb-1", status)
				tc.policy(row)
				if err := svc.store.Create(ctx, row); err != nil {
					t.Fatal(err)
				}
				restartIsolate(ctx, svc, host, restartBundles{})
				if when == "stopped in this run" {
					if _, err := svc.StopSandbox(ctx, "sb-1"); err != nil {
						t.Fatalf("stop: %v", err)
					}
				}

				sb, err := svc.StartSandbox(ctx, "sb-1")
				if err != nil || sb.Status != models.SandboxStatusStarted {
					t.Fatalf("start: %+v %v", sb, err)
				}
				if p, ok := host.policy("sb-1"); !ok || !tc.check(p) {
					t.Fatalf("the isolate runs under %+v (set %v)", p, ok)
				}
			})
		}
	}
}

// A policy changed while the isolate sandbox is stopped is the one its
// start puts in.
func TestIsolateStartPutsInThePolicyChangedWhileStopped(t *testing.T) {
	ctx := context.Background()
	svc, host := restartedIsolateService(t)
	row := isolateRow("sb-1", models.SandboxStatusStopped)
	row.NetworkAllowOut = []string{"api.example.com"}
	if err := svc.store.Create(ctx, row); err != nil {
		t.Fatal(err)
	}
	restartIsolate(ctx, svc, host, restartBundles{})
	if _, err := svc.UpdateNetworkPolicy(ctx, "sb-1", models.NetworkPolicyRequest{NetworkAllowOut: []string{"pypi.org"}}); err != nil {
		t.Fatalf("policy update: %v", err)
	}
	if _, err := svc.StartSandbox(ctx, "sb-1"); err != nil {
		t.Fatalf("start: %v", err)
	}
	if p, ok := host.policy("sb-1"); !ok || !slices.Equal(p.Allow, []string{"pypi.org"}) {
		t.Fatalf("the isolate runs under %+v (set %v), want the updated allow list", p, ok)
	}
}

// wasmEgressHost is a WASM driver that starts a sandbox from its row
// (wasmruntime.StartHost) and takes egress policy the way the real one
// does (SetEgressPolicy, SetNetworkBlocks). It is not a ContainerRuntime,
// as the real one is not. It records the policy it holds when the
// sandbox's instance starts.
type wasmEgressHost struct {
	runtime.Runtime
	allow, deny []string
	blockOut    bool
	atStart     *wasmPolicyAtStart
	stops       int
}

type wasmPolicyAtStart struct {
	allow, deny []string
	blockOut    bool
}

func (w *wasmEgressHost) StartSandbox(_ context.Context, sb *models.Sandbox, _ []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	w.atStart = &wasmPolicyAtStart{allow: w.allow, deny: w.deny, blockOut: w.blockOut}
	return &models.SandboxRuntimeState{SandboxID: sb.ID, ContainerID: sb.ID, ContainerIP: "127.0.0.1", Status: models.SandboxStatusStarted}, nil
}

func (w *wasmEgressHost) SetEgressPolicy(_ string, allow, deny []string, _ bool) error {
	w.allow, w.deny = allow, deny
	return nil
}

func (w *wasmEgressHost) SetNetworkBlocks(_ string, _, blockOut bool) { w.blockOut = blockOut }

func (w *wasmEgressHost) Stop(context.Context, string) error { w.stops++; return nil }

func (w *wasmEgressHost) Destroy(context.Context, *models.Sandbox) error { return nil }

func (w *wasmEgressHost) Inspect(context.Context, string) (*models.SandboxRuntimeState, error) {
	return nil, nil
}

func (w *wasmEgressHost) ListManaged(context.Context) (map[string]*models.SandboxRuntimeState, error) {
	return map[string]*models.SandboxRuntimeState{}, nil
}

// A stopped WASM sandbox with an egress policy starts again, and its
// instance starts with the policy already in its worker. Before, the start
// refused it (WASM has no host firewall rules either), after the instance
// had started with no policy at all.
func TestStoppedWasmWithAnEgressPolicyStartsAgain(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		policy func(sb *models.Sandbox)
		want   wasmPolicyAtStart
	}{
		{name: "an allow list", policy: func(sb *models.Sandbox) { sb.NetworkAllowOut = []string{"pypi.org"} },
			want: wasmPolicyAtStart{allow: []string{"pypi.org"}}},
		{name: "block-all", policy: func(sb *models.Sandbox) { sb.NetworkBlockAll = true },
			want: wasmPolicyAtStart{blockOut: true}},
		{name: "a deny list", policy: func(sb *models.Sandbox) { sb.NetworkDenyOut = []string{"10.0.0.0/8"} },
			want: wasmPolicyAtStart{deny: []string{"10.0.0.0/8"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, st, _ := newServiceRuntimeHarness(t, &recordingRuntime{})
			svc.cfg.EnableWasm = true
			w := &wasmEgressHost{}
			svc.wasm = w
			now := time.Now().UTC()
			row := &models.Sandbox{ID: "sb-w", Name: "sb-w", Image: "mod.wasm", ModuleRef: "mod.wasm", Runtime: models.RuntimeWasm,
				Status: models.SandboxStatusStopped, AuditIncarnationID: "inc-1", CPU: 1, MemoryMB: 128,
				CreatedAt: now, UpdatedAt: now, LastActiveAt: now}
			tc.policy(row)
			if err := st.Create(ctx, row); err != nil {
				t.Fatal(err)
			}
			sb, err := svc.StartSandbox(ctx, "sb-w")
			if err != nil || sb.Status != models.SandboxStatusStarted {
				t.Fatalf("start: %+v %v", sb, err)
			}
			got := w.atStart
			if got == nil || !slices.Equal(got.allow, tc.want.allow) || !slices.Equal(got.deny, tc.want.deny) || got.blockOut != tc.want.blockOut {
				t.Fatalf("the instance started under %+v, want %+v", got, tc.want)
			}
			if w.stops != 0 {
				t.Fatalf("the start stopped the instance %d times", w.stops)
			}
		})
	}
}

// failingIsolatePolicy is an isolate driver that cannot take a policy.
type failingIsolatePolicy struct{ *recordingRuntime }

func (failingIsolatePolicy) UpdateEgressPolicy(string, bool, []string, []string, bool, []egresspolicy.RuleSpec, map[string]string) error {
	return errors.New("egress proxy unreachable")
}

// The start of a sandbox whose runtime cannot put its egress policy in is
// refused, as before: a runtime with neither host rules nor its own egress
// proxy, and an isolate whose proxy does not take the policy. Nothing of
// it runs, and it stays stopped with the error.
func TestStartRefusesAnEgressPolicyItCannotPutIn(t *testing.T) {
	// The rule itself: the runtimes that enforce egress in their own
	// proxy pass; any other with a policy and no host rules is refused.
	for _, tc := range []struct {
		sb      models.Sandbox
		refused bool
	}{
		{models.Sandbox{Runtime: models.RuntimeIsolate, NetworkAllowOut: []string{"api.example.com"}}, false},
		{models.Sandbox{Runtime: models.RuntimeIsolate, NetworkBlockAll: true}, false},
		{models.Sandbox{Runtime: models.RuntimeWasm, NetworkDenyOut: []string{"10.0.0.0/8"}}, false},
		{models.Sandbox{Runtime: models.RuntimeFirecracker, NetworkAllowOut: []string{"api.example.com"}}, true},
		{models.Sandbox{Runtime: models.RuntimeDocker, NetworkBlockAll: true}, true},
		{models.Sandbox{Runtime: models.RuntimeDocker, NetworkDenyOut: []string{"10.0.0.0/8"}}, true},
		{models.Sandbox{Runtime: models.RuntimeDocker}, false},
	} {
		if err := egressUnsupportedOnStart(&tc.sb); (err != nil) != tc.refused {
			t.Errorf("%s (block all %v, allow %v, deny %v): %v, refused want %v",
				tc.sb.Runtime, tc.sb.NetworkBlockAll, tc.sb.NetworkAllowOut, tc.sb.NetworkDenyOut, err, tc.refused)
		}
	}

	ctx := context.Background()
	svc, _ := restartedIsolateService(t)
	svc.SetIsolateRuntime(failingIsolatePolicy{&recordingRuntime{}})
	row := isolateRow("sb-1", models.SandboxStatusStopped)
	row.NetworkAllowOut = []string{"api.example.com"}
	if err := svc.store.Create(ctx, row); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartSandbox(ctx, "sb-1"); err == nil || !strings.Contains(err.Error(), "egress proxy unreachable") {
		t.Fatalf("start with a policy the proxy did not take: %v", err)
	}
	if sb := rowStatus(t, svc, "sb-1"); sb.Status != models.SandboxStatusStopped || !strings.Contains(sb.LastError, "egress proxy unreachable") {
		t.Fatalf("after the refused start: status %s, last error %q", sb.Status, sb.LastError)
	}
	if snap := svc.admitter.Snapshot(); snap.ReservedMemoryMB != 0 {
		t.Fatalf("the refused start kept its admission: %d MB", snap.ReservedMemoryMB)
	}

	// A start that cannot read the row again does not guess the policy:
	// a sandbox with one is refused.
	gone := isolateRow("sb-gone", models.SandboxStatusStopped)
	gone.NetworkBlockAll = true
	if err := svc.enforceMediatedEgressOnStart(ctx, gone); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("policy push with no row to read: %v", err)
	}
}

func execBody() io.Reader {
	b, _ := json.Marshal(models.ExecRequest{Command: "/"})
	return bytes.NewReader(b)
}

// toolboxExec runs an exec through the two toolbox paths the API and the
// facades use, and reports their errors.
func toolboxExec(svc *Service, id string) (proxyErr, roundTripErr error, proxyCode int) {
	ctx := context.Background()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/"+id+"/toolbox/process/execute", execBody())
	proxyErr = svc.ServeToolboxReverseProxy(ctx, id, rec, req, "/process/execute")
	resp, rtErr := svc.RoundTripToolbox(ctx, id, http.MethodPost, "/process/execute", nil, execBody(), nil)
	if resp != nil {
		_ = resp.Body.Close()
		if rtErr == nil && resp.StatusCode != http.StatusOK {
			rtErr = errors.New(resp.Status)
		}
	}
	return proxyErr, rtErr, rec.Code
}

// An exec on a stopped isolate sandbox is refused with the error any
// stopped sandbox gives (409, sandbox is not running). It does not start
// the sandbox: its handler does not run, the row stays stopped, and the
// next reconcile pass leaves it stopped. Starts always go through the
// start, which checks admission and quota. Before, the exec loaded and ran
// it, and reconcile then wrote the row started with no start at all.
func TestExecOnAStoppedIsolateIsRefused(t *testing.T) {
	ctx := context.Background()
	for _, when := range []string{"stopped before a restart", "stopped in this run"} {
		t.Run(when, func(t *testing.T) {
			svc, host := restartedIsolateService(t)
			status := models.SandboxStatusStopped
			if when == "stopped in this run" {
				status = models.SandboxStatusStarted
			}
			createIsolateRow(t, svc, "sb-1", status)
			restartIsolate(ctx, svc, host, restartBundles{})
			if when == "stopped in this run" {
				if pErr, rErr, _ := toolboxExec(svc, "sb-1"); pErr != nil || rErr != nil {
					t.Fatalf("exec while started: %v / %v", pErr, rErr)
				}
				if _, err := svc.StopSandbox(ctx, "sb-1"); err != nil {
					t.Fatalf("stop: %v", err)
				}
			}
			loaded := host.holds("sb-1")

			pErr, rErr, _ := toolboxExec(svc, "sb-1")
			if !errors.Is(pErr, ErrSandboxNotRunning) || !errors.Is(rErr, ErrSandboxNotRunning) {
				t.Fatalf("exec on a stopped isolate: proxy %v, round trip %v", pErr, rErr)
			}
			if host.holds("sb-1") != loaded {
				t.Fatal("the refused exec loaded the bundle")
			}
			if err := svc.Reconcile(ctx); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			if sb := rowStatus(t, svc, "sb-1"); sb.Status != models.SandboxStatusStopped {
				t.Fatalf("after the exec and a reconcile pass the row is %s", sb.Status)
			}
		})
	}
}

// A started isolate sandbox with no isolate loaded (its group sat idle and
// was reaped, or sandboxd restarted) is still started: reconcile keeps its
// row started, and its next exec loads it again. Before, reconcile wrote
// the row stopped, and the exec that followed ran it anyway.
func TestExecOnAStartedIsolateWithNoIsolateLoadsIt(t *testing.T) {
	ctx := context.Background()
	svc, host := restartedIsolateService(t)
	createIsolateRow(t, svc, "sb-1", models.SandboxStatusStarted)
	restartIsolate(ctx, svc, host, restartBundles{})
	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if sb := rowStatus(t, svc, "sb-1"); sb.Status != models.SandboxStatusStarted {
		t.Fatalf("reconcile wrote a started isolate with no isolate loaded %s", sb.Status)
	}
	if host.holds("sb-1") {
		t.Fatal("loaded before any request")
	}
	pErr, rErr, code := toolboxExec(svc, "sb-1")
	if pErr != nil || rErr != nil || code != http.StatusOK {
		t.Fatalf("exec: proxy %v (%d), round trip %v", pErr, code, rErr)
	}
	if !host.holds("sb-1") {
		t.Fatal("the exec did not load the bundle")
	}
	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if sb := rowStatus(t, svc, "sb-1"); sb.Status != models.SandboxStatusStarted {
		t.Fatalf("after the exec: %s", sb.Status)
	}
}

// A stopped serverless isolate sandbox that traffic wakes is started by
// the service's wake, which takes admission like any start: on a full node
// the request fails and the sandbox stays stopped with nothing loaded; with
// room it starts and holds its admission.
func TestServerlessIsolateWakesThroughTheStart(t *testing.T) {
	ctx := context.Background()
	svc, host := restartedIsolateService(t)
	svc.cfg.EnableServerless = true
	row := isolateRow("sb-1", models.SandboxStatusStopped)
	row.Lifecycle = models.Lifecycle{Serverless: true, StopIfIdleFor: time.Minute}
	row.WakeArmed = true
	if err := svc.store.Create(ctx, row); err != nil {
		t.Fatal(err)
	}
	restartIsolate(ctx, svc, host, restartBundles{})
	limits := capacity.Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1}
	svc.admitter = capacity.New(capacity.HostInfo{CPUCores: 8, MemoryTotalMB: 64, SupportedRuntimes: []string{models.RuntimeIsolate}}, limits, nil)

	if pErr, _, _ := toolboxExec(svc, "sb-1"); pErr == nil {
		t.Fatal("a wake on a full node answered")
	}
	if host.holds("sb-1") {
		t.Fatal("a wake that admission refused loaded the bundle")
	}
	if sb := rowStatus(t, svc, "sb-1"); sb.Status != models.SandboxStatusStopped {
		t.Fatalf("after the refused wake: %s", sb.Status)
	}

	svc.admitter = capacity.New(capacity.HostInfo{CPUCores: 8, MemoryTotalMB: 16384, SupportedRuntimes: []string{models.RuntimeIsolate}}, limits, nil)
	if pErr, rErr, code := toolboxExec(svc, "sb-1"); pErr != nil || rErr != nil || code != http.StatusOK {
		t.Fatalf("wake: proxy %v (%d), round trip %v", pErr, code, rErr)
	}
	if sb := rowStatus(t, svc, "sb-1"); sb.Status != models.SandboxStatusStarted || !host.holds("sb-1") {
		t.Fatalf("after the wake: status %s, loaded %v", sb.Status, host.holds("sb-1"))
	}
	if snap := svc.admitter.Snapshot(); snap.ReservedMemoryMB != 128 {
		t.Fatalf("the wake holds %d MB, want its 128", snap.ReservedMemoryMB)
	}
}
