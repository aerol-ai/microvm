package service

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// legacyIsolateRow stores id as an older build left an isolate whose group
// the idle reaper freed: stopped by reconcile, with an exposed HTTP port.
func legacyIsolateRow(t *testing.T, svc *Service, id string, edit func(*models.Sandbox)) {
	t.Helper()
	row := isolateRow(id, models.SandboxStatusStopped)
	row.StatusReason = models.StatusReasonReconcile
	if edit != nil {
		edit(row)
	}
	ctx := context.Background()
	if err := svc.store.Create(ctx, row); err != nil {
		t.Fatal(err)
	}
	if err := svc.store.UpsertPort(ctx, models.ExposedPort{SandboxID: id, Port: 8080, Protocol: models.ExposedPortProtocolHTTP}); err != nil {
		t.Fatal(err)
	}
}

// legacyWakeService is a single-node sandboxd (no cluster) with the
// serverless gate on, as by default, right after an upgrade.
func legacyWakeService(t *testing.T) (*Service, *restartHost) {
	t.Helper()
	svc, host := restartedIsolateService(t)
	svc.cfg.EnableServerless = true
	if svc.cfg.EnableCluster || svc.Cluster() != nil {
		t.Fatal("not a single-node service")
	}
	return svc, host
}

// httpGet sends a request through the port target the wake ingress dials.
func httpGet(t *testing.T, svc *Service, id string) (int, error) {
	t.Helper()
	ep, err := svc.WakeAwarePortTarget(context.Background(), id, 8080)
	if err != nil {
		return 0, err
	}
	resp, err := http.Get(ep.URL + "/")
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

func TestIsolateLegacyLazyStop(t *testing.T) {
	exit := 3
	for _, tc := range []struct {
		name string
		edit func(*models.Sandbox)
		want bool
	}{
		{"reconcile stop of an older build", func(*models.Sandbox) {}, true},
		{"user stop", func(sb *models.Sandbox) { sb.StatusReason = models.StatusReasonUserStop }, false},
		{"idle stop", func(sb *models.Sandbox) { sb.StatusReason = models.StatusReasonIdle }, false},
		{"max age stop", func(sb *models.Sandbox) { sb.StatusReason = models.StatusReasonMaxAge }, false},
		{"v0.6.11 or older: no reason", func(sb *models.Sandbox) { sb.StatusReason = "" }, false},
		{"failed start", func(sb *models.Sandbox) { sb.LastError = "bundle sha256:abc not found" }, false},
		{"exit code", func(sb *models.Sandbox) { sb.ExitCode = &exit }, false},
		{"fleet suspended", func(sb *models.Sandbox) { sb.FleetSuspended = true }, false},
		{"started", func(sb *models.Sandbox) { sb.Status = models.SandboxStatusStarted }, false},
		{"wasm", func(sb *models.Sandbox) { sb.Runtime = models.RuntimeWasm }, false},
	} {
		sb := isolateRow("sb-1", models.SandboxStatusStopped)
		sb.StatusReason = models.StatusReasonReconcile
		tc.edit(sb)
		if got := isolateLegacyLazyStop(sb); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	if isolateLegacyLazyStop(nil) {
		t.Error("nil row")
	}
}

// An isolate an older build marked stopped only because its group sat
// idle answered its next request and exec on that build. After the
// upgrade it still does: an HTTP request or an exec wakes it through the
// serverless wake, which starts it with admission, and then it answers.
// Before, this build answered 409 and the sandbox stayed stopped until
// someone started it.
func TestLegacyReconcileStoppedIsolateWakesOnTraffic(t *testing.T) {
	ctx := context.Background()
	for _, via := range []string{"an HTTP request", "an exec"} {
		t.Run(via, func(t *testing.T) {
			svc, host := legacyWakeService(t)
			legacyIsolateRow(t, svc, "sb-1", nil)
			restartIsolate(ctx, svc, host, restartBundles{})
			if err := svc.Reconcile(ctx); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			sb := rowStatus(t, svc, "sb-1")
			if sb.Status != models.SandboxStatusStopped || host.holds("sb-1") {
				t.Fatalf("before any traffic: status %s, loaded %v", sb.Status, host.holds("sb-1"))
			}
			if shape := svc.chooseRouteShape(sb, RouteKindHTTP); shape != RouteShapeWake {
				t.Fatalf("its port routes to %s, want the wake ingress", shape)
			}

			if via == "an HTTP request" {
				if code, err := httpGet(t, svc, "sb-1"); err != nil || code != http.StatusOK {
					t.Fatalf("request: %d %v", code, err)
				}
			} else if pErr, rErr, code := toolboxExec(svc, "sb-1"); pErr != nil || rErr != nil || code != http.StatusOK {
				t.Fatalf("exec: proxy %v (%d), round trip %v", pErr, code, rErr)
			}

			sb = rowStatus(t, svc, "sb-1")
			if sb.Status != models.SandboxStatusStarted || !host.holds("sb-1") {
				t.Fatalf("after the traffic: status %s, loaded %v", sb.Status, host.holds("sb-1"))
			}
			if snap := svc.admitter.Snapshot(); snap.ReservedMemoryMB != 128 {
				t.Fatalf("the wake holds %d MB, want its 128", snap.ReservedMemoryMB)
			}
			if isolateLegacyLazyStop(sb) {
				t.Fatal("the started row still reads as an older build's lazy stop")
			}
			if err := svc.Reconcile(ctx); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			if sb := rowStatus(t, svc, "sb-1"); sb.Status != models.SandboxStatusStarted {
				t.Fatalf("after reconcile: %s", sb.Status)
			}
		})
	}
}

// On a full node the wake of an older build's lazy isolate is refused as a
// serverless wake is: the same admission error, nothing loaded, and the
// row stays as it was, so a later request can try again.
func TestLegacyIsolateWakeWithNoCapacity(t *testing.T) {
	ctx := context.Background()
	svc, host := legacyWakeService(t)
	legacyIsolateRow(t, svc, "sb-legacy", nil)
	serverless := isolateRow("sb-serverless", models.SandboxStatusStopped)
	serverless.Lifecycle = models.Lifecycle{Serverless: true, StopIfIdleFor: 60_000_000_000}
	serverless.WakeArmed = true
	if err := svc.store.Create(ctx, serverless); err != nil {
		t.Fatal(err)
	}
	restartIsolate(ctx, svc, host, restartBundles{})
	limits := capacity.Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1}
	svc.admitter = capacity.New(capacity.HostInfo{CPUCores: 8, MemoryTotalMB: 64, SupportedRuntimes: []string{models.RuntimeIsolate}}, limits, nil)

	_, servErr := svc.EnsureSandboxAwakeForHTTP(ctx, "sb-serverless")
	if !errors.Is(servErr, capacity.ErrCapacityExceeded) {
		t.Fatalf("serverless wake on a full node: %v", servErr)
	}
	if _, err := httpGet(t, svc, "sb-legacy"); !errors.Is(err, capacity.ErrCapacityExceeded) {
		t.Fatalf("request on a full node: %v, want the serverless wake's %v", err, servErr)
	}
	pErr, rErr, _ := toolboxExec(svc, "sb-legacy")
	if !errors.Is(pErr, capacity.ErrCapacityExceeded) || !errors.Is(rErr, capacity.ErrCapacityExceeded) {
		t.Fatalf("exec on a full node: proxy %v, round trip %v", pErr, rErr)
	}
	sb := rowStatus(t, svc, "sb-legacy")
	if sb.Status != models.SandboxStatusStopped || !isolateLegacyLazyStop(sb) || host.holds("sb-legacy") {
		t.Fatalf("after the refused wakes: status %s, reason %q, last error %q, loaded %v", sb.Status, sb.StatusReason, sb.LastError, host.holds("sb-legacy"))
	}
	if snap := svc.admitter.Snapshot(); snap.ReservedMemoryMB != 0 {
		t.Fatalf("the refused wakes reserved %d MB", snap.ReservedMemoryMB)
	}
}

// A stop that must hold is not woken by traffic: a user stop, an idle or
// max-age stop, a fleet suspend, a start that failed (last_error), a row
// from v0.6.11 or older (no reason). An exec gets 409, its port does not
// route to the wake ingress, a request is refused, and the sandbox stays
// stopped, unloaded and unadmitted.
func TestStopsThatHoldAreNotWokenByTraffic(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		edit func(*models.Sandbox)
	}{
		{"user stop", func(sb *models.Sandbox) { sb.StatusReason = models.StatusReasonUserStop }},
		{"idle stop", func(sb *models.Sandbox) { sb.StatusReason = models.StatusReasonIdle }},
		{"max age stop", func(sb *models.Sandbox) { sb.StatusReason = models.StatusReasonMaxAge }},
		{"fleet suspended", func(sb *models.Sandbox) { sb.FleetSuspended = true }},
		{"failed start", func(sb *models.Sandbox) { sb.LastError = "bundle sha256:abc not found" }},
		{"v0.6.11 or older", func(sb *models.Sandbox) { sb.StatusReason = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, host := legacyWakeService(t)
			legacyIsolateRow(t, svc, "sb-1", tc.edit)
			restartIsolate(ctx, svc, host, restartBundles{})

			if shape := svc.chooseRouteShape(rowStatus(t, svc, "sb-1"), RouteKindHTTP); shape == RouteShapeWake {
				t.Fatal("its port routes to the wake ingress")
			}
			// Its routes went with the stop, so Caddy has none for it. A
			// request that reaches the isolate proxy anyway is refused
			// there and does not wake it.
			if code, err := httpGet(t, svc, "sb-1"); err != nil || code == http.StatusOK {
				t.Fatalf("request: %d %v, want it refused", code, err)
			}
			pErr, rErr, _ := toolboxExec(svc, "sb-1")
			if !errors.Is(pErr, ErrSandboxNotRunning) || !errors.Is(rErr, ErrSandboxNotRunning) {
				t.Fatalf("exec: proxy %v, round trip %v, want 409 not running", pErr, rErr)
			}
			if sb := rowStatus(t, svc, "sb-1"); sb.Status != models.SandboxStatusStopped || host.holds("sb-1") {
				t.Fatalf("after the traffic: status %s, loaded %v", sb.Status, host.holds("sb-1"))
			}
			if snap := svc.admitter.Snapshot(); snap.ReservedMemoryMB != 0 {
				t.Fatalf("traffic reserved %d MB", snap.ReservedMemoryMB)
			}
		})
	}
}

// A stop sent on this build to an older build's lazy isolate records its
// own reason (a write that keeps the status keeps the old reason), so
// traffic no longer wakes it.
func TestStopOfALegacyIsolateEndsItsWake(t *testing.T) {
	ctx := context.Background()
	svc, host := legacyWakeService(t)
	legacyIsolateRow(t, svc, "sb-1", nil)
	restartIsolate(ctx, svc, host, restartBundles{})

	if _, err := svc.StopSandbox(ctx, "sb-1"); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if sb := rowStatus(t, svc, "sb-1"); sb.StatusReason != models.StatusReasonUserStop {
		t.Fatalf("after the stop the reason is %q", sb.StatusReason)
	}
	pErr, _, _ := toolboxExec(svc, "sb-1")
	if !errors.Is(pErr, ErrSandboxNotRunning) {
		t.Fatalf("exec after the stop: %v, want 409 not running", pErr)
	}
	if host.holds("sb-1") {
		t.Fatal("the exec after the stop loaded the bundle")
	}
}

// With the serverless gate off there is no wake ingress, so an older
// build's lazy isolate is not woken: it stays stopped until started.
func TestLegacyIsolateNotWokenWithTheServerlessGateOff(t *testing.T) {
	ctx := context.Background()
	svc, host := legacyWakeService(t)
	svc.cfg.EnableServerless = false
	legacyIsolateRow(t, svc, "sb-1", nil)
	restartIsolate(ctx, svc, host, restartBundles{})

	if shape := svc.chooseRouteShape(rowStatus(t, svc, "sb-1"), RouteKindHTTP); shape == RouteShapeWake {
		t.Fatal("its port routes to the wake ingress with the gate off")
	}
	pErr, _, _ := toolboxExec(svc, "sb-1")
	if !errors.Is(pErr, ErrSandboxNotRunning) {
		t.Fatalf("exec: %v, want 409 not running", pErr)
	}
	if sb := rowStatus(t, svc, "sb-1"); sb.Status != models.SandboxStatusStopped || host.holds("sb-1") {
		t.Fatalf("after the exec: status %s, loaded %v", sb.Status, host.holds("sb-1"))
	}
}
