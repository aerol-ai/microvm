package service

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// stopMode tags every stop with the reason sandboxd is performing it so the
// wake-arming policy can be applied uniformly without each call site
// reinventing the rules. It is intentionally NOT a wire-visible value — the
// public Sandbox model only exposes Lifecycle.Serverless and the internal
// WakeArmed bookkeeping; callers outside the service package never need to
// reason about which mode produced a given stop.
type stopMode int

const (
	// stopModeManual is the operator-initiated stop (API StopSandbox).
	// Manual stops always clear wake_armed: the operator asked the
	// sandbox to be down, so we honor that request even when the
	// sandbox is serverless. The next HTTP request gets the "manually
	// stopped" sentinel from EnsureSandboxAwakeForHTTP instead of an
	// auto-resume.
	stopModeManual stopMode = iota
	// stopModeLifecycle is a sandboxd-driven stop from the lifecycle
	// sweep (idle-timer fired or stop-at-age reached). Arms wake when
	// the sandbox is serverless so the next inbound HTTP request
	// transparently brings it back up.
	stopModeLifecycle
	// stopModeInvoluntary is a Docker-observed stop we did not ask for
	// (process exit, crash, OOM, out-of-band `docker stop`). Arms wake
	// when the sandbox is serverless under the conservative default
	// from the plan: a serverless web app that crashed should restart
	// on the next request, matching the "auto-recovers on traffic"
	// expectation. Hard failure loops are kept in check by the wake
	// circuit breaker, not by refusing to arm here.
	stopModeInvoluntary
)

// expectedStopRecord is the value stored in Service.expectedStops. It pairs
// the mode with the time we recorded the expectation so stale entries that
// never produce a Docker event (Docker daemon went away mid-stop, network
// blip on the events stream, sandbox deleted before the event was
// delivered) can be reaped opportunistically by recordExpectedStop. Any
// entry older than expectedStopMaxAge at consume time is treated as
// involuntary, which is the safe default — a late-arriving event for a
// reaped entry then re-arms wake under the involuntary policy.
type expectedStopRecord struct {
	mode stopMode
	// reason is the status reason (models.StatusReason*) the stop is for, so
	// the die event that follows records the same one as the stop call:
	// whichever of the two writes the stopped row first names the reason.
	reason     string
	recordedAt time.Time
}

// defaultStopReason is the status reason a stop of this mode records when
// its caller names none. An involuntary stop has no default: its reason
// comes from the exit (stopReasonForExit).
func defaultStopReason(mode stopMode) string {
	switch mode {
	case stopModeManual:
		return models.StatusReasonUserStop
	case stopModeLifecycle:
		return models.StatusReasonIdle
	}
	return ""
}

// stopReasonForExit names an exit nobody asked for: an OOM kill of the init,
// a clean exit, or a crash. Every one carries the exit code.
func stopReasonForExit(oomKilled bool, exitCode int) (string, *int) {
	code := exitCode
	switch {
	case oomKilled:
		return models.StatusReasonOutOfMemory, &code
	case exitCode == 0:
		return models.StatusReasonProgramExited, &code
	default:
		return models.StatusReasonCrashed, &code
	}
}

// expectedStopMaxAge bounds how long an expectation lives without a
// matching Docker event. 5 minutes is comfortably longer than any
// realistic Docker stop (default grace is 10s) but short enough that a
// stale entry can't shield a future involuntary exit from being armed.
const expectedStopMaxAge = 5 * time.Minute

// recordExpectedStop notes that sandboxd is about to issue a stop for id
// with the given mode. The matching die/stop event is then consumed
// by consumeExpectedStop in the events handler. Safe to call concurrently
// — entries with the same id silently overwrite, which is the right
// behavior for retries that issue a fresh stop.
//
// Opportunistic GC: this is the only write path that grows the map, so
// every call also sweeps entries older than expectedStopMaxAge. The map
// would otherwise leak on every stop whose Docker event never arrives
// (events stream drop, daemon restart, sandbox deleted mid-stop). The
// lock is already held; the scan cost is bounded by the number of
// concurrently in-flight stops, which is small in practice.
func (s *Service) recordExpectedStop(id string, mode stopMode) {
	s.recordExpectedStopReason(id, mode, defaultStopReason(mode))
}

// recordExpectedStopReason is recordExpectedStop with the status reason the
// stop is for.
func (s *Service) recordExpectedStopReason(id string, mode stopMode, reason string) {
	s.expectedStopsMu.Lock()
	defer s.expectedStopsMu.Unlock()
	if s.expectedStops == nil {
		s.expectedStops = make(map[string]expectedStopRecord)
	}
	now := time.Now()
	for staleID, rec := range s.expectedStops {
		if now.Sub(rec.recordedAt) > expectedStopMaxAge {
			delete(s.expectedStops, staleID)
		}
	}
	s.expectedStops[id] = expectedStopRecord{mode: mode, reason: reason, recordedAt: now}
}

// consumeExpectedStop returns the mode recorded by recordExpectedStop and
// removes the entry. If no expectation was recorded (or the entry has
// aged out), it returns stopModeInvoluntary so the caller treats the
// event as an unplanned exit.
func (s *Service) consumeExpectedStop(id string) stopMode {
	mode, _ := s.consumeExpectedStopReason(id)
	return mode
}

// consumeExpectedStopReason is consumeExpectedStop that also returns the
// status reason recorded with the expectation ("" for an involuntary stop).
func (s *Service) consumeExpectedStopReason(id string) (stopMode, string) {
	s.expectedStopsMu.Lock()
	defer s.expectedStopsMu.Unlock()
	rec, ok := s.expectedStops[id]
	if !ok {
		return stopModeInvoluntary, ""
	}
	delete(s.expectedStops, id)
	if time.Since(rec.recordedAt) > expectedStopMaxAge {
		return stopModeInvoluntary, ""
	}
	return rec.mode, rec.reason
}

// stopSandboxInternal is the single code path for stopping a sandbox row.
// All wake-arming policy lives here so manual / lifecycle / recreate
// callers cannot drift apart on whether wake gets set or cleared.
//
// Wake arming rules (D5 in plans/serverless-sandbox-http-wake.md):
//   - mode=stopModeManual → wake_armed cleared. Operator wants the
//     sandbox down; an HTTP request must NOT silently bring it back.
//   - mode=stopModeLifecycle + Lifecycle.Serverless → wake_armed set.
//     This is the cold-start path: the idle timer hit, drop the
//     container, but next request resurrects it.
//   - mode=stopModeLifecycle + !Lifecycle.Serverless → wake_armed
//     cleared. Lifecycle stop on a non-serverless sandbox is final.
//   - cfg.EnableServerless=false → wake_armed cleared regardless of
//     mode. The rollout gate must produce identical behavior to the
//     pre-feature codebase.
//
// Ordering (D5): for wake-arming stops we install the wake-aware
// Caddy route BEFORE flipping wake_armed in the store. The inverse
// order would leave a window where the sandbox is recorded as
// sleeping but the wake route does not exist, so a request landing
// in that window would 502 through Caddy. Install-then-delete on the
// route pair (wake upserted before direct deleted) also avoids any
// window with zero matching routes for the host.
//
// If wake-route install fails for every HTTP port, we treat the stop
// as a non-arming stop (clear wake_armed) so we never claim a wake
// state we can't honor. Reconcile will reinstall later from
// Serverless && status=stopped (D1 reconstruction).
//
// recordExpectedStop must be called before docker.Stop so the events
// handler does not race the stop and classify it as involuntary.
func (s *Service) stopSandboxInternal(ctx context.Context, id string, mode stopMode) (*models.Sandbox, error) {
	return s.stopSandboxForReason(ctx, id, mode, defaultStopReason(mode))
}

// stopSandboxForReason is stopSandboxInternal with the status reason
// (models.StatusReason*) the stopped row records: the lifecycle sweep tells
// idle from max_age, and the disk watchdog stops with disk_limit while using
// the manual mode's no-wake rule. Both take the lifecycle boundary
// (lifecycle_boundary.go).
func (s *Service) stopSandboxForReason(ctx context.Context, id string, mode stopMode, reason string) (*models.Sandbox, error) {
	unlock, err := s.lifecycleLocks.lockCtx(ctx, id)
	if err != nil {
		return nil, err
	}
	defer unlock()
	return s.stopSandboxLocked(ctx, id, mode, reason)
}

// stopSandboxLocked is the stop itself. The caller holds the lifecycle
// boundary for id.
func (s *Service) stopSandboxLocked(ctx context.Context, id string, mode stopMode, reason string) (*models.Sandbox, error) {
	// scopedGet fences a user token to its own sandbox (cross-owner → 404).
	// Internal idle-stop/lifecycle callers run with no Access in ctx, so this
	// stays unscoped for them.
	sandbox, err := s.scopedGet(ctx, id)
	if err != nil {
		return nil, err
	}
	// Read before anything changes: a sandbox already down and waiting for
	// a restart on failure takes this stop's reason, since its status will
	// not change and the store keeps the reason of a write that changes none.
	alreadyStopped := sandbox.Status == models.SandboxStatusStopped
	// A sandbox a format conversion stopped and a crash left stopped: the
	// user's stop makes it theirs, and no later conversion starts it
	// (snapshot_convert.go).
	conversionStopped := alreadyStopped && sandbox.StatusReason == models.StatusReasonFormatConversion
	// A sandbox its pod lease stopped is started again once its worker is
	// back in touch (ownership_lease_restart.go). A stop of it says stay
	// down: it takes this stop's reason, so nothing starts it again.
	leaseStopped := alreadyStopped && sandbox.StatusReason == statusReasonOwnershipLeaseExpired
	// A stop of an older build's lazy isolate must stop its wake on
	// traffic, and the store keeps the "reconcile" reason that marks it
	// (isolateLegacyLazyStop): the reason is written below.
	legacyLazy := isolateLegacyLazyStop(sandbox)

	// Drop the warm-preflight cache up front. From this moment on the
	// ingress proxy must take the slow path (store hit → cold-start
	// admission) for this sandbox; any in-flight request that fast-
	// pathed before we invalidate races the actual stop, but the
	// readiness probe / proxy error handler turn that into the same
	// 503+Retry-After the cold-start race already produces.
	s.invalidateWarm(id)
	arm := s.shouldArmWake(sandbox, mode)
	s.recordExpectedStopReason(id, mode, reason)

	rt, err := s.runtimeForSandbox(sandbox)
	if err != nil {
		s.consumeExpectedStop(id)
		return nil, err
	}
	// A pod's address goes back to the cluster with the pod: the kubepod
	// driver detaches it from the egress gateway first (egress_pod.go).
	stopCtx := ctx
	if isPodSandbox(sandbox) {
		stopCtx = s.gatewayReleaserCtx(ctx, sandbox, false)
	}
	stopCtx = s.withStopGuestAgent(stopCtx, sandbox)
	if err := rt.Stop(stopCtx, s.runtimeRef(sandbox)); err != nil {
		// Stop failed → drop the expectation so a later involuntary
		// exit is correctly classified rather than masked.
		s.consumeExpectedStop(id)
		// The driver let a pod's address go before its delete, which
		// failed: the pod may still run there, so it is attached again.
		if isPodSandbox(sandbox) {
			s.reattachPod(ctx, sandbox)
		}
		return nil, err
	}
	// The sandbox is down: its toolbox requests will never be answered.
	// End them now, and again once the row says stopped (toolbox_calls.go).
	detail := "stopped"
	if mode == stopModeLifecycle {
		detail = "stopped by its lifecycle"
	}
	s.endToolboxCalls(id, toolboxEndStopped, detail)
	defer s.endToolboxCalls(id, toolboxEndStopped, detail)

	// Release the admitter slot now that the container is no longer running.
	// A stopped sandbox holds no CPU/RAM on the host; keeping the reservation
	// would let the host budget run out even though nothing is consuming it,
	// and admins routinely use Stop+Start to free capacity for new work.
	// StartSandbox re-Admits on the way back up. Release is idempotent so a
	// concurrent die event running the same path is safe.
	s.releaseSlot(sandbox)
	if s.mounts != nil {
		err := s.mounts.UnmountAll(id)
		if s.testForceUnmountErr != nil {
			err = s.testForceUnmountErr
		}
		if err != nil {
			s.logger.Warn("unmount on stop failed", "sandbox_id", id, "error", err)
		}
	} else if s.testForceUnmountErr != nil {
		s.logger.Warn("unmount on stop failed", "sandbox_id", id, "error", s.testForceUnmountErr)
	}

	// Drop the Caddy routes while the container is down so requests hit the
	// fallback "sandbox not found" handler instead of a 502 from a stale
	// upstream IP. StartSandbox re-upserts every route on the way back up.
	// tearDownPortRoutesForStop applies the D5 wake-arming exception (keep
	// the wake-aware shape live for HTTP ports on an arming stop) and
	// returns the demoted arm value if every wake route upsert failed.
	arm = s.tearDownPortRoutesForStop(ctx, sandbox, arm)
	if err := s.publicRoutes().DeleteSandboxRoute(ctx, sandbox.ID); err != nil {
		s.logger.Warn("caddy route cleanup on stop failed", "sandbox_id", id, "error", err)
	}

	// D5 ordering: flip wake_armed AFTER caddy work so we never end
	// up with wake_armed=true while no wake route exists. For the
	// non-arm path we still clear any stale arming (operator may be
	// manually stopping a previously-armed sandbox).
	armedValue := arm
	if err := s.store.SetWakeArmed(ctx, id, armedValue); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.logger.Warn("update wake_armed on stop failed", "sandbox_id", id, "armed", armedValue, "error", err)
	}

	sandbox.Status = models.SandboxStatusStopped
	// Written only if this write is what moves the row to stopped; when the
	// die event got there first it already recorded the same reason (from
	// the expectation above), or a truer one (an OOM kill), and keeps it.
	sandbox.StatusReason = reason
	sandbox.ExitCode = nil
	sandbox.WakeArmed = armedValue
	if s.isFirecrackerSandbox(sandbox) {
		s.shutStoppedGuest(rt, sandbox)
		sandbox.ContainerID = ""
		sandbox.ContainerIP = ""
	}
	sandbox.UpdatedAt = time.Now().UTC()
	// Only the run state: the rest of the row was read before the runtime
	// stopped the sandbox, and a change made since is the row's now.
	if err := s.store.WriteRunState(ctx, id, store.RunStateOf(sandbox)); err != nil {
		return nil, err
	}
	// A user's stop wins over a format conversion part way through: its
	// reason stays, and the conversion puts nothing back over it
	// (snapshot_convert.go). Written only when one is part way.
	if reason == models.StatusReasonUserStop {
		if sandbox.ConversionRestore != nil {
			s.dropConversionRestore(ctx, id)
			sandbox.ConversionRestore = nil
		}
		if conversionStopped {
			if _, err := s.store.SetStatusReasonIfStatus(ctx, id, models.SandboxStatusStopped, reason, nil); err != nil {
				return nil, err
			}
		}
	}
	if leaseStopped {
		// A failed write fails the stop, so the caller retries it rather
		// than see a "stopped" that the lease restart later undoes.
		if _, err := s.store.SetStatusReasonIfStatus(ctx, id, models.SandboxStatusStopped, reason, nil); err != nil {
			return nil, err
		}
	}
	if legacyLazy {
		// Failing the stop keeps it retried rather than reported done
		// while traffic still wakes the sandbox.
		if err := s.store.SetStatusReason(ctx, id, reason, nil); err != nil {
			return nil, err
		}
	}
	// A stop is never undone by a restart on failure: drop any pending one,
	// including one a crash scheduled while this stop was on its way.
	cancelReason := ""
	if alreadyStopped {
		cancelReason = reason
	} else {
		// Counted here, not on the die event that follows: that event
		// carries this stop's expectation and counts nothing.
		recordSandboxStop(reason)
	}
	// A failed cancel fails the stop, so the caller retries it rather than
	// see a "stopped" that the sweep's restart later undoes.
	if err := s.cancelPendingRestart(ctx, sandbox, cancelReason); err != nil {
		return nil, err
	}
	return sandbox, nil
}

// withStopGuestAgent puts sb's guest agent on the context of a runtime
// Stop of a Firecracker sandbox. A guest that cannot freeze its disk, with
// an agent too old to sync it, gets sync over the agent's API before the
// pause, so a start that has to boot it fresh from the kept disks finds
// its writes (plans/firecracker-v1.18-kvm.md §4.3). Both service stops of
// a VM go through here: stopSandboxLocked's, and the rollback of a start
// that failed after the VM started (undoStart in startSandboxLocked),
// which is a stop like any other for the guest's disk. (The start event's
// stop in events.go is a container's: a Firecracker VM sends no events.)
// The token stays in this context for this one call; other runtimes get
// ctx as it is.
func (s *Service) withStopGuestAgent(ctx context.Context, sb *models.Sandbox) context.Context {
	if !s.isFirecrackerSandbox(sb) {
		return ctx
	}
	return runtime.WithGuestAgent(ctx, runtime.GuestAgent{Address: sb.ContainerIP, Token: sb.ToolboxToken})
}

// tearDownPortRoutesForStop drops the Caddy port routes for a stopping
// sandbox. On a wake-arming stop, exposed HTTP/TCP/TLS routes are replaced
// with their wake-aware shape so the next inbound connection resurrects the
// sandbox. On non-arming stops all exposed routes are deleted outright.
//
// Returns the final arm value. The input is preserved unless arm=true
// was passed, at least one wake-route install was attempted, and
// every attempt failed — in which case arm is demoted to false so
// wake_armed and route state never disagree (D5 fallback).
//
// Shared between the API-driven stop path (stopSandboxInternal) and
// the Docker-event stop path (events.markSandboxStopped) so the wake
// route just installed by the former cannot be silently wiped by the
// latter when the die event arrives.
func (s *Service) tearDownPortRoutesForStop(ctx context.Context, sandbox *models.Sandbox, arm bool) bool {
	var (
		wakeRouteAttempted bool
		wakeRouteInstalled bool
	)
	// Pre-stop arming runs while sandbox.Status is still Started, but we
	// want the wake-aware shape installed *now* (before docker.Stop
	// fires). chooseRouteShape decides the shape from sandbox.Status, so
	// pass a synthetic post-stop view for arming. Under bypass-off this
	// is a no-op effectively (serverless always returns Wake regardless
	// of status); under bypass-on it is the load-bearing piece that
	// keeps wake-first ordering correct.
	var armView *models.Sandbox
	if arm {
		view := *sandbox
		view.Status = models.SandboxStatusStopped
		view.WakeArmed = true
		armView = &view
	}
	for _, port := range sandbox.ExposedPorts {
		if arm {
			wakeRouteAttempted = true
			if err := s.upsertExposedPortRoute(ctx, armView, port); err != nil {
				s.logger.Warn("install wake route on stop failed",
					"sandbox_id", sandbox.ID, "port", port.Port, "protocol", port.Protocol, "error", err)
			} else {
				wakeRouteInstalled = true
			}
			continue
		}
		if err := s.deleteExposedPortRoute(ctx, sandbox, port); err != nil {
			s.logger.Warn("caddy port route cleanup on stop failed",
				"sandbox_id", sandbox.ID, "port", port.Port, "protocol", port.Protocol, "error", err)
		}
	}
	if arm && wakeRouteAttempted && !wakeRouteInstalled {
		return false
	}
	return arm
}

// shouldArmWake centralizes the wake-arming decision so the runtime stop
// path and the events path apply identical rules. cfg.EnableServerless
// is the rollout gate: when off, no sandbox arms wake regardless of the
// per-sandbox flag, so an operator can disable the feature host-wide
// without rewriting every Lifecycle row.
func (s *Service) shouldArmWake(sandbox *models.Sandbox, mode stopMode) bool {
	if sandbox == nil || mode == stopModeManual {
		return false
	}
	if !sandboxAllowsPublicTraffic(sandbox) {
		return false
	}
	if !s.cfg.EnableServerless {
		return false
	}
	if !sandbox.Lifecycle.Serverless {
		return false
	}
	return true
}

// ReconstructWakeArmedIfNeeded is the D1 reconstruction rule from
// plans/serverless-sandbox-http-wake.md, extended to also self-heal
// Caddy state. A serverless sandbox can land in `stopped + wake_armed=false`
// on a node that does not own the arming history — typically after a
// cluster owner change (the old owner's SQLite wake_armed bit doesn't
// migrate) or after a daemon restart that lost the in-memory expected-stop
// bookkeeping and saw a crash event arrive before the row got an armed
// value. In those cases the conservative default is the same as the
// involuntary-stop policy: arm wake so the next HTTP request resurrects
// the sandbox.
//
// It ALSO re-upserts wake routes when wake_armed=true is already set.
// Caddy's admin-API routes are dynamic and do not survive a Caddy
// restart (only certs persist via S3 storage), so the daemon must
// treat wake_armed=true as a goal state to reassert against Caddy on
// every reconcile pass, not as a witness that routes still exist.
// Without this, a Caddy restart between auto-stop and the next wake
// request leaves the wildcard 404 fallback serving requests forever
// even though the DB looks correct.
//
// Reconstruction is a no-op unless ALL of:
//   - the row's status reason is not lifetime_deleted
//   - cfg.EnableServerless is on
//   - sandbox is Lifecycle.Serverless
//   - sandbox is in Stopped status
//   - the sandbox has at least one exposed port that can receive an inbound
//     wake request or connection
//
// Caddy-first per D5: install wake routes for every exposure
// before flipping the store bit. If every wake route install fails we
// leave wake_armed unchanged (false stays false, true stays true) so
// route state and the bit remain in sync — the next reconcile pass
// will retry. The store write is skipped when wake_armed is already
// true so steady-state reconcile passes do not churn the row.
func (s *Service) ReconstructWakeArmedIfNeeded(ctx context.Context, sandbox *models.Sandbox) {
	if sandbox == nil {
		return
	}
	if !sandboxAllowsPublicTraffic(sandbox) {
		for _, port := range sandbox.ExposedPorts {
			if err := s.deleteExposedPortRoute(ctx, sandbox, port); err != nil {
				s.logger.Warn("delete wake route for public-disabled sandbox failed",
					"sandbox_id", sandbox.ID, "port", port.Port, "protocol", port.Protocol, "error", err)
			}
		}
		if sandbox.WakeArmed && s.store != nil {
			if err := s.store.SetWakeArmed(ctx, sandbox.ID, false); err != nil && !errors.Is(err, store.ErrNotFound) {
				s.logger.Warn("clear wake_armed for public-disabled sandbox failed",
					"sandbox_id", sandbox.ID, "error", err)
			} else {
				sandbox.WakeArmed = false
			}
		}
		return
	}
	// A held copy whose lifetime the cell deleted was stopped so that it
	// cannot act (unproven_hold_stop.go): traffic must not start it again
	// before the admin decides.
	if sandbox.StatusReason == statusReasonLifetimeDeleted {
		return
	}
	if !s.cfg.EnableServerless {
		return
	}
	if !sandbox.Lifecycle.Serverless {
		return
	}
	if sandbox.Status != models.SandboxStatusStopped {
		return
	}

	var (
		exposedPortsSeen   int
		wakeRouteInstalled bool
	)
	// Same synthetic-view trick as tearDownPortRoutesForStop: this is
	// the reconstruction / re-assertion path, so we want the WAKE shape
	// regardless of whether the row's WakeArmed bit is currently true
	// (re-assert case) or false (reconstruct case). chooseRouteShape
	// would otherwise return RouteShapeNone for Stopped+!WakeArmed
	// under bypass-on and delete both routes — the opposite of the
	// reconstruction intent. Status is already Stopped here.
	armView := *sandbox
	armView.WakeArmed = true
	for _, port := range sandbox.ExposedPorts {
		exposedPortsSeen++
		if err := s.upsertExposedPortRoute(ctx, &armView, port); err != nil {
			s.logger.Warn("reconstruct wake route failed",
				"sandbox_id", sandbox.ID, "port", port.Port, "protocol", port.Protocol, "error", err)
			continue
		}
		wakeRouteInstalled = true
	}
	if exposedPortsSeen == 0 {
		return
	}
	if !wakeRouteInstalled {
		return
	}

	if sandbox.WakeArmed {
		// Already armed; this pass only re-asserted the Caddy routes to
		// heal post-restart state. No store write, no audit log.
		return
	}
	if err := s.store.SetWakeArmed(ctx, sandbox.ID, true); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.logger.Warn("reconstruct wake_armed store update failed",
			"sandbox_id", sandbox.ID, "error", err)
		return
	}
	sandbox.WakeArmed = true
	s.logger.Info("audit wake_armed reconstructed",
		"sandbox_id", sandbox.ID,
		"reason", "serverless-stopped-without-armed-bit",
	)
}

// classifyDockerStopEvent maps a die/stop event to the stop mode that
// should drive wake arming. An exit that is an OOM kill (oomKilled: a die
// right after an oom event, sandbox_oom.go) is involuntary even when
// sandboxd issued the stop: the kernel reaped the container, not the
// operator. Otherwise we trust the expected-stop bookkeeping populated by
// stopSandboxInternal. An oom event on its own never gets here: it is not
// an exit.
func (s *Service) classifyDockerStopEvent(id string, oomKilled bool) (stopMode, string) {
	if oomKilled {
		// Drop any expectation so the slot is freed for a retry.
		s.expectedStopsMu.Lock()
		delete(s.expectedStops, id)
		s.expectedStopsMu.Unlock()
		return stopModeInvoluntary, ""
	}
	return s.consumeExpectedStopReason(id)
}

// ErrSandboxManuallyStopped is returned by the wake helper when the
// sandbox was stopped via the manual StopSandbox path. Surfaces 409
// at the control-plane proxy so the caller knows to call StartSandbox
// explicitly instead of triggering an implicit resume.
var ErrSandboxManuallyStopped = errors.New("sandbox manually stopped (do not wake)")

// ErrWakeCircuitOpen is returned when the per-sandbox wake breaker is
// tripped (D3). Surfaces 503 + Retry-After: 60 at the control-plane
// proxy so a sandbox stuck in a cold-start failure loop does not
// thrash StartSandbox on every request for the full open window.
var ErrWakeCircuitOpen = errors.New("wake circuit open")

// Wake circuit-breaker policy (D3 in plans/serverless-sandbox-http-wake.md):
//
//	wakeFailureThreshold consecutive wake failures inside
//	wakeFailureWindow trip the breaker, which then stays open for
//	wakeCircuitOpenFor. The window is sliding-on-first-failure:
//	failures separated by more than wakeFailureWindow reset the
//	counter so a slow drip of transient errors over hours does not
//	open the circuit. wakeStartTimeout bounds how long we hold the
//	caller waiting on StartSandbox before surfacing a timeout (D6:
//	15s, hardcoded — no SB_HTTP_WAKE_TIMEOUT knob).
const (
	wakeFailureThreshold = 5
	wakeFailureWindow    = 60 * time.Second
	wakeCircuitOpenFor   = 60 * time.Second
	wakeStartTimeout     = 15 * time.Second
)

// wakeFlight is the per-sandbox single-flight + breaker record stored
// in Service.wakeFlights. The mutex serializes wake attempts for one
// sandbox so a burst of concurrent HTTP requests produces one
// StartSandbox call. The breaker fields are protected by the same
// mutex — every wake attempt that mutates them already holds it.
type wakeFlight struct {
	mu             sync.Mutex
	failures       int
	firstFailureAt time.Time
	openUntil      time.Time
	gaugeHeld      bool
}

// wakeFlightFor returns (and lazily creates) the wakeFlight for id.
// The returned pointer is stable for the lifetime of the daemon —
// callers may safely cache it across calls and lock it directly.
func (s *Service) wakeFlightFor(id string) *wakeFlight {
	s.wakeFlightsMu.Lock()
	defer s.wakeFlightsMu.Unlock()
	if s.wakeFlights == nil {
		s.wakeFlights = make(map[string]*wakeFlight)
	}
	w, ok := s.wakeFlights[id]
	if !ok {
		w = &wakeFlight{}
		s.wakeFlights[id] = w
	}
	return w
}

func (s *Service) forgetWakeFlight(id string) {
	s.wakeFlightsMu.Lock()
	defer s.wakeFlightsMu.Unlock()
	delete(s.wakeFlights, id)
}

// EnsureSandboxAwakeForHTTP is the single chokepoint the control-plane
// HTTP proxies (v1 toolbox, daytona toolbox, e2b runtime) call before
// resolving the toolbox endpoint. It returns the current sandbox row
// so the caller can route to ContainerIP without re-fetching.
//
// Behavior:
//   - sandbox started → fast-path return (no lock, no metric latency
//     observation; only a requests_total tick).
//   - sandbox stopped + (gate off OR Lifecycle.Serverless=false OR
//     WakeArmed=false) → ErrSandboxManuallyStopped. The proxy maps
//     this to 409 so the SDK can explicitly call StartSandbox.
//   - sandbox stopped + eligible to wake → take the per-sandbox
//     wake lock, recheck under the lock (a concurrent flight may have
//     finished), enforce the circuit breaker, then call StartSandbox
//     with a 15s budget. On admission failure or start error the
//     breaker counter advances; 5 failures inside 60s trip it for
//     60s. Success resets the counter.
//   - an isolate an older build marked stopped only because it was not
//     loaded (isolateLegacyLazyStop) is eligible to wake the same way,
//     whatever its lifecycle: the older build answered its traffic.
//
// Same single-flight pattern as EnsureLayer4Ready, but per-sandbox:
// the wave of HTTP requests waking the same sandbox collapses to one
// StartSandbox; waves to different sandboxes proceed concurrently.
func (s *Service) EnsureSandboxAwakeForHTTP(ctx context.Context, id string) (*models.Sandbox, error) {
	sb, _, err := s.ensureSandboxAwake(ctx, id)
	return sb, err
}

// ensureSandboxAwake is EnsureSandboxAwakeForHTTP, and also reports whether
// the sandbox was already running when this call first read it (the
// fast path): a call that found it stopped, woke it, or waited on another
// call's wake reports false. The TCP wake proxy uses it to decide whether
// to wait for the first-token hold (l4WakeHold).
func (s *Service) ensureSandboxAwake(ctx context.Context, id string) (*models.Sandbox, bool, error) {
	// Traffic to a sandbox route wakes it with no API caller behind it; the
	// toolbox proxy also lands here, and its request's Access wins.
	ctx = withAuditSubsystem(ctx, auditSubsystemWake)
	finish := beginWakeMetric()
	sandbox, err := s.scopedGet(ctx, id)
	if err != nil {
		finish(false, err)
		return nil, false, err
	}
	if sandbox.Status == models.SandboxStatusStarted {
		finish(false, nil)
		return sandbox, true, nil
	}

	// Gate / opt-in checks. The wake helper is wired into every
	// control-plane proxy, so when the rollout gate is off OR the
	// sandbox is not serverless we MUST be transparent — return the
	// row as-is and let the caller's existing ToolboxTarget handle a
	// stopped sandbox the way it always did. Anything else would
	// change error semantics for non-serverless callers, violating
	// the rollout-gate contract.
	if sandbox.Status != models.SandboxStatusStopped {
		finish(false, nil)
		return sandbox, false, nil
	}
	// An isolate an older build marked stopped only because it was not
	// loaded wakes like an armed serverless sandbox (isolate_legacy_wake.go).
	if !s.legacyIsolateWakes(sandbox) {
		if !s.cfg.EnableServerless || !sandbox.Lifecycle.Serverless {
			finish(false, nil)
			return sandbox, false, nil
		}
		// Stopped serverless sandbox: WakeArmed=false means the operator
		// (or a non-armed involuntary classifier) explicitly disarmed
		// wake. Refuse to auto-resume; the caller surfaces 409.
		if !sandbox.WakeArmed {
			finish(false, ErrSandboxManuallyStopped)
			return nil, false, ErrSandboxManuallyStopped
		}
	}

	flight := s.wakeFlightFor(id)
	flight.mu.Lock()
	defer flight.mu.Unlock()

	if !flight.allowAttempt(time.Now()) {
		finish(false, ErrWakeCircuitOpen)
		return nil, false, ErrWakeCircuitOpen
	}

	// Re-read under the lock: a concurrent wake may have just finished
	// (status=started, wake_armed cleared) and we don't want to spend a
	// cold-start budget on a sandbox that is already up.
	sandbox, err = s.store.Get(ctx, id)
	if err != nil {
		finish(false, err)
		return nil, false, err
	}
	if sandbox.Status == models.SandboxStatusStarted {
		finish(false, nil)
		return sandbox, false, nil
	}

	startCtx, cancel := context.WithTimeout(ctx, wakeStartTimeout)
	defer cancel()

	// Acquire a cross-sandbox start slot AFTER the per-sandbox flight
	// lock but BEFORE invoking StartSandbox. Holding flight.mu while
	// waiting on the sem is safe: same-id waiters are already blocked
	// on flight.mu and will be served by the cached result of this
	// leader's start; the sem only serializes against starts for OTHER
	// sandbox ids. Without this, the pending caps (HTTP+L4 ~8k combined)
	// can release up to that many concurrent first-call wakes that all
	// hit Docker /containers/create + /start and the Caddy admin API
	// in lockstep.
	releaseSem, semErr := s.acquireWakeStartSlot(startCtx)
	if semErr != nil {
		// Caller context cancelled or wake budget elapsed before a slot
		// became available. Treat as a wake failure for the breaker so
		// repeated sem starvation eventually trips the circuit.
		flight.recordFailure(time.Now())
		finish(true, semErr)
		return nil, false, semErr
	}
	started, startErr := s.wakeSandbox(startCtx, id)
	releaseSem()
	if errors.Is(startErr, ErrSandboxManuallyStopped) {
		// A manual stop won the lifecycle boundary first: not a failed wake.
		finish(false, startErr)
		return nil, false, startErr
	}
	if startErr != nil {
		flight.recordFailure(time.Now())
		finish(true, startErr)
		return nil, false, startErr
	}
	flight.recordSuccess()
	s.forgetWakeFlight(id)
	finish(true, nil)
	return started, false, nil
}

// wakeSandbox is the wake's start, inside the lifecycle boundary
// (lifecycle_boundary.go). It decides again from the row read there: the
// wake's own checks read it before the wait, and a manual stop that got the
// boundary in between disarmed the wake (ErrSandboxManuallyStopped), which a
// wake must not undo. A sandbox another call started meanwhile, or one that
// is no longer a stopped serverless sandbox or an older build's lazy
// isolate, is returned as it is, as the wake's first checks do.
func (s *Service) wakeSandbox(ctx context.Context, id string) (*models.Sandbox, error) {
	unlock, err := s.lifecycleLocks.lockCtx(ctx, id)
	if err != nil {
		return nil, err
	}
	defer unlock()
	sandbox, err := s.scopedGet(ctx, id)
	if err != nil {
		return nil, err
	}
	if sandbox.Status != models.SandboxStatusStopped {
		return sandbox, nil
	}
	// A stop that got the boundary first recorded its own reason, so the
	// row no longer wakes as an older build's lazy isolate.
	if s.legacyIsolateWakes(sandbox) {
		return s.startSandboxLocked(ctx, id, startRequested)
	}
	if !s.cfg.EnableServerless || !sandbox.Lifecycle.Serverless {
		return sandbox, nil
	}
	if !sandbox.WakeArmed {
		return nil, ErrSandboxManuallyStopped
	}
	return s.startSandboxLocked(ctx, id, startRequested)
}

// allowAttempt returns false when the breaker is open at now and
// drops the open flag (decrementing the gauge) the moment the open
// window has elapsed so the next call gets a real attempt. Must be
// called with flight.mu held.
func (w *wakeFlight) allowAttempt(now time.Time) bool {
	if w.openUntil.IsZero() {
		return true
	}
	if now.Before(w.openUntil) {
		return false
	}
	// Window elapsed. Drop the gauge and clear breaker state so the
	// next attempt starts with a fresh failure counter.
	w.openUntil = time.Time{}
	w.failures = 0
	w.firstFailureAt = time.Time{}
	if w.gaugeHeld {
		wakeCircuitOpen.Add(-1)
		w.gaugeHeld = false
	}
	return true
}

// recordFailure advances the breaker after a failed wake attempt.
// Sliding-on-first-failure window: failures more than
// wakeFailureWindow apart restart the counter rather than
// accumulating across hours of transient blips. Must be called with
// flight.mu held.
func (w *wakeFlight) recordFailure(now time.Time) {
	if w.firstFailureAt.IsZero() || now.Sub(w.firstFailureAt) > wakeFailureWindow {
		w.failures = 1
		w.firstFailureAt = now
		return
	}
	w.failures++
	if w.failures >= wakeFailureThreshold && w.openUntil.IsZero() {
		w.openUntil = now.Add(wakeCircuitOpenFor)
		if !w.gaugeHeld {
			wakeCircuitOpen.Add(1)
			w.gaugeHeld = true
		}
	}
}

// recordSuccess clears the breaker after a successful wake. The
// gauge is dropped if it was held — successful wake closes any
// previously-open breaker even mid-window. Must be called with
// flight.mu held.
func (w *wakeFlight) recordSuccess() {
	w.failures = 0
	w.firstFailureAt = time.Time{}
	w.openUntil = time.Time{}
	if w.gaugeHeld {
		wakeCircuitOpen.Add(-1)
		w.gaugeHeld = false
	}
}

// formatStopAuditFields returns the structured slog fields the audit
// log emits on every stop. Centralized so manual / lifecycle / event
// paths all emit the same shape and downstream log queries don't need
// per-path special-casing.
func formatStopAuditFields(id string, mode stopMode, armed bool) []any {
	return []any{
		"sandbox_id", id,
		"stop_mode", mode.String(),
		"wake_armed", armed,
	}
}

func (m stopMode) String() string {
	switch m {
	case stopModeManual:
		return "manual"
	case stopModeLifecycle:
		return "lifecycle"
	case stopModeInvoluntary:
		return "involuntary"
	default:
		return fmt.Sprintf("stopMode(%d)", int(m))
	}
}

// ForceReconcileHTTPWakeShape republishes the HTTP route for every
// serverless sandbox's HTTP exposures using the current
// HTTPWakeDirectBypassEnabled value. Called exactly once at daemon
// startup when the rollback marker shows the previous run had bypass=true
// and the current run has bypass=false: without this, every serverless
// sandbox that was last written under bypass=true keeps its direct route
// pointing straight at the container IP, bypassing the wake-aware
// ingress proxy entirely — i.e. the rollback knob would not actually
// roll back. Conversely, on a fresh enable (false→true) routes will be
// rewritten lazily on the next Start/Stop, so no force-pass is needed in
// that direction (D5 of plans/warm-direct-route-bypass.md).
//
// Idempotent: chooseRouteShape is a pure function of (cfg, sandbox), so
// repeated calls converge to the same route set. Best-effort per
// sandbox — one failed Caddy write logs and the loop continues so a
// single broken row does not block the rest from being rolled back.
func (s *Service) ForceReconcileHTTPWakeShape(ctx context.Context) error {
	if !s.cfg.EnableServerless {
		return nil
	}
	sandboxes, err := s.store.List(ctx)
	if err != nil {
		return fmt.Errorf("force reconcile http wake shape: list sandboxes: %w", err)
	}
	var (
		visited int
		failed  int
	)
	for _, sandbox := range sandboxes {
		if sandbox == nil || !sandbox.Lifecycle.Serverless {
			continue
		}
		for _, port := range sandbox.ExposedPorts {
			if port.Protocol != "" && port.Protocol != models.ExposedPortProtocolHTTP {
				continue
			}
			visited++
			if err := s.installHTTPPortRoute(ctx, sandbox, port.Port); err != nil {
				failed++
				s.logger.Warn("force reconcile http wake shape failed for port",
					"sandbox_id", sandbox.ID, "port", port.Port, "error", err)
			}
		}
	}
	s.logger.Info("force reconcile http wake shape complete",
		"visited", visited, "failed", failed,
		"bypass_enabled", s.cfg.HTTPWakeDirectBypassEnabled,
	)
	return nil
}
