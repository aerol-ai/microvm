package service

import (
	"context"
	"errors"
	"expvar"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/internal/scaleobs"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

var (
	createRequestsTotal      = expvar.NewInt("aerolvm_create_requests_total")
	createQueueDepth         = expvar.NewInt("aerolvm_create_queue_depth")
	createErrors             = expvar.NewMap("aerolvm_create_errors_total")
	createAdmissionRejects   = expvar.NewMap("aerolvm_create_admission_rejects_total")
	createTimeouts           = expvar.NewMap("aerolvm_create_timeouts_total")
	createLastNanos          = expvar.NewInt("aerolvm_create_last_nanos")
	createLatency            = scaleobs.NewDurationBuckets("aerolvm_create_latency_seconds_bucket")
	createReservationStates  = expvar.NewMap("aerolvm_create_reservation_states_total")
	createReservationExpired = expvar.NewInt("aerolvm_create_reservations_expired_total")

	ingressRouteDesiredRevision = expvar.NewInt("aerolvm_ingress_route_desired_revision")
	ingressRouteAppliedRevision = expvar.NewInt("aerolvm_ingress_route_applied_revision")
	ingressRouteFailedRevision  = expvar.NewInt("aerolvm_ingress_route_failed_revision")
	ingressRoutesByShard        = expvar.NewMap("aerolvm_ingress_routes_by_shard")
	ingressCaddyOpsPending      = expvar.NewInt("aerolvm_ingress_caddy_ops_pending")
	ingressCaddyOpsInflight     = expvar.NewInt("aerolvm_ingress_caddy_ops_inflight")
	ingressCaddyBatchesTotal    = expvar.NewInt("aerolvm_ingress_caddy_batches_total")
	ingressCaddyBatchSizeLast   = expvar.NewInt("aerolvm_ingress_caddy_batch_size_last")

	facadeIdempotencyClaims    = expvar.NewMap("aerolvm_facade_idempotency_claims_total")
	facadeIdempotencyAcquired  = expvar.NewMap("aerolvm_facade_idempotency_acquired_total")
	facadeIdempotencyReplays   = expvar.NewMap("aerolvm_facade_idempotency_replays_total")
	facadeIdempotencyConflicts = expvar.NewMap("aerolvm_facade_idempotency_conflicts_total")
	facadeIdempotencyComplete  = expvar.NewMap("aerolvm_facade_idempotency_complete_total")
	facadeIdempotencyDeletes   = expvar.NewMap("aerolvm_facade_idempotency_deletes_total")

	clusterSecretOpenTotal       = expvar.NewInt("aerolvm_secret_decrypt_total")
	clusterSecretOpenErrors      = expvar.NewMap("aerolvm_secret_decrypt_errors_total")
	clusterSecretKeyMismatches   = expvar.NewInt("aerolvm_secret_key_version_mismatches_total")
	clusterSecretLastOpenNanos   = expvar.NewInt("aerolvm_secret_decrypt_last_nanos")
	clusterSecretOpenLatency     = scaleobs.NewDurationBuckets("aerolvm_secret_decrypt_latency_seconds_bucket")
	clusterSecretRecipientDenies = expvar.NewInt("aerolvm_secret_recipient_denied_total")
	// Peer fan-out failures (push or delete). HA create fails when its bounded
	// first-ACK window gets no backup; remaining replicas may still be converging
	// while failover_ready is false.
	secretFanoutFailuresTotal = expvar.NewInt("aerolvm_secret_fanout_failures_total")
	// Durable cleanup health. Gauges are refreshed by the boot/periodic
	// reconciler and remain cardinality-free at 100k+ concurrent sandboxes.
	secretDeleteOutboxPending          = expvar.NewInt("aerolvm_secret_delete_outbox_pending")
	secretDeleteOutboxOldestAgeSeconds = expvar.NewInt("aerolvm_secret_delete_outbox_oldest_age_seconds")
	secretPutOutboxPending             = expvar.NewInt("aerolvm_secret_put_outbox_pending")
	secretPutOutboxOldestAgeSeconds    = expvar.NewInt("aerolvm_secret_put_outbox_oldest_age_seconds")
	secretPutOutboxFailuresTotal       = expvar.NewInt("aerolvm_secret_put_outbox_failures_total")
	secretTombstones                   = expvar.NewInt("aerolvm_secret_tombstones")
	// Retirement counters. Standalone retirement is a node without cluster
	// mode giving up peer obligations it can never discharge (after
	// SB_SECRET_OUTBOX_STANDALONE_GRACE); ciphertext retirement is either
	// mode tombing a sealed row whose lifecycle no longer exists.
	secretDeleteOutboxRetiredStandalone = expvar.NewInt("aerolvm_secret_delete_outbox_retired_standalone_total")
	secretPutOutboxRetiredStandalone    = expvar.NewInt("aerolvm_secret_put_outbox_retired_standalone_total")
	secretCiphertextRetiredTotal        = expvar.NewInt("aerolvm_secret_ciphertext_retired_total")
	// secretBackupsRetiredTotal counts backup nodes whose sealed copy was
	// journalled for deletion because the sandbox's recreate policy was
	// turned off (clearRecreateFailover).
	secretBackupsRetiredTotal = expvar.NewInt("aerolvm_secret_backups_retired_total")
	// secretProviderCanaryOK is 1 after a successful external provider boot
	// canary, 0 after failure.
	secretProviderCanaryOK = expvar.NewInt("aerolvm_secret_provider_canary_ok")
	// keyStoreLimiterWait is how long key-store calls waited for a slot, per
	// limiter budget (foreground, create, background). A rising foreground
	// tail means SB_SECRET_PROVIDER_MAX_INFLIGHT is below what restarts need.
	keyStoreLimiterWait = scaleobs.NewNestedDurationBuckets("aerolvm_key_store_limiter_wait_seconds_bucket")
	// keyStoreCalls counts key-store calls by backend, op and outcome class
	// (aerolvm_key_store_calls_total{key=backend,key2=op,key3=class});
	// SandboxdKeyStoreThrottling watches the throttled class.
	keyStoreCalls = expvar.NewMap("aerolvm_key_store_calls_total")
	// keyStoreCallSeconds is each call's latency, keyed "<backend>_<op>".
	keyStoreCallSeconds = scaleobs.NewNestedDurationBuckets("aerolvm_key_store_call_seconds_bucket")
	keyStoreCallsMu     sync.Mutex
	// Best-effort local seal failures (ownership replay backfill).
	// Promote-retract counter for overlapped reserved-path create
	// (plans/warm-create-latency-tier1.5-seal-promote-overlap.md). Keyed by
	// result so a DeletePlacement failure is visible without relying on logs.
	clusterPromoteRetractTotal = expvar.NewMap("aerolvm_cluster_promote_retract_total")
	// Renews a target sent for its reservation while a long create ran,
	// keyed by result (pkg/api/clustercreate reservation_renew.go). Each
	// "renewed" is one Raft write, so its rate is the renews' cost.
	clusterReservationRenewsTotal = expvar.NewMap("aerolvm_cluster_reservation_renews_total")

	// Wake metrics (D3 / C6 in plans/serverless-sandbox-http-wake.md).
	// requests_total counts every EnsureSandboxAwakeForHTTP entry — both
	// hot-path hits (already running) and cold starts; cold_starts_total
	// is incremented only when we actually invoke StartSandbox. failures
	// is keyed by classifyWakeError so operators can distinguish
	// admission/capacity stalls from manual-stop refusals and circuit
	// trips. wake_circuit_open is a gauge tracking how many sandboxes
	// currently have an open breaker — recorded inline by the wake
	// helper as ids enter/leave the open set.
	// Isolation-drift signal. Reconcile reapplies the NetworkBlockAll DROP
	// rule on every pass, so call count says nothing; these only move when
	// the rule was found *missing* and had to be re-installed — i.e. a host
	// reboot, an iptables flush, or a chain rebuild dropped a tenant's
	// isolation. Any non-zero rate is worth an operator's attention;
	// reapply_errors_total means the heal itself is failing and the sandbox
	// is currently un-isolated, which is page-worthy.
	networkBlockReapplyTotal  = expvar.NewInt("aerolvm_network_block_reapply_total")
	networkBlockReapplyErrors = expvar.NewInt("aerolvm_network_block_reapply_errors_total")

	// Reconcile asked a runtime about a sandbox missing from its listing and
	// got no answer (reconcile_unknown.go). The row is kept, never deleted.
	// unknown_total is keyed by runtime (docker, containerd, firecracker,
	// wasm, isolate); unknown_sandboxes is how many are unanswered now;
	// marked_error_total counts sandboxes recorded as status=error after
	// staying unanswered past reconcileUnknownMarkAfter.
	reconcileRuntimeUnknownTotal       = expvar.NewMap("aerolvm_reconcile_runtime_unknown_total")
	reconcileRuntimeUnknownSandboxes   = expvar.NewInt("aerolvm_reconcile_runtime_unknown_sandboxes")
	reconcileRuntimeUnknownMarkedTotal = expvar.NewInt("aerolvm_reconcile_runtime_unknown_marked_error_total")

	wakeRequestsTotal   = expvar.NewInt("aerolvm_wake_requests_total")
	wakeColdStartsTotal = expvar.NewInt("aerolvm_wake_cold_starts_total")
	wakeFailuresTotal   = expvar.NewMap("aerolvm_wake_failures_total")
	wakeDuration        = scaleobs.NewDurationBuckets("aerolvm_wake_duration_seconds_bucket")
	wakeCircuitOpen     = expvar.NewInt("aerolvm_wake_circuit_open")
)

// beginSandboxCreateMetric starts a create's metrics. warm is the create's
// warm marker (scaleobs.WithWarmStart): a successful create is also observed
// as warm or cold (O1); nil counts as cold.
func beginSandboxCreateMetric(warm *atomic.Bool) func(error) {
	createQueueDepth.Add(1)
	start := time.Now()
	return func(err error) {
		createQueueDepth.Add(-1)
		elapsed := time.Since(start)
		createRequestsTotal.Add(1)
		createLastNanos.Set(elapsed.Nanoseconds())
		createLatency.Observe(elapsed)
		if err == nil {
			observeCreateStart(warm, elapsed)
			return
		}
		reason := classifyServiceMetricError(err)
		scaleobs.Add(createErrors, reason, 1)
		if errors.Is(err, capacity.ErrCapacityExceeded) || reason == "no_placement_target" || reason == "validation" || reason == "runtime_not_implemented" {
			scaleobs.Add(createAdmissionRejects, reason, 1)
		}
		if reason == "timeout" || errors.Is(err, context.DeadlineExceeded) {
			scaleobs.Add(createTimeouts, reason, 1)
		}
	}
}

func RecordCreateReservationState(state string) {
	scaleobs.Add(createReservationStates, state, 1)
}

// RecordPromoteRetract increments aerolvm_cluster_promote_retract_total after
// an overlapped create/promote failure path finishes its sync retract.
// result is typically "ok", "delete_placement_failed", or
// "delete_secrets_failed". A lost reservation's retract also gives
// "secrets_kept_moved" (its lifetime is another node's now) and
// "secrets_kept_read_failed" (no strict read to tell).
func RecordPromoteRetract(result string) {
	result = strings.TrimSpace(result)
	if result == "" {
		result = "unknown"
	}
	scaleobs.Add(clusterPromoteRetractTotal, result, 1)
}

// RecordReservationRenew counts one reservation renew by result:
// "renewed", "unavailable" (not every server applies renews yet; nothing
// was sent), "refused" (the reservation was lost and the create stopped)
// or "failed" (no verdict; sent again soon).
func RecordReservationRenew(result string) {
	scaleobs.Add(clusterReservationRenewsTotal, result, 1)
}

func RecordExpiredReservations(count int) {
	if count > 0 {
		createReservationExpired.Add(int64(count))
	}
}

func recordIngressCaddyBatch(size int) {
	ingressCaddyBatchesTotal.Add(1)
	ingressCaddyBatchSizeLast.Set(int64(size))
}

func queueIngressCaddyOp() func(bool) {
	ingressCaddyOpsPending.Add(1)
	return func(started bool) {
		ingressCaddyOpsPending.Add(-1)
		if started {
			ingressCaddyOpsInflight.Add(1)
		}
	}
}

func finishIngressCaddyOp() {
	ingressCaddyOpsInflight.Add(-1)
}

func RecordFacadeIdempotencyReplay(scope string) {
	scaleobs.Add(facadeIdempotencyReplays, scope, 1)
}

func RecordFacadeIdempotencyConflict(scope string) {
	scaleobs.Add(facadeIdempotencyConflicts, scope, 1)
}

func beginClusterSecretOpen() func(error) {
	start := time.Now()
	return func(err error) {
		elapsed := time.Since(start)
		clusterSecretOpenTotal.Add(1)
		clusterSecretLastOpenNanos.Set(elapsed.Nanoseconds())
		clusterSecretOpenLatency.Observe(elapsed)
		if err == nil {
			return
		}
		reason := classifySecretMetricError(err)
		scaleobs.Add(clusterSecretOpenErrors, reason, 1)
		if reason == "recipient_denied" {
			clusterSecretRecipientDenies.Add(1)
		}
	}
}

func recordClusterSecretKeyMismatch() {
	clusterSecretKeyMismatches.Add(1)
}

func recordSecretFanoutFailure() {
	secretFanoutFailuresTotal.Add(1)
}

func recordSecretPutOutboxFailure() {
	secretPutOutboxFailuresTotal.Add(1)
}

func recordKeyStoreLimiterWait(budget string, wait time.Duration) {
	keyStoreLimiterWait.Observe(budget, wait)
}

// recordKeyStoreCall is the router's CallObserver.
func recordKeyStoreCall(backend, op, class string, took time.Duration) {
	keyStoreCallsMu.Lock()
	byOp, _ := keyStoreCalls.Get(backend).(*expvar.Map)
	if byOp == nil {
		byOp = new(expvar.Map).Init()
		keyStoreCalls.Set(backend, byOp)
	}
	byClass, _ := byOp.Get(op).(*expvar.Map)
	if byClass == nil {
		byClass = new(expvar.Map).Init()
		byOp.Set(op, byClass)
	}
	keyStoreCallsMu.Unlock()
	byClass.Add(class, 1)
	keyStoreCallSeconds.Observe(backend+"_"+op, took)
}

func recordSecretProviderCanary(ok bool) {
	if ok {
		secretProviderCanaryOK.Set(1)
		return
	}
	secretProviderCanaryOK.Set(0)
}

// reapplyNetworkBlockAll heals the per-IP isolation rule and reports whether
// it was actually missing. Drivers that can't answer (anything not backed by
// netrules) still get healed — they just report inserted=false, so the drift
// counter under-reports rather than the heal silently not happening.
func reapplyNetworkBlockAll(cr runtime.ContainerRuntime, containerIP string) (bool, error) {
	if reporter, ok := runtime.AsNetworkBlockReporter(cr); ok {
		return reporter.ApplyNetworkBlockAllReport(containerIP)
	}
	return false, cr.ApplyNetworkBlockAll(containerIP)
}

// beginWakeMetric tags the start of an EnsureSandboxAwakeForHTTP call.
// The returned closure must be called exactly once with (coldStart,
// err). coldStart is true only when the helper actually invoked
// StartSandbox under the single-flight (hot-path hits leave it false).
// err is classified into a stable reason label so /debug/vars stays
// queryable without leaking arbitrary error strings into metric keys.
func beginWakeMetric() func(coldStart bool, err error) {
	start := time.Now()
	return func(coldStart bool, err error) {
		wakeRequestsTotal.Add(1)
		if coldStart {
			wakeColdStartsTotal.Add(1)
			wakeDuration.Observe(time.Since(start))
		}
		if err != nil {
			scaleobs.Add(wakeFailuresTotal, classifyWakeError(err), 1)
		}
	}
}

// classifyWakeError maps a wake error to one of a small fixed set of
// reason labels. The set is intentionally narrow: the wake helper has
// only a handful of distinct failure modes (manual-stop refusal,
// circuit-open, admission/capacity, start failure, timeout), and
// keeping the label space bounded prevents an expvar map blowup if a
// downstream error message ever varies.
func classifyWakeError(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, ErrSandboxManuallyStopped):
		return "manual_stopped"
	case errors.Is(err, ErrWakeCircuitOpen):
		return "circuit_open"
	case errors.Is(err, capacity.ErrCapacityExceeded):
		return "capacity"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "context deadline exceeded"), strings.Contains(msg, "timeout"), strings.Contains(msg, "timed out"):
		return "timeout"
	case strings.Contains(msg, "capacity"):
		return "capacity"
	default:
		return "start_failed"
	}
}

func classifyServiceMetricError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, capacity.ErrCapacityExceeded) {
		return "capacity"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "no placement target"):
		return "no_placement_target"
	case strings.Contains(msg, "context deadline exceeded"), strings.Contains(msg, "timeout"), strings.Contains(msg, "timed out"):
		return "timeout"
	case strings.Contains(msg, "runtime") && strings.Contains(msg, "not implemented"):
		return "runtime_not_implemented"
	case strings.Contains(msg, "image is required"), strings.Contains(msg, "invalid "), strings.Contains(msg, "too many mounts"), strings.Contains(msg, "must be"):
		return "validation"
	case strings.Contains(msg, "name already in use"):
		return "name_conflict"
	case strings.Contains(msg, "reservation conflict"):
		return "reservation_conflict"
	default:
		return "error"
	}
}

func classifySecretMetricError(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, secrets.ErrVersionMismatch):
		return "key_version_mismatch"
	case errors.Is(err, secrets.ErrRecipientDenied):
		return "recipient_denied"
	case errors.Is(err, secrets.ErrNotFound):
		return "ref_not_found"
	case errors.Is(err, secrets.ErrDecryptFailed):
		return "decrypt_failed"
	case errors.Is(err, secrets.ErrKeyRevoked):
		return "key_revoked"
	case errors.Is(err, secrets.ErrKeyVersionRetired):
		return "key_version_retired"
	case errors.Is(err, secrets.ErrProviderUnavailable):
		return "provider_unavailable"
	case errors.Is(err, secrets.ErrProviderThrottled):
		return "provider_throttled"
	case errors.Is(err, secrets.ErrProviderDenied):
		return "provider_denied"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "version mismatch"):
		return "key_version_mismatch"
	case strings.Contains(msg, "not allowed to open"):
		return "recipient_denied"
	case strings.Contains(msg, "not found"):
		return "ref_not_found"
	case strings.Contains(msg, "unwrap"):
		return "unwrap_failed"
	case strings.Contains(msg, "decrypt"):
		return "decrypt_failed"
	case strings.Contains(msg, "unmarshal"):
		return "decode_failed"
	default:
		return "error"
	}
}

func idempotencyScope(scope string) string {
	scope = strings.TrimSpace(scope)
	if scope == "" {
		return "unknown"
	}
	return scope
}

func idempotencyState(record *models.IdempotentRequestRecord) string {
	if record == nil {
		return "unknown"
	}
	switch record.State {
	case models.RequestStateReady:
		return "ready"
	case models.RequestStatePending:
		return "pending"
	default:
		return "unknown"
	}
}

// clusterTopologyOK is 1 while the live membership satisfies the production
// topology contract and 0 while it does not — in practice an ingress tier past
// cluster.MaxReplicatedIngressRouteNodes without SB_CLUSTER_SHARD_AWARE_INGRESS,
// the state in which open-source boots never mark ingress ready. /health and a
// reconcile log line already say so; this makes it alertable without scraping
// either. Standalone nodes never evaluate the contract, so the gauge starts at
// 1 and stays there for them.
var clusterTopologyOK = expvar.NewInt("aerolvm_cluster_topology_ok")

func init() { clusterTopologyOK.Set(1) }
