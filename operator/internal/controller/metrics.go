package controller

import (
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

// The operator's metrics, on its /metrics with controller-runtime's own.
// The chart's PrometheusRule (P9) alerts on these names; keep them stable.
var (
	reconcileErrors = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "aerolvm_operator_reconcile_errors_total",
		Help: "Reconciles that ended in an error, by controller.",
	}, []string{"controller"})
	nodeStates = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_operator_nodes",
		Help: "AerolNodes by state and role.",
	}, []string{"state", "role"})
	workerPodsLost = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "aerolvm_operator_worker_pods_lost_total",
		Help: "Worker pods that ended with sandboxes on them, without a decommission or before one moved them: their sandboxes failed over or were lost.",
	})
	decommissionSeconds = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "aerolvm_operator_decommission_seconds",
		Help:    "How long a worker's decommission took, start to node removed.",
		Buckets: []float64{60, 300, 600, 900, 1800, 2700, 3600, 7200},
	})
	upgradeStepFailures = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "aerolvm_operator_upgrade_step_failures_total",
		Help: "Upgrade steps the operator could not take (an apply, a rollback, an image swap).",
	})
	joinTokenErrors = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "aerolvm_operator_join_token_errors_total",
		Help: "Join token requests refused because Kubernetes did not vouch for the pod or the pod was not who or where it said, and tokens the servers could not make.",
	})
	joinRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "aerolvm_operator_join_requests_total",
		Help: "Join token requests from pods, by result: issued, refused (do not ask again) or retry.",
	}, []string{"result"})
	maintenanceServers = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "aerolvm_operator_maintenance_servers",
		Help: "Servers held in maintenance mode (C22).",
	})
	nodeCertsPending = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "aerolvm_operator_node_certificates_pending",
		Help: "AerolNodes whose certificate waits for the bank's issuer (external-CA mode, C23); they have no pod yet.",
	})
	certRenewalFailures = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "aerolvm_operator_cert_renewal_failures_total",
		Help: "Times the edge certificate was seen not ready after it had been issued (C25).",
	})
	egressFloorReadErrors = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "aerolvm_operator_egress_floor_read_errors_total",
		Help: "Passes that could not read the Kubernetes API server's addresses for the workers' deny floor; the workers keep the last ones (C24).",
	})
	sandboxPodsSwept = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "aerolvm_operator_sandbox_pods_swept_total",
		Help: "Sandbox pods of pod-mode workers that left the cluster, deleted by the operator (M4).",
	})
	workerCARestored = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "aerolvm_operator_worker_ca_restored_total",
		Help: "Times the cell's CA was put back in the sandbox namespace after it was deleted there (M4).",
	})
	gatewayPoliciesRestored = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "aerolvm_operator_gateway_policies_restored_total",
		Help: "Pod-mode workers' gateway NetworkPolicies made again by the cluster pass after one went missing (M4).",
	})
	// Named as the managed-plane plan names it (Phase 7 item 8), without
	// the operator_ prefix: Aerol's health summary reads the same name.
	// The labels are the AerolCluster's namespace and name, and not
	// "namespace" or "cluster": the scrape adds namespace (the operator's)
	// and would rename a clashing one to exported_namespace. Both, since
	// one operator may serve cells of the same name in many namespaces
	// (ER18; review of #1940, P2-3).
	edgeDNSOK = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_edge_dns_ok",
		Help: "1 when the edge domain and its wildcard point at the gateways' load balancer, 0 when they do not; absent while the check cannot tell (ER15).",
	}, []string{"aerolcluster_namespace", "aerolcluster"})
	// Labelled like aerolvm_edge_dns_ok. Set on a remote cell with an
	// acme-dns login (edge_acme_dns_next.go): 0 means whoever holds the
	// login the CNAME leads to can get a certificate for the domain, and
	// it is not this operator, so renewals fail.
	edgeACMEDNSChallengeHeld = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_edge_acme_dns_challenge_held",
		Help: "1 when _acme-challenge.<domain> points at an acme-dns login this operator holds (the one in use, or a new one from Aerol), 0 when it points elsewhere or nowhere; absent while the check cannot tell.",
	}, []string{"aerolcluster_namespace", "aerolcluster"})
	// Without the operator_ prefix and with the same labels as
	// aerolvm_edge_dns_ok, for the same reasons: Aerol's side alerts on it
	// for every cell (ER20).
	subCANotAfter = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_sub_ca_not_after_seconds",
		Help: "When the orchestrator sub-CA runs out, in Unix seconds: on the cell, the certificate its CA issuer signs with; on the customer's side, the one the open renewal replaces, or the new one once installed (ER20).",
	}, []string{"aerolcluster_namespace", "aerolcluster"})
	// The copy of the customer's root the cell trusts (#2797), labelled
	// like the sub-CA's: Aerol's side alerts on it for every cell, two
	// years ahead, so the customer renews its root in time.
	cellAnchorNotAfter = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_cell_anchor_not_after_seconds",
		Help: "When the copy of the customer's root the cell's CA issuer holds runs out, in Unix seconds (#2797): every server trusts that copy.",
	}, []string{"aerolcluster_namespace", "aerolcluster"})
	// The same date on the customer's side (trust_anchor_customer.go): the
	// newest copy of its root that its own Secrets hold, on the key the
	// cell was enrolled with. The cell's copy moves only after this one.
	cellRootNotAfter = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_cell_root_not_after_seconds",
		Help: "When the newest copy of the customer's root its own Secrets hold runs out, in Unix seconds (#2797): renew the root on the same key before then.",
	}, []string{"aerolcluster_namespace", "aerolcluster"})
	// The remote cell's enrollment credential (credential_renewal.go,
	// #2300), labelled like the sub-CA's. The two give its life: the
	// operator renews it at 2/3, a warning fires at 1/3 left, and a page
	// at 7 days.
	credentialExpires = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_enrollment_credential_expires_seconds",
		Help: "When the remote cell's enrollment credential stops working, in Unix seconds: its end, as the cell says, or once the cell refused it, the time of the refusal (#2300).",
	}, []string{"aerolcluster_namespace", "aerolcluster"})
	credentialCreated = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_enrollment_credential_created_seconds",
		Help: "When the remote cell's enrollment credential was made, in Unix seconds, as the cell says; absent when the cell does not say (#2300).",
	}, []string{"aerolcluster_namespace", "aerolcluster"})
	// status.rolloutRetry.attempts (upgrade_hold.go, #2385), labelled like
	// the sub-CA's. A rollout that keeps failing flips failed, staging,
	// running and failed again at each retry, so an alert on the failed
	// state resolves at every retry; this count only grows until the
	// rollout ends, so SandboxdRolloutRetrying stays firing.
	rolloutRetries = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_operator_rollout_retries",
		Help: "Retries the operator has sent for its own failed rollout, which is still not done (spec.upgrade.retryFailed). Absent when it retries none.",
	}, []string{"aerolcluster_namespace", "aerolcluster"})
	// A shared operator's Secret reads the label-filtered cache could not
	// answer (secret_reads.go): the cost of caching only AerolVM's Secrets.
	secretReadsPastCache = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "aerolvm_operator_secret_reads_past_cache_total",
		Help: "Secret reads a shared operator (--watch-all-namespaces) sent to the API server because its cache, which holds only Secrets with AerolVM's label, did not have the Secret.",
	})
	// The cells a shared operator refuses and that were not handed to an
	// operator of their own (shared_cells.go): nothing runs them. The alert
	// AerolVMCellHasNoOperator reads it.
	cellsWithoutOperator = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_operator_cell_without_operator",
		Help: "1 for each AerolCluster the shared trial operator (--watch-all-namespaces) refuses, by reason (NotATrial, OtherNamespace, NotATrialNamespace, NoSecretAccess), that was not handed to an operator of its own (aerolvm.io/operator: namespaced): no operator runs it.",
	}, []string{"aerolcluster_namespace", "aerolcluster", "reason"})
	// The generation of the caps the operator last wrote into a trial's
	// cell limits file (cell_limits_file.go). Each server says which it
	// runs (aerolvm_cluster_cell_limits_generation); the alert
	// AerolVMCellLimitsBehind compares the two.
	cellLimitsGeneration = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_operator_cell_limits_generation",
		Help: "The AerolCluster generation whose trial caps the operator last wrote into the cell's limits file (the <cluster>-cell-limits ConfigMap). Only for a trial cell.",
	}, []string{"aerolcluster_namespace", "aerolcluster"})
	// The backup schedule (backup.go, gap row R5), labelled like the
	// sub-CA's. AerolVMBackupStale counts from the newest stored backup, or
	// from when the schedule began until the first; AerolVMBackupFailing
	// reads the newest run.
	backupLastSuccess = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_operator_backup_last_success_timestamp_seconds",
		Help: "When the cell's newest backup was stored, in Unix seconds. Absent until the first.",
	}, []string{"aerolcluster_namespace", "aerolcluster"})
	backupSince = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_operator_backup_since_timestamp_seconds",
		Help: "When the cell's backup schedule was made, or held, in Unix seconds. Absent when spec.backup is unset.",
	}, []string{"aerolcluster_namespace", "aerolcluster"})
	backupLastRunFailed = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_operator_backup_last_run_failed",
		Help: "1 when the newest finished backup run stored nothing for a reason other than servers without the backup route, 0 when it stored a backup, none has finished, or the servers have no route yet (aerolvm_operator_backup_not_supported). Absent when spec.backup is unset.",
	}, []string{"aerolcluster_namespace", "aerolcluster"})
	// Not a failure: the servers run a release without online backup, and
	// the next run asks again. AerolVMBackupStale still pages once no
	// backup is stored for too long.
	backupNotSupported = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_operator_backup_not_supported",
		Help: "1 when the newest finished backup run stored nothing because servers answered 404 to the backup route (condition BackupNotSupported names them), else 0. Absent when spec.backup is unset.",
	}, []string{"aerolcluster_namespace", "aerolcluster"})
	// One per AerolVM CRD (crd_release.go).
	crdsBehind = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "aerolvm_operator_crd_behind",
		Help: "1 when this AerolVM CRD on the cluster comes from an older release than the operator, or names no release: the API server drops the fields it lacks from the operator's writes. 0 when it is not older. Absent while the operator cannot read it, and on an operator that is not a release build.",
	}, []string{"crd"})
)

func init() {
	metrics.Registry.MustRegister(reconcileErrors, nodeStates, workerPodsLost, decommissionSeconds,
		upgradeStepFailures, joinTokenErrors, joinRequests, maintenanceServers, nodeCertsPending, certRenewalFailures, egressFloorReadErrors, sandboxPodsSwept,
		workerCARestored, gatewayPoliciesRestored, edgeDNSOK, edgeACMEDNSChallengeHeld, subCANotAfter, cellAnchorNotAfter, cellRootNotAfter, crdsBehind, credentialExpires, credentialCreated, rolloutRetries,
		secretReadsPastCache, cellsWithoutOperator, cellLimitsGeneration, backupLastSuccess, backupSince, backupLastRunFailed, backupNotSupported)
}
