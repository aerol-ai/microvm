package main

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// The support bundle's allowlists (plans/managed-sandbox-plane.md Phase 7
// item 7, risk "a support bundle carries a secret into a ticket"). Each is
// a list of what may go in, never a list of what must stay out: a setting,
// a metric or a field that no one has looked at stays out by default, so a
// new secret setting can never reach a ticket because someone forgot to
// list it. Adding a name here is the review: its value must never be a
// secret, a credential, a URL or a path.

// settingKind is what an allowlisted setting's value may be. A value that
// is not one of them is recorded as "set (not shown)": its name goes in,
// its value never does. No kind is a free word: a lower-case password or
// a hex key pasted on the wrong line of an env file is not one of a
// setting's known values, so it stays home. A number or a time is checked
// with the parser sandboxd reads it with, never only by its shape, and has
// at most its rule's digits: a card or account number is not a value
// sandboxd could use, so it stays home too.
type settingKind int

const (
	settingBool settingKind = iota
	// settingInt is what sandboxd's strconv.Atoi takes.
	settingInt
	// settingPort is an int from 1 to 65535.
	settingPort
	// settingFloat is a plain decimal that strconv.ParseFloat takes (no
	// exponent, hex, Inf or NaN: no ratio or factor needs one).
	settingFloat
	// settingDuration is what time.ParseDuration takes.
	settingDuration
	// settingTTL is what identitywire.ParseTokenTTL takes: a duration, or
	// a number of days such as 90d.
	settingTTL
	// settingEnum is one of a fixed set of values: an engine, a mode, a
	// level.
	settingEnum
	// settingList is a comma-separated list, each item from a fixed set.
	settingList
	// settingPresence is a setting whose value is never copied, only that
	// it is set: its value is open-ended (a name, a path) or derived from
	// a secret.
	settingPresence
)

// settingRule is a setting's kind, for an enum or a list its values, and
// for a number or a time the most digits it may hold.
type settingRule struct {
	kind   settingKind
	values []string
	digits int
}

// Each number or time holds only the digits its setting needs, so a long
// number pasted on the wrong line (a card, an account id of 12 digits)
// stays home on every line but a byte limit.
var (
	isBool = settingRule{kind: settingBool}
	// isCount is a count, a concurrency or a whole number of seconds or
	// minutes: 999999 is far past any real one.
	isCount = settingRule{kind: settingInt, digits: 6}
	// isSize is a size in MiB or GiB, or a PID limit: a host of 24 TiB is
	// 8 digits in MiB, and Linux allows at most 4194304 PIDs.
	isSize = settingRule{kind: settingInt, digits: 8}
	// isBytes is a byte limit: 10 GiB is 11 digits.
	isBytes = settingRule{kind: settingInt, digits: 12}
	isPort  = settingRule{kind: settingPort, digits: 5}
	isFloat = settingRule{kind: settingFloat}
	// isDuration and isTTL are times: 8760h is a year, and 36500d is the
	// longest token lifetime sandboxd takes.
	isDuration = settingRule{kind: settingDuration, digits: 6}
	isTTL      = settingRule{kind: settingTTL, digits: 6}
	isSet      = settingRule{kind: settingPresence}
)

// oneOf is an enum setting with these lower-case values.
func oneOf(values ...string) settingRule { return settingRule{kind: settingEnum, values: values} }

// listOf is a comma-separated list setting whose items come from values.
func listOf(values ...string) settingRule { return settingRule{kind: settingList, values: values} }

// supportSettings are the sandboxd settings a bundle may carry, by name.
// TestSupportAllowlistNamesExist keeps every name a real setting.
var supportSettings = map[string]settingRule{
	// What runs on the node.
	"SB_ENABLE_CLUSTER":          isBool,
	"SB_ENABLE_FIRECRACKER":      isBool,
	"SB_ENABLE_WASM":             isBool,
	"SB_ENABLE_ISOLATE":          isBool,
	"SB_ENABLE_CADDY":            isBool,
	"SB_ENABLE_SSH_GATEWAY":      isBool,
	"SB_ENABLE_NETWORK_RULES":    isBool,
	"SB_ENABLE_CUSTOM_DOMAINS":   isBool,
	"SB_ENABLE_EVENT_MONITOR":    isBool,
	"SB_ENABLE_SERVERLESS":       isBool,
	"SB_ENABLE_PPROF":            isBool,
	"SB_ENTERPRISE_MODE":         isBool,
	"SB_DOCKER_ENABLED":          isBool,
	"SB_IDENTITY_ENABLED":        isBool,
	"SB_MCP_ENABLED":             isBool,
	"SB_FLEET_ENABLED":           isBool,
	"SB_AUTO_RECONCILE":          isBool,
	"SB_HOST_RUNTIMES":           listOf("docker", "gvisor", "kata", "firecracker", "firecracker-nitro", "wasm", "isolate"),
	"SB_CONTAINER_ENGINE":        oneOf("docker", "containerd", "kubepod"),
	"SB_CONTAINER_RUNTIME":       oneOf("docker", "gvisor", "kata", "firecracker", "firecracker-nitro", "wasm", "isolate"),
	"SB_CONTAINER_PRIVILEGED":    isBool,
	"SB_NODE_ROLE":               listOf("server", "worker", "ingress", "mixed"),
	"SB_PRIVILEGE_MODE":          oneOf("single", "split"),
	"SB_LOG_LEVEL":               isSet, // any word boots (an unknown one logs at info), so a wrong one may be anything pasted
	"SB_NETRULES_BACKEND":        oneOf("netlink", "exec"),
	"SB_UPGRADE_DRIVER":          oneOf("operator"),
	"SB_REMOTE_UPGRADE":          isBool,
	"SB_INGRESS_PROXY_ROUTING":   isBool,
	"SB_EXPOSE_TCP":              isBool,
	"SB_TCP_PUBLIC_URL":          isBool,
	"SB_INGRESS_DIAL":            oneOf("auto", "aerolvm_route"),
	"SB_HOSTPORT_FORWARDING":     isBool,
	"SB_SANDBOX_INTERCONNECT":    isBool,
	"SB_OPERATOR_VOLUME_SCOPE":   isSet, // op- and 16 hex of SHA-256(SB_PAT_TOKEN): a fingerprint of the admin token
	"SB_KUBEPOD_DEFAULT_RUNTIME": isSet, // a key of SB_KUBEPOD_RUNTIME_CLASSES: a name the operator chose
	"SB_KUBEPOD_EGRESS_ENFORCED": isBool,

	// Sizes and overcommit.
	"SB_HOST_CPU_CORES":                        isCount,
	"SB_HOST_MEMORY_MB":                        isSize,
	"SB_HOST_DISK_GB":                          isSize,
	"SB_HOST_GPU_COUNT":                        isCount,
	"SB_CPU_OVERPROVISION_FACTOR":              isFloat,
	"SB_MEMORY_OVERPROVISION_FACTOR":           isFloat,
	"SB_CPU_RESERVATION_RATIO":                 isFloat,
	"SB_MEMORY_RESERVATION_RATIO":              isFloat,
	"SB_DISK_RESERVATION_RATIO":                isFloat,
	"SB_DISK_FLOOR_RATIO":                      isFloat,
	"SB_MEMORY_FLOOR_RATIO":                    isFloat,
	"SB_SANDBOX_PIDS_LIMIT":                    isSize,
	"SB_RESOURCE_LIMITS_DISABLED":              isBool,
	"SB_API_PORT":                              isPort,
	"SB_TOOLBOX_PORT":                          isPort,
	"SB_L4_PORT_RANGE_START":                   isPort,
	"SB_L4_PORT_RANGE_END":                     isPort,
	"SB_EXEC_OUTPUT_DEFAULT_BYTES":             isBytes,
	"SB_EXEC_OUTPUT_MAX_BYTES":                 isBytes,
	"SB_UPLOAD_MAX_BYTES":                      isBytes,
	"SB_API_LIST_MAX_INFLIGHT":                 isCount,
	"SB_API_LIST_MAX_INFLIGHT_PER_TENANT":      isCount,
	"SB_IMAGE_PULL_MAX_CONCURRENT":             isCount,
	"SB_WAKE_START_CONCURRENCY":                isCount,
	"SB_CLUSTER_CREATE_MAX_PENDING_PER_WORKER": isCount,
	"SB_CLUSTER_MAX_AUTO_VOTERS":               isCount,
	"SB_CLUSTER_MAX_SANDBOXES":                 isCount,
	"SB_CLUSTER_MAX_WORKERS":                   isCount,
	"SB_CLUSTER_TRIAL":                         isBool,

	// Warm pools.
	"SB_DOCKER_POOL_ENABLED":                  isBool,
	"SB_DOCKER_POOL_DEPTH":                    isCount,
	"SB_DOCKER_NETNS_POOL_ENABLED":            isBool,
	"SB_DOCKER_READY_SOCKET_ENABLED":          isBool,
	"SB_CONTAINERD_POOL_ENABLED":              isBool,
	"SB_CONTAINERD_POOL_DEPTH":                isCount,
	"SB_CONTAINERD_NATIVE_NETNS_POOL_ENABLED": isBool,
	"SB_KUBEPOD_POOL_ENABLED":                 isBool,
	"SB_KUBEPOD_POOL_DEPTH":                   isCount,
	"SB_WASM_POOL_ENABLED":                    isBool,
	"SB_WASM_POOL_DEPTH_DEFAULT":              isCount,
	"SB_WASM_RESIDENT_HOST_ENABLED":           isBool,
	"SB_WASM_ENGINE":                          oneOf("wazero", "wasmtime"),
	"SB_WASM_MAX_INSTANCES":                   isCount,
	"SB_ISOLATE_POOL_ENABLED":                 isBool,
	"SB_ISOLATE_POOL_DEPTH_DEFAULT":           isCount,
	"SB_ISOLATE_SECCOMP_MODE":                 oneOf("enforce", "audit", "off"),
	"SB_ISOLATE_GROUP_GRANULARITY":            oneOf("per-tenant", "per-sandbox"),

	// Firecracker.
	"SB_FIRECRACKER_BACKEND":                oneOf("kvm", "nitro"),
	"SB_FIRECRACKER_NITRO_MODE":             oneOf("direct", "confidential"),
	"SB_FIRECRACKER_USE_JAILER":             isBool,
	"SB_FIRECRACKER_NESTED_VIRT":            isBool,
	"SB_FIRECRACKER_OVERLAY_ENABLED":        isBool,
	"SB_FIRECRACKER_SNAPSHOT_ENABLED":       isBool,
	"SB_FIRECRACKER_SNAPSHOT_VERIFY_MODE":   oneOf("once", "always"),
	"SB_FIRECRACKER_VMM_POOL_ENABLED":       isBool,
	"SB_FIRECRACKER_VMM_POOL_DEPTH_DEFAULT": isCount,
	"SB_FIRECRACKER_TAP_POOL_SIZE":          isCount,
	"SB_FIRECRACKER_TEMPLATE_VCPU":          isCount,
	"SB_FIRECRACKER_TEMPLATE_MEMORY_MB":     isSize,
	"SB_FIRECRACKER_RSS_WATERMARK_RATIO":    isFloat,
	"SB_FIRECRACKER_HANDSHAKE_TIMEOUT":      isDuration,

	// Network and egress.
	"SB_EGRESS_FQDN_ENABLED":             isBool,
	"SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT": isBool,
	"SB_ALLOW_UNENFORCED_NETWORK_POLICY": isBool,
	"SB_CLUSTER_SHARD_AWARE_INGRESS":     isBool,

	// Security choices (the choice, never the key or its path).
	"SB_PAT_SCOPE":                    oneOf("any", "host"),
	"SB_NODE_SELF_CALLS":              oneOf("enforce", "observe"),
	"SB_CREDENTIAL_KEY_CUSTODY":       oneOf("file", "wrapped"),
	"SB_SECRET_PROVIDER":              oneOf("local", "awskms", "vault", "pkcs11"),
	"SB_TLS_ISSUER":                   oneOf("acme", "internal"),
	"SB_CLUSTER_EXTERNAL_CA":          isBool,
	"SB_CLUSTER_INSECURE_GOSSIP":      isBool,
	"SB_CLUSTER_INSECURE_CREDENTIALS": isBool,
	"SB_CLUSTER_RAFT_REQUIRE_ROLE":    isBool,
	"SB_AUDIT_INDEX_ENABLED":          isBool,
	"SB_AUDIT_EXPORT_BACKEND":         oneOf("noop", "stdout", "file", "webhook", "s3", "bus"),
	"SB_AUDIT_OVERFLOW_POLICY":        oneOf("gap", "spill"),
	"SB_AUDIT_WITNESS_BACKEND":        oneOf("s3"),
	"SB_PLATFORM_VOLUMES_ENABLED":     isBool,
	"SB_PLATFORM_VOLUMES_BACKEND":     oneOf("s3", "nfs"),
	"SB_SNAPSHOT_PUSH_ENABLED":        isBool,
	"SB_WASM_MODULE_DIGEST_MODE":      oneOf("once", "always"),

	// Telemetry switches (never the endpoints).
	"SB_OTEL_METRICS_ENABLED":     isBool,
	"SB_OTEL_TRACES_ENABLED":      isBool,
	"SB_OTEL_TRACES_SAMPLE_RATIO": isFloat,
	"SB_USAGE_METRICS_ENABLED":    isBool,

	// Timings.
	"SB_RECONCILE_INTERVAL":          isDuration,
	"SB_RAFT_COMMIT_TIMEOUT":         isDuration,
	"SB_CAPACITY_GOSSIP_INTERVAL":    isDuration,
	"SB_DEAD_OWNER_GRACE":            isDuration,
	"SB_READY_LEADER_GRACE":          isDuration,
	"SB_CLUSTER_RESTART_WINDOW":      isDuration,
	"SB_CLUSTER_NODE_CERT_TTL":       isDuration,
	"SB_IDENTITY_MAX_STALE":          isDuration,
	"SB_IDENTITY_SYNC_INTERVAL":      isDuration,
	"SB_DOCKER_WAIT_TIMEOUT":         isDuration,
	"SB_KUBEPOD_START_TIMEOUT":       isDuration,
	"SB_IMAGE_PULL_FAILURE_BACKOFF":  isDuration,
	"SB_HTTP_CLIENT_TIMEOUT":         isDuration,
	"SB_SHUTDOWN_TIMEOUT":            isDuration,
	"SB_TOOLBOX_WAIT_TIMEOUT":        isDuration,
	"SB_TOKEN_MAX_TTL":               isTTL,
	"SB_SANDBOX_TOKEN_MAX_TTL":       isTTL,
	"SB_DEFAULT_DESTROY_IF_IDLE_FOR": isDuration,
	"SB_MAX_AGE":                     isDuration,
	"SB_CREATE_TIMEOUT_SEC":          isCount,
	"SB_IDLE_TIMEOUT_MIN":            isCount,
}

// settingFloatShape is a plain decimal. It only narrows what
// strconv.ParseFloat would take; the value must still parse.
var settingFloatShape = regexp.MustCompile(`^-?[0-9]{1,6}(\.[0-9]{1,6})?$`)

// settingDigits counts the digits in value.
func settingDigits(value string) int {
	n := 0
	for _, r := range value {
		if r >= '0' && r <= '9' {
			n++
		}
	}
	return n
}

// settingBoolWords are the words a bool setting may hold: Go's ParseBool
// set, which sandboxd reads, and the yes/no/on/off a person may type. Any
// case: the value goes in as typed, so "yes" or "tRuE", which sandboxd
// does not accept, still shows.
var settingBoolWords = []string{"true", "false", "1", "0", "t", "f", "yes", "no", "on", "off"}

// settingValue is value, trimmed, if rule allows it, else "" and false. A
// value matches an enum or a list without regard to case, and goes in as
// typed: some settings are read case-sensitive, and support must see a
// "Docker" that sandboxd refused.
func settingValue(rule settingRule, value string) (string, bool) {
	value = strings.TrimSpace(value)
	keep := func(ok bool) (string, bool) {
		if ok {
			return value, true
		}
		return "", false
	}
	known := func(values []string, v string) bool { return slices.Contains(values, strings.ToLower(v)) }
	short := settingDigits(value) <= rule.digits
	switch rule.kind {
	case settingBool:
		return keep(known(settingBoolWords, value))
	case settingInt, settingPort:
		n, err := strconv.Atoi(value)
		return keep(err == nil && short && (rule.kind == settingInt || n >= 1 && n <= 65535))
	case settingFloat:
		_, err := strconv.ParseFloat(value, 64)
		return keep(err == nil && settingFloatShape.MatchString(value))
	case settingDuration:
		_, err := time.ParseDuration(value)
		return keep(err == nil && short)
	case settingTTL:
		_, err := identitywire.ParseTokenTTL(value)
		return keep(err == nil && short)
	case settingEnum:
		return keep(known(rule.values, value))
	case settingList:
		items := strings.Split(value, ",")
		if len(items) > len(rule.values) {
			return "", false
		}
		for i, item := range items {
			items[i] = strings.TrimSpace(item)
			if !known(rule.values, items[i]) {
				return "", false
			}
		}
		return strings.Join(items, ","), true
	}
	// settingPresence, and a kind this switch does not know.
	return "", false
}

// supportErrorFamilies are the /v1/metrics counters a bundle copies: errors
// and refusals counted by a code. Every label value they carry comes from
// a fixed set in sandboxd's own code (pkg/api/auth_observe.go explains the
// rule), and a bundle still drops any label value that is not a short
// lowercase code (codeShape). A family not listed here, such as the
// per-owner usage counters, is never copied.
// TestSupportAllowlistNamesExist keeps every name a real counter.
var supportErrorFamilies = map[string]bool{
	"aerolvm_auth_failures_total":                    true,
	"aerolvm_create_errors_total":                    true,
	"aerolvm_create_admission_rejects_total":         true,
	"aerolvm_create_policy_denied_total":             true,
	"aerolvm_image_pull_errors_total":                true,
	"aerolvm_wake_failures_total":                    true,
	"aerolvm_egress_denied_total":                    true,
	"aerolvm_mounts_refused_running_total":           true,
	"aerolvm_secret_decrypt_errors_total":            true,
	"aerolvm_identity_refresh_failures_total":        true,
	"aerolvm_audit_export_failures_total":            true,
	"aerolvm_host_pressure_reject_reasons":           true,
	"aerolvm_rootd_refusals_total":                   true,
	"aerolvm_api_list_shed_total":                    true,
	"aerolvm_api_list_rate_limited_total":            true,
	"aerolvm_raft_apply_errors_total":                true,
	"aerolvm_raft_leader_forward_errors_total":       true,
	"aerolvm_raft_snapshot_errors_total":             true,
	"aerolvm_raft_snapshot_restore_errors_total":     true,
	"aerolvm_owner_forward_errors_total":             true,
	"aerolvm_cluster_failover_recreate_errors_total": true,
	"aerolvm_cluster_failover_refused_total":         true,
	"aerolvm_cluster_reservation_refused_total":      true,
	"aerolvm_scheduler_candidate_rejects_total":      true,
	"aerolvm_placement_cache_refresh_errors_total":   true,
	"aerolvm_upgrade_files_refused_total":            true,
	"aerolvm_upgrade_step_refused_total":             true,
}

// supportLinkFamilies are the BYOC link's metrics (internal/cluster/link*.go),
// by exact name, each with the only label values sandboxd writes them with.
// A label value off its list counts as "other". A family is never matched
// by a prefix: a link metric added later (Phase 7 item 8) stays out until
// it is listed here with its values. A server without the link has none,
// and the bundle says the link is not present.
// TestSupportAllowlistNamesExist keeps every name a real metric, and every
// link metric sandboxd exports listed here, so a new one is a choice.
var supportLinkFamilies = map[string][]string{
	"aerolvm_cluster_link_sessions_open":  nil,
	"aerolvm_cluster_link_sessions_total": nil,
	// LinkServer.checkGateway's reasons, and the handshake, lane, aim and
	// revocation refusals around it.
	"aerolvm_cluster_link_session_refusals_total": {"revoked", "aimed_elsewhere", "lane", "handshake", "authorize", "identity", "role"},
	// The stream header checks, and the refused stream's kind (a handler
	// kind: LinkStreamRelay, LinkStreamCall or LinkStreamSync).
	"aerolvm_cluster_link_stream_refusals_total": {"busy", "header", "kind", "relay", "call", "sync"},
	// A gateway's relay to a sandbox behind it (link_relay.go): why a relay
	// was refused, and how its dials went. The ones a "cannot reach my
	// sandbox" ticket needs.
	"aerolvm_cluster_link_relay_refusals_total": {"unknown", "role", "dead", "address", "port", "dial"},
	"aerolvm_cluster_link_relay_dials_total":    {"ok", "refused"},
	// The gateway's entry listener (link_entry.go).
	"aerolvm_cluster_link_entry_refusals_total": {"header", "no_view", "not_linked", "kind"},
	// Sync reports a gateway sent: unchanged, whole, or only the changes
	// (link.go).
	"aerolvm_cluster_link_reports_sent_total":      {"same", "full", "changes"},
	"aerolvm_cluster_link_local_dials_total":       nil,
	"aerolvm_cluster_link_streams_opened_total":    nil,
	"aerolvm_cluster_link_redials_total":           nil,
	"aerolvm_cluster_link_aim_misses_total":        nil,
	"aerolvm_cluster_link_lanes_unconfirmed_total": nil,
	"aerolvm_cluster_link_servers_unlinked":        nil,
	// Lanes a gateway reopened with its new key after a renewal
	// (link_rekey.go).
	"aerolvm_cluster_link_rekey_moves_total": nil,
	// A gateway's round trip to each server (link_rtt.go), in seconds:
	// the bundle keeps the slowest, not the sum (supportParseMetrics).
	"aerolvm_cluster_link_rtt_seconds": nil,
	// On a remote cell's leader: servers without SB_CLUSTER_LINK_LISTEN
	// (liveness.go). A count.
	"aerolvm_cluster_link_servers_missing":                  nil,
	"aerolvm_cluster_link_orchestrator_file_reloads_total":  nil,
	"aerolvm_cluster_link_orchestrator_file_rejected_total": nil,
	"aerolvm_cluster_link_orchestrator_file_bad":            nil,
}

// supportEventReasons are the event reasons a bundle copies. Kubernetes
// checks only a reason's length, and anything that may write events in a
// namespace chooses it, so a reason is free text in an identifier's shape:
// a token or a project name fits. A reason off this list counts as
// "other". The list is the reasons of the Kubernetes parts an install
// runs on (the kubelet, the scheduler, the workload, volume and node
// controllers) and every reason AerolVM's operator writes, which
// TestSupportAllowlistNamesExist keeps listed.
var supportEventReasons = supportWords(
	// The kubelet: containers, images, pods, probes, hooks, volumes, the
	// node.
	"Created", "Started", "Failed", "Killing", "Preempting", "BackOff", "ExceededGracePeriod",
	"Pulling", "Pulled", "InspectFailed", "ErrImageNeverPull",
	"FailedKillPod", "FailedCreatePodContainer", "NetworkNotReady", "FailedCreatePodSandBox",
	"FailedPodSandBoxStatus", "SandboxChanged", "FailedSync", "FailedValidation",
	"Unhealthy", "ProbeWarning", "FailedPostStartHook", "FailedPreStopHook", "Evicted",
	"FailedMount", "FailedMapVolume", "FailedAttachVolume", "FailedDetachVolume", "SuccessfulAttachVolume",
	"SuccessfulMountVolume", "AlreadyMountedVolume", "VolumeResizeFailed", "VolumeResizeSuccessful",
	"FileSystemResizeFailed", "FileSystemResizeSuccessful", "FailedPrepareDynamicResources",
	"NodeReady", "NodeNotReady", "NodeSchedulable", "NodeNotSchedulable", "Starting", "Rebooted", "Shutdown",
	"KubeletSetupFailed", "ContainerGCFailed", "ImageGCFailed", "FreeDiskSpaceFailed", "InvalidDiskCapacity",
	"EvictionThresholdMet", "NodeHasSufficientMemory", "NodeHasInsufficientMemory", "NodeHasDiskPressure",
	"NodeHasNoDiskPressure", "NodeHasSufficientPID", "NodeHasInsufficientPID", "NodeAllocatableEnforced",
	"FailedNodeAllocatableEnforcement", "RegisteredNode", "RemovingNode", "DeletingNode", "TaintManagerEviction",
	// The scheduler and the cluster autoscaler.
	"Scheduled", "FailedScheduling", "Preempted", "TriggeredScaleUp", "NotTriggerScaleUp",
	// Workload controllers: ReplicaSet, Deployment, StatefulSet, DaemonSet,
	// Job, HorizontalPodAutoscaler.
	"SuccessfulCreate", "FailedCreate", "SuccessfulDelete", "FailedDelete", "ScalingReplicaSet",
	"RecreatingFailedPod", "Completed", "BackoffLimitExceeded", "DeadlineExceeded",
	"SuccessfulRescale", "FailedGetResourceMetric", "FailedComputeMetricsReplicas",
	// Volumes and claims.
	"ProvisioningSucceeded", "ProvisioningFailed", "ExternalProvisioning", "WaitForFirstConsumer",
	"WaitForPodScheduled", "FailedBinding", "Resizing", "FileSystemResizeRequired", "ExternalExpanding",
	// AerolVM's operator (operator/internal/controller): its event reasons,
	// and the AerolNode states it names an event after.
	"AuditExportBehind", "Bootstrapped", "CellLimitsFileNotWritten", "CellLimitsRestart", "CellLimitsStuck", "Decommission", "EvacuateRefused", "FailoverIncomplete",
	"DataRingKeyRetired", "DataRingOverride", "DataRingRecordRebuilt", "DataRingRefused",
	"DataRingReplaced", "DataRingRewrapFailed", "DataRingRewrapStarted", "DataRingRewrapped",
	"DataRingRotated", "SecretNotOurs", "GatewayLeaving", "GatewaySettingsReplace", "GatewaySettingsStuck", "WorkerSettingsStuck",
	"ImagesNotPinned", "ImagesPinned", "ImagesUnchecked", "NodeAdded", "OperatorVersionNotReported", "PodEnded",
	// The join proxy label on the link Service, and its warning
	// (join_proxy_status.go).
	"JoinProxyHeader", "JoinProxyHeaderNotTaken", "JoinProxyTargetDropped",
	// A shared-ring or control ring record taken from the server pods
	// (shared_ring.go, control_ring.go).
	"SharedRingFromPods", "ControlRingFromPods",
	// The chart's CRD upgrade hook (aerolvm-operator --apply-crds): it kept a
	// CRD from a newer release.
	"CRDKept",
	"PrePull", "PrePullFailing", "PrePullRefused", "PrePullSkipped", "Rollback", "Upgrade",
	// A stopped or failed rollout held, retried or restarted (upgrade_hold.go).
	"RollbackNotStarted", "RolloutFailed", "RolloutRestartFailed", "RolloutRestartRefused", "RolloutRestarted",
	"RolloutRetry", "RolloutRetryScheduled", "RolloutStopped",
	"UpgradeIsRemote", "UpgradeNotStarted", "UpgradePrepare", "UpgradePrepared", "UpgradePrepareSkipped",
	"Upgrading", "VersionBehind", "VersionWaits",
	// The orchestrator sub-CA's renewal (subca_renewal.go).
	"SubCANodeCertsReissued", "SubCARenewalByHand", "SubCARenewalMoved", "SubCARenewalNeedsSigning", "SubCARenewalOvertaken",
	"SubCARenewalRefused", "SubCARenewalRequested", "SubCARenewalSigned", "SubCARenewalWaits", "SubCARenewed",
	// The customer's root renewed on its own key, the cell's side
	// (trust_anchor.go, #2797).
	"SubCARenewalPaused", "TrustAnchorDropped", "TrustAnchorMoved", "TrustAnchorRefused", "TrustAnchorUnknown",
	// ... and the customer's side (trust_anchor_customer.go).
	"RootKeyChanged", "RootNotSelfSigned", "RootRefusedByCell", "RootReissueBehind", "RootRenewSoon", "SubCARenewalHeld",
	// The sub-CA's first issue on a control-only cell (subca_issue.go).
	"SubCAIssueByHand", "SubCAIssueCSRPublished", "SubCAIssueKeyMade", "SubCAIssueRefused", "SubCAIssueWaits", "SubCAIssued",
	// The enrollment credential's renewal (credential_renewal.go), and the
	// operator's copy of it (credential_copy.go).
	"EnrollmentCredentialRenewed", "EnrollmentCredentialRenewalFailed", "EnrollmentCredentialRenewalRefused",
	"EnrollmentCredentialRefused", "EnrollmentCredentialSecretBehind", "EnrollmentCredentialAdopted",
	"EnrollmentCredentialMirrorFailed", "EnrollmentCredentialRejected",
	// The enrollment token's trade (enroll.go).
	"EnrollmentFailing", "EnrollmentRefused", "EnrollmentTokenIgnored", "SubCAEnrollmentNeedsSigning",
	"SubCAEnrollmentSigned", "SubCAEnrollmentWaits",
	// The edge state report (edge_state_report.go): Aerol's orchestrator
	// refused it, or no gateway sends it.
	"EdgeStateRefused", "EdgeStateNotSent",
	// A new acme-dns login taken from the cell (edge_acme_dns_next.go). The
	// fulldomain is in the message, never the password.
	"ACMEDNSLoginStored", "ACMEDNSLoginSwitched", "ACMEDNSLoginWithdrawn", "ACMEDNSLoginRefused",
	// A new cell from server 0's backup (restore.go). The refusal code is
	// in the message, not the reason.
	"RestoreStarted", "RestoreRefused", "RestoreClusterIDMismatch", "RestorePodFailed", "Restored",
	"RestoreOldServerDeleted",
	// The cell's backup schedule (backup.go). Why a run failed is in the
	// message, not the reason.
	"BackupScheduled", "BackupFailed", "BackupNotSupported",
	"BackupRecipientsSet", "BackupRecipientsRewritten",
	"Pending", "Joining", "Serving", "Restarting", "Draining", "Decommissioning", "Removed",
	"Suspect", "Dead", "Maintenance",
)

// supportEventTypes are the two event types Kubernetes defines.
var supportEventTypes = supportWords("Normal", "Warning")

// supportEventKinds are the object kinds an event of an install can be
// about. A kind off the list (another app's custom resource) counts as
// "other".
var supportEventKinds = supportWords(
	"Pod", "Node", "Namespace", "Service", "Endpoints", "EndpointSlice", "ConfigMap", "Secret",
	"ServiceAccount", "PersistentVolume", "PersistentVolumeClaim", "StorageClass", "VolumeAttachment",
	"ReplicaSet", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob",
	"HorizontalPodAutoscaler", "PodDisruptionBudget", "Ingress", "NetworkPolicy", "Lease",
	"AerolCluster", "AerolNode",
)

// supportWords is a set of fixed words.
func supportWords(words ...string) map[string]bool {
	set := make(map[string]bool, len(words))
	for _, w := range words {
		set[w] = true
	}
	return set
}

// supportWord is word if set holds it, else "other".
func supportWord(set map[string]bool, word string) string {
	if set[word] {
		return word
	}
	return "other"
}

var (
	// codeShape is a short lowercase code such as "timeout" or "bad_role".
	codeShape = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,47}$`)
	// nameShape is a node ID or host name.
	nameShape = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$`)
	// kubeNameShape is a Kubernetes object name (DNS-1123).
	kubeNameShape = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$`)
	// reasonShape is a Kubernetes reason or phase, such as ImagePullBackOff.
	reasonShape = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
	// versionShape is a build version or an image tag, such as v0.7.13.
	versionShape = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$`)
	// timeShape is an RFC 3339 time as Kubernetes writes it.
	timeShape = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{8,18}(Z|[+-][0-9]{2}:[0-9]{2})$`)
	hexShape  = regexp.MustCompile(`^[a-f0-9]{12,64}$`)
)

// shaped is value when it matches shape, else "" (left out).
func shaped(shape *regexp.Regexp, value string) string {
	if shape.MatchString(value) {
		return value
	}
	return ""
}

// shapedList keeps the values that match shape.
func shapedList(shape *regexp.Regexp, values []string) []string {
	var out []string
	for _, v := range values {
		if s := shaped(shape, strings.TrimSpace(v)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// supportCode is code if it is a short lowercase code, else "other".
func supportCode(code string) string {
	if codeShape.MatchString(code) {
		return code
	}
	return "other"
}

// imageTag is the tag of an image reference (or the start of its digest),
// the only part of it a bundle keeps: a registry host or path can name a
// private registry, and a reference written as a URL can hold a password.
func imageTag(image string) string {
	if _, digest, ok := strings.Cut(image, "@sha256:"); ok {
		if hexShape.MatchString(digest) {
			return "sha256:" + digest[:12]
		}
		return ""
	}
	last := image[strings.LastIndex(image, "/")+1:]
	if _, tag, ok := strings.Cut(last, ":"); ok {
		return shaped(versionShape, tag)
	}
	return ""
}
