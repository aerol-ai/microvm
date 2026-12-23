package main

import (
	"regexp"
	"strings"
)

// The support bundle's allowlists (plans/managed-sandbox-plane.md Phase 7
// item 7, risk "a support bundle carries a secret into a ticket"). Each is
// a list of what may go in, never a list of what must stay out: a setting,
// a metric or a field that no one has looked at stays out by default, so a
// new secret setting can never reach a ticket because someone forgot to
// list it. Adding a name here is the review: its value must never be a
// secret, a credential, a URL or a path.

// settingKind is the shape an allowlisted setting's value must have. A
// value of any other shape is left out even though the name is listed: a
// password pasted into the wrong line of an env file still stays home.
type settingKind int

const (
	settingBool settingKind = iota
	settingInt
	settingFloat
	settingDuration
	// settingWord is one short lowercase word: an engine, a mode, a level.
	settingWord
	// settingWords is a comma-separated list of words.
	settingWords
)

// supportSettings are the sandboxd settings a bundle may carry, by name.
// TestSupportAllowlistNamesExist keeps every name a real setting.
var supportSettings = map[string]settingKind{
	// What runs on the node.
	"SB_ENABLE_CLUSTER":          settingBool,
	"SB_ENABLE_FIRECRACKER":      settingBool,
	"SB_ENABLE_WASM":             settingBool,
	"SB_ENABLE_ISOLATE":          settingBool,
	"SB_ENABLE_CADDY":            settingBool,
	"SB_ENABLE_SSH_GATEWAY":      settingBool,
	"SB_ENABLE_NETWORK_RULES":    settingBool,
	"SB_ENABLE_CUSTOM_DOMAINS":   settingBool,
	"SB_ENABLE_EVENT_MONITOR":    settingBool,
	"SB_ENABLE_SERVERLESS":       settingBool,
	"SB_ENABLE_PPROF":            settingBool,
	"SB_ENTERPRISE_MODE":         settingBool,
	"SB_DOCKER_ENABLED":          settingBool,
	"SB_IDENTITY_ENABLED":        settingBool,
	"SB_MCP_ENABLED":             settingBool,
	"SB_FLEET_ENABLED":           settingBool,
	"SB_AUTO_RECONCILE":          settingBool,
	"SB_HOST_RUNTIMES":           settingWords,
	"SB_CONTAINER_ENGINE":        settingWord,
	"SB_CONTAINER_RUNTIME":       settingWord,
	"SB_CONTAINER_PRIVILEGED":    settingBool,
	"SB_NODE_ROLE":               settingWord,
	"SB_PRIVILEGE_MODE":          settingWord,
	"SB_LOG_LEVEL":               settingWord,
	"SB_NETRULES_BACKEND":        settingWord,
	"SB_UPGRADE_DRIVER":          settingWord,
	"SB_REMOTE_UPGRADE":          settingWord,
	"SB_INGRESS_PROXY_ROUTING":   settingWord,
	"SB_SANDBOX_INTERCONNECT":    settingWord,
	"SB_OPERATOR_VOLUME_SCOPE":   settingWord,
	"SB_KUBEPOD_DEFAULT_RUNTIME": settingWord,
	"SB_KUBEPOD_EGRESS_ENFORCED": settingBool,

	// Sizes and overcommit.
	"SB_HOST_CPU_CORES":                        settingInt,
	"SB_HOST_MEMORY_MB":                        settingInt,
	"SB_HOST_DISK_GB":                          settingInt,
	"SB_HOST_GPU_COUNT":                        settingInt,
	"SB_CPU_OVERPROVISION_FACTOR":              settingFloat,
	"SB_MEMORY_OVERPROVISION_FACTOR":           settingFloat,
	"SB_CPU_RESERVATION_RATIO":                 settingFloat,
	"SB_MEMORY_RESERVATION_RATIO":              settingFloat,
	"SB_DISK_RESERVATION_RATIO":                settingFloat,
	"SB_DISK_FLOOR_RATIO":                      settingFloat,
	"SB_MEMORY_FLOOR_RATIO":                    settingFloat,
	"SB_SANDBOX_PIDS_LIMIT":                    settingInt,
	"SB_RESOURCE_LIMITS_DISABLED":              settingBool,
	"SB_API_PORT":                              settingInt,
	"SB_TOOLBOX_PORT":                          settingInt,
	"SB_L4_PORT_RANGE_START":                   settingInt,
	"SB_L4_PORT_RANGE_END":                     settingInt,
	"SB_EXEC_OUTPUT_DEFAULT_BYTES":             settingInt,
	"SB_EXEC_OUTPUT_MAX_BYTES":                 settingInt,
	"SB_UPLOAD_MAX_BYTES":                      settingInt,
	"SB_API_LIST_MAX_INFLIGHT":                 settingInt,
	"SB_API_LIST_MAX_INFLIGHT_PER_TENANT":      settingInt,
	"SB_IMAGE_PULL_MAX_CONCURRENT":             settingInt,
	"SB_WAKE_START_CONCURRENCY":                settingInt,
	"SB_CLUSTER_CREATE_MAX_PENDING_PER_WORKER": settingInt,
	"SB_CLUSTER_MAX_AUTO_VOTERS":               settingInt,

	// Warm pools.
	"SB_DOCKER_POOL_ENABLED":                  settingBool,
	"SB_DOCKER_POOL_DEPTH":                    settingInt,
	"SB_DOCKER_NETNS_POOL_ENABLED":            settingBool,
	"SB_DOCKER_READY_SOCKET_ENABLED":          settingBool,
	"SB_CONTAINERD_POOL_ENABLED":              settingBool,
	"SB_CONTAINERD_POOL_DEPTH":                settingInt,
	"SB_CONTAINERD_NATIVE_NETNS_POOL_ENABLED": settingBool,
	"SB_KUBEPOD_POOL_ENABLED":                 settingBool,
	"SB_KUBEPOD_POOL_DEPTH":                   settingInt,
	"SB_WASM_POOL_ENABLED":                    settingBool,
	"SB_WASM_POOL_DEPTH_DEFAULT":              settingInt,
	"SB_WASM_RESIDENT_HOST_ENABLED":           settingBool,
	"SB_WASM_ENGINE":                          settingWord,
	"SB_WASM_MAX_INSTANCES":                   settingInt,
	"SB_ISOLATE_POOL_ENABLED":                 settingBool,
	"SB_ISOLATE_POOL_DEPTH_DEFAULT":           settingInt,
	"SB_ISOLATE_SECCOMP_MODE":                 settingWord,
	"SB_ISOLATE_GROUP_GRANULARITY":            settingWord,

	// Firecracker.
	"SB_FIRECRACKER_BACKEND":                settingWord,
	"SB_FIRECRACKER_NITRO_MODE":             settingWord,
	"SB_FIRECRACKER_USE_JAILER":             settingBool,
	"SB_FIRECRACKER_NESTED_VIRT":            settingBool,
	"SB_FIRECRACKER_OVERLAY_ENABLED":        settingBool,
	"SB_FIRECRACKER_SNAPSHOT_ENABLED":       settingBool,
	"SB_FIRECRACKER_SNAPSHOT_VERIFY_MODE":   settingWord,
	"SB_FIRECRACKER_VMM_POOL_ENABLED":       settingBool,
	"SB_FIRECRACKER_VMM_POOL_DEPTH_DEFAULT": settingInt,
	"SB_FIRECRACKER_TAP_POOL_SIZE":          settingInt,
	"SB_FIRECRACKER_TEMPLATE_VCPU":          settingInt,
	"SB_FIRECRACKER_TEMPLATE_MEMORY_MB":     settingInt,
	"SB_FIRECRACKER_RSS_WATERMARK_RATIO":    settingFloat,
	"SB_FIRECRACKER_HANDSHAKE_TIMEOUT":      settingDuration,

	// Network and egress.
	"SB_EGRESS_FQDN_ENABLED":             settingBool,
	"SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT": settingBool,
	"SB_ALLOW_UNENFORCED_NETWORK_POLICY": settingBool,
	"SB_CLUSTER_SHARD_AWARE_INGRESS":     settingBool,

	// Security choices (the choice, never the key or its path).
	"SB_PAT_SCOPE":                    settingWord,
	"SB_CREDENTIAL_KEY_CUSTODY":       settingWord,
	"SB_SECRET_PROVIDER":              settingWord,
	"SB_TLS_ISSUER":                   settingWord,
	"SB_CLUSTER_EXTERNAL_CA":          settingWord,
	"SB_CLUSTER_INSECURE_GOSSIP":      settingBool,
	"SB_CLUSTER_INSECURE_CREDENTIALS": settingBool,
	"SB_AUDIT_INDEX_ENABLED":          settingBool,
	"SB_AUDIT_EXPORT_BACKEND":         settingWord,
	"SB_AUDIT_OVERFLOW_POLICY":        settingWord,
	"SB_AUDIT_WITNESS_BACKEND":        settingWord,
	"SB_PLATFORM_VOLUMES_ENABLED":     settingBool,
	"SB_PLATFORM_VOLUMES_BACKEND":     settingWord,
	"SB_SNAPSHOT_PUSH_ENABLED":        settingBool,
	"SB_WASM_MODULE_DIGEST_MODE":      settingWord,

	// Telemetry switches (never the endpoints).
	"SB_OTEL_METRICS_ENABLED":     settingBool,
	"SB_OTEL_TRACES_ENABLED":      settingBool,
	"SB_OTEL_TRACES_SAMPLE_RATIO": settingFloat,
	"SB_USAGE_METRICS_ENABLED":    settingBool,

	// Timings.
	"SB_RECONCILE_INTERVAL":          settingDuration,
	"SB_RAFT_COMMIT_TIMEOUT":         settingDuration,
	"SB_CAPACITY_GOSSIP_INTERVAL":    settingDuration,
	"SB_DEAD_OWNER_GRACE":            settingDuration,
	"SB_READY_LEADER_GRACE":          settingDuration,
	"SB_CLUSTER_RESTART_WINDOW":      settingDuration,
	"SB_CLUSTER_NODE_CERT_TTL":       settingDuration,
	"SB_IDENTITY_MAX_STALE":          settingDuration,
	"SB_IDENTITY_SYNC_INTERVAL":      settingDuration,
	"SB_DOCKER_WAIT_TIMEOUT":         settingDuration,
	"SB_KUBEPOD_START_TIMEOUT":       settingDuration,
	"SB_IMAGE_PULL_FAILURE_BACKOFF":  settingDuration,
	"SB_HTTP_CLIENT_TIMEOUT":         settingDuration,
	"SB_SHUTDOWN_TIMEOUT":            settingDuration,
	"SB_TOOLBOX_WAIT_TIMEOUT":        settingDuration,
	"SB_TOKEN_MAX_TTL":               settingDuration,
	"SB_SANDBOX_TOKEN_MAX_TTL":       settingDuration,
	"SB_DEFAULT_DESTROY_IF_IDLE_FOR": settingDuration,
	"SB_MAX_AGE":                     settingDuration,
	"SB_CREATE_TIMEOUT_SEC":          settingInt,
	"SB_IDLE_TIMEOUT_MIN":            settingInt,
}

var (
	settingIntShape      = regexp.MustCompile(`^-?[0-9]{1,19}$`)
	settingFloatShape    = regexp.MustCompile(`^-?[0-9]{1,12}(\.[0-9]{1,12})?$`)
	settingDurationShape = regexp.MustCompile(`^([0-9]{1,12}(\.[0-9]{1,9})?(ns|us|µs|ms|s|m|h|d|w)?){1,4}$`)
	// wordShape is one short lowercase word. It has no room for a URL, a
	// path, a key=value pair, an uppercase or mixed-case token, or a
	// long random string.
	wordShape = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,31}$`)
)

// settingValue is value if it has kind's shape, else "" and false.
func settingValue(kind settingKind, value string) (string, bool) {
	value = strings.TrimSpace(value)
	keep := func(ok bool) (string, bool) {
		if ok {
			return value, true
		}
		return "", false
	}
	switch kind {
	case settingBool:
		switch strings.ToLower(value) {
		case "true", "false", "1", "0", "yes", "no", "on", "off", "t", "f":
			return strings.ToLower(value), true
		}
		return "", false
	case settingInt:
		return keep(settingIntShape.MatchString(value))
	case settingFloat:
		return keep(settingFloatShape.MatchString(value))
	case settingDuration:
		return keep(len(value) <= 32 && settingDurationShape.MatchString(value))
	case settingWord:
		return keep(wordShape.MatchString(value))
	case settingWords:
		items := strings.Split(value, ",")
		if len(items) > 16 {
			return "", false
		}
		for i, item := range items {
			items[i] = strings.TrimSpace(item)
			if !wordShape.MatchString(items[i]) {
				return "", false
			}
		}
		return strings.Join(items, ","), true
	}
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

// supportLinkPrefix names the BYOC link's metrics (Phase 7 item 8: state,
// round trip, redials, "not leader" answers). A server without the link
// has none, and the bundle says the link is not present.
const supportLinkPrefix = "aerolvm_link_"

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
