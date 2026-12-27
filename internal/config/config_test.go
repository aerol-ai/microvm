package config

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadCases(t *testing.T) {
	// 6 cases
	clearEnv := func(t *testing.T) {
		t.Helper()
		keys := []string{
			"SB_PAT_TOKEN",
			"SB_API_HOST",
			"SB_API_PORT",
			"SB_DOMAIN",
			"SB_PUBLIC_HOST",
			"SB_CADDY_ADMIN_URL",
			"SB_CADDY_SERVER_ID",
			"SB_DB_PATH",
			"SB_DOCKER_NETWORK",
			"SB_TOOLBOX_BINARY_PATH",
			"SB_TOOLBOX_MOUNT_PATH",
			"SB_TOOLBOX_PORT",
			"SB_IDLE_TIMEOUT_MIN",
			"SB_CONTAINER_PRIVILEGED",
			"SB_RESOURCE_LIMITS_DISABLED",
			"SB_CONTAINER_RUNTIME",
			"SB_AUTO_RECONCILE",
			"SB_ENABLE_CADDY",
			"SB_ENABLE_NETWORK_RULES",
			"SB_LOG_LEVEL",
			"SB_SHUTDOWN_TIMEOUT",
			"SB_HTTP_CLIENT_TIMEOUT",
			"SB_OTEL_METRICS_ENABLED",
			"SB_OTEL_METRICS_ENDPOINT",
			"SB_OTEL_METRICS_INTERVAL",
			"SB_USAGE_METRICS_ENABLED",
			"SB_OTEL_TRACES_ENABLED",
			"SB_OTEL_TRACES_ENDPOINT",
			"SB_OTEL_TRACES_SAMPLE_RATIO",
			"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
			"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
			"OTEL_EXPORTER_OTLP_ENDPOINT",
			"OTEL_SERVICE_NAME",
			"SB_CLUSTER_MAX_AUTO_VOTERS",
			"SB_CLUSTER_CREATE_MAX_PENDING_PER_WORKER",
			"SB_CLUSTER_RESERVE_APPLY_LIMIT",
			"SB_CLUSTER_ORPHAN_RETRY_RATE",
			"SB_CLUSTER_EXTERNAL_CA",
			"SB_CLUSTER_RAFT_REQUIRE_ROLE",
			"SB_IMAGE_PULL_MAX_CONCURRENT",
			"SB_IMAGE_PULL_FAILURE_BACKOFF",
			"SB_DATA_PLANE_ADVERTISE_HOST",
			"SB_CLUSTER_SHARD_AWARE_INGRESS",
			"SB_NODE_ROLE",
			"SB_ENABLE_CLUSTER",
			"SB_CLUSTER_BOOTSTRAP",
			"SB_ENABLE_SERVERLESS",
			"SB_INTERNAL_INGRESS_ADDR",
			"SB_INTERNAL_L4_WAKE_ADDR",
			"SB_INTERNAL_L4_WAKE_DIR",
			"SB_L4_WAKE_MAX_PENDING_PER_SANDBOX",
			"SB_L4_WAKE_MAX_PENDING_GLOBAL",
			"SB_L4_WAKE_MAX_ACTIVE_PER_SANDBOX",
			"SB_L4_WAKE_MAX_ACTIVE_GLOBAL",
			"SB_HTTP_WAKE_MAX_BUFFER",
			"SB_HTTP_WAKE_DIRECT_BYPASS_ENABLED",
			"SB_L4_WAKE_DIRECT_BYPASS_ENABLED",
			"SB_NETSTATS_POLL_INTERVAL",
			"SB_RECONCILE_INTERVAL",
			"SB_ENABLE_CUSTOM_DOMAINS",
			"SB_CUSTOM_DOMAINS_MAX_PER_SANDBOX",
			"SB_TLS_ON_DEMAND_BURST",
			"SB_TLS_ON_DEMAND_INTERVAL",
			"SB_ACME_DAEMON_BUDGET_FRACTION",
			"SB_ACME_DAEMON_BUDGET_WINDOW",
			"SB_ACME_DAEMON_BUDGET_CAPACITY",
			"SB_FIRECRACKER_SNAPSHOT_VERIFY_MODE",
			"SB_FIRECRACKER_TEMPLATE_OVERLAY_GB",
			"SB_FIRECRACKER_TEMPLATE_MEMORY_MB",
			"SB_FIRECRACKER_SNAPSHOT_IO_CGROUP",
			"SB_FIRECRACKER_SNAPSHOT_IO_MEMORY_HIGH_MB",
		}
		for _, key := range keys {
			t.Setenv(key, "")
		}
	}

	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "missing_pat_token_errors",
			run: func(t *testing.T) {
				clearEnv(t)
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "SB_PAT_TOKEN") {
					t.Fatalf("expected SB_PAT_TOKEN error, got %v", err)
				}
			},
		},
		{
			name: "defaults_with_required_env",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if cfg.PATToken != "token" {
					t.Fatalf("expected PATToken to be set, got %+v", cfg)
				}
				if cfg.APIHost != "0.0.0.0" || cfg.APIPort != 21212 {
					t.Fatalf("unexpected listen defaults: %+v", cfg)
				}
				if cfg.PublicHost != "127.0.0.1" || cfg.DockerNetwork != "bridge" {
					t.Fatalf("unexpected host/network defaults: %+v", cfg)
				}
				if cfg.ToolboxMountPath != "/usr/local/bin/toolboxd" || cfg.ToolboxPort != 2280 {
					t.Fatalf("unexpected toolbox defaults: %+v", cfg)
				}
				if !strings.HasSuffix(cfg.ToolboxBinaryPath, string(filepath.Separator)+"toolboxd") {
					t.Fatalf("unexpected toolbox binary path: %s", cfg.ToolboxBinaryPath)
				}
				if cfg.Runtime != "docker" {
					t.Fatalf("expected default Runtime=docker, got %q", cfg.Runtime)
				}
				if cfg.ClusterMaxAutoVoters != 5 {
					t.Fatalf("expected default ClusterMaxAutoVoters=5, got %d", cfg.ClusterMaxAutoVoters)
				}
				if cfg.ClusterExternalCA {
					t.Fatal("expected the external-CA mode off by default")
				}
				// Off in every mode: enterprise mode does not refuse scripted
				// clusters, whose certificates name no role.
				if cfg.ClusterRaftRequireRole {
					t.Fatal("expected SB_CLUSTER_RAFT_REQUIRE_ROLE off by default")
				}
				if cfg.ClusterReserveApplyLimit != 256 {
					t.Fatalf("expected default ClusterReserveApplyLimit=256, got %d", cfg.ClusterReserveApplyLimit)
				}
				if cfg.ClusterCreateMaxPendingPerWorker != 32 {
					t.Fatalf("expected default ClusterCreateMaxPendingPerWorker=32, got %d", cfg.ClusterCreateMaxPendingPerWorker)
				}
				if cfg.OTELMetricsEnabled || cfg.OTELMetricsEndpoint != "" || cfg.OTELMetricsInterval != 30*time.Second || cfg.OTELTracesEnabled || cfg.OTELTracesEndpoint != "" || cfg.OTELTracesSampleRatio != 0.05 || cfg.OTELServiceName != "sandboxd" {
					t.Fatalf("unexpected otel defaults: %+v", cfg)
				}
				// The usage exporter is off unless an operator (or the
				// Kubernetes chart) turns it on: owner names become labels.
				if cfg.UsageMetricsEnabled {
					t.Fatalf("expected UsageMetricsEnabled off by default, got %+v", cfg)
				}
				if cfg.ImagePullMaxConcurrent != 4 || cfg.ImagePullFailureBackoff != 30*time.Second {
					t.Fatalf("unexpected image pull defaults: %+v", cfg)
				}
				if cfg.NodeRole != NodeRoleMixed {
					t.Fatalf("expected default NodeRole=%q, got %q", NodeRoleMixed, cfg.NodeRole)
				}
				if !cfg.IsServer() || !cfg.IsWorker() || !cfg.IsIngress() {
					t.Fatalf("expected mixed default to return true for all role predicates: %+v", cfg)
				}
				// SB_ENABLE_SERVERLESS defaults on so the wake path is
				// armed out of the box; operators flip it off explicitly.
				if !cfg.EnableServerless {
					t.Fatalf("expected EnableServerless to default to true, got false")
				}
				if cfg.InternalIngressAddr != "127.0.0.1:21213" {
					t.Fatalf("expected default InternalIngressAddr=127.0.0.1:21213, got %q", cfg.InternalIngressAddr)
				}
				if cfg.InternalL4WakeAddr != "127.0.0.1:21214" {
					t.Fatalf("expected default InternalL4WakeAddr=127.0.0.1:21214, got %q", cfg.InternalL4WakeAddr)
				}
				if cfg.InternalL4WakeDir != "/run/sandboxd/l4wake" {
					t.Fatalf("expected default InternalL4WakeDir=/run/sandboxd/l4wake, got %q", cfg.InternalL4WakeDir)
				}
				if cfg.L4WakeMaxPendingPerSandbox != 256 {
					t.Fatalf("expected default L4WakeMaxPendingPerSandbox=256, got %d", cfg.L4WakeMaxPendingPerSandbox)
				}
				if cfg.L4WakeMaxPendingGlobal != 4096 {
					t.Fatalf("expected default L4WakeMaxPendingGlobal=4096, got %d", cfg.L4WakeMaxPendingGlobal)
				}
				if cfg.L4WakeMaxActivePerSandbox != 4096 {
					t.Fatalf("expected default L4WakeMaxActivePerSandbox=4096, got %d", cfg.L4WakeMaxActivePerSandbox)
				}
				if cfg.L4WakeMaxActiveGlobal != 65536 {
					t.Fatalf("expected default L4WakeMaxActiveGlobal=65536, got %d", cfg.L4WakeMaxActiveGlobal)
				}
				if cfg.HTTPWakeMaxBuffer != 8*1024*1024 {
					t.Fatalf("expected default HTTPWakeMaxBuffer=8MiB, got %d", cfg.HTTPWakeMaxBuffer)
				}
				if cfg.FirecrackerSnapshotVerifyMode != "once" {
					t.Fatalf("expected default FirecrackerSnapshotVerifyMode=once, got %q", cfg.FirecrackerSnapshotVerifyMode)
				}
				if !cfg.WasmPoolEnabled {
					t.Fatalf("expected default WasmPoolEnabled=true, got false")
				}
				if cfg.WasmPoolDepthDefault != 2 {
					t.Fatalf("expected default WasmPoolDepthDefault=2, got %d", cfg.WasmPoolDepthDefault)
				}
				if !cfg.WasmWasmtimeListenFallback {
					t.Fatalf("expected default WasmWasmtimeListenFallback=true, got false")
				}
			},
		},
		{
			name: "wasmtime_listen_fallback_off",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_WASM_WASMTIME_LISTEN_FALLBACK", "false")
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if cfg.WasmWasmtimeListenFallback {
					t.Fatalf("expected WasmWasmtimeListenFallback=false, got true")
				}
			},
		},
		{
			name: "enable_serverless_override",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_SERVERLESS", "true")
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if !cfg.EnableServerless {
					t.Fatalf("expected EnableServerless=true, got false")
				}
			},
		},
		{
			name: "serverless_ingress_overrides",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_SERVERLESS", "true")
				t.Setenv("SB_INTERNAL_INGRESS_ADDR", "127.0.0.1:33333")
				t.Setenv("SB_INTERNAL_L4_WAKE_ADDR", "127.0.0.1:33334")
				t.Setenv("SB_INTERNAL_L4_WAKE_DIR", "/tmp/sandboxd-l4wake-test")
				t.Setenv("SB_L4_WAKE_MAX_PENDING_PER_SANDBOX", "17")
				t.Setenv("SB_L4_WAKE_MAX_PENDING_GLOBAL", "170")
				t.Setenv("SB_L4_WAKE_MAX_ACTIVE_PER_SANDBOX", "1700")
				t.Setenv("SB_L4_WAKE_MAX_ACTIVE_GLOBAL", "17000")
				t.Setenv("SB_HTTP_WAKE_MAX_BUFFER", "16777216")
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if cfg.InternalIngressAddr != "127.0.0.1:33333" {
					t.Fatalf("expected InternalIngressAddr override, got %q", cfg.InternalIngressAddr)
				}
				if cfg.InternalL4WakeAddr != "127.0.0.1:33334" {
					t.Fatalf("expected InternalL4WakeAddr override, got %q", cfg.InternalL4WakeAddr)
				}
				if cfg.InternalL4WakeDir != "/tmp/sandboxd-l4wake-test" {
					t.Fatalf("expected InternalL4WakeDir override, got %q", cfg.InternalL4WakeDir)
				}
				if cfg.L4WakeMaxPendingPerSandbox != 17 {
					t.Fatalf("expected L4WakeMaxPendingPerSandbox override, got %d", cfg.L4WakeMaxPendingPerSandbox)
				}
				if cfg.L4WakeMaxPendingGlobal != 170 {
					t.Fatalf("expected L4WakeMaxPendingGlobal override, got %d", cfg.L4WakeMaxPendingGlobal)
				}
				if cfg.L4WakeMaxActivePerSandbox != 1700 {
					t.Fatalf("expected L4WakeMaxActivePerSandbox override, got %d", cfg.L4WakeMaxActivePerSandbox)
				}
				if cfg.L4WakeMaxActiveGlobal != 17000 {
					t.Fatalf("expected L4WakeMaxActiveGlobal override, got %d", cfg.L4WakeMaxActiveGlobal)
				}
				if cfg.HTTPWakeMaxBuffer != 16*1024*1024 {
					t.Fatalf("expected HTTPWakeMaxBuffer override, got %d", cfg.HTTPWakeMaxBuffer)
				}
			},
		},
		{
			name: "serverless_rejects_zero_buffer",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_SERVERLESS", "true")
				t.Setenv("SB_HTTP_WAKE_MAX_BUFFER", "0")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "SB_HTTP_WAKE_MAX_BUFFER") {
					t.Fatalf("expected SB_HTTP_WAKE_MAX_BUFFER error, got %v", err)
				}
			},
		},
		{
			// The wake ingress proxies carry no auth and trust that Caddy
			// on localhost is their only client. Overriding the listen
			// address to a routable interface would silently publish an
			// unauthenticated endpoint that can wake any sandbox by ID;
			// boot must refuse rather than start in that state.
			name: "serverless_rejects_non_loopback_ingress_addr",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_SERVERLESS", "true")
				t.Setenv("SB_INTERNAL_INGRESS_ADDR", "0.0.0.0:21213")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "SB_INTERNAL_INGRESS_ADDR") {
					t.Fatalf("expected SB_INTERNAL_INGRESS_ADDR loopback error, got %v", err)
				}
			},
		},
		{
			name: "serverless_rejects_non_loopback_l4_wake_addr",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_SERVERLESS", "true")
				t.Setenv("SB_INTERNAL_L4_WAKE_ADDR", "192.168.1.10:21214")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "SB_INTERNAL_L4_WAKE_ADDR") {
					t.Fatalf("expected SB_INTERNAL_L4_WAKE_ADDR loopback error, got %v", err)
				}
			},
		},
		{
			// "localhost" and ::1 are both legitimate loopback bindings;
			// the validator must accept them so operators aren't forced
			// into a specific spelling.
			name: "serverless_accepts_localhost_and_ipv6_loopback",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_SERVERLESS", "true")
				t.Setenv("SB_INTERNAL_INGRESS_ADDR", "localhost:21213")
				t.Setenv("SB_INTERNAL_L4_WAKE_ADDR", "[::1]:21214")
				if _, err := Load(); err != nil {
					t.Fatalf("Load() error = %v", err)
				}
			},
		},
		{
			name: "accepts_gvisor_runtime",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_CONTAINER_RUNTIME", "gvisor")
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if cfg.Runtime != "gvisor" {
					t.Fatalf("expected Runtime=gvisor, got %q", cfg.Runtime)
				}
			},
		},
		{
			name: "rejects_unknown_runtime",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_CONTAINER_RUNTIME", "firecracker")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "SB_CONTAINER_RUNTIME") {
					t.Fatalf("expected SB_CONTAINER_RUNTIME error, got %v", err)
				}
			},
		},
		{
			name: "rejects_unknown_wasm_module_digest_mode",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_WASM", "true")
				t.Setenv("SB_WASM_MODULE_DIGEST_MODE", "sometimes")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "SB_WASM_MODULE_DIGEST_MODE") {
					t.Fatalf("expected wasm digest mode error, got %v", err)
				}
			},
		},
		{
			// SB_ENABLE_ISOLATE alone must load: every isolate knob has a
			// usable default so a single env var opts a host in
			// (plans/isolate-runtime.md Phase 1).
			name: "isolate_enable_loads_with_defaults",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_ISOLATE", "true")
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if !cfg.EnableIsolate {
					t.Fatal("expected EnableIsolate=true")
				}
				if cfg.IsolateWorkerdPath != "/usr/local/bin/workerd" {
					t.Fatalf("IsolateWorkerdPath = %q", cfg.IsolateWorkerdPath)
				}
				if cfg.IsolateRunDir != "/run/sandboxd/isolate" {
					t.Fatalf("IsolateRunDir = %q", cfg.IsolateRunDir)
				}
				if cfg.IsolateGroupGranularity != IsolateGroupPerTenant {
					t.Fatalf("IsolateGroupGranularity = %q, want %q", cfg.IsolateGroupGranularity, IsolateGroupPerTenant)
				}
				if !cfg.IsolateUseJail {
					t.Fatal("expected IsolateUseJail=true by default (unjailed workerd is dev-only)")
				}
				if cfg.IsolateJailUID != DefaultIsolateJailID || cfg.IsolateJailGID != DefaultIsolateJailID {
					t.Fatalf("jail uid/gid = %d/%d, want %d", cfg.IsolateJailUID, cfg.IsolateJailGID, DefaultIsolateJailID)
				}
				if cfg.IsolateJitless {
					t.Fatal("expected IsolateJitless=false by default")
				}
			},
		},
		{
			// The host default runtime cannot be "isolate" — same rule as
			// firecracker/wasm: select it per-sandbox via the API.
			name: "rejects_isolate_as_host_default_runtime",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_CONTAINER_RUNTIME", "isolate")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "SB_ENABLE_ISOLATE") {
					t.Fatalf("expected isolate host-default rejection, got %v", err)
				}
			},
		},
		{
			name: "rejects_unknown_isolate_group_granularity",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_ISOLATE", "true")
				t.Setenv("SB_ISOLATE_GROUP_GRANULARITY", "per-planet")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "SB_ISOLATE_GROUP_GRANULARITY") {
					t.Fatalf("expected granularity error, got %v", err)
				}
			},
		},
		{
			name: "accepts_per_sandbox_isolate_granularity",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_ISOLATE", "true")
				t.Setenv("SB_ISOLATE_GROUP_GRANULARITY", "per-sandbox")
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if cfg.IsolateGroupGranularity != IsolateGroupPerSandbox {
					t.Fatalf("IsolateGroupGranularity = %q", cfg.IsolateGroupGranularity)
				}
			},
		},
		{
			name: "isolate_workerd_path_override",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_ISOLATE", "true")
				t.Setenv("SB_ISOLATE_WORKERD_PATH", "/opt/workerd/bin/workerd")
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if cfg.IsolateWorkerdPath != "/opt/workerd/bin/workerd" {
					t.Fatalf("IsolateWorkerdPath = %q", cfg.IsolateWorkerdPath)
				}
			},
		},
		{
			// WASM workers drop by default, to a uid of their own; with the
			// drop off its uid is not checked.
			name: "wasm_worker_drop_defaults",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_WASM", "true")
				cfg, err := Load()
				if err != nil || !cfg.WasmWorkerDropPrivs || cfg.WasmWorkerUID != DefaultWasmWorkerID || cfg.WasmWorkerGID != DefaultWasmWorkerID {
					t.Fatalf("defaults = %v %d/%d, %v", cfg.WasmWorkerDropPrivs, cfg.WasmWorkerUID, cfg.WasmWorkerGID, err)
				}
				t.Setenv("SB_WASM_WORKER_DROP_PRIVS", "false")
				t.Setenv("SB_WASM_WORKER_UID", "0")
				if cfg, err := Load(); err != nil || cfg.WasmWorkerDropPrivs {
					t.Fatalf("drop off = %v, %v", cfg.WasmWorkerDropPrivs, err)
				}
			},
		},
		{
			// A jailed-but-root workerd defeats the point of the jail; uid/gid
			// 0 is a misconfiguration, not a privilege drop.
			name: "rejects_root_isolate_jail_uid",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_ISOLATE", "true")
				t.Setenv("SB_ISOLATE_JAIL_UID", "0")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "non-root") {
					t.Fatalf("expected non-root jail uid error, got %v", err)
				}
			},
		},
		{
			name: "audit_egress_sandbox_budget",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_AUDIT_EGRESS_SANDBOX_RATE", "0")
				cfg, err := Load()
				if err != nil || cfg.AuditEgressSandboxRate != 0 {
					t.Fatalf("rate 0 (no budget) must load outside enterprise: %v err=%v", cfg.AuditEgressSandboxRate, err)
				}
				t.Setenv("SB_AUDIT_EGRESS_SANDBOX_RATE", "-1")
				if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_AUDIT_EGRESS_SANDBOX_RATE") {
					t.Fatalf("negative rate err = %v", err)
				}
				t.Setenv("SB_AUDIT_EGRESS_SANDBOX_RATE", "5")
				t.Setenv("SB_AUDIT_EGRESS_SANDBOX_BURST", "0")
				if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_AUDIT_EGRESS_SANDBOX_BURST") {
					t.Fatalf("zero burst err = %v", err)
				}
			},
		},
		{
			name: "secret_outbox_standalone_grace",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_SECRET_OUTBOX_STANDALONE_GRACE", "0s")
				cfg, err := Load()
				if err != nil || cfg.SecretOutboxStandaloneGrace != 0 {
					t.Fatalf("zero grace: %v err=%v", cfg.SecretOutboxStandaloneGrace, err)
				}
				t.Setenv("SB_SECRET_OUTBOX_STANDALONE_GRACE", "-1s")
				if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_SECRET_OUTBOX_STANDALONE_GRACE") {
					t.Fatalf("negative grace err = %v", err)
				}
			},
		},
		{
			name: "isolate_seccomp_mode_and_cgroup_root",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_ISOLATE", "true")
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if cfg.IsolateSeccompMode != "enforce" || cfg.IsolateJailCgroupRoot != "/sys/fs/cgroup/aerolvm-isolate" {
					t.Fatalf("defaults = seccomp %q cgroup root %q", cfg.IsolateSeccompMode, cfg.IsolateJailCgroupRoot)
				}
				t.Setenv("SB_ISOLATE_SECCOMP_MODE", " Audit ")
				if cfg, err := Load(); err != nil || cfg.IsolateSeccompMode != "audit" {
					t.Fatalf("audit mode = %q err=%v", cfg.IsolateSeccompMode, err)
				}
				t.Setenv("SB_ISOLATE_SECCOMP_MODE", "maybe")
				if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_ISOLATE_SECCOMP_MODE") {
					t.Fatalf("invalid seccomp mode err = %v", err)
				}
				t.Setenv("SB_ISOLATE_SECCOMP_MODE", "enforce")
				t.Setenv("SB_ISOLATE_JAIL_CGROUP_ROOT", "relative/cg")
				if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_ISOLATE_JAIL_CGROUP_ROOT") {
					t.Fatalf("relative cgroup root err = %v", err)
				}
			},
		},
		{
			name: "isolate_jail_disabled_skips_jail_validation",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_ISOLATE", "true")
				t.Setenv("SB_ISOLATE_USE_JAIL", "false")
				t.Setenv("SB_ISOLATE_JAIL_CHROOT_BASE", "")
				if _, err := Load(); err != nil {
					t.Fatalf("Load() error = %v", err)
				}
			},
		},
		{
			name: "rejects_unknown_firecracker_snapshot_verify_mode",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_FIRECRACKER_SNAPSHOT_VERIFY_MODE", "sometimes")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "SB_FIRECRACKER_SNAPSHOT_VERIFY_MODE") {
					t.Fatalf("expected snapshot verify mode error, got %v", err)
				}
			},
		},
		{
			// Template sandboxes get a writable root on a 10 GiB overlay by
			// default; 0 keeps it read-only; past 1024 GiB, or negative, is
			// starts.
			name: "firecracker_template_overlay_size",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				cfg, err := Load()
				if err != nil || cfg.FirecrackerTemplateOverlayGB != 10 {
					t.Fatalf("default: %d, %v; want 10", cfg.FirecrackerTemplateOverlayGB, err)
				}
				for _, v := range []string{"0", "1024"} {
					t.Setenv("SB_FIRECRACKER_TEMPLATE_OVERLAY_GB", v)
					if _, err := Load(); err != nil {
						t.Fatalf("SB_FIRECRACKER_TEMPLATE_OVERLAY_GB=%s: %v", v, err)
					}
				}
				for _, v := range []string{"-1", "1025"} {
					t.Setenv("SB_FIRECRACKER_TEMPLATE_OVERLAY_GB", v)
					if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_FIRECRACKER_TEMPLATE_OVERLAY_GB") {
						t.Fatalf("SB_FIRECRACKER_TEMPLATE_OVERLAY_GB=%s: %v; want refused", v, err)
					}
				}
			},
		},
		{
			// The snapshot I/O cgroup is off unless asked for. It has no
			// memory.high unless one is set (0 is none too); anything that
			// is not a whole number of MiB is refused before anything
			// starts.
			name: "firecracker_snapshot_io_cgroup",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				cfg, err := Load()
				if err != nil || cfg.FirecrackerSnapshotIOCgroup || cfg.FirecrackerSnapshotIOMemoryHighMB != 0 {
					t.Fatalf("default: on=%v high=%d, %v; want off, 0", cfg.FirecrackerSnapshotIOCgroup, cfg.FirecrackerSnapshotIOMemoryHighMB, err)
				}
				t.Setenv("SB_FIRECRACKER_SNAPSHOT_IO_CGROUP", "true")
				t.Setenv("SB_FIRECRACKER_TEMPLATE_MEMORY_MB", "1024") // not the cap
				if cfg, err = Load(); err != nil || !cfg.FirecrackerSnapshotIOCgroup || cfg.FirecrackerSnapshotIOMemoryHighMB != 0 {
					t.Fatalf("on, 1 GiB guest: on=%v high=%d, %v; want on, 0", cfg.FirecrackerSnapshotIOCgroup, cfg.FirecrackerSnapshotIOMemoryHighMB, err)
				}
				for v, want := range map[string]int{"0": 0, " 2048 ": 2048} {
					t.Setenv("SB_FIRECRACKER_SNAPSHOT_IO_MEMORY_HIGH_MB", v)
					if cfg, err = Load(); err != nil || cfg.FirecrackerSnapshotIOMemoryHighMB != want {
						t.Fatalf("SB_FIRECRACKER_SNAPSHOT_IO_MEMORY_HIGH_MB=%q: %d, %v; want %d", v, cfg.FirecrackerSnapshotIOMemoryHighMB, err, want)
					}
				}
				for _, v := range []string{"-1", "1.5", "512MB"} {
					t.Setenv("SB_FIRECRACKER_SNAPSHOT_IO_MEMORY_HIGH_MB", v)
					if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_FIRECRACKER_SNAPSHOT_IO_MEMORY_HIGH_MB") {
						t.Fatalf("SB_FIRECRACKER_SNAPSHOT_IO_MEMORY_HIGH_MB=%s: %v; want refused", v, err)
					}
				}
			},
		},
		{
			name: "normalizes_domain_and_public_host",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_DOMAIN", "https://sandbox.example.com")
				t.Setenv("SB_PUBLIC_HOST", " http://203.0.113.10 ")
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if cfg.Domain != "sandbox.example.com" || cfg.PublicHost != "203.0.113.10" {
					t.Fatalf("unexpected normalized hosts: domain=%q public=%q", cfg.Domain, cfg.PublicHost)
				}
			},
		},
		{
			name: "rejects_relative_toolbox_mount_path",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_TOOLBOX_MOUNT_PATH", "toolboxd")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "absolute path") {
					t.Fatalf("expected absolute path error, got %v", err)
				}
			},
		},
		{
			name: "parses_overrides",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_API_HOST", "127.0.0.1")
				t.Setenv("SB_API_PORT", "9001")
				t.Setenv("SB_DB_PATH", "/tmp/test.db")
				t.Setenv("SB_DOCKER_NETWORK", "runner-bridge")
				t.Setenv("SB_TOOLBOX_PORT", "41100")
				t.Setenv("SB_IDLE_TIMEOUT_MIN", "15")
				t.Setenv("SB_CONTAINER_PRIVILEGED", "true")
				t.Setenv("SB_RESOURCE_LIMITS_DISABLED", "true")
				t.Setenv("SB_AUTO_RECONCILE", "false")
				t.Setenv("SB_ENABLE_CADDY", "false")
				t.Setenv("SB_ENABLE_NETWORK_RULES", "false")
				t.Setenv("SB_CLUSTER_MAX_AUTO_VOTERS", "3")
				t.Setenv("SB_LOG_LEVEL", "DEBUG")
				t.Setenv("SB_SHUTDOWN_TIMEOUT", "25s")
				t.Setenv("SB_HTTP_CLIENT_TIMEOUT", "12s")
				t.Setenv("SB_OTEL_METRICS_ENDPOINT", "http://otel.example.test:4318/v1/metrics")
				t.Setenv("SB_OTEL_METRICS_INTERVAL", "45s")
				t.Setenv("SB_OTEL_TRACES_ENDPOINT", "http://otel.example.test:4318/v1/traces")
				t.Setenv("SB_OTEL_TRACES_SAMPLE_RATIO", "0.25")
				t.Setenv("OTEL_SERVICE_NAME", "sandboxd-prod")
				t.Setenv("SB_IMAGE_PULL_MAX_CONCURRENT", "8")
				t.Setenv("SB_IMAGE_PULL_FAILURE_BACKOFF", "2m")
				t.Setenv("SB_FIRECRACKER_SNAPSHOT_VERIFY_MODE", "ALWAYS")
				t.Setenv("SB_USAGE_METRICS_ENABLED", "true")
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if !cfg.UsageMetricsEnabled {
					t.Fatalf("expected SB_USAGE_METRICS_ENABLED=true to turn the usage exporter on: %+v", cfg)
				}
				if cfg.APIHost != "127.0.0.1" || cfg.APIPort != 9001 || cfg.DBPath != "/tmp/test.db" {
					t.Fatalf("unexpected override values: %+v", cfg)
				}
				if cfg.ToolboxPort != 41100 || cfg.IdleTimeoutMinutes != 15 {
					t.Fatalf("unexpected toolbox/idle values: %+v", cfg)
				}
				if !cfg.ContainerPrivileged || !cfg.ResourceLimitsOff {
					t.Fatalf("expected privileged/resource overrides: %+v", cfg)
				}
				if cfg.AutoReconcile || cfg.EnableCaddy || cfg.EnableNetworkRules {
					t.Fatalf("expected disabled bool overrides: %+v", cfg)
				}
				if cfg.ClusterMaxAutoVoters != 3 {
					t.Fatalf("expected ClusterMaxAutoVoters=3, got %d", cfg.ClusterMaxAutoVoters)
				}
				if cfg.LogLevel != "debug" || cfg.ShutdownTimeout != 25*time.Second || cfg.HTTPClientTimeout != 12*time.Second {
					t.Fatalf("unexpected log/duration overrides: %+v", cfg)
				}
				if !cfg.OTELMetricsEnabled || cfg.OTELMetricsEndpoint != "http://otel.example.test:4318/v1/metrics" || cfg.OTELMetricsInterval != 45*time.Second || !cfg.OTELTracesEnabled || cfg.OTELTracesEndpoint != "http://otel.example.test:4318/v1/traces" || cfg.OTELTracesSampleRatio != 0.25 || cfg.OTELServiceName != "sandboxd-prod" {
					t.Fatalf("unexpected otel overrides: %+v", cfg)
				}
				if cfg.ImagePullMaxConcurrent != 8 || cfg.ImagePullFailureBackoff != 2*time.Minute {
					t.Fatalf("unexpected image pull overrides: %+v", cfg)
				}
				if cfg.FirecrackerSnapshotVerifyMode != "always" {
					t.Fatalf("expected FirecrackerSnapshotVerifyMode=always, got %q", cfg.FirecrackerSnapshotVerifyMode)
				}
			},
		},
		{
			name: "generic_otel_endpoint_enables_exporters_without_endpoint_override",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel.example.test:4318")
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if !cfg.OTELMetricsEnabled || cfg.OTELMetricsEndpoint != "" || !cfg.OTELTracesEnabled || cfg.OTELTracesEndpoint != "" {
					t.Fatalf("unexpected generic otel config: %+v", cfg)
				}
			},
		},
		{
			name: "falls_back_on_invalid_values",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_API_PORT", "bad")
				t.Setenv("SB_TOOLBOX_PORT", "bad")
				t.Setenv("SB_IDLE_TIMEOUT_MIN", "bad")
				t.Setenv("SB_CONTAINER_PRIVILEGED", "bad")
				t.Setenv("SB_SHUTDOWN_TIMEOUT", "bad")
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if cfg.APIPort != 21212 || cfg.ToolboxPort != 2280 || cfg.IdleTimeoutMinutes != 0 {
					t.Fatalf("expected numeric fallbacks, got %+v", cfg)
				}
				if cfg.ContainerPrivileged {
					t.Fatalf("expected invalid bool to fall back to false")
				}
				if cfg.ShutdownTimeout != 10*time.Second {
					t.Fatalf("expected invalid duration fallback, got %s", cfg.ShutdownTimeout)
				}
			},
		},
		{
			name: "rejects_invalid_otel_trace_sample_ratio",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_OTEL_TRACES_ENABLED", "true")
				t.Setenv("SB_OTEL_TRACES_SAMPLE_RATIO", "1.25")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "SB_OTEL_TRACES_SAMPLE_RATIO") {
					t.Fatalf("expected trace sample ratio error, got %v", err)
				}
			},
		},
		{
			name: "direct_bypass_requires_netstats_poll_interval",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_HTTP_WAKE_DIRECT_BYPASS_ENABLED", "true")
				t.Setenv("SB_NETSTATS_POLL_INTERVAL", "0")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "SB_NETSTATS_POLL_INTERVAL") {
					t.Fatalf("expected netstats poll interval error, got %v", err)
				}
			},
		},
		{
			name: "direct_bypass_requires_reconcile_interval",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_L4_WAKE_DIRECT_BYPASS_ENABLED", "true")
				t.Setenv("SB_RECONCILE_INTERVAL", "0")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "SB_RECONCILE_INTERVAL") {
					t.Fatalf("expected reconcile interval error, got %v", err)
				}
			},
		},
		{
			name: "custom_domains_default_off",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if cfg.EnableCustomDomains {
					t.Fatalf("expected EnableCustomDomains default false, got true")
				}
				// Even with the gate off, the caps and TLS budget defaults
				// should be populated so downstream code can read them
				// without a feature-flag branch.
				if cfg.CustomDomainsMaxPerSandbox != 25 {
					t.Fatalf("expected default CustomDomainsMaxPerSandbox=25, got %d", cfg.CustomDomainsMaxPerSandbox)
				}
				if cfg.TLSOnDemandBurst != 5 {
					t.Fatalf("expected default TLSOnDemandBurst=5, got %d", cfg.TLSOnDemandBurst)
				}
				if cfg.TLSOnDemandInterval != time.Minute {
					t.Fatalf("expected default TLSOnDemandInterval=1m, got %s", cfg.TLSOnDemandInterval)
				}
			},
		},
		{
			name: "custom_domains_requires_domain",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_CUSTOM_DOMAINS", "true")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "SB_DOMAIN") {
					t.Fatalf("expected SB_DOMAIN required error, got %v", err)
				}
			},
		},
		{
			name: "custom_domains_enabled_with_domain",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_CUSTOM_DOMAINS", "true")
				t.Setenv("SB_DOMAIN", "aerol.cloud")
				t.Setenv("SB_CUSTOM_DOMAINS_MAX_PER_SANDBOX", "10")
				t.Setenv("SB_TLS_ON_DEMAND_BURST", "3")
				t.Setenv("SB_TLS_ON_DEMAND_INTERVAL", "30s")
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if !cfg.EnableCustomDomains {
					t.Fatalf("expected EnableCustomDomains=true")
				}
				if cfg.CustomDomainsMaxPerSandbox != 10 {
					t.Fatalf("expected CustomDomainsMaxPerSandbox=10, got %d", cfg.CustomDomainsMaxPerSandbox)
				}
				if cfg.TLSOnDemandBurst != 3 {
					t.Fatalf("expected TLSOnDemandBurst=3, got %d", cfg.TLSOnDemandBurst)
				}
				if cfg.TLSOnDemandInterval != 30*time.Second {
					t.Fatalf("expected TLSOnDemandInterval=30s, got %s", cfg.TLSOnDemandInterval)
				}
			},
		},
		{
			name: "custom_domains_rejects_zero_max_per_sandbox",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_CUSTOM_DOMAINS", "true")
				t.Setenv("SB_DOMAIN", "aerol.cloud")
				t.Setenv("SB_CUSTOM_DOMAINS_MAX_PER_SANDBOX", "0")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "SB_CUSTOM_DOMAINS_MAX_PER_SANDBOX") {
					t.Fatalf("expected SB_CUSTOM_DOMAINS_MAX_PER_SANDBOX error, got %v", err)
				}
			},
		},
		{
			name: "custom_domains_rejects_zero_tls_burst",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_CUSTOM_DOMAINS", "true")
				t.Setenv("SB_DOMAIN", "aerol.cloud")
				t.Setenv("SB_TLS_ON_DEMAND_BURST", "0")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "SB_TLS_ON_DEMAND_BURST") {
					t.Fatalf("expected SB_TLS_ON_DEMAND_BURST error, got %v", err)
				}
			},
		},
		{
			name: "custom_domains_rejects_zero_tls_interval",
			run: func(t *testing.T) {
				clearEnv(t)
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_ENABLE_CUSTOM_DOMAINS", "true")
				t.Setenv("SB_DOMAIN", "aerol.cloud")
				t.Setenv("SB_TLS_ON_DEMAND_INTERVAL", "0")
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), "SB_TLS_ON_DEMAND_INTERVAL") {
					t.Fatalf("expected SB_TLS_ON_DEMAND_INTERVAL error, got %v", err)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, tc.run)
	}
}

func TestClusterCredentialKeyValidation(t *testing.T) {
	// The cluster-mode credential-key check is the safety net for the silent
	// per-node lazy-key divergence that breaks failover for sealed registry
	// and mount creds. Cover the four matrix corners.
	setClusterDefaults := func(t *testing.T, keyPath string) {
		t.Helper()
		t.Setenv("SB_PAT_TOKEN", "token")
		t.Setenv("SB_ENABLE_CLUSTER", "true")
		t.Setenv("SB_CLUSTER_BOOTSTRAP", "true")
		t.Setenv("SB_GOSSIP_SECRET_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=") // 32-byte base64
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY_PATH", keyPath)
		t.Setenv("SB_CLUSTER_TLS_DIR", t.TempDir())
		// Clear vars the test toggles per-case so previous cases don't leak.
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "")
		t.Setenv("SB_CLUSTER_INSECURE_CREDENTIALS", "")
		t.Setenv("SB_API_ADVERTISE_URL", "")
		t.Setenv("SB_DATA_PLANE_ADVERTISE_HOST", "")
	}

	t.Run("refuses_when_no_env_and_no_file", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "SB_CREDENTIAL_ENCRYPTION_KEY") {
			t.Fatalf("expected SB_CREDENTIAL_ENCRYPTION_KEY error, got %v", err)
		}
	})

	t.Run("accepts_when_env_set", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		if _, err := Load(); err != nil {
			t.Fatalf("Load() error = %v", err)
		}
	})

	t.Run("refuses_cluster_without_mtls", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		t.Setenv("SB_CLUSTER_TLS_DIR", "")
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_TLS_DIR") {
			t.Fatalf("expected SB_CLUSTER_TLS_DIR error, got %v", err)
		}
	})

	t.Run("refuses_cluster_without_backup_recipient", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		t.Setenv("SB_SECRET_RECIPIENT_BACKUP_COUNT", "0")
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "SB_SECRET_RECIPIENT_BACKUP_COUNT") {
			t.Fatalf("expected SB_SECRET_RECIPIENT_BACKUP_COUNT error, got %v", err)
		}
	})

	t.Run("refuses_zero_first_ack_wait", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		t.Setenv("SB_SECRET_FANOUT_MIN_ACK_WAIT", "0")
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "SB_SECRET_FANOUT_MIN_ACK_WAIT") {
			t.Fatalf("expected SB_SECRET_FANOUT_MIN_ACK_WAIT error, got %v", err)
		}
	})

	t.Run("accepts_when_key_file_present", func(t *testing.T) {
		dir := t.TempDir()
		keyPath := filepath.Join(dir, "cred.key")
		if err := os.WriteFile(keyPath, []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="), 0o600); err != nil {
			t.Fatalf("seed key file: %v", err)
		}
		setClusterDefaults(t, keyPath)
		if _, err := Load(); err != nil {
			t.Fatalf("Load() error = %v", err)
		}
	})

	t.Run("accepts_when_opt_out_set", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		t.Setenv("SB_CLUSTER_INSECURE_CREDENTIALS", "true")
		if _, err := Load(); err != nil {
			t.Fatalf("Load() error = %v", err)
		}
	})

	t.Run("derives_data_plane_host_from_api_advertise_url", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		t.Setenv("SB_API_ADVERTISE_URL", "http://10.0.0.5:21212")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.DataPlaneAdvertiseHost != "10.0.0.5" {
			t.Fatalf("DataPlaneAdvertiseHost = %q", cfg.DataPlaneAdvertiseHost)
		}
	})

	t.Run("secret_provider_defaults_local", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		t.Setenv("SB_SECRET_PROVIDER", "")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.SecretProvider != "local" {
			t.Fatalf("SecretProvider = %q, want local", cfg.SecretProvider)
		}
		if cfg.SecretAuditRetentionDays != 30 {
			t.Fatalf("SecretAuditRetentionDays = %d, want 30", cfg.SecretAuditRetentionDays)
		}
		if !cfg.SecretAuditStrictBoot {
			t.Fatal("SecretAuditStrictBoot default = false, want true")
		}
		if cfg.SecretTombRetentionDays != 30 {
			t.Fatalf("SecretTombRetentionDays = %d, want 30", cfg.SecretTombRetentionDays)
		}
		if cfg.SecretOutboxStandaloneGrace != time.Hour {
			t.Fatalf("SecretOutboxStandaloneGrace = %v, want 1h", cfg.SecretOutboxStandaloneGrace)
		}
		if !cfg.EgressAttributionEnabled {
			t.Fatal("EgressAttributionEnabled default = false, want true")
		}
		if cfg.AuditRateLimitIdentity != 10 || cfg.AuditRateLimitOperator != 50 || cfg.AuditRateLimitNode != 50 {
			t.Fatalf("audit rate defaults = %v/%v/%v", cfg.AuditRateLimitIdentity, cfg.AuditRateLimitOperator, cfg.AuditRateLimitNode)
		}
		if cfg.AuditEgressSandboxRate != 25 || cfg.AuditEgressSandboxBurst != 250 {
			t.Fatalf("egress budget defaults = %v/%d, want 25/250", cfg.AuditEgressSandboxRate, cfg.AuditEgressSandboxBurst)
		}
		if !cfg.AuditIndexEnabled {
			t.Fatal("AuditIndexEnabled default = false, want true")
		}
		if cfg.SecretAuditBootVerify != "full" {
			t.Fatalf("SecretAuditBootVerify default = %q, want full", cfg.SecretAuditBootVerify)
		}
	})

	t.Run("audit_boot_verify_modes", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		t.Setenv("SB_SECRET_PROVIDER", "")
		t.Setenv("SB_SECRET_AUDIT_BOOT_VERIFY", " Checkpoint ")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.SecretAuditBootVerify != "checkpoint" {
			t.Fatalf("SecretAuditBootVerify = %q, want checkpoint", cfg.SecretAuditBootVerify)
		}
		t.Setenv("SB_SECRET_AUDIT_BOOT_VERIFY", "sometimes")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_SECRET_AUDIT_BOOT_VERIFY") {
			t.Fatalf("invalid mode err = %v", err)
		}
	})

	t.Run("audit_index_can_be_disabled", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		t.Setenv("SB_SECRET_PROVIDER", "")
		t.Setenv("SB_AUDIT_INDEX_ENABLED", "false")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.AuditIndexEnabled {
			t.Fatal("SB_AUDIT_INDEX_ENABLED=false ignored")
		}
	})

	t.Run("secret_provider_limits_and_custody_defaults", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		t.Setenv("SB_SECRET_PROVIDER", "")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.SecretProviderRecheckInterval != 5*time.Minute || cfg.SecretProviderRevokeAfter != 3 {
			t.Fatalf("re-check %v × %d, want 5m × 3", cfg.SecretProviderRecheckInterval, cfg.SecretProviderRevokeAfter)
		}
		if cfg.SecretProviderMaxInFlight != 8 || cfg.CredentialKeyCustody != "file" {
			t.Fatalf("max in-flight %d custody %q, want 8 file", cfg.SecretProviderMaxInFlight, cfg.CredentialKeyCustody)
		}
		if cfg.CredentialKeyWrappedPath != "/var/lib/sandboxd/credential_encryption.key.wrapped" {
			t.Fatalf("CredentialKeyWrappedPath = %q", cfg.CredentialKeyWrappedPath)
		}
	})

	// With custody=wrapped the cluster check accepts the wrapped file, and a
	// plaintext key does not stand in for it (plans/customer-key-custody.md
	// §3). `sandboxd key` loads before the file exists: it is what makes it.
	t.Run("wrapped_custody_cluster_key_check", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		wrapped := filepath.Join(dir, "cred.key.wrapped")
		t.Setenv("SB_CREDENTIAL_KEY_CUSTODY", "wrapped")
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH", wrapped)
		t.Setenv("SB_SECRET_PROVIDER", "awskms")
		t.Setenv("SB_SECRET_AWS_KMS_KEY_ID", "alias/aerolvm")
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "needs the wrapped server key at "+wrapped) {
			t.Fatalf("plaintext key with no wrapped file = %v", err)
		}
		if cfg, err := LoadForKeyTool(); err != nil || cfg.CredentialKeyCustody != "wrapped" {
			t.Fatalf("key tool before the wrapped file exists = %v", err)
		}
		if err := os.WriteFile(wrapped, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if cfg, err := Load(); err != nil || cfg.CredentialKeyCustody != "wrapped" || cfg.CredentialKeyWrappedPath != wrapped {
			t.Fatalf("wrapped file present = %v", err)
		}
		// The point of wrapped custody: a cluster node with the wrapped file
		// and no plaintext key anywhere, which custody=file refuses.
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "")
		if _, err := os.Stat(filepath.Join(dir, "cred.key")); !os.IsNotExist(err) {
			t.Fatalf("a plaintext key file exists: %v", err)
		}
		if cfg, err := Load(); err != nil || cfg.CredentialEncryptionKey != "" {
			t.Fatalf("wrapped custody with no plaintext key = %v", err)
		}
		t.Setenv("SB_CREDENTIAL_KEY_CUSTODY", "file")
		if _, err := Load(); err == nil {
			t.Fatal("custody=file in cluster mode loaded with no server key")
		}
		t.Setenv("SB_CREDENTIAL_KEY_CUSTODY", "wrapped")
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH", filepath.Join(wrapped, "nested"))
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "stat ") {
			t.Fatalf("unreadable wrapped path = %v", err)
		}
	})

	t.Run("secret_provider_pkcs11", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		pin := filepath.Join(dir, "pin")
		if err := os.WriteFile(pin, []byte("1234"), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SB_SECRET_PROVIDER", "pkcs11")
		t.Setenv("SB_SECRET_PKCS11_MODULE", "/usr/lib/vendor/libcloudhsm_pkcs11.so")
		t.Setenv("SB_SECRET_PKCS11_TOKEN_LABEL", "cavium")
		t.Setenv("SB_SECRET_PKCS11_PIN_FILE", pin)
		t.Setenv("SB_SECRET_PKCS11_KEY_LABEL", "aerolvm-kek-b")
		t.Setenv("SB_SECRET_PKCS11_DECRYPT_KEY_LABELS", "aerolvm-kek-a, ,aerolvm-kek-0")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "allow only its owner") {
			t.Fatalf("PIN file readable by others = %v", err)
		}
		if err := os.Chmod(pin, 0o400); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load()
		if err != nil {
			t.Fatalf("pkcs11 = %v", err)
		}
		if !cfg.PKCS11Configured() || cfg.SecretPKCS11GCMIV != "auto" || cfg.SecretPKCS11RunDir != "/run/sandboxd/pkcs11" ||
			strings.Join(cfg.SecretPKCS11DecryptLabels, ",") != "aerolvm-kek-a,aerolvm-kek-0" {
			t.Fatalf("pkcs11 settings = %q %q %v", cfg.SecretPKCS11GCMIV, cfg.SecretPKCS11RunDir, cfg.SecretPKCS11DecryptLabels)
		}
	})

	// #1994: the keys a node opens with while a cell moves to another AWS
	// KMS key, by key id or key ARN.
	t.Run("secret_provider_awskms_decrypt_keys", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		t.Setenv("SB_SECRET_PROVIDER", "awskms")
		t.Setenv("SB_SECRET_AWS_KMS_KEY_ID", "alias/aerolvm")
		t.Setenv("SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS", "key-a, ,arn:aws:kms:test-region:test-account:key/key-b")
		cfg, err := Load()
		if err != nil || strings.Join(cfg.SecretAWSkmsDecryptKeyIDs, ",") != "key-a,arn:aws:kms:test-region:test-account:key/key-b" {
			t.Fatalf("decrypt keys = %q %v", cfg.SecretAWSkmsDecryptKeyIDs, err)
		}
	})

	t.Run("secret_provider_awskms_requires_key", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		t.Setenv("SB_SECRET_PROVIDER", "awskms")
		t.Setenv("SB_SECRET_AWS_KMS_KEY_ID", "")
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "SB_SECRET_AWS_KMS_KEY_ID") {
			t.Fatalf("expected AWS KMS key error, got %v", err)
		}
	})

	t.Run("secret_provider_vault", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		t.Setenv("SB_SECRET_PROVIDER", "vault")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_SECRET_VAULT_ADDR is required") {
			t.Fatalf("vault without settings = %v", err)
		}
		t.Setenv("SB_SECRET_VAULT_ADDR", "http://127.0.0.1:8100")
		t.Setenv("SB_SECRET_VAULT_KEY_NAME", "aerolvm-kek")
		t.Setenv("SB_SECRET_VAULT_NAMESPACE", "team-a")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("vault through a local Agent proxy = %v", err)
		}
		v := cfg.SecretVaultOptions()
		if v.Addr != "http://127.0.0.1:8100" || v.Mount != "transit" || v.KeyName != "aerolvm-kek" || v.Namespace != "team-a" || v.TokenFile != "" || v.CACert != "" {
			t.Fatalf("SecretVaultOptions = %+v", v)
		}
		// A mount other than transit, and a private CA for Vault's TLS: the
		// file must hold a PEM certificate.
		t.Setenv("SB_SECRET_VAULT_TRANSIT_MOUNT", "aerolvm-transit")
		ca := filepath.Join(dir, "vault-ca.pem")
		t.Setenv("SB_SECRET_VAULT_CACERT", " "+ca+" ")
		if err := os.WriteFile(ca, []byte("not a certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "holds no PEM certificate") {
			t.Fatalf("a CA file with no certificate = %v", err)
		}
		srv := httptest.NewTLSServer(http.NotFoundHandler())
		srv.Close()
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
		if cfg, err = Load(); err != nil {
			t.Fatal(err)
		}
		if v := cfg.SecretVaultOptions(); v.Mount != "aerolvm-transit" || v.CACert != ca {
			t.Fatalf("SecretVaultOptions with a mount and a CA = %+v", v)
		}
	})

	t.Run("accepts_explicit_data_plane_host", func(t *testing.T) {
		dir := t.TempDir()
		setClusterDefaults(t, filepath.Join(dir, "cred.key"))
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		t.Setenv("SB_API_ADVERTISE_URL", "http://shared-api.internal:21212")
		t.Setenv("SB_DATA_PLANE_ADVERTISE_HOST", "10.0.0.7")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.DataPlaneAdvertiseHost != "10.0.0.7" {
			t.Fatalf("DataPlaneAdvertiseHost = %q", cfg.DataPlaneAdvertiseHost)
		}
	})
}

func TestNodeRoleCases(t *testing.T) {
	// Helper: a known-good cluster-mode env so role-specific cases don't
	// trip the credential/gossip/peer invariants. Each subtest tweaks only
	// what it's testing.
	setClusterDefaults := func(t *testing.T) {
		t.Helper()
		t.Setenv("SB_PAT_TOKEN", "token")
		t.Setenv("SB_ENABLE_CLUSTER", "true")
		t.Setenv("SB_CLUSTER_BOOTSTRAP", "true")
		t.Setenv("SB_GOSSIP_SECRET_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
		t.Setenv("SB_API_ADVERTISE_URL", "http://10.0.0.5:21212")
		t.Setenv("SB_CLUSTER_TLS_DIR", t.TempDir())
		t.Setenv("SB_NODE_ROLE", "")
	}

	t.Run("default_is_mixed_in_single_node_mode", func(t *testing.T) {
		t.Setenv("SB_PAT_TOKEN", "token")
		t.Setenv("SB_ENABLE_CLUSTER", "")
		t.Setenv("SB_NODE_ROLE", "")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.NodeRole != NodeRoleMixed {
			t.Fatalf("NodeRole = %q, want %q", cfg.NodeRole, NodeRoleMixed)
		}
	})

	t.Run("accepts_each_known_role", func(t *testing.T) {
		for _, role := range []string{NodeRoleServer, NodeRoleWorker, NodeRoleIngress, NodeRoleMixed} {
			t.Run(role, func(t *testing.T) {
				setClusterDefaults(t)
				t.Setenv("SB_NODE_ROLE", role)
				// Worker/ingress can't bootstrap; flip to a peer join for those.
				if role == NodeRoleWorker || role == NodeRoleIngress {
					t.Setenv("SB_CLUSTER_BOOTSTRAP", "false")
					t.Setenv("SB_BOOTSTRAP_PEERS", "10.0.0.1:7000")
				}
				cfg, err := Load()
				if err != nil {
					t.Fatalf("role=%q Load() error = %v", role, err)
				}
				if cfg.NodeRole != role {
					t.Fatalf("role=%q parsed as %q", role, cfg.NodeRole)
				}
			})
		}
	})

	t.Run("rejects_unknown_role", func(t *testing.T) {
		setClusterDefaults(t)
		t.Setenv("SB_NODE_ROLE", "controller")
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "SB_NODE_ROLE") {
			t.Fatalf("expected SB_NODE_ROLE error, got %v", err)
		}
	})

	t.Run("lowercases_input", func(t *testing.T) {
		setClusterDefaults(t)
		t.Setenv("SB_NODE_ROLE", "Worker")
		t.Setenv("SB_CLUSTER_BOOTSTRAP", "false")
		t.Setenv("SB_BOOTSTRAP_PEERS", "10.0.0.1:7000")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.NodeRole != NodeRoleWorker {
			t.Fatalf("expected lowercase normalization, got %q", cfg.NodeRole)
		}
	})

	t.Run("non_default_role_requires_cluster_mode", func(t *testing.T) {
		t.Setenv("SB_PAT_TOKEN", "token")
		t.Setenv("SB_ENABLE_CLUSTER", "")
		t.Setenv("SB_NODE_ROLE", "worker")
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "SB_ENABLE_CLUSTER") {
			t.Fatalf("expected SB_ENABLE_CLUSTER requirement error, got %v", err)
		}
	})

	t.Run("worker_cannot_bootstrap", func(t *testing.T) {
		setClusterDefaults(t)
		t.Setenv("SB_NODE_ROLE", "worker")
		t.Setenv("SB_CLUSTER_BOOTSTRAP", "true")
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_BOOTSTRAP") {
			t.Fatalf("expected bootstrap-incompatible error, got %v", err)
		}
	})

	t.Run("ingress_cannot_bootstrap", func(t *testing.T) {
		setClusterDefaults(t)
		t.Setenv("SB_NODE_ROLE", "ingress")
		t.Setenv("SB_CLUSTER_BOOTSTRAP", "true")
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_BOOTSTRAP") {
			t.Fatalf("expected bootstrap-incompatible error, got %v", err)
		}
	})

	t.Run("ingress_advertise_host_default_falls_back_to_public_host", func(t *testing.T) {
		c := Config{PublicHost: "203.0.113.10"}
		if got := c.EffectivePublicHost(); got != "203.0.113.10" {
			t.Fatalf("EffectivePublicHost fallback = %q, want PublicHost", got)
		}
	})

	t.Run("ingress_advertise_host_overrides_public_host", func(t *testing.T) {
		c := Config{PublicHost: "10.0.0.5", IngressAdvertiseHost: "ingress.example.com"}
		if got := c.EffectivePublicHost(); got != "ingress.example.com" {
			t.Fatalf("EffectivePublicHost override = %q, want ingress.example.com", got)
		}
	})

	t.Run("ingress_advertise_host_is_normalized_from_env", func(t *testing.T) {
		setClusterDefaults(t)
		t.Setenv("SB_INGRESS_ADVERTISE_HOST", "https://ingress.example.com:443")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.IngressAdvertiseHost != "ingress.example.com" {
			t.Fatalf("IngressAdvertiseHost = %q, want host-only normalization", cfg.IngressAdvertiseHost)
		}
	})

	// SB_L4_PUBLIC_HOST is a host name, whatever form the operator wrote it
	// in: tcp://tcp.example.com:22000 would otherwise land in every raw-TCP
	// URL as tcp://tcp://tcp.example.com:22000:22017.
	t.Run("l4_public_host_is_normalized_from_env", func(t *testing.T) {
		for raw, want := range map[string]string{
			"":                             "",
			"tcp.example.com":              "tcp.example.com",
			" tcp.example.com ":            "tcp.example.com",
			"tcp.example.com:22000":        "tcp.example.com",
			"tcp://tcp.example.com:22000/": "tcp.example.com",
		} {
			setClusterDefaults(t)
			t.Setenv("SB_L4_PUBLIC_HOST", raw)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() with SB_L4_PUBLIC_HOST=%q: %v", raw, err)
			}
			if cfg.L4PublicHost != want {
				t.Errorf("SB_L4_PUBLIC_HOST=%q loads as %q, want %q", raw, cfg.L4PublicHost, want)
			}
		}
	})

	t.Run("cluster_shard_aware_ingress_opt_in_loads", func(t *testing.T) {
		setClusterDefaults(t)
		t.Setenv("SB_CLUSTER_SHARD_AWARE_INGRESS", "true")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if !cfg.ClusterShardAwareIngress {
			t.Fatal("ClusterShardAwareIngress = false, want true")
		}
	})

	// SB_CLUSTER_OWNER_CACHE is on unless turned off: every supported owner
	// answers a stale cache-routed forward with 421 "not here".
	t.Run("cluster_owner_cache_defaults_on_and_opts_out", func(t *testing.T) {
		setClusterDefaults(t)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if !cfg.ClusterOwnerCache {
			t.Fatal("ClusterOwnerCache = false by default")
		}
		t.Setenv("SB_CLUSTER_OWNER_CACHE", "false")
		if cfg, err = Load(); err != nil || cfg.ClusterOwnerCache {
			t.Fatalf("SB_CLUSTER_OWNER_CACHE=false: ClusterOwnerCache=%v err=%v", cfg.ClusterOwnerCache, err)
		}
	})

	// SB_CLUSTER_ROUTE_RECHECK (F7) is on unless turned off.
	t.Run("cluster_route_recheck_defaults_on_and_opts_out", func(t *testing.T) {
		setClusterDefaults(t)
		cfg, err := Load()
		if err != nil || cfg.ClusterRouteRecheckOff {
			t.Fatalf("default: ClusterRouteRecheckOff=%v err=%v, want false", cfg.ClusterRouteRecheckOff, err)
		}
		t.Setenv("SB_CLUSTER_ROUTE_RECHECK", "false")
		if cfg, err = Load(); err != nil || !cfg.ClusterRouteRecheckOff {
			t.Fatalf("SB_CLUSTER_ROUTE_RECHECK=false: ClusterRouteRecheckOff=%v err=%v", cfg.ClusterRouteRecheckOff, err)
		}
	})

	t.Run("helpers_match_role", func(t *testing.T) {
		cases := []struct {
			role                            string
			wantServer, wantWorker, wantIng bool
		}{
			// Legacy single-role truth table — bit-for-bit unchanged.
			{NodeRoleMixed, true, true, true},
			{NodeRoleServer, true, false, false},
			{NodeRoleWorker, false, true, false},
			{NodeRoleIngress, false, false, true},
			// Hybrid combinations — caller may have already canonicalised via
			// Load() or may be constructing the Config{} by hand in tests.
			// Both forms must work, so include unsorted inputs too.
			{"worker,ingress", false, true, true},
			{"ingress,worker", false, true, true},
			{"server,worker", true, true, false},
			{"server,ingress", true, false, true},
			{"server,worker,ingress", true, true, true},
			// An empty NodeRole on a hand-built Config{} should degrade to
			// mixed (every gate on) rather than silently turning all the
			// startup work off.
			{"", true, true, true},
		}
		for _, tc := range cases {
			c := Config{NodeRole: tc.role}
			if c.IsServer() != tc.wantServer || c.IsWorker() != tc.wantWorker || c.IsIngress() != tc.wantIng {
				t.Fatalf("role=%q: IsServer=%v IsWorker=%v IsIngress=%v (want %v %v %v)",
					tc.role, c.IsServer(), c.IsWorker(), c.IsIngress(),
					tc.wantServer, tc.wantWorker, tc.wantIng)
			}
		}
	})

	t.Run("owns_sandboxes", func(t *testing.T) {
		cases := []struct {
			cluster bool
			role    string
			want    bool
		}{
			{false, NodeRoleServer, true}, // single node: the role is not read
			{true, NodeRoleMixed, true},
			{true, NodeRoleWorker, true},
			{true, "worker,ingress", true},
			{true, NodeRoleServer, false},
			{true, NodeRoleIngress, false},
			{true, "server,ingress", false},
		}
		for _, tc := range cases {
			c := Config{EnableCluster: tc.cluster, NodeRole: tc.role}
			if got := c.OwnsSandboxes(); got != tc.want {
				t.Errorf("cluster=%v role=%q: OwnsSandboxes=%v, want %v", tc.cluster, tc.role, got, tc.want)
			}
		}
	})

	t.Run("accepts_hybrid_worker_ingress", func(t *testing.T) {
		setClusterDefaults(t)
		t.Setenv("SB_NODE_ROLE", "worker,ingress")
		t.Setenv("SB_CLUSTER_BOOTSTRAP", "false")
		t.Setenv("SB_BOOTSTRAP_PEERS", "10.0.0.1:7000")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		// Canonical form is sorted, so "worker,ingress" becomes "ingress,worker".
		if cfg.NodeRole != "ingress,worker" {
			t.Fatalf("NodeRole = %q, want %q", cfg.NodeRole, "ingress,worker")
		}
		if cfg.IsServer() || !cfg.IsWorker() || !cfg.IsIngress() {
			t.Fatalf("IsServer=%v IsWorker=%v IsIngress=%v (want false/true/true)",
				cfg.IsServer(), cfg.IsWorker(), cfg.IsIngress())
		}
	})

	t.Run("accepts_hybrid_server_worker", func(t *testing.T) {
		setClusterDefaults(t)
		t.Setenv("SB_NODE_ROLE", "server,worker")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.NodeRole != "server,worker" {
			t.Fatalf("NodeRole = %q, want %q", cfg.NodeRole, "server,worker")
		}
		if !cfg.IsServer() || !cfg.IsWorker() || cfg.IsIngress() {
			t.Fatalf("IsServer=%v IsWorker=%v IsIngress=%v (want true/true/false)",
				cfg.IsServer(), cfg.IsWorker(), cfg.IsIngress())
		}
	})

	t.Run("accepts_hybrid_server_ingress", func(t *testing.T) {
		setClusterDefaults(t)
		t.Setenv("SB_NODE_ROLE", "server,ingress")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.NodeRole != "ingress,server" {
			t.Fatalf("NodeRole = %q, want %q", cfg.NodeRole, "ingress,server")
		}
		if !cfg.IsServer() || cfg.IsWorker() || !cfg.IsIngress() {
			t.Fatalf("IsServer=%v IsWorker=%v IsIngress=%v (want true/false/true)",
				cfg.IsServer(), cfg.IsWorker(), cfg.IsIngress())
		}
	})

	t.Run("hybrid_dedupes_and_normalises_case", func(t *testing.T) {
		setClusterDefaults(t)
		// Mixed case + duplicate + extra whitespace: all should collapse to
		// the canonical sorted form.
		t.Setenv("SB_NODE_ROLE", "Worker,WORKER,ingress")
		t.Setenv("SB_CLUSTER_BOOTSTRAP", "false")
		t.Setenv("SB_BOOTSTRAP_PEERS", "10.0.0.1:7000")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.NodeRole != "ingress,worker" {
			t.Fatalf("NodeRole = %q, want %q", cfg.NodeRole, "ingress,worker")
		}
	})

	t.Run("hybrid_trims_whitespace", func(t *testing.T) {
		setClusterDefaults(t)
		t.Setenv("SB_NODE_ROLE", "  worker , ingress  ")
		t.Setenv("SB_CLUSTER_BOOTSTRAP", "false")
		t.Setenv("SB_BOOTSTRAP_PEERS", "10.0.0.1:7000")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.NodeRole != "ingress,worker" {
			t.Fatalf("NodeRole = %q, want %q", cfg.NodeRole, "ingress,worker")
		}
	})

	t.Run("rejects_mixed_combined_with_other", func(t *testing.T) {
		setClusterDefaults(t)
		t.Setenv("SB_NODE_ROLE", "mixed,worker")
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), NodeRoleMixed) {
			t.Fatalf("expected error mentioning %q, got %v", NodeRoleMixed, err)
		}
	})

	t.Run("rejects_hybrid_with_unknown_token", func(t *testing.T) {
		setClusterDefaults(t)
		t.Setenv("SB_NODE_ROLE", "worker,controller")
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "controller") {
			t.Fatalf("expected error naming bad token %q, got %v", "controller", err)
		}
	})

	t.Run("rejects_empty_token", func(t *testing.T) {
		setClusterDefaults(t)
		t.Setenv("SB_NODE_ROLE", "worker,,ingress")
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "empty token") {
			t.Fatalf("expected empty-token error, got %v", err)
		}
	})

	t.Run("hybrid_without_server_cannot_bootstrap", func(t *testing.T) {
		setClusterDefaults(t)
		t.Setenv("SB_NODE_ROLE", "worker,ingress")
		t.Setenv("SB_CLUSTER_BOOTSTRAP", "true")
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "SB_CLUSTER_BOOTSTRAP") {
			t.Fatalf("expected bootstrap-incompatible error, got %v", err)
		}
	})

	t.Run("hybrid_with_server_can_bootstrap", func(t *testing.T) {
		setClusterDefaults(t)
		t.Setenv("SB_NODE_ROLE", "server,worker")
		t.Setenv("SB_CLUSTER_BOOTSTRAP", "true")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if !cfg.ClusterBootstrap {
			t.Fatalf("expected ClusterBootstrap=true")
		}
	})

	t.Run("hybrid_requires_cluster_mode", func(t *testing.T) {
		t.Setenv("SB_PAT_TOKEN", "token")
		t.Setenv("SB_ENABLE_CLUSTER", "")
		t.Setenv("SB_NODE_ROLE", "worker,ingress")
		_, err := Load()
		if err == nil || !strings.Contains(err.Error(), "SB_ENABLE_CLUSTER") {
			t.Fatalf("expected SB_ENABLE_CLUSTER requirement error, got %v", err)
		}
	})
}

func TestConfigMethodCases(t *testing.T) {
	// 5 cases
	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "listen_addr_uses_host_and_port",
			run: func(t *testing.T) {
				cfg := Config{APIHost: "127.0.0.1", APIPort: 9090}
				if got := cfg.ListenAddr(); got != "127.0.0.1:9090" {
					t.Fatalf("ListenAddr() = %q", got)
				}
			},
		},
		{
			name: "domain_mode_true_when_domain_present",
			run: func(t *testing.T) {
				if !(Config{Domain: "sandbox.example.com"}).DomainMode() {
					t.Fatalf("expected DomainMode() to be true")
				}
			},
		},
		{
			name: "domain_mode_false_when_domain_missing",
			run: func(t *testing.T) {
				if (Config{}).DomainMode() {
					t.Fatalf("expected DomainMode() to be false")
				}
			},
		},
		{
			name: "idle_timeout_zero_when_disabled",
			run: func(t *testing.T) {
				if got := (Config{IdleTimeoutMinutes: 0}).IdleTimeout(); got != 0 {
					t.Fatalf("IdleTimeout() = %s", got)
				}
			},
		},
		{
			name: "idle_timeout_uses_minutes",
			run: func(t *testing.T) {
				if got := (Config{IdleTimeoutMinutes: 3}).IdleTimeout(); got != 3*time.Minute {
					t.Fatalf("IdleTimeout() = %s", got)
				}
			},
		},
		// Fix 3: CreateSandboxTimeout getter.
		{
			name: "create_sandbox_timeout_zero_disables",
			run: func(t *testing.T) {
				if got := (Config{CreateSandboxTimeoutSeconds: 0}).CreateSandboxTimeout(); got != 0 {
					t.Fatalf("CreateSandboxTimeout() = %s, want 0 (disabled)", got)
				}
			},
		},
		{
			name: "create_sandbox_timeout_negative_disables",
			run: func(t *testing.T) {
				if got := (Config{CreateSandboxTimeoutSeconds: -1}).CreateSandboxTimeout(); got != 0 {
					t.Fatalf("CreateSandboxTimeout() = %s, want 0 (negative treated as disabled)", got)
				}
			},
		},
		{
			name: "create_sandbox_timeout_uses_seconds",
			run: func(t *testing.T) {
				want := 600 * time.Second
				if got := (Config{CreateSandboxTimeoutSeconds: 600}).CreateSandboxTimeout(); got != want {
					t.Fatalf("CreateSandboxTimeout() = %s, want %s", got, want)
				}
			},
		},
		{
			name: "create_sandbox_timeout_default_is_ten_minutes",
			run: func(t *testing.T) {
				t.Setenv("SB_PAT_TOKEN", "token")
				t.Setenv("SB_CREATE_TIMEOUT_SEC", "")
				cfg, err := Load()
				if err != nil {
					t.Fatalf("Load() error = %v", err)
				}
				if cfg.CreateSandboxTimeout() != 600*time.Second {
					t.Fatalf("default CreateSandboxTimeout = %s, want 600s", cfg.CreateSandboxTimeout())
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, tc.run)
	}
}

func TestEnvHelperCases(t *testing.T) {
	// 5 cases
	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "get_env_uses_fallback",
			run: func(t *testing.T) {
				t.Setenv("TEST_ENV_VALUE", "")
				if got := getEnv("TEST_ENV_VALUE", "fallback"); got != "fallback" {
					t.Fatalf("getEnv() = %q", got)
				}
			},
		},
		{
			name: "get_env_trims_value",
			run: func(t *testing.T) {
				t.Setenv("TEST_ENV_VALUE", " value ")
				if got := getEnv("TEST_ENV_VALUE", "fallback"); got != "value" {
					t.Fatalf("getEnv() = %q", got)
				}
			},
		},
		{
			name: "get_env_int_parses_valid_value",
			run: func(t *testing.T) {
				t.Setenv("TEST_ENV_INT", "42")
				if got := getEnvInt("TEST_ENV_INT", 7); got != 42 {
					t.Fatalf("getEnvInt() = %d", got)
				}
			},
		},
		{
			name: "get_env_int_falls_back_on_invalid",
			run: func(t *testing.T) {
				t.Setenv("TEST_ENV_INT", "oops")
				if got := getEnvInt("TEST_ENV_INT", 7); got != 7 {
					t.Fatalf("getEnvInt() = %d", got)
				}
			},
		},
		{
			name: "get_env_bool_parses_valid_value",
			run: func(t *testing.T) {
				t.Setenv("TEST_ENV_BOOL", "true")
				if got := getEnvBool("TEST_ENV_BOOL", false); !got {
					t.Fatalf("getEnvBool() = %v", got)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, tc.run)
	}
}

func TestDurationAndNormalizeCases(t *testing.T) {
	// 2 cases
	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "get_env_duration_parses_valid_value",
			run: func(t *testing.T) {
				t.Setenv("TEST_ENV_DURATION", "30s")
				if got := getEnvDuration("TEST_ENV_DURATION", time.Second); got != 30*time.Second {
					t.Fatalf("getEnvDuration() = %s", got)
				}
			},
		},
		{
			name: "normalize_host_strips_scheme_and_trailing_whitespace",
			run: func(t *testing.T) {
				if got := normalizeHost("https://sandbox.example.com "); got != "sandbox.example.com" {
					t.Fatalf("normalizeHost() = %q", got)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, tc.run)
	}
}

func TestParseMirrorUpstreams(t *testing.T) {
	cases := []struct {
		name, raw string
		want      []MirrorUpstreamMapping
	}{
		{"empty input returns empty slice", "", []MirrorUpstreamMapping{}},
		{"single pair", "ghcr.io=ghcr", []MirrorUpstreamMapping{{"ghcr.io", "ghcr"}}},
		{
			"default day-1 four upstreams",
			"ghcr.io=ghcr,gcr.io=gcr,quay.io=quay,registry.k8s.io=k8s",
			[]MirrorUpstreamMapping{
				{"ghcr.io", "ghcr"}, {"gcr.io", "gcr"}, {"quay.io", "quay"}, {"registry.k8s.io", "k8s"},
			},
		},
		{"whitespace tolerated", "  ghcr.io = ghcr , gcr.io = gcr  ", []MirrorUpstreamMapping{{"ghcr.io", "ghcr"}, {"gcr.io", "gcr"}}},
		{"malformed entries skipped silently", "ghcr.io=ghcr,bogus,quay.io=quay,=,no_value=,=no_host", []MirrorUpstreamMapping{{"ghcr.io", "ghcr"}, {"quay.io", "quay"}}},
		{"only commas and spaces returns empty", " , , , ", []MirrorUpstreamMapping{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := parseMirrorUpstreams(c.raw)
			if len(got) != len(c.want) {
				t.Fatalf("len = %d, want %d (%+v)", len(got), len(c.want), got)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Fatalf("entry %d = %+v, want %+v", i, got[i], c.want[i])
				}
			}
		})
	}
}

func TestEnterpriseModeRequiresStrongPAT(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", strings.Repeat("x", minEnterpriseCredentialBytes))
	t.Setenv("SB_ENTERPRISE_MODE", "true")
	t.Setenv("SB_ENABLE_CLUSTER", "false")
	t.Setenv("SB_SECRET_AUDIT_EXTERNAL_WITNESS", "true")
	t.Setenv("SB_SECRET_AUDIT_EXPORT_URL", "https://audit.example/export")
	t.Setenv("SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN", strings.Repeat("e", minEnterpriseCredentialBytes))
	if cfg, err := Load(); err != nil {
		t.Fatalf("secure enterprise Load: %v", err)
	} else if !cfg.EnterpriseMode || !cfg.SecretAuditExternalWitness {
		t.Fatalf("enterprise mode not retained: %+v", cfg)
	}

	// Enterprise may run isolate only fully jailed with an enforcing filter:
	// the jail is the cross-tenant boundary.
	t.Setenv("SB_ENABLE_ISOLATE", "true")
	t.Setenv("SB_ISOLATE_USE_JAIL", "false")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_ISOLATE_USE_JAIL must be true") {
		t.Fatalf("Load error = %v, want jail-required-in-enterprise", err)
	}
	t.Setenv("SB_ISOLATE_USE_JAIL", "true")
	t.Setenv("SB_ISOLATE_SECCOMP_MODE", "audit")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_ISOLATE_SECCOMP_MODE must be enforce") {
		t.Fatalf("Load error = %v, want enforce-required-in-enterprise", err)
	}
	t.Setenv("SB_ISOLATE_SECCOMP_MODE", "enforce")
	// An unbounded pids.max leaves one tenant group able to exhaust the host
	// PID space through clone/clone3, which the seccomp profile must allow.
	t.Setenv("SB_ISOLATE_JAIL_PIDS_MAX", "0")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_ISOLATE_JAIL_PIDS_MAX must be > 0") {
		t.Fatalf("Load error = %v, want bounded-pids-required-in-enterprise", err)
	}
	t.Setenv("SB_ISOLATE_JAIL_PIDS_MAX", "")
	if cfg, err := Load(); err != nil || !cfg.EnableIsolate || !cfg.IsolateUseJail {
		t.Fatalf("jailed isolate in enterprise: cfg=%+v err=%v", cfg, err)
	} else if cfg.IsolateJailPidsMax != 512 {
		t.Fatalf("IsolateJailPidsMax = %d, want the bounded 512 default", cfg.IsolateJailPidsMax)
	}
	// The kernel's own pids limit is the largest a jailed group may have.
	t.Setenv("SB_ISOLATE_JAIL_PIDS_MAX", "4194304")
	if cfg, err := Load(); err != nil || cfg.IsolateJailPidsMax != 1<<22 {
		t.Fatalf("pids limit at the kernel's: %d, %v", cfg.IsolateJailPidsMax, err)
	}
	t.Setenv("SB_ISOLATE_JAIL_PIDS_MAX", "")
	// Enterprise may run WASM only with workers that drop root.
	t.Setenv("SB_ENABLE_WASM", "true")
	t.Setenv("SB_WASM_WORKER_DROP_PRIVS", "false")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_WASM_WORKER_DROP_PRIVS must be true") {
		t.Fatalf("Load error = %v, want drop-required-in-enterprise", err)
	}
	t.Setenv("SB_WASM_WORKER_DROP_PRIVS", "")
	if cfg, err := Load(); err != nil || !cfg.WasmWorkerDropPrivs {
		t.Fatalf("dropped WASM workers in enterprise: cfg=%+v err=%v", cfg.WasmWorkerDropPrivs, err)
	}
	t.Setenv("SB_ENABLE_WASM", "")
	t.Setenv("SB_ENABLE_ISOLATE", "false")
	t.Setenv("SB_ISOLATE_SECCOMP_MODE", "")

	t.Setenv("SB_PAT_TOKEN", "weak-token")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "at least 32 bytes") {
		t.Fatalf("Load error = %v, want weak PAT rejection", err)
	}

	t.Setenv("SB_PAT_TOKEN", strings.Repeat("x", minEnterpriseCredentialBytes))
	t.Setenv("SB_SECRET_AUDIT_EXTERNAL_WITNESS", "false")
	t.Setenv("SB_SECRET_AUDIT_EXPORT_URL", "")
	if cfg, err := Load(); err != nil {
		t.Fatalf("enterprise config must allow a programmatically wired audit exporter: %v", err)
	} else if !cfg.SecretAuditExternalWitness {
		t.Fatal("enterprise mode must still force the external witness requirement")
	}

	t.Setenv("SB_SECRET_AUDIT_EXPORT_URL", "https://audit.example/export")
	t.Setenv("SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN", strings.Repeat("e", minEnterpriseCredentialBytes))
	if cfg, err := Load(); err != nil {
		t.Fatalf("enterprise with export URL only: %v", err)
	} else if cfg.SecretAuditExportURL == "" || !cfg.SecretAuditExternalWitness {
		t.Fatal("expected export URL and mandatory witness retained")
	}

	t.Setenv("SB_SECRET_AUDIT_EXPORT_URL", "http://audit.example/export")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "must use https") {
		t.Fatalf("Load error = %v, want insecure audit export rejection", err)
	}
	t.Setenv("SB_SECRET_AUDIT_EXPORT_URL", "https://audit.example/export")
	t.Setenv("SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "BEARER_TOKEN") {
		t.Fatalf("Load error = %v, want missing export token rejection", err)
	}
	t.Setenv("SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN", "weak-export-token")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "at least 32 bytes") {
		t.Fatalf("Load error = %v, want weak export token rejection", err)
	}

	t.Setenv("SB_SECRET_AUDIT_EXPORT_URL", "https://audit.example/export")
	t.Setenv("SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN", strings.Repeat("e", minEnterpriseCredentialBytes))
	t.Setenv("SB_SECRET_AUDIT_EXTERNAL_WITNESS", "true")
	t.Setenv("SB_AUDIT_INGEST_TOKEN", "weak-ingest-token")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_AUDIT_INGEST_TOKEN") {
		t.Fatalf("Load error = %v, want weak ingest token rejection", err)
	}
	t.Setenv("SB_AUDIT_INGEST_TOKEN", strings.Repeat("i", minEnterpriseCredentialBytes))
	// The previous ingest key of a rotation (#2059) is held to the same
	// strength: a weak one would sign records for 24 hours after each start.
	t.Setenv("SB_AUDIT_INGEST_TOKEN_PREVIOUS", "weak-previous-ingest-token")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_AUDIT_INGEST_TOKEN_PREVIOUS") {
		t.Fatalf("Load error = %v, want weak previous ingest token rejection", err)
	}
	t.Setenv("SB_AUDIT_INGEST_TOKEN_PREVIOUS", " "+strings.Repeat("p", minEnterpriseCredentialBytes)+" ")
	t.Setenv("SB_SECRET_AUDIT_WITNESS_INTERVAL", "15s")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load with witness interval: %v", err)
	}
	if cfg.AuditIngestTokenPrevious != strings.Repeat("p", minEnterpriseCredentialBytes) {
		t.Fatalf("AuditIngestTokenPrevious = %q, want the trimmed token", cfg.AuditIngestTokenPrevious)
	}
	if cfg.SecretAuditWitnessInterval != 15*time.Second {
		t.Fatalf("SecretAuditWitnessInterval = %v, want 15s", cfg.SecretAuditWitnessInterval)
	}
}

func TestEnterpriseClusterRejectsCAKeyInDaemonTLSDirectory(t *testing.T) {
	tlsDir := t.TempDir()
	caKeyPath := filepath.Join(tlsDir, "ca.key")
	if err := os.WriteFile(caKeyPath, []byte("signing-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SB_PAT_TOKEN", strings.Repeat("x", minEnterpriseCredentialBytes))
	t.Setenv("SB_ENTERPRISE_MODE", "true")
	t.Setenv("SB_SECRET_AUDIT_EXTERNAL_WITNESS", "true")
	t.Setenv("SB_SECRET_AUDIT_EXPORT_URL", "https://audit.example/export")
	t.Setenv("SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN", strings.Repeat("e", minEnterpriseCredentialBytes))
	t.Setenv("SB_ENABLE_CLUSTER", "true")
	t.Setenv("SB_CLUSTER_BOOTSTRAP", "true")
	t.Setenv("SB_GOSSIP_SECRET_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	t.Setenv("SB_CLUSTER_TLS_DIR", tlsDir)
	t.Setenv("SB_SECRET_RECIPIENT_BACKUP_COUNT", "2")

	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "CA signing key") {
		t.Fatalf("Load error = %v, want runtime CA key rejection", err)
	}
	if err := os.Remove(caKeyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(); err != nil {
		t.Fatalf("Load after moving CA key offline: %v", err)
	}
}

func TestNodeIDRejectsProtocolDelimiters(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "token")
	for _, nodeID := range []string{"node|forged", "node:forged", "node,forged", "-node", strings.Repeat("n", 129)} {
		t.Run(nodeID, func(t *testing.T) {
			t.Setenv("SB_NODE_ID", nodeID)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_NODE_ID") {
				t.Fatalf("Load error = %v, want invalid node id rejection", err)
			}
		})
	}
}

// Facade config (which image/template a tenant lands on) is read once here, not
// per request in each facade (D11).
func TestLoadFacadeConfig(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "token")
	t.Setenv("SB_DAYTONA_DEFAULT_IMAGE", "daytona-default:1")
	t.Setenv("SB_E2B_TEMPLATE_MAP_JSON", `{"base":"ubuntu:22.04"}`)
	t.Setenv("SB_E2B_CLIENT_ID", "client-xyz")
	t.Setenv("SB_RUNLOOP_BLUEPRINT_MAP_JSON", `{"default":"debian:12"}`)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.DaytonaDefaultImage != "daytona-default:1" {
		t.Fatalf("DaytonaDefaultImage = %q", cfg.DaytonaDefaultImage)
	}
	if cfg.E2BTemplateMapJSON != `{"base":"ubuntu:22.04"}` {
		t.Fatalf("E2BTemplateMapJSON = %q", cfg.E2BTemplateMapJSON)
	}
	if cfg.E2BClientID != "client-xyz" {
		t.Fatalf("E2BClientID = %q", cfg.E2BClientID)
	}
	if cfg.RunloopBlueprintMapJSON != `{"default":"debian:12"}` {
		t.Fatalf("RunloopBlueprintMapJSON = %q", cfg.RunloopBlueprintMapJSON)
	}

	// Unset → empty (each facade applies its own default).
	t.Setenv("SB_DAYTONA_DEFAULT_IMAGE", "")
	t.Setenv("SB_E2B_TEMPLATE_MAP_JSON", "")
	t.Setenv("SB_E2B_CLIENT_ID", "")
	t.Setenv("SB_RUNLOOP_BLUEPRINT_MAP_JSON", "")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.DaytonaDefaultImage != "" || cfg.E2BTemplateMapJSON != "" || cfg.E2BClientID != "" || cfg.RunloopBlueprintMapJSON != "" {
		t.Fatalf("expected empty facade config when unset, got %+v", cfg)
	}
}

// TestRunsSSHGateway is the one rule the daemon (start) and /health (probe)
// share: the gateway runs on workers and the ingress when it is enabled, and
// never on a server-only node, which owns no sandboxes and is not the public
// SSH endpoint.
func TestRunsSSHGateway(t *testing.T) {
	cases := []struct {
		name    string
		enabled bool
		role    string
		want    bool
	}{
		{"worker", true, NodeRoleWorker, true},
		{"ingress", true, NodeRoleIngress, true},
		{"mixed", true, NodeRoleMixed, true},
		{"empty role is mixed", true, "", true},
		{"worker+ingress hybrid", true, "ingress,worker", true},
		{"server+ingress hybrid", true, "ingress,server", true},
		{"server+worker hybrid", true, "server,worker", true},
		{"server-only", true, NodeRoleServer, false},
		{"gateway off on a worker", false, NodeRoleWorker, false},
		{"gateway off on the ingress", false, NodeRoleIngress, false},
		{"gateway off on a server", false, NodeRoleServer, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Config{EnableSSHGateway: tc.enabled, NodeRole: tc.role}
			if got := c.RunsSSHGateway(); got != tc.want {
				t.Fatalf("RunsSSHGateway(enabled=%v, role=%q) = %v, want %v", tc.enabled, tc.role, got, tc.want)
			}
		})
	}
}

// Multipart uploads spill next to the database (plans/security-gaps-m1-m4.md
// Q4), never into the shared temp folder; with no database there is no
// spool.
func TestUploadSpoolDir(t *testing.T) {
	for _, tc := range []struct{ dbPath, want string }{
		{"/var/lib/sandboxd/state.db", "/var/lib/sandboxd/upload-spool"},
		{"state.db", "upload-spool"},
		{"", ""},
		{"   ", ""},
	} {
		if got := (Config{DBPath: tc.dbPath}).UploadSpoolDir(); got != tc.want {
			t.Fatalf("UploadSpoolDir(%q) = %q, want %q", tc.dbPath, got, tc.want)
		}
	}
}

// The server-key ring path (plans/customer-key-custody.md §13) and the
// cluster key check, which accepts a ring once key 0 has left the key file.
func TestKeyRingPathAndClusterCheck(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{CredentialEncryptionKeyPath: filepath.Join(dir, "k")}
	if cfg.KeyRingPath() != filepath.Join(dir, "k.ring") {
		t.Fatalf("default = %q", cfg.KeyRingPath())
	}
	if err := checkClusterCredentialKey(cfg); err == nil {
		t.Fatal("no key and no ring passed")
	}
	if err := os.WriteFile(cfg.KeyRingPath(), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkClusterCredentialKey(cfg); err != nil {
		t.Fatalf("ring = %v", err)
	}
	cfg.CredentialKeyRingPath = "/elsewhere.ring"
	if cfg.KeyRingPath() != "/elsewhere.ring" {
		t.Fatal("override")
	}
	t.Setenv("SB_CREDENTIAL_KEY_RING_PATH", " /x/ring ")
	t.Setenv("SB_PAT_TOKEN", "pat")
	if got, err := Load(); err != nil || got.KeyRingPath() != "/x/ring" {
		t.Fatalf("env = %v %v", got.KeyRingPath(), err)
	}
}

// The last export a stopping node makes is on by default, 3s, sized so a
// worst-case stop stays inside a Kubernetes worker pod's 30s grace; SB_AUDIT_EXPORT_SHUTDOWN_DRAIN changes
// it, and 0 turns it off.
func TestAuditExportShutdownDrainSetting(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "pat-token")
	t.Setenv("SB_ENTERPRISE_MODE", "false")
	for _, tc := range []struct {
		env  string
		want time.Duration
	}{
		{"", 3 * time.Second},
		{"12s", 12 * time.Second},
		{"0", 0},
		{"not-a-duration", 3 * time.Second},
	} {
		t.Setenv("SB_AUDIT_EXPORT_SHUTDOWN_DRAIN", tc.env)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.AuditExportShutdownDrain != tc.want {
			t.Fatalf("SB_AUDIT_EXPORT_SHUTDOWN_DRAIN=%q: %s, want %s", tc.env, cfg.AuditExportShutdownDrain, tc.want)
		}
	}
}

// SB_CLUSTER_RAFT_REQUIRE_ROLE turns the Raft role check strict; it stays
// off in enterprise mode, which does not refuse scripted clusters.
func TestClusterRaftRequireRole(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "token")
	for _, tc := range []struct {
		env  string
		want bool
	}{{"", false}, {"false", false}, {"true", true}} {
		t.Setenv("SB_CLUSTER_RAFT_REQUIRE_ROLE", tc.env)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.ClusterRaftRequireRole != tc.want {
			t.Fatalf("SB_CLUSTER_RAFT_REQUIRE_ROLE=%q: %v, want %v", tc.env, cfg.ClusterRaftRequireRole, tc.want)
		}
	}
}
