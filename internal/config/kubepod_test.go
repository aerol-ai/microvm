package config

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// podModeEnv is a minimal valid pod-mode worker outside cluster mode.
func podModeEnv(t *testing.T) {
	t.Helper()
	t.Setenv("SB_PAT_TOKEN", "operator-pat")
	t.Setenv("SB_CONTAINER_ENGINE", "kubepod")
	t.Setenv("SB_NODE_ID", "worker-0")
	t.Setenv("SB_KUBEPOD_NAMESPACE", "aerolvm-sandboxes")
	t.Setenv("SB_KUBEPOD_RUNTIME_CLASSES", "gvisor=gvisor, kata = kata-qemu")
	t.Setenv("SB_KUBEPOD_DEFAULT_RUNTIME", "gvisor")
	t.Setenv("SB_KUBEPOD_TOOLBOX_IMAGE", "ghcr.io/aerol-ai/aerolvm:v1")
	t.Setenv("SB_KUBEPOD_WORKER_CA_CONFIGMAP", "aerolvm-worker-ca")
	t.Setenv("SB_KUBEPOD_CLIENT_CERT", "/certs/tls.crt")
	t.Setenv("SB_KUBEPOD_CLIENT_KEY", "/certs/tls.key")
	t.Setenv("SB_DB_PATH", "/var/lib/sandboxd/state.db")
}

func TestLoadKubepod(t *testing.T) {
	t.Run("the default install reads none of it and changes nothing", func(t *testing.T) {
		t.Setenv("SB_PAT_TOKEN", "operator-pat")
		before, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"SB_KUBEPOD_NAMESPACE", "SB_KUBEPOD_RUNTIME_CLASSES", "SB_KUBEPOD_CLIENT_CERT"} {
			t.Setenv(k, "ignored")
		}
		after, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if after.PodMode() || !reflect.DeepEqual(after.Kubepod, KubepodConfig{}) || !reflect.DeepEqual(before, after) {
			t.Fatalf("pod-mode settings changed the default install: pod mode %v, kubepod %+v", after.PodMode(), after.Kubepod)
		}
	})

	t.Run("pod mode: settings read, host settings off, Docker off", func(t *testing.T) {
		podModeEnv(t)
		t.Setenv("SB_KUBEPOD_START_TIMEOUT", "90s")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		want := KubepodConfig{
			Namespace: "aerolvm-sandboxes", RuntimeClasses: map[string]string{"gvisor": "gvisor", "kata": "kata-qemu"},
			DefaultRuntime: "gvisor", ToolboxImage: "ghcr.io/aerol-ai/aerolvm:v1", ToolboxImageConfigured: "ghcr.io/aerol-ai/aerolvm:v1",
			WorkerCAConfigMap: "aerolvm-worker-ca", ClientCertFile: "/certs/tls.crt", ClientKeyFile: "/certs/tls.key",
			SpecDir: "/var/lib/sandboxd/kubepod-specs", StartTimeout: 90 * time.Second,
			EgressProxyPort: DefaultEgressProxyPort,
		}
		if !cfg.PodMode() || !reflect.DeepEqual(cfg.Kubepod, want) {
			t.Fatalf("Kubepod = %+v, want %+v", cfg.Kubepod, want)
		}
		if !cfg.DockerDisabled || cfg.EnableNetworkRules || cfg.IngressProxyRouting || cfg.EnableFirecracker ||
			cfg.DockerPoolEnabled || cfg.DockerNetnsPoolEnabled || cfg.EnableSSHGateway || cfg.RunsSSHGateway() {
			t.Fatalf("a host setting is still on in pod mode: %+v", cfg)
		}
	})

	t.Run("cluster mode: the cluster's node certificate by default", func(t *testing.T) {
		podModeEnv(t)
		t.Setenv("SB_KUBEPOD_CLIENT_CERT", "")
		t.Setenv("SB_KUBEPOD_CLIENT_KEY", "")
		dir := t.TempDir()
		cfg := Config{ContainerEngine: "kubepod", NodeID: "worker-0", EnableCluster: true, ClusterTLSDir: dir, DBPath: "/data/state.db"}
		if err := cfg.loadKubepod(); err != nil {
			t.Fatal(err)
		}
		if cfg.Kubepod.ClientCertFile != filepath.Join(dir, "node.crt") || cfg.Kubepod.ClientKeyFile != filepath.Join(dir, "node.key") {
			t.Fatalf("cert = %s, %s", cfg.Kubepod.ClientCertFile, cfg.Kubepod.ClientKeyFile)
		}
	})

	bad := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"a host setting asked for", map[string]string{"SB_ENABLE_NETWORK_RULES": "true"}, "SB_ENABLE_NETWORK_RULES=true cannot run in pod mode"},
		{"the SSH gateway asked for", map[string]string{"SB_ENABLE_SSH_GATEWAY": "1"}, "SB_ENABLE_SSH_GATEWAY=true"},
		{"Docker asked for", map[string]string{"SB_DOCKER_ENABLED": "true"}, "SB_DOCKER_ENABLED=true cannot run in pod mode"},
		{"split privilege mode", map[string]string{"SB_PRIVILEGE_MODE": "split"}, "SB_PRIVILEGE_MODE=split"},
		{"private addresses blocked by the host firewall", map[string]string{"SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT": "true"}, "SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT=true cannot run in pod mode"},
		{"a lease file", map[string]string{"SB_OWNERSHIP_LEASE_FILE": "/run/lease"}, "SB_OWNERSHIP_LEASE_FILE"},
		{"no node id", map[string]string{"SB_NODE_ID": ""}, "SB_NODE_ID is required"},
		{"no namespace", map[string]string{"SB_KUBEPOD_NAMESPACE": ""}, "SB_KUBEPOD_NAMESPACE is required"},
		{"no toolbox image", map[string]string{"SB_KUBEPOD_TOOLBOX_IMAGE": " "}, "SB_KUBEPOD_TOOLBOX_IMAGE is required"},
		{"no CA ConfigMap", map[string]string{"SB_KUBEPOD_WORKER_CA_CONFIGMAP": ""}, "SB_KUBEPOD_WORKER_CA_CONFIGMAP is required"},
		{"no runtime classes", map[string]string{"SB_KUBEPOD_RUNTIME_CLASSES": " , "}, "SB_KUBEPOD_RUNTIME_CLASSES is required"},
		{"a runtime class that is not a pair", map[string]string{"SB_KUBEPOD_RUNTIME_CLASSES": "gvisor"}, "is not <runtime>=<RuntimeClass>"},
		{"a runtime named twice", map[string]string{"SB_KUBEPOD_RUNTIME_CLASSES": "gvisor=a,gvisor=b"}, "twice"},
		{"a bad start timeout", map[string]string{"SB_KUBEPOD_START_TIMEOUT": "soon"}, "SB_KUBEPOD_START_TIMEOUT"},
		{"a certificate with no key", map[string]string{"SB_KUBEPOD_CLIENT_KEY": ""}, "set together"},
		{"no certificate outside cluster mode", map[string]string{"SB_KUBEPOD_CLIENT_CERT": "", "SB_KUBEPOD_CLIENT_KEY": ""}, "outside cluster mode"},
		{"a relative certificate", map[string]string{"SB_KUBEPOD_CLIENT_CERT": "tls.crt"}, "must be absolute"},
		{"a relative spec folder", map[string]string{"SB_KUBEPOD_SPEC_DIR": "specs"}, "SB_KUBEPOD_SPEC_DIR must be an absolute path"},
		{"an enforced NetworkPolicy with no gateway", map[string]string{"SB_KUBEPOD_EGRESS_ENFORCED": "true"}, "needs SB_KUBEPOD_EGRESS_SERVICE"},
		{"a gateway that is not a host", map[string]string{"SB_KUBEPOD_EGRESS_SERVICE": "http://gw:3128"}, "neither a DNS name nor an IPv4 address"},
		{"a gateway at an IPv6 address", map[string]string{"SB_KUBEPOD_EGRESS_SERVICE": "fd00::1"}, "neither a DNS name nor an IPv4 address"},
		{"a bad proxy port", map[string]string{"SB_KUBEPOD_EGRESS_SERVICE": "gw.ns.svc", "SB_KUBEPOD_EGRESS_PROXY_PORT": "70000"}, "SB_KUBEPOD_EGRESS_PROXY_PORT"},
		{"enforced is not a bool", map[string]string{"SB_KUBEPOD_EGRESS_ENFORCED": "yes please"}, "SB_KUBEPOD_EGRESS_ENFORCED must be true or false"},
		{"a gateway with hostname filtering off", map[string]string{"SB_KUBEPOD_EGRESS_SERVICE": "gw.ns.svc", "SB_EGRESS_FQDN_ENABLED": "false"}, "needs SB_EGRESS_FQDN_ENABLED"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			podModeEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load = %v, want an error with %q", err, tc.want)
			}
		})
	}

	t.Run("the egress gateway: Service, port and NetworkPolicy", func(t *testing.T) {
		podModeEnv(t)
		t.Setenv("SB_KUBEPOD_EGRESS_SERVICE", "aerolvm-egress.aerolvm.svc")
		t.Setenv("SB_KUBEPOD_EGRESS_PROXY_PORT", "8128")
		t.Setenv("SB_KUBEPOD_EGRESS_ENFORCED", "true")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		k := cfg.Kubepod
		if !cfg.PodEgress() || k.EgressService != "aerolvm-egress.aerolvm.svc" || k.EgressProxyPort != 8128 || !k.EgressEnforced {
			t.Fatalf("egress = %q %d %v (pod egress %v)", k.EgressService, k.EgressProxyPort, k.EgressEnforced, cfg.PodEgress())
		}
		t.Setenv("SB_KUBEPOD_EGRESS_SERVICE", "10.96.0.40")
		if cfg, err = Load(); err != nil || cfg.Kubepod.EgressService != "10.96.0.40" {
			t.Fatalf("an IPv4 Service address: %v %+v", err, cfg.Kubepod)
		}
	})

	t.Run("no gateway: pod egress off", func(t *testing.T) {
		podModeEnv(t)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.PodEgress() || cfg.Kubepod.EgressEnforced {
			t.Fatalf("pod egress on with no Service: %+v", cfg.Kubepod)
		}
		if (Config{}).PodEgress() {
			t.Fatal("the default install has no pod egress")
		}
	})

	t.Run("gateway host names", func(t *testing.T) {
		for h, want := range map[string]bool{
			"aerolvm-egress.aerolvm.svc":     true,
			"aerolvm-egress.aerolvm.svc.":    true,
			"10.96.0.40":                     true,
			"-bad.svc":                       false,
			"bad-.svc":                       false,
			"a..b":                           false,
			"under_score.svc":                false,
			strings.Repeat("a", 64) + ".svc": false,
			strings.Repeat("a.", 127) + "a":  false,
		} {
			if got := validGatewayHost(h); got != want {
				t.Errorf("validGatewayHost(%q) = %v, want %v", h, got, want)
			}
		}
	})

	t.Run("Docker off is allowed for pod mode", func(t *testing.T) {
		podModeEnv(t)
		t.Setenv("SB_DOCKER_ENABLED", "false")
		if _, err := Load(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestLoadKubepodPool(t *testing.T) {
	t.Run("off unless asked", func(t *testing.T) {
		podModeEnv(t)
		t.Setenv("SB_KUBEPOD_POOL_DEPTH", "9")
		for _, v := range []string{"", "false"} {
			t.Setenv("SB_KUBEPOD_POOL_ENABLED", v)
			cfg, err := Load()
			if err != nil || !reflect.DeepEqual(cfg.Kubepod.Pool, KubepodPool{}) {
				t.Fatalf("SB_KUBEPOD_POOL_ENABLED=%q: %+v, %v", v, cfg.Kubepod.Pool, err)
			}
		}
	})
	t.Run("defaults", func(t *testing.T) {
		podModeEnv(t)
		t.Setenv("SB_KUBEPOD_POOL_ENABLED", "true")
		cfg, err := Load()
		want := KubepodPool{Enabled: true, Depth: 2, MaxImages: 8, IdleTTL: 15 * time.Minute, RefillInterval: 5 * time.Second, Images: []string{}}
		if err != nil || !reflect.DeepEqual(cfg.Kubepod.Pool, want) {
			t.Fatalf("Pool = %+v, %v; want %+v", cfg.Kubepod.Pool, err, want)
		}
	})
	t.Run("set", func(t *testing.T) {
		podModeEnv(t)
		t.Setenv("SB_KUBEPOD_POOL_ENABLED", "1")
		t.Setenv("SB_KUBEPOD_POOL_DEPTH", "4")
		t.Setenv("SB_KUBEPOD_POOL_MAX_IMAGES", "3")
		t.Setenv("SB_KUBEPOD_POOL_IMAGES", " python:3.12 , ,node:22")
		t.Setenv("SB_KUBEPOD_POOL_IDLE_TTL", "0s")
		t.Setenv("SB_KUBEPOD_POOL_REFILL_INTERVAL", "2s")
		cfg, err := Load()
		want := KubepodPool{Enabled: true, Depth: 4, MaxImages: 3, IdleTTL: 0, RefillInterval: 2 * time.Second, Images: []string{"python:3.12", "node:22"}}
		if err != nil || !reflect.DeepEqual(cfg.Kubepod.Pool, want) {
			t.Fatalf("Pool = %+v, %v; want %+v", cfg.Kubepod.Pool, err, want)
		}
	})
	t.Run("an idle time of 0, with no unit", func(t *testing.T) {
		podModeEnv(t)
		t.Setenv("SB_KUBEPOD_POOL_ENABLED", "true")
		t.Setenv("SB_KUBEPOD_POOL_IDLE_TTL", "0")
		if cfg, err := Load(); err != nil || cfg.Kubepod.Pool.IdleTTL != 0 {
			t.Fatalf("Pool = %+v, %v", cfg.Kubepod.Pool, err)
		}
	})
	for env, v := range map[string]string{
		"SB_KUBEPOD_POOL_ENABLED":         "yes please",
		"SB_KUBEPOD_POOL_DEPTH":           "0",
		"SB_KUBEPOD_POOL_MAX_IMAGES":      "65",
		"SB_KUBEPOD_POOL_IDLE_TTL":        "-1s",
		"SB_KUBEPOD_POOL_REFILL_INTERVAL": "0s",
	} {
		t.Run("refuses "+env+"="+v, func(t *testing.T) {
			podModeEnv(t)
			t.Setenv("SB_KUBEPOD_POOL_ENABLED", "true")
			t.Setenv(env, v)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), env) {
				t.Fatalf("Load = %v, want an error naming %s", err, env)
			}
		})
	}
}

// The worker's capacity quota (M4 PR 10): both values or neither, whole
// numbers in range, and never beside the machine overrides.
func TestLoadKubepodQuota(t *testing.T) {
	t.Run("none: no quota", func(t *testing.T) {
		podModeEnv(t)
		cfg, err := Load()
		if err != nil || cfg.Kubepod.HasQuota() || cfg.Kubepod.QuotaCPU != 0 || cfg.Kubepod.QuotaMemoryMB != 0 {
			t.Fatalf("quota = %d / %d, %v", cfg.Kubepod.QuotaCPU, cfg.Kubepod.QuotaMemoryMB, err)
		}
	})
	t.Run("both", func(t *testing.T) {
		podModeEnv(t)
		t.Setenv("SB_KUBEPOD_QUOTA_CPU", " 24 ")
		t.Setenv("SB_KUBEPOD_QUOTA_MEMORY_MB", "98304")
		cfg, err := Load()
		if err != nil || !cfg.Kubepod.HasQuota() || cfg.Kubepod.QuotaCPU != 24 || cfg.Kubepod.QuotaMemoryMB != 98304 {
			t.Fatalf("quota = %d / %d, %v", cfg.Kubepod.QuotaCPU, cfg.Kubepod.QuotaMemoryMB, err)
		}
	})
	t.Run("another engine reads none of it", func(t *testing.T) {
		t.Setenv("SB_PAT_TOKEN", "operator-pat")
		t.Setenv("SB_KUBEPOD_QUOTA_CPU", "not even a number")
		if cfg, err := Load(); err != nil || cfg.Kubepod.HasQuota() {
			t.Fatalf("default install: %+v, %v", cfg.Kubepod, err)
		}
	})
	for name, env := range map[string]map[string]string{
		"cpu alone":           {"SB_KUBEPOD_QUOTA_CPU": "4"},
		"memory alone":        {"SB_KUBEPOD_QUOTA_MEMORY_MB": "4096"},
		"zero cpu":            {"SB_KUBEPOD_QUOTA_CPU": "0", "SB_KUBEPOD_QUOTA_MEMORY_MB": "4096"},
		"fractional cpu":      {"SB_KUBEPOD_QUOTA_CPU": "1.5", "SB_KUBEPOD_QUOTA_MEMORY_MB": "4096"},
		"too much cpu":        {"SB_KUBEPOD_QUOTA_CPU": "100001", "SB_KUBEPOD_QUOTA_MEMORY_MB": "4096"},
		"memory in bytes":     {"SB_KUBEPOD_QUOTA_CPU": "4", "SB_KUBEPOD_QUOTA_MEMORY_MB": "4294967296000"},
		"negative memory":     {"SB_KUBEPOD_QUOTA_CPU": "4", "SB_KUBEPOD_QUOTA_MEMORY_MB": "-1"},
		"with a cpu override": {"SB_KUBEPOD_QUOTA_CPU": "4", "SB_KUBEPOD_QUOTA_MEMORY_MB": "4096", "SB_HOST_CPU_CORES": "8"},
		"with a mem override": {"SB_KUBEPOD_QUOTA_CPU": "4", "SB_KUBEPOD_QUOTA_MEMORY_MB": "4096", "SB_HOST_MEMORY_MB": "8192"},
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			podModeEnv(t)
			for k, v := range env {
				t.Setenv(k, v)
			}
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SB_KUBEPOD_QUOTA_") {
				t.Fatalf("Load = %v, want an error naming the quota", err)
			}
		})
	}
}
