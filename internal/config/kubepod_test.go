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
			DefaultRuntime: "gvisor", ToolboxImage: "ghcr.io/aerol-ai/aerolvm:v1", WorkerCAConfigMap: "aerolvm-worker-ca",
			ClientCertFile: "/certs/tls.crt", ClientKeyFile: "/certs/tls.key",
			SpecDir: "/var/lib/sandboxd/kubepod-specs", StartTimeout: 90 * time.Second,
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

	t.Run("Docker off is allowed for pod mode", func(t *testing.T) {
		podModeEnv(t)
		t.Setenv("SB_DOCKER_ENABLED", "false")
		if _, err := Load(); err != nil {
			t.Fatal(err)
		}
	})
}
