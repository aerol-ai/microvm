package daemon

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A confidential Nitro pool whose KMS key is in worker.extraEnv. The chart
// gives every SB_CONFIDENTIAL_* setting to the servers, which check each
// guest's release with them, and to the gateways, which answer GET
// /v1/confidential from their own settings. Both start with them, and
// neither becomes a confidential host: its capacity reports no confidential
// guests, no profile and no KMS fingerprint, so no confidential create and
// no KMS sandbox's disk is ever placed on it, and it offers no
// firecracker-nitro, so it never wires a guest releaser (the daemon does
// that only with Firecracker on). The workers from the same values are
// confidential hosts with the key's fingerprint.
func TestChartConfidentialSettingsMakeNoControlPodAHost(t *testing.T) {
	helm := chartHelm(t)
	const key = "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	const issuer = "https://api.example.test"
	agent := "sha256:" + strings.Repeat("ab", 32)
	out, err := renderChart(helm, append(slices.Clone(chartClusterFlags),
		"--set", "worker.firecracker.enabled=true", "--set", "worker.firecracker.backend=nitro",
		"--set", "worker.firecracker.nitroMode=confidential", "--set", "cloudIdentity.issuerURL="+issuer,
		"--set", "cluster.workerPools[0].machine.allocatableMemoryMiB=20000",
		"--set", "worker.extraEnv.SB_CONFIDENTIAL_KMS_KEY_ARN="+key,
		"--set", `worker.extraEnv.SB_CONFIDENTIAL_PROFILES=sealed\,open`,
		"--set", "worker.extraEnv.SB_CONFIDENTIAL_AGENT_SHA256="+agent)...)
	if err != nil {
		t.Fatal(err)
	}

	for _, role := range []string{"server", "gateway"} {
		t.Run(role, func(t *testing.T) {
			cfg, err := controlEnvLoad(t, out, role)
			if err != nil {
				t.Fatalf("sandboxd refuses the %s the operator makes from the chart: %v", role, err)
			}
			if cfg.ConfidentialKMSKeyARN != key || cfg.IdentityIssuerURL != issuer ||
				!slices.Equal(cfg.ConfidentialProfiles, []string{"sealed", "open"}) || !slices.Equal(cfg.ConfidentialAgentSHA256, []string{agent}) {
				t.Fatalf("the %s starts with key %q, issuer %q, profiles %v, agents %v: not the chart's", role,
					cfg.ConfidentialKMSKeyARN, cfg.IdentityIssuerURL, cfg.ConfidentialProfiles, cfg.ConfidentialAgentSHA256)
			}
			advertised, _ := cfg.AdvertisedRuntimes()
			guests, profile, kms := confidentialHost(cfg, advertised)
			if guests || profile != "" || kms != "" {
				t.Fatalf("the %s reports confidential guests %v, profile %q, KMS fingerprint %q: it runs no guest", role, guests, profile, kms)
			}
			if cfg.EnableFirecracker || slices.Contains(advertised, models.RuntimeFirecrackerNitro) {
				t.Fatalf("the %s runs Firecracker (%v) or offers %v", role, cfg.EnableFirecracker, advertised)
			}
		})
	}

	t.Run("worker", func(t *testing.T) {
		env := workerEnv(t, out, "agent")
		t.Setenv("SB_PAT_TOKEN", "chart-test")
		t.Setenv("SB_DB_PATH", filepath.Join(t.TempDir(), "state.db"))
		for _, k := range []string{"SB_ENABLE_FIRECRACKER", "SB_FIRECRACKER_BACKEND", "SB_FIRECRACKER_NITRO_MODE", "SB_FIRECRACKER_NITRO_EIF",
			"SB_HOST_RUNTIMES", "SB_IDENTITY_ISSUER_URL", "SB_CONFIDENTIAL_KMS_KEY_ARN", "SB_CONFIDENTIAL_PROFILES", "SB_CONFIDENTIAL_AGENT_SHA256"} {
			t.Setenv(k, env[k])
		}
		cfg, err := config.Load()
		if err != nil {
			t.Fatalf("sandboxd refuses the chart's confidential worker: %v", err)
		}
		advertised, _ := cfg.AdvertisedRuntimes()
		guests, profile, kms := confidentialHost(cfg, advertised)
		if want := capacity.ConfidentialKMSFingerprint(key, issuer); !guests || profile != "sealed" || kms != want {
			t.Fatalf("the worker reports (%v, %q, %q), want (true, sealed, %q)", guests, profile, kms, want)
		}
	})
}

// controlEnvLoad is what sandboxd starts with in a server or gateway pod
// the operator made from the chart's template (role: server or gateway):
// the template's agent env, the settings the operator stamps
// (operator/internal/controller podspec.go nodeEnv: a gateway is the
// ingress role), and the cluster.env the setup container's init or join
// writes. $(POD_IP) is expanded as the kubelet does.
func controlEnvLoad(t *testing.T, rendered, role string) (config.Config, error) {
	t.Helper()
	env := controlEnv(t, rendered, role)
	nodeRole := role
	if role == "gateway" {
		nodeRole = "ingress"
	}
	stamped := map[string]string{
		"SB_NODE_ID": "aerolvm-" + role + "-0", "SB_NODE_NAME": "aerolvm-" + role + "-0", "SB_NODE_ROLE": nodeRole,
		"SB_NODE_ZONE": "z-a", "SB_CELL_ID": "1", "SB_UPGRADE_DRIVER": "operator",
		"SB_ENABLE_CLUSTER": "true", "SB_CLUSTER_TLS_DIR": "/etc/sandboxd/tls",
		"SB_BOOTSTRAP_PEERS":            "aerolvm-server-0.aerolvm-servers.aerolvm-system.svc:7001",
		"SB_API_ADVERTISE_URL":          "http://10.244.1.7:21212",
		"SB_GOSSIP_BIND_ADDR":           "0.0.0.0:7001",
		"SB_GOSSIP_ADVERTISE_ADDR":      "10.244.1.7:7001",
		"SB_CLUSTER_INTERNAL_LISTEN":    "0.0.0.0:7002",
		"SB_CLUSTER_INTERNAL_ADVERTISE": "https://10.244.1.7:7002",
		"SB_RAFT_DATA_DIR":              filepath.Join(t.TempDir(), "raft"),
		"SB_DB_PATH":                    filepath.Join(t.TempDir(), "state.db"),
		"SB_GOSSIP_SECRET_KEY":          "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SB_CREDENTIAL_ENCRYPTION_KEY":  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SB_PAT_TOKEN":                  "chart-test-pat",
	}
	for k, v := range stamped {
		env[k] = v
	}
	for k, v := range env {
		t.Setenv(k, strings.ReplaceAll(v, "$(POD_IP)", "10.244.1.7"))
	}
	return config.Load()
}

// controlEnv is the agent container's plain env values in the cluster's
// pod template for role (server or gateway).
func controlEnv(t *testing.T, rendered, role string) map[string]string {
	t.Helper()
	for _, doc := range chartDocs(t, rendered) {
		name, _ := dig(doc, "metadata")["name"].(string)
		body, _ := dig(doc, "data")[role].(string)
		if doc["kind"] != "ConfigMap" || !strings.HasSuffix(name, "-pod-templates") || body == "" {
			continue
		}
		var tmpl map[string]any
		if err := yaml.Unmarshal([]byte(body), &tmpl); err != nil {
			t.Fatal(err)
		}
		cs, _ := dig(tmpl, "spec")["containers"].([]any)
		for _, c := range cs {
			m, _ := c.(map[string]any)
			if m["name"] != "agent" {
				continue
			}
			env := map[string]string{}
			list, _ := m["env"].([]any)
			for _, e := range list {
				kv, _ := e.(map[string]any)
				if name, ok := kv["name"].(string); ok {
					if v, ok := kv["value"]; ok {
						env[name] = fmt.Sprint(v)
					}
				}
			}
			return env
		}
	}
	t.Fatalf("the chart rendered no %s pod template with an agent container", role)
	return nil
}
