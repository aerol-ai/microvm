package daemon

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/egress/gatewayd"
	"github.com/aerol-ai/microvm/internal/podtrust"
	"github.com/aerol-ai/microvm/internal/testport"
)

// The chart's pod mode (install.mode: pod, plans/security-gaps-m1-m4.md §6,
// M4 PR 7) is an add-on: an install that does not ask for it renders byte
// for byte what it did before. chartValueSets are the value sets the
// chart's tests, CI, presets and kind scripts render, one of each kind;
// TestChartDefaultRendersUnchanged holds each render to the one recorded
// in testdata/chart-default-renders.txt from the chart before pod mode.

type chartValueSet struct {
	name  string
	flags []string
}

func chartValueSets() []chartValueSet {
	edge := []string{"--set", "edge.enabled=true", "--set", "edge.domain=aerolvm.test", "--set", "edge.certManager.issuerRef.name=ci"}
	cluster := func(more ...string) []string { return append(slices.Clone(chartClusterFlags), more...) }
	hosts := []string{"--set", "worker.wasm.enabled=true", "--set", "worker.isolate.enabled=true"}
	enterprise := cluster("--set", "identity.enabled=true", "--set", "enterprise.enabled=true",
		"--set", "audit.witness.bucket=w", "--set", "audit.export.backend=s3", "--set", "audit.export.s3.bucket=a")
	return []chartValueSet{
		{"single", nil},
		{"single edge", edge},
		{"single edge, own TLS secret", []string{"--set", "edge.enabled=true", "--set", "edge.domain=aerolvm.test", "--set", "edge.existingTLSSecret=tls"}},
		{"single WASM and V8 isolates", hosts},
		{"single Firecracker", []string{"--set", "worker.firecracker.enabled=true"}},
		// A parked pool runs in direct mode only; a confidential pool boots
		// the measured guest and parks nothing (M3 step 2).
		{"single Firecracker Nitro parked pool", []string{"--set", "worker.firecracker.enabled=true", "--set", "worker.firecracker.backend=nitro",
			"--set", "worker.firecracker.nitroMode=direct", "--set", "worker.firecracker.nitroParkedPool[0].image=python:3.12-slim",
			"--set", "worker.firecracker.nitroParkedPool[0].vcpus=1", "--set", "worker.firecracker.nitroParkedPool[0].memoryMB=512",
			"--set", "worker.firecracker.nitroParkedPool[0].count=2"}},
		{"single Firecracker Nitro confidential", []string{"--set", "worker.firecracker.enabled=true", "--set", "worker.firecracker.backend=nitro",
			"--set", "worker.firecracker.nitroMode=confidential"}},
		// Single named: it records single mode's F13 pieces, which a split
		// render leaves out (the root helper mounts), whatever the default.
		{"single external storage, no moves", []string{"--set", "privilegeMode=single", "--set", "worker.externalStorage.enabled=true", "--set", "worker.gvisor.checkpointMoves=false"}},
		{"split", []string{"--set", "privilegeMode=split"}},
		{"split edge, hosts, moves", append(append([]string{"--set", "privilegeMode=split", "--set", "worker.gvisor.checkpointMoves=true"}, edge...), hosts...)},
		{"auto", []string{"--set", "privilegeMode=auto"}},
		// Single named: what the default rendered before T4 made auto the
		// default, byte for byte (TestChartPrivilegeModeDefault).
		{"privilege single", []string{"--set", "privilegeMode=single"}},
		{"cluster privilege single", cluster("--set", "privilegeMode=single")},
		{"single identity and cloud identity", []string{"--set", "identity.enabled=true", "--set", "identity.tokenMaxTTL=2160h",
			"--set", "identity.file.content=issuers: []", "--set", "cloudIdentity.issuerURL=https://api.example.com"}},
		{"single audit to S3 with IRSA", []string{"--set", "audit.witness.bucket=w", "--set", "audit.witness.region=eu-west-1",
			"--set", "audit.export.backend=s3", "--set", "audit.export.s3.bucket=a", "--set", "audit.credentials.serviceAccount.create=true",
			"--set", "audit.credentials.serviceAccount.annotations.eks\\.amazonaws\\.com/role-arn=arn:aws:iam::1:role/r",
			"--set", "audit.credentials.caBundle.existingConfigMap=aws-ca"}},
		{"single audit to a webhook with keys", []string{"--set", "audit.export.backend=webhook", "--set", "audit.export.webhook.url=https://collector.example",
			"--set", "audit.export.webhook.bearerTokenSecret=hook", "--set", "audit.credentials.existingSecret=aws"}},
		{"single monitoring", []string{"--set", "monitoring.enabled=true", "--set", "monitoring.labels.release=kps"}},
		{"single no NetworkPolicy", []string{"--set", "networkPolicy.enabled=false"}},
		{"single egress ranges", []string{"--set", "worker.egressDenyFloor={10.96.0.1}", "--set", "worker.egressPrivateRanges={10.244.0.0/16}",
			"--set", "networkPolicy.extraEgressCIDRs={10.50.0.0/16}"}},
		{"single worker settings", []string{"--set", "worker.registryCA.existingConfigMap=ca", "--set", "worker.defaultRuntime=gvisor",
			"--set", "worker.blockPrivateByDefault=false", "--set", "worker.extraEnv.SB_LOG_LEVEL=debug",
			"--set", "worker.nodeSelector.pool=aerolvm", "--set", "worker.tolerations[0].key=aerolvm", "--set", "worker.tolerations[0].operator=Exists",
			"--set", "worker.stateVolume.persistentVolumeClaim.claimName=state", "--set", "worker.containerdVolume.hostPath.path=/mnt/nvme",
			"--set", "worker.usageMetrics.enabled=false", "--set", "worker.diskFloorRatio=0.10"}},
		{"single own API token, load balancer", []string{"--set", "apiToken.existingSecret=pat", "--set", "service.type=LoadBalancer",
			"--set", "image.tag=v9.9.9", "--set", "image.pullPolicy=Never"}},
		{"cluster", chartClusterFlags},
		{"cluster edge", cluster(edge...)},
		{"cluster enterprise", enterprise},
		{"cluster enterprise edge, hosts", append(append(slices.Clone(enterprise), edge...), hosts...)},
		{"cluster external CA", cluster("--set", "cluster.externalCA.issuerRef.name=bank-ca")},
		{"cluster agent-sandbox API", cluster("--set", "cluster.agentSandboxAPI.enabled=true", "--set", "cluster.agentSandboxAPI.namespaces.team-a=a")},
		{"cluster split", cluster("--set", "privilegeMode=split")},
		{"cluster monitoring", cluster("--set", "monitoring.enabled=true", "--set", "monitoring.scrapeToken.existingSecret=scrape")},
		{"cluster cells, policy, gateway ref", cluster("--set", "cluster.federation.idKeySecret=fed", "--set", "cluster.federation.cells.2=https://cell2.example.com",
			"--set", "cluster.createPolicy.version=1", "--set", "cluster.createPolicy.runtimes={gvisor}",
			"--set", "cluster.gateways.gatewayRef.name=gw", "--set", "cluster.gateways.gatewayRef.namespace=gateways",
			"--set", "cluster.servers.logStorage.size=20Gi")},
		{"cluster own worker namespace, no CRD upgrade", cluster("--set", "cluster.createWorkerNamespace=false",
			"--set", "cluster.workerNamespace=bank-workers", "--set", "cluster.operator.upgradeCRDs=false")},
		{"bank preset", []string{"-f", filepath.Join("..", "..", "charts", "aerolvm", "values-bank-eks.yaml")}},
	}
}

const chartRendersFile = "testdata/chart-default-renders.txt"

// chartRenderDigest is the SHA-256 of a render with what changes on its own
// taken out: the API token a single-mode install makes at random, and the
// chart's version and appVersion, which every release moves. The
// PrometheusRule's spec.groups is taken out too (maskRuleGroups).
func chartRenderDigest(t *testing.T, out string) string {
	t.Helper()
	out = maskRuleGroups(t, out)
	raw, err := os.ReadFile(filepath.Join("..", "..", "charts", "aerolvm", "Chart.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var chart struct {
		Version    string `yaml:"version"`
		AppVersion string `yaml:"appVersion"`
	}
	if err := yaml.Unmarshal(raw, &chart); err != nil {
		t.Fatal(err)
	}
	out = regexp.MustCompile(`(?m)^(\s*SB_PAT_TOKEN: ).*$`).ReplaceAllString(out, "${1}RANDOM")
	out = strings.ReplaceAll(out, "aerolvm-"+chart.Version, "aerolvm-CHART_VERSION")
	out = strings.ReplaceAll(out, chart.AppVersion, "APP_VERSION")
	sum := sha256.Sum256([]byte(out))
	return hex.EncodeToString(sum[:])
}

// ruleGroupsMasked stands in for the PrometheusRule's spec.groups in a
// digest.
const ruleGroupsMasked = "masked: TestKubernetesChartRendersMonitoring checks the groups"

var (
	renderDocSep    = regexp.MustCompile(`(?m)^---$`)
	prometheusRuleK = regexp.MustCompile(`(?m)^kind: PrometheusRule\s*$`)
)

// maskRuleGroups is a render with the PrometheusRule's spec.groups swapped
// for ruleGroupsMasked; every other document keeps its bytes. The groups
// are charts/aerolvm/monitoring/rules.yaml, copied in by
// monitoring-prometheusrule.yaml, so every alert-rules PR moved the same
// three digests here, and those PRs could only merge one at a time, each
// re-recording this file. This digest exists to prove pod mode leaves the
// other installs as they were; the groups are checked where the rules are:
// TestKubernetesChartRendersMonitoring (setup/prometheus/k8s_chart_test.go)
// deep-equals the rendered groups with rules.yaml, for a single-mode
// install and for the bank preset, and runs promtool on them. The object
// itself stays in the digest: whether it renders, its name, labels and
// header, and every other object, the dashboards among them. A new value
// that shapes the groups (filtering per mode, labels per rule) needs its
// own deep-equal case there: no digest here will show it.
func maskRuleGroups(t *testing.T, out string) string {
	t.Helper()
	docs := renderDocSep.Split(out, -1)
	for i, doc := range docs {
		if !prometheusRuleK.MatchString(doc) {
			continue
		}
		var root yaml.Node
		if err := yaml.Unmarshal([]byte(doc), &root); err != nil {
			t.Fatalf("the PrometheusRule does not parse: %v", err)
		}
		groups := yamlMapValue(yamlMapValue(&root, "spec"), "groups")
		if groups == nil {
			// Left as rendered: a rule with no groups moves the digest.
			continue
		}
		*groups = yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: ruleGroupsMasked}
		var b strings.Builder
		enc := yaml.NewEncoder(&b)
		enc.SetIndent(2)
		if err := enc.Encode(&root); err != nil {
			t.Fatal(err)
		}
		if err := enc.Close(); err != nil {
			t.Fatal(err)
		}
		docs[i] = "\n" + b.String()
	}
	return strings.Join(docs, "---")
}

// yamlMapValue is the value node of key in the mapping n, or in the
// document n holds; nil when there is none.
func yamlMapValue(n *yaml.Node, key string) *yaml.Node {
	if n != nil && n.Kind == yaml.DocumentNode && len(n.Content) == 1 {
		n = n.Content[0]
	}
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// Every value set renders what the chart rendered before pod mode. A chart
// change that moves a default render on purpose records the new digests:
//
//	AEROLVM_CHART_RECORD=1 go test -run TestChartDefaultRendersUnchanged ./pkg/daemon/
//
// and the testdata diff shows which value sets it moved.
func TestChartDefaultRendersUnchanged(t *testing.T) {
	helm := chartHelm(t)
	got := map[string]string{}
	for _, vs := range chartValueSets() {
		out, err := renderChart(helm, vs.flags...)
		if err != nil {
			t.Fatalf("%s: %v", vs.name, err)
		}
		got[vs.name] = chartRenderDigest(t, out)
	}
	if os.Getenv("AEROLVM_CHART_RECORD") == "1" {
		names := make([]string, 0, len(got))
		for n := range got {
			names = append(names, n)
		}
		sort.Strings(names)
		var b strings.Builder
		b.WriteString("# helm template digests of the default install (pkg/daemon/chart_podmode_test.go).\n")
		for _, n := range names {
			fmt.Fprintf(&b, "%s  %s\n", got[n], n)
		}
		if err := os.WriteFile(chartRendersFile, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(chartRendersFile)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		digest, name, ok := strings.Cut(line, "  ")
		if !ok {
			t.Fatalf("%s: bad line %q", chartRendersFile, line)
		}
		want[name] = digest
	}
	for name, digest := range got {
		switch w, ok := want[name]; {
		case !ok:
			t.Errorf("%s: no recorded render; record it (AEROLVM_CHART_RECORD=1)", name)
		case w != digest:
			t.Errorf("%s: the render changed. Pod mode must leave every other install as it was; if this change is on purpose, record it (AEROLVM_CHART_RECORD=1)", name)
		}
	}
	for name := range want {
		if _, ok := got[name]; !ok {
			t.Errorf("%s is recorded but no longer rendered", name)
		}
	}
}

// podModeInert are pod-mode values, odd ones among them, that an install
// with install.mode: default must not read.
var podModeInert = []string{"--set", "install.mode=default", "--set", "podMode.sandboxNamespace=aerolvm-system",
	"--set", "podMode.createSandboxNamespace=false", "--set", "podMode.runtimeClasses.kata=kata-qemu", "--set", "podMode.allowRunc=true",
	"--set", "podMode.toolbox.image=toolbox:1", "--set", "podMode.toolbox.path=/toolboxd", "--set", "podMode.startTimeout=soon",
	"--set", "podMode.workerCertificate.existingSecret=cert", "--set", "podMode.issuerDiscovery=false",
	"--set", "podMode.networkPolicyEnforced=true", "--set", "podMode.warmPool.enabled=true", "--set", "podMode.warmPool.depth=0"}

// The pod-mode values change nothing while install.mode is default.
func TestChartPodModeValuesAreInertByDefault(t *testing.T) {
	helm := chartHelm(t)
	for _, vs := range chartValueSets() {
		before, err := renderChart(helm, vs.flags...)
		if err != nil {
			t.Fatalf("%s: %v", vs.name, err)
		}
		after, err := renderChart(helm, append(slices.Clone(vs.flags), podModeInert...)...)
		if err != nil {
			t.Fatalf("%s with pod-mode values: %v", vs.name, err)
		}
		if chartRenderDigest(t, before) != chartRenderDigest(t, after) {
			t.Errorf("%s: pod-mode values changed the render of an install that is not in pod mode", vs.name)
		}
	}
}

// podFlags is pod mode, on a cluster whose network plugin enforces
// NetworkPolicy (which pod mode needs to keep sandboxes off private
// addresses).
var podFlags = []string{"--set", "install.mode=pod", "--set", "podMode.networkPolicyEnforced=true"}

// chartDocs is every object a render holds.
func chartDocs(t *testing.T, rendered string) []map[string]any {
	t.Helper()
	var out []map[string]any
	dec := yaml.NewDecoder(strings.NewReader(rendered))
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				return out
			}
			t.Fatal(err)
		}
		if doc != nil {
			out = append(out, doc)
		}
	}
}

// chartObject is the one object of kind named name, or nil.
func chartObject(docs []map[string]any, kind, name string) map[string]any {
	for _, d := range docs {
		if d["kind"] == kind && dig(d, "metadata")["name"] == name {
			return d
		}
	}
	return nil
}

func chartKinds(docs []map[string]any, kind string) []map[string]any {
	var out []map[string]any
	for _, d := range docs {
		if d["kind"] == kind {
			out = append(out, d)
		}
	}
	return out
}

// podEnvLoad loads sandboxd's config from the agent env a pod-mode render
// gives it, with extra settings on top.
func podEnvLoad(t *testing.T, rendered string, extra map[string]string) (config.Config, error) {
	t.Helper()
	env := workerEnv(t, rendered, "agent")
	// From Secrets and the pod's own fields in the pod spec.
	env["SB_PAT_TOKEN"] = "chart-test-pat"
	env["SB_NODE_NAME"] = "t-0"
	for k, v := range extra {
		env[k] = v
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	return config.Load()
}

// What the chart gives a pod-mode worker is what sandboxd starts with in
// pod mode: config.Load takes it, and reads the namespace, RuntimeClasses,
// toolbox, CA ConfigMap and certificate the chart made.
func TestChartPodModeWorkerStarts(t *testing.T) {
	helm := chartHelm(t)
	for _, tc := range []struct {
		name    string
		flags   []string
		classes map[string]string
		def     string
		check   func(t *testing.T, cfg config.Config)
	}{
		{name: "defaults", classes: map[string]string{"gvisor": "gvisor"}, def: "gvisor"},
		{name: "runc and gVisor, runc by default", flags: []string{"--set", "podMode.runtimeClasses.docker=runc", "--set", "podMode.allowRunc=true",
			"--set", "podMode.runtimeClasses.gvisor=isolated-sandbox", "--set", "worker.defaultRuntime=docker", "--set", "podMode.startTimeout=2m",
			"--set", "podMode.toolbox.image=registry.bank.example/toolbox:1", "--set", "podMode.toolbox.path=/toolboxd"},
			classes: map[string]string{"docker": "runc", "gvisor": "isolated-sandbox"}, def: "docker",
			check: func(t *testing.T, cfg config.Config) {
				if cfg.Kubepod.StartTimeout != 2*time.Minute || cfg.Kubepod.ToolboxImage != "registry.bank.example/toolbox:1" || cfg.Kubepod.ToolboxPath != "/toolboxd" {
					t.Errorf("start timeout %v, toolbox %s at %s", cfg.Kubepod.StartTimeout, cfg.Kubepod.ToolboxImage, cfg.Kubepod.ToolboxPath)
				}
			}},
		{name: "API tokens, audit, registry CA", flags: []string{"--set", "identity.enabled=true", "--set", "identity.file.content=issuers: []",
			"--set", "audit.witness.bucket=w", "--set", "audit.export.backend=webhook", "--set", "audit.export.webhook.url=https://collector.example",
			"--set", "audit.credentials.serviceAccount.create=true", "--set", "worker.registryCA.existingConfigMap=ca",
			"--set", "worker.blockPrivateByDefault=false", "--set", "networkPolicy.enabled=false"},
			classes: map[string]string{"gvisor": "gvisor"}, def: "gvisor",
			check: func(t *testing.T, cfg config.Config) {
				if !cfg.IdentityEnabled || cfg.IdentityFile == "" {
					t.Errorf("identity %v, file %q", cfg.IdentityEnabled, cfg.IdentityFile)
				}
			}},
		{name: "own certificate", flags: []string{"--set", "podMode.workerCertificate.existingSecret=bank-worker",
			"--set", "podMode.workerCertificate.existingCAConfigMap=bank-ca"}, classes: map[string]string{"gvisor": "gvisor"}, def: "gvisor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, append(slices.Clone(podFlags), tc.flags...)...)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := podEnvLoad(t, out, nil)
			if err != nil {
				t.Fatalf("sandboxd refuses the pod-mode worker the chart renders: %v", err)
			}
			k := cfg.Kubepod
			if !cfg.PodMode() || cfg.NodeID != "t-0" || k.Namespace != "aerolvm-sandboxes" || !maps.Equal(k.RuntimeClasses, tc.classes) ||
				k.DefaultRuntime != tc.def || cfg.Runtime != tc.def {
				t.Fatalf("pod mode %v, node %q, namespace %q, classes %v, default %q (runtime %q)", cfg.PodMode(), cfg.NodeID, k.Namespace, k.RuntimeClasses, k.DefaultRuntime, cfg.Runtime)
			}
			if want := slices.Sorted(maps.Keys(tc.classes)); !slices.Equal(cfg.HostSupportedRuntimes, want) {
				t.Errorf("SB_HOST_RUNTIMES = %v, want %v", cfg.HostSupportedRuntimes, want)
			}
			// The database, its folder and the kept pod specs in a folder
			// sandboxd makes, never the state volume's own top, which
			// stays root's (the store sets its folder's mode).
			if cfg.DBPath != "/var/lib/sandboxd/state/state.db" || k.SpecDir != "/var/lib/sandboxd/state/kubepod-specs" ||
				filepath.Dir(cfg.CredentialEncryptionKeyPath) != "/var/lib/sandboxd/state" {
				t.Errorf("database %s, specs %s, server key %s", cfg.DBPath, k.SpecDir, cfg.CredentialEncryptionKeyPath)
			}
			if cfg.EnableNetworkRules || cfg.EnableSSHGateway || cfg.EgressBlockPrivateByDefault || !cfg.DockerDisabled || cfg.EnableCaddy || cfg.OwnershipLeaseFile != "" {
				t.Errorf("a host setting is on: network rules %v, SSH %v, block private %v, docker off %v, caddy %v, lease file %q",
					cfg.EnableNetworkRules, cfg.EnableSSHGateway, cfg.EgressBlockPrivateByDefault, cfg.DockerDisabled, cfg.EnableCaddy, cfg.OwnershipLeaseFile)
			}
			// The certificate's files come from its Secret's two keys, at
			// the paths sandboxd reads.
			spec := workerSpec(t, out)
			secret := ""
			vols, _ := spec["volumes"].([]any)
			for _, v := range vols {
				vm, _ := v.(map[string]any)
				if vm["name"] == "worker-cert" {
					secret, _ = dig(vm, "secret")["secretName"].(string)
				}
			}
			wantSecret, wantCA := "t-worker-cert", "t-worker-ca"
			if tc.name == "own certificate" {
				wantSecret, wantCA = "bank-worker", "bank-ca"
			}
			if secret != wantSecret || k.WorkerCAConfigMap != wantCA ||
				k.ClientCertFile != "/etc/aerolvm/worker-cert/tls.crt" || k.ClientKeyFile != "/etc/aerolvm/worker-cert/tls.key" {
				t.Errorf("certificate from Secret %q (%s, %s), CA ConfigMap %q", secret, k.ClientCertFile, k.ClientKeyFile, k.WorkerCAConfigMap)
			}
			docs := chartDocs(t, out)
			if made := chartObject(docs, "ConfigMap", wantCA) != nil; made == (tc.name == "own certificate") {
				t.Errorf("the chart made the CA ConfigMap %s: %v", wantCA, made)
			}
			if tc.check != nil {
				tc.check(t, cfg)
			}
		})
	}
}

// The certificate the chart makes is one toolboxd takes: a TLS handshake
// against podtrust.ServerConfig, the adopt listener's own config, with the
// CA from the sandbox namespace's ConfigMap and the worker's node ID.
// Another node's ID is refused, so the check is not vacuous.
func TestChartPodModeCertificatePassesToolboxdsCheck(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, podFlags...)
	if err != nil {
		t.Fatal(err)
	}
	docs := chartDocs(t, out)
	cm := chartObject(docs, "ConfigMap", "t-worker-ca")
	if cm == nil || dig(cm, "metadata")["namespace"] != "aerolvm-sandboxes" {
		t.Fatalf("no worker CA ConfigMap in the sandbox namespace: %v", cm)
	}
	caPEM, _ := dig(cm, "data")[podtrust.WorkerCAFile].(string)
	pool, err := podtrust.LoadCAs([]byte(caPEM))
	if err != nil {
		t.Fatal(err)
	}
	secretData := func(name string) (crt, key []byte) {
		s := chartObject(docs, "Secret", name)
		if s == nil {
			t.Fatalf("no Secret %s", name)
		}
		d := dig(s, "data")
		for k, out := range map[string]*[]byte{"tls.crt": &crt, "tls.key": &key} {
			b, err := base64.StdEncoding.DecodeString(fmt.Sprint(d[k]))
			if err != nil {
				t.Fatal(err)
			}
			*out = b
		}
		return crt, key
	}
	crt, key := secretData("t-worker-cert")
	pair, err := tls.X509KeyPair(crt, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if got := podtrust.NodeIDOf(leaf); got != "t-0" {
		t.Fatalf("the worker certificate names node %q, want t-0", got)
	}
	if life := leaf.NotAfter.Sub(leaf.NotBefore); life < 729*24*time.Hour || life > 731*24*time.Hour {
		t.Errorf("the worker certificate lasts %v, want two years", life)
	}
	// The CA Secret holds the CA (with its key, for the next upgrade's
	// certificate), and it is the CA the ConfigMap carries.
	caCrt, caKey := secretData("t-worker-ca")
	if string(caCrt) != caPEM || len(caKey) == 0 {
		t.Error("the CA Secret's certificate is not the ConfigMap's, or it has no key")
	}
	if b, _ := pem.Decode(caKey); b == nil || b.Type != "RSA PRIVATE KEY" {
		// helm's buildCustomCert reads the CA back on upgrade, and takes
		// only an RSA PKCS #1 key.
		t.Errorf("the CA key is not RSA PKCS #1: %v", b)
	}
	handshake := func(worker string) error {
		srvCfg, err := podtrust.ServerConfig(pool, worker)
		if err != nil {
			t.Fatal(err)
		}
		// testport.TCPPipe, not net.Pipe: the server refuses the client's
		// certificate partway through the client's flight, and on a pipe
		// both sides can block writing (see TCPPipe).
		c, s := testport.TCPPipe(t, 10*time.Second)
		defer c.Close()
		defer s.Close()
		errs := make(chan error, 1)
		go func() {
			srv := tls.Server(s, srvCfg)
			err := srv.Handshake()
			if err != nil {
				// Tell the client, which otherwise waits for the server.
				s.Close()
			}
			errs <- err
		}()
		cli := tls.Client(c, &tls.Config{Certificates: []tls.Certificate{pair}, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}) // #nosec G402 -- toolboxd's certificate is self-made; this checks the client side
		cerr := cli.Handshake()
		if cerr == nil {
			// TLS 1.3 sends the client's certificate after the client's
			// handshake ends: read so the server's verdict arrives.
			_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, _ = cli.Read(make([]byte, 1))
		}
		return <-errs
	}
	if err := handshake("t-0"); err != nil {
		t.Fatalf("toolboxd refuses the chart's worker certificate: %v", err)
	}
	if err := handshake("other-0"); !errors.Is(err, podtrust.ErrNotThisWorker) {
		t.Fatalf("a certificate for t-0 against worker other-0: err = %v, want ErrNotThisWorker", err)
	}
}

// podRefusal is a value pod mode cannot run: helm install refuses it,
// naming names. env and value: the sandboxd setting that, in a pod-mode
// worker the chart renders, sandboxd refuses at boot too
// (internal/config/kubepod.go).
type podRefusal struct {
	name  string
	flags []string
	names string
	env   string
	value string
}

func podRefusals() []podRefusal {
	extra := func(k, v string) []string { return []string{"--set-string", "worker.extraEnv." + k + "=" + v} }
	rows := []podRefusal{
		// Cluster mode (M4 PR 10): the worker's certificate is its cluster
		// node certificate, and the sandbox pods have a namespace of their
		// own, never the restricted worker namespace.
		{name: "own certificate in cluster mode", flags: append(slices.Clone(chartClusterFlags),
			"--set", "podMode.workerCertificate.existingSecret=c", "--set", "podMode.workerCertificate.existingCAConfigMap=ca"), names: "podMode.workerCertificate"},
		{name: "sandboxes in the worker namespace", flags: append(slices.Clone(chartClusterFlags),
			"--set", "podMode.sandboxNamespace=aerolvm-workers"), names: "podMode.sandboxNamespace cannot be cluster.workerNamespace"},
		{name: "privilege mode split", flags: []string{"--set", "privilegeMode=split"}, names: "privilegeMode=split", env: "SB_PRIVILEGE_MODE", value: "split"},
		{name: "the edge", flags: []string{"--set", "edge.enabled=true", "--set", "edge.domain=a.test", "--set", "edge.certManager.issuerRef.name=ci"}, names: "edge.enabled"},
		{name: "WASM", flags: []string{"--set", "worker.wasm.enabled=true"}, names: "worker.wasm.enabled"},
		{name: "V8 isolates", flags: []string{"--set", "worker.isolate.enabled=true"}, names: "worker.isolate.enabled"},
		{name: "Firecracker", flags: []string{"--set", "worker.firecracker.enabled=true"}, names: "worker.firecracker.enabled", env: "SB_ENABLE_FIRECRACKER", value: "true"},
		{name: "external storage", flags: []string{"--set", "worker.externalStorage.enabled=true"}, names: "worker.externalStorage.enabled"},
		{name: "gVisor moves", flags: []string{"--set", "worker.gvisor.checkpointMoves=true"}, names: "worker.gvisor.checkpointMoves"},
		{name: "a host path for state", flags: []string{"--set", "worker.stateVolume.hostPath.path=/srv"}, names: "worker.stateVolume.hostPath"},
		{name: "private ranges blocked with no NetworkPolicy", flags: []string{"--set", "networkPolicy.enabled=false"},
			names: "worker.blockPrivateByDefault", env: "SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT", value: "true"},
		{name: "a deny floor with no NetworkPolicy", flags: []string{"--set", "networkPolicy.enabled=false", "--set", "worker.blockPrivateByDefault=false",
			"--set", "worker.egressDenyFloor={10.96.0.1}"}, names: "worker.egressDenyFloor"},
		// The NetworkPolicy is pod mode's only wall around private
		// addresses: a plugin that ignores it must not pass unseen.
		{name: "private ranges blocked, NetworkPolicy not known to be enforced", flags: []string{"--set", "podMode.networkPolicyEnforced=false"},
			names: "podMode.networkPolicyEnforced=true"},
		{name: "private ranges only, NetworkPolicy not known to be enforced", flags: []string{"--set", "podMode.networkPolicyEnforced=false",
			"--set", "worker.blockPrivateByDefault=false", "--set", "worker.egressPrivateRanges={100.64.0.0/16}"}, names: "podMode.networkPolicyEnforced=true"},
		{name: "a deny floor only, NetworkPolicy not known to be enforced", flags: []string{"--set", "podMode.networkPolicyEnforced=false",
			"--set", "worker.blockPrivateByDefault=false", "--set", "worker.egressDenyFloor={10.96.0.1}"}, names: "podMode.networkPolicyEnforced=true"},
		{name: "enforced is not a yes or no", flags: []string{"--set-string", "podMode.networkPolicyEnforced=yes"}, names: "podMode.networkPolicyEnforced is true or false"},
		{name: "no RuntimeClass", flags: []string{"--set", "podMode.runtimeClasses=null"}, names: "podMode.runtimeClasses"},
		{name: "a runtime sandboxd does not name", flags: []string{"--set", "podMode.runtimeClasses.kata=kata-qemu"}, names: "podMode.runtimeClasses.kata"},
		{name: "a bad RuntimeClass name", flags: []string{"--set", "podMode.runtimeClasses.gvisor=Not_A_Name"}, names: "podMode.runtimeClasses.gvisor"},
		{name: "runc not allowed", flags: []string{"--set", "podMode.runtimeClasses.docker=runc"}, names: "podMode.runtimeClasses.docker=runc"},
		{name: "runc under another name", flags: []string{"--set", "podMode.runtimeClasses.gvisor=runc"}, names: "podMode.runtimeClasses.gvisor=runc"},
		{name: "a default with no RuntimeClass", flags: []string{"--set", "worker.defaultRuntime=docker"}, names: "worker.defaultRuntime"},
		{name: "a start timeout sandboxd cannot read", flags: []string{"--set", "podMode.startTimeout=soon"}, names: "podMode.startTimeout"},
		{name: "sandboxes in the release namespace", flags: []string{"--set", "podMode.sandboxNamespace=aerolvm-system"}, names: "podMode.sandboxNamespace"},
		{name: "a bad sandbox namespace", flags: []string{"--set", "podMode.sandboxNamespace=Sandboxes"}, names: "podMode.sandboxNamespace"},
		{name: "sandboxes in kube-system", flags: []string{"--set", "podMode.sandboxNamespace=kube-system", "--set", "podMode.createSandboxNamespace=false"},
			names: "podMode.sandboxNamespace cannot be kube-system"},
		{name: "sandboxes in default", flags: []string{"--set", "podMode.sandboxNamespace=default", "--set", "podMode.createSandboxNamespace=false"},
			names: "podMode.sandboxNamespace cannot be default"},
		{name: "a certificate with no CA", flags: []string{"--set", "podMode.workerCertificate.existingSecret=c"}, names: "existingCAConfigMap"},
		{name: "a cluster without ValidatingAdmissionPolicy", flags: []string{"--api-versions", "apps/v1/StatefulSet"}, names: "Kubernetes 1.30"},
		// Sandbox pods reach only the egress gateway: a range opened to all
		// of them would go around each sandbox's own rules.
		{name: "ranges opened to every sandbox", flags: []string{"--set", "networkPolicy.extraEgressCIDRs={10.50.0.0/16}"}, names: "networkPolicy.extraEgressCIDRs"},
		// The worker has no egress policy in pod mode: nothing to open pods on.
		{name: "pods opened on a policy pod mode has not", flags: []string{"--set", "networkPolicy.extraEgressPeers[0].to[0].podSelector.matchLabels.app=bao",
			"--set", "networkPolicy.extraEgressPeers[0].ports[0].port=8200"}, names: "networkPolicy.extraEgressPeers"},
		// The warm pool's settings, as sandboxd reads them (loadKubepodPool).
		{name: "warm pool on is not a yes or no", flags: []string{"--set-string", "podMode.warmPool.enabled=yes"}, names: "podMode.warmPool.enabled"},
		{name: "warm pool depth 0", flags: []string{"--set", "podMode.warmPool.enabled=true", "--set", "podMode.warmPool.depth=0"}, names: "podMode.warmPool.depth"},
		{name: "warm pool depth past 64", flags: []string{"--set", "podMode.warmPool.enabled=true", "--set", "podMode.warmPool.depth=65"}, names: "podMode.warmPool.depth"},
		{name: "warm pool images not whole", flags: []string{"--set", "podMode.warmPool.enabled=true", "--set", "podMode.warmPool.maxImages=1.5"}, names: "podMode.warmPool.maxImages"},
		{name: "warm pool idle time sandboxd cannot read", flags: []string{"--set", "podMode.warmPool.enabled=true", "--set", "podMode.warmPool.idleTTL=soon"}, names: "podMode.warmPool.idleTTL"},
		{name: "warm pool refill never", flags: []string{"--set", "podMode.warmPool.enabled=true", "--set", "podMode.warmPool.refillInterval=0s"}, names: "podMode.warmPool.refillInterval"},
		{name: "warm pool refill never, no unit", flags: []string{"--set", "podMode.warmPool.enabled=true", "--set", "podMode.warmPool.refillInterval=0"}, names: "podMode.warmPool.refillInterval"},
		{name: "warm pool images not a list", flags: []string{"--set", "podMode.warmPool.enabled=true", "--set", "podMode.warmPool.images=a"}, names: "podMode.warmPool.images"},
		{name: "warm pool image with a comma", flags: []string{"--set", "podMode.warmPool.enabled=true", "--set", "podMode.warmPool.images[0]=a\\,b"}, names: "podMode.warmPool.images"},
	}
	// Host switches: refused only when on, as sandboxd reads them.
	for _, k := range []string{"SB_ENABLE_NETWORK_RULES", "SB_INGRESS_PROXY_ROUTING", "SB_ENABLE_FIRECRACKER", "SB_DOCKER_ENABLED",
		"SB_DOCKER_POOL_ENABLED", "SB_DOCKER_NETNS_POOL_ENABLED", "SB_ENABLE_SSH_GATEWAY", "SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT"} {
		rows = append(rows, podRefusal{name: k, flags: extra(k, "True"), names: "worker.extraEnv." + k, env: k, value: "True"})
	}
	for _, k := range []string{"SB_ENABLE_WASM", "SB_ENABLE_ISOLATE"} {
		rows = append(rows, podRefusal{name: k, flags: extra(k, "1"), names: "worker.extraEnv." + k})
	}
	// Settings refused whatever their value: sandboxd's, the chart's own,
	// and the NetworkPolicy's.
	for k, v := range map[string]string{"SB_PRIVILEGE_MODE": "split", "SB_OWNERSHIP_LEASE_FILE": "/run/aerolvm/ownership-lease"} {
		rows = append(rows, podRefusal{name: k, flags: extra(k, v), names: "worker.extraEnv." + k, env: k, value: v})
	}
	for _, k := range []string{"SB_EGRESS_DENY_FLOOR_CIDRS", "SB_EGRESS_DENY_FLOOR_FILE", "SB_EGRESS_PRIVATE_DEFAULT_CIDRS", "SB_TOOLBOX_PORT",
		"SB_CONTAINER_ENGINE", "SB_NODE_ID", "SB_CONTAINER_RUNTIME", "SB_HOST_RUNTIMES", "SB_KUBEPOD_NAMESPACE", "SB_KUBEPOD_CLIENT_CERT",
		"SB_KUBEPOD_EGRESS_SERVICE", "SB_KUBEPOD_EGRESS_ENFORCED", "SB_EGRESS_FQDN_ENABLED", "SB_EGRESS_GATEWAY_SOCKET", "SB_EGRESS_GATEWAY_MODE",
		"SB_EGRESS_PROXY_PORT", "SB_EGRESS_DNS_PORT", "SB_EGRESS_LISTEN_ADDR"} {
		rows = append(rows, podRefusal{name: k, flags: extra(k, "x"), names: "worker.extraEnv." + k})
	}
	return rows
}

// Each value pod mode cannot run fails helm install, naming it, and
// where sandboxd has a setting for it, sandboxd refuses that setting in a
// pod-mode worker the chart renders: the chart refuses at install what
// would otherwise be a worker that never starts. A setting set off is
// not refused.
func TestChartPodModeRefusals(t *testing.T) {
	helm := chartHelm(t)
	valid, err := renderChart(helm, podFlags...)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range podRefusals() {
		t.Run(r.name, func(t *testing.T) {
			_, err := renderChart(helm, append(slices.Clone(podFlags), r.flags...)...)
			if err == nil || !strings.Contains(err.Error(), r.names) || !strings.Contains(err.Error(), "pod mode") {
				t.Fatalf("pod mode with %v: err = %v, want a refusal naming %q", r.flags, err, r.names)
			}
			if r.env == "" {
				return
			}
			if _, err := podEnvLoad(t, valid, map[string]string{r.env: r.value}); err == nil || !strings.Contains(err.Error(), r.env) {
				t.Fatalf("sandboxd in pod mode with %s=%s: err = %v, want a refusal naming it", r.env, r.value, err)
			}
		})
	}
	t.Run("an install mode the chart does not know", func(t *testing.T) {
		if _, err := renderChart(helm, "--set", "install.mode=pods"); err == nil || !strings.Contains(err.Error(), "install.mode is default or pod") {
			t.Fatalf("install.mode=pods: err = %v", err)
		}
	})
	t.Run("the chart's own defaults are refused until the plugin is vouched for", func(t *testing.T) {
		// Only install.mode=pod: every other value is the chart's default.
		// If podMode.networkPolicyEnforced or worker.blockPrivateByDefault
		// ever defaults the other way, this refusal disappears silently.
		_, err := renderChart(helm, "--set", "install.mode=pod")
		if err == nil || !strings.Contains(err.Error(), "podMode.networkPolicyEnforced=true") {
			t.Fatalf("pod mode on the chart's defaults: err = %v, want the refusal naming podMode.networkPolicyEnforced=true", err)
		}
	})
	t.Run("private addresses open on purpose, plugin unknown", func(t *testing.T) {
		// No blocking asked for: nothing relies on the NetworkPolicy, so
		// the plugin need not be vouched for.
		if _, err := renderChart(helm, "--set", "install.mode=pod", "--set", "worker.blockPrivateByDefault=false"); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("switches set off", func(t *testing.T) {
		flags := slices.Clone(podFlags)
		for _, k := range []string{"SB_ENABLE_NETWORK_RULES", "SB_ENABLE_SSH_GATEWAY", "SB_ENABLE_WASM", "SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT"} {
			flags = append(flags, "--set-string", "worker.extraEnv."+k+"=false")
		}
		out, err := renderChart(helm, append(flags, "--set", "worker.externalStorage.enabled=false", "--set", "worker.gvisor.checkpointMoves=false",
			"--set", "privilegeMode=auto")...)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := podEnvLoad(t, out, nil); err != nil {
			t.Fatalf("sandboxd refuses the switches set off: %v", err)
		}
	})
}

// Every setting sandboxd refuses in pod mode (internal/config/kubepod.go,
// read from its source) is a chart refusal too, so a new one fails here
// until the chart refuses it at install. No Helm.
func TestChartPodModeRefusesEverySandboxdRefusal(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "config", "kubepod.go"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	var refused []string
	for _, re := range []*regexp.Regexp{
		// podModeHostSettings: {"SB_NAME", &c.Field}
		regexp.MustCompile(`\{"(SB_[A-Z0-9_]+)", &c\.`),
		// loadKubepod's own refusals: "SB_NAME=value cannot run in" and
		// "SB_NAME cannot be set in".
		regexp.MustCompile(`"(SB_[A-Z0-9_]+)(?:=[a-z]+)? cannot (?:run|be set) in`),
	} {
		for _, m := range re.FindAllStringSubmatch(src, -1) {
			if !slices.Contains(refused, m[1]) {
				refused = append(refused, m[1])
			}
		}
	}
	if len(refused) < 9 {
		t.Fatalf("read %d refusals from internal/config/kubepod.go (%v); its source changed shape", len(refused), refused)
	}
	covered := map[string]bool{}
	for _, r := range podRefusals() {
		covered[r.env] = true
	}
	for _, env := range refused {
		if !covered[env] {
			t.Errorf("sandboxd refuses %s in pod mode, and the chart does not: refuse it in aerolvm.podModeChecks (charts/aerolvm/templates/_podmode.tpl) and add a row here", env)
		}
	}
}

// restrictedViolations lists what in a pod spec Pod Security "restricted"
// refuses (kubernetes.io/docs/concepts/security/pod-security-standards):
// host namespaces and ports, privileged containers, privilege escalation,
// capabilities beyond NET_BIND_SERVICE, root, a seccomp profile other than
// RuntimeDefault or Localhost, and volume types outside its list.
// podSecuritySafeSysctls are the sysctls Pod Security baseline, and so
// restricted, allows (Kubernetes' "safe" set).
var podSecuritySafeSysctls = []string{"kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.ip_unprivileged_port_start",
	"net.ipv4.tcp_syncookies", "net.ipv4.ping_group_range", "net.ipv4.ip_local_reserved_ports", "net.ipv4.tcp_keepalive_time",
	"net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_intvl", "net.ipv4.tcp_keepalive_probes"}

func restrictedViolations(spec map[string]any) []string {
	var bad []string
	for _, k := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if spec[k] == true {
			bad = append(bad, k)
		}
	}
	podSC := dig(spec, "securityContext")
	podNonRoot := podSC["runAsNonRoot"] == true
	podSeccomp, _ := dig(podSC, "seccompProfile")["type"].(string)
	// Pod Security allows only the sysctls it counts as safe (namespaced,
	// harmless to the machine), restricted as baseline does.
	sysctls, _ := podSC["sysctls"].([]any)
	for _, sc := range sysctls {
		if name := fmt.Sprint(sc.(map[string]any)["name"]); !slices.Contains(podSecuritySafeSysctls, name) {
			bad = append(bad, "sysctl "+name)
		}
	}
	if fmt.Sprint(podSC["runAsUser"]) == "0" {
		bad = append(bad, "pod runAsUser 0")
	}
	var containers []any
	for _, k := range []string{"initContainers", "containers", "ephemeralContainers"} {
		cs, _ := spec[k].([]any)
		containers = append(containers, cs...)
	}
	for _, c := range containers {
		cm, _ := c.(map[string]any)
		name := fmt.Sprint(cm["name"])
		sc := dig(cm, "securityContext")
		if sc["privileged"] == true {
			bad = append(bad, name+": privileged")
		}
		if sc["allowPrivilegeEscalation"] != false {
			bad = append(bad, name+": allowPrivilegeEscalation not false")
		}
		caps := dig(sc, "capabilities")
		drop, _ := caps["drop"].([]any)
		if !slices.ContainsFunc(drop, func(v any) bool { return v == "ALL" }) {
			bad = append(bad, name+": capabilities not dropped")
		}
		add, _ := caps["add"].([]any)
		for _, a := range add {
			if a != "NET_BIND_SERVICE" {
				bad = append(bad, fmt.Sprintf("%s: adds %v", name, a))
			}
		}
		if nonRoot, set := sc["runAsNonRoot"]; (set && nonRoot != true) || (!set && !podNonRoot) {
			bad = append(bad, name+": runAsNonRoot not true")
		}
		if fmt.Sprint(sc["runAsUser"]) == "0" {
			bad = append(bad, name+": runAsUser 0")
		}
		seccomp, _ := dig(sc, "seccompProfile")["type"].(string)
		if seccomp == "" {
			seccomp = podSeccomp
		}
		if seccomp != "RuntimeDefault" && seccomp != "Localhost" {
			bad = append(bad, name+": seccomp "+seccomp)
		}
		ports, _ := cm["ports"].([]any)
		for _, p := range ports {
			if _, ok := p.(map[string]any)["hostPort"]; ok {
				bad = append(bad, name+": hostPort")
			}
		}
	}
	allowed := []string{"configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "persistentVolumeClaim", "projected", "secret"}
	vols, _ := spec["volumes"].([]any)
	for _, v := range vols {
		for k := range v.(map[string]any) {
			if k != "name" && !slices.Contains(allowed, k) {
				bad = append(bad, fmt.Sprintf("volume %v: %s", v.(map[string]any)["name"], k))
			}
		}
	}
	return bad
}

// The pod-mode worker passes Pod Security restricted with every value it
// takes; the default install's worker does not (the check is not vacuous).
func TestChartPodModeWorkerIsRestricted(t *testing.T) {
	helm := chartHelm(t)
	for name, flags := range map[string][]string{
		"defaults": nil,
		"everything it takes": {"--set", "identity.enabled=true", "--set", "identity.file.content=issuers: []",
			"--set", "audit.witness.bucket=w", "--set", "audit.export.backend=s3", "--set", "audit.export.s3.bucket=a",
			"--set", "audit.credentials.caBundle.existingConfigMap=aws-ca", "--set", "audit.credentials.existingSecret=aws",
			"--set", "worker.registryCA.existingConfigMap=ca", "--set", "worker.stateVolume.persistentVolumeClaim.claimName=state",
			"--set", "monitoring.enabled=true"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := renderChart(helm, append(slices.Clone(podFlags), flags...)...)
			if err != nil {
				t.Fatal(err)
			}
			if bad := restrictedViolations(workerSpec(t, out)); len(bad) > 0 {
				t.Fatalf("the pod-mode worker breaks Pod Security restricted: %v", bad)
			}
		})
	}
	out, err := renderChart(helm)
	if err != nil {
		t.Fatal(err)
	}
	if len(restrictedViolations(workerSpec(t, out))) == 0 {
		t.Fatal("the default install's privileged worker passes the restricted check: the check is broken")
	}
}

// What pod mode installs around the worker: the sandbox namespace and its
// Pod Security label, the worker's only rights, the admission policy and
// the sandbox NetworkPolicy; and none of the default install's worker
// objects.
func TestChartPodModeObjects(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, append(slices.Clone(podFlags), "--set", "podMode.runtimeClasses.docker=runc", "--set", "podMode.allowRunc=true",
		"--set", "worker.egressDenyFloor={10.96.0.1}", "--set", "worker.egressPrivateRanges={100.65.0.0/16}",
		"--set", "audit.credentials.serviceAccount.create=true",
		"--set", "audit.credentials.serviceAccount.annotations.eks\\.amazonaws\\.com/role-arn=arn:aws:iam::1:role/r")...)
	if err != nil {
		t.Fatal(err)
	}
	docs := chartDocs(t, out)
	const sandboxNS = "aerolvm-sandboxes"

	ns := chartObject(docs, "Namespace", sandboxNS)
	if labels := dig(ns, "metadata", "labels"); labels["pod-security.kubernetes.io/enforce"] != "baseline" {
		t.Errorf("sandbox namespace labels: %v", labels)
	}

	// RBAC: one Role, pods only, in the sandbox namespace; bound to the
	// worker's account, which the worker pod runs as; and the read-only
	// discovery role. No ClusterRole, no other Role.
	if n := len(chartKinds(docs, "ClusterRole")); n != 0 {
		t.Errorf("pod mode renders %d ClusterRoles", n)
	}
	roles := chartKinds(docs, "Role")
	if len(roles) != 1 || dig(roles[0], "metadata")["namespace"] != sandboxNS {
		t.Fatalf("Roles: %v", roles)
	}
	rules, _ := roles[0]["rules"].([]any)
	wantRule := map[string]any{"apiGroups": []any{""}, "resources": []any{"pods"}, "verbs": []any{"create", "delete", "get", "list", "watch"}}
	if len(rules) != 1 || fmt.Sprint(rules[0]) != fmt.Sprint(wantRule) {
		t.Errorf("the worker's rules: %v, want only %v", rules, wantRule)
	}
	spec := workerSpec(t, out)
	sa := spec["serviceAccountName"]
	worker := map[string]any{"kind": "ServiceAccount", "name": sa, "namespace": "aerolvm-system"}
	for _, kind := range []string{"RoleBinding", "ClusterRoleBinding"} {
		bindings := chartKinds(docs, kind)
		if len(bindings) != 1 {
			t.Fatalf("%d %ss", len(bindings), kind)
		}
		subjects, _ := bindings[0]["subjects"].([]any)
		if len(subjects) != 1 || fmt.Sprint(subjects[0]) != fmt.Sprint(worker) {
			t.Errorf("%s subjects: %v, want the worker's account %v", kind, subjects, worker)
		}
	}
	if ref := dig(chartKinds(docs, "ClusterRoleBinding")[0], "roleRef"); ref["kind"] != "ClusterRole" || ref["name"] != "system:service-account-issuer-discovery" {
		t.Errorf("the ClusterRoleBinding grants %v", ref)
	}
	if acct := chartObject(docs, "ServiceAccount", fmt.Sprint(sa)); dig(acct, "metadata", "annotations")["eks.amazonaws.com/role-arn"] == nil {
		t.Errorf("the worker's account has no audit role: %v", acct)
	} else if chartObject(docs, "ServiceAccount", "t-node") != nil {
		t.Error("pod mode renders the default install's node account too")
	}
	if off, err := renderChart(helm, append(slices.Clone(podFlags), "--set", "podMode.issuerDiscovery=false")...); err != nil {
		t.Fatal(err)
	} else if n := len(chartKinds(chartDocs(t, off), "ClusterRoleBinding")); n != 0 {
		t.Errorf("podMode.issuerDiscovery=false renders %d ClusterRoleBindings", n)
	}

	// The admission policy: every pod made in the sandbox namespace names
	// one of the offered RuntimeClasses; the binding denies.
	vap := chartObject(docs, "ValidatingAdmissionPolicy", "t-sandbox-runtime-class")
	if dig(vap, "spec", "matchConstraints", "namespaceSelector", "matchLabels")["kubernetes.io/metadata.name"] != sandboxNS {
		t.Errorf("the policy matches %v", dig(vap, "spec", "matchConstraints"))
	}
	validations, _ := dig(vap, "spec")["validations"].([]any)
	if len(validations) != 1 || validations[0].(map[string]any)["expression"] != `has(object.spec.runtimeClassName) && object.spec.runtimeClassName in ["gvisor","runc"]` {
		t.Errorf("validations: %v", validations)
	}
	binding := chartObject(docs, "ValidatingAdmissionPolicyBinding", "t-sandbox-runtime-class")
	if dig(binding, "spec")["policyName"] != "t-sandbox-runtime-class" || fmt.Sprint(dig(binding, "spec")["validationActions"]) != "[Deny]" {
		t.Errorf("binding: %v", binding)
	}

	// The sandbox namespace's NetworkPolicy, and no worker policy.
	if chartObject(docs, "NetworkPolicy", "t-worker-egress") != nil {
		t.Error("pod mode renders the default install's worker egress policy, which would cut the worker off the API server")
	}
	np := chartObject(docs, "NetworkPolicy", "t-sandboxes")
	if dig(np, "metadata")["namespace"] != sandboxNS {
		t.Fatalf("sandbox NetworkPolicy: %v", np)
	}
	ingress, _ := dig(np, "spec")["ingress"].([]any)
	if len(ingress) != 1 || !strings.Contains(fmt.Sprint(ingress[0]), "app.kubernetes.io/component:worker") ||
		!strings.Contains(fmt.Sprint(ingress[0]), "port:2281") {
		t.Errorf("sandbox ingress: %v", ingress)
	}
	// Egress: the egress gateway in the worker pod, its proxy and its DNS,
	// and nothing else (§6.3): no address block, not the cluster DNS.
	egress, _ := dig(np, "spec")["egress"].([]any)
	wantEgress := "[map[ports:[map[port:15080 protocol:TCP] map[port:53054 protocol:UDP] map[port:53054 protocol:TCP]] " +
		"to:[map[namespaceSelector:map[matchLabels:map[kubernetes.io/metadata.name:aerolvm-system]] " +
		"podSelector:map[matchLabels:map[app.kubernetes.io/component:worker app.kubernetes.io/instance:t app.kubernetes.io/name:aerolvm]]]]]]"
	if fmt.Sprint(egress) != wantEgress {
		t.Errorf("sandbox egress:\n got %v\nwant %s", egress, wantEgress)
	}
	// The worker pod: its API open as before, the gateway's ports to
	// sandbox pods only.
	wi := chartObject(docs, "NetworkPolicy", "t-worker-ingress")
	wiIngress, _ := dig(wi, "spec")["ingress"].([]any)
	if fmt.Sprint(dig(wi, "spec")["policyTypes"]) != "[Ingress]" || len(wiIngress) != 2 ||
		fmt.Sprint(wiIngress[0]) != "map[ports:[map[port:21212 protocol:TCP]]]" ||
		!strings.Contains(fmt.Sprint(wiIngress[1]), "kubernetes.io/metadata.name:"+sandboxNS) ||
		!strings.Contains(fmt.Sprint(wiIngress[1]), "port:15080") {
		t.Errorf("worker ingress: %v", wi)
	}
	if off, err := renderChart(helm, append(slices.Clone(podFlags), "--set", "networkPolicy.enabled=false", "--set", "worker.blockPrivateByDefault=false")...); err != nil {
		t.Fatal(err)
	} else if n := len(chartKinds(chartDocs(t, off), "NetworkPolicy")); n != 0 {
		t.Errorf("networkPolicy.enabled=false renders %d NetworkPolicies", n)
	} else if v := workerEnv(t, off, "agent")["SB_KUBEPOD_EGRESS_ENFORCED"]; v != "false" {
		t.Errorf("with no NetworkPolicy the gateway is not the only way out: SB_KUBEPOD_EGRESS_ENFORCED=%s", v)
	}

	// Pod mode's worker is its own: sandboxd and the egress gateway,
	// nothing of the default install's.
	var names []string
	for _, c := range spec["containers"].([]any) {
		names = append(names, fmt.Sprint(c.(map[string]any)["name"]))
	}
	if !slices.Equal(names, []string{"agent", "egress"}) {
		t.Errorf("the pod-mode worker's containers: %v", names)
	}
	if gw := workerEnv(t, out, "egress"); gw["SB_EGRESS_DENY_FLOOR_CIDRS"] != "10.96.0.1" || gw["SB_EGRESS_PRIVATE_DEFAULT_CIDRS"] != "100.65.0.0/16" {
		t.Errorf("the gateway dials for sandboxes without the floor and private ranges: %v", gw)
	}
	if sets := chartKinds(docs, "StatefulSet"); len(sets) != 1 {
		t.Errorf("%d StatefulSets", len(sets))
	}
	env := workerEnv(t, out, "agent")
	for _, k := range []string{"SB_OWNERSHIP_LEASE_FILE", "SB_ENABLE_NETWORK_RULES", "SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT", "SB_EGRESS_DENY_FLOOR_CIDRS",
		"SB_EGRESS_PRIVATE_DEFAULT_CIDRS", "SB_CONTAINERD_SOCKET", "SB_PRIVILEGE_MODE"} {
		if v, ok := env[k]; ok {
			t.Errorf("the pod-mode worker sets %s=%s", k, v)
		}
	}
}

// The egress gateway the chart renders and the sandboxd beside it agree:
// the gateway's own config takes its env (explicit mode, no kernel), its
// control socket is the one sandboxd dials and only sandboxd's user may
// use, its ports are the ones the Service and the sandbox NetworkPolicy
// name, and sandboxd points pods at that Service, enforced only behind
// the NetworkPolicy.
func TestChartPodModeEgressGateway(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, podFlags...)
	if err != nil {
		t.Fatal(err)
	}
	gwEnv := workerEnv(t, out, "egress")
	for k, v := range gwEnv {
		t.Setenv(k, v)
	}
	gcfg, err := gatewayd.FromEnv()
	if err != nil {
		t.Fatalf("the gateway refuses the env the chart gives it: %v", err)
	}
	if !gcfg.Explicit || gcfg.ProcidSocket != "" || fmt.Sprint(gcfg.PeerUIDs) != "[65531]" || gcfg.PeerCgroup != "" ||
		gcfg.ProxyPort != 15080 || gcfg.DNSPort != 53054 || gcfg.ListenAddr.String() != "0.0.0.0" {
		t.Fatalf("gateway config: %+v", gcfg)
	}
	cfg, err := podEnvLoad(t, out, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.PodEgress() || cfg.EgressGatewaySocket != gcfg.SocketPath || cfg.Kubepod.EgressService != "t-egress.aerolvm-system.svc" ||
		cfg.Kubepod.EgressProxyPort != 3128 || !cfg.Kubepod.EgressEnforced {
		t.Fatalf("sandboxd: pod egress %v, socket %s (gateway %s), service %s:%d, enforced %v", cfg.PodEgress(), cfg.EgressGatewaySocket,
			gcfg.SocketPath, cfg.Kubepod.EgressService, cfg.Kubepod.EgressProxyPort, cfg.Kubepod.EgressEnforced)
	}
	docs := chartDocs(t, out)
	svc := chartObject(docs, "Service", "t-egress")
	ports := fmt.Sprint(dig(svc, "spec")["ports"])
	for _, want := range []string{"name:proxy port:3128 protocol:TCP targetPort:egress-proxy", "name:dns port:53 protocol:UDP targetPort:egress-dns",
		"name:dns-tcp port:53 protocol:TCP targetPort:egress-dns-tcp"} {
		if !strings.Contains(ports, want) {
			t.Errorf("gateway Service ports %s: no %s", ports, want)
		}
	}
	if sel := fmt.Sprint(dig(svc, "spec", "selector")); sel != "map[app.kubernetes.io/component:worker app.kubernetes.io/instance:t app.kubernetes.io/name:aerolvm]" {
		t.Errorf("gateway Service selects %s", sel)
	}
	// The named target ports are the egress container's, at the ports the
	// gateway listens on.
	var cports string
	for _, c := range workerSpec(t, out)["containers"].([]any) {
		if c.(map[string]any)["name"] == "egress" {
			cports = fmt.Sprint(c.(map[string]any)["ports"])
		}
	}
	for _, want := range []string{"containerPort:15080 name:egress-proxy protocol:TCP", "containerPort:53054 name:egress-dns protocol:UDP",
		"containerPort:53054 name:egress-dns-tcp protocol:TCP"} {
		if !strings.Contains(cports, want) {
			t.Errorf("egress container ports %s: no %s", cports, want)
		}
	}
	// sandboxd reads the socket from a folder the gateway's container
	// writes and its own mounts read only.
	for _, c := range workerSpec(t, out)["containers"].([]any) {
		cm := c.(map[string]any)
		for _, m := range cm["volumeMounts"].([]any) {
			mm := m.(map[string]any)
			if mm["name"] == "run-egress" && (mm["readOnly"] == true) != (cm["name"] == "agent") {
				t.Errorf("%v mounts the gateway's socket folder read only: %v", cm["name"], mm["readOnly"])
			}
		}
	}
}

// The warm pool's values are what sandboxd starts with: off by default, and
// on with the chart's settings.
func TestChartPodModeWarmPool(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, podFlags...)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := podEnvLoad(t, out, nil)
	if err != nil || cfg.Kubepod.Pool.Enabled {
		t.Fatalf("defaults: pool %+v, %v; want off", cfg.Kubepod.Pool, err)
	}
	out, err = renderChart(helm, append(slices.Clone(podFlags), "--set", "podMode.warmPool.enabled=true", "--set", "podMode.warmPool.depth=3",
		"--set", "podMode.warmPool.images={python:3.12,busybox:1.36.1}", "--set", "podMode.warmPool.maxImages=5",
		"--set", "podMode.warmPool.idleTTL=1h", "--set", "podMode.warmPool.refillInterval=2s")...)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err = podEnvLoad(t, out, nil)
	want := config.KubepodPool{Enabled: true, Depth: 3, MaxImages: 5, IdleTTL: time.Hour, RefillInterval: 2 * time.Second,
		Images: []string{"python:3.12", "busybox:1.36.1"}}
	if err != nil || fmt.Sprintf("%+v", cfg.Kubepod.Pool) != fmt.Sprintf("%+v", want) {
		t.Fatalf("pool = %+v, %v; want %+v", cfg.Kubepod.Pool, err, want)
	}
	out, err = renderChart(helm, append(slices.Clone(podFlags), "--set", "podMode.warmPool.enabled=true")...)
	if err != nil {
		t.Fatal(err)
	}
	if cfg, err = podEnvLoad(t, out, nil); err != nil || cfg.Kubepod.Pool.Depth != 2 || cfg.Kubepod.Pool.MaxImages != 8 || len(cfg.Kubepod.Pool.Images) != 0 {
		t.Fatalf("chart defaults: pool %+v, %v", cfg.Kubepod.Pool, err)
	}
	// An idle time of 0 (never), written as Go reads it, with or without a
	// unit: the chart takes what sandboxd takes.
	for _, v := range []string{"0", "0s"} {
		out, err = renderChart(helm, append(slices.Clone(podFlags), "--set", "podMode.warmPool.enabled=true", "--set", "podMode.warmPool.idleTTL="+v)...)
		if err != nil {
			t.Fatalf("idleTTL=%s: %v", v, err)
		}
		if cfg, err = podEnvLoad(t, out, nil); err != nil || cfg.Kubepod.Pool.IdleTTL != 0 {
			t.Fatalf("idleTTL=%s: pool %+v, %v", v, cfg.Kubepod.Pool, err)
		}
	}
}
