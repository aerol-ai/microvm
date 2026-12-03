package daemon

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/egress/gatewayd"
)

// Pod mode in a cluster (install.mode: pod with mode: cluster, M4 PR 10):
// the operator makes each pod-mode worker from the template in the
// pod-templates ConfigMap, and the chart puts the worker's rights, the
// sandbox namespace and the walls around both in place.

var podClusterFlags = append(slices.Clone(chartClusterFlags), "--set", "install.mode=pod", "--set", "podMode.networkPolicyEnforced=true",
	"--set", "cluster.workerPools[0].quota.cpu=4", "--set", "cluster.workerPools[0].quota.memoryGiB=8")

// podClusterEnvLoad is what sandboxd starts with in a pod-mode worker the
// operator made from the chart's template: the template's agent env, the
// settings the operator stamps (its node ID, zone and pool quota, which
// sandboxd's own tests read: internal/config TestLoadKubepodQuota), and the
// cluster.env the setup container's join writes. $(POD_IP) is expanded as
// the kubelet does.
func podClusterEnvLoad(t *testing.T, rendered string) (config.Config, error) {
	t.Helper()
	env := workerEnv(t, rendered, "agent")
	stamped := map[string]string{
		"SB_NODE_ID": "aerolvm-general-abcde", "SB_NODE_NAME": "aerolvm-general-abcde", "SB_NODE_ROLE": "worker",
		"SB_NODE_ZONE": "z-a", "SB_CELL_ID": "1", "SB_UPGRADE_DRIVER": "operator",
		"SB_KUBEPOD_QUOTA_CPU": "4", "SB_KUBEPOD_QUOTA_MEMORY_MB": "8192",
		// cluster.env, as the join writes it (internal/nodejoin nodeenv.go
		// addressSettings, join.go).
		"SB_ENABLE_CLUSTER": "true", "SB_CLUSTER_TLS_DIR": "/etc/sandboxd/tls",
		"SB_BOOTSTRAP_PEERS":            "aerolvm-server-0.aerolvm-servers.aerolvm-system.svc:7001",
		"SB_API_ADVERTISE_URL":          "http://10.244.1.7:21212",
		"SB_GOSSIP_BIND_ADDR":           "0.0.0.0:7001",
		"SB_GOSSIP_ADVERTISE_ADDR":      "10.244.1.7:7001",
		"SB_CLUSTER_INTERNAL_LISTEN":    "0.0.0.0:7002",
		"SB_CLUSTER_INTERNAL_ADVERTISE": "https://10.244.1.7:7002",
		"SB_RAFT_DATA_DIR":              "/var/lib/sandboxd/raft",
		// The gossip key the join hands over (a stand-in here).
		"SB_GOSSIP_SECRET_KEY": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		// The shared credential key the join writes to
		// SB_CREDENTIAL_ENCRYPTION_KEY_PATH on the state volume, which the
		// setup container mounts.
		"SB_CREDENTIAL_ENCRYPTION_KEY": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		// The join's admin token fingerprint stands in for the token.
		"SB_PAT_TOKEN": "chart-test-pat",
	}
	for k, v := range stamped {
		env[k] = v
	}
	for k, v := range env {
		t.Setenv(k, strings.ReplaceAll(v, "$(POD_IP)", "10.244.1.7"))
	}
	return config.Load()
}

func TestChartPodModeInCluster(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, podClusterFlags...)
	if err != nil {
		t.Fatal(err)
	}
	spec := workerSpec(t, out)

	t.Run("the worker template passes Pod Security restricted", func(t *testing.T) {
		if bad := restrictedViolations(spec); len(bad) > 0 {
			t.Fatalf("the pod-mode worker breaks Pod Security restricted: %v", bad)
		}
		sysctls := fmt.Sprint(dig(spec, "securityContext")["sysctls"])
		if sysctls != "[map[name:net.ipv4.ip_unprivileged_port_start value:53]]" {
			t.Fatalf("sysctls %s: want only the unprivileged port start at 53", sysctls)
		}
		if spec["priorityClassName"] != "t-worker" || spec["serviceAccountName"] != "t-worker" || spec["automountServiceAccountToken"] != true {
			t.Fatalf("priority %v, service account %v, token %v", spec["priorityClassName"], spec["serviceAccountName"], spec["automountServiceAccountToken"])
		}
		for _, c := range spec["containers"].([]any) {
			if name := c.(map[string]any)["name"]; name != "agent" && name != "egress" {
				t.Fatalf("container %v: a pod-mode worker runs sandboxd and its egress gateway only", name)
			}
		}
	})

	t.Run("sandboxd starts as a pod-mode worker of the cluster", func(t *testing.T) {
		cfg, err := podClusterEnvLoad(t, out)
		if err != nil {
			t.Fatalf("sandboxd refuses the pod-mode worker the operator makes from the chart: %v", err)
		}
		k := cfg.Kubepod
		switch {
		case !cfg.PodMode() || !cfg.EnableCluster:
			t.Fatalf("pod mode %v, cluster %v", cfg.PodMode(), cfg.EnableCluster)
		case k.EgressService != "10.244.1.7" || k.EgressProxyPort != 15080 || !k.EgressEnforced || !cfg.PodEgress():
			t.Fatalf("egress gateway %s:%d (enforced %v); want this pod's own address, port 15080", k.EgressService, k.EgressProxyPort, k.EgressEnforced)
		case k.WorkerCAConfigMap != "aerolvm-worker-ca":
			t.Fatalf("worker CA ConfigMap %q, want the one the operator publishes (aerolvm-worker-ca)", k.WorkerCAConfigMap)
		case k.ClientCertFile != "/etc/sandboxd/tls/node.crt" || k.ClientKeyFile != "/etc/sandboxd/tls/node.key":
			t.Fatalf("certificate %s, %s; want the cluster node certificate", k.ClientCertFile, k.ClientKeyFile)
		case k.Namespace != "aerolvm-sandboxes" || cfg.NodeLabels["zone"] != "z-a":
			t.Fatalf("namespace %s, labels %v", k.Namespace, cfg.NodeLabels)
		}
	})

	t.Run("the egress gateway answers DNS on port 53 of the pod", func(t *testing.T) {
		for k, v := range workerEnv(t, out, "egress") {
			t.Setenv(k, v)
		}
		g, err := gatewayd.FromEnv()
		if err != nil {
			t.Fatalf("the gateway refuses the env the chart gives it: %v", err)
		}
		if !g.Explicit || g.ProxyPort != 15080 || g.DNSPort != 53 || g.ListenAddr.String() != "0.0.0.0" {
			t.Fatalf("gateway config: %+v", g)
		}
		var ports string
		for _, c := range spec["containers"].([]any) {
			if c.(map[string]any)["name"] == "egress" {
				ports = fmt.Sprint(c.(map[string]any)["ports"])
			}
		}
		for _, want := range []string{"containerPort:15080 name:egress-proxy protocol:TCP", "containerPort:53 name:egress-dns protocol:UDP",
			"containerPort:53 name:egress-dns-tcp protocol:TCP"} {
			if !strings.Contains(ports, want) {
				t.Errorf("egress container ports %s: no %s", ports, want)
			}
		}
	})

	t.Run("objects", func(t *testing.T) {
		docs := chartDocs(t, out)
		// Single mode's worker objects: none. The operator makes the
		// workers, each with its cluster certificate.
		for _, kn := range [][2]string{{"StatefulSet", "t"}, {"Service", "t-egress"}, {"Secret", "t-worker-cert"}, {"Secret", "t-worker-ca"}, {"ConfigMap", "t-worker-ca"}} {
			if chartObject(docs, kn[0], kn[1]) != nil {
				t.Errorf("%s %s rendered in cluster mode", kn[0], kn[1])
			}
		}
		ns := chartObject(docs, "Namespace", "aerolvm-workers")
		if fmt.Sprint(dig(ns, "metadata", "labels")["pod-security.kubernetes.io/enforce"]) != "restricted" {
			t.Errorf("worker namespace labels %v: want Pod Security restricted", dig(ns, "metadata", "labels"))
		}
		sa := chartObject(docs, "ServiceAccount", "t-worker")
		if dig(sa, "metadata")["namespace"] != "aerolvm-workers" {
			t.Errorf("worker service account in %v, want the worker namespace", dig(sa, "metadata")["namespace"])
		}
		for _, name := range []string{"t-worker"} {
			rb := findIn(docs, "RoleBinding", name, "aerolvm-sandboxes")
			if rb == nil || !strings.Contains(fmt.Sprint(rb["subjects"]), "namespace:aerolvm-workers") {
				t.Errorf("RoleBinding %s in the sandbox namespace: %v", name, rb)
			}
		}
		opRole := findIn(docs, "Role", "t-operator-sandboxes", "aerolvm-sandboxes")
		got := fmt.Sprint(opRole["rules"])
		for _, want := range []string{"resources:[pods] verbs:[get list delete]",
			// Get and update name the one CA ConfigMap; create cannot be
			// limited by name.
			"resourceNames:[aerolvm-worker-ca] resources:[configmaps] verbs:[get update]",
			"resources:[configmaps] verbs:[create]",
			"resources:[networkpolicies] verbs:[get list create update delete]"} {
			if !strings.Contains(got, want) {
				t.Errorf("operator's rights in the sandbox namespace %s: no %s", got, want)
			}
		}
		if strings.Contains(got, "watch") || strings.Contains(got, "resources:[configmaps] verbs:[get create update]") {
			t.Errorf("operator's rights in the sandbox namespace: %s", got)
		}
		dep := fmt.Sprint(chartObject(docs, "Deployment", "t-operator"))
		if !strings.Contains(dep, "--sandbox-namespace=aerolvm-sandboxes") || !strings.Contains(dep, "--sandbox-gateway-policies") {
			t.Error("the operator is not told the sandbox namespace, or to make the gateway policies")
		}
		// No rule to any worker: the operator's per-worker policy is the
		// only way to a gateway, and only to the sandbox's own worker.
		np := findIn(docs, "NetworkPolicy", "t-sandboxes", "aerolvm-sandboxes")
		if egress, ok := dig(np, "spec")["egress"].([]any); !ok || len(egress) != 0 {
			t.Errorf("sandbox egress %v: want none in cluster mode", dig(np, "spec")["egress"])
		}
		if types := fmt.Sprint(dig(np, "spec")["policyTypes"]); types != "[Ingress Egress]" {
			t.Errorf("sandbox policy types %s: want Ingress and Egress", types)
		}
		wi := findIn(docs, "NetworkPolicy", "t-worker-ingress", "aerolvm-workers")
		if in := fmt.Sprint(dig(wi, "spec")["ingress"]); !strings.Contains(in, "kubernetes.io/metadata.name:aerolvm-sandboxes") || !strings.Contains(in, "port:53 protocol:UDP") {
			t.Errorf("worker ingress %s: the sandbox pods cannot reach their gateway", in)
		}
		if findIn(docs, "NetworkPolicy", "t-worker-egress", "aerolvm-workers") != nil {
			t.Error("the default install's worker egress policy rendered in pod mode: the worker could not reach the API server")
		}
		for _, name := range []string{"t-server-ingress", "t-gateway-ingress", "t-operator-ingress"} {
			if chartObject(docs, "NetworkPolicy", name) == nil {
				t.Errorf("cluster policy %s missing in pod mode", name)
			}
		}
		// NetworkPolicies off: no gateway policies, and no right to make one.
		off, err := renderChart(helm, append(slices.Clone(podClusterFlags), "--set", "networkPolicy.enabled=false", "--set", "worker.blockPrivateByDefault=false")...)
		if err != nil {
			t.Fatal(err)
		}
		offDocs := chartDocs(t, off)
		if dep := fmt.Sprint(chartObject(offDocs, "Deployment", "t-operator")); strings.Contains(dep, "--sandbox-gateway-policies") {
			t.Error("networkPolicy.enabled=false: the operator still makes gateway policies")
		}
		if got := fmt.Sprint(findIn(offDocs, "Role", "t-operator-sandboxes", "aerolvm-sandboxes")["rules"]); strings.Contains(got, "networkpolicies") {
			t.Errorf("networkPolicy.enabled=false: the operator may still write NetworkPolicies: %s", got)
		}
		ac := chartObject(docs, "AerolCluster", "aerolvm")
		if pools := fmt.Sprint(dig(ac, "spec")["workerPools"]); !strings.Contains(pools, "quota:map[cpu:4 memoryGiB:8]") {
			t.Errorf("worker pools %s: no quota", pools)
		}
	})
}

// findIn is the object of kind named name in namespace ns, or nil.
func findIn(docs []map[string]any, kind, name, ns string) map[string]any {
	for _, d := range docs {
		m := dig(d, "metadata")
		if d["kind"] == kind && m["name"] == name && m["namespace"] == ns {
			return d
		}
	}
	return nil
}

// Single mode's gateway Service sends to the worker pod whatever its
// readiness: the pod is ready only while sandboxd answers /ready, and a
// sandboxd restart left every sandbox pod with no gateway (M4 PR 10).
func TestChartPodModeGatewayServiceIgnoresReadiness(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, podFlags...)
	if err != nil {
		t.Fatal(err)
	}
	svc := chartObject(chartDocs(t, out), "Service", "t-egress")
	if dig(svc, "spec")["publishNotReadyAddresses"] != true {
		t.Fatalf("gateway Service spec %v: publishNotReadyAddresses not true", dig(svc, "spec"))
	}
}
