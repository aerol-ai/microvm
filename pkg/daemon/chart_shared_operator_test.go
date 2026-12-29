package daemon

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// One shared operator for all trial cells (#1900, Phase 6 item 6): a
// release with cluster.operator.scope cluster is the operator alone, and a
// trial cell it runs is a release with cluster.operator.enabled false.

// hostedTrialFlags are a trial cell that a shared operator runs.
var hostedTrialFlags = []string{"--set", "mode=cluster", "--set", "cluster.zones={z-a,z-b,z-c}",
	"--set", "cluster.orchestrator.controlOnly.enabled=true", "--set", "identity.enabled=true",
	"--set", "cluster.servers.count=1",
	"--set", "cluster.orchestrator.controlOnly.trial.maxSandboxes=50", "--set", "cluster.orchestrator.controlOnly.trial.maxWorkers=2",
	"--set", "cluster.operator.enabled=false", "--set", "cluster.operator.sharedNamespace=aerolvm-trials"}

// sharedOperatorFlags are the shared operator's release.
var sharedOperatorFlags = []string{"--set", "mode=cluster", "--set", "cluster.operator.scope=cluster"}

// objectNames are kind/name of each object in docs.
func objectNames(docs []map[string]any) []string {
	var out []string
	for _, d := range docs {
		out = append(out, fmt.Sprintf("%s/%s", d["kind"], dig(d, "metadata")["name"]))
	}
	return out
}

// containerArgs are the args of the first container of a Deployment.
func containerArgs(t *testing.T, d map[string]any) []string {
	t.Helper()
	cs, _ := dig(d, "spec", "template", "spec")["containers"].([]any)
	if len(cs) == 0 {
		t.Fatalf("no containers in %v", dig(d, "metadata")["name"])
	}
	var out []string
	for _, a := range cs[0].(map[string]any)["args"].([]any) {
		out = append(out, fmt.Sprint(a))
	}
	return out
}

// The shared operator's release: the operator with --watch-all-namespaces
// and its cell settings, cluster-wide rights over the cells, a lease in its
// own namespace, webhooks on the namespaces labeled for trial cells, and
// no cell of its own.
func TestChartSharedOperator(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, append(slices.Clone(sharedOperatorFlags), "--set", "cluster.operator.cellRelease=trial-cells",
		"--set", "cluster.operator.clusterConcurrency=8", "--set", "cluster.operator.clusterResync=45s")...)
	if err != nil {
		t.Fatal(err)
	}
	docs := chartDocs(t, out)
	for _, kind := range []string{"AerolCluster", "PriorityClass", "Namespace", "PodDisruptionBudget"} {
		if got := chartKinds(docs, kind); len(got) != 0 {
			t.Errorf("a shared operator's release renders %d %s: it makes no cell", len(got), kind)
		}
	}
	for _, name := range objectNames(docs) {
		if strings.HasSuffix(name, "-pod-templates") || (strings.HasPrefix(name, "NetworkPolicy/") && name != "NetworkPolicy/t-operator-ingress") {
			t.Errorf("a shared operator's release renders %s: it makes no cell", name)
		}
	}
	dep := chartObject(docs, "Deployment", "t-operator")
	if dep == nil {
		t.Fatal("no operator Deployment")
	}
	args := containerArgs(t, dep)
	for _, want := range []string{"--namespace=aerolvm-system", "--watch-all-namespaces", "--cluster-concurrency=8", "--cluster-resync=45s", "--pod-templates=trial-cells-pod-templates"} {
		if !slices.Contains(args, want) {
			t.Errorf("operator args %v lack %s", args, want)
		}
	}
	if slices.ContainsFunc(args, func(a string) bool {
		return strings.HasPrefix(a, "--worker-namespace") || strings.HasPrefix(a, "--sandbox-")
	}) {
		t.Errorf("operator args %v: a shared operator refuses worker and sandbox namespaces", args)
	}
	cells := chartObject(docs, "ClusterRole", "t-operator-cells")
	bind := chartObject(docs, "ClusterRoleBinding", "t-operator-cells")
	if cells == nil || bind == nil || dig(bind, "roleRef")["name"] != "t-operator-cells" {
		t.Fatalf("the cells' ClusterRole %v, binding %v", cells != nil, bind)
	}
	if subj, _ := bind["subjects"].([]any); len(subj) != 1 || subj[0].(map[string]any)["name"] != "t-operator" || subj[0].(map[string]any)["namespace"] != "aerolvm-system" {
		t.Errorf("the cells' ClusterRole is bound to %v", bind["subjects"])
	}
	// Its own namespace: the lease alone. No worker namespace.
	for _, r := range chartKinds(docs, "Role") {
		ns, name := dig(r, "metadata")["namespace"], dig(r, "metadata")["name"]
		switch {
		case name == "t-operator":
			rules, _ := r["rules"].([]any)
			if ns != "aerolvm-system" || len(rules) != 1 || !reflect.DeepEqual(rules[0].(map[string]any)["resources"], []any{"leases"}) {
				t.Errorf("the operator's own Role: namespace %v, rules %v; want the lease alone", ns, rules)
			}
		case ns != "aerolvm-system" && ns != "default":
			t.Errorf("Role %v in %v: a shared operator has no worker namespace", name, ns)
		}
	}
	whs := chartKinds(docs, "ValidatingWebhookConfiguration")
	if len(whs) != 2 {
		t.Fatalf("%d webhook configurations, want the pod guard and the cluster names", len(whs))
	}
	for _, wh := range whs {
		for _, h := range wh["webhooks"].([]any) {
			sel := dig(h.(map[string]any), "namespaceSelector", "matchLabels")
			if !reflect.DeepEqual(sel, map[string]any{"aerolvm.io/trial-cell": "true"}) {
				t.Errorf("webhook %v matches namespaces %v, want the trial-cell label", h.(map[string]any)["name"], sel)
			}
		}
	}
}

// A trial cell that a shared operator runs: its AerolCluster and pod
// templates, and nothing of an operator (no Deployment, account, rights,
// webhooks or CRD-upgrade Job). No worker namespace or PriorityClass,
// which every trial release in the Kubernetes cluster would make again.
// Its servers let the shared operator's pods in on the API port. The same
// cell with its own operator renders those as before.
func TestChartHostedTrialCell(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, hostedTrialFlags...)
	if err != nil {
		t.Fatal(err)
	}
	docs := chartDocs(t, out)
	if chartObject(docs, "AerolCluster", "aerolvm") == nil || chartObject(docs, "ConfigMap", "t-pod-templates") == nil {
		t.Fatalf("a hosted trial cell renders %v: want its AerolCluster and pod templates", objectNames(docs))
	}
	for _, kind := range []string{"Deployment", "Job", "ServiceAccount", "ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding",
		"ValidatingWebhookConfiguration", "Certificate", "Issuer", "Service", "PriorityClass", "Namespace", "PodDisruptionBudget"} {
		if got := chartKinds(docs, kind); len(got) != 0 {
			t.Errorf("a hosted trial cell renders %s %v", kind, objectNames(got))
		}
	}
	if chartObject(docs, "NetworkPolicy", "t-operator-ingress") != nil {
		t.Error("a hosted trial cell renders a policy for an operator it does not have")
	}
	// Every trial cell is a release of the same name: an object outside its
	// own namespace would be made by each of them, and Helm refuses the
	// second. Its workers' policies were such objects, and it has no
	// workers here.
	for _, d := range docs {
		if ns, _ := dig(d, "metadata")["namespace"].(string); ns != "" && ns != "aerolvm-system" {
			t.Errorf("a hosted trial cell renders %s/%v in namespace %s, outside its own", d["kind"], dig(d, "metadata")["name"], ns)
		}
	}
	if !lets(t, chartObject(docs, "NetworkPolicy", "t-server-ingress"), "aerolvm-trials") {
		t.Error("the servers do not let the shared operator in on 21212")
	}

	// The same cell with its own operator; sharedNamespace set too, which
	// it then ignores.
	own, err := renderChart(helm, slices.Concat(hostedTrialFlags[:len(hostedTrialFlags)-4], hostedTrialFlags[len(hostedTrialFlags)-2:])...)
	if err != nil {
		t.Fatal(err)
	}
	docs = chartDocs(t, own)
	for _, o := range []string{"Deployment/t-operator", "PriorityClass/t-worker", "Namespace/aerolvm-workers", "Job/t-crd-upgrade", "NetworkPolicy/t-worker-ingress", "NetworkPolicy/t-worker-egress"} {
		if !slices.Contains(objectNames(docs), o) {
			t.Errorf("the cell with its own operator does not render %s", o)
		}
	}
	if lets(t, chartObject(docs, "NetworkPolicy", "t-server-ingress"), "aerolvm-trials") {
		t.Error("the cell with its own operator lets another namespace's operator in")
	}
}

// lets reports whether policy has an ingress rule from operator pods in
// namespace ns on the API port.
func lets(t *testing.T, policy map[string]any, ns string) bool {
	t.Helper()
	if policy == nil {
		t.Fatal("no policy")
	}
	rules, _ := dig(policy, "spec")["ingress"].([]any)
	for _, r := range rules {
		rule := r.(map[string]any)
		from, _ := rule["from"].([]any)
		ports, _ := rule["ports"].([]any)
		if len(from) != 1 || len(ports) != 1 || fmt.Sprint(ports[0].(map[string]any)["port"]) != "21212" {
			continue
		}
		peer := from[0].(map[string]any)
		if dig(peer, "namespaceSelector", "matchLabels")["kubernetes.io/metadata.name"] == ns &&
			dig(peer, "podSelector", "matchLabels")["app.kubernetes.io/component"] == "operator" {
			return true
		}
	}
	return false
}

// Each shape that cannot work is refused, with what to change.
func TestChartOperatorShapeRefusals(t *testing.T) {
	helm := chartHelm(t)
	for _, tc := range []struct {
		name  string
		flags []string
		want  string
	}{
		{"an unknown scope", append(slices.Clone(sharedOperatorFlags), "--set", "cluster.operator.scope=all"), `cluster.operator.scope is namespace or cluster, got "all"`},
		{"a shared operator in pod mode", slices.Concat(sharedOperatorFlags, podFlags), "install.mode pod needs an operator of the cell's own"},
		{"a cell release that is no release name", append(slices.Clone(sharedOperatorFlags), "--set", "cluster.operator.cellRelease=Trial_1"), "cluster.operator.cellRelease must be"},
		{"a cell release too long", append(slices.Clone(sharedOperatorFlags), "--set", "cluster.operator.cellRelease="+strings.Repeat("a", 54)), "cluster.operator.cellRelease must be"},
		{"no cell workers", append(slices.Clone(sharedOperatorFlags), "--set", "cluster.operator.clusterConcurrency=0"), "clusterConcurrency must be 1 or more"},
		{"off, and the shared operator itself", append(slices.Clone(sharedOperatorFlags), "--set", "cluster.operator.enabled=false"), "set one or the other"},
		{"off, not a trial", slices.Concat(chartClusterFlags, []string{"--set", "cluster.operator.enabled=false", "--set", "cluster.operator.sharedNamespace=aerolvm-trials"}), "only for a control-only trial cell"},
		{"off, with no shared operator named", hostedTrialFlags[:len(hostedTrialFlags)-2], "needs cluster.operator.sharedNamespace"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := renderChart(helm, tc.flags...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("render: %v, want a refusal with %q", err, tc.want)
			}
		})
	}
}

// A release from before these settings has none of them in its values
// (helm upgrade --reuse-values): it keeps its own operator, as before. A
// value set to null is gone from the values, as such a release's are.
func TestChartOperatorShapeKeysMissing(t *testing.T) {
	helm := chartHelm(t)
	want, err := renderChart(helm, chartClusterFlags...)
	if err != nil {
		t.Fatal(err)
	}
	var gone []string
	for _, k := range []string{"enabled", "sharedNamespace", "scope", "cellRelease", "clusterConcurrency", "clusterResync"} {
		gone = append(gone, "--set", "cluster.operator."+k+"=null")
	}
	got, err := renderChart(helm, slices.Concat(chartClusterFlags, gone)...)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Error("a release whose values lack the operator's shape renders otherwise than the default")
	}
}
