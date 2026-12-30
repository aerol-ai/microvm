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
// own namespace, the cluster-names webhook on the namespaces labeled for
// trial cells (no pod guard: a trial has no workers), its rate limit and
// size, and no cell of its own.
func TestChartSharedOperator(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, append(slices.Clone(sharedOperatorFlags), "--set", "cluster.operator.clusterConcurrency=8", "--set", "cluster.operator.clusterResync=45s",
		"--set", "cluster.operator.clusterAPIQPS=30", "--set", "cluster.operator.clusterAPIBurst=70")...)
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
	for _, want := range []string{"--namespace=aerolvm-system", "--watch-all-namespaces", "--cluster-concurrency=8", "--cluster-resync=45s", "--kube-api-qps=30", "--kube-api-burst=70"} {
		if !slices.Contains(args, want) {
			t.Errorf("operator args %v lack %s", args, want)
		}
	}
	if slices.ContainsFunc(args, func(a string) bool {
		return strings.HasPrefix(a, "--worker-namespace") || strings.HasPrefix(a, "--sandbox-") || strings.HasPrefix(a, "--pod-templates")
	}) {
		t.Errorf("operator args %v: a shared operator refuses worker and sandbox namespaces, and takes each cell's pod templates from its namespace's label", args)
	}
	res := dig(dep, "spec", "template", "spec")["containers"].([]any)[0].(map[string]any)["resources"]
	if want := map[string]any{"requests": map[string]any{"cpu": "250m", "memory": "256Mi"}, "limits": map[string]any{"cpu": "1", "memory": "512Mi"}}; !reflect.DeepEqual(res, want) {
		t.Errorf("the shared operator's resources %v, want clusterResources %v", res, want)
	}
	cells := chartObject(docs, "ClusterRole", "t-operator-cells")
	bind := chartObject(docs, "ClusterRoleBinding", "t-operator-cells")
	if cells == nil || bind == nil || dig(bind, "roleRef")["name"] != "t-operator-cells" {
		t.Fatalf("the cells' ClusterRole %v, binding %v", cells != nil, bind)
	}
	if subj, _ := bind["subjects"].([]any); len(subj) != 1 || subj[0].(map[string]any)["name"] != "t-operator" || subj[0].(map[string]any)["namespace"] != "aerolvm-system" {
		t.Errorf("the cells' ClusterRole is bound to %v", bind["subjects"])
	}
	// #2670 review, r3: no Secrets in any ClusterRole a ClusterRoleBinding
	// names. They come from the trial Secrets ClusterRole, which none
	// names: a RoleBinding in each trial namespace binds it.
	secretRole := chartObject(docs, "ClusterRole", "t-operator-trial-secrets")
	if secretRole == nil {
		t.Fatal("no trial Secrets ClusterRole")
	}
	if want := []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"},
		"verbs": []any{"get", "list", "watch", "create", "update", "patch", "delete"}}}; !reflect.DeepEqual(secretRole["rules"], want) {
		t.Errorf("the trial Secrets ClusterRole's rules %v, want Secrets alone", secretRole["rules"])
	}
	boundRoles := map[any]bool{}
	for _, b := range chartKinds(docs, "ClusterRoleBinding") {
		boundRoles[dig(b, "roleRef")["name"]] = true
	}
	if boundRoles["t-operator-trial-secrets"] {
		t.Error("a ClusterRoleBinding names the trial Secrets ClusterRole: the operator would hold every Secret")
	}
	for _, r := range append(chartKinds(docs, "ClusterRole"), chartKinds(docs, "Role")...) {
		name := dig(r, "metadata")["name"]
		if name == "t-operator-trial-secrets" || (r["kind"] == "ClusterRole" && !boundRoles[name]) {
			continue
		}
		for _, rule := range r["rules"].([]any) {
			if slices.Contains(rule.(map[string]any)["resources"].([]any), any("secrets")) {
				t.Errorf("%v %v grants Secrets beyond the trial namespaces", r["kind"], name)
			}
		}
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
	// No pod guard (#2656 review, P3-4): a shared operator does not
	// register its handler, so the API server would get a 404 on every
	// worker pod delete, and failurePolicy Ignore would hide it. Nor any
	// mutating webhook.
	if chartObject(docs, "ValidatingWebhookConfiguration", "t-operator-worker-pod-guard") != nil || len(chartKinds(docs, "MutatingWebhookConfiguration")) != 0 {
		t.Error("a shared operator's release renders the worker pod guard or a mutating webhook")
	}
	whs := chartKinds(docs, "ValidatingWebhookConfiguration")
	if len(whs) != 1 || dig(whs[0], "metadata")["name"] != "t-operator-cluster-names" {
		t.Fatalf("webhook configurations %v, want the cluster names alone", objectNames(whs))
	}
	for _, wh := range whs {
		for _, h := range wh["webhooks"].([]any) {
			sel := dig(h.(map[string]any), "namespaceSelector", "matchLabels")
			if !reflect.DeepEqual(sel, map[string]any{"aerolvm.io/trial-cell": "true"}) {
				t.Errorf("webhook %v matches namespaces %v, want the trial-cell label", h.(map[string]any)["name"], sel)
			}
		}
	}
	// Go's soft memory limit, from the container's limit (main.go).
	c0 := dig(dep, "spec", "template", "spec")["containers"].([]any)[0].(map[string]any)
	env, _ := c0["env"].([]any)
	if len(env) != 1 || !reflect.DeepEqual(env[0], map[string]any{"name": "AEROLVM_MEMORY_LIMIT",
		"valueFrom": map[string]any{"resourceFieldRef": map[string]any{"containerName": "operator", "resource": "limits.memory"}}}) {
		t.Errorf("the shared operator's env %v, want AEROLVM_MEMORY_LIMIT from limits.memory", env)
	}
	// No Karpenter NodeClaims (#2670 review, P3-1): a shared operator has
	// no workers, whose machines are the only ones it would retire.
	for _, r := range chartKinds(docs, "ClusterRole") {
		for _, rule := range r["rules"].([]any) {
			if slices.Contains(rule.(map[string]any)["resources"].([]any), any("nodeclaims")) {
				t.Errorf("ClusterRole %v grants NodeClaims", dig(r, "metadata")["name"])
			}
		}
	}
	checkTrialFence(t, docs, "aerolvm-system", "t-operator")
}

// checkTrialFence checks the shared operator's fence (#2670 review, P2-3):
// an admission policy, bound to deny, that refuses the operator's account
// (and only it) every write to the kinds it may write, in a namespace not
// labeled aerolvm.io/trial-cell=true, and a pod of its as any account but
// a trial server's. What CEL then does with a request, kind run by kind
// run, is integration-tests/k8s/trial-cells.sh's step 8.
func checkTrialFence(t *testing.T, docs []map[string]any, ns, op string) {
	t.Helper()
	name := op + "-trial-cells-only"
	vap := chartObject(docs, "ValidatingAdmissionPolicy", name)
	bind := chartObject(docs, "ValidatingAdmissionPolicyBinding", name)
	if vap == nil || bind == nil {
		t.Fatalf("no fence: policy %v, binding %v", vap != nil, bind != nil)
	}
	if spec := dig(bind, "spec"); spec["policyName"] != name || !reflect.DeepEqual(spec["validationActions"], []any{"Deny"}) || spec["paramRef"] != nil || spec["matchResources"] != nil {
		t.Errorf("the fence's binding %v, want %s, Deny, for every namespace", spec, name)
	}
	spec := dig(vap, "spec")
	if spec["failurePolicy"] != "Fail" {
		t.Errorf("the fence's failurePolicy %v, want Fail", spec["failurePolicy"])
	}
	if sel := dig(vap, "spec", "matchConstraints")["namespaceSelector"]; sel != nil {
		t.Errorf("the fence matches namespaces %v: it must see every namespace", sel)
	}
	// Every kind the operator's ClusterRoles let it write, with every
	// subresource but the cells' own status, under all three write verbs.
	covered := map[string]bool{}
	for _, rr := range dig(vap, "spec", "matchConstraints")["resourceRules"].([]any) {
		rule := rr.(map[string]any)
		if !reflect.DeepEqual(rule["operations"], []any{"CREATE", "UPDATE", "DELETE"}) || !reflect.DeepEqual(rule["apiVersions"], []any{"*"}) {
			t.Errorf("fence rule %v: want CREATE, UPDATE and DELETE on every version", rule)
		}
		for _, g := range rule["apiGroups"].([]any) {
			for _, r := range rule["resources"].([]any) {
				covered[fmt.Sprint(g)+"/"+fmt.Sprint(r)] = true
			}
		}
	}
	// The ClusterRoles bound to the operator's account (not the CRD-upgrade
	// Job's).
	bound := map[any]bool{}
	for _, b := range chartKinds(docs, "ClusterRoleBinding") {
		for _, s := range b["subjects"].([]any) {
			if s.(map[string]any)["name"] == op {
				bound[dig(b, "roleRef")["name"]] = true
			}
		}
	}
	for _, r := range chartKinds(docs, "ClusterRole") {
		if !bound[dig(r, "metadata")["name"]] {
			continue
		}
		for _, rr := range r["rules"].([]any) {
			rule := rr.(map[string]any)
			writes := slices.ContainsFunc(rule["verbs"].([]any), func(v any) bool {
				return slices.Contains([]string{"create", "update", "patch", "delete", "deletecollection", "*"}, fmt.Sprint(v))
			})
			if !writes {
				continue
			}
			for _, g := range rule["apiGroups"].([]any) {
				for _, res := range rule["resources"].([]any) {
					gr := fmt.Sprint(g) + "/" + fmt.Sprint(res)
					main := fmt.Sprint(g) + "/" + strings.Split(fmt.Sprint(res), "/")[0]
					switch {
					case gr == "authentication.k8s.io/tokenreviews":
						// A TokenReview changes nothing.
					case !covered[gr] && !covered[main+"/*"]:
						t.Errorf("ClusterRole %v lets the shared operator write %s, which the fence does not cover", dig(r, "metadata")["name"], gr)
					}
				}
			}
		}
	}
	for _, want := range []string{"/pods", "/pods/*", "/secrets", "/services", "/configmaps", "/persistentvolumeclaims", "/events", "aerolvm.io/aerolclusters", "aerolvm.io/aerolclusters/*", "aerolvm.io/aerolnodes", "aerolvm.io/aerolnodes/*"} {
		if !covered[want] {
			t.Errorf("the fence does not cover %s", want)
		}
	}
	conds, _ := spec["matchConditions"].([]any)
	if len(conds) != 1 || conds[0].(map[string]any)["expression"] != fmt.Sprintf("request.userInfo.username == 'system:serviceaccount:%s:%s'", ns, op) {
		t.Errorf("the fence matches %v, want the shared operator's account alone", conds)
	}
	vals, _ := spec["validations"].([]any)
	if len(vals) != 4 {
		t.Fatalf("fence validations %v, want the namespace label, the pod's account, Pod Security and external IPs", vals)
	}
	label := vals[0].(map[string]any)["expression"].(string)
	if !strings.Contains(label, "namespaceObject.metadata.labels['aerolvm.io/trial-cell'] == 'true'") {
		t.Errorf("the fence's namespace check %q", label)
	}
	// The account is the release's that the namespace names, as the
	// chart names it (trunc 50 | trimSuffix "-"): no label, no pod.
	vars, _ := spec["variables"].([]any)
	wantVars := []string{
		"has(namespaceObject.metadata.labels) && 'aerolvm.io/trial-release' in namespaceObject.metadata.labels ? namespaceObject.metadata.labels['aerolvm.io/trial-release'] : ''",
		"size(variables.release) > 50 ? variables.release.substring(0, 50) : variables.release",
		"(variables.cut.endsWith('-') ? variables.cut.substring(0, size(variables.cut) - 1) : variables.cut) + '-node'",
	}
	if len(vars) != len(wantVars) {
		t.Fatalf("fence variables %v, want release, cut and nodeAccount", vars)
	}
	for i, name := range []string{"release", "cut", "nodeAccount"} {
		v := vars[i].(map[string]any)
		if v["name"] != name || v["expression"] != wantVars[i] {
			t.Errorf("fence variable %d is %v, want %s = %s", i, v, name, wantVars[i])
		}
	}
	sa := vals[1].(map[string]any)["expression"].(string)
	if !strings.Contains(sa, "(variables.release != '' && (!has(object.spec.serviceAccountName) || object.spec.serviceAccountName in ['default', variables.nodeAccount]))") || !strings.Contains(sa, "request.operation != 'CREATE'") {
		t.Errorf("the fence's account check %q, want default or the namespace's release's node account on a pod's create, and no pod without the label", sa)
	}
	// #2670 review, P3-2: an absent subResource is no key, so the rule
	// reads it through has() and answers with its own message.
	if !strings.Contains(sa, "(has(request.subResource) && request.subResource != '')") {
		t.Errorf("the fence's account check %q reads request.subResource without has()", sa)
	}
	// P3-1: pod writes only where Pod Security restricted is enforced, and
	// no Service with external IPs.
	if pss := vals[2].(map[string]any)["expression"].(string); !strings.Contains(pss, "request.resource.resource != 'pods' || request.operation == 'DELETE'") ||
		!strings.Contains(pss, "namespaceObject.metadata.labels['pod-security.kubernetes.io/enforce'] == 'restricted'") {
		t.Errorf("the fence's Pod Security check %q", pss)
	}
	if ext := vals[3].(map[string]any)["expression"].(string); ext != "request.resource.resource != 'services' || request.operation == 'DELETE' || !has(object.spec.externalIPs) || size(object.spec.externalIPs) == 0" {
		t.Errorf("the fence's external IP check %q", ext)
	}
	for _, v := range vals {
		if v.(map[string]any)["reason"] != "Forbidden" {
			t.Errorf("fence validation %v: want reason Forbidden", v)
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

	// The same cell handed to an operator of its own (trial to paid):
	// sharedNamespace kept, enabled true. Its operator, with its own
	// namespace as the worker namespace; still nothing of workers and no
	// CRD-upgrade Job (the shared operator's release keeps the CRDs).
	own, err := renderChart(helm, slices.Concat(hostedTrialFlags[:len(hostedTrialFlags)-4], hostedTrialFlags[len(hostedTrialFlags)-2:])...)
	if err != nil {
		t.Fatal(err)
	}
	docs = chartDocs(t, own)
	for _, o := range []string{"Deployment/t-operator", "ClusterRole/t-operator-aerolvm-system", "ClusterRoleBinding/t-operator-aerolvm-system",
		"Role/t-operator-api-server-aerolvm-system", "RoleBinding/t-operator-api-server-aerolvm-system",
		"ValidatingWebhookConfiguration/t-operator-cluster-names-aerolvm-system", "NetworkPolicy/t-operator-ingress"} {
		if !slices.Contains(objectNames(docs), o) {
			t.Errorf("the cell with its own operator does not render %s: %v", o, objectNames(docs))
		}
	}
	for _, kind := range []string{"PriorityClass", "Namespace", "PodDisruptionBudget", "Job"} {
		if got := chartKinds(docs, kind); len(got) != 0 {
			t.Errorf("the handed-off cell renders %s %v", kind, objectNames(got))
		}
	}
	if slices.ContainsFunc(objectNames(docs), func(n string) bool { return strings.Contains(n, "worker") }) {
		t.Errorf("the handed-off cell renders worker objects: %v", objectNames(docs))
	}
	if args := containerArgs(t, chartObject(docs, "Deployment", "t-operator")); !slices.Contains(args, "--worker-namespace=aerolvm-system") {
		t.Errorf("the handed-off cell's operator args %v: want its own namespace as the worker namespace", args)
	}
	// Its workers are remote: no Karpenter NodeClaims to retire here
	// (#2670 review, P3-1).
	if rules := chartObject(docs, "ClusterRole", "t-operator-aerolvm-system")["rules"].([]any); slices.ContainsFunc(rules, func(r any) bool {
		return slices.Contains(r.(map[string]any)["resources"].([]any), any("nodeclaims"))
	}) {
		t.Error("the handed-off cell's operator may delete NodeClaims")
	}
	// Nor the fence: it holds the shared operator alone.
	if len(chartKinds(docs, "ValidatingAdmissionPolicy")) != 0 {
		t.Error("the handed-off cell renders an admission policy")
	}
	if lets(t, chartObject(docs, "NetworkPolicy", "t-server-ingress"), "aerolvm-trials") {
		t.Error("the cell with its own operator lets another namespace's operator in")
	}
}

// Every cell of a trial Kubernetes cluster is a release of one name, each
// in a namespace of its own, and Helm refuses a second release's object of
// the same kind, namespace and name. So two cells, each run by the shared
// operator or handed to an operator of its own, render no such object in
// common.
func TestChartHostedCellsDoNotClash(t *testing.T) {
	helm := chartHelm(t)
	own := slices.Concat(hostedTrialFlags[:len(hostedTrialFlags)-4], hostedTrialFlags[len(hostedTrialFlags)-2:])
	render := func(ns string, flags []string) map[string]bool {
		out, err := renderChart(helm, append(slices.Clone(flags), "--namespace", ns)...)
		if err != nil {
			t.Fatal(err)
		}
		keys := map[string]bool{}
		for _, d := range chartDocs(t, out) {
			objNS, _ := dig(d, "metadata")["namespace"].(string)
			if objNS == "" {
				// helm template leaves a namespaced object's namespace out
				// when it is the release's: kind and name say which.
				objNS = ns
				if clusterScoped[fmt.Sprint(d["kind"])] {
					objNS = "(cluster)"
				}
			}
			keys[fmt.Sprintf("%s %s/%v", d["kind"], objNS, dig(d, "metadata")["name"])] = true
		}
		return keys
	}
	for _, a := range [][]string{hostedTrialFlags, own} {
		for _, b := range [][]string{hostedTrialFlags, own} {
			ka, kb := render("trial-a", a), render("trial-b", b)
			for k := range ka {
				if kb[k] {
					t.Errorf("cells in trial-a and trial-b both render %s", k)
				}
			}
		}
	}
}

// clusterScoped are the kinds the chart renders that have no namespace.
var clusterScoped = map[string]bool{"ClusterRole": true, "ClusterRoleBinding": true, "PriorityClass": true, "Namespace": true,
	"ValidatingWebhookConfiguration": true, "MutatingWebhookConfiguration": true, "CustomResourceDefinition": true}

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
		// The release is the namespace's label's now: an upgrade that
		// keeps the old value says so, not a silent fence for one name.
		{"the old cell release", append(slices.Clone(sharedOperatorFlags), "--set", "cluster.operator.cellRelease=trial"), "cluster.operator.cellRelease is gone"},
		{"no cell workers", append(slices.Clone(sharedOperatorFlags), "--set", "cluster.operator.clusterConcurrency=0"), "clusterConcurrency must be 1 or more"},
		{"off, and the shared operator itself", append(slices.Clone(sharedOperatorFlags), "--set", "cluster.operator.enabled=false"), "set one or the other"},
		{"off, not a trial", slices.Concat(chartClusterFlags, []string{"--set", "cluster.operator.enabled=false", "--set", "cluster.operator.sharedNamespace=aerolvm-trials"}), "only for a control-only trial cell"},
		{"off, with no shared operator named", hostedTrialFlags[:len(hostedTrialFlags)-2], "needs cluster.operator.sharedNamespace"},
		// The shared operator holds no CronJob rights, so it makes no backup
		// schedule: a cell of its asking for one is refused at install.
		{"off, with backups", slices.Concat(hostedTrialFlags, []string{"--set", "cluster.backup.enabled=true", "--set", "cluster.backup.schedule=0 * * * *",
			"--set", "cluster.backup.bucket=b", "--set", "cluster.backup.region=eu-west-1", "--set", "cluster.backup.kmsKeyID=k"}), "cluster.backup needs an operator of the cell's own"},
		{"handed off, not control-only", slices.Concat(chartClusterFlags, []string{"--set", "cluster.operator.sharedNamespace=aerolvm-trials"}), "keep it control-only"},
		{"a negative rate limit", append(slices.Clone(sharedOperatorFlags), "--set", "cluster.operator.clusterAPIQPS=-1"), "clusterAPIQPS and clusterAPIBurst must be 0 or more"},
		{"a negative burst", append(slices.Clone(sharedOperatorFlags), "--set", "cluster.operator.clusterAPIBurst=-1"), "clusterAPIQPS and clusterAPIBurst must be 0 or more"},

		// The fence is a ValidatingAdmissionPolicy (admissionregistration.k8s.io/v1, Kubernetes 1.30).
		{"a cluster without ValidatingAdmissionPolicy", append(slices.Clone(sharedOperatorFlags), "--api-versions", "apps/v1/StatefulSet"), "Kubernetes 1.30 or later"},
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
	for _, k := range []string{"enabled", "sharedNamespace", "scope", "clusterConcurrency", "clusterResync", "clusterAPIQPS", "clusterAPIBurst", "clusterResources"} {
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
