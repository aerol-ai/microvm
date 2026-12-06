package main

import (
	"context"
	"strings"
	"testing"
)

// The sandbox namespace in the pod-mode fixtures.
const k8sSandboxNS = "aerolvm-sandboxes"

// k8sPodWorkerJSON is a pod-mode worker pod as the chart (single mode) or
// the operator (cluster mode) makes it: no privileged container, its own
// account's token, the worker certificate by key, sandboxd in agent and the
// egress gateway, whose DNS port is dns.
func k8sPodWorkerJSON(name, labels, dns, podIP string) string {
	return `{"metadata":{"name":"` + name + `","labels":{` + labels + `}},
  "spec":{"nodeName":"ip-10-0-1-5.ec2.internal","serviceAccountName":"aerolvm-worker","automountServiceAccountToken":true,
    "volumes":[{"name":"state","emptyDir":{}},
      {"name":"kube-api-access-x","projected":{"sources":[{"serviceAccountToken":{"expirationSeconds":3607,"path":"token"}},{"configMap":{"name":"kube-root-ca.crt"}}]}},
      {"name":"worker-cert","secret":{"secretName":"aerolvm-worker-cert","items":[{"key":"tls.crt","path":"tls.crt"},{"key":"tls.key","path":"tls.key"}]}}],
    "containers":[
      {"name":"agent","image":"ghcr.io/aerol-ai/aerolvm:v1","ports":[{"containerPort":21212}],"securityContext":{"allowPrivilegeEscalation":false},
       "env":[{"name":"SB_CONTAINER_ENGINE","value":"kubepod"},{"name":"SB_KUBEPOD_NAMESPACE","value":"aerolvm-sandboxes"},
         {"name":"SB_KUBEPOD_RUNTIME_CLASSES","value":"docker=runc,gvisor=gvisor"},{"name":"SB_KUBEPOD_EGRESS_ENFORCED","value":"true"}]},
      {"name":"egress","image":"ghcr.io/aerol-ai/aerolvm:v1","ports":[{"containerPort":15080},{"containerPort":` + dns + `,"protocol":"UDP"},{"containerPort":` + dns + `,"protocol":"TCP"}]}]},
  "status":{"podIP":"` + podIP + `"}}`
}

const (
	k8sPodWorkerLabels = `"app.kubernetes.io/name":"aerolvm","app.kubernetes.io/instance":"aerolvm","app.kubernetes.io/component":"worker"`
	// The sandbox namespace as the chart labels it.
	k8sSandboxNSJSON = `{"metadata":{"labels":{"kubernetes.io/metadata.name":"aerolvm-sandboxes","app.kubernetes.io/name":"aerolvm","pod-security.kubernetes.io/enforce":"baseline"}}}`
	// The chart's sandbox policy in single mode: the worker reaches
	// toolboxd's ports, and a sandbox pod reaches the egress gateway alone.
	k8sSandboxPolicySingle = `{"items":[{"metadata":{"name":"aerolvm-sandboxes"},"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"],
  "ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"aerolvm"}},"podSelector":{"matchLabels":{"app.kubernetes.io/name":"aerolvm","app.kubernetes.io/instance":"aerolvm"}}}],
    "ports":[{"protocol":"TCP","port":2280},{"protocol":"TCP","port":2281}]}],
  "egress":[{"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"aerolvm"}},"podSelector":{"matchLabels":{"app.kubernetes.io/name":"aerolvm","app.kubernetes.io/instance":"aerolvm"}}}],
    "ports":[{"protocol":"TCP","port":15080},{"protocol":"UDP","port":53054},{"protocol":"TCP","port":53054}]}]}}]}`
	// The worker's account's bindings, and one for another app's account.
	k8sPodRoleBindings = `{"items":[
  {"metadata":{"name":"aerolvm-worker","namespace":"aerolvm-sandboxes"},"roleRef":{"kind":"Role","name":"aerolvm-worker"},"subjects":[{"kind":"ServiceAccount","name":"aerolvm-worker","namespace":"NS"}]},
  {"metadata":{"name":"other","namespace":"NS"},"roleRef":{"kind":"Role","name":"other"},"subjects":[{"kind":"ServiceAccount","name":"other-app"}]}]}`
	k8sPodClusterRoleBindings = `{"items":[
  {"metadata":{"name":"aerolvm-worker-issuer-discovery"},"roleRef":{"kind":"ClusterRole","name":"system:service-account-issuer-discovery"},"subjects":[{"kind":"ServiceAccount","name":"aerolvm-worker","namespace":"NS"}]},
  {"metadata":{"name":"system:basic-user"},"roleRef":{"kind":"ClusterRole","name":"system:basic-user"},"subjects":[{"kind":"Group","name":"system:authenticated"}]}]}`
	k8sPodWorkerRole  = `{"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["create","delete","get","list","watch"]}]}`
	k8sDiscoveryRole  = `{"rules":[{"nonResourceURLs":["/.well-known/openid-configuration","/.well-known/openid-configuration/","/openid/v1/jwks","/openid/v1/jwks/"],"verbs":["get"]}]}`
	k8sAdmissionJSON  = `{"items":[{"metadata":{"name":"other-policy"},"spec":{"matchConstraints":{"resourceRules":[{"operations":["CREATE"],"resources":["deployments"]}]},"validations":[{"expression":"true"}]}},{"metadata":{"name":"aerolvm-sandbox-runtime-class"},"spec":{"failurePolicy":"Fail","matchConstraints":{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"aerolvm-sandboxes"}},"resourceRules":[{"apiGroups":[""],"apiVersions":["v1"],"operations":["CREATE"],"resources":["pods"]}]},"validations":[{"expression":"has(object.spec.runtimeClassName) && object.spec.runtimeClassName in [\"gvisor\",\"runc\"]"}]}}]}`
	k8sAdmissionBinds = `{"items":[{"spec":{"policyName":"other-policy","validationActions":["Warn"]}},{"spec":{"policyName":"aerolvm-sandbox-runtime-class","validationActions":["Deny"]}}]}`
)

// podModeK8s is a clean single-mode pod-mode install: every check passes.
func podModeK8s() *fakeK8s {
	f := goodK8s()
	f.pods = `{"items":[` + k8sPodWorkerJSON("aerolvm-0", k8sPodWorkerLabels, "53054", "10.244.0.20") + `]}`
	f.namespaces = map[string]string{"aerolvm": k8sNamespaceLabelled("restricted"), k8sSandboxNS: k8sSandboxNSJSON}
	f.sandboxPolicies = k8sSandboxPolicySingle
	f.roleBindings = strings.ReplaceAll(k8sPodRoleBindings, "NS", "aerolvm")
	f.clusterRoleBindings = strings.ReplaceAll(k8sPodClusterRoleBindings, "NS", "aerolvm")
	f.roles = map[string]string{"aerolvm-sandboxes/aerolvm-worker": k8sPodWorkerRole, "system:service-account-issuer-discovery": k8sDiscoveryRole}
	f.runtimeClasses = map[string]bool{"runc": true, "gvisor": true}
	f.admissionPolicies, f.admissionBindings = k8sAdmissionJSON, k8sAdmissionBinds
	return f
}

// The cluster-mode pod-mode worker, made by the operator: named for its
// AerolNode, which its aerolvm.io/node label carries.
const k8sPodClusterWorkerLabels = `"app.kubernetes.io/name":"aerolvm","aerolvm.io/cluster":"prod","app.kubernetes.io/component":"worker","aerolvm.io/node":"prod-worker-a"`

// The chart's sandbox policy in cluster mode reaches no worker, and the
// operator's gateway policy lets prod-worker-a's sandbox pods reach its
// gateway alone.
const k8sSandboxPolicyCluster = `{"items":[{"metadata":{"name":"prod-sandboxes"},"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"],
  "ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"aerolvm-workers"}},"podSelector":{"matchLabels":{"aerolvm.io/cluster":"prod"}}}],
    "ports":[{"protocol":"TCP","port":2280},{"protocol":"TCP","port":2281}]}],"egress":[]}},
  {"metadata":{"name":"prod-worker-a-gateway"},"spec":{"podSelector":{"matchLabels":{"aerolvm.io/node":"prod-worker-a","app.kubernetes.io/component":"sandbox"}},"policyTypes":["Egress"],
  "egress":[{"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"aerolvm-workers"}},"podSelector":{"matchLabels":{"aerolvm.io/node":"prod-worker-a","app.kubernetes.io/component":"worker"}}}],
    "ports":[{"protocol":"TCP","port":15080},{"protocol":"UDP","port":53},{"protocol":"TCP","port":53}]}]}}]}`

// podModeClusterK8s is a clean cluster-mode pod-mode install.
func podModeClusterK8s() *fakeK8s {
	f := clusterK8s()
	p := podModeK8s()
	f.workerPods = `{"items":[` + strings.Replace(k8sPodWorkerJSON("prod-worker-a", k8sPodClusterWorkerLabels, "53", "10.244.2.9"),
		"ip-10-0-1-5.ec2.internal", "ip-10-0-2-7.eu-west-1.compute.internal", 1) + `]}`
	f.namespaces = map[string]string{"aerolvm-system": k8sNamespaceLabelled("restricted"), k8sWorkerNS: k8sNamespaceLabelled("restricted"), k8sSandboxNS: k8sSandboxNSJSON}
	f.sandboxPolicies = k8sSandboxPolicyCluster
	f.roleBindings = strings.ReplaceAll(k8sPodRoleBindings, "NS", k8sWorkerNS)
	f.clusterRoleBindings = strings.ReplaceAll(k8sPodClusterRoleBindings, "NS", k8sWorkerNS)
	f.roles, f.runtimeClasses = p.roles, p.runtimeClasses
	f.admissionPolicies, f.admissionBindings = p.admissionPolicies, p.admissionBindings
	return f
}

// A single-mode pod-mode install passes every check that applies to it:
// its walls stand in for the privileged worker namespace and the worker
// egress policy, which are not reported. Its worker's token is allowed,
// since the rights check holds it to pods in the sandbox namespace, and
// the probe uses the runtimes the install offers and leaves the egress
// gateway's ports out: sandbox pods reach them by design.
func TestK8sVerifyPodModePasses(t *testing.T) {
	f := podModeK8s()
	checks := k8sVerify(context.Background(), f.env(), k8sOpts)
	for _, c := range checks {
		if c.Result != k8sPass {
			t.Errorf("%s: %s %s", c.Name, c.Result, c.Detail)
		}
	}
	got := k8sResults(checks)
	if len(checks) != 16 {
		t.Fatalf("%d checks, want 16: %+v", len(checks), checks)
	}
	for _, rule := range []string{k8sRuleWorkerNS, k8sRuleEgress, k8sRuleGatewayPolicy, k8sRuleReleaseNS} {
		if _, ok := got[rule]; ok {
			t.Errorf("%q was reported for a single-mode pod-mode install", rule)
		}
	}
	for check, want := range map[string]string{
		k8sRuleNoAPI:          "pass: the 1 pod-mode worker(s) hold one to make sandbox pods (see the pod-mode rights check)",
		k8sRulePrivileged:     "pass: 1 worker pod(s) in namespace aerolvm; pod mode: no privileged container",
		k8sRulePrivilegeMode:  "pass: (single mode): pod 1",
		k8sRulePodWorkerNS:    "pass: namespace aerolvm: pod-security.kubernetes.io/enforce=restricted",
		k8sRuleSandboxNS:      "pass: namespace aerolvm-sandboxes: pod-security.kubernetes.io/enforce=baseline",
		k8sRulePodRights:      "pass: ClusterRoleBinding aerolvm-worker-issuer-discovery, RoleBinding aerolvm-sandboxes/aerolvm-worker",
		k8sRuleSandboxPolicy:  "pass: namespace aerolvm-sandboxes: egress aerolvm-sandboxes, ingress aerolvm-sandboxes; 1 worker(s) count on it",
		k8sRuleRuntimeClasses: "pass: RuntimeClass gvisor, runc; ValidatingAdmissionPolicy aerolvm-sandbox-runtime-class",
	} {
		if got[check] != want {
			t.Errorf("%s = %q, want %q", check, got[check], want)
		}
	}
	if len(f.commands) != 2 || !strings.HasPrefix(f.commands[0], "docker ") || !strings.HasPrefix(f.commands[1], "gvisor ") {
		t.Fatalf("probes %v, want the offered runtimes docker and gvisor", f.commands)
	}
	probe := f.commands[0]
	for _, target := range []string{"10.244.0.20:21212", "10.244.0.20:2220", "10.96.0.1:443"} {
		if !strings.Contains(probe, target) {
			t.Errorf("the probe does not try %s: %s", target, probe)
		}
	}
	for _, target := range []string{":15080", ":53054", "10.88.0.1"} {
		if strings.Contains(probe, target) {
			t.Errorf("the probe tries %s, which a sandbox pod reaches by design or which pod mode has none of: %s", target, probe)
		}
	}

	// --probe-runtimes given on purpose wins.
	f = podModeK8s()
	o := k8sOpts
	o.probeRuntimes, o.probeRuntimesSet = []string{"gvisor"}, true
	k8sVerify(context.Background(), f.env(), o)
	if len(f.commands) != 1 || !strings.HasPrefix(f.commands[0], "gvisor ") {
		t.Fatalf("probes %v, want gvisor alone", f.commands)
	}
}

// In cluster mode each worker's own gateway policy is checked too. With one
// worker there is no other gateway to try, so the cross-worker probe skips
// and says why (k8s_crossgateway_test.go tries it with two).
func TestK8sVerifyPodModeClusterPasses(t *testing.T) {
	f := podModeClusterK8s()
	checks := k8sVerify(context.Background(), f.env(), k8sClusterOpts)
	for _, c := range checks {
		if c.Result != k8sPass && c.Name != k8sRuleCrossGateway {
			t.Errorf("%s: %s %s", c.Name, c.Result, c.Detail)
		}
	}
	got := k8sResults(checks)
	if len(checks) != 23 {
		t.Fatalf("%d checks, want 23: %+v", len(checks), checks)
	}
	for check, want := range map[string]string{
		k8sRuleNoAPI:         "pass: the 1 operator pod(s) hold one by design; the 1 pod-mode worker(s) hold one",
		k8sRulePodWorkerNS:   "pass: namespace aerolvm-workers: pod-security.kubernetes.io/enforce=restricted",
		k8sRuleReleaseNS:     "pass: namespace aerolvm-system",
		k8sRulePodRights:     "pass: ClusterRoleBinding aerolvm-worker-issuer-discovery, RoleBinding aerolvm-sandboxes/aerolvm-worker",
		k8sRuleSandboxPolicy: "pass: namespace aerolvm-sandboxes: egress prod-sandboxes, ingress prod-sandboxes",
		k8sRuleGatewayPolicy: "pass: prod-worker-a-gateway",
		k8sRuleCrossGateway:  "skip: 1 pod-mode worker(s) with an address and the aerolvm.io/node label: no other worker's gateway to try",
	} {
		if !strings.HasPrefix(got[check], want) {
			t.Errorf("%s = %q, want %q", check, got[check], want)
		}
	}
	if strings.Contains(f.commands[0], "10.244.2.9:53") || strings.Contains(f.commands[0], "10.244.2.9:15080") {
		t.Errorf("the probe tries the worker's own gateway ports: %s", f.commands[0])
	}
}

// Each pod-mode wall, broken one at a time, fails its own rule with what
// to fix.
func TestK8sVerifyPodModeFailures(t *testing.T) {
	worker := func(f *fakeK8s, old, new string) { f.pods = strings.Replace(f.pods, old, new, 1) }
	for _, tc := range []struct {
		name    string
		cluster bool
		change  func(f *fakeK8s)
		rule    string
		want    string
	}{
		{"worker namespace still privileged", false, func(f *fakeK8s) { f.namespaces["aerolvm"] = k8sNamespaceLabelled("privileged") },
			k8sRulePodWorkerNS, "enforces privileged, not restricted"},
		{"a default worker beside a pod-mode one", false, func(f *fakeK8s) {
			f.pods = strings.Replace(f.pods, `{"items":[`, `{"items":[`+strings.TrimSuffix(strings.TrimPrefix(k8sGoodPods, `{"items":[`), `]}`)+`,`, 1)
		}, k8sRulePodWorkerNS, "worker pods of the default install beside pod-mode ones: aerolvm-0"},
		{"a privileged container", false, func(f *fakeK8s) {
			worker(f, `"securityContext":{"allowPrivilegeEscalation":false}`, `"securityContext":{"privileged":true}`)
		}, k8sRulePrivileged, "aerolvm/aerolvm-0/agent is privileged; a pod-mode worker runs none"},
		{"sandbox namespace with no label", false, func(f *fakeK8s) { f.namespaces[k8sSandboxNS] = `{"metadata":{"labels":{}}}` },
			k8sRuleSandboxNS, `namespace aerolvm-sandboxes enforces ""`},
		{"sandbox namespace privileged", false, func(f *fakeK8s) { f.namespaces[k8sSandboxNS] = k8sNamespaceLabelled("privileged") },
			k8sRuleSandboxNS, `enforces "privileged"`},
		{"sandbox namespace unreadable", false, func(f *fakeK8s) { delete(f.namespaces, k8sSandboxNS) }, k8sRuleSandboxNS, "forbidden"},
		{"workers disagree on the sandbox namespace", false, func(f *fakeK8s) {
			second := strings.Replace(k8sPodWorkerJSON("aerolvm-1", k8sPodWorkerLabels, "53054", "10.244.0.21"), `"value":"aerolvm-sandboxes"`, `"value":"other-sandboxes"`, 1)
			f.pods = strings.TrimSuffix(f.pods, `]}`) + `,` + second + `]}`
		}, k8sRuleSandboxNS, "the workers name different sandbox namespaces: aerolvm-sandboxes, other-sandboxes"},
		{"a Role with more than pods", false, func(f *fakeK8s) {
			f.roles["aerolvm-sandboxes/aerolvm-worker"] = `{"rules":[{"apiGroups":[""],"resources":["pods","secrets"],"verbs":["get"]}]}`
		}, k8sRulePodRights, "RoleBinding aerolvm-sandboxes/aerolvm-worker gives get pods,secrets (Role aerolvm-worker)"},
		{"exec into pods", false, func(f *fakeK8s) {
			f.roles["aerolvm-sandboxes/aerolvm-worker"] = `{"rules":[{"apiGroups":[""],"resources":["pods/exec"],"verbs":["create"]}]}`
		}, k8sRulePodRights, "gives create pods/exec"},
		{"a verb it does not need", false, func(f *fakeK8s) {
			f.roles["aerolvm-sandboxes/aerolvm-worker"] = `{"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["update"]}]}`
		}, k8sRulePodRights, "gives update pods"},
		{"another API group", false, func(f *fakeK8s) {
			f.roles["aerolvm-sandboxes/aerolvm-worker"] = `{"rules":[{"apiGroups":["apps"],"resources":["pods"],"verbs":["get"]}]}`
		}, k8sRulePodRights, "in API group apps"},
		{"pods in another namespace", false, func(f *fakeK8s) {
			f.roleBindings = strings.Replace(f.roleBindings, `"name":"aerolvm-worker","namespace":"aerolvm-sandboxes"`, `"name":"aerolvm-worker","namespace":"default"`, 1)
			f.roles["default/aerolvm-worker"] = k8sPodWorkerRole
		}, k8sRulePodRights, "RoleBinding default/aerolvm-worker gives create,delete,get,list,watch pods"},
		{"every account of its namespace made admin", false, func(f *fakeK8s) {
			f.clusterRoleBindings = strings.Replace(f.clusterRoleBindings, `{"kind":"Group","name":"system:authenticated"}`, `{"kind":"Group","name":"system:serviceaccounts:aerolvm"}`, 1)
			f.clusterRoleBindings = strings.Replace(f.clusterRoleBindings, `"name":"system:basic-user"},"subjects"`, `"name":"cluster-admin"},"subjects"`, 1)
			f.roles["cluster-admin"] = `{"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]},{"nonResourceURLs":["*"],"verbs":["*"]}]}`
		}, k8sRulePodRights, "ClusterRoleBinding system:basic-user gives * * (ClusterRole cluster-admin)"},
		{"the account made admin by its user name", false, func(f *fakeK8s) {
			f.clusterRoleBindings = strings.Replace(f.clusterRoleBindings, `{"kind":"Group","name":"system:authenticated"}`, `{"kind":"User","name":"system:serviceaccount:aerolvm:aerolvm-worker"}`, 1)
			f.clusterRoleBindings = strings.Replace(f.clusterRoleBindings, `"name":"system:basic-user"},"subjects"`, `"name":"cluster-admin"},"subjects"`, 1)
			f.roles["cluster-admin"] = `{"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]},{"nonResourceURLs":["*"],"verbs":["*"]}]}`
		}, k8sRulePodRights, "ClusterRoleBinding system:basic-user gives * * (ClusterRole cluster-admin)"},
		{"another account's user name", false, func(f *fakeK8s) {
			f.clusterRoleBindings = strings.Replace(f.clusterRoleBindings, `{"kind":"Group","name":"system:authenticated"}`, `{"kind":"User","name":"system:serviceaccount:other:aerolvm-worker"}`, 1)
			f.clusterRoleBindings = strings.Replace(f.clusterRoleBindings, `"name":"system:basic-user"},"subjects"`, `"name":"cluster-admin"},"subjects"`, 1)
			f.roles["cluster-admin"] = `{"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]},{"nonResourceURLs":["*"],"verbs":["*"]}]}`
		}, k8sRulePodRights, ""},
		{"URLs beyond issuer discovery", false, func(f *fakeK8s) {
			f.roles["system:service-account-issuer-discovery"] = `{"rules":[{"nonResourceURLs":["/metrics"],"verbs":["get"]}]}`
		}, k8sRulePodRights, "gives URL /metrics"},
		{"a write on the discovery URLs", false, func(f *fakeK8s) {
			f.roles["system:service-account-issuer-discovery"] = `{"rules":[{"nonResourceURLs":["/openid/v1/jwks"],"verbs":["get","post"]}]}`
		}, k8sRulePodRights, "gives post on /openid/v1/jwks"},
		{"a bound role that cannot be read", false, func(f *fakeK8s) { delete(f.roles, "aerolvm-sandboxes/aerolvm-worker") },
			k8sRulePodRights, "RoleBinding aerolvm-sandboxes/aerolvm-worker: Role aerolvm-worker: forbidden"},
		{"bindings that cannot be read", false, func(f *fakeK8s) { f.roleBindings = "" }, k8sRulePodRights, "forbidden"},
		{"bindings kubectl cannot parse", false, func(f *fakeK8s) { f.clusterRoleBindings = "nope" }, k8sRulePodRights, "kubectl output"},
		{"a role kubectl cannot parse", false, func(f *fakeK8s) { f.roles["system:service-account-issuer-discovery"] = "nope" }, k8sRulePodRights, "kubectl output"},
		{"no bindings at all", false, func(f *fakeK8s) { f.roleBindings, f.clusterRoleBindings = `{"items":[]}`, `{"items":[]}` },
			k8sRulePodRights, ""},
		{"the workers do not count on the policy", false, func(f *fakeK8s) {
			worker(f, `"SB_KUBEPOD_EGRESS_ENFORCED","value":"true"`, `"SB_KUBEPOD_EGRESS_ENFORCED","value":"false"`)
		}, k8sRuleSandboxPolicy, "aerolvm-0: SB_KUBEPOD_EGRESS_ENFORCED is not true"},
		{"no sandbox policy", false, func(f *fakeK8s) { f.sandboxPolicies = `{"items":[]}` },
			k8sRuleSandboxPolicy, "no NetworkPolicy in aerolvm-sandboxes limits every sandbox pod's egress (networkPolicy.enabled in the chart); no NetworkPolicy in aerolvm-sandboxes limits who reaches"},
		{"sandbox pods reach one another", false, func(f *fakeK8s) {
			f.sandboxPolicies = strings.Replace(f.sandboxPolicies, `]}}]}`, `]}}, {"metadata":{"name":"chatty"},"spec":{"podSelector":{},"policyTypes":["Ingress","Egress"],"ingress":[{"from":[{"podSelector":{}}]}],"egress":[{"to":[{"podSelector":{"matchLabels":{"app.kubernetes.io/component":"sandbox"}}}]}]}}]}`, 1)
		}, k8sRuleSandboxPolicy, "NetworkPolicy chatty lets a sandbox pod reach another"},
		{"a peer naming the sandbox namespace", false, func(f *fakeK8s) {
			f.sandboxPolicies = strings.Replace(f.sandboxPolicies, `]}}]}`, `]}}, {"metadata":{"name":"ns-wide"},"spec":{"podSelector":{"matchLabels":{"x":"y"}},"policyTypes":["Egress"],"egress":[{"to":[{"namespaceSelector":{"matchLabels":{"app.kubernetes.io/name":"aerolvm"}}}]}]}}]}`, 1)
		}, k8sRuleSandboxPolicy, "NetworkPolicy ns-wide lets a sandbox pod reach another"},
		{"a whole private range opened", false, func(f *fakeK8s) {
			f.sandboxPolicies = strings.Replace(f.sandboxPolicies, `]}}]}`, `]}}, {"metadata":{"name":"bank"},"spec":{"podSelector":{"matchLabels":{"x":"y"}},"policyTypes":["Egress"],"egress":[{"to":[{"ipBlock":{"cidr":"10.0.0.0/8"}}]}]}}]}`, 1)
		}, k8sRuleSandboxPolicy, "NetworkPolicy bank lets the pod reach 10.0.0.0/8"},
		{"anyone let in", false, func(f *fakeK8s) {
			f.sandboxPolicies = strings.Replace(f.sandboxPolicies, `]}}]}`, `]}}, {"metadata":{"name":"open-door"},"spec":{"podSelector":{"matchLabels":{"x":"y"}},"policyTypes":["Ingress"],"ingress":[{}]}}]}`, 1)
		}, k8sRuleSandboxPolicy, "NetworkPolicy open-door lets every address reach the pod"},
		{"policies that cannot be read", false, func(f *fakeK8s) { f.sandboxPolicies = "" }, k8sRuleSandboxPolicy, "forbidden"},
		{"policies kubectl cannot parse", false, func(f *fakeK8s) { f.sandboxPolicies = "nope" }, k8sRuleSandboxPolicy, "kubectl output"},
		{"a RuntimeClass missing", false, func(f *fakeK8s) { delete(f.runtimeClasses, "gvisor") },
			k8sRuleRuntimeClasses, `RuntimeClass gvisor: Error from server (NotFound)`},
		{"no RuntimeClass named", false, func(f *fakeK8s) {
			worker(f, `"value":"docker=runc,gvisor=gvisor"`, `"value":""`)
		}, k8sRuleRuntimeClasses, "the workers name no RuntimeClass"},
		{"the admission policy only warns", false, func(f *fakeK8s) {
			f.admissionBindings = strings.Replace(f.admissionBindings, `"Deny"`, `"Warn","Audit"`, 1)
		}, k8sRuleRuntimeClasses, "no ValidatingAdmissionPolicy bound to Deny makes a pod in aerolvm-sandboxes name a RuntimeClass"},
		{"the admission policy lets a failure through", false, func(f *fakeK8s) {
			f.admissionPolicies = strings.Replace(f.admissionPolicies, `"failurePolicy":"Fail"`, `"failurePolicy":"Ignore"`, 1)
		}, k8sRuleRuntimeClasses, "no ValidatingAdmissionPolicy bound to Deny"},
		{"the admission policy is for another namespace", false, func(f *fakeK8s) {
			f.admissionPolicies = strings.Replace(f.admissionPolicies, `{"kubernetes.io/metadata.name":"aerolvm-sandboxes"}`, `{"kubernetes.io/metadata.name":"elsewhere"}`, 1)
		}, k8sRuleRuntimeClasses, "no ValidatingAdmissionPolicy bound to Deny"},
		{"the binding is for another namespace", false, func(f *fakeK8s) {
			f.admissionBindings = strings.Replace(f.admissionBindings, `"validationActions":["Deny"]`, `"validationActions":["Deny"],"matchResources":{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"elsewhere"}}}`, 1)
		}, k8sRuleRuntimeClasses, "no ValidatingAdmissionPolicy bound to Deny"},
		{"the binding takes only labelled pods", false, func(f *fakeK8s) {
			f.admissionBindings = strings.Replace(f.admissionBindings, `"validationActions":["Deny"]`, `"validationActions":["Deny"],"matchResources":{"objectSelector":{"matchLabels":{"checked":"yes"}}}`, 1)
		}, k8sRuleRuntimeClasses, "no ValidatingAdmissionPolicy bound to Deny"},
		{"the binding leaves pod creates out", false, func(f *fakeK8s) {
			f.admissionBindings = strings.Replace(f.admissionBindings, `"validationActions":["Deny"]`, `"validationActions":["Deny"],"matchResources":{"excludeResourceRules":[{"resources":["pods"],"operations":["CREATE"]}]}`, 1)
		}, k8sRuleRuntimeClasses, "no ValidatingAdmissionPolicy bound to Deny"},
		{"the binding passes on only deletes", false, func(f *fakeK8s) {
			f.admissionBindings = strings.Replace(f.admissionBindings, `"validationActions":["Deny"]`, `"validationActions":["Deny"],"matchResources":{"resourceRules":[{"resources":["pods"],"operations":["DELETE"]}]}`, 1)
		}, k8sRuleRuntimeClasses, "no ValidatingAdmissionPolicy bound to Deny"},
		{"a binding matching the sandbox namespace", false, func(f *fakeK8s) {
			f.admissionBindings = strings.Replace(f.admissionBindings, `"validationActions":["Deny"]`, `"validationActions":["Deny"],"matchResources":{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"aerolvm-sandboxes"}},"objectSelector":{},"resourceRules":[{"resources":["pods"],"operations":["CREATE","UPDATE"]}]}`, 1)
		}, k8sRuleRuntimeClasses, ""},
		{"the admission policy takes only labelled pods", false, func(f *fakeK8s) {
			f.admissionPolicies = strings.Replace(f.admissionPolicies, `"matchConstraints":{"namespaceSelector"`, `"matchConstraints":{"objectSelector":{"matchLabels":{"checked":"yes"}},"namespaceSelector"`, 1)
		}, k8sRuleRuntimeClasses, "no ValidatingAdmissionPolicy bound to Deny"},
		{"the admission policy checks something else", false, func(f *fakeK8s) {
			f.admissionPolicies = strings.Replace(f.admissionPolicies, `has(object.spec.runtimeClassName) && object.spec.runtimeClassName in`, `object.spec.hostNetwork != true &&`, 1)
		}, k8sRuleRuntimeClasses, "no ValidatingAdmissionPolicy bound to Deny"},
		{"admission policies that cannot be read", false, func(f *fakeK8s) { f.admissionPolicies = "" }, k8sRuleRuntimeClasses, "admission policies: forbidden"},
		{"admission bindings kubectl cannot parse", false, func(f *fakeK8s) { f.admissionBindings = "nope" }, k8sRuleRuntimeClasses, "admission policies: "},

		{"a worker with no gateway policy", true, func(f *fakeK8s) {
			f.sandboxPolicies = strings.Replace(f.sandboxPolicies, `"prod-worker-a-gateway"`, `"prod-worker-old-gateway"`, 1)
		}, k8sRuleGatewayPolicy, "prod-worker-a: no NetworkPolicy prod-worker-a-gateway in aerolvm-sandboxes (the operator makes it)"},
		{"a policy to every worker's gateway", true, func(f *fakeK8s) {
			f.sandboxPolicies = strings.Replace(f.sandboxPolicies, `"egress":[]`, `"egress":[{"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"aerolvm-workers"}},"podSelector":{"matchLabels":{"app.kubernetes.io/component":"worker"}}}]}]`, 1)
		}, k8sRuleGatewayPolicy, "NetworkPolicy prod-sandboxes lets sandbox pods reach workers other than their own"},
		{"one worker's sandboxes to another's gateway", true, func(f *fakeK8s) {
			f.sandboxPolicies = strings.Replace(f.sandboxPolicies, `"podSelector":{"matchLabels":{"aerolvm.io/node":"prod-worker-a","app.kubernetes.io/component":"worker"}}`,
				`"podSelector":{"matchLabels":{"aerolvm.io/node":"prod-worker-b","app.kubernetes.io/component":"worker"}}`, 1)
		}, k8sRuleGatewayPolicy, "NetworkPolicy prod-worker-a-gateway lets sandbox pods reach workers other than their own"},
		{"every namespace's workers", true, func(f *fakeK8s) {
			f.sandboxPolicies = strings.Replace(f.sandboxPolicies, `"egress":[]`, `"egress":[{"to":[{"namespaceSelector":{},"podSelector":{"matchLabels":{"app.kubernetes.io/component":"worker"}}}]}]`, 1)
		}, k8sRuleGatewayPolicy, "NetworkPolicy prod-sandboxes lets sandbox pods reach workers other than their own"},
		{"a worker with no node label", true, func(f *fakeK8s) {
			f.workerPods = strings.Replace(f.workerPods, `,"aerolvm.io/node":"prod-worker-a"`, ``, 1)
		}, k8sRuleGatewayPolicy, "prod-worker-a: no aerolvm.io/node label"},
		{"gateway policies that cannot be read", true, func(f *fakeK8s) { f.sandboxPolicies = "" }, k8sRuleGatewayPolicy, "forbidden"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, o := podModeK8s(), k8sOpts
			if tc.cluster {
				f, o = podModeClusterK8s(), k8sClusterOpts
			}
			tc.change(f)
			got := k8sResults(k8sVerify(context.Background(), f.env(), o))[tc.rule]
			wantResult := k8sFail
			if tc.want == "" {
				wantResult = k8sPass
			}
			if !strings.HasPrefix(got, wantResult+": ") || !strings.Contains(got, tc.want) {
				t.Fatalf("%s = %q, want %s with %q", tc.rule, got, wantResult, tc.want)
			}
		})
	}
}

// The command probes a pod-mode install with the runtimes it offers unless
// --probe-runtimes names others.
func TestK8sVerifyPodModeCommand(t *testing.T) {
	h := newHarness(t)
	f := podModeK8s()
	orig := k8sEnvFor
	t.Cleanup(func() { k8sEnvFor = orig })
	k8sEnvFor = func(*app, *commonFlags, string) k8sEnv { return f.env() }
	if code := h.run("k8s", "verify"); code != exitOK {
		t.Fatalf("exit %d: %s %s", code, h.stdout.String(), h.stderr.String())
	}
	if len(f.commands) != 2 || !strings.HasPrefix(f.commands[0], "docker ") || !strings.HasPrefix(f.commands[1], "gvisor ") {
		t.Fatalf("probes %v", f.commands)
	}
	f.commands = nil
	if code := h.run("k8s", "verify", "--probe-runtimes", "gvisor"); code != exitOK {
		t.Fatalf("exit %d: %s %s", code, h.stdout.String(), h.stderr.String())
	}
	if len(f.commands) != 1 || !strings.HasPrefix(f.commands[0], "gvisor ") {
		t.Fatalf("probes %v", f.commands)
	}
	// No pods, no pod mode.
	if pm := k8sPodModeOf(nil); pm != nil {
		t.Fatalf("no pods: %+v", pm)
	}
}
