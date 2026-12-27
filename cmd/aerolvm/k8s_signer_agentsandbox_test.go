package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The roles the agent-sandbox API's bindings name (#2441). The two built-in
// ones are Kubernetes' own, as every API server makes them: its RBAC
// bootstrap policy, plugin/pkg/auth/authorizer/rbac/bootstrappolicy/testdata
// (cluster-roles.yaml and namespace-roles.yaml), the same from v1.25 to
// master. The store role is the chart's (agent-sandbox-api.yaml).
const (
	k8sAuthDelegatorRole = `{"rules":[{"apiGroups":["authentication.k8s.io"],"resources":["tokenreviews"],"verbs":["create"]},{"apiGroups":["authorization.k8s.io"],"resources":["subjectaccessreviews"],"verbs":["create"]}]}`
	k8sAuthReaderRole    = `{"rules":[{"apiGroups":[""],"resourceNames":["extension-apiserver-authentication"],"resources":["configmaps"],"verbs":["get","list","watch"]}]}`
	k8sGatewayStoreRole  = `{"rules":[{"apiGroups":["k8s.aerolvm.io"],"resources":["sandboxtemplates","sandboxwarmpools"],"verbs":["get","list","watch","create","update","patch","delete"]}]}`

	k8sSignerEnv    = `"env":[{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET","value":"prod-gateway-signer"}]`
	k8sAgentAPIOn   = `"env":[{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET","value":"prod-gateway-signer"},{"name":"SB_AGENT_SANDBOX_API","value":"true"}]`
	k8sGatewaySubj  = `"subjects":[{"kind":"ServiceAccount","name":"prod-gateway","namespace":"aerolvm-system"}]`
	k8sAuthReaderRB = `{"metadata":{"name":"prod-gateway-auth-reader","namespace":"kube-system"},"roleRef":{"kind":"Role","name":"extension-apiserver-authentication-reader"},` + k8sGatewaySubj + `}`
)

// k8sGatewayBinding is a binding of the prod gateways' account: a
// ClusterRoleBinding when ns is "".
func k8sGatewayBinding(name, ns, roleKind, role string) string {
	meta := `"name":"` + name + `"`
	if ns != "" {
		meta += `,"namespace":"` + ns + `"`
	}
	return `{"metadata":{` + meta + `},"roleRef":{"kind":"` + roleKind + `","name":"` + role + `"},` + k8sGatewaySubj + `}`
}

// withSubject is binding with one more subject after the gateways' account.
func withSubject(binding, subject string) string {
	const end = `"namespace":"aerolvm-system"}]`
	if strings.Count(binding, end) != 1 {
		panic("binding has no single gateway subject: " + binding)
	}
	return strings.Replace(binding, end, `"namespace":"aerolvm-system"},`+subject+`]`, 1)
}

// agentSandboxK8s is remoteCellK8s with the agent-sandbox API on, as the
// chart makes it: the gateway's setting, and the API's three bindings.
func agentSandboxK8s() *fakeK8s {
	f := remoteCellK8s()
	if !strings.Contains(f.pods, k8sSignerEnv) {
		panic("fixture has no " + k8sSignerEnv)
	}
	f.pods = strings.Replace(f.pods, k8sSignerEnv, k8sAgentAPIOn, 1)
	f.clusterRoleBindings = strings.Replace(f.clusterRoleBindings, `{"items":[`, `{"items":[`+
		k8sGatewayBinding("prod-gateway-auth-delegator", "", "ClusterRole", "system:auth-delegator")+`,`+
		k8sGatewayBinding("prod-gateway-store", "", "ClusterRole", "prod-gateway-store")+`,`, 1)
	f.roleBindings = strings.Replace(f.roleBindings, `{"items":[`, `{"items":[`+k8sAuthReaderRB+`,`, 1)
	f.roles["system:auth-delegator"] = k8sAuthDelegatorRole
	f.roles["prod-gateway-store"] = k8sGatewayStoreRole
	f.roles["kube-system/extension-apiserver-authentication-reader"] = k8sAuthReaderRole
	return f
}

// TestK8sVerifyAgentSandboxAPIBindings: with the agent-sandbox API on, a
// remote cell's gateways pass with the three bindings that API's template
// makes, and only with those, each on its own role, in its own place,
// with no rule beyond the chart's (#2441).
func TestK8sVerifyAgentSandboxAPIBindings(t *testing.T) {
	addCRB := func(binding string) func(f *fakeK8s) {
		return func(f *fakeK8s) {
			f.clusterRoleBindings = strings.Replace(f.clusterRoleBindings, `{"items":[`, `{"items":[`+binding+`,`, 1)
		}
	}
	addRB := func(binding string) func(f *fakeK8s) {
		return func(f *fakeK8s) {
			f.roleBindings = strings.Replace(f.roleBindings, `{"items":[`, `{"items":[`+binding+`,`, 1)
		}
	}
	// replace swaps one fixture binding for another, and fails the row
	// when the old one is not there, so a fixture change cannot turn a
	// refusal row into one that tests nothing.
	replace := func(old, new string) func(f *fakeK8s) {
		return func(f *fakeK8s) {
			switch {
			case strings.Contains(f.clusterRoleBindings, old):
				f.clusterRoleBindings = strings.Replace(f.clusterRoleBindings, old, new, 1)
			case strings.Contains(f.roleBindings, old):
				f.roleBindings = strings.Replace(f.roleBindings, old, new, 1)
			default:
				panic("fixture has no " + old)
			}
		}
	}
	role := func(key, rules string) func(f *fakeK8s) {
		return func(f *fakeK8s) { f.roles[key] = `{"rules":[` + rules + `]}` }
	}
	setting := func(value string) func(f *fakeK8s) {
		return func(f *fakeK8s) {
			f.pods = strings.Replace(f.pods, k8sAgentAPIOn, strings.Replace(k8sAgentAPIOn, `"value":"true"`, value, 1), 1)
		}
	}
	both := func(a, b func(f *fakeK8s)) func(f *fakeK8s) { return func(f *fakeK8s) { a(f); b(f) } }
	delegator := k8sGatewayBinding("prod-gateway-auth-delegator", "", "ClusterRole", "system:auth-delegator")
	store := k8sGatewayBinding("prod-gateway-store", "", "ClusterRole", "prod-gateway-store")
	const (
		tokenReviews = `{"apiGroups":["authentication.k8s.io"],"resources":["tokenreviews"],"verbs":["create"]}`
		accessReview = `{"apiGroups":["authorization.k8s.io"],"resources":["subjectaccessreviews"],"verbs":["create"]}`
		storeRule    = `{"apiGroups":["k8s.aerolvm.io"],"resources":["sandboxtemplates","sandboxwarmpools"],"verbs":["get","list","watch","create","update","patch","delete"]}`
		readerRule   = `{"apiGroups":[""],"resourceNames":["extension-apiserver-authentication"],"resources":["configmaps"],"verbs":["get","list","watch"]}`
	)
	for _, tc := range []struct {
		name   string
		change func(f *fakeK8s)
		want   string // "" passes; else the fail detail holds it
	}{
		{"the chart's three bindings", func(*fakeK8s) {}, ""},
		{"the chart's rules in another order", both(
			role("system:auth-delegator", accessReview+`,`+tokenReviews),
			role("prod-gateway-store", `{"apiGroups":["k8s.aerolvm.io"],"resources":["sandboxwarmpools","sandboxtemplates"],"verbs":["delete","patch","update","create","watch","list","get","get"]}`)), ""},
		{"a role with fewer whole rules of the chart's", role("system:auth-delegator", tokenReviews), ""},
		{"a rule that gives nothing", role("prod-gateway-store", storeRule+`,{"apiGroups":[""],"verbs":["get"]}`), ""},
		{"URLs in the kube-system RoleBinding give nothing", role("kube-system/extension-apiserver-authentication-reader", readerRule+`,{"nonResourceURLs":["/metrics"],"verbs":["get"]}`), ""},

		// The setting on the gateway turns the pass on: a cell without
		// the API holds none of its bindings.
		{"the API off", setting(`"value":"false"`), "ClusterRoleBinding prod-gateway-auth-delegator gives create tokenreviews (ClusterRole system:auth-delegator)"},
		{"a setting sandboxd reads as off", setting(`"value":"yes"`), "ClusterRoleBinding prod-gateway-store gives get,list,watch,create,update,patch,delete sandboxtemplates,sandboxwarmpools (ClusterRole prod-gateway-store)"},
		// A list that names it twice runs with the last value.
		{"the setting twice, off last", setting(`"value":"true"},{"name":"SB_AGENT_SANDBOX_API","value":"false"`),
			"ClusterRoleBinding prod-gateway-auth-delegator gives create tokenreviews (ClusterRole system:auth-delegator)"},
		{"the setting twice, on last", setting(`"value":"false"},{"name":"SB_AGENT_SANDBOX_API","value":"true"`), ""},
		{"no setting", func(f *fakeK8s) { f.pods = strings.Replace(f.pods, k8sAgentAPIOn, k8sSignerEnv, 1) },
			"RoleBinding kube-system/prod-gateway-auth-reader gives get,list,watch configmaps on ConfigMap extension-apiserver-authentication"},

		// Any other cluster-wide binding still fails.
		{"another ClusterRoleBinding to the same role", addCRB(k8sGatewayBinding("prod-gateway-extra", "", "ClusterRole", "system:auth-delegator")),
			"ClusterRoleBinding prod-gateway-extra gives create tokenreviews (ClusterRole system:auth-delegator)"},
		{"another cluster's names", both(addCRB(k8sGatewayBinding("dev-gateway-store", "", "ClusterRole", "dev-gateway-store")), role("dev-gateway-store", storeRule)),
			"ClusterRoleBinding dev-gateway-store gives get,list,watch,create,update,patch,delete sandboxtemplates,sandboxwarmpools (ClusterRole dev-gateway-store)"},
		{"dev's delegator name on prod's gateways", addCRB(k8sGatewayBinding("dev-gateway-auth-delegator", "", "ClusterRole", "system:auth-delegator")),
			"ClusterRoleBinding dev-gateway-auth-delegator gives create tokenreviews (ClusterRole system:auth-delegator)"},

		// The chart's binding with one subject more: whoever it names gets
		// the gateways' rights too, so it is judged as any other binding.
		{"the store for every signed-in user too", replace(store, withSubject(store, `{"kind":"Group","name":"system:authenticated","apiGroup":"rbac.authorization.k8s.io"}`)),
			"ClusterRoleBinding prod-gateway-store gives get,list,watch,create,update,patch,delete sandboxtemplates,sandboxwarmpools (ClusterRole prod-gateway-store)"},
		{"the store for anonymous callers too", replace(store, withSubject(store, `{"kind":"Group","name":"system:unauthenticated","apiGroup":"rbac.authorization.k8s.io"}`)),
			"ClusterRoleBinding prod-gateway-store gives get,list,watch,create,update,patch,delete sandboxtemplates,sandboxwarmpools (ClusterRole prod-gateway-store)"},
		{"the store for every account of the namespace too", replace(store, withSubject(store, `{"kind":"Group","name":"system:serviceaccounts:aerolvm-system","apiGroup":"rbac.authorization.k8s.io"}`)),
			"ClusterRoleBinding prod-gateway-store gives get,list,watch,create,update,patch,delete sandboxtemplates,sandboxwarmpools (ClusterRole prod-gateway-store)"},
		{"the delegator for the anonymous user too", replace(delegator, withSubject(delegator, `{"kind":"User","name":"system:anonymous","apiGroup":"rbac.authorization.k8s.io"}`)),
			"ClusterRoleBinding prod-gateway-auth-delegator gives create tokenreviews (ClusterRole system:auth-delegator)"},
		{"the reader for another account too", replace(k8sAuthReaderRB, withSubject(k8sAuthReaderRB, `{"kind":"ServiceAccount","name":"default","namespace":"aerolvm-system"}`)),
			"RoleBinding kube-system/prod-gateway-auth-reader gives get,list,watch configmaps on ConfigMap extension-apiserver-authentication"},
		{"the chart's names for every account of the namespace", replace(store,
			`{"metadata":{"name":"prod-gateway-store"},"roleRef":{"kind":"ClusterRole","name":"prod-gateway-store"},"subjects":[{"kind":"Group","name":"system:serviceaccounts:aerolvm-system"}]}`),
			"ClusterRoleBinding prod-gateway-store gives get,list,watch,create,update,patch,delete sandboxtemplates"},

		// The chart's names, on a wider role.
		{"the auth delegator's name on cluster-admin", both(replace(delegator, k8sGatewayBinding("prod-gateway-auth-delegator", "", "ClusterRole", "cluster-admin")),
			func(f *fakeK8s) { f.roles["cluster-admin"] = k8sAdminRole }),
			"ClusterRoleBinding prod-gateway-auth-delegator gives * * (ClusterRole cluster-admin)"},
		{"the store's name on another cluster's role", both(replace(store, k8sGatewayBinding("prod-gateway-store", "", "ClusterRole", "dev-gateway-store")), role("dev-gateway-store", storeRule)),
			"ClusterRoleBinding prod-gateway-store gives get,list,watch,create,update,patch,delete sandboxtemplates,sandboxwarmpools (ClusterRole dev-gateway-store)"},
		{"system:auth-delegator with one more rule", role("system:auth-delegator", tokenReviews+`,`+accessReview+`,{"apiGroups":[""],"resources":["secrets"],"verbs":["get"]}`),
			`ClusterRoleBinding prod-gateway-auth-delegator gives get secrets in API groups "", beyond the chart's agent-sandbox API rights (ClusterRole system:auth-delegator)`},
		{"system:auth-delegator with a wider rule", role("system:auth-delegator", tokenReviews+`,{"apiGroups":["authorization.k8s.io"],"resources":["subjectaccessreviews","selfsubjectrulesreviews"],"verbs":["create"]}`),
			"gives create subjectaccessreviews,selfsubjectrulesreviews in API groups authorization.k8s.io, beyond the chart's"},
		{"the store with every verb", role("prod-gateway-store", `{"apiGroups":["k8s.aerolvm.io"],"resources":["sandboxtemplates","sandboxwarmpools"],"verbs":["*"]}`),
			"ClusterRoleBinding prod-gateway-store gives * sandboxtemplates,sandboxwarmpools in API groups k8s.aerolvm.io, beyond the chart's agent-sandbox API rights (ClusterRole prod-gateway-store)"},
		{"the store on Secrets too", role("prod-gateway-store", `{"apiGroups":["k8s.aerolvm.io",""],"resources":["sandboxtemplates","sandboxwarmpools","secrets"],"verbs":["get","list","watch","create","update","patch","delete"]}`),
			`sandboxtemplates,sandboxwarmpools,secrets in API groups k8s.aerolvm.io,"", beyond the chart's`},
		{"the store in every API group", role("prod-gateway-store", `{"apiGroups":["*"],"resources":["sandboxtemplates","sandboxwarmpools"],"verbs":["get","list","watch","create","update","patch","delete"]}`),
			"in API groups *, beyond the chart's"},
		{"the store with URLs", role("prod-gateway-store", storeRule+`,{"nonResourceURLs":["/metrics"],"verbs":["get"]}`),
			"ClusterRoleBinding prod-gateway-store gives get URL /metrics, beyond the chart's agent-sandbox API rights"},
		{"the auth reader on every ConfigMap", role("kube-system/extension-apiserver-authentication-reader", `{"apiGroups":[""],"resources":["configmaps"],"verbs":["get","list","watch"]}`),
			`RoleBinding kube-system/prod-gateway-auth-reader gives get,list,watch configmaps in API groups "", beyond the chart's`},
		{"the auth reader on its ConfigMap by another name", role("kube-system/extension-apiserver-authentication-reader", `{"apiGroups":[""],"resources":["configmaps"],"resourceNames":["extension-apiserver-authentication","kubeadm-config"],"verbs":["get"]}`),
			"named extension-apiserver-authentication,kubeadm-config"},

		// The chart's names, in another place.
		{"the auth reader's binding in another namespace", both(
			replace(k8sAuthReaderRB, strings.Replace(k8sAuthReaderRB, `"namespace":"kube-system"`, `"namespace":"aerolvm-system"`, 1)),
			func(f *fakeK8s) {
				f.roles["aerolvm-system/extension-apiserver-authentication-reader"] = k8sAuthReaderRole
			}),
			"RoleBinding aerolvm-system/prod-gateway-auth-reader gives get,list,watch configmaps on ConfigMap extension-apiserver-authentication (Role extension-apiserver-authentication-reader)"},
		{"the auth reader bound to a ClusterRole", both(
			replace(k8sAuthReaderRB, strings.Replace(k8sAuthReaderRB, `"kind":"Role"`, `"kind":"ClusterRole"`, 1)),
			func(f *fakeK8s) { f.roles["extension-apiserver-authentication-reader"] = k8sAuthReaderRole }),
			"RoleBinding kube-system/prod-gateway-auth-reader gives get,list,watch configmaps on ConfigMap extension-apiserver-authentication (ClusterRole extension-apiserver-authentication-reader)"},
		{"the auth reader cluster-wide", both(addCRB(k8sGatewayBinding("prod-gateway-auth-reader", "", "ClusterRole", "extension-apiserver-authentication-reader")),
			func(f *fakeK8s) { f.roles["extension-apiserver-authentication-reader"] = k8sAuthReaderRole }),
			"ClusterRoleBinding prod-gateway-auth-reader gives get,list,watch configmaps (ClusterRole extension-apiserver-authentication-reader)"},
		{"the auth delegator in one namespace", addRB(k8sGatewayBinding("prod-gateway-auth-delegator", "aerolvm-system", "ClusterRole", "system:auth-delegator")),
			"RoleBinding aerolvm-system/prod-gateway-auth-delegator gives create tokenreviews in API groups authentication.k8s.io (ClusterRole system:auth-delegator)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := agentSandboxK8s()
			tc.change(f)
			got := k8sResults(k8sVerify(context.Background(), f.env(), k8sClusterOpts))[k8sRuleSignerRights]
			wantResult := k8sFail
			if tc.want == "" {
				wantResult = k8sPass
			}
			if !strings.HasPrefix(got, wantResult+": ") || !strings.Contains(got, tc.want) {
				t.Fatalf("%s = %q, want %s with %q", k8sRuleSignerRights, got, wantResult, tc.want)
			}
		})
	}

	// The pass names each binding it read, the API's three among them.
	got := k8sResults(k8sVerify(context.Background(), agentSandboxK8s().env(), k8sClusterOpts))[k8sRuleSignerRights]
	want := "pass: ClusterRoleBinding prod-gateway-auth-delegator, ClusterRoleBinding prod-gateway-store, " +
		"RoleBinding aerolvm-system/prod-gateway-signer, RoleBinding kube-system/prod-gateway-auth-reader"
	if got != want {
		t.Fatalf("%s = %q, want %q", k8sRuleSignerRights, got, want)
	}
}

// TestK8sAgentSandboxGrantOfSubjects: a binding is one of the chart's only
// when every subject is a gateway account with the API on, all of one
// cluster, and its kind, place and names are the chart's for that
// cluster. Anything else is judged as any other binding.
func TestK8sAgentSandboxGrantOfSubjects(t *testing.T) {
	apiAccounts := map[k8sAccount]string{
		{"aerolvm-system", "prod-gateway"}:   "prod",
		{"aerolvm-system", "prod-gateway-b"}: "prod",
		{"aerolvm-dev", "dev-gateway"}:       "dev",
		{"aerolvm-system", "blank-gateway"}:  "",
	}
	const (
		prod  = `{"kind":"ServiceAccount","name":"prod-gateway","namespace":"aerolvm-system"}`
		prodB = `{"kind":"ServiceAccount","name":"prod-gateway-b","namespace":"aerolvm-system"}`
		dev   = `{"kind":"ServiceAccount","name":"dev-gateway","namespace":"aerolvm-dev"}`
	)
	binding := func(name, ns, roleKind, role string, subjects ...string) k8sBinding {
		meta := `"name":"` + name + `"`
		if ns != "" {
			meta += `,"namespace":"` + ns + `"`
		}
		var b k8sBinding
		raw := `{"metadata":{` + meta + `},"roleRef":{"kind":"` + roleKind + `","name":"` + role + `"},"subjects":[` + strings.Join(subjects, ",") + `]}`
		if err := json.Unmarshal([]byte(raw), &b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, tc := range []struct {
		name        string
		b           k8sBinding
		clusterWide bool
		want        string // the grant's name, or "" for none
	}{
		{"the store", binding("prod-gateway-store", "", "ClusterRole", "prod-gateway-store", prod), true, "gateway-store"},
		{"the store for both of prod's gateway accounts", binding("prod-gateway-store", "", "ClusterRole", "prod-gateway-store", prod, prodB), true, "gateway-store"},
		{"the reader", binding("prod-gateway-auth-reader", "kube-system", "Role", "extension-apiserver-authentication-reader", prod), false, "gateway-auth-reader"},
		{"the store for prod's and dev's gateways", binding("prod-gateway-store", "", "ClusterRole", "prod-gateway-store", prod, dev), true, ""},
		{"prod's store for dev's gateways, then prod's", binding("prod-gateway-store", "", "ClusterRole", "prod-gateway-store", dev, prod), true, ""},
		{"no subject", binding("prod-gateway-store", "", "ClusterRole", "prod-gateway-store"), true, ""},
		{"a user named like the account", binding("prod-gateway-store", "", "ClusterRole", "prod-gateway-store", `{"kind":"User","name":"prod-gateway","namespace":"aerolvm-system"}`), true, ""},
		{"a gateway with no cluster label", binding("-gateway-store", "", "ClusterRole", "-gateway-store", `{"kind":"ServiceAccount","name":"blank-gateway","namespace":"aerolvm-system"}`), true, ""},
		{"a gateway with no cluster label, then prod's", binding("prod-gateway-store", "", "ClusterRole", "prod-gateway-store", `{"kind":"ServiceAccount","name":"blank-gateway","namespace":"aerolvm-system"}`, prod), true, ""},
		{"the reader's Role from a ClusterRoleBinding", binding("prod-gateway-auth-reader", "", "Role", "extension-apiserver-authentication-reader", prod), true, ""},
		{"dev's delegator name for prod", binding("dev-gateway-auth-delegator", "", "ClusterRole", "system:auth-delegator", prod), true, ""},
	} {
		g, ok := k8sAgentSandboxGrantOf(tc.b, tc.clusterWide, apiAccounts)
		if ok != (tc.want != "") || g.name != tc.want {
			t.Errorf("%s: grant %q (%v), want %q", tc.name, g.name, ok, tc.want)
		}
	}
}

// TestK8sPodAgentEnvLastWins: the agent container's last entry for a name
// is the value it runs with, and no other container's counts.
func TestK8sPodAgentEnvLastWins(t *testing.T) {
	var p k8sPod
	raw := `{"spec":{"containers":[` +
		`{"name":"sidecar","env":[{"name":"SB_ZONE","value":"sidecar"}]},` +
		`{"name":"agent","env":[{"name":"SB_ZONE","value":"a"},{"name":"SB_OTHER","value":"x"},{"name":"SB_ZONE","value":"b"}]}]}}`
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"SB_ZONE": "b", "SB_OTHER": "x", "SB_NONE": ""} {
		if got := p.agentEnv(name); got != want {
			t.Errorf("agentEnv(%s) = %q, want %q", name, got, want)
		}
	}
}

// TestK8sRuleSame pins the rule comparison the agent-sandbox API's pass
// rests on: the same values in any order, and no field left out.
func TestK8sRuleSame(t *testing.T) {
	base := k8sRule{APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: []string{"a"}, Verbs: []string{"get", "list"}}
	for _, tc := range []struct {
		name string
		rule k8sRule
		same bool
	}{
		{"itself", base, true},
		{"another order, a repeat", k8sRule{APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: []string{"a", "a"}, Verbs: []string{"list", "get"}}, true},
		{"another group", k8sRule{APIGroups: []string{"apps"}, Resources: []string{"configmaps"}, ResourceNames: []string{"a"}, Verbs: []string{"get", "list"}}, false},
		{"another resource", k8sRule{APIGroups: []string{""}, Resources: []string{"secrets"}, ResourceNames: []string{"a"}, Verbs: []string{"get", "list"}}, false},
		{"no names", k8sRule{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"get", "list"}}, false},
		{"another verb", k8sRule{APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: []string{"a"}, Verbs: []string{"get", "watch"}}, false},
		{"URLs too", k8sRule{APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: []string{"a"}, Verbs: []string{"get", "list"}, NonResourceURLs: []string{"/x"}}, false},
	} {
		if got := base.same(tc.rule); got != tc.same || tc.rule.same(base) != tc.same {
			t.Errorf("%s: same = %v, want %v", tc.name, got, tc.same)
		}
	}
}

// TestChartAgentSandboxAPIBindingsPassVerify renders the real chart for a
// remote cell, with the agent-sandbox API on and off, and runs the signing
// rights check on what it renders: the gateway's pod as the operator makes
// it from the chart's pod template, and every binding and role. Each must
// pass. So a binding the chart adds for the gateways, or a right it adds to
// one, fails here before verify fails it on a customer's cell (#2441). It
// needs Helm 3.8 or later (HELM, AEROLVM_CHART_TOOLS=require).
func TestChartAgentSandboxAPIBindingsPassVerify(t *testing.T) {
	helm := preflightChartHelm(t)
	values := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(values, []byte(pfChartValues), 0o600); err != nil {
		t.Fatal(err)
	}
	api := []string{
		"ClusterRoleBinding cell-b-gateway-auth-delegator",
		"ClusterRoleBinding cell-b-gateway-store",
		"RoleBinding kube-system/cell-b-gateway-auth-reader",
	}
	for _, on := range []bool{true, false} {
		t.Run(fmt.Sprintf("agentSandboxAPI.enabled=%v", on), func(t *testing.T) {
			raw, err := exec.Command(helm, "template", "aerolvm", filepath.Join("..", "..", "charts", "aerolvm"), "--namespace", "aerolvm",
				"-f", values, "--kube-version", "v1.31.0", "--api-versions=apps/v1/StatefulSet,admissionregistration.k8s.io/v1/ValidatingAdmissionPolicy",
				"--set", fmt.Sprintf("cluster.agentSandboxAPI.enabled=%v", on)).Output()
			if err != nil {
				var ee *exec.ExitError
				if errors.As(err, &ee) {
					t.Fatalf("helm template: %s", ee.Stderr)
				}
				t.Fatal(err)
			}
			f, pod := k8sSignerFromRender(t, raw, "aerolvm", "cell-b")
			if pod.signerSecret() != "cell-b-gateway-signer" {
				t.Fatalf("the rendered gateway keeps its keys in %q: not a remote cell's gateway", pod.signerSecret())
			}
			if got := pod.agentEnv("SB_AGENT_SANDBOX_API") == "true"; got != on {
				t.Fatalf("the rendered gateway's SB_AGENT_SANDBOX_API is %q", pod.agentEnv("SB_AGENT_SANDBOX_API"))
			}
			// Kubernetes' own roles, which no chart renders.
			f.roles["system:auth-delegator"] = k8sAuthDelegatorRole
			f.roles["kube-system/extension-apiserver-authentication-reader"] = k8sAuthReaderRole

			checks := k8sSignerRights(context.Background(), f.env(), []k8sPod{pod})
			if len(checks) != 1 || checks[0].Result != k8sPass {
				t.Fatalf("the chart's own render: %+v", checks)
			}
			for _, b := range api {
				if strings.Contains(checks[0].Detail, b) != on {
					t.Errorf("API on %v, yet the pass names %q: %v", on, b, !on)
				}
			}
			if !strings.Contains(checks[0].Detail, "RoleBinding aerolvm/cell-b-gateway-signer") {
				t.Errorf("the pass does not name the signing Secret's binding: %s", checks[0].Detail)
			}
		})
	}
}

// k8sSignerFromRender reads a helm template render into the fake's
// bindings and roles (an object with no namespace is in ns, the release's)
// and the gateway pod the operator makes from the chart's pod template: the
// template's labels and spec, and the labels the operator adds
// (operator/internal/controller/podspec.go, LabelCluster and LabelComponent).
func k8sSignerFromRender(t *testing.T, raw []byte, ns, cluster string) (*fakeK8s, k8sPod) {
	t.Helper()
	f := &fakeK8s{roles: map[string]string{}}
	var roleBindings, clusterRoleBindings []any
	var gateway string
	asJSON := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("helm template output: %v", err)
		}
		if doc == nil {
			continue
		}
		meta, _ := doc["metadata"].(map[string]any)
		if meta == nil {
			continue
		}
		name, _ := meta["name"].(string)
		where, _ := meta["namespace"].(string)
		if where == "" {
			where = ns
		}
		switch doc["kind"] {
		case "RoleBinding":
			meta["namespace"] = where
			roleBindings = append(roleBindings, doc)
		case "ClusterRoleBinding":
			clusterRoleBindings = append(clusterRoleBindings, doc)
		case "Role":
			f.roles[where+"/"+name] = asJSON(doc)
		case "ClusterRole":
			f.roles[name] = asJSON(doc)
		case "ConfigMap":
			if name == "aerolvm-pod-templates" {
				data, _ := doc["data"].(map[string]any)
				gateway, _ = data["gateway"].(string)
			}
		}
	}
	if gateway == "" {
		t.Fatal("the render has no gateway pod template (ConfigMap aerolvm-pod-templates, key gateway)")
	}
	f.roleBindings = asJSON(map[string]any{"items": roleBindings})
	f.clusterRoleBindings = asJSON(map[string]any{"items": clusterRoleBindings})

	var tmpl map[string]any
	if err := yaml.Unmarshal([]byte(gateway), &tmpl); err != nil {
		t.Fatalf("the gateway pod template: %v", err)
	}
	labels := map[string]any{}
	if m, ok := tmpl["metadata"].(map[string]any); ok {
		if l, ok := m["labels"].(map[string]any); ok {
			labels = l
		}
	}
	labels["aerolvm.io/cluster"] = cluster
	labels[k8sComponent] = "gateway"
	var pod k8sPod
	podJSON := asJSON(map[string]any{
		"metadata": map[string]any{"name": cluster + "-gateway-a", "namespace": ns, "labels": labels},
		"spec":     tmpl["spec"],
	})
	if err := json.Unmarshal([]byte(podJSON), &pod); err != nil {
		t.Fatalf("the gateway pod: %v", err)
	}
	return f, pod
}
