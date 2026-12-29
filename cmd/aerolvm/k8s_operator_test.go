package main

import (
	"context"
	"strings"
	"testing"
)

// The chart's operator bindings (templates/operator.yaml, #2463), cut down:
// its Role in both namespaces, its Role in default, and its ClusterRole.
// An unrelated binding in the release namespace names another account.
const (
	k8sOperatorBindings = `{"items":[
  {"metadata":{"name":"aerolvm-operator","namespace":"aerolvm-system"},"roleRef":{"kind":"Role","name":"aerolvm-operator"},"subjects":[{"kind":"ServiceAccount","name":"aerolvm-operator","namespace":"aerolvm-system"}]},
  {"metadata":{"name":"aerolvm-operator","namespace":"aerolvm-workers"},"roleRef":{"kind":"Role","name":"aerolvm-operator"},"subjects":[{"kind":"ServiceAccount","name":"aerolvm-operator","namespace":"aerolvm-system"}]},
  {"metadata":{"name":"aerolvm-operator-api-server","namespace":"default"},"roleRef":{"kind":"Role","name":"aerolvm-operator-api-server"},"subjects":[{"kind":"ServiceAccount","name":"aerolvm-operator","namespace":"aerolvm-system"}]},
  {"metadata":{"name":"other","namespace":"aerolvm-system"},"roleRef":{"kind":"Role","name":"other"},"subjects":[{"kind":"ServiceAccount","name":"other-app"}]}]}`
	k8sOperatorClusterBindings = `{"items":[
  {"metadata":{"name":"aerolvm-operator"},"roleRef":{"kind":"ClusterRole","name":"aerolvm-operator"},"subjects":[{"kind":"ServiceAccount","name":"aerolvm-operator","namespace":"aerolvm-system"}]},
  {"metadata":{"name":"system:basic-user"},"roleRef":{"kind":"ClusterRole","name":"system:basic-user"},"subjects":[{"kind":"Group","name":"system:authenticated"}]}]}`
)

func k8sOperatorRoles() map[string]string {
	return map[string]string{
		"aerolvm-system/aerolvm-operator": `{"rules":[
  {"apiGroups":[""],"resources":["pods","secrets"],"verbs":["get","list","watch","create","update","patch","delete"]},
  {"apiGroups":[""],"resources":["configmaps"],"resourceNames":["prod-ca-pins","prod-edge-report"],"verbs":["update"]},
  {"apiGroups":["aerolvm.io"],"resources":["aerolclusters","aerolnodes"],"verbs":["get","list","watch","create","update","patch","delete"]}]}`,
		"aerolvm-workers/aerolvm-operator": `{"rules":[
  {"apiGroups":[""],"resources":["pods"],"verbs":["get","list","watch","create","patch","delete"]},
  {"apiGroups":["aerolvm.io"],"resources":["aerolclusters","aerolnodes"],"verbs":["get","list","watch"]}]}`,
		"default/aerolvm-operator-api-server": `{"rules":[{"apiGroups":[""],"resources":["services"],"resourceNames":["kubernetes"],"verbs":["get"]}]}`,
		"aerolvm-operator":                    `{"rules":[{"apiGroups":[""],"resources":["nodes"],"verbs":["get","list","watch"]},{"apiGroups":["authentication.k8s.io"],"resources":["tokenreviews"],"verbs":["create"]}]}`,
	}
}

func TestK8sOperatorRightsListed(t *testing.T) {
	with := func(edit func(*fakeK8s)) *fakeK8s {
		f := clusterK8s()
		edit(f)
		return f
	}
	for _, tc := range []struct {
		name string
		f    *fakeK8s
		want string // the row's result and detail; "" for no row
		part bool   // want is only part of the detail
	}{
		{name: "the chart's bindings, each rule on one line", f: clusterK8s(),
			want: "pass: cluster-wide (ClusterRole aerolvm-operator): get,list,watch nodes; create authentication.k8s.io/tokenreviews" +
				" | in aerolvm-system (Role aerolvm-operator): get,list,watch,create,update,patch,delete pods,secrets; update configmaps named prod-ca-pins,prod-edge-report;" +
				" get,list,watch,create,update,patch,delete aerolvm.io/aerolclusters,aerolvm.io/aerolnodes" +
				" | in aerolvm-workers (Role aerolvm-operator): get,list,watch,create,patch,delete pods; get,list,watch aerolvm.io/aerolclusters,aerolvm.io/aerolnodes" +
				" | in default (Role aerolvm-operator-api-server): get services named kubernetes"},
		// A binding someone added by hand shows too: the row lists what the
		// account holds, not what the chart gave it.
		{name: "cluster-admin for every account of the release namespace", f: with(func(f *fakeK8s) {
			f.clusterRoleBindings = strings.Replace(f.clusterRoleBindings, `{"kind":"Group","name":"system:authenticated"}`, `{"kind":"Group","name":"system:serviceaccounts:aerolvm-system"}`, 1)
			f.clusterRoleBindings = strings.Replace(f.clusterRoleBindings, `"name":"system:basic-user"},"subjects"`, `"name":"cluster-admin"},"subjects"`, 1)
			f.roles["cluster-admin"] = k8sAdminRole
		}), want: " | cluster-wide (ClusterRole cluster-admin): * */*; * URL * | in aerolvm-system", part: true},
		{name: "no binding names the account", f: with(func(f *fakeK8s) {
			f.roleBindings, f.clusterRoleBindings = `{"items":[]}`, `{"items":[]}`
		}), want: "pass: no binding names the operator's account: it holds no rights"},
		{name: "the bindings cannot be read", f: with(func(f *fakeK8s) { f.roleBindings = "" }),
			want: "warn: cannot read the operator's rights: forbidden"},
		{name: "a bound role cannot be read", f: with(func(f *fakeK8s) { delete(f.roles, "aerolvm-operator") }),
			want: "warn: cannot read the operator's rights: ClusterRoleBinding aerolvm-operator: ClusterRole aerolvm-operator: forbidden"},
		// Single mode has no operator: no row.
		{name: "no operator pod", f: with(func(f *fakeK8s) {
			f.pods = strings.Replace(k8sClusterPods, `"app.kubernetes.io/component":"operator"`, `"app.kubernetes.io/component":"tools"`, 1)
		})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pods, err := k8sPods(context.Background(), tc.f.env(), k8sClusterOpts)
			if err != nil {
				t.Fatal(err)
			}
			checks := k8sOperatorRights(context.Background(), tc.f.env(), pods, k8sClusterOpts.namespace)
			got := ""
			for _, c := range checks {
				if c.Name != k8sRuleOperatorRights {
					t.Fatalf("row %q, want %q", c.Name, k8sRuleOperatorRights)
				}
				got = c.Result + ": " + c.Detail
			}
			if len(checks) > 1 || (!tc.part && got != tc.want) || (tc.part && !strings.Contains(got, tc.want)) {
				t.Errorf("got %d row(s), %q\nwant %q", len(checks), got, tc.want)
			}
		})
	}
}

// The row is part of a full verify run on a cluster-mode install, and
// passes there.
func TestK8sVerifyListsTheOperatorsRights(t *testing.T) {
	for _, c := range k8sVerify(context.Background(), clusterK8s().env(), k8sClusterOpts) {
		if c.Name == k8sRuleOperatorRights {
			if c.Result != k8sPass || !strings.Contains(c.Detail, "in aerolvm-workers (Role aerolvm-operator)") {
				t.Errorf("%s: %s", c.Result, c.Detail)
			}
			return
		}
	}
	t.Fatal("verify reports no row for the operator's rights")
}
