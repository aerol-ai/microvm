package main

import (
	"context"
	"strings"
	"testing"
)

// A remote cell's gateway as the operator makes it from the chart
// (gateway-signer.yaml, _controlpod.tpl): its own account, no automounted
// token, the API token in agent alone, and setup's join token for the
// operator's audience.
const (
	k8sSignerGatewaySpec = `"spec":{"serviceAccountName":"prod-gateway","automountServiceAccountToken":false,
    "volumes":[{"name":"gateway-api-token","projected":{"sources":[{"serviceAccountToken":{"expirationSeconds":3607,"path":"token"}},{"configMap":{"name":"kube-root-ca.crt"}}]}},
      {"name":"join-identity","projected":{"sources":[{"serviceAccountToken":{"audience":"aerolvm.io/join","expirationSeconds":600,"path":"token"}}]}}],
    "initContainers":[{"name":"setup","image":"ghcr.io/aerol-ai/aerolvm:v1","volumeMounts":[{"name":"join-identity","mountPath":"/var/run/aerolvm/join"}]}],
    "containers":[{"name":"agent","image":"ghcr.io/aerol-ai/aerolvm:v1","ports":[{"containerPort":21212}],
       "env":[{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET","value":"prod-gateway-signer"}],
       "volumeMounts":[{"name":"gateway-api-token","mountPath":"/var/run/secrets/kubernetes.io/serviceaccount","readOnly":true}]},
      {"name":"edge","image":"ghcr.io/aerol-ai/aerolvm-edge:v1"}]},"status":{"podIP":"10.244.1.4"}`
	k8sPlainGatewaySpec = `"spec":{"automountServiceAccountToken":false,"containers":[{"name":"gateway","image":"ghcr.io/aerol-ai/aerolvm:v1","ports":[{"containerPort":21212}]}]},"status":{"podIP":"10.244.1.4"}`
	k8sSignerBindings   = `{"items":[
  {"metadata":{"name":"prod-gateway-signer","namespace":"aerolvm-system"},"roleRef":{"kind":"Role","name":"prod-gateway-signer"},"subjects":[{"kind":"ServiceAccount","name":"prod-gateway","namespace":"aerolvm-system"}]},
  {"metadata":{"name":"other","namespace":"aerolvm-system"},"roleRef":{"kind":"Role","name":"other"},"subjects":[{"kind":"ServiceAccount","name":"other-app"}]}]}`
	k8sSignerClusterBindings = `{"items":[
  {"metadata":{"name":"system:basic-user"},"roleRef":{"kind":"ClusterRole","name":"system:basic-user"},"subjects":[{"kind":"Group","name":"system:authenticated"}]}]}`
	k8sSignerRole = `{"rules":[{"apiGroups":[""],"resources":["secrets"],"resourceNames":["prod-gateway-signer"],"verbs":["get","update"]},{"apiGroups":[""],"resources":["configmaps"],"resourceNames":["prod-gateway-root"],"verbs":["get","update"]}]}`
	k8sAdminRole  = `{"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]},{"nonResourceURLs":["*"],"verbs":["*"]}]}`
)

// remoteCellK8s is a clean cluster-mode install whose gateway is a remote
// cell's: every check passes.
func remoteCellK8s() *fakeK8s {
	f := clusterK8s()
	f.pods = strings.Replace(f.pods, k8sPlainGatewaySpec, k8sSignerGatewaySpec, 1)
	f.roleBindings, f.clusterRoleBindings = k8sSignerBindings, k8sSignerClusterBindings
	f.roles = map[string]string{"aerolvm-system/prod-gateway-signer": k8sSignerRole}
	f.health = map[string]string{"prod-gateway-abc": `{"status":"ok","cluster_link":{"state":"up"}}`}
	f.aerolClusterJSON = map[string]string{"aerolvm-system/prod": `{"spec":{"orchestrator":{"remote":{"enrollmentSecret":{"name":"enroll"}}}}}`}
	return f
}

func TestK8sVerifyRemoteCellPasses(t *testing.T) {
	f := remoteCellK8s()
	if !strings.Contains(f.pods, "SB_CLUSTER_GATEWAY_SIGNER_SECRET") {
		t.Fatal("the fixture's gateway is not a remote cell's: k8sClusterPods changed")
	}
	checks := k8sVerify(context.Background(), f.env(), k8sClusterOpts)
	for _, c := range checks {
		if c.Result != k8sPass {
			t.Errorf("%s: %s %s", c.Name, c.Result, c.Detail)
		}
	}
	got := k8sResults(checks)
	for rule, want := range map[string]string{
		k8sRuleNoAPI:        "pass: the 1 operator pod(s) hold one by design; the 1 remote-cell gateway(s) hold one in agent, for their signing Secret (see the signing Secret check)",
		k8sRuleSignerRights: "pass: RoleBinding aerolvm-system/prod-gateway-signer",
	} {
		if got[rule] != want {
			t.Errorf("%s = %q, want %q", rule, got[rule], want)
		}
	}
	// An install with no remote-cell gateway does not report the rule.
	if _, ok := k8sResults(k8sVerify(context.Background(), clusterK8s().env(), k8sClusterOpts))[k8sRuleSignerRights]; ok {
		t.Fatal("a cell with no signing gateway reports the signing Secret rule")
	}
}

func TestK8sVerifyRemoteCellRefuses(t *testing.T) {
	gateway := func(f *fakeK8s, old, new string) {
		if !strings.Contains(f.pods, old) {
			panic("fixture has no " + old)
		}
		f.pods = strings.Replace(f.pods, old, new, 1)
	}
	role := func(rules string) func(f *fakeK8s) {
		return func(f *fakeK8s) { f.roles["aerolvm-system/prod-gateway-signer"] = `{"rules":[` + rules + `]}` }
	}
	for _, tc := range []struct {
		name   string
		change func(f *fakeK8s)
		rule   string
		want   string
	}{
		{"the token automounted", func(f *fakeK8s) {
			gateway(f, `"serviceAccountName":"prod-gateway","automountServiceAccountToken":false`, `"serviceAccountName":"prod-gateway"`)
		}, k8sRuleNoAPI, "prod-gateway-abc: automountServiceAccountToken is not false"},
		{"the token in edge too", func(f *fakeK8s) {
			gateway(f, `{"name":"edge","image":"ghcr.io/aerol-ai/aerolvm-edge:v1"}`,
				`{"name":"edge","image":"ghcr.io/aerol-ai/aerolvm-edge:v1","volumeMounts":[{"name":"gateway-api-token","mountPath":"/t"}]}`)
		}, k8sRuleNoAPI, "prod-gateway-abc: volume gateway-api-token puts a service account token outside the agent container"},
		{"the token in setup too", func(f *fakeK8s) {
			gateway(f, `"volumeMounts":[{"name":"join-identity","mountPath":"/var/run/aerolvm/join"}]`,
				`"volumeMounts":[{"name":"join-identity","mountPath":"/var/run/aerolvm/join"},{"name":"gateway-api-token","mountPath":"/t"}]`)
		}, k8sRuleNoAPI, "volume gateway-api-token puts a service account token outside the agent container"},
		// The setting alone lets no other pod keep a token.
		{"a server with the setting", func(f *fakeK8s) {
			f.pods = strings.Replace(f.pods, `"app.kubernetes.io/component":"server"}},
  "spec":{"automountServiceAccountToken":false,"containers":[{"name":"server",`, `"app.kubernetes.io/component":"server"}},
  "spec":{"automountServiceAccountToken":false,"volumes":[{"name":"t","projected":{"sources":[{"serviceAccountToken":{"path":"token"}}]}}],"containers":[{"name":"agent","env":[{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET","value":"prod-gateway-signer"}],`, 1)
		}, k8sRuleNoAPI, "prod-server-0: volume t holds a service account token"},
		{"list too", role(`{"apiGroups":[""],"resources":["secrets"],"resourceNames":["prod-gateway-signer"],"verbs":["get","update","list"]}`),
			k8sRuleSignerRights, "RoleBinding aerolvm-system/prod-gateway-signer gives get,update,list secrets (Role prod-gateway-signer)"},
		{"delete too", role(`{"apiGroups":[""],"resources":["secrets"],"resourceNames":["prod-gateway-signer"],"verbs":["delete"]}`),
			k8sRuleSignerRights, "gives delete secrets"},
		{"every Secret", role(`{"apiGroups":[""],"resources":["secrets"],"verbs":["get"]}`),
			k8sRuleSignerRights, "gives get secrets on every Secret"},
		{"another Secret", role(`{"apiGroups":[""],"resources":["secrets"],"resourceNames":["prod-gateway-signer","prod-worker-a-join"],"verbs":["get"]}`),
			k8sRuleSignerRights, "gives get secrets on Secret prod-worker-a-join"},
		// The name comes from the cluster label, not the pod's own setting:
		// a gateway pointed at another Secret, with a Role to match, fails.
		{"the setting names another Secret", func(f *fakeK8s) {
			gateway(f, `"env":[{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET","value":"prod-gateway-signer"}]`,
				`"env":[{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET","value":"data-ring-wrapped"}]`)
			role(`{"apiGroups":[""],"resources":["secrets"],"resourceNames":["data-ring-wrapped"],"verbs":["get","update"]}`)(f)
		}, k8sRuleSignerRights, "aerolvm-system/prod-gateway-abc keeps its keys in data-ring-wrapped, not prod-gateway-signer"},
		{"ConfigMaps", role(`{"apiGroups":[""],"resources":["configmaps"],"resourceNames":["prod-gateway-signer"],"verbs":["get"]}`),
			k8sRuleSignerRights, "gives get configmaps"},
		// #2004: the root ConfigMap, read and updated by name, here and in
		// the workers' namespace, as the chart gives.
		{"the root ConfigMap", role(k8sSignerRoleRule + `,` + k8sRootRule), k8sRuleSignerRights, ""},
		{"the root ConfigMap in the workers' namespace", func(f *fakeK8s) {
			f.roleBindings = strings.Replace(f.roleBindings, `{"items":[`, `{"items":[
  {"metadata":{"name":"prod-gateway-root","namespace":"aerolvm-workers"},"roleRef":{"kind":"Role","name":"prod-gateway-root"},"subjects":[{"kind":"ServiceAccount","name":"prod-gateway","namespace":"aerolvm-system"}]},`, 1)
			f.roles["aerolvm-workers/prod-gateway-root"] = `{"rules":[` + k8sRootRule + `]}`
		}, k8sRuleSignerRights, ""},
		{"the root ConfigMap patched too", role(`{"apiGroups":[""],"resources":["configmaps"],"resourceNames":["prod-gateway-root"],"verbs":["get","update","patch"]}`),
			k8sRuleSignerRights, "gives get,update,patch configmaps on ConfigMap prod-gateway-root"},
		{"another cluster's root ConfigMap", role(`{"apiGroups":[""],"resources":["configmaps"],"resourceNames":["dev-gateway-root"],"verbs":["get","update"]}`),
			k8sRuleSignerRights, "on ConfigMap dev-gateway-root"},
		{"every ConfigMap", role(`{"apiGroups":[""],"resources":["configmaps"],"verbs":["get"]}`),
			k8sRuleSignerRights, "gives get configmaps on every ConfigMap"},
		{"a Secret in the workers' namespace", func(f *fakeK8s) {
			f.roleBindings = strings.Replace(f.roleBindings, `{"items":[`, `{"items":[
  {"metadata":{"name":"prod-gateway-root","namespace":"aerolvm-workers"},"roleRef":{"kind":"Role","name":"prod-gateway-root"},"subjects":[{"kind":"ServiceAccount","name":"prod-gateway","namespace":"aerolvm-system"}]},`, 1)
			f.roles["aerolvm-workers/prod-gateway-root"] = `{"rules":[` + k8sRootRule + `,` + k8sSignerRoleRule + `]}`
		}, k8sRuleSignerRights, "RoleBinding aerolvm-workers/prod-gateway-root gives get,update secrets"},
		// #2168: the identity file's ConfigMap, read only, by the name the
		// gateway's setting gives.
		{"the identity ConfigMap, read only", func(f *fakeK8s) {
			gateway(f, `"env":[{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET","value":"prod-gateway-signer"}]`,
				`"env":[{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET","value":"prod-gateway-signer"},{"name":"SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP","value":"corp-identity"}]`)
			role(k8sSignerRoleRule + `,` + k8sRootRule + `,{"apiGroups":[""],"resources":["configmaps"],"resourceNames":["corp-identity"],"verbs":["get"]}`)(f)
		}, k8sRuleSignerRights, ""},
		{"the identity ConfigMap written", func(f *fakeK8s) {
			gateway(f, `"env":[{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET","value":"prod-gateway-signer"}]`,
				`"env":[{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET","value":"prod-gateway-signer"},{"name":"SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP","value":"corp-identity"}]`)
			role(`{"apiGroups":[""],"resources":["configmaps"],"resourceNames":["corp-identity"],"verbs":["get","update"]}`)(f)
		}, k8sRuleSignerRights, "gives get,update configmaps on ConfigMap corp-identity"},
		{"an identity ConfigMap the gateway does not name", role(`{"apiGroups":[""],"resources":["configmaps"],"resourceNames":["corp-identity"],"verbs":["get"]}`),
			k8sRuleSignerRights, "on ConfigMap corp-identity"},
		{"pods", role(`{"apiGroups":[""],"resources":["pods"],"verbs":["get"]}`),
			k8sRuleSignerRights, "gives get pods in API groups"},
		{"another API group", role(`{"apiGroups":["apps"],"resources":["secrets"],"resourceNames":["prod-gateway-signer"],"verbs":["get"]}`),
			k8sRuleSignerRights, "in API groups apps"},
		{"URLs in a RoleBinding give nothing", role(k8sSignerRoleRule + `,{"nonResourceURLs":["/metrics"],"verbs":["get"]}`), k8sRuleSignerRights, ""},
		{"a rule with no resources gives nothing", role(k8sSignerRoleRule + `,{"apiGroups":[""],"verbs":["get"]}`), k8sRuleSignerRights, ""},
		{"the same Role in another namespace", func(f *fakeK8s) {
			f.roleBindings = strings.Replace(f.roleBindings, `"name":"prod-gateway-signer","namespace":"aerolvm-system"`, `"name":"prod-gateway-signer","namespace":"aerolvm-workers"`, 1)
			f.roles["aerolvm-workers/prod-gateway-signer"] = k8sSignerRole
		}, k8sRuleSignerRights, "RoleBinding aerolvm-workers/prod-gateway-signer gives get,update secrets"},
		{"cluster-wide", func(f *fakeK8s) {
			f.clusterRoleBindings = strings.Replace(f.clusterRoleBindings, `"name":"system:basic-user"},"roleRef":{"kind":"ClusterRole","name":"system:basic-user"},"subjects":[{"kind":"Group","name":"system:authenticated"}]`,
				`"name":"gw"},"roleRef":{"kind":"ClusterRole","name":"gw"},"subjects":[{"kind":"ServiceAccount","name":"prod-gateway","namespace":"aerolvm-system"}]`, 1)
			f.roles["gw"] = k8sSignerRole
		}, k8sRuleSignerRights, "ClusterRoleBinding gw gives get,update secrets (ClusterRole gw)"},
		// The root ConfigMap's rule is allowed in any one namespace, but
		// never cluster-wide: in every namespace it is a write nothing
		// needs.
		{"the root ConfigMap cluster-wide", func(f *fakeK8s) {
			f.clusterRoleBindings = strings.Replace(f.clusterRoleBindings, `"name":"system:basic-user"},"roleRef":{"kind":"ClusterRole","name":"system:basic-user"},"subjects":[{"kind":"Group","name":"system:authenticated"}]`,
				`"name":"gw"},"roleRef":{"kind":"ClusterRole","name":"gw"},"subjects":[{"kind":"ServiceAccount","name":"prod-gateway","namespace":"aerolvm-system"}]`, 1)
			f.roles["gw"] = `{"rules":[` + k8sRootRule + `]}`
		}, k8sRuleSignerRights, "ClusterRoleBinding gw gives get,update configmaps (ClusterRole gw)"},
		{"URLs cluster-wide", func(f *fakeK8s) {
			f.clusterRoleBindings = strings.Replace(f.clusterRoleBindings, `{"kind":"Group","name":"system:authenticated"}`, `{"kind":"User","name":"system:serviceaccount:aerolvm-system:prod-gateway"}`, 1)
			f.roles["system:basic-user"] = `{"rules":[{"nonResourceURLs":["/metrics"],"verbs":["get"]}]}`
		}, k8sRuleSignerRights, "ClusterRoleBinding system:basic-user gives URL /metrics"},
		{"every account of its namespace made admin", func(f *fakeK8s) {
			f.clusterRoleBindings = strings.Replace(f.clusterRoleBindings, `{"kind":"Group","name":"system:authenticated"}`, `{"kind":"Group","name":"system:serviceaccounts:aerolvm-system"}`, 1)
			f.roles["system:basic-user"] = k8sAdminRole
		}, k8sRuleSignerRights, "ClusterRoleBinding system:basic-user gives * *"},
		{"no binding at all", func(f *fakeK8s) { f.roleBindings = `{"items":[]}` },
			k8sRuleSignerRights, "no binding names the gateways' account"},
		{"a bound role that cannot be read", func(f *fakeK8s) { delete(f.roles, "aerolvm-system/prod-gateway-signer") },
			k8sRuleSignerRights, "RoleBinding aerolvm-system/prod-gateway-signer: Role prod-gateway-signer: forbidden"},
		{"bindings that cannot be read", func(f *fakeK8s) { f.clusterRoleBindings = "" }, k8sRuleSignerRights, "forbidden"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := remoteCellK8s()
			tc.change(f)
			got := k8sResults(k8sVerify(context.Background(), f.env(), k8sClusterOpts))[tc.rule]
			wantResult := k8sFail
			if tc.want == "" || strings.HasPrefix(tc.want, "no binding") {
				wantResult = k8sPass
			}
			if !strings.HasPrefix(got, wantResult+": ") || !strings.Contains(got, tc.want) {
				t.Fatalf("%s = %q, want %s with %q", tc.rule, got, wantResult, tc.want)
			}
		})
	}
}

const (
	k8sSignerRoleRule = `{"apiGroups":[""],"resources":["secrets"],"resourceNames":["prod-gateway-signer"],"verbs":["get","update"]}`
	k8sRootRule       = `{"apiGroups":[""],"resources":["configmaps"],"resourceNames":["prod-gateway-root"],"verbs":["get","update"]}`
)
