package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// eksStackApprovalPolicies is the one-click EKS stack's approval_policies
// document (packaging/eks/aerolvm-eks.yaml): the CertificateRequestPolicies
// and RBAC a managed stack writes, by kind, as kubectl get -o json lists
// them.
func eksStackApprovalPolicies(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "packaging", "eks", "aerolvm-eks.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// The installer is a block scalar indented 14 spaces in the template.
	const indent = "              "
	start := indent + "approval_policies() {\n" + indent + "  cat <<'EOF'\n"
	i := strings.Index(string(raw), start)
	if i < 0 {
		t.Fatal("the stack's installer writes no approval_policies")
	}
	body := string(raw)[i+len(start):]
	body = body[:strings.Index(body, "\n"+indent+"EOF\n")+1]
	var doc strings.Builder
	for _, line := range strings.SplitAfter(body, "\n") {
		doc.WriteString(strings.TrimPrefix(line, indent))
	}
	lists := map[string][]any{}
	dec := yaml.NewDecoder(strings.NewReader(doc.String()))
	for {
		var obj map[string]any
		if err := dec.Decode(&obj); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if obj != nil {
			kind, _ := obj["kind"].(string)
			lists[kind] = append(lists[kind], obj)
		}
	}
	out := map[string]string{}
	for kind, items := range lists {
		raw, err := json.Marshal(map[string]any{"items": items})
		if err != nil {
			t.Fatal(err)
		}
		out[kind] = string(raw)
	}
	for _, kind := range []string{"CertificateRequestPolicy", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"} {
		if out[kind] == "" {
			out[kind] = `{"items":[]}`
		}
	}
	return out
}

// A managed EKS stack's cell, read by preflight's row on who may get a CA
// from the sub-CA's issuer: the stack's root, ClusterIssuer aerolvm-root,
// lets only the operator's request for a CA through, and the trial
// data-plane CA lets none. So the policies the stack writes pass the same
// check a customer runs on a cell they install themselves.
func TestK8sPreflightSubCAUseOnTheEKSStack(t *testing.T) {
	objs := eksStackApprovalPolicies(t)
	const certManager = "get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json"
	kube := preflightKube{
		// cert-manager's own approval off, as the stack's approval_off sets it.
		certManager: pfCertManager,
		"get certificaterequestpolicies.policy.cert-manager.io -o json": objs["CertificateRequestPolicy"],
		"get clusterroles -o json":                                      objs["ClusterRole"],
		"get roles -A -o json":                                          objs["Role"],
		"get clusterrolebindings -o json":                               objs["ClusterRoleBinding"],
		"get rolebindings -A -o json":                                   objs["RoleBinding"],
	}
	env := k8sEnv{kubectl: kube.run}
	o := k8sPreflightOptions{namespace: "aerolvm-system", release: "aerolvm"}
	r := &k8sRendered{operatorSA: "aerolvm-operator"}
	for _, tc := range []struct{ issuer, detail string }{
		{"aerolvm-root", "only system:serviceaccount:aerolvm-system:aerolvm-operator may use CertificateRequestPolicy aerolvm-operator-sub-ca (cluster admins not counted)"},
		{"aerolvm-data-plane-ca", "no CertificateRequestPolicy lets a CA request to ClusterIssuer aerolvm-data-plane-ca through: a person approves each one (cmctl approve)"},
		{"aerolvm-selfsigned", "no CertificateRequestPolicy lets a CA request to ClusterIssuer aerolvm-selfsigned through: a person approves each one (cmctl approve)"},
	} {
		got := k8sPreflightSubCAUse(context.Background(), env, o, r, "ClusterIssuer", tc.issuer)
		if got.Result != k8sPass || got.Detail != tc.detail {
			t.Errorf("ClusterIssuer %s: %s %q, want pass %q", tc.issuer, got.Result, got.Detail, tc.detail)
		}
	}
}
