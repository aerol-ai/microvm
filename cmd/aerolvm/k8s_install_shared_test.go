package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A customer's on-prem cluster runs their own apps beside the cell. The
// install takes no namespace, node or cert-manager of theirs, and
// approves only the CA requests it made, once.
func TestK8sInstallSharedCluster(t *testing.T) {
	instPinStubs(t)
	appPod := `{"items":[{"metadata":{"namespace":"shop","name":"web-1","ownerReferences":[{"kind":"ReplicaSet"}]},"spec":{"nodeName":"k3s-1"},"status":{"phase":"Running"}}]}`
	ourPods := `{"items":[{"metadata":{"name":"aerolvm-operator-1","labels":{"app.kubernetes.io/name":"aerolvm"}},"status":{"phase":"Running"}},
		{"metadata":{"name":"old-job","labels":{}},"status":{"phase":"Succeeded"}}]}`
	notOurs := func(f func(r map[string]any)) func(*testing.T, *instFake, *k8sInstallOptions) {
		return func(_ *testing.T, g *instFake, _ *k8sInstallOptions) {
			g.set("-n cert-manager get certificate aerolvm-root -o jsonpath={.status.conditions[?(@.type==\"Ready\")].status}", "")
			g.set("-n cert-manager get certificaterequests -o json", instRequests(instRequest("aerolvm-root-1", "aerolvm-root", f)))
		}
	}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, f *instFake, o *k8sInstallOptions)
		want  string // in the error; "" passes
		has   []string
		lacks []string
	}{
		{name: "a namespace that runs an app's pods", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get namespace aerolvm-system --ignore-not-found -o name", "namespace/aerolvm-system")
			f.set("-n aerolvm-system get pods -o json", `{"items":[{"metadata":{"name":"billing-api-1"},"status":{"phase":"Running"}}]}`)
		}, want: "runs pods that are not AerolVM's (billing-api-1)"},
		{name: "the same, adopted", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get namespace aerolvm-system --ignore-not-found -o name", "namespace/aerolvm-system")
			f.set("-n aerolvm-system get pods -o json", `{"items":[{"metadata":{"name":"billing-api-1"},"status":{"phase":"Running"}}]}`)
			o.adoptNamespace = true
		}, has: []string{`namespace-made: "found"`}, lacks: []string{"kind: Namespace\nmetadata:\n  name: aerolvm-system"}},
		{name: "a namespace with AerolVM's pods only", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get namespace aerolvm-system --ignore-not-found -o name", "namespace/aerolvm-system")
			f.set("-n aerolvm-system get pods -o json", ourPods)
		}, has: []string{`namespace-made: "found"`}},
		{name: "a namespace whose pods cannot be read", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get namespace aerolvm-system --ignore-not-found -o name", "namespace/aerolvm-system")
			f.set("-n aerolvm-system get pods -o json", "!forbidden")
		}, want: "reading namespace aerolvm-system's pods"},
		{name: "a namespace that cannot be read", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get namespace aerolvm-system --ignore-not-found -o name", "!forbidden")
		}, want: "reading namespace aerolvm-system"},
		{name: "a worker namespace that is someone else's", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(`get namespace aerolvm-workers --ignore-not-found -o jsonpath={.metadata.name} {.metadata.annotations.meta\.helm\.sh/release-name} {.metadata.annotations.meta\.helm\.sh/release-namespace}`, "aerolvm-workers")
		}, want: "not this release's"},
		{name: "a worker namespace this release made", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(`get namespace aerolvm-workers --ignore-not-found -o jsonpath={.metadata.name} {.metadata.annotations.meta\.helm\.sh/release-name} {.metadata.annotations.meta\.helm\.sh/release-namespace}`, "aerolvm-workers aerolvm aerolvm-system")
		}, has: []string{`worker-namespace-made: "created"`}},
		{name: "a worker namespace that cannot be read", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(`get namespace aerolvm-workers --ignore-not-found -o jsonpath={.metadata.name} {.metadata.annotations.meta\.helm\.sh/release-name} {.metadata.annotations.meta\.helm\.sh/release-namespace}`, "!forbidden")
		}, want: "reading namespace aerolvm-workers"},
		{name: "worker nodes that run an app", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get pods -A -o json", appPod)
		}, want: "the worker nodes run other workloads (shop/web-1 on k3s-1)"},
		{name: "the same, shared on purpose", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get pods -A -o json", appPod)
			o.allowSharedNodes = true
		}},
		{name: "pods that cannot be read", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get pods -A -o json", "!forbidden")
		}, want: "reading the pods on the worker nodes"},
		{name: "pods that are not JSON", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get pods -A -o json", "{")
		}, want: "reading pods"},
		{name: "no --worker-nodes and no pools", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			o.workerNodes = nil
		}, want: "--worker-nodes is required"},
		{name: "nodes too small after their DaemonSets", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get pods -A -o json", `{"items":[{"metadata":{"name":"ds","ownerReferences":[{"kind":"DaemonSet"}]},"spec":{"nodeName":"k3s-1","containers":[{"resources":{"requests":{"cpu":"7900m"}}}]},"status":{"phase":"Running"}}]}`)
		}, want: "the worker nodes are too small: node k3s-1 offers 100m CPU"},
		{name: "cert-manager's CRDs with no controller", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get crd certificates.cert-manager.io --ignore-not-found -o name", "customresourcedefinition.apiextensions.k8s.io/certificates.cert-manager.io")
		}, want: "cert-manager's CRDs are here, but no controller"},
		{name: "approver-policy's CRD with no deployment", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get crd certificaterequestpolicies.policy.cert-manager.io --ignore-not-found -o name", "customresourcedefinition.apiextensions.k8s.io/certificaterequestpolicies.policy.cert-manager.io")
		}, want: "approver-policy's CRD is here, but no deployment"},
		{name: "another cell name for the same CAs", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(unMarkerGet, `{"data":{"cell-name":"first-name","cas":"new"}}`)
		}, want: "keep --cell-name first-name"},
		{name: "a CA request someone else made", setup: notOurs(func(r map[string]any) {
			r["spec"].(map[string]any)["username"] = "system:serviceaccount:shop:ci"
		}), want: "did not become Ready", lacks: []string{"patch certificaterequest"}},
		{name: "a request that is not for a CA", setup: notOurs(func(r map[string]any) { r["spec"].(map[string]any)["isCA"] = false }),
			want: "did not become Ready", lacks: []string{"patch certificaterequest"}},
		{name: "a request to another issuer", setup: notOurs(func(r map[string]any) {
			r["spec"].(map[string]any)["issuerRef"] = map[string]any{"name": "shop-ca", "kind": "ClusterIssuer"}
		}), want: "did not become Ready", lacks: []string{"patch certificaterequest"}},
		{name: "a request no Certificate owns", setup: notOurs(func(r map[string]any) { r["metadata"].(map[string]any)["ownerReferences"] = []any{} }),
			want: "did not become Ready", lacks: []string{"patch certificaterequest"}},
		{name: "a request already denied", setup: notOurs(func(r map[string]any) {
			r["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Denied", "status": "True"}}}
		}), want: "did not become Ready", lacks: []string{"patch certificaterequest"}},
		// I12: a later run never approves a CA by itself: a renewal or a new
		// key is a person's to check.
		{name: "a CA request on a later run", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(unMarkerGet, `{"data":{"cas":"new","cas-approved":"2026-12-01T00:00:00Z","cell-name":"k3s-lab"}}`)
			f.set("-n cert-manager get certificate aerolvm-root -o jsonpath={.status.conditions[?(@.type==\"Ready\")].status}", "")
		}, want: "cmctl approve -n cert-manager aerolvm-root-1", lacks: []string{"patch certificaterequest"}},
		// I16: the lab switches, each.
		{name: "insecureNoRolePins", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			o.values = instValues(t, f, "cluster:\n  orchestrator:\n    remote:\n      insecureNoRolePins: true\n")
		}, want: "insecureNoRolePins: a lab switch"},
		{name: "insecureAPI", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			o.values = instValues(t, f, "cluster:\n  orchestrator:\n    remote:\n      insecureAPI: true\n")
		}, want: "insecureAPI: a lab switch"},
		{name: "insecureSharedRing", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			o.values = instValues(t, f, "cluster:\n  orchestrator:\n    remote:\n      insecureSharedRing: true\n")
		}, want: "insecureSharedRing: a lab switch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := instK3s(t)
			o := instOptions(f)
			tc.setup(t, f, o)
			_, notes, err := instRun(t, f, o)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("%v\n%s", err, notes)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("err %v, want %q", err, tc.want)
			}
			rec := f.record()
			for _, w := range tc.has {
				if !strings.Contains(rec, w) {
					t.Errorf("the calls lack %q", w)
				}
			}
			for _, w := range tc.lacks {
				if strings.Contains(rec, w) {
					t.Errorf("the calls have %q", w)
				}
			}
		})
	}
	if !errors.Is(errK8sCARenewal, errK8sCARenewal) {
		t.Fatal("unreachable")
	}
}

// I5: a linked cell run again, with the token given, never writes the
// spent token back.
func TestK8sInstallRerunLinkedWithAToken(t *testing.T) {
	instPinStubs(t)
	f := instK3s(t)
	f.set("get crd aerolclusters.aerolvm.io --ignore-not-found -o name", "customresourcedefinition.apiextensions.k8s.io/aerolclusters.aerolvm.io")
	f.set(`-n aerolvm-system get aerolcluster aerolvm --ignore-not-found -o jsonpath={.status.conditions[?(@.type=="Enrolled")].status}`, "True")
	o := instOptions(f)
	if string(o.token) != instPlanted {
		t.Fatal("the run has no token")
	}
	if _, notes, err := instRun(t, f, o); err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	if _, ok := f.secrets[k8sTokenSecret]; ok || strings.Contains(f.record(), "create secret generic "+k8sTokenSecret) {
		t.Fatal("the spent token went back into the cluster")
	}
}

func TestK8sNameChecks(t *testing.T) {
	for _, tc := range []struct {
		v  string
		ok bool
	}{{"aerolvm-system", true}, {"a", true}, {"Aerol", false}, {"a b", false}, {"x\n  injected: true", false}, {"-a", false}, {strings.Repeat("a", 64), false}} {
		if err := k8sCheckNames(map[string]string{"--namespace": tc.v}, k8sDNSLabel, "a name"); (err == nil) != tc.ok {
			t.Errorf("%q: %v", tc.v, err)
		}
	}
	for ns, sys := range map[string]bool{"kube-system": true, "kube-public": true, "default": true, "cert-manager": true, "aerolvm-system": false, k8sNodeSetupNS: true} {
		if k8sSystemNamespace(ns) != sys {
			t.Errorf("%s: system %v", ns, !sys)
		}
	}
	if err := k8sSelectorOK("--worker-nodes", map[string]string{"aerolvm.io/pool": "workers"}); err != nil {
		t.Error(err)
	}
	if err := k8sSelectorOK("--worker-nodes", map[string]string{"pool": "a\"b"}); err == nil {
		t.Error("a quote in a label value passed")
	}
}

// Every name reaches YAML or a command line: one that is not a
// Kubernetes name is refused before anything runs, and so is a system
// namespace.
func TestK8sInstallCommandRefusesNames(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte(instPlanted), 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"k8s", "install", "--managed", "--kube-context", "k3s", "--api-url", "https://api.x", "--join-url", "https://join.x",
		"--endpoints", "link.x:443", "--enroll-url", "https://enroll.x", "--key-store", "awskms", "--kms-key-arn", "k",
		"--aws-region", "r", "--kms-role-arn", "role", "--enrollment-token-file", token}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--namespace", "Aerol"}, "--namespace \"Aerol\" is not a Kubernetes name"},
		{[]string{"--namespace", "kube-system"}, "kube-system is a system namespace"},
		{[]string{"--namespace", "default"}, "default is a system namespace"},
		{[]string{"--worker-namespace", "cert-manager"}, "cert-manager is a system namespace"},
		{[]string{"--release", "a\nb"}, "--release"},
		{[]string{"--cell-name", "x: y"}, "--cell-name"},
		{[]string{"--label-zone", "rack 1"}, "--label-zone \"rack 1\" is not a label value"},
		{[]string{"--domain", "a\"b.example"}, "--domain"},
		{[]string{"--worker-nodes", "pool=a b"}, "--worker-nodes pool=a b is not a label"},
		{[]string{"--ca", "existing", "--data-plane-issuer", "ClusterIssuer/DP", "--root-issuer", "ClusterIssuer/root"}, "--data-plane-issuer \"DP\" is not an issuer's name"},
	} {
		if code := h.run(append(slices.Clone(base), tc.args...)...); code != exitUsage || !strings.Contains(h.stderr.String(), tc.want) {
			t.Errorf("%v: exit %d, %s", tc.args, code, h.stderr.String())
		}
	}
	if code := h.run("k8s", "uninstall", "--managed", "--kube-context", "k", "--namespace", "Bad"); code != exitUsage || !strings.Contains(h.stderr.String(), "is not a Kubernetes name") {
		t.Errorf("uninstall: exit %d, %s", code, h.stderr.String())
	}
}
