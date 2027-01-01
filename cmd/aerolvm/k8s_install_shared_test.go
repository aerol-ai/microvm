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
// instTwoNodes: k3s-1 and k3s-2, both kept for the workers.
const instTwoNodes = `{"items":[{"metadata":{"name":"k3s-1","labels":{"aerolvm.io/pool":"workers"}},"status":{"capacity":{"cpu":"8","memory":"32Gi"},"allocatable":{"cpu":"8","memory":"32Gi"}}},
	{"metadata":{"name":"k3s-2","labels":{"aerolvm.io/pool":"workers"}},"status":{"capacity":{"cpu":"8","memory":"32Gi"},"allocatable":{"cpu":"8","memory":"32Gi"}}}]}`

// instWorkerNS is the worker namespace read: its name and the helm
// release that made it.
const instWorkerNS = `get namespace aerolvm-workers --ignore-not-found -o jsonpath={.metadata.name}{"\t"}{.metadata.annotations.meta\.helm\.sh/release-name}{"\t"}{.metadata.annotations.meta\.helm\.sh/release-namespace}`

func TestK8sInstallSharedCluster(t *testing.T) {
	instPinStubs(t)
	appPod := `{"items":[{"metadata":{"namespace":"shop","name":"web-1","ownerReferences":[{"kind":"ReplicaSet"}]},"spec":{"nodeName":"k3s-1"},"status":{"phase":"Running"}}]}`
	ourPods := `{"items":[{"metadata":{"name":"aerolvm-operator-1","labels":{"app.kubernetes.io/name":"aerolvm"}},"status":{"phase":"Running"}},
		{"metadata":{"name":"old-job","labels":{}},"status":{"phase":"Succeeded"}}]}`
	notOurs := func(f func(r map[string]any)) func(*testing.T, *instFake, *k8sInstallOptions) {
		return func(_ *testing.T, g *instFake, _ *k8sInstallOptions) {
			g.set("-n cert-manager get certificate aerolvm-data-plane-ca -o jsonpath={.status.conditions[?(@.type==\"Ready\")].status}", "")
			g.set("-n cert-manager get certificaterequests -o json", instRequests(instRequest("aerolvm-data-plane-ca-1", "aerolvm-data-plane-ca", f)))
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
			f.set(instWorkerNS, "aerolvm-workers\t\t")
		}, want: "no helm release made it", lacks: []string{"worker-namespace-made", "upgrade --install aerolvm"}},
		// N16: another release's worker namespace is refused before helm, and
		// the record never says the install made it.
		{name: "a worker namespace another release made", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(instWorkerNS, "aerolvm-workers\tshop\tshop-system")
		}, want: "is helm release shop's (in namespace shop-system)", lacks: []string{"worker-namespace-made", "upgrade --install aerolvm"}},
		{name: "this release's worker namespace running an app", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(instWorkerNS, "aerolvm-workers\taerolvm\taerolvm-system")
			f.set("-n aerolvm-workers get pods -o json", `{"items":[{"metadata":{"name":"miner-1"},"status":{"phase":"Running"}}]}`)
		}, want: "runs pods that are not AerolVM's (miner-1)", lacks: []string{"worker-namespace-made"}},
		{name: "this release's worker namespace whose pods cannot be read", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(instWorkerNS, "aerolvm-workers\taerolvm\taerolvm-system")
			f.set("-n aerolvm-workers get pods -o json", "!forbidden")
		}, want: "reading namespace aerolvm-workers's pods"},
		{name: "a worker namespace this release made", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(instWorkerNS, "aerolvm-workers\taerolvm\taerolvm-system")
			f.set("-n aerolvm-workers get pods -o json", ourPods)
		}, has: []string{`worker-namespace-made: "found"`}, lacks: []string{`worker-namespace-made: "created"`}},
		{name: "a worker namespace the record says the install made", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(unMarkerGet, `{"data":{"worker-namespace-made":"created"}}`)
			f.set(instWorkerNS, "!never read")
		}, has: []string{`worker-namespace-made: "created"`}},
		// N16: recorded only once helm made it, even when helm then fails.
		{name: "a new worker namespace, helm fails after making it", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(instWorkerNS, "", "aerolvm-workers\taerolvm\taerolvm-system")
			f.helmOut["upgrade --install aerolvm"] = "!UPGRADE FAILED: timed out"
		}, want: "UPGRADE FAILED", has: []string{`worker-namespace-made: "created"`}},
		{name: "a new worker namespace, helm fails before making it", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(instWorkerNS, "", "")
			f.helmOut["upgrade --install aerolvm"] = "!Error: rendered manifests contain a resource that already exists"
		}, want: "already exists", lacks: []string{`worker-namespace-made`}},
		{name: "a new worker namespace another release took meanwhile", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(instWorkerNS, "", "aerolvm-workers\tshop\tshop-system")
			f.helmOut["upgrade --install aerolvm"] = "!Error: namespace aerolvm-workers exists and cannot be imported"
		}, want: "cannot be imported", lacks: []string{`worker-namespace-made`}},
		{name: "the worker namespace cannot be read after helm", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(instWorkerNS, "", "!forbidden")
		}, want: "reading namespace aerolvm-workers"},
		{name: "a worker namespace that cannot be read", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set(instWorkerNS, "!forbidden")
		}, want: "reading namespace aerolvm-workers"},
		{name: "worker nodes that run an app", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get pods -A -o json", appPod)
		}, want: "this cluster has one node, and it runs other workloads (shop/web-1 on k3s-1): give --allow-shared-nodes"},
		{name: "worker nodes of two that run an app", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get nodes -o json", instTwoNodes)
			f.set("get pods -A -o json", appPod)
		}, want: "the worker nodes run other workloads (shop/web-1 on k3s-1)"},
		// N7: a kube-system Deployment's pod is someone else's workload too.
		{name: "a kube-system Deployment's pod on a worker node", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get nodes -o json", instTwoNodes)
			f.set("get pods -A -o json", `{"items":[{"metadata":{"namespace":"kube-system","name":"coredns-1","ownerReferences":[{"kind":"ReplicaSet"}]},"spec":{"nodeName":"k3s-2"},"status":{"phase":"Running"}}]}`)
		}, want: "the worker nodes run other workloads (kube-system/coredns-1 on k3s-2)"},
		{name: "a node tainted for the workers", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get nodes -o json", `{"items":[{"metadata":{"name":"k3s-1","labels":{"aerolvm.io/pool":"workers"}},"spec":{"taints":[{"key":"aerolvm.io/pool","value":"workers","effect":"NoSchedule"}]},
				"status":{"capacity":{"cpu":"8","memory":"32Gi"},"allocatable":{"cpu":"8","memory":"32Gi"}}},
				{"metadata":{"name":"cp","labels":{"aerolvm.io/pool":"workers"}},"spec":{"taints":[{"key":"node-role.kubernetes.io/control-plane","effect":"NoSchedule"}]},"status":{"capacity":{"cpu":"8","memory":"32Gi"},"allocatable":{"cpu":"8","memory":"32Gi"}}}]}`)
		}, has: []string{"tolerations:\n        - { key: \"aerolvm.io/pool\", operator: Equal, value: \"workers\", effect: \"NoSchedule\" }", "minWorkers: 1"}},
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
		}, want: "the worker nodes are too small: a worker would get 0 CPU(s) and 30925 MiB, under the least of 2 CPU(s) and 4096 MiB (--worker-min-cpu, --worker-min-memory). Node k3s-1 offers 100m CPU (8000m and 31949 MiB allocatable, less 7900m and 0 MiB its DaemonSets ask for)"},
		// N17: the pool's memory is the node's allocatable less what its
		// DaemonSets ask for.
		{name: "DaemonSet memory comes off the pool", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			f.set("get pods -A -o json", `{"items":[{"metadata":{"name":"ds","ownerReferences":[{"kind":"DaemonSet"}]},"spec":{"nodeName":"k3s-1","containers":[{"resources":{"requests":{"cpu":"250m","memory":"2Gi"}}}]},"status":{"phase":"Running"}}]}`)
		}, has: []string{"machine: { cpu: 8, memoryGiB: 32, allocatableMemoryMiB: 30925 }"}},
		{name: "a worker over the least", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			o.workerMinCPU, o.workerMinMemMiB = 16, 4096
		}, want: "a worker would get 8 CPU(s) and 30925 MiB, under the least of 16 CPU(s) and 4096 MiB"},
		{name: "--worker-cpu and --worker-memory", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			o.workerCPU, o.workerMemMiB = 4, 8192
		}, has: []string{"machine: { cpu: 4, memoryGiB: 9, allocatableMemoryMiB: 9216 }"}},
		{name: "--worker-cpu over what the node offers", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			o.workerCPU = 9
		}, want: "--worker-cpu 9: the worker pod would ask for 8200m CPU, and node k3s-1 offers 7900m"},
		{name: "--worker-memory over what the node offers", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			o.workerMemMiB = 40000
		}, want: "--worker-memory 40000 MiB: node k3s-1 offers 31885 MiB"},
		{name: "--worker-cpu with pools of your own", setup: func(t *testing.T, f *instFake, o *k8sInstallOptions) {
			o.values = instValues(t, f, "cluster:\n  workerPools:\n    - name: mine\n      machine: { cpu: 8, memoryGiB: 32 }\n")
			o.workerCPU = 4
		}, want: "--worker-cpu and --worker-memory size the pool the install makes"},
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
			f.set("-n cert-manager get certificate aerolvm-data-plane-ca -o jsonpath={.status.conditions[?(@.type==\"Ready\")].status}", "")
		}, want: "cmctl approve -n cert-manager aerolvm-data-plane-ca-1", lacks: []string{"patch certificaterequest"}},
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

// instOneNodeK3s is a one-node k3s lab that already runs apps: k3s's own
// coredns, traefik (and its svclb DaemonSet), metrics-server and
// local-path-provisioner, and a shop's Deployment.
const instOneNodeK3s = `{"items":[{"metadata":{"name":"lab","labels":{"aerolvm.io/pool":"workers"}},
	"status":{"capacity":{"cpu":"8","memory":"16Gi"},"allocatable":{"cpu":"8","memory":"16Gi"}}}]}`

const instOneNodeK3sPods = `{"items":[
	{"metadata":{"namespace":"kube-system","name":"coredns-7b98449c4-x","ownerReferences":[{"kind":"ReplicaSet"}]},
	 "spec":{"nodeName":"lab","containers":[{"resources":{"requests":{"cpu":"100m","memory":"70Mi"}}}]},"status":{"phase":"Running"}},
	{"metadata":{"namespace":"kube-system","name":"traefik-5d45fc8cc9-x","ownerReferences":[{"kind":"ReplicaSet"}]},
	 "spec":{"nodeName":"lab","containers":[{"resources":{}}]},"status":{"phase":"Running"}},
	{"metadata":{"namespace":"kube-system","name":"svclb-traefik-x","ownerReferences":[{"kind":"DaemonSet"}]},
	 "spec":{"nodeName":"lab","containers":[{"resources":{}}]},"status":{"phase":"Running"}},
	{"metadata":{"namespace":"kube-system","name":"metrics-server-557ff575fb-x","ownerReferences":[{"kind":"ReplicaSet"}]},
	 "spec":{"nodeName":"lab","containers":[{"resources":{"requests":{"cpu":"100m","memory":"70Mi"}}}]},"status":{"phase":"Running"}},
	{"metadata":{"namespace":"kube-system","name":"local-path-provisioner-x","ownerReferences":[{"kind":"ReplicaSet"}]},
	 "spec":{"nodeName":"lab","containers":[{"resources":{}}]},"status":{"phase":"Running"}},
	{"metadata":{"namespace":"shop","name":"web-6f7d-x","ownerReferences":[{"kind":"ReplicaSet"}]},
	 "spec":{"nodeName":"lab","containers":[{"resources":{"requests":{"cpu":"500m","memory":"1Gi"}}}]},"status":{"phase":"Running"}}]}`

// A one-node k3s that runs apps: refused without --allow-shared-nodes,
// with the flag named; with it, the worker is sized to what the apps
// leave, less 20%, and the dry run shows that size
// (testdata/k8s_install/k3s_one_node_shared.golden).
func TestK8sInstallOneNodeShared(t *testing.T) {
	instPinStubs(t)
	f := instK3s(t)
	f.set("get nodes -o json", instOneNodeK3s)
	f.set("get pods -A -o json", instOneNodeK3sPods)
	o := instOptions(f)
	o.dryRun = true
	if _, _, err := instRun(t, f, o); err == nil || !strings.Contains(err.Error(), "this cluster has one node") || !strings.Contains(err.Error(), "--allow-shared-nodes") {
		t.Fatalf("err %v", err)
	}
	// The chart's own sizes for the cell's gateways and operator.
	f.helmOut["show values"] += "cluster:\n  gateways:\n    minReplicas: 3\n    resources:\n      requests: { cpu: 500m, memory: 512Mi }\n" +
		"  operator:\n    scope: namespace\n    replicas: 2\n    resources:\n      requests: { cpu: 100m, memory: 128Mi }\n    clusterResources:\n      requests: { cpu: 250m, memory: 256Mi }\n"
	// The refused run installed nothing: cert-manager is still not there
	// when the second run looks (its look, in check, took the fake's first
	// answer). The answers start again from the first.
	const cmLook = "get deployments -A -l app.kubernetes.io/name=cert-manager,app.kubernetes.io/component=controller -o json"
	f.set(cmLook, `{"items":[]}`, pfCertManager)
	f.seen[cmLook] = 0
	o = instOptions(f)
	o.dryRun, o.allowSharedNodes = true, true
	plan, notes, err := instRun(t, f, o)
	if err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	instGolden(t, "k3s_one_node_shared.golden", plan)
	// 8000m less 700m the pods ask for, less 1600m headroom, less 1700m
	// for 3 gateways and 2 operators: 4000m, so 4 CPUs (3300m). 16384 MiB
	// less 1164, less 3276, less 1792: 10152 MiB.
	for _, w := range []string{"worker size on node lab: 4 CPU(s) (the pod asks for 3300m) and 10152 MiB; the node offers 4000m CPU and 10152 MiB (8000m and 16384 MiB allocatable, less 700m and 1164 MiB the pods there ask for, less 20% headroom (--worker-headroom), less 1700m and 1792 MiB for the cell's gateways and operator)",
		"machine: { cpu: 4, memoryGiB: 11, allocatableMemoryMiB: 11176 }"} {
		if !strings.Contains(plan, w) {
			t.Errorf("the plan lacks %q", w)
		}
	}
	// Under the least: a smaller node, or more headroom.
	o.workerHeadroom = 70
	if _, _, err := instRun(t, f, o); err == nil || !strings.Contains(err.Error(), "the worker nodes are too small: a worker would get 0 CPU(s) and 1960 MiB") ||
		!strings.Contains(err.Error(), "lower --worker-headroom") {
		t.Fatalf("err %v", err)
	}
	// An operator of cluster scope sets aside its clusterResources.
	o.workerHeadroom = 20
	f.helmOut["show values"] = strings.Replace(f.helmOut["show values"], "scope: namespace", "scope: cluster", 1)
	if plan, _, err := instRun(t, f, o); err != nil || !strings.Contains(plan, "less 2000m and 2048 MiB for the cell's gateways and operator") {
		t.Fatalf("%v\n%s", err, plan)
	}
	// The chart's values cannot be read.
	f.helmOut["show values"] = "!Error: chart not found"
	if _, _, err := instRun(t, f, o); err == nil || !strings.Contains(err.Error(), "reading the chart's values") {
		t.Fatalf("err %v", err)
	}
}
