package main

import (
	"strings"
	"testing"
)

const unAPIServices = "get apiservices -o json"

// unAPIServicesUp is a cluster whose APIServices are all available: a
// built-in one, and an aggregated metrics API that is up.
const unAPIServicesUp = `{"items":[
 {"metadata":{"name":"v1.apps"},"spec":{"group":"apps","service":null},"status":{"conditions":[{"type":"Available","status":"True","reason":"Local"}]}},
 {"metadata":{"name":"v1beta1.metrics.k8s.io"},"spec":{"group":"metrics.k8s.io","service":{"namespace":"kube-system","name":"metrics-server"}},
  "status":{"conditions":[{"type":"Available","status":"True","reason":"Passed"}]}}]}`

// unCellRecord is an install whose values named the cluster "cell" and
// the worker namespace "cell-workers" (the issue's install: #2784). The
// install made both namespaces.
const unCellRecord = `{"data":{"cluster":"cell","worker-namespace":"cell-workers","release":"aerolvm","namespace":"aerolvm-system",
	"namespace-made":"created","worker-namespace-made":"created","image":"ghcr.io/aerol-ai/aerolvm:v0.8.1@sha256:aaaa"}}`

// unCellWorkers is what the operator left in the worker namespace for
// cluster "cell" once its AerolCluster went: copies in another namespace
// carry no owner reference, only the operator's cluster label (#2784).
const unCellWorkers = `{"items":[
 {"kind":"ConfigMap","metadata":{"name":"kube-root-ca.crt"}},
 {"kind":"ServiceAccount","metadata":{"name":"default"}},
 {"kind":"ConfigMap","metadata":{"name":"cell-ca-pins","labels":{"aerolvm.io/cluster":"cell","app.kubernetes.io/managed-by":"aerolvm-operator"}}},
 {"kind":"ConfigMap","metadata":{"name":"cell-create-policy","labels":{"aerolvm.io/cluster":"cell","app.kubernetes.io/managed-by":"aerolvm-operator"}}},
 {"kind":"ConfigMap","metadata":{"name":"cell-egress-floor","labels":{"aerolvm.io/cluster":"cell","app.kubernetes.io/managed-by":"aerolvm-operator"}}},
 {"kind":"Secret","metadata":{"name":"cell-gossip","labels":{"aerolvm.io/cluster":"cell","app.kubernetes.io/managed-by":"aerolvm-operator"}}},
 {"kind":"Service","metadata":{"name":"cell-workers","labels":{"aerolvm.io/cluster":"cell","app.kubernetes.io/managed-by":"aerolvm-operator"}}}]}`

// unWrites are the calls that change a cluster.
var unWrites = []string{" delete ", " patch ", "helm uninstall", " apply ", " label ", " rollout "}

// The uninstall takes the AerolCluster's name and the worker namespace
// from the install's record, not the chart's defaults. With the record's
// name, the operator's objects in the worker namespace are this cell's:
// the namespace the install made goes with them, and in one it found they
// go by the cell's label (#2784, 1 and 2).
func TestK8sUninstallNamesFromTheRecord(t *testing.T) {
	instPinStubs(t)
	unset := func(f *instFake) *k8sUninstallOptions {
		u := unOptions(f)
		u.cluster, u.workerNamespace = "", ""
		return u
	}

	f := unCell(t, unCellRecord)
	f.set(unNSList("cell-workers"), unCellWorkers)
	left, un, _, notes, err := unRun(t, f, unset(f))
	if err != nil || len(left) != 0 {
		t.Fatalf("%v %v\n%s", err, left, notes)
	}
	rec := f.record()
	for _, w := range []string{
		"-n aerolvm-system delete aerolcluster cell --ignore-not-found --wait=true",
		"-n cell-workers get aerolclusters.aerolvm.io,aerolnodes.aerolvm.io -o name --ignore-not-found",
		"delete namespace cell-workers --ignore-not-found --wait=true",
	} {
		if !strings.Contains(rec, w) {
			t.Errorf("the calls lack %q", w)
		}
	}
	for _, no := range []string{"delete aerolcluster aerolvm ", "aerolvm-workers"} {
		if strings.Contains(rec, no) {
			t.Errorf("the calls hold %q, the chart's default and not the install's", no)
		}
	}
	if strings.Contains(strings.Join(un.notes, "\n"), "stays") {
		t.Errorf("a namespace the install made was kept: %v", un.notes)
	}
	if un.u.cluster != "cell" || un.o.cluster != "cell" || un.o.workerNamespace != "cell-workers" {
		t.Errorf("names %q %q %q", un.u.cluster, un.o.cluster, un.o.workerNamespace)
	}

	// A worker namespace the install found keeps, but the cell's objects
	// in it go, by the cluster labels of the record's name (and this
	// namespace: #2792).
	f = unCell(t, strings.Replace(unCellRecord, `"worker-namespace-made":"created"`, `"worker-namespace-made":"found"`, 1))
	f.set(unNSList("cell-workers"), unCellWorkers)
	if _, _, _, notes, err := unRun(t, f, unset(f)); err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	if rec := f.record(); !strings.Contains(rec, "-n cell-workers delete pods,services,secrets,configmaps") || !strings.Contains(rec, "-l aerolvm.io/cluster=cell,aerolvm.io/cluster-namespace=aerolvm-system ") ||
		strings.Contains(rec, "delete namespace cell-workers") {
		t.Errorf("a found namespace:\n%s", rec)
	}

	// A flag the record disagrees with is refused before anything changes.
	for _, tc := range []struct{ cluster, workers, want string }{
		{"aerolvm", "", "--cluster aerolvm, but the install record (kube-system/aerolvm-install.aerolvm-system.aerolvm) says the install used cell: give --cluster cell"},
		{"", "aerolvm-workers", "--worker-namespace aerolvm-workers, but the install record (kube-system/aerolvm-install.aerolvm-system.aerolvm) says the install used cell-workers"},
	} {
		f = unCell(t, unCellRecord)
		u := unset(f)
		u.cluster, u.workerNamespace = tc.cluster, tc.workers
		if _, _, _, _, err := unRun(t, f, u); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v", tc, err)
		}
		for _, w := range unWrites {
			if strings.Contains(f.record(), w) {
				t.Errorf("%+v: a refused run still ran %q", tc, w)
			}
		}
	}
	// The same names as the record are fine.
	f = unCell(t, unCellRecord)
	u := unset(f)
	u.cluster, u.workerNamespace = "cell", "cell-workers"
	if _, _, _, notes, err := unRun(t, f, u); err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}

	// With no record, the release's values name them; with neither, the
	// chart's defaults do.
	f = unCell(t, "")
	f.helmOut["get values"] = `{"cluster":{"name":"cell2","workerNamespace":"cell2-workers"}}`
	if _, un, _, notes, err := unRun(t, f, unset(f)); err != nil || un.u.cluster != "cell2" || un.u.workerNamespace != "cell2-workers" ||
		!strings.Contains(f.record(), "-n aerolvm-system delete aerolcluster cell2 ") {
		t.Fatalf("%v %q %q\n%s", err, un.u.cluster, un.u.workerNamespace, notes)
	}
	f = unCell(t, "")
	f.helmOut["get values"] = "!release: not found"
	if _, un, _, notes, err := unRun(t, f, unset(f)); err != nil || un.u.cluster != "aerolvm" || un.u.workerNamespace != "aerolvm-workers" {
		t.Fatalf("%v %q %q\n%s", err, un.u.cluster, un.u.workerNamespace, notes)
	}
	// A value that is no Kubernetes name is refused.
	f = unCell(t, "")
	f.helmOut["get values"] = `{"cluster":{"name":"Not A Name"}}`
	if _, _, _, _, err := unRun(t, f, unset(f)); err == nil || !strings.Contains(err.Error(), `--cluster "Not A Name" is not a Kubernetes name`) {
		t.Fatalf("%v", err)
	}
}

// An aggregated API that is down keeps any namespace from finishing its
// delete: the uninstall refuses up front, names the API group, and changes
// nothing. A dry run says it would refuse (#2784, 3).
func TestK8sUninstallRefusesAnUnavailableAPIService(t *testing.T) {
	instPinStubs(t)
	down := `{"items":[
 {"metadata":{"name":"v1.apps"},"spec":{"group":"apps","service":null},"status":{"conditions":[{"type":"Available","status":"True","reason":"Local"}]}},
 {"metadata":{"name":"v1beta1.metrics.k8s.io"},"spec":{"group":"metrics.k8s.io","service":{"namespace":"kube-system","name":"metrics-server"}},
  "status":{"conditions":[{"type":"Available","status":"False","reason":"FailedDiscoveryCheck","message":"failing or missing response from https://10.43.0.9:443/apis/metrics.k8s.io/v1beta1"}]}}]}`
	for _, tc := range []struct {
		name, apis, want string
	}{
		{"a metrics API that is down", down,
			"API group metrics.k8s.io (APIService v1beta1.metrics.k8s.io: failing or missing response from https://10.43.0.9:443/apis/metrics.k8s.io/v1beta1)"},
		{"an aggregated API with no condition yet",
			`{"items":[{"metadata":{"name":"v1.custom.example.com"},"spec":{"group":"custom.example.com","service":{"namespace":"x","name":"y"}},"status":{}}]}`,
			"API group custom.example.com (APIService v1.custom.example.com: it reports no Available condition)"},
		{"one with only a reason", `{"items":[{"metadata":{"name":"v1.x.io"},"spec":{"group":"x.io","service":{"name":"y"}},"status":{"conditions":[{"type":"Available","status":"False","reason":"ServiceNotFound"}]}}]}`,
			"API group x.io (APIService v1.x.io: ServiceNotFound)"},
		{"a core one that is down", `{"items":[{"metadata":{"name":"v1."},"spec":{"service":null},"status":{"conditions":[{"type":"Available","status":"Unknown"}]}}]}`,
			"API group core (APIService v1.: Available is Unknown)"},
		{"the list cannot be read", "!Error from server (Forbidden): apiservices is forbidden", "reading the cluster's APIServices: Error from server (Forbidden)"},
		{"the list is not JSON", "nope", "reading the cluster's APIServices:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := unCell(t, unOwned)
			f.set(unAPIServices, tc.apis)
			_, _, _, _, err := unRun(t, f, unOptions(f))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v, want %q", err, tc.want)
			}
			for _, w := range unWrites {
				if strings.Contains(f.record(), w) {
					t.Errorf("a refused run still ran %q", w)
				}
			}
			if strings.HasPrefix(tc.want, "API group") && !strings.Contains(err.Error(), "Nothing was changed") {
				t.Errorf("%v", err)
			}
		})
	}

	// A dry run says it would refuse, and goes on printing the plan.
	f := unCell(t, unOwned)
	f.set(unAPIServices, down)
	u := unOptions(f)
	u.dryRun = true
	if _, _, plan, _, err := unRun(t, f, u); err != nil || !strings.Contains(plan, "would refuse: the cluster's API discovery is not whole: API group metrics.k8s.io") {
		t.Fatalf("%v\n%s", err, plan)
	}

	// A built-in API with no condition is served by the API server itself:
	// not down.
	f = unCell(t, unOwned)
	f.set(unAPIServices, `{"items":[{"metadata":{"name":"v1.batch"},"spec":{"group":"batch"}}]}`)
	if _, _, _, notes, err := unRun(t, f, unOptions(f)); err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
}

// With no install record, the node-setup namespace stays with what is in
// it, and its DaemonSet and pods are not reported either: the run exits 0
// with the note (#2779). With a record that says the install set the
// nodes up, they are the install's and still count.
func TestK8sUninstallNoRecordNodeSetupIsNotLeft(t *testing.T) {
	instPinStubs(t)
	nodeSetup := unRow("DaemonSet", k8sNodeSetupNS, "aerolvm-node-setup") + unRow("Pod", k8sNodeSetupNS, "aerolvm-node-setup-x7k2p")
	f := unCell(t, "")
	f.set(unListAPI, unRow("Namespace", "", k8sNodeSetupNS))
	f.set(unListNS, unRow("ConfigMap", "kube-system", "coredns")+nodeSetup)
	left, un, _, notes, err := unRun(t, f, unOptions(f))
	if err != nil || len(left) != 0 {
		t.Fatalf("%v %v\n%s", err, left, notes)
	}
	if !strings.Contains(strings.Join(un.notes, "\n"), "namespace aerolvm-node-setup stays, if it is there: there is no install record") {
		t.Errorf("notes %v", un.notes)
	}
	// The install set the nodes up: they count.
	f = unCell(t, unOwned)
	f.set(unListNS, unRow("ConfigMap", "kube-system", "coredns")+nodeSetup)
	if left, _, _, _, err := unRun(t, f, unOptions(f)); err != nil ||
		strings.Join(left, "\n") != "DaemonSet aerolvm-node-setup aerolvm-node-setup\nPod aerolvm-node-setup aerolvm-node-setup-x7k2p" {
		t.Fatalf("%v %q", err, left)
	}
}
