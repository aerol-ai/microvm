package main

import (
	"strings"
	"testing"
)

// instChartControlValues are the chart's own sizes for the cell's
// gateways and operator, as its values.yaml has them.
const instChartControlValues = "cluster:\n  gateways:\n    minReplicas: 3\n    resources:\n      requests: { cpu: 500m, memory: 512Mi }\n" +
	"  operator:\n    scope: namespace\n    replicas: 2\n    resources:\n      requests: { cpu: 100m, memory: 128Mi }\n"

// instOneNodeShared is the one-node lab with apps, shared on purpose.
func instOneNodeShared(t *testing.T, pods string) (*instFake, *k8sInstallOptions) {
	t.Helper()
	f := instK3s(t)
	f.set("get nodes -o json", instOneNodeK3s)
	f.set("get pods -A -o json", pods)
	f.helmOut["show values"] += instChartControlValues
	o := instOptions(f)
	o.allowSharedNodes = true
	return f, o
}

// A shared node's worker size is chosen once. A re-run keeps it from the
// install's record even when the other pods' requests have changed (a
// rollout, an autoscaler): a new size would make the operator restart
// every worker. --worker-cpu and --worker-memory choose a new one.
func TestK8sInstallSharedSizeIsKept(t *testing.T) {
	instPinStubs(t)
	// The first run records what it chose.
	f, o := instOneNodeShared(t, instOneNodeK3sPods)
	if _, notes, err := instRun(t, f, o); err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	rec := f.record()
	for _, w := range []string{`worker-cpu: "4"`, `worker-memory-mib: "10152"`, `worker-memory-gib: "11"`, "machine: { cpu: 4, memoryGiB: 11, allocatableMemoryMiB: 11176 }"} {
		if !strings.Contains(rec, w) {
			t.Errorf("the first run's calls lack %q", w)
		}
	}
	// A re-run after the shop's app grew to 2 CPUs and 4 GiB: the size
	// stays, and the dry run says it was kept, and warns it no longer fits.
	grown := strings.Replace(instOneNodeK3sPods, `"requests":{"cpu":"500m","memory":"1Gi"}`, `"requests":{"cpu":"2","memory":"4Gi"}`, 1)
	if grown == instOneNodeK3sPods {
		t.Fatal("the shop's app requests are not in instOneNodeK3sPods")
	}
	marker := `{"data":{"worker-cpu":"4","worker-memory-mib":"10152","worker-memory-gib":"11","namespace-made":"created","worker-namespace-made":"created"}}`
	f, o = instOneNodeShared(t, grown)
	f.set(unMarkerGet, marker)
	o.dryRun = true
	plan, notes, err := instRun(t, f, o)
	if err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	for _, w := range []string{"worker size on node lab: 4 CPU(s) (the pod asks for 3300m) and 10152 MiB (kept from the first install)",
		"machine: { cpu: 4, memoryGiB: 11, allocatableMemoryMiB: 11176 }"} {
		if !strings.Contains(plan, w) {
			t.Errorf("the re-run's plan lacks %q\n%s", w, plan)
		}
	}
	if !strings.Contains(notes, "warning: the worker size kept from the first install (4 CPU(s), 10152 MiB) is more than the nodes offer now") {
		t.Errorf("no warning that the kept size no longer fits:\n%s", notes)
	}
	// A re-run whose pods did not grow: the same size, and no warning.
	f, o = instOneNodeShared(t, instOneNodeK3sPods)
	f.set(unMarkerGet, marker)
	o.dryRun = true
	if plan, notes, err := instRun(t, f, o); err != nil || !strings.Contains(plan, "(kept from the first install)") || strings.Contains(notes, "warning: the worker size kept") {
		t.Fatalf("%v\n%s\n%s", err, plan, notes)
	}
	// --worker-cpu and --worker-memory choose a new size, and record it.
	f, o = instOneNodeShared(t, grown)
	f.set(unMarkerGet, marker)
	o.workerCPU, o.workerMemMiB = 2, 4096
	if _, notes, err := instRun(t, f, o); err != nil {
		t.Fatalf("%v\n%s", err, notes)
	}
	rec = f.record()
	if !strings.Contains(rec, `worker-cpu: "2"`) || !strings.Contains(rec, `worker-memory-mib: "4096"`) || strings.Contains(rec, "kept from the first install") {
		t.Errorf("--worker-cpu and --worker-memory did not choose a new size")
	}
	// A record with part of a size is not one: the size is worked out.
	f, o = instOneNodeShared(t, instOneNodeK3sPods)
	f.set(unMarkerGet, `{"data":{"worker-cpu":"4"}}`)
	o.dryRun = true
	if plan, _, err := instRun(t, f, o); err != nil || strings.Contains(plan, "kept from the first install") || !strings.Contains(plan, "4 CPU(s) (the pod asks for 3300m) and 10152 MiB;") {
		t.Fatalf("%v\n%s", err, plan)
	}
}

// The cell's own pods (its gateways, operator and workers, from an
// earlier run) are not counted on a shared node: they are set aside from
// the chart's values instead, so the first run and a run after the cell
// started size the worker the same (S4).
func TestK8sInstallSharedSizeLeavesOutTheCell(t *testing.T) {
	instPinStubs(t)
	cell := strings.TrimSuffix(instOneNodeK3sPods, "]}") + `,
	{"metadata":{"namespace":"aerolvm-system","name":"aerolvm-gateway-0","labels":{"app.kubernetes.io/name":"aerolvm","app.kubernetes.io/managed-by":"aerolvm-operator"}},
	 "spec":{"nodeName":"lab","containers":[{"resources":{"requests":{"cpu":"500m","memory":"512Mi"}}}]},"status":{"phase":"Running"}},
	{"metadata":{"namespace":"aerolvm-system","name":"aerolvm-operator-x","labels":{"app.kubernetes.io/name":"aerolvm"}},
	 "spec":{"nodeName":"lab","containers":[{"resources":{"requests":{"cpu":"100m","memory":"128Mi"}}}]},"status":{"phase":"Running"}},
	{"metadata":{"namespace":"aerolvm-workers","name":"worker-general-0","labels":{"aerolvm.io/cluster":"aerolvm"}},
	 "spec":{"nodeName":"lab","containers":[{"resources":{"requests":{"cpu":"3300m","memory":"10152Mi"}}}]},"status":{"phase":"Running"}},
	{"metadata":{"namespace":"aerolvm-node-setup","name":"aerolvm-node-setup-x","labels":{"app.kubernetes.io/name":"aerolvm-node-setup"},"ownerReferences":[{"kind":"DaemonSet"}]},
	 "spec":{"nodeName":"lab","containers":[{"resources":{"requests":{"cpu":"10m","memory":"16Mi"}}}]},"status":{"phase":"Running"}}]}`
	for _, pods := range []string{instOneNodeK3sPods, cell} {
		f, o := instOneNodeShared(t, pods)
		o.dryRun = true
		plan, notes, err := instRun(t, f, o)
		if err != nil {
			t.Fatalf("%v\n%s", err, notes)
		}
		if !strings.Contains(plan, "worker size on node lab: 4 CPU(s) (the pod asks for 3300m) and 10152 MiB; the node offers 4000m CPU and 10152 MiB") {
			t.Errorf("the size moved with the cell's own pods there:\n%s", plan)
		}
	}
}

// A pod holds on its node what the scheduler counts: the larger of its
// containers' sum and each init container's request (with the sidecars
// started before it), plus its overhead.
func TestK8sPodRequests(t *testing.T) {
	c := func(cpu, mem, restart string) k8sReqContainer {
		var x k8sReqContainer
		x.RestartPolicy = restart
		x.Resources.Requests = map[string]string{}
		if cpu != "" {
			x.Resources.Requests["cpu"] = cpu
		}
		if mem != "" {
			x.Resources.Requests["memory"] = mem
		}
		return x
	}
	for _, tc := range []struct {
		name       string
		containers []k8sReqContainer
		inits      []k8sReqContainer
		overhead   map[string]string
		milli, mib int64
	}{
		{"containers only", []k8sReqContainer{c("100m", "64Mi", ""), c("200m", "128Mi", "")}, nil, nil, 300, 192},
		{"an init container that asks for more", []k8sReqContainer{c("100m", "64Mi", "")}, []k8sReqContainer{c("1", "1Gi", "")}, nil, 1000, 1024},
		{"an init container that asks for less", []k8sReqContainer{c("1", "1Gi", "")}, []k8sReqContainer{c("100m", "64Mi", "")}, nil, 1000, 1024},
		{"a sidecar adds to the containers", []k8sReqContainer{c("500m", "256Mi", "")}, []k8sReqContainer{c("250m", "128Mi", "Always")}, nil, 750, 384},
		{"an init after a sidecar counts both", []k8sReqContainer{c("100m", "64Mi", "")}, []k8sReqContainer{c("250m", "128Mi", "Always"), c("1", "1Gi", "")}, nil, 1250, 1152},
		{"the pod's overhead", []k8sReqContainer{c("100m", "64Mi", "")}, nil, map[string]string{"cpu": "250m", "memory": "160Mi"}, 350, 224},
		{"no requests", []k8sReqContainer{c("", "", "")}, nil, nil, 0, 0},
	} {
		if m, b := k8sPodRequests(tc.containers, tc.inits, tc.overhead); m != tc.milli || b != tc.mib {
			t.Errorf("%s: %dm and %d MiB, want %dm and %d MiB", tc.name, m, b, tc.milli, tc.mib)
		}
	}
}
