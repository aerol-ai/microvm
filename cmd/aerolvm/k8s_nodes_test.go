package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestK8sQuantities(t *testing.T) {
	for _, tc := range []struct {
		in   string
		mib  int64
		fail bool
	}{
		{"16384Mi", 16384, false}, {"16777216Ki", 16384, false}, {"16Gi", 16384, false}, {"1Ti", 1 << 20, false},
		{"17179869184", 16384, false}, {"16G", 15258, false}, {"16000M", 15258, false}, {"16000000k", 15258, false},
		{"2T", 1907348, false}, {" 1Gi ", 1024, false}, {"", 0, true}, {"lots", 0, true}, {"-1Gi", 0, true},
	} {
		got, err := k8sQuantityMiB(tc.in)
		if (err != nil) != tc.fail || got != tc.mib {
			t.Errorf("k8sQuantityMiB(%q) = %d, %v; want %d (fail %v)", tc.in, got, err, tc.mib, tc.fail)
		}
	}
	for _, tc := range []struct {
		in   string
		cpu  int64
		fail bool
	}{{"8", 8, false}, {"7500m", 7, false}, {"2.5", 2, false}, {"x", 0, true}, {"-1", 0, true}, {"xm", 0, true}} {
		got, err := k8sQuantityCPU(tc.in)
		if (err != nil) != tc.fail || got != tc.cpu {
			t.Errorf("k8sQuantityCPU(%q) = %d, %v; want %d", tc.in, got, err, tc.cpu)
		}
	}
}

// The operator's figure for a pool with no allocatableMemoryMiB, as the
// chart's values document it (115415 on 32 CPUs and 128 GiB), and
// Karpenter's for an m9g.xlarge (13443 on 4 and 16).
func TestK8sEKSAllocatableMatchesTheOperator(t *testing.T) {
	for _, tc := range []struct{ cpu, gib, want int64 }{{32, 128, 115415}, {4, 16, 13443}, {128, 512, 0}} {
		got := k8sEKSAllocatableMiB(tc.cpu, tc.gib)
		if tc.want != 0 && got != tc.want {
			t.Errorf("%d CPU %d GiB: %d, want %d", tc.cpu, tc.gib, got, tc.want)
		}
		if got <= 0 || got >= tc.gib*1024 {
			t.Errorf("%d CPU %d GiB: %d is not under the machine", tc.cpu, tc.gib, got)
		}
	}
	values, err := os.ReadFile("../../charts/aerolvm/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(values), "(115415 on") {
		t.Fatal("the chart's values no longer document 115415 for 32 CPUs and 128 GiB: check k8sEKSAllocatableMiB against the operator")
	}
}

func k3sNodes() []k8sNode {
	return []k8sNode{
		{name: "k3s-1", labels: map[string]string{}, cpu: 8, memMiB: 31950, allocMiB: 31950},
		{name: "k3s-2", labels: map[string]string{k8sZoneLabel: "rack-1"}, cpu: 8, memMiB: 31950, allocMiB: 31000},
		{name: "k3s-3", labels: map[string]string{k8sZoneLabel: "rack-9"}, cpu: 8, memMiB: 31950, allocMiB: 31950},
	}
}

func TestK8sPreflightZones(t *testing.T) {
	for _, tc := range []struct {
		name   string
		nodes  []k8sNode
		err    error
		zones  []string
		result string
		words  []string
	}{
		{"cannot read", nil, errors.New("forbidden"), []string{"a"}, k8sWarn, []string{"forbidden", k8sZoneLabel}},
		{"k3s with no labels", []k8sNode{{name: "k3s-1"}}, nil, []string{"rack-1"}, k8sFail,
			[]string{"no node is in zone rack-1", "kubectl label node k3s-1 topology.kubernetes.io/zone=rack-1", "--label-zone rack-1", "no AerolVM pod runs on k3s-1"}},
		{"one zone missing", k3sNodes(), nil, []string{"rack-1", "rack-2"}, k8sFail, []string{"no node is in zone rack-2", "k3s-3 (rack-9)"}},
		{"covered, with strays", k3sNodes(), nil, []string{"rack-1"}, k8sWarn, []string{"nodes per zone: rack-1: 1", "k3s-1", "k3s-3 (rack-9)"}},
		{"all in", []k8sNode{{name: "a", labels: map[string]string{k8sZoneLabel: "z1"}}, {name: "b", labels: map[string]string{k8sZoneLabel: "z2"}}}, nil,
			[]string{"z1", "z2"}, k8sPass, []string{"z1: 1, z2: 1"}},
		{"no unlabelled node to name", []k8sNode{{name: "a", labels: map[string]string{k8sZoneLabel: "z9"}}}, nil, []string{"z1"}, k8sFail, []string{"kubectl label node <node>"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := k8sPreflightZones(tc.nodes, tc.err, tc.zones)
			if c.Result != tc.result || c.Name != k8sPreZones {
				t.Fatalf("%+v", c)
			}
			for _, w := range tc.words {
				if !strings.Contains(c.Detail, w) {
					t.Errorf("detail %q lacks %q", c.Detail, w)
				}
			}
		})
	}
	if got := k8sNameList([]string{"a", "b", "c", "d", "e"}); got != "a, b, c and 2 more" {
		t.Errorf("k8sNameList %q", got)
	}
}

func TestK8sPreflightWorkerMemory(t *testing.T) {
	pools := []k8sPool{
		{name: "eks-guess", provisioner: "none", cpu: 8, gib: 32, selector: map[string]string{}},
		{name: "too-much", provisioner: "none", cpu: 8, gib: 32, allocMiB: 32100, selector: map[string]string{}},
		{name: "fits", provisioner: "none", cpu: 8, gib: 32, allocMiB: 30000, selector: map[string]string{}},
		{name: "karpenter", provisioner: "karpenter", cpu: 8, gib: 32, selector: map[string]string{"pool": "gpu"}},
		{name: "nobody", provisioner: "none", cpu: 8, gib: 32, selector: map[string]string{"pool": "gpu"}},
		{name: "too-many-cpus", provisioner: "none", cpu: 16, gib: 32, allocMiB: 30000, selector: map[string]string{}},
	}
	nodes := k3sNodes()
	for i := range nodes {
		nodes[i].allocMilli = 8000
	}
	rows := k8sPreflightWorkerMemory(nodes, nil, pools, nil)
	want := map[string]struct {
		result string
		words  []string
	}{
		"eks-guess":     {k8sPass, []string{"asks for 27134 MiB", "node k3s-2, the tightest of the pool, offers 31000 MiB", "7200m CPU"}},
		"too-much":      {k8sFail, []string{"would ask for 31076 MiB", "node k3s-2 offers 31000 MiB (31000 allocatable, less 0 MiB", "set machine.allocatableMemoryMiB: 31000", "kubectl get node k3s-2"}},
		"fits":          {k8sPass, []string{"asks for 28976 MiB"}},
		"karpenter":     {k8sInfo, []string{"karpenter makes them", "the EKS figure for 8 CPUs and 32 GiB", "7200m CPU"}},
		"nobody":        {k8sWarn, []string{"no worker of the pool can start"}},
		"too-many-cpus": {k8sFail, []string{"would ask for 15000m CPU (machine.cpu 16)", "offers 8000m", "set machine.cpu: 8"}},
	}
	if len(rows) != len(want) {
		t.Fatalf("%d rows: %+v", len(rows), rows)
	}
	for _, r := range rows {
		pool := strings.TrimPrefix(r.Name, k8sPreWorkerMemory+": ")
		w, ok := want[pool]
		if !ok || r.Result != w.result {
			t.Errorf("%+v", r)
			continue
		}
		for _, word := range w.words {
			if !strings.Contains(r.Detail, word) {
				t.Errorf("%s: %q lacks %q", pool, r.Detail, word)
			}
		}
	}
	// The DaemonSets' requests come off what a node offers: 2 GiB of them
	// leave the fitting pool short, and 1.5 CPU leave 6500m.
	ds := map[string]k8sDSUse{"k3s-2": {milli: 1500, mib: 2048}}
	rows = k8sPreflightWorkerMemory(nodes, nil, []k8sPool{pools[2]}, ds)
	if len(rows) != 1 || rows[0].Result != k8sFail || !strings.Contains(rows[0].Detail, "offers 28952 MiB (31000 allocatable, less 2048 MiB its DaemonSets ask for)") ||
		!strings.Contains(rows[0].Detail, "allocatableMemoryMiB: 29976") || !strings.Contains(rows[0].Detail, "set machine.cpu: 7") {
		t.Fatalf("%+v", rows)
	}
	// A small machine whose EKS guess is past what the node offers fails
	// with the node's own figure.
	small := []k8sNode{{name: "tiny", labels: map[string]string{}, allocMiB: 3000}}
	rows = k8sPreflightWorkerMemory(small, nil, []k8sPool{{name: "p", provisioner: "none", cpu: 2, gib: 8, selector: map[string]string{}}}, nil)
	if len(rows) != 1 || rows[0].Result != k8sFail || !strings.Contains(rows[0].Detail, "allocatableMemoryMiB: 3000") {
		t.Fatalf("%+v", rows)
	}
	rows = k8sPreflightWorkerMemory(nil, errors.New("forbidden"), pools, nil)
	if len(rows) != 1 || rows[0].Result != k8sWarn {
		t.Fatalf("%+v", rows)
	}
	pods := []k8sNodePod{
		{node: "a", ownerKinds: []string{"DaemonSet"}, cpuMilli: 100, memMiB: 64},
		{node: "a", ownerKinds: []string{"DaemonSet"}, cpuMilli: 50, memMiB: 32},
		{node: "a", ownerKinds: []string{"ReplicaSet"}, cpuMilli: 500, memMiB: 512},
		{node: "a", ownerKinds: []string{"DaemonSet"}, phase: "Succeeded", cpuMilli: 500},
	}
	if u := k8sDaemonSetUse(pods)["a"]; u.milli != 150 || u.mib != 96 {
		t.Errorf("DaemonSet use %+v", u)
	}
	for in, want := range map[string]int64{"250m": 250, "2": 2000, "0.5": 500, "x": 0, "-1": 0} {
		if got := k8sQuantityMilli(in); got != want {
			t.Errorf("k8sQuantityMilli(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestK8sReadNodes(t *testing.T) {
	env := k8sEnv{kubectl: func(_ context.Context, args ...string) ([]byte, error) {
		if strings.Join(args, " ") != "get nodes -o json" {
			t.Fatalf("args %v", args)
		}
		return []byte(`{"items":[
{"metadata":{"name":"b","labels":{"x":"1"}},"spec":{"taints":[{"key":"x","value":"1","effect":"NoSchedule"}]},"status":{"capacity":{"cpu":"4","memory":"16Gi"},"allocatable":{"memory":"15Gi"}}},
{"metadata":{"name":"a"},"spec":{"unschedulable":true},"status":{"capacity":{"cpu":"2000m","memory":"8388608Ki"},"allocatable":{"memory":"7Gi"}}},
{"metadata":{"name":"c"},"spec":{"taints":[{"effect":"PreferNoSchedule"}]},"status":{}}]}`), nil
	}}
	nodes, err := k8sReadNodes(context.Background(), env)
	if err != nil || len(nodes) != 3 {
		t.Fatal(nodes, err)
	}
	if n := nodes[0]; n.name != "a" || !n.cordoned || n.takesWorkers(nil) || n.cpu != 2 || n.memMiB != 8192 || n.allocMiB != 7168 {
		t.Errorf("%+v", n)
	}
	// A node kept for the workers by a taint of the workers' own label
	// takes them; with another selector it takes none.
	if n := nodes[1]; n.name != "b" || n.cordoned || len(n.taints) != 1 || !n.takesWorkers(map[string]string{"x": "1"}) || n.takesWorkers(nil) || n.cpu != 4 || n.allocMiB != 15360 || !n.matches(map[string]string{"x": "1"}) || n.matches(map[string]string{"x": "2"}) {
		t.Errorf("%+v", n)
	}
	if n := nodes[2]; !n.takesWorkers(nil) {
		t.Errorf("PreferNoSchedule is no bar: %+v", n)
	}
	for _, out := range []string{"not json", ""} {
		bad := k8sEnv{kubectl: func(context.Context, ...string) ([]byte, error) { return []byte(out), nil }}
		if _, err := k8sReadNodes(context.Background(), bad); err == nil {
			t.Errorf("%q read", out)
		}
	}
	failing := k8sEnv{kubectl: func(context.Context, ...string) ([]byte, error) { return nil, errors.New("forbidden") }}
	if _, err := k8sReadNodes(context.Background(), failing); err == nil {
		t.Error("a failed read passed")
	}
}

func TestK8sRenderedPoolsAndZones(t *testing.T) {
	r := &k8sRendered{cluster: map[string]any{
		"zones": []any{"a", "", 3, "b"},
		"workerPools": []any{
			map[string]any{"name": "g", "nodeSelector": map[string]any{"pool": "g"}, "machine": map[string]any{"cpu": 8, "memoryGiB": float64(32), "allocatableMemoryMiB": "30000"}},
			map[string]any{"name": "k", "provisioner": "karpenter", "machine": map[string]any{"cpu": int64(4), "memoryGiB": 16}},
		},
	}}
	if z := k8sRenderedZones(r); strings.Join(z, ",") != "a,b" {
		t.Errorf("zones %v", z)
	}
	p := k8sRenderedPools(r)
	if len(p) != 2 || p[0].selector["pool"] != "g" || p[0].cpu != 8 || p[0].gib != 32 || p[0].allocMiB != 30000 || p[0].provisioner != "none" ||
		p[1].provisioner != "karpenter" || p[1].cpu != 4 || p[1].allocMiB != 0 {
		t.Fatalf("%+v", p)
	}
	if k8sNum(true) != 0 {
		t.Error("a bool is no number")
	}
}

func TestK8sMachineFix(t *testing.T) {
	if got := k8sMachineFix("br_netfilter", "use user data"); got != k8sBridgeFix {
		t.Errorf("br_netfilter fix %q", got)
	}
	for _, w := range []string{"modules-load.d/br_netfilter.conf", "modprobe br_netfilter", "--approve-node-setup", "k3s"} {
		if !strings.Contains(k8sBridgeFix, w) {
			t.Errorf("the fix lacks %q", w)
		}
	}
	if got := k8sMachineFix("br_netfilter", ""); got != "" {
		t.Errorf("a passed row got a fix: %q", got)
	}
	if got := k8sMachineFix("cgroup v2", "x"); got != "x" {
		t.Errorf("other fix %q", got)
	}
}
