package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// The nodes as preflight and install read them: zones and memory, the
// two things a cluster not built for AerolVM most often gets wrong.

// k8sZoneLabel is the label every AerolVM pod is pinned to: the operator
// puts each gateway and worker in its zone (operator podspec.go pinZone),
// so a node without it never runs one.
const k8sZoneLabel = "topology.kubernetes.io/zone"

type k8sNode struct {
	name   string
	labels map[string]string
	// cordoned: kubectl cordon. taints: its NoSchedule and NoExecute
	// taints, as a control-plane node often has, or a node kept for
	// AerolVM's workers. The worker pools name their own tolerations; a
	// node a pod cannot land on without one is left out of the sizes.
	cordoned   bool
	taints     []k8sTaint
	cpu        int64 // capacity, whole CPUs
	memMiB     int64 // capacity
	allocMiB   int64 // allocatable memory
	allocMilli int64 // allocatable CPU, millicores
}

// k8sTaint is a node taint that keeps pods off.
type k8sTaint struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Effect string `json:"effect"`
}

// takesWorkers says a worker pod can land on n with tolerations for the
// taints whose key is one of the worker selector's: a node kept for
// AerolVM is tainted with its own label (aerolvm.io/pool=workers), and
// any other taint keeps the worker off.
func (n k8sNode) takesWorkers(sel map[string]string) bool {
	if n.cordoned || !n.matches(sel) {
		return false
	}
	for _, t := range n.taints {
		if _, ok := sel[t.Key]; !ok {
			return false
		}
	}
	return true
}

func (n k8sNode) matches(sel map[string]string) bool {
	for k, v := range sel {
		if n.labels[k] != v {
			return false
		}
	}
	return true
}

func k8sReadNodes(ctx context.Context, env k8sEnv) ([]k8sNode, error) {
	raw, err := env.kubectl(ctx, "get", "nodes", "-o", "json")
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name   string            `json:"name"`
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
			Spec struct {
				Unschedulable bool       `json:"unschedulable"`
				Taints        []k8sTaint `json:"taints"`
			} `json:"spec"`
			Status struct {
				Capacity    map[string]string `json:"capacity"`
				Allocatable map[string]string `json:"allocatable"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("kubectl get nodes: %v", err)
	}
	out := make([]k8sNode, 0, len(list.Items))
	for _, it := range list.Items {
		n := k8sNode{name: it.Metadata.Name, labels: it.Metadata.Labels, cordoned: it.Spec.Unschedulable}
		for _, t := range it.Spec.Taints {
			if t.Effect == "NoSchedule" || t.Effect == "NoExecute" {
				n.taints = append(n.taints, t)
			}
		}
		n.cpu, _ = k8sQuantityCPU(it.Status.Capacity["cpu"])
		n.memMiB, _ = k8sQuantityMiB(it.Status.Capacity["memory"])
		n.allocMiB, _ = k8sQuantityMiB(it.Status.Allocatable["memory"])
		n.allocMilli = k8sQuantityMilli(it.Status.Allocatable["cpu"])
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, nil
}

// k8sQuantityMiB is a memory quantity in whole MiB, rounded down:
// "16384Mi", "16777216Ki", "16Gi", "17179869184", "16G".
func k8sQuantityMiB(s string) (int64, error) {
	s = strings.TrimSpace(s)
	units := []struct {
		suffix string
		bytes  float64
	}{{"Ki", 1 << 10}, {"Mi", 1 << 20}, {"Gi", 1 << 30}, {"Ti", 1 << 40}, {"k", 1e3}, {"M", 1e6}, {"G", 1e9}, {"T", 1e12}}
	mult := 1.0
	for _, u := range units {
		if num, ok := strings.CutSuffix(s, u.suffix); ok {
			s, mult = num, u.bytes
			break
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f < 0 {
		return 0, fmt.Errorf("memory quantity %q", s)
	}
	return int64(math.Floor(f * mult / (1 << 20))), nil
}

// k8sQuantityCPU is a CPU quantity in whole CPUs, rounded down.
func k8sQuantityCPU(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if m, ok := strings.CutSuffix(s, "m"); ok {
		n, err := strconv.ParseInt(m, 10, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("cpu quantity %q", s)
		}
		return n / 1000, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f < 0 {
		return 0, fmt.Errorf("cpu quantity %q", s)
	}
	return int64(f), nil
}

// k8sEKSAllocatableMiB is the operator's guess at a new machine's
// allocatable memory when a pool sets no allocatableMemoryMiB: the way
// EKS and Karpenter reserve memory (operator/internal/controller/
// podspec.go allocatableMiB and eksMaxPods; this copy must match them,
// and TestK8sEKSAllocatableMatchesTheOperator pins the chart's own
// figure). Other platforms reserve less, so the guess fits them too, but
// gives the worker less than the machine has.
func k8sEKSAllocatableMiB(cpu, gib int64) int64 {
	total := gib*1024 - 64
	overhead := (total*75 + 999) / 1000
	pods := int64(1514)
	for _, b := range []struct{ cpu, pods int64 }{{2, 78}, {4, 118}, {8, 158}, {16, 394}, {32, 492}, {64, 1010}} {
		if cpu <= b.cpu {
			pods = b.pods
			break
		}
	}
	return total - overhead - (11*pods + 255) - 100
}

// k8sAddOnMiB is what the worker pod leaves of a machine's allocatable
// memory for its DaemonSets (operator podspec.go addOnMemoryMiB).
const k8sAddOnMiB = 1024

const (
	k8sPreZones        = "node zones"
	k8sPreWorkerMemory = "worker size"
)

func k8sRenderedZones(r *k8sRendered) []string {
	var zones []string
	list, _ := k8sDig(r.cluster, "zones").([]any)
	for _, z := range list {
		if s, ok := z.(string); ok && s != "" {
			zones = append(zones, s)
		}
	}
	return zones
}

// k8sPreflightZones checks that each zone the cell spreads over has a
// node to run on. Every AerolVM pod is pinned to its zone's label, and a
// cluster made by hand (k3s, kubeadm, most on-prem clusters) labels no
// node with a zone.
func k8sPreflightZones(nodes []k8sNode, nodesErr error, zones []string) k8sCheck {
	const name = k8sPreZones
	if nodesErr != nil {
		return k8sCheck{Name: name, Result: k8sWarn, Detail: "the nodes could not be read (" + nodesErr.Error() + "): check that each zone in cluster.zones has nodes labelled " + k8sZoneLabel}
	}
	count := map[string]int{}
	var unlabelled, elsewhere []string
	for _, n := range nodes {
		z, ok := n.labels[k8sZoneLabel]
		switch {
		case !ok || z == "":
			unlabelled = append(unlabelled, n.name)
		case slices.Contains(zones, z):
			count[z]++
		default:
			elsewhere = append(elsewhere, n.name+" ("+z+")")
		}
	}
	var missing, have []string
	for _, z := range zones {
		if count[z] == 0 {
			missing = append(missing, z)
			continue
		}
		have = append(have, fmt.Sprintf("%s: %d", z, count[z]))
	}
	var notes []string
	if len(unlabelled) > 0 {
		notes = append(notes, "no AerolVM pod runs on "+k8sNameList(unlabelled)+", which have no "+k8sZoneLabel+" label")
	}
	if len(elsewhere) > 0 {
		notes = append(notes, "nor on "+k8sNameList(elsewhere)+", in zones cluster.zones does not list")
	}
	if len(missing) > 0 {
		node := "<node>"
		if len(unlabelled) > 0 {
			node = unlabelled[0]
		}
		detail := fmt.Sprintf("no node is in zone %s: every AerolVM pod is pinned to its zone's %s label. Label the nodes of each zone, such as kubectl label node %s %s=%s, or install with aerolvm k8s install --managed --label-zone %s, which labels the nodes that have no zone",
			strings.Join(missing, ", "), k8sZoneLabel, node, k8sZoneLabel, missing[0], missing[0])
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(append([]string{detail}, notes...), "; ")}
	}
	detail := "nodes per zone: " + strings.Join(have, ", ")
	if len(notes) > 0 {
		return k8sCheck{Name: name, Result: k8sWarn, Detail: detail + "; " + strings.Join(notes, "; ")}
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: detail}
}

// k8sNameList is up to three names, then how many more.
func k8sNameList(names []string) string {
	if len(names) <= 3 {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:3], ", "), len(names)-3)
}

// k8sPool is a worker pool as the AerolCluster spec has it.
type k8sPool struct {
	name        string
	selector    map[string]string
	provisioner string
	cpu, gib    int64
	allocMiB    int64 // 0: not set
	// tolerations: the install's own pool only, for its nodes' taints.
	tolerations []k8sTaint
}

func k8sRenderedPools(r *k8sRendered) []k8sPool {
	list, _ := k8sDig(r.cluster, "workerPools").([]any)
	pools := make([]k8sPool, 0, len(list))
	for _, x := range list {
		p := k8sPool{name: k8sDigStr(x, "name"), provisioner: cmp.Or(k8sDigStr(x, "provisioner"), "none"), selector: map[string]string{}}
		if sel, ok := k8sDig(x, "nodeSelector").(map[string]any); ok {
			for k, v := range sel {
				p.selector[k] = fmt.Sprint(v)
			}
		}
		p.cpu = k8sNum(k8sDig(x, "machine", "cpu"))
		p.gib = k8sNum(k8sDig(x, "machine", "memoryGiB"))
		p.allocMiB = k8sNum(k8sDig(x, "machine", "allocatableMemoryMiB"))
		pools = append(pools, p)
	}
	return pools
}

func k8sNum(v any) int64 {
	switch n := v.(type) {
	case int:
		return int64(n)
	case int64:
		return n
	case float64:
		return int64(n)
	case string:
		i, _ := strconv.ParseInt(n, 10, 64)
		return i
	}
	return 0
}

// k8sDSUse is what a node's DaemonSet pods ask for.
type k8sDSUse struct{ milli, mib int64 }

// k8sDaemonSetUse sums, per node, the requests of the DaemonSet pods that
// run there: they keep their room when the worker pod comes.
func k8sDaemonSetUse(pods []k8sNodePod) map[string]k8sDSUse {
	use := map[string]k8sDSUse{}
	for _, p := range pods {
		if p.daemonSet() && !p.done() && p.node != "" {
			u := use[p.node]
			u.milli += p.cpuMilli
			u.mib += p.memMiB
			use[p.node] = u
		}
	}
	return use
}

// k8sWorkerMilli is the CPU the worker pod asks for on a machine of cpu
// CPUs (operator podspec.go workerPodSize; this copy must match it): 97%
// of the machine, less 0.5 CPU, in whole tenths.
func k8sWorkerMilli(cpu int64) int64 {
	return max((cpu*970-500)/100*100, 0)
}

// k8sPreflightWorkerMemory checks, per worker pool, that the worker pod
// fits the pool's nodes, in memory and in CPU. The pod asks for nearly
// the whole machine: the pool's allocatableMemoryMiB less 1 GiB (or,
// unset, the operator's EKS guess), and 97% of its CPUs less 0.5. A node
// offers its allocatable (the kubelet's reserve is out already) less
// what its DaemonSet pods ask for. A node that offers less never takes
// the pod, which waits in Pending with no word why in AerolVM.
func k8sPreflightWorkerMemory(nodes []k8sNode, nodesErr error, pools []k8sPool, ds map[string]k8sDSUse) []k8sCheck {
	const name = k8sPreWorkerMemory
	if nodesErr != nil {
		return []k8sCheck{{Name: name, Result: k8sWarn, Detail: "the nodes could not be read (" + nodesErr.Error() + "): check that each worker pool's machine fits its nodes"}}
	}
	var checks []k8sCheck
	for _, p := range pools {
		row := name + ": " + p.name
		want, from := p.allocMiB, "machine.allocatableMemoryMiB"
		if want <= 0 {
			want, from = k8sEKSAllocatableMiB(p.cpu, p.gib), fmt.Sprintf("the EKS figure for %d CPUs and %d GiB, as allocatableMemoryMiB is not set", p.cpu, p.gib)
		}
		memAsk, cpuAsk := want-k8sAddOnMiB, k8sWorkerMilli(p.cpu)
		var memNode, cpuNode *k8sNode
		var memFree, cpuFree int64
		for i := range nodes {
			n := &nodes[i]
			if !n.matches(p.selector) || n.allocMiB <= 0 {
				continue
			}
			if f := n.allocMiB - ds[n.name].mib; memNode == nil || f < memFree {
				memNode, memFree = n, f
			}
			if n.allocMilli > 0 {
				if f := n.allocMilli - ds[n.name].milli; cpuNode == nil || f < cpuFree {
					cpuNode, cpuFree = n, f
				}
			}
		}
		if memNode == nil {
			if p.provisioner != "none" {
				checks = append(checks, k8sCheck{Name: row, Result: k8sInfo, Detail: fmt.Sprintf("no node of the pool yet: %s makes them. The worker pod will ask for %d MiB (%s, less %d MiB) and %dm CPU", p.provisioner, memAsk, from, k8sAddOnMiB, cpuAsk)})
				continue
			}
			checks = append(checks, k8sCheck{Name: row, Result: k8sWarn, Detail: "no node has the pool's nodeSelector labels, and its provisioner is none: no worker of the pool can start"})
			continue
		}
		var bad []string
		if memAsk > memFree {
			fit := min(memNode.allocMiB, memFree+k8sAddOnMiB)
			bad = append(bad, fmt.Sprintf("the worker pod would ask for %d MiB (%d, %s, less %d MiB), and node %s offers %d MiB (%d allocatable, less %d MiB its DaemonSets ask for): set machine.allocatableMemoryMiB: %d in the pool (kubectl get node %s -o jsonpath='{.status.allocatable.memory}', in MiB, less what the DaemonSets ask beyond 1 GiB)",
				memAsk, want, from, k8sAddOnMiB, memNode.name, memFree, memNode.allocMiB, ds[memNode.name].mib, fit, memNode.name))
		}
		if cpuNode != nil && cpuAsk > cpuFree {
			fit := int64(0)
			for c := p.cpu; c >= 1; c-- {
				if k8sWorkerMilli(c) <= cpuFree {
					fit = c
					break
				}
			}
			bad = append(bad, fmt.Sprintf("the worker pod would ask for %dm CPU (machine.cpu %d), and node %s offers %dm (%dm allocatable, less %dm its DaemonSets ask for): set machine.cpu: %d in the pool",
				cpuAsk, p.cpu, cpuNode.name, cpuFree, cpuNode.allocMilli, ds[cpuNode.name].milli, fit))
		}
		if len(bad) > 0 {
			checks = append(checks, k8sCheck{Name: row, Result: k8sFail, Detail: strings.Join(bad, "; ") + ". Until then it never starts"})
			continue
		}
		detail := fmt.Sprintf("the worker pod asks for %d MiB; node %s, the tightest of the pool, offers %d MiB after its DaemonSets", memAsk, memNode.name, memFree)
		if cpuNode != nil {
			detail += fmt.Sprintf("; %dm CPU, and node %s offers %dm", cpuAsk, cpuNode.name, cpuFree)
		}
		checks = append(checks, k8sCheck{Name: row, Result: k8sPass, Detail: detail})
	}
	return checks
}

// k8sBridgeFix is the br_netfilter fix for a Kubernetes node. The node
// preflight's own fix names user data, which only a cloud machine has.
const k8sBridgeFix = "load it on each node of the pool, as root: echo br_netfilter > /etc/modules-load.d/br_netfilter.conf && modprobe br_netfilter (k3s, kubeadm, and most node images; on a managed node pool, in the node image or its startup script). Or let aerolvm k8s install --managed --approve-node-setup run a DaemonSet that does it on each node"

// k8sMachineFix is a probe pod's machine row fix for a Kubernetes node:
// br_netfilter's names a way that works without a cloud's user data.
func k8sMachineFix(check, fix string) string {
	if check == "br_netfilter" && fix != "" {
		return k8sBridgeFix
	}
	return fix
}
