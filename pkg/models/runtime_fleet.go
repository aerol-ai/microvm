package models

import "slices"

// What GET /v1/runtimes adds to the runtime table from the fleet's capacity
// (plans/security-gaps-m1-m4.md §11): the free room on the nodes that offer
// each runtime, for fleet admins, and what pod mode takes away, for
// everyone. The table itself stays each runtime's own truth; these change
// only the API's view.

// NodePoolLabel is the node label a Kubernetes worker pool gives its
// workers when the pool sets runtimes (the operator's SB_NODE_LABELS).
// GET /v1/runtimes groups free room by it.
const NodePoolLabel = "aerolvm.io/pool"

// PrivilegeModePod is the privilege mode a pod-mode worker reports in its
// capacity (capacity.Snapshot.PrivilegeMode): each sandbox is a Kubernetes
// pod, and the worker has no rights on its machine.
const PrivilegeModePod = "pod"

// RuntimeFree is the free room, now, on the nodes that offer a runtime and
// share one node pool. A node that offers several runtimes counts under
// each of them: the room is one, and a create of any of them takes from it.
type RuntimeFree struct {
	// Pool is those nodes' NodePoolLabel; empty for nodes without one (a
	// VM cluster, a single node, or a Kubernetes pool that sets no
	// runtimes).
	Pool string `json:"pool,omitempty"`
	// Nodes is how many nodes the entry adds up.
	Nodes int `json:"nodes"`
	// CPU and MemoryMB are the CPU and memory their admitters would still
	// admit (capacity.Snapshot AvailableCPU, AvailableMemoryMB).
	CPU      float64 `json:"cpu"`
	MemoryMB int     `json:"memory_mb"`
	// NitroVCPUs is the free part of their Nitro sandbox vCPU budget (the
	// nitro_vcpus slot pool), and NitroMemoryMB of their Nitro VM memory
	// pool. Set on firecracker-nitro only, and only when every node in the
	// entry reports it: a peer on an older build reports neither, and a
	// server-and-worker node reports no pool memory for itself, so a sum
	// over only some nodes would read as the whole pool's room.
	NitroVCPUs    *int `json:"nitro_vcpus,omitempty"`
	NitroMemoryMB *int `json:"nitro_memory_mb,omitempty"`
}

// AddNitroVCPUs adds n free Nitro vCPUs to the entry.
func (f *RuntimeFree) AddNitroVCPUs(n int) { f.NitroVCPUs = addOptional(f.NitroVCPUs, n) }

// AddNitroMemoryMB adds n MiB of free Nitro pool memory to the entry.
func (f *RuntimeFree) AddNitroMemoryMB(n int) { f.NitroMemoryMB = addOptional(f.NitroMemoryMB, n) }

func addOptional(p *int, n int) *int {
	sum := max(n, 0)
	if p != nil {
		sum += *p
	}
	return &sum
}

// SetFree puts free[runtime] on each runtime's entry, pools sorted by
// name (the unlabeled one first). Only for fleet admins: a caller that may
// not see node counts must not see this either. A runtime with no entry in
// free gets none.
func (r *ListRuntimesResponse) SetFree(free map[string][]RuntimeFree) {
	if r == nil {
		return
	}
	for i := range r.Runtimes {
		pools := slices.Clone(free[r.Runtimes[i].Name])
		if len(pools) == 0 {
			continue
		}
		slices.SortFunc(pools, func(a, b RuntimeFree) int {
			switch {
			case a.Pool < b.Pool:
				return -1
			case a.Pool > b.Pool:
				return 1
			}
			return 0
		})
		r.Runtimes[i].Free = pools
	}
}

// MarkPodMode clears what pod mode cannot do from each runtime in podOnly:
// the runtimes every node that offers them serves in pod mode. There a
// sandbox is a Kubernetes pod: a snapshot is refused (501), a stop deletes
// the pod and a start makes a new one, and nothing moves with its memory
// or files. The warm pool stays: pod mode parks pods. Like
// MarkConfidential, it changes only the API's view; the table and the docs
// keep each runtime's own row.
func (r *ListRuntimesResponse) MarkPodMode(podOnly map[string]bool) {
	if r == nil || len(podOnly) == 0 {
		return
	}
	for i := range r.Runtimes {
		if podOnly[r.Runtimes[i].Name] {
			f := &r.Runtimes[i].Features
			f.Snapshots, f.Pause, f.Moves = false, false, MovesNone
		}
	}
}
