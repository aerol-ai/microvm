package models

import (
	"errors"
	"fmt"
	"strings"
)

// The runtime feature table (plans/security-gaps-m1-m4.md §11): what each
// runtime name a create accepts can do. It is the one place this is
// written down. GET /v1/runtimes and the create error that names the
// offered runtimes read it. The docs comparison table
// (docs/src/content/docs/choose-isolation.mdx) is written by hand, and
// TestChooseIsolationTableMatchesRuntimeTable fails when it says something
// else, so the API, the errors and the docs cannot drift apart.
// TestRuntimeTableCoversValidRuntimes fails when a name ValidRuntime
// accepts has no row here.
//
// Each value is what the code does today, not what a plan promises. A
// value that depends on an operator switch says so on its row.

// Isolation kinds: what stands between a sandbox and the server.
const (
	// IsolationContainer: namespaces, cgroups and seccomp on the server's
	// own kernel.
	IsolationContainer = "container"
	// IsolationUserSpaceKernel: gVisor's kernel in user space answers the
	// sandbox's system calls, so few reach the server's kernel.
	IsolationUserSpaceKernel = "user-space-kernel"
	// IsolationHardwareVM: a virtual machine with its own kernel, walled
	// off by the CPU's virtualization support.
	IsolationHardwareVM = "hardware-vm"
	// IsolationWasm: a WebAssembly module in its own worker process; the
	// module reaches only what the host hands it.
	IsolationWasm = "wasm"
	// IsolationV8Isolate: a V8 isolate in a per-tenant workerd process.
	IsolationV8Isolate = "v8-isolate"
)

// What a sandbox keeps when the cluster moves it to another node (a drain or
// a decommission). A failover=recreate sandbox is rebuilt from its image on
// any runtime; that keeps no state and is not a move in this sense.
const (
	// MovesMemory: running programs and memory move with it.
	MovesMemory = "memory"
	// MovesDisk: its files move, its memory does not. No row says it: only
	// some firecracker-nitro sandboxes move this way (the confidential ones
	// whose disk key KMS keeps, internal/cluster placementMovesDisk), not
	// every sandbox of the runtime.
	MovesDisk = "disk"
	// MovesNone: nothing moves; it is stopped, or rebuilt fresh by recreate.
	MovesNone = "none"
)

// How a create can start warm.
const (
	// WarmPoolKindSnapshot: a VM restored from a pre-booted memory snapshot.
	WarmPoolKindSnapshot = "snapshot"
	// WarmPoolKindParked: a sandbox (or worker process) started ahead of
	// time and handed to the create.
	WarmPoolKindParked = "parked"
	// WarmPoolKindNone: every create starts cold.
	WarmPoolKindNone = "none"
)

// RuntimeFeatures is what a runtime can do. The warm pool is what the
// runtime can use; the operator decides whether one runs.
type RuntimeFeatures struct {
	// Snapshots: POST /v1/sandboxes/{id}/snapshot saves the sandbox as a
	// named image new sandboxes start from.
	Snapshots bool `json:"snapshots"`
	// Pause: a stop keeps memory and running programs, and the next start
	// resumes them.
	Pause bool `json:"pause"`
	// Moves is one of MovesMemory, MovesDisk, MovesNone.
	Moves string `json:"moves"`
	// WarmPool is one of WarmPoolKindSnapshot, WarmPoolKindParked,
	// WarmPoolKindNone.
	WarmPool string `json:"warm_pool"`
	// Confidential: memory is sealed from the host (an enclave or a
	// confidential VM). No row sets it: GET /v1/runtimes sets it on
	// firecracker-nitro while some node runs confidential guests
	// (ListRuntimesResponse.MarkConfidential).
	Confidential bool `json:"confidential"`
}

// ErrorCodeConfidentialRefused is the API code of a create or an egress
// policy change that a confidential sandbox refuses (HTTP 409): it would
// pass a secret to the guest through the host in the clear (env, a cloud
// identity token, TLS inspection or credential injection).
const ErrorCodeConfidentialRefused = "confidential_refused"

// RuntimeLimits are fixed limits a runtime has whatever the operator sets.
// Zero means no such limit.
type RuntimeLimits struct {
	// MinMemoryMB: the least memory_mb a create of this runtime may ask
	// for. A smaller one is refused before any work.
	MinMemoryMB int `json:"min_memory_mb,omitempty"`
	// MaxCheckpointMemoryMB: the most memory a checkpoint can restore. A
	// bigger sandbox still runs, but cannot come back from a passivation or
	// a move.
	MaxCheckpointMemoryMB int `json:"max_checkpoint_memory_mb,omitempty"`
}

// FirecrackerNitroMinMemoryMB is AWS's memory floor for a Nitro Sandbox
// ("Give each Nitro Sandbox at least 256 MiB of memory"). The table's
// firecracker-nitro row, the driver's create check (firecracker
// checkNitroShape) and the parked pool's start check (config
// validateNitroParkedPool) all read this one value.
const FirecrackerNitroMinMemoryMB = 256

// RuntimeInfo is one row of the table.
type RuntimeInfo struct {
	Name      string
	Isolation string
	// Backend names the hardware a VM runtime runs on ("kvm", "nitro").
	// Empty for runtimes that are not VMs.
	Backend  string
	Features RuntimeFeatures
	Limits   *RuntimeLimits
	// Reserved: ValidRuntime accepts the name but every create refuses it
	// (ErrRuntimeNotImplemented). It is never available, even on a node
	// that lists it in SB_HOST_RUNTIMES.
	Reserved bool
}

// runtimeTable is in ValidRuntime's order. Read it through RuntimeTable or
// LookupRuntime, which return copies.
var runtimeTable = []RuntimeInfo{
	{
		// Snapshots commit the container (pkg/docker, containerd
		// snapshot.go). Stop ends its programs. Decommission moves no
		// container (internal/cluster placementWantsSnapshotMove). Both
		// engines can park started containers (internal/pool/dockerpool,
		// containerdpool; SB_DOCKER_POOL_ENABLED / SB_CONTAINERD_POOL_ENABLED).
		Name:      RuntimeDocker,
		Isolation: IsolationContainer,
		Features:  RuntimeFeatures{Snapshots: true, Moves: MovesNone, WarmPool: WarmPoolKindParked},
	},
	{
		// Snapshots: not advertised. The snapshot call runs the same engine
		// commit as docker, but gVisor keeps a sandbox's file writes in its
		// own overlay, so the committed image may not hold them, and no live
		// test proves it does. Flip this only after one does. A plain stop
		// does not checkpoint. Moves keep memory between workers that run
		// SB_GVISOR_CHECKPOINT_MOVES (C21; on in the Helm chart, off in
		// install.sh). Parked slots are keyed by runtime, so gVisor parks too.
		Name:      RuntimeGvisor,
		Isolation: IsolationUserSpaceKernel,
		Features:  RuntimeFeatures{Moves: MovesMemory, WarmPool: WarmPoolKindParked},
	},
	{
		// Reserved for Kata Containers: a VM per sandbox, not built yet.
		Name:      RuntimeKata,
		Isolation: IsolationHardwareVM,
		Features:  RuntimeFeatures{Moves: MovesNone, WarmPool: WarmPoolKindNone},
		Reserved:  true,
	},
	{
		// Stop writes a memory snapshot and start resumes it
		// (firecracker driver Stop/Start). Snapshots export the disk
		// (snapshot_export.go). Moves carry the memory snapshot
		// (internal/cluster/snapshot_move.go). The warm-VMM pool restores
		// pre-booted snapshots (internal/pool/vmm, SB_FIRECRACKER_VMM_POOL_ENABLED).
		Name:      RuntimeFirecracker,
		Isolation: IsolationHardwareVM,
		Backend:   "kvm",
		Features:  RuntimeFeatures{Snapshots: true, Pause: true, Moves: MovesMemory, WarmPool: WarmPoolKindSnapshot},
	},
	{
		// Firecracker through Nitro Sandboxes (plans/security-gaps-m1-m4.md
		// §4.3): the same driver on SB_FIRECRACKER_BACKEND=nitro nodes. AWS
		// gives a Nitro VM no memory snapshots and no paused state, so no
		// snapshots, no pause and no memory moves. Stop keeps the disk and
		// Start boots it again (firecracker nitro.go). Moves stays none:
		// only a confidential sandbox whose disk key KMS keeps moves, by its
		// disk (firecracker nitro_move.go), not every sandbox of this
		// runtime. The parked pool keeps whole VMs booted ahead of time
		// (firecracker nitro_park.go, SB_FIRECRACKER_NITRO_PARKED_POOL; not
		// on a confidential node). A create below AWS's memory floor is
		// refused (firecracker checkNitroShape).
		Name:      RuntimeFirecrackerNitro,
		Isolation: IsolationHardwareVM,
		Backend:   "nitro",
		Features:  RuntimeFeatures{Moves: MovesNone, WarmPool: WarmPoolKindParked},
		Limits:    &RuntimeLimits{MinMemoryMB: FirecrackerNitroMinMemoryMB},
	},
	{
		// A snapshot is a checkpoint file, not an image a create can start
		// from, so no snapshots here. Stop does not keep memory; only
		// passivation at shutdown does. A drain moves passivatable and
		// durable sandboxes with their memory (service wasm_migrate.go).
		// The pool holds pre-spawned workers (internal/pool/wasm). Restore
		// decodes at most 1 GiB of memory (pkg/wasm maxSnapshotMemoryBytes).
		Name:      RuntimeWasm,
		Isolation: IsolationWasm,
		Features:  RuntimeFeatures{Moves: MovesMemory, WarmPool: WarmPoolKindParked},
		Limits:    &RuntimeLimits{MaxCheckpointMemoryMB: 1024},
	},
	{
		// V8 cannot serialize a running isolate, so no snapshots and no
		// memory moves (isolate driver CreateSnapshot). The pool holds
		// blank workerd hosts (internal/pool/isolate).
		Name:      RuntimeIsolate,
		Isolation: IsolationV8Isolate,
		Features:  RuntimeFeatures{Moves: MovesNone, WarmPool: WarmPoolKindParked},
	},
}

// RuntimeTable returns every row, in ValidRuntime's order. The slice and its
// limits are copies: a caller cannot change the table.
func RuntimeTable() []RuntimeInfo {
	out := make([]RuntimeInfo, len(runtimeTable))
	for i, row := range runtimeTable {
		out[i] = row.clone()
	}
	return out
}

// LookupRuntime returns name's row.
func LookupRuntime(name string) (RuntimeInfo, bool) {
	for _, row := range runtimeTable {
		if row.Name == name {
			return row.clone(), true
		}
	}
	return RuntimeInfo{}, false
}

func (r RuntimeInfo) clone() RuntimeInfo {
	if r.Limits != nil {
		limits := *r.Limits
		r.Limits = &limits
	}
	return r
}

// RuntimeBackend is the backend a sandbox of this runtime runs on, from the
// table: "kvm" for firecracker, "nitro" for firecracker-nitro, "" for
// runtimes that are not VMs and for names the table does not hold.
func RuntimeBackend(name string) string {
	for _, row := range runtimeTable {
		if row.Name == name {
			return row.Backend
		}
	}
	return ""
}

// WarmStartKind is the Sandbox.Warm value for a create of runtime that a
// warm pool served (warm) or not: the table's warm-pool kind for the
// runtime, or WarmPoolKindNone. A runtime the table says has no warm pool
// but that was still served warm is reported as parked: something was
// running before the create asked for it.
func WarmStartKind(runtime string, warm bool) string {
	if !warm {
		return WarmPoolKindNone
	}
	for _, row := range runtimeTable {
		if row.Name == runtime && row.Features.WarmPool != WarmPoolKindNone {
			return row.Features.WarmPool
		}
	}
	return WarmPoolKindParked
}

// DefaultRuntimeMeetsFloor reports whether a node whose own default runtime
// is def may take a create that names no runtime, when the node that placed
// it has floor as its default (SB_CONTAINER_RUNTIME). The node fills in def,
// so def must never be weaker than floor: it must be floor itself, unless
// floor is docker (runc, which shares the server's kernel: no default is
// weaker). An empty floor is docker. An empty def is unknown and never meets
// a floor; callers decide what an older node that reports none gets.
func DefaultRuntimeMeetsFloor(def, floor string) bool {
	if def == "" {
		return false
	}
	return def == floor || floor == "" || floor == RuntimeDocker
}

// DefaultRuntimeNotOfferedError is a refused create that named no runtime,
// on a cluster where no node that takes sandboxes runs a default that meets
// this deployment's default (DefaultRuntimeMeetsFloor). Like
// RuntimeNotOfferedError it names the runtimes offered, so the caller can
// name one, and unwraps to the refusal it explains: the HTTP status and
// every errors.Is check stay what they were.
type DefaultRuntimeNotOfferedError struct {
	// Default is the default of the node that answered (SB_CONTAINER_RUNTIME).
	Default string
	// Offered is every available runtime, in the table's order.
	Offered []string
	Err     error
}

// Error puts the offered runtimes first, as RuntimeNotOfferedError does.
func (e *DefaultRuntimeNotOfferedError) Error() string {
	offered := "none"
	if len(e.Offered) > 0 {
		offered = strings.Join(e.Offered, ", ")
	}
	// "As its default": a node can offer a runtime without giving it to a
	// create that names none, so the default and the offered list may
	// share a name.
	msg := fmt.Sprintf("no runtime named, and no node uses %q as its default runtime (offered: %s; name one in runtime)", e.Default, offered)
	if e.Default == "" || e.Default == RuntimeDocker {
		msg = fmt.Sprintf("no runtime named, and no node uses a default runtime it offers (offered: %s; name one in runtime)", offered)
	}
	if e.Err == nil {
		return msg
	}
	return msg + ": " + e.Err.Error()
}

func (e *DefaultRuntimeNotOfferedError) Unwrap() error { return e.Err }

// ErrorCodeDefaultRuntimeTooWeak is the API code of ErrDefaultRuntimeTooWeak
// (HTTP 409).
const ErrorCodeDefaultRuntimeTooWeak = "default_runtime_too_weak"

// ErrDefaultRuntimeTooWeak is a create that names no runtime and can run on
// one node only (an image built there, or a snapshot only it holds), whose
// own default runtime is weaker than this deployment's default. Waiting
// does not change a node's default, so it is a 409, never a retry, and
// never a fallback to the weaker runtime: the caller names the runtime.
var ErrDefaultRuntimeTooWeak = errors.New("no runtime named, and the only node that can run this create uses a weaker default runtime than this deployment's")

// DefaultRuntimeTooWeakError is ErrDefaultRuntimeTooWeak naming the node's
// default, this deployment's default, and the runtime to name to run there
// anyway. It names no node: the text reaches tenants, who never see node
// names; the placing node logs which node it was.
func DefaultRuntimeTooWeakError(nodeDefault, floor string) error {
	return fmt.Errorf("%w: that node uses %q, this deployment's default is %q; to run it there, name the runtime: runtime: %q",
		ErrDefaultRuntimeTooWeak, nodeDefault, floor, nodeDefault)
}

// RuntimeNotOfferedError is a refused create that asked for a runtime this
// deployment does not offer now (plans/security-gaps-m1-m4.md §11, R18).
// It names the runtimes that are offered, so the caller can pick one;
// nothing is swapped for them. Offered holds names only: never a node or a
// count. It unwraps to the refusal it explains, so the HTTP status and every
// errors.Is check stay what they were.
type RuntimeNotOfferedError struct {
	Runtime string
	// Offered is every available runtime, in the table's order.
	Offered []string
	Err     error
}

// Error puts the offered runtimes first: some refusals are cut to 200
// characters on the way out (apihttp.Classify), and the list is the part a
// caller acts on.
func (e *RuntimeNotOfferedError) Error() string {
	offered := "none"
	if len(e.Offered) > 0 {
		offered = strings.Join(e.Offered, ", ")
	}
	if e.Err == nil {
		return fmt.Sprintf("runtime %q is not offered here (offered: %s)", e.Runtime, offered)
	}
	return fmt.Sprintf("runtime %q is not offered here (offered: %s): %v", e.Runtime, offered, e.Err)
}

func (e *RuntimeNotOfferedError) Unwrap() error { return e.Err }

// OfferedRuntimes is the names ListRuntimes marks available for offers, in
// the table's order.
func OfferedRuntimes(offers map[string]int) []string {
	var out []string
	for _, entry := range ListRuntimes(offers, false).Runtimes {
		if entry.Available {
			out = append(out, entry.Name)
		}
	}
	return out
}

// RuntimeListEntry is one runtime in GET /v1/runtimes.
type RuntimeListEntry struct {
	Name      string          `json:"name"`
	Isolation string          `json:"isolation"`
	Backend   string          `json:"backend,omitempty"`
	Features  RuntimeFeatures `json:"features"`
	Limits    *RuntimeLimits  `json:"limits,omitempty"`
	// Available: at least one node that can run sandboxes offers it now.
	Available bool `json:"available"`
	// Nodes is how many such nodes offer it. Fleet admins only: for anyone
	// else it is left out, as GET /v1/capacity leaves out pool details.
	Nodes *int `json:"nodes,omitempty"`
	// Free is the free room on those nodes, one entry per node pool
	// (RuntimeFree, SetFree). Fleet admins only, like Nodes; left out when
	// no node offers the runtime.
	Free []RuntimeFree `json:"free,omitempty"`
}

// ListRuntimesResponse is the body of GET /v1/runtimes.
type ListRuntimesResponse struct {
	Runtimes []RuntimeListEntry `json:"runtimes"`
}

// ListRuntimes joins the table with offers, the number of nodes offering
// each runtime name. withNodes adds those counts (fleet admins). A name in
// offers with no row is ignored: SB_HOST_RUNTIMES is free text, and a name
// no create accepts is not a runtime anyone can ask for.
func ListRuntimes(offers map[string]int, withNodes bool) ListRuntimesResponse {
	out := ListRuntimesResponse{Runtimes: make([]RuntimeListEntry, 0, len(runtimeTable))}
	for _, row := range RuntimeTable() {
		nodes := offers[row.Name]
		if row.Reserved || nodes < 0 {
			nodes = 0
		}
		entry := RuntimeListEntry{
			Name:      row.Name,
			Isolation: row.Isolation,
			Backend:   row.Backend,
			Features:  row.Features,
			Limits:    row.Limits,
			Available: nodes > 0,
		}
		if withNodes {
			entry.Nodes = &nodes
		}
		out.Runtimes = append(out.Runtimes, entry)
	}
	return out
}
