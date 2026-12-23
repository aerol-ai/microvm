// Package capacity implements admission control for sandbox creation.
//
// Admission is purely resource-math — there is no fixed "max sandboxes"
// number. The admitter combines two signals before letting a sandbox in:
//
//  1. Sum-of-reservations against host CPU cores and total memory, scaled by
//     configurable ratios. This is predictable: the operator knows that
//     accepted requests will not collectively exceed the ratio of host
//     capacity, regardless of whether the sandboxes are actually using it.
//     A 64-core box can run 200 tiny sandboxes or 8 huge ones — whatever the
//     math allows.
//  2. A live free-memory floor read from /proc/meminfo. This catches the case
//     where reservations look fine but the host is genuinely tight right now
//     (e.g. another process is eating RAM).
//
// Reservations are tracked in-process. They must be replayed at startup from
// persistent state so a daemon restart doesn't reset accounting to zero.
package capacity

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ErrCapacityExceeded is returned by Admit when the host cannot accept a new
// sandbox. The wrapped error carries human-readable reasons; callers can use
// errors.Is to map this to a 503 response.
var ErrCapacityExceeded = errors.New("host capacity exceeded")

// Limits configures the admitter. Zero values disable the corresponding check.
type Limits struct {
	// CPUReservationRatio is the maximum fraction of host CPU cores that may
	// be reserved across all sandboxes. 0 = unlimited.
	CPUReservationRatio float64
	// MemoryReservationRatio is the maximum fraction of host memory that may
	// be reserved across all sandboxes. 0 = unlimited.
	MemoryReservationRatio float64
	// DiskReservationRatio is the maximum fraction of host disk that may be
	// reserved across all sandboxes. Disk is sized in GB rather than MB
	// because Docker's --storage-opt size is GB-granular and operators
	// reason about disk in GB. 0 = unlimited.
	DiskReservationRatio float64
	// DiskFloorRatio refuses new sandboxes while the sandbox volume (the
	// admitter's DiskProbe) has less than this share of its space free
	// (e.g. 0.10 = refuse under 10% free). Unlike the reservation budget it
	// reads the disk itself, because one sandbox can write far past its
	// DiskGB where the runtime does not enforce it. 0 = no floor; without
	// a DiskProbe there is nothing to read and the floor is off too.
	DiskFloorRatio float64
	// MemoryFloorRatio is the minimum live MemAvailable the host must retain
	// after admitting the request, expressed as a fraction of total host
	// memory (e.g. 0.05 = keep at least 5% of RAM free). Expressing this as a
	// ratio means a 16 GB laptop and a 256 GB box scale their headroom
	// proportionally — a fixed MB floor would be either pointless on big
	// hosts or starve small ones. 0 = no floor.
	MemoryFloorRatio float64
	// CPUOverProvisionFactor multiplies the CPU reservation budget. Docker
	// --cpus is a CFS cap, not a hard reservation, so idle sandboxes share
	// cores happily — a 10× default lets typical workloads pack densely.
	// Values below 1.0 are clamped to 1.0 (no overcommit). 0 is treated as
	// the default 1.0 so a zero-value Limits behaves as before.
	CPUOverProvisionFactor float64
	// MemoryOverProvisionFactor multiplies the memory reservation budget.
	// Memory pressure is harder to recover from than CPU contention (OOM
	// killer fires on hard limits), so the live MemoryFloorRatio check is
	// the real backstop when this is set high. Same clamping as the CPU
	// factor.
	MemoryOverProvisionFactor float64
	// RSSWatermarkRatio is the Phase 5 memory-overcommit safety floor,
	// expressed as a fraction of host memory. Admission rejects a
	// request when EffectiveMemoryFree (HostMem - sum-of-VMM-RSS) would
	// drop below this watermark after admit. 0 disables the check (the
	// default) — operators opt in by setting the env var, and the check
	// is also gated on a non-nil RSSSource whose Ready() returns true,
	// so a pre-tick daemon falls back to nominal accounting. The point
	// of this axis is to safely raise MemoryOverProvisionFactor:
	// nominal accounting caps you at "host RAM × ratio × factor" but
	// can't see whether VMMs are actually touching the memory they
	// reserved; the watermark says "regardless of nominal, keep this
	// much real free RAM in reserve for the next RSS spike."
	RSSWatermarkRatio float64
}

// Request is the per-sandbox resource ask, in normalized units. CPU is
// fractional cores (e.g. 0.5 = half a core); memory is whole MB; disk is
// whole GB. GPUs is the count requested (0 = no GPU); GPUVendor is the
// required vendor when GPUs > 0 and is matched against HostInfo.GPUVendor
// at admission/placement time. Runtime is the OCI runtime identifier
// ("docker", "gvisor", ...) — empty means "any runtime the host supports."
// TemplateID, when set alongside Runtime="firecracker", lets placement
// prefer (and gate on) peers that already have the template's artifacts
// cached locally — empty means "any host," matching pre-Phase-6 behaviour.
type Request struct {
	CPU       float64
	MemoryMB  int
	DiskGB    int
	GPUs      int
	GPUVendor string
	// Runtime is the runtime the create named. Empty means it named none:
	// each node is judged by the default it fills in itself
	// (Snapshot.DefaultRuntime), never as docker.
	Runtime string
	// DefaultRuntimeFloor is, for a create that names no runtime, the
	// default of the node that placed it (SB_CONTAINER_RUNTIME, the one a
	// single node would use). Placement keeps only nodes whose own default
	// meets it (models.DefaultRuntimeMeetsFloor), so the create never gets
	// a weaker runtime than the operator's default. Empty is docker: no
	// floor. Like Labels it crosses the agent's select-placement RPC; a
	// control plane on an older build drops it, and the agent then fails
	// closed (cluster SelectPlacementResponse.DefaultRuntimeChecked).
	DefaultRuntimeFloor string `json:"DefaultRuntimeFloor,omitempty"`
	TemplateID          string
	// ModuleRef, when set alongside Runtime="wasm", lets cluster placement
	// prefer peers that already have the module cached locally.
	ModuleRef string
	// RequiredNodeID pins non-portable local artifacts (for example an image
	// built on one worker) to the only node that can satisfy the request.
	RequiredNodeID string
	// NeedsEgressGateway marks a gateway-mode container create (hostname
	// egress rules). Placement sends it only to peers advertising
	// EgressGatewayReady (plans/egress-domain-filtering.md CEO D20).
	NeedsEgressGateway bool
	// NeedsEgressGatewayIfConfidential marks a Firecracker create that
	// needs the gateway only on a node that runs confidential guests
	// (Snapshot.ConfidentialGuests): with an AWS role and a policy that
	// restricts egress, such a node adds the STS and KMS host names its
	// guest calls at boot (models.ConfidentialKMSNeedsGateway). Placement
	// sends it to a confidential node only when that node's gateway is
	// ready. An older peer ignores the field.
	NeedsEgressGatewayIfConfidential bool
	// NeedsMediatedEgress marks a WASM or isolate create that sets an egress
	// field. Placement sends it only to peers advertising MediatedEgress.
	NeedsMediatedEgress bool
	// NeedsConfidential marks a create with the confidential field
	// (models.ConfidentialRequest). Placement sends it only to peers that
	// advertise Snapshot.ConfidentialProfile, and, when
	// ConfidentialProfile is set, the same profile. Like Labels it crosses
	// the agent's select-placement RPC, so it keeps a JSON name; a control
	// plane on an older build drops it, and the agent then fails closed
	// (cluster SelectPlacementResponse.ConfidentialChecked).
	NeedsConfidential   bool   `json:"NeedsConfidential,omitempty"`
	ConfidentialProfile string `json:"ConfidentialProfile,omitempty"`
	// NeedsSealedEnv marks a confidential create with a sealed env
	// (models.ConfidentialRequest.SealedEnv). Placement sends it only to
	// peers that advertise Snapshot.SealedEnv, with no unknown-allow rule;
	// as for NeedsConfidential, an agent whose control plane did not
	// filter on it fails closed (SelectPlacementResponse.SealedEnvChecked).
	NeedsSealedEnv bool `json:"NeedsSealedEnv,omitempty"`
	// SealedEnvKey is the fingerprint of the env key the create's sealed
	// env was sealed to (ConfidentialEnvKeyFingerprint). Placement sends
	// the create only to a peer that reports the same
	// Snapshot.ConfidentialEnvKey: a node with another env key refuses
	// the box (409), and a move to one costs the sandbox a stop and a
	// cold start for nothing. A peer that reports none (an older build)
	// never matches. Empty from a requester on an older build, which
	// names no key: then only NeedsSealedEnv is checked, and the node's
	// own check refuses a box sealed to another key. As for
	// NeedsSealedEnv, an agent whose control plane did not filter on it
	// fails closed (SelectPlacementResponse.SealedEnvKeyChecked).
	SealedEnvKey string `json:"SealedEnvKey,omitempty"`
	// Labels are the node labels the request requires, zone included under
	// "zone" (plans/placement-rules.md). Placement keeps only peers whose
	// heartbeat Labels carry every one with the same value. nil = no rule.
	// It crosses the agent's select-placement RPC as part of this struct, so
	// it keeps a JSON name a control plane can read.
	Labels map[string]string `json:"Labels,omitempty"`
	// Owner names the lifetime a reservation belongs to: one create-to-
	// destroy run of a sandbox ID (its audit incarnation). An ID is reused
	// (an Idempotency-Key retry after a delete, a failover recreate), and a
	// path still holding an older lifetime's view (a destroy that has just
	// deleted the row, a reconcile pass's listing, a resize) must not
	// release, replace or resize the newer lifetime's slot (#1881). Reserve,
	// Readmit and ReleaseFor act only on a reservation the same owner holds,
	// or one that names none (a row from before incarnations, a warm slot).
	// Empty names no lifetime. Set only by the node's own admission calls
	// (internal/service); placement requests leave it empty, and JSON
	// drops it.
	Owner string `json:"-"`
}

// Snapshot is a read-only view of admitter state, suitable for an HTTP
// /capacity response. It is also the payload in cluster capacity heartbeats:
// every field needed to decide "can this peer host this request?" must be
// present here, otherwise placement scores against stale assumptions and the
// caller fans out to a node that can't actually admit.
type Snapshot struct {
	HostCPUCores      int     `json:"host_cpu_cores"`
	HostMemoryTotalMB int     `json:"host_memory_total_mb"`
	HostDiskTotalGB   int     `json:"host_disk_total_gb,omitempty"`
	HostDiskFreeGB    int     `json:"host_disk_free_gb,omitempty"`
	ReservedCPU       float64 `json:"reserved_cpu"`
	ReservedMemoryMB  int     `json:"reserved_memory_mb"`
	ReservedDiskGB    int     `json:"reserved_disk_gb,omitempty"`
	ReservedGPUs      int     `json:"reserved_gpus,omitempty"`
	AvailableCPU      float64 `json:"available_cpu"`
	AvailableMemoryMB int     `json:"available_memory_mb"`
	AvailableDiskGB   int     `json:"available_disk_gb,omitempty"`
	AvailableGPUs     int     `json:"available_gpus,omitempty"`
	LiveMemoryFreeMB  int     `json:"live_memory_free_mb"`
	SandboxesActive   int     `json:"sandboxes_active"`
	// Parked* is the part of the Reserved* totals held by warm-pool slots
	// (park:<slot-id>). Admission gives it back to a real sandbox by
	// reclaiming slots, so placement treats it as free when deciding fit.
	// Zero (omitted) on a peer that predates the fields, which makes
	// placement read that peer exactly as before.
	ParkedCPU      float64 `json:"parked_cpu,omitempty"`
	ParkedMemoryMB int     `json:"parked_memory_mb,omitempty"`
	ParkedDiskGB   int     `json:"parked_disk_gb,omitempty"`
	ParkedSlots    int     `json:"parked_slots,omitempty"`
	// SandboxesByRuntime is the live reservation count keyed by OCI runtime
	// ("docker"/containerd, "gvisor", "wasm", "isolate", "firecracker";
	// "unspecified" for a runtime-agnostic reservation). Lets dashboards show
	// live sandboxes broken down by isolation type — the bare SandboxesActive
	// gauge has no runtime label.
	SandboxesByRuntime        map[string]int `json:"sandboxes_by_runtime,omitempty"`
	CanAdmit                  bool           `json:"can_admit"`
	Reasons                   []string       `json:"reasons,omitempty"`
	CPUReservationRatio       float64        `json:"cpu_reservation_ratio"`
	MemoryReservationRatio    float64        `json:"memory_reservation_ratio"`
	DiskReservationRatio      float64        `json:"disk_reservation_ratio,omitempty"`
	MemoryFloorRatio          float64        `json:"memory_floor_ratio"`
	CPUOverProvisionFactor    float64        `json:"cpu_overprovision_factor"`
	MemoryOverProvisionFactor float64        `json:"memory_overprovision_factor"`
	// MemoryFloorMB is the absolute floor derived from MemoryFloorRatio and
	// host memory, exposed for operators reading /capacity.
	MemoryFloorMB int `json:"memory_floor_mb"`
	// DiskFloorRatio and the sandbox volume's live size and free space, read
	// through the DiskProbe. Omitted on a host without one, so a peer reads
	// "unknown", never "empty disk".
	DiskFloorRatio     float64 `json:"disk_floor_ratio,omitempty"`
	SandboxDiskTotalMB int     `json:"sandbox_disk_total_mb,omitempty"`
	SandboxDiskFreeMB  int     `json:"sandbox_disk_free_mb,omitempty"`
	// Phase 5 effective-memory axis. ActualRSSMB is the live aggregate
	// from the per-VMM sampler; EffectiveMemoryFreeMB is the headroom
	// admission actually decides against (HostMem - ActualRSSMB);
	// RSSWatermarkMB is the absolute floor derived from
	// RSSWatermarkRatio. All four are 0 on hosts without a sampler so
	// peers running older binaries report 0 and placement falls back to
	// nominal accounting rather than treating "0" as "host is empty".
	ActualRSSMB           int     `json:"actual_rss_mb,omitempty"`
	EffectiveMemoryFreeMB int     `json:"effective_memory_free_mb,omitempty"`
	RSSWatermarkMB        int     `json:"rss_watermark_mb,omitempty"`
	RSSWatermarkRatio     float64 `json:"rss_watermark_ratio,omitempty"`
	// CPUBudget and MemoryBudgetMB are the post-overcommit budgets actually
	// used by Admit, exposed so operators can see the effective ceiling.
	CPUBudget      float64 `json:"cpu_budget"`
	MemoryBudgetMB int     `json:"memory_budget_mb"`
	DiskBudgetGB   int     `json:"disk_budget_gb,omitempty"`
	// GPUCount and GPUVendor are static node attributes set by the operator
	// (no auto-detection in Phase 1). Placement uses them to skip a peer
	// that cannot satisfy a GPU sandbox at all — running the admitter
	// remotely after a doomed forward would just 503.
	GPUCount  int    `json:"gpu_count,omitempty"`
	GPUVendor string `json:"gpu_vendor,omitempty"`
	// SupportedRuntimes lists the OCI runtimes this host can run
	// ("docker", "gvisor", ...). Used by placement to skip a peer that
	// doesn't have, say, runsc installed. Empty = legacy node, treated as
	// supporting any runtime so rolling upgrades don't strand pre-D peers.
	SupportedRuntimes []string `json:"supported_runtimes,omitempty"`
	// DefaultRuntime is the runtime this node gives a create that names
	// none (SB_CONTAINER_RUNTIME, as the operator or chart set it). The
	// node fills it in itself, so placement sends such a create only to a
	// node whose default it offers and that is never weaker than the
	// placing node's default (models.DefaultRuntimeMeetsFloor). A peer
	// that omits it (an older build) is judged by what it offers
	// (cluster.WorkerDefaultRuntime): its one runtime that can be a
	// default, or, when it offers both docker and gvisor, the docker guess
	// placement made before this field, under any floor.
	DefaultRuntime string `json:"default_runtime,omitempty"`
	// EgressGatewayReady is true while this node's egress gateway is
	// connected and synced, so hostname-filtered creates can be attached.
	// Unlike SupportedRuntimes there is no unknown-allow rule: a peer that
	// omits it (an older build, or the gateway down) gets no gateway-mode
	// creates, because landing one there means a 501 or a 503 instead of a
	// filtered sandbox (plans/egress-domain-filtering.md CEO D20).
	EgressGatewayReady bool `json:"egress_gateway_ready,omitempty"`
	// ConfidentialGuests is true on a node whose Firecracker sandboxes run
	// as confidential Nitro guests (SB_FIRECRACKER_BACKEND=nitro,
	// SB_FIRECRACKER_NITRO_MODE=confidential). A server that places a
	// Firecracker sandbox there records it as confidential on the placement
	// (internal/cluster fsm_confidential.go). A peer that leaves it out
	// only gets no record: its confidential guests then get no release.
	ConfidentialGuests bool `json:"confidential_guests,omitempty"`
	// ConfidentialProfile is the profile this node's confidential guests
	// run (SB_FIRECRACKER_NITRO_PROFILE: sealed or open), set only with
	// ConfidentialGuests. It also says the build takes a create's
	// confidential field: placement sends such a create only to a node
	// that sets it, with no unknown-allow rule (an older build would drop
	// the field and make the sandbox without it).
	ConfidentialProfile string `json:"confidential_profile,omitempty"`
	// SealedEnv is true on a confidential node that opens a create's
	// sealed env: its guests take their disk key from the customer's KMS
	// key and it has the customer's env key (SB_CONFIDENTIAL_KMS_KEY_ARN,
	// SB_CONFIDENTIAL_ENV_KEY_ARN), on a build whose guest opens env boxes.
	// Placement sends a create with a sealed env only to a node that sets
	// it; an older build omits it and gets none.
	SealedEnv bool `json:"sealed_env,omitempty"`
	// ConfidentialKMS is the fingerprint of the KMS key and identity issuer
	// this node's confidential guests wrap their disk keys for
	// (ConfidentialKMSFingerprint), set only with ConfidentialGuests and a
	// KMS key. A KMS sandbox's disk moves only between nodes of one
	// fingerprint: a target's start refuses a disk key wrapped for another
	// key or issuer (internal/cluster snapshotTargetFits). A hash, so
	// capacity data carries neither the key ARN nor its account. A peer
	// that leaves it out (an older build, or no KMS key) takes no such move.
	ConfidentialKMS string `json:"confidential_kms,omitempty"`
	// ConfidentialEnvKey is the fingerprint of the env key this node's
	// guests open sealed env with (ConfidentialEnvKeyFingerprint), set
	// only with SealedEnv. A sealed-env sandbox is created on, or moved
	// to, only a node of its box's fingerprint (Request.SealedEnvKey). A
	// hash, as for ConfidentialKMS. A peer that leaves it out (an older
	// build) takes no sealed-env create or move that names a key.
	ConfidentialEnvKey string `json:"confidential_env_key,omitempty"`
	// FirecrackerSnapshotFormat is the snapshot format this node's
	// Firecracker writes, as the probe at daemon start latched it
	// (internal/runtime/firecracker snapshot_format.go): "v9.0.0", say. A
	// KVM node only; a Nitro node keeps no memory snapshot. A memory
	// snapshot moves only to a node whose format loads the source's
	// (internal/cluster snapshotTargetFits). The admitter does not fill it:
	// the service overlays it on /v1/capacity and on its own lease. It can
	// be stale when the binary changed since the probe, so the target's
	// import checks the binary again. A peer that leaves it out (an older
	// build, a Nitro node, or a probe that failed) takes no move from a
	// node that reports one.
	FirecrackerSnapshotFormat string `json:"firecracker_snapshot_format,omitempty"`
	// OwnershipLeaseFile is true when this node writes its ownership lease
	// for the runtime supervisor (SB_OWNERSHIP_LEASE_FILE), so its
	// recreate-policy sandboxes freeze at the lease limit even with
	// sandboxd down. Only such a node may be failed over early on the
	// operator's "machine is gone" (C19); an older build omits it and
	// waits the full grace.
	OwnershipLeaseFile bool `json:"ownership_lease_file,omitempty"`
	// OwnershipLeaseMS is how long this node trusts its ownership lease (half
	// its SB_DEAD_OWNER_GRACE), in milliseconds. A remote cell's leader waits
	// at least the longest one plus a margin before it moves a node's
	// sandboxes, so a cell grace set too short cannot run a sandbox twice.
	// An older build omits it.
	OwnershipLeaseMS int64 `json:"ownership_lease_ms,omitempty"`
	// MediatedEgress is true on builds whose WASM and isolate mediators
	// enforce egress policies (block-all, lists, profiles, learn mode). An
	// older build stored a WASM create's lists and ignored them, so, as for
	// the gateway, a peer that omits it gets no policy-bearing mediated
	// create: during a rolling upgrade those wait for an upgraded peer
	// rather than run unfiltered (review finding 10).
	MediatedEgress bool `json:"mediated_egress,omitempty"`
	// ContainerEngine is an observability tag (docker|containerd) so benches
	// and canary nodes compare engines like-for-like. Deliberately NOT a
	// placement attribute — see plans/containerd-engine.md §2 D18.
	ContainerEngine string `json:"container_engine,omitempty"`
	// PrivilegeMode is how much this node's sandboxd may do on its machine:
	// "single" (root), "split" (no rights; a root helper does the root
	// work) or "pod" (pod mode: no rights, each sandbox a Kubernetes pod).
	// For the operator only (`aerolvm get nodes`, plan §11), like
	// ContainerEngine, and NOT a placement attribute: workers of both modes
	// serve side by side while a pool switches. A peer on an older build
	// omits it, which the CLI shows as "-". At most 26 bytes a heartbeat.
	PrivilegeMode string `json:"privilege_mode,omitempty"`
	// Admitting names creates the Reserved* totals above already hold that
	// this node admitted within AdmittingWindow, newest first, at most
	// MaxAdmittingReported (admitting.go). A server that placed one still
	// counts it as an in-flight reservation, or as load promoted since this
	// heartbeat was requested; with the list it counts it once, not twice
	// (internal/cluster capacity_admitting.go). Every entry is in the totals:
	// a shorter list only leaves some counted twice, as before the field. A
	// peer that predates it sends none, and is read exactly as before.
	// Sandbox IDs of every tenant on the node: /v1/capacity keeps it for
	// fleet admins only (a server's node principal is one), and the
	// cluster's member and node answers leave it out.
	Admitting []AdmittingReservation `json:"admitting,omitempty"`
	// SlotPools reports this host's bounded per-sandbox slot pools (slots.go)
	// and how many slots each has free. Placement skips a peer whose pool for
	// the request's runtime has no free slot once its in-flight reservations
	// are counted. The admitter does not fill it: the service overlays it on
	// /v1/capacity and on its own lease, from a short cache. Omitted by a peer
	// that predates the field, which placement reads as "no slot limit".
	SlotPools []SlotPool `json:"slot_pools,omitempty"`
	// NitroMemoryFreeMB is the free part of a Nitro node's VM memory pool
	// (nitro_enclaves.mempool): the pool, less what running VMs and the
	// grown PCIe slots hold. Parked VMs count as free, as in the nitro_vcpus
	// slot pool, since a real create ends them for room. Nil off a Nitro
	// node, when the device reports no pool, and from a peer that predates
	// the field. The admitter does not fill it; the service overlays it on
	// /v1/capacity, which is how peers learn it. For fleet admins (GET
	// /v1/runtimes free room), NOT a placement attribute: the driver still
	// refuses a VM the pool cannot hold.
	NitroMemoryFreeMB *int `json:"nitro_memory_free_mb,omitempty"`
	// LocalTemplateInventoryKnown distinguishes an authoritative empty
	// Firecracker template inventory from a legacy/unknown peer. When
	// false, placement treats LocalTemplateIDs as "unknown, allow" for
	// rolling upgrades and just-joined nodes. When true, an empty
	// LocalTemplateIDs slice means this host definitely has no local
	// templates cached.
	LocalTemplateInventoryKnown bool `json:"local_template_inventory_known,omitempty"`
	// LocalTemplateIDs lists the Firecracker templates whose artifact
	// files (rootfs.ext4 + snapshot.{memory,state}) are present on this
	// host. Placement gates a Firecracker create against it so a clone
	// against a template the target has never seen lands on a node that
	// already has it — preserving the <100ms boot promise. Consult
	// LocalTemplateInventoryKnown before treating an empty list as
	// authoritative: pre-upgrade peers omit both fields and degrade to
	// pre-feature behaviour, while known=true plus an empty list means
	// "definitely no local templates here."
	LocalTemplateIDs []string `json:"local_template_ids,omitempty"`
	// LocalTemplateCatalogInventoryKnown distinguishes an authoritative empty
	// administrative catalogue from a peer that has not published one yet.
	// Unlike LocalTemplateIDs, the catalogue includes pending and failed rows:
	// item GET/DELETE/rebuild must still route to their owning worker.
	LocalTemplateCatalogInventoryKnown bool `json:"local_template_catalog_inventory_known,omitempty"`
	// LocalTemplateCatalogIDs lists every locally-owned template row regardless
	// of lifecycle status. It is used only for O(1) control-plane routing and
	// must never be used to decide whether a node can boot a template.
	LocalTemplateCatalogIDs []string `json:"local_template_catalog_ids,omitempty"`
	// LocalWasmModuleInventoryKnown mirrors LocalTemplateInventoryKnown for
	// runtime=wasm module_ref placement (plans/wasm-runtime.md Phase 7).
	LocalWasmModuleInventoryKnown bool `json:"local_wasm_module_inventory_known,omitempty"`
	// LocalWasmModuleIDs lists module_ref values cached on this host.
	LocalWasmModuleIDs []string `json:"local_wasm_module_ids,omitempty"`
	// WarmPools is this host's warm-pool status for each API warm-pool
	// entry (plans/agent-sandbox-feature-parity.md W1). It rides the
	// capacity heartbeat so any server can answer GET /v1/warm-pools per
	// server without a fan-out. Only entries are listed, never miss-driven
	// targets, and models.MaxWarmPools bounds them, so it stays small.
	// Omitted by a host with no warm pool and by a peer that predates it.
	WarmPools []WarmPoolStatus `json:"warm_pools,omitempty"`
	// Labels are this node's operator-declared labels (SB_NODE_LABELS, plus
	// SB_NODE_ZONE under "zone"). They ride this authenticated heartbeat, not
	// gossip meta: memberlist meta is capped at 512 bytes and overflowing it
	// once stripped Raft addresses (plans/placement-rules.md P1.2). A peer
	// that predates the field reports none, so it never satisfies a placement
	// rule: a rule fails closed rather than landing on an unlabelled node.
	Labels map[string]string `json:"labels,omitempty"`
}

// WarmPoolStatus is one warm-pool entry's state on one host: slots parked
// and ready for a create, and how many the host is aiming for.
type WarmPoolStatus struct {
	Image  string `json:"image"`
	Ready  int    `json:"ready"`
	Target int    `json:"target"`
	// Outdated counts ready slots holding an older image than the tag
	// names now (W3); omitted when none.
	Outdated int `json:"outdated,omitempty"`
}

// MemProbe reports live free memory in MB. The default implementation reads
// /proc/meminfo MemAvailable. Tests can substitute a fake.
type MemProbe interface {
	FreeMB() (int, error)
}

// RSSSource is the Phase 5 bridge for the per-VMM RSS sampler that
// lives in internal/runtime/firecracker. The structural shape keeps
// pkg/capacity from importing the runtime package (and forming a
// cycle through main.go); the sampler satisfies the interface without
// declaring it.
//
// TotalRSSMB returns the most recent aggregate in MB; Ready reports
// whether the sampler has produced at least one observation. Admission
// only consults TotalRSSMB when Ready returns true — pre-tick, the
// "0 MB resident" reading is indistinguishable from "host is empty"
// and falsely admits under any non-zero RSSWatermarkRatio.
type RSSSource interface {
	TotalRSSMB() int
	Ready() bool
}

// HostInfo describes the static host capacity.
type HostInfo struct {
	CPUCores int
	// CPUs is the exact CPU a cgroup limit leaves when it is not whole
	// (2.7 for an EKS m7i.xlarge worker's runtime container); 0 means
	// CPUCores. The CPU budget counts it: flooring 2.7 to 2 cost a quarter
	// of that worker's room, 18 default sandboxes instead of 24 (live,
	// 2026-12-16). CPUCores stays whole, since heartbeats, the operator
	// and the CLI carry it as an int and an older peer cannot read 2.7.
	// Whatever sets CPUCores after ClampedTo (SB_HOST_CPU_CORES, a pod
	// quota) clears it.
	CPUs          float64
	MemoryTotalMB int
	// DiskTotalGB is the disk budget for sandbox storage. It is auto-detected
	// from the host filesystem by default and can be overridden by
	// SB_HOST_DISK_GB when the sandbox pool is smaller than the filesystem.
	DiskTotalGB int
	// DiskFreeGB is the currently available space on the detected sandbox
	// storage filesystem. It is an observability signal; reservation
	// admission uses DiskTotalGB × DiskReservationRatio.
	DiskFreeGB int
	// GPUCount and GPUVendor describe the GPU inventory the operator has
	// wired up to Docker. Operator-declared (SB_HOST_GPU_COUNT /
	// SB_HOST_GPU_VENDOR); 0 means no GPUs available.
	GPUCount  int
	GPUVendor string
	// SupportedRuntimes lists the OCI runtimes installed on this host.
	// Empty defaults to []{"docker"} at Admitter construction so a node
	// that doesn't set the field still admits the common case.
	SupportedRuntimes []string
	// DefaultRuntime is the runtime a create that names none gets here
	// (SB_CONTAINER_RUNTIME). Static; reported in Snapshot.
	DefaultRuntime string
	// Labels are the node's placement labels (SB_NODE_LABELS + SB_NODE_ZONE),
	// validated at boot. Static like GPUCount: the admitter only reports them.
	Labels map[string]string
	// ConfidentialGuests is true on a node whose Firecracker sandboxes run
	// as confidential Nitro guests. Static; reported in Snapshot.
	ConfidentialGuests bool
	// ConfidentialProfile is the profile those guests run; empty when
	// ConfidentialGuests is false. Static; reported in Snapshot.
	ConfidentialProfile string
	// SealedEnv: those guests open a create's sealed env; reported only
	// with ConfidentialGuests. Static; reported in Snapshot.
	SealedEnv bool
	// ConfidentialKMS is those guests' KMS fingerprint
	// (ConfidentialKMSFingerprint); empty without a KMS key. Static;
	// reported in Snapshot only with ConfidentialGuests.
	ConfidentialKMS string
	// ConfidentialEnvKey is the fingerprint of the env key those guests
	// open sealed env with (ConfidentialEnvKeyFingerprint); empty when
	// SealedEnv is false. Static; reported in Snapshot only with
	// ConfidentialGuests and SealedEnv.
	ConfidentialEnvKey string
	// PrivilegeMode is this node's privilege mode (single, split or pod).
	// Static; reported in Snapshot for the operator, never used to admit.
	PrivilegeMode string
}

// ConfidentialKMSFingerprint is the fingerprint of the KMS settings a
// node's confidential guests wrap their disk keys for: the key ARN and the
// identity issuer, the two values a start compares with the ones the disk
// key was wrapped for. Hex SHA-256 over a domain tag and each value after
// its length, so no two pairs of values share one. "" without a key ARN.
func ConfidentialKMSFingerprint(keyARN, issuer string) string {
	if keyARN == "" {
		return ""
	}
	h := sha256.New()
	h.Write([]byte("aerolvm-kms-v1"))
	for _, v := range []string{keyARN, issuer} {
		h.Write([]byte("|" + strconv.Itoa(len(v)) + ":" + v))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ConfidentialEnvKeyFingerprint is the fingerprint of the env key a sealed
// env is sealed to, or a node opens sealed env with: the key's ARN, as the
// box's header names it (pkg/envbox). Hex SHA-256 over a domain tag and
// the ARN after its length, as for ConfidentialKMSFingerprint, under
// another tag, so the two never share a value. "" without an ARN.
func ConfidentialEnvKeyFingerprint(keyARN string) string {
	if keyARN == "" {
		return ""
	}
	h := sha256.New()
	h.Write([]byte("aerolvm-env-key-v1"))
	h.Write([]byte("|" + strconv.Itoa(len(keyARN)) + ":" + keyARN))
	return hex.EncodeToString(h.Sum(nil))
}

// Admitter is the thread-safe admission controller. Construct with New and
// keep a single instance per daemon.
type Admitter struct {
	host   HostInfo
	limits Limits
	probe  MemProbe
	rss    RSSSource // Phase 5; nil disables the RSS-watermark axis

	// disk reads the sandbox volume for DiskFloorRatio and the snapshot;
	// nil until SetDiskProbe. Guarded by mu.
	disk DiskProbe

	mu           sync.Mutex
	reservations map[string]Request
	totalCPU     float64
	totalMemMB   int
	totalDiskGB  int
	totalGPUs    int
	// The reclaimable share of the totals above: park:* reservations whose
	// slot is ready in its pool. A warm slot reserves a full sandbox shape so
	// the pool cannot overfill the host, but a ready one is speculative and a
	// real create that does not fit may reclaim it. A slot still spawning, or
	// acquired by a create that is adopting it, is not in its pool's ready
	// queue, so it is neither counted here nor reported to placement as free.
	reclaimable  map[string]struct{}
	parkedCPU    float64
	parkedMemMB  int
	parkedDiskGB int
	parkedSlots  int
	reclaimers   []ParkReclaimer
	// The admitter-counted network-slot pool (SetSlotLimit): slotUsed is
	// how many reservations it serves, slotParked how many of those are
	// reclaimable parks.
	slotLimit  SlotLimit
	slotUsed   int
	slotParked int

	// admittedAt is when a create last admitted each held reservation, for
	// Snapshot.Admitting (admitting.go). Guarded by mu. now is the clock,
	// nil for time.Now; tests set it.
	admittedAt map[string]time.Time
	now        func() time.Time

	// ownsNoSandboxes marks a cluster server or gateway (SetOwnsSandboxes):
	// it keeps an admitter, whose snapshot gossip and /v1/capacity read,
	// but it turns every create away.
	ownsNoSandboxes atomic.Bool
}

// SetOwnsSandboxes says whether this node ever runs a sandbox itself: false
// on a cluster node without the worker role, which refuses every create
// (createSandbox's no-placement-target gate). Such a node then publishes
// aerolvm_host_pressure_can_admit 0, whatever its own resources would
// allow: the gauge answers "can this node take a new sandbox now", and
// SandboxdNoAdmitWorkers sums it over every node Prometheus reads. Before
// this, each server and gateway published 1, so on a cluster with
// dedicated servers or gateways the sum never reached 0 and the alert
// could not fire (issue #1343). Snapshot.CanAdmit is unchanged: placement
// already skips these roles.
func (a *Admitter) SetOwnsSandboxes(owns bool) {
	a.ownsNoSandboxes.Store(!owns)
}

// SupportedRuntimes returns a copy of the runtimes this host advertises.
// GET /v1/runtimes on a single node reads it; Snapshot would also work but
// walks every reservation under the admission lock that creates wait on.
// host is fixed at New, so this needs no lock.
func (a *Admitter) SupportedRuntimes() []string {
	if a == nil {
		return nil
	}
	return append([]string(nil), a.host.SupportedRuntimes...)
}

// confidentialProfile is the profile the snapshot reports: the host's,
// only on a host that runs confidential guests, so a profile left over in
// the config of a node that does not cannot draw confidential creates.
func (a *Admitter) confidentialProfile() string {
	if !a.host.ConfidentialGuests {
		return ""
	}
	return a.host.ConfidentialProfile
}

// confidentialKMS is the KMS fingerprint the snapshot reports: only on a
// host that runs confidential guests, as for the profile.
func (a *Admitter) confidentialKMS() string {
	if !a.host.ConfidentialGuests {
		return ""
	}
	return a.host.ConfidentialKMS
}

// confidentialEnvKey is the env-key fingerprint the snapshot reports:
// only on a host whose confidential guests open sealed env, as for
// SealedEnv.
func (a *Admitter) confidentialEnvKey() string {
	if !a.host.ConfidentialGuests || !a.host.SealedEnv {
		return ""
	}
	return a.host.ConfidentialEnvKey
}

// ParkReclaimer gives up to slots warm-pool slots back to the admitter and
// returns how many it released. It must release each slot's park:<slot-id>
// reservation before returning (container teardown may finish later), and it
// is called without the admitter lock held, so it may call Release.
type ParkReclaimer func(slots int) int

// AddParkReclaimer registers a warm pool that admission may reclaim parked
// slots from. A host can run more than one pool against this admitter (the
// docker pool is not gated on the engine), so each is asked in turn.
func (a *Admitter) AddParkReclaimer(fn ParkReclaimer) {
	if fn == nil {
		return
	}
	a.mu.Lock()
	a.reclaimers = append(a.reclaimers, fn)
	a.mu.Unlock()
}

// SetParkReclaimable marks a park:<slot-id> reservation as reclaimable (its
// slot sits ready in a pool) or not (spawning, or acquired for adoption).
// Pools call it through ParkGate.MarkParkReady; unknown or non-park IDs are
// ignored, so a notice that races a Release is harmless.
func (a *Admitter) SetParkReclaimable(id string, ready bool) {
	if !isParkReservation(id) {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	req, exists := a.reservations[id]
	_, was := a.reclaimable[id]
	switch {
	case ready && !was && exists:
		if a.reclaimable == nil {
			a.reclaimable = make(map[string]struct{})
		}
		a.reclaimable[id] = struct{}{}
		a.addParkedLocked(req)
	case !ready && was:
		delete(a.reclaimable, id)
		a.subtractParkedLocked(req)
	}
}

// isParkReservation reports whether id is a warm-pool slot reservation.
func isParkReservation(id string) bool {
	return strings.HasPrefix(id, parkReservationPrefix)
}

// addLocked and subtractLocked keep the totals and their reclaimable share in
// step; a reservation re-admitted under the same ID keeps its ready state.
func (a *Admitter) addLocked(id string, req Request) {
	a.totalCPU += req.CPU
	a.totalMemMB += req.MemoryMB
	a.totalDiskGB += req.DiskGB
	a.totalGPUs += req.GPUs
	if a.slotLimit.serves(req.Runtime) {
		a.slotUsed++
	}
	if _, ok := a.reclaimable[id]; ok {
		a.addParkedLocked(req)
	}
}

func (a *Admitter) subtractLocked(id string, req Request) {
	a.totalCPU -= req.CPU
	a.totalMemMB -= req.MemoryMB
	a.totalDiskGB -= req.DiskGB
	a.totalGPUs -= req.GPUs
	if a.slotLimit.serves(req.Runtime) {
		a.slotUsed--
	}
	if _, ok := a.reclaimable[id]; ok {
		a.subtractParkedLocked(req)
	}
}

func (a *Admitter) addParkedLocked(req Request) {
	a.parkedCPU += req.CPU
	a.parkedMemMB += req.MemoryMB
	a.parkedDiskGB += req.DiskGB
	a.parkedSlots++
	if a.slotLimit.serves(req.Runtime) {
		a.slotParked++
	}
}

func (a *Admitter) subtractParkedLocked(req Request) {
	a.parkedCPU -= req.CPU
	a.parkedMemMB -= req.MemoryMB
	a.parkedDiskGB -= req.DiskGB
	a.parkedSlots--
	if a.slotLimit.serves(req.Runtime) {
		a.slotParked--
	}
}

// New builds an admitter. host should reflect the machine's total capacity;
// callers that don't care about per-host detection can use DetectHost.
//
// New constructs without an RSSSource (the Phase 5 memory-overcommit
// axis is disabled). Callers that want it should use NewWithRSSSource —
// kept as a separate constructor rather than adding a fifth positional
// arg here so existing call sites in tests and cluster bootstrapping
// stay untouched.
func New(host HostInfo, limits Limits, probe MemProbe) *Admitter {
	return NewWithRSSSource(host, limits, probe, nil)
}

// NewWithRSSSource builds an admitter wired to a Phase 5 RSS source.
// nil rss is equivalent to New — the watermark check is skipped.
func NewWithRSSSource(host HostInfo, limits Limits, probe MemProbe, rss RSSSource) *Admitter {
	// Default SupportedRuntimes to {"docker"} — every host that doesn't
	// override is by definition a docker host (this binary requires it).
	// Without this default, placement would treat unset SupportedRuntimes
	// as "supports nothing" the moment a request specified Runtime, which
	// is the opposite of the rolling-upgrade compatibility we want.
	if len(host.SupportedRuntimes) == 0 {
		host.SupportedRuntimes = []string{"docker"}
	}
	return &Admitter{
		host:         host,
		limits:       limits,
		probe:        probe,
		rss:          rss,
		reservations: make(map[string]Request),
	}
}

// cloneLabels gives each snapshot its own map: snapshots cross goroutines and
// are stored in the lease cache, and a shared map would let a reader's
// mutation reach the admitter.
func cloneLabels(labels map[string]string) map[string]string {
	if len(labels) == 0 {
		return nil
	}
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		out[k] = v
	}
	return out
}

// DetectHost returns CPU core count from runtime and memory total from
// /proc/meminfo via the default probe. Callers may override either field.
func DetectHost() (HostInfo, error) {
	mem, err := totalMemoryMB()
	if err != nil {
		return HostInfo{}, fmt.Errorf("read host memory: %w", err)
	}
	diskTotal, diskFree, diskErr := detectDiskGB(defaultDiskPath())
	return HostInfo{
		CPUCores:      runtime.NumCPU(),
		MemoryTotalMB: mem,
		DiskTotalGB:   diskTotal,
		DiskFreeGB:    diskFree,
	}, diskErr
}

// Admit decides whether a new sandbox with the given resource request can be
// accepted right now. On success it reserves the request under sandboxID and
// returns nil. On failure it returns an error wrapping ErrCapacityExceeded
// with reasons attached; no reservation is made.
//
// Callers that fail downstream (e.g. docker create errors) must call Release
// to free the reservation. Re-admitting an ID overwrites its reservation,
// whatever lifetime held it: Admit is for a caller that knows its lifetime
// is the ID's current one (a start under the lifecycle lock, a create that
// proved the ID free). A resize, which knows only what it read, uses Readmit.
//
// A real create (any ID but park:*) that fails only on the CPU, memory or disk
// budget, by no more than parked warm slots hold, reclaims enough slots and is
// admitted. Reclaim runs without the lock because the pool frees each slot
// through Release, and it is bounded to two rounds: a refill park or another
// admit can take the freed room before the retry, and a create must not loop
// against a pool that keeps re-parking. It fires only when the host is
// otherwise full, so a create that fits pays nothing for it.
func (a *Admitter) Admit(sandboxID string, req Request) error {
	return a.admit(sandboxID, req, admitReplace)
}

// errReservationHeld is admitOnce's refusal, for AdmitOwned, of an ID that
// already holds a reservation.
var errReservationHeld = errors.New("capacity: sandbox id already holds a reservation")

// ErrHeldByAnotherLifetime is Readmit's refusal: the ID's reservation belongs
// to another lifetime of the sandbox ID than the caller's (Request.Owner).
var ErrHeldByAnotherLifetime = errors.New("capacity: sandbox id is held by another lifetime")

// admitMode is what admitOnce does with an ID that already holds a
// reservation.
type admitMode int

const (
	admitReplace  admitMode = iota // Admit: overwrite it
	admitOnlyNew                   // AdmitOwned: keep it, errReservationHeld
	admitSameLife                  // Readmit: overwrite only the caller's own lifetime's
)

// heldBy reports whether a reservation is owner's to change: it names that
// lifetime, or none. A reservation that names none predates lifetimes (a row
// written before incarnations, a warm slot), and anyone may change it, as
// before #1881.
func heldBy(r Request, owner string) bool {
	return r.Owner == "" || r.Owner == owner
}

// AdmitOwned is Admit for a create, which must know whether the reservation
// is its own to release. An ID that already holds a reservation (its live
// sandbox, or another create of the same ID) keeps it untouched — no
// overwrite, no budget check, since that capacity is already counted — and
// owned is false: the caller did not make it, and its rollback must not
// Release it. Otherwise it is Admit, and owned is true once admitted.
func (a *Admitter) AdmitOwned(sandboxID string, req Request) (owned bool, err error) {
	err = a.admit(sandboxID, req, admitOnlyNew)
	if errors.Is(err, errReservationHeld) {
		return false, nil
	}
	return err == nil, err
}

// Readmit is Admit for a resize: it re-admits req.Owner's reservation at a
// new size, or admits one for an ID that holds none. A resize holds no
// lifecycle lock, so the sandbox it read may have been destroyed and its ID
// created again since: an ID held by another lifetime keeps its reservation
// untouched, and Readmit answers ErrHeldByAnotherLifetime, under the same
// lock as the overwrite.
func (a *Admitter) Readmit(sandboxID string, req Request) error {
	return a.admit(sandboxID, req, admitSameLife)
}

func (a *Admitter) admit(sandboxID string, req Request, mode admitMode) error {
	slots, err := a.admitOnce(sandboxID, req, mode)
	for round := 0; err != nil && slots > 0 && round < 2; round++ {
		a.mu.Lock()
		reclaimers := append([]ParkReclaimer(nil), a.reclaimers...)
		a.mu.Unlock()
		freed := 0
		for _, reclaim := range reclaimers {
			if freed >= slots {
				break
			}
			freed += reclaim(slots - freed)
		}
		if freed == 0 {
			return err
		}
		slots, err = a.admitOnce(sandboxID, req, mode)
	}
	return err
}

// admitOnce is one locked admission pass. On a budget-only failure it also
// returns how many parked slots would cover the shortfall (0 when parked
// capacity cannot, or the failure is not a budget one). mode says what an ID
// that already holds a reservation gets; it is decided under the same lock as
// the check, so two AdmitOwned calls for one ID cannot both own it, and a
// Readmit cannot overwrite a lifetime that took the ID after its check.
func (a *Admitter) admitOnce(sandboxID string, req Request, mode admitMode) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	// Reservation check — what the future state would be if we accept.
	prior, exists := a.reservations[sandboxID]
	switch {
	case exists && mode == admitOnlyNew:
		return 0, errReservationHeld
	case exists && mode == admitSameLife && !heldBy(prior, req.Owner):
		return 0, ErrHeldByAnotherLifetime
	}
	projectedCPU := a.totalCPU + req.CPU
	projectedMem := a.totalMemMB + req.MemoryMB
	projectedDisk := a.totalDiskGB + req.DiskGB
	projectedGPUs := a.totalGPUs + req.GPUs
	if exists {
		projectedCPU -= prior.CPU
		projectedMem -= prior.MemoryMB
		projectedDisk -= prior.DiskGB
		projectedGPUs -= prior.GPUs
	}

	var reasons []string
	// over is how far each budget would be exceeded; another reason kind
	// (GPU, runtime, live memory) is something no reclaim can fix.
	var over Request

	if a.limits.CPUReservationRatio > 0 && a.host.CPUCores > 0 {
		cpuBudget := a.cpuBudget()
		if projectedCPU > cpuBudget {
			over.CPU = projectedCPU - cpuBudget
			reasons = append(reasons, fmt.Sprintf(
				"cpu reservation exceeded (%.2f+%.2f > %.2f budget)",
				a.totalCPU, req.CPU, cpuBudget,
			))
		}
	}

	if a.limits.MemoryReservationRatio > 0 && a.host.MemoryTotalMB > 0 {
		memBudget := a.memBudgetMB()
		if projectedMem > memBudget {
			over.MemoryMB = projectedMem - memBudget
			reasons = append(reasons, fmt.Sprintf(
				"memory reservation exceeded (%d+%d MB > %d MB budget)",
				a.totalMemMB, req.MemoryMB, memBudget,
			))
		}
	}

	if a.limits.DiskReservationRatio > 0 && a.host.DiskTotalGB > 0 {
		diskBudget := a.diskBudgetGB()
		if projectedDisk > diskBudget {
			over.DiskGB = projectedDisk - diskBudget
			reasons = append(reasons, fmt.Sprintf(
				"disk reservation exceeded (%d+%d GB > %d GB budget)",
				a.totalDiskGB, req.DiskGB, diskBudget,
			))
		}
	}

	// The admitter-counted network-slot pool (SetSlotLimit). It sits with
	// the budgets because a ready warm slot frees one the same way: a park
	// holds a bridge port exactly like a sandbox.
	slotsOver := 0
	if a.slotLimit.serves(req.Runtime) {
		held := a.slotUsed
		if exists && a.slotLimit.serves(prior.Runtime) {
			held--
		}
		if held+1 > a.slotLimit.Total {
			slotsOver = held + 1 - a.slotLimit.Total
			reasons = append(reasons, fmt.Sprintf(
				"network slot reservation exceeded (%d+1 > %d slots)",
				held, a.slotLimit.Total,
			))
		}
	}
	budgetReasons := len(reasons)

	// GPU and runtime are not "budgets" the operator scales — they are
	// physical attributes of the host. We reject up front so a sandbox
	// that asked for GPUs never even tries to start on a GPU-less node;
	// silently letting docker fail later would leak partial state.
	if req.GPUs > 0 {
		if a.host.GPUCount <= 0 {
			reasons = append(reasons, "host has no GPUs")
		} else if projectedGPUs > a.host.GPUCount {
			reasons = append(reasons, fmt.Sprintf(
				"gpu reservation exceeded (%d+%d > %d available)",
				a.totalGPUs, req.GPUs, a.host.GPUCount,
			))
		}
		if req.GPUVendor != "" && a.host.GPUVendor != "" && req.GPUVendor != a.host.GPUVendor {
			reasons = append(reasons, fmt.Sprintf(
				"gpu vendor mismatch (requested %q, host has %q)",
				req.GPUVendor, a.host.GPUVendor,
			))
		}
	}

	if req.Runtime != "" && !a.runtimeSupported(req.Runtime) {
		reasons = append(reasons, fmt.Sprintf(
			"runtime %q not supported on this host (have %v)",
			req.Runtime, a.host.SupportedRuntimes,
		))
	}

	if floor := a.memoryFloorMB(); floor > 0 && a.probe != nil {
		free, err := a.probe.FreeMB()
		// Probe failure is treated as "unknown, allow" — we'd rather admit
		// occasionally over a transient probe error than wedge the daemon.
		if err == nil && free-req.MemoryMB < floor {
			reasons = append(reasons, fmt.Sprintf(
				"live memory floor breached (%d-%d MB free < %d MB floor)",
				free, req.MemoryMB, floor,
			))
		}
	}
	// Only a new reservation (a create, a warm slot, a stopped sandbox
	// starting) meets the disk floor. Re-admitting an ID that holds one is a
	// resize or an idempotent retry of a sandbox already on the disk;
	// refusing it would not stop one byte being written. A create that takes
	// over a slot an older lifetime of its ID left is new to the disk.
	if !exists || !heldBy(prior, req.Owner) {
		if reason := a.diskFloorReason(a.disk); reason != "" {
			reasons = append(reasons, reason)
		}
	}

	// Phase 5: effective-memory watermark. Gated on a non-nil sampler
	// AND Ready() — a cold-start sampler returns 0, which under a
	// non-zero ratio would otherwise look like "host is empty" and
	// falsely admit. Pre-tick we fall through to nominal accounting.
	if watermark := a.rssWatermarkMB(); watermark > 0 && a.rss != nil && a.rss.Ready() {
		actual := a.rss.TotalRSSMB()
		effective := a.host.MemoryTotalMB - actual
		if effective-req.MemoryMB < watermark {
			reasons = append(reasons, fmt.Sprintf(
				"effective memory below rss watermark (effective=%d MB - req=%d MB < floor=%d MB)",
				effective, req.MemoryMB, watermark,
			))
		}
	}

	if len(reasons) > 0 {
		err := fmt.Errorf("%w: %v", ErrCapacityExceeded, reasons)
		if slotsOver > 0 {
			// Name the pool, like the store-backed pools' refusals do, so
			// the 503 says which limit ran out.
			err = fmt.Errorf("%w: %v", NewSlotPoolExhausted(a.slotLimit.Pool), reasons)
		}
		if len(reasons) != budgetReasons || isParkReservation(sandboxID) {
			return 0, err
		}
		return a.parkedSlotsCoveringLocked(over, slotsOver), err
	}

	if exists {
		a.subtractLocked(sandboxID, prior)
	}
	a.reservations[sandboxID] = req
	a.addLocked(sandboxID, req)
	// A resize re-admits a sandbox that runs already; only a new admission
	// is a create a server may still hold a reservation for.
	if mode != admitSameLife {
		a.noteAdmittedLocked(sandboxID)
	}
	return 0, nil
}

// parkedSlotsCoveringLocked counts how many parked reservations free at least
// over on every axis, and at least slotsOver network slots, or 0 when even all
// of them would not. Only reached when a create is already refused, so the
// scan is off the success path.
func (a *Admitter) parkedSlotsCoveringLocked(over Request, slotsOver int) int {
	if a.parkedSlots == 0 || a.parkedCPU < over.CPU || a.parkedMemMB < over.MemoryMB || a.parkedDiskGB < over.DiskGB || a.slotParked < slotsOver {
		return 0
	}
	var freed Request
	freedSlots, slots := 0, 0
	for id := range a.reclaimable {
		r := a.reservations[id]
		freed.CPU += r.CPU
		freed.MemoryMB += r.MemoryMB
		freed.DiskGB += r.DiskGB
		if a.slotLimit.serves(r.Runtime) {
			freedSlots++
		}
		slots++
		if freed.CPU >= over.CPU && freed.MemoryMB >= over.MemoryMB && freed.DiskGB >= over.DiskGB && freedSlots >= slotsOver {
			return slots
		}
	}
	return 0
}

// Release frees the reservation for sandboxID, whoever holds it. Safe to call
// for unknown IDs. For the warm pool's park:* slots and tests; a sandbox's
// own paths release with ReleaseFor.
func (a *Admitter) Release(sandboxID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if prior, ok := a.reservations[sandboxID]; ok {
		a.releaseLocked(sandboxID, prior)
	}
}

// ReleaseFor frees sandboxID's reservation only if owner's lifetime holds it
// (or it names none). A path that acts for an older lifetime of the ID — a
// destroy whose row delete a new create of the ID followed — leaves the newer
// lifetime's reservation alone.
func (a *Admitter) ReleaseFor(sandboxID, owner string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if prior, ok := a.reservations[sandboxID]; ok && heldBy(prior, owner) {
		a.releaseLocked(sandboxID, prior)
	}
}

func (a *Admitter) releaseLocked(sandboxID string, prior Request) {
	delete(a.reservations, sandboxID)
	a.subtractLocked(sandboxID, prior)
	delete(a.reclaimable, sandboxID)
	delete(a.admittedAt, sandboxID)
}

// Reserve records a reservation without running admission checks: the
// sandbox already runs. Use this on startup to replay existing sandboxes
// from persistent state. Subsequent Admit calls see the replayed reservations
// as already-counted. An ID another lifetime holds (req.Owner differs) keeps
// its reservation: the caller read an older lifetime's row.
func (a *Admitter) Reserve(sandboxID string, req Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if prior, ok := a.reservations[sandboxID]; ok {
		if !heldBy(prior, req.Owner) {
			return
		}
		a.subtractLocked(sandboxID, prior)
	}
	a.reservations[sandboxID] = req
	a.addLocked(sandboxID, req)
}

// Rebind hands sandboxID's reservation from owner from to owner to, if from
// holds it. A create admits before it knows the lifetime its row will carry,
// under a name no row carries, and renames it just before the row is written,
// so every later path finds the reservation under the row's lifetime.
func (a *Admitter) Rebind(sandboxID, from, to string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if prior, ok := a.reservations[sandboxID]; ok && prior.Owner == from {
		prior.Owner = to
		a.reservations[sandboxID] = prior
	}
}

// Snapshot returns a point-in-time view. Includes a CanAdmit answer for a
// hypothetical zero-resource sandbox so operators can see "is this host
// accepting at all" without having to make a real request.
func (a *Admitter) Snapshot() Snapshot {
	a.mu.Lock()
	count := len(a.reservations)
	// Break the live count down by runtime for the per-isolation dashboard.
	// Cheap: one pass over the same reservations map we already sized above,
	// bounded by the handful of runtimes a host supports.
	byRuntime := make(map[string]int, len(a.host.SupportedRuntimes)+1)
	for _, req := range a.reservations {
		rt := req.Runtime
		if rt == "" {
			rt = "unspecified"
		}
		byRuntime[rt]++
	}
	totalCPU := a.totalCPU
	totalMem := a.totalMemMB
	totalDisk := a.totalDiskGB
	totalGPUs := a.totalGPUs
	parkedCPU, parkedMem, parkedDisk, parkedSlots := a.parkedCPU, a.parkedMemMB, a.parkedDiskGB, a.parkedSlots
	disk := a.disk
	// Under the same lock as the totals: every entry is in them.
	admitting := a.admittingLocked()
	a.mu.Unlock()

	free := 0
	if a.probe != nil {
		if v, err := a.probe.FreeMB(); err == nil {
			free = v
		}
	}
	diskFree := a.host.DiskFreeGB
	var sandboxDiskTotalMB, sandboxDiskFreeMB int
	if disk != nil {
		// The probe names the sandbox volume, which is what HostDiskFreeGB
		// means; one read serves both.
		if total, avail, err := disk.DiskUsage(); err == nil {
			sandboxDiskTotalMB, sandboxDiskFreeMB = bytesToMB(total), bytesToMB(avail)
			diskFree = bytesToGB(avail)
		}
	} else if _, v, err := detectDiskGB(defaultDiskPath()); err == nil {
		diskFree = v
	}

	// Phase 5: only surface RSS fields when a sampler is wired in and
	// has produced at least one observation. Reporting 0 on a host
	// without the axis would mislead placement on peers running the
	// new binary into thinking the old peer has zero RSS in use.
	var actualRSS, effectiveFree int
	if a.rss != nil && a.rss.Ready() {
		actualRSS = a.rss.TotalRSSMB()
		effectiveFree = max(a.host.MemoryTotalMB-actualRSS, 0)
	}

	snap := Snapshot{
		// A property of this build: its WASM and isolate mediators enforce
		// egress policies (review finding 10).
		MediatedEgress:            true,
		HostCPUCores:              a.host.CPUCores,
		HostMemoryTotalMB:         a.host.MemoryTotalMB,
		HostDiskTotalGB:           a.host.DiskTotalGB,
		HostDiskFreeGB:            diskFree,
		ReservedCPU:               totalCPU,
		ReservedMemoryMB:          totalMem,
		ReservedDiskGB:            totalDisk,
		ReservedGPUs:              totalGPUs,
		AvailableCPU:              maxFloat(a.cpuBudget()-totalCPU, 0),
		AvailableMemoryMB:         maxInt(a.memBudgetMB()-totalMem, 0),
		AvailableDiskGB:           maxInt(a.diskBudgetGB()-totalDisk, 0),
		AvailableGPUs:             maxInt(a.host.GPUCount-totalGPUs, 0),
		LiveMemoryFreeMB:          free,
		SandboxesActive:           count,
		ParkedCPU:                 parkedCPU,
		ParkedMemoryMB:            parkedMem,
		ParkedDiskGB:              parkedDisk,
		ParkedSlots:               parkedSlots,
		SandboxesByRuntime:        byRuntime,
		CPUReservationRatio:       a.limits.CPUReservationRatio,
		MemoryReservationRatio:    a.limits.MemoryReservationRatio,
		DiskReservationRatio:      a.limits.DiskReservationRatio,
		MemoryFloorRatio:          a.limits.MemoryFloorRatio,
		CPUOverProvisionFactor:    a.cpuOverProvisionFactor(),
		MemoryOverProvisionFactor: a.memOverProvisionFactor(),
		MemoryFloorMB:             a.memoryFloorMB(),
		SandboxDiskTotalMB:        sandboxDiskTotalMB,
		SandboxDiskFreeMB:         sandboxDiskFreeMB,
		CPUBudget:                 a.cpuBudget(),
		MemoryBudgetMB:            a.memBudgetMB(),
		DiskBudgetGB:              a.diskBudgetGB(),
		GPUCount:                  a.host.GPUCount,
		GPUVendor:                 a.host.GPUVendor,
		SupportedRuntimes:         a.host.SupportedRuntimes,
		DefaultRuntime:            a.host.DefaultRuntime,
		Labels:                    cloneLabels(a.host.Labels),
		ConfidentialGuests:        a.host.ConfidentialGuests,
		ConfidentialProfile:       a.confidentialProfile(),
		SealedEnv:                 a.host.ConfidentialGuests && a.host.SealedEnv,
		ConfidentialKMS:           a.confidentialKMS(),
		ConfidentialEnvKey:        a.confidentialEnvKey(),
		PrivilegeMode:             a.host.PrivilegeMode,
		Admitting:                 admitting,
		ActualRSSMB:               actualRSS,
		EffectiveMemoryFreeMB:     effectiveFree,
		RSSWatermarkMB:            a.rssWatermarkMB(),
		RSSWatermarkRatio:         a.limits.RSSWatermarkRatio,
	}
	// Use the smallest meaningful request (1 CPU, 1 MB) as the probe ask.
	// We don't use 0/0 because that bypasses every check and would always
	// report CanAdmit=true even when the host is full. Parked slots do not
	// count: Admit reclaims them for a real sandbox, so a host full of warm
	// slots is still accepting, and placement must not skip it on this flag.
	if disk != nil {
		// Without a probe the floor is off whatever the ratio says.
		snap.DiskFloorRatio = a.limits.DiskFloorRatio
	}
	snap.CanAdmit, snap.Reasons = a.dryRun(Request{CPU: 1, MemoryMB: 1}, true)
	recordHostPressure(snap, !a.ownsNoSandboxes.Load())
	return snap
}

// CanAdmitRequest is a non-mutating admission probe for a specific shape.
// It counts parked slots as used, which is what the warm-pool refill gate
// needs: a park must never take capacity a parked slot already holds.
func (a *Admitter) CanAdmitRequest(req Request) (bool, []string) {
	return a.dryRun(req, false)
}

// dryRun is Admit's check-only path — it returns whether a request would be
// admitted right now and the reasons if not, without mutating state.
// excludeParked answers for a real sandbox, which may reclaim parked slots.
func (a *Admitter) dryRun(req Request, excludeParked bool) (bool, []string) {
	a.mu.Lock()
	totalCPU := a.totalCPU
	totalMem := a.totalMemMB
	totalDisk := a.totalDiskGB
	totalGPUs := a.totalGPUs
	slotLimit, slotHeld := a.slotLimit, a.slotUsed
	disk := a.disk
	if excludeParked {
		totalCPU -= a.parkedCPU
		totalMem -= a.parkedMemMB
		totalDisk -= a.parkedDiskGB
		slotHeld -= a.slotParked
	}
	a.mu.Unlock()

	var reasons []string
	if a.limits.CPUReservationRatio > 0 && a.host.CPUCores > 0 {
		cpuBudget := a.cpuBudget()
		if totalCPU+req.CPU > cpuBudget {
			reasons = append(reasons, fmt.Sprintf("cpu reservation exceeded (%.2f/%.2f)", totalCPU, cpuBudget))
		}
	}
	if a.limits.MemoryReservationRatio > 0 && a.host.MemoryTotalMB > 0 {
		memBudget := a.memBudgetMB()
		if totalMem+req.MemoryMB > memBudget {
			reasons = append(reasons, fmt.Sprintf("memory reservation exceeded (%d MB/%d MB)", totalMem, memBudget))
		}
	}
	if a.limits.DiskReservationRatio > 0 && a.host.DiskTotalGB > 0 {
		diskBudget := a.diskBudgetGB()
		if totalDisk+req.DiskGB > diskBudget {
			reasons = append(reasons, fmt.Sprintf("disk reservation exceeded (%d GB/%d GB)", totalDisk, diskBudget))
		}
	}
	if slotLimit.serves(req.Runtime) && slotHeld+1 > slotLimit.Total {
		reasons = append(reasons, fmt.Sprintf("network slot reservation exceeded (%d/%d slots)", slotHeld, slotLimit.Total))
	}
	if req.GPUs > 0 {
		if a.host.GPUCount <= 0 {
			reasons = append(reasons, "host has no GPUs")
		} else if totalGPUs+req.GPUs > a.host.GPUCount {
			reasons = append(reasons, fmt.Sprintf("gpu reservation exceeded (%d/%d)", totalGPUs, a.host.GPUCount))
		}
		if req.GPUVendor != "" && a.host.GPUVendor != "" && req.GPUVendor != a.host.GPUVendor {
			reasons = append(reasons, fmt.Sprintf("gpu vendor mismatch (%q vs %q)", req.GPUVendor, a.host.GPUVendor))
		}
	}
	if req.Runtime != "" && !a.runtimeSupported(req.Runtime) {
		reasons = append(reasons, fmt.Sprintf("runtime %q unsupported", req.Runtime))
	}
	if floor := a.memoryFloorMB(); floor > 0 && a.probe != nil {
		if free, err := a.probe.FreeMB(); err == nil && free-req.MemoryMB < floor {
			reasons = append(reasons, fmt.Sprintf("live memory floor breached (%d MB free, %d MB floor)", free, floor))
		}
	}
	if reason := a.diskFloorReason(disk); reason != "" {
		reasons = append(reasons, reason)
	}
	if watermark := a.rssWatermarkMB(); watermark > 0 && a.rss != nil && a.rss.Ready() {
		effective := a.host.MemoryTotalMB - a.rss.TotalRSSMB()
		if effective-req.MemoryMB < watermark {
			reasons = append(reasons, fmt.Sprintf("effective memory below rss watermark (%d MB free, %d MB floor)", effective, watermark))
		}
	}
	return len(reasons) == 0, reasons
}

// memoryFloorMB resolves the configured ratio against current host memory.
// Returns 0 when no floor is configured or host memory is unknown.
func (a *Admitter) memoryFloorMB() int {
	if a.limits.MemoryFloorRatio <= 0 || a.host.MemoryTotalMB <= 0 {
		return 0
	}
	return int(float64(a.host.MemoryTotalMB) * a.limits.MemoryFloorRatio)
}

// rssWatermarkMB is the absolute "keep this much real RAM in reserve"
// floor derived from RSSWatermarkRatio and host memory. Returns 0 when
// disabled or unknown — the gate check on the call sites already treats
// 0 as "skip the check", so callers don't need a separate enable flag.
func (a *Admitter) rssWatermarkMB() int {
	if a.limits.RSSWatermarkRatio <= 0 || a.host.MemoryTotalMB <= 0 {
		return 0
	}
	return int(float64(a.host.MemoryTotalMB) * a.limits.RSSWatermarkRatio)
}

// cpuOverProvisionFactor returns the effective CPU overcommit multiplier.
// 0 or any value <1 is clamped to 1.0 so callers that don't set the field
// (and tests that predate it) keep their original "fits exactly to host"
// semantics.
func (a *Admitter) cpuOverProvisionFactor() float64 {
	if a.limits.CPUOverProvisionFactor < 1 {
		return 1
	}
	return a.limits.CPUOverProvisionFactor
}

func (a *Admitter) memOverProvisionFactor() float64 {
	if a.limits.MemoryOverProvisionFactor < 1 {
		return 1
	}
	return a.limits.MemoryOverProvisionFactor
}

// cpus is the CPU the budget counts: the exact limit, else the cores.
func (h HostInfo) cpus() float64 {
	if h.CPUs > 0 {
		return h.CPUs
	}
	return float64(h.CPUCores)
}

// cpuBudget is the post-overcommit reservation ceiling: CPUs × ratio × factor.
// Floored at 0.01 so a host with extreme ratios still admits the smallest
// fractional ask we model.
func (a *Admitter) cpuBudget() float64 {
	budget := a.host.cpus() * a.limits.CPUReservationRatio * a.cpuOverProvisionFactor()
	if budget < 0.01 {
		budget = 0.01
	}
	return budget
}

func (a *Admitter) memBudgetMB() int {
	return int(float64(a.host.MemoryTotalMB) * a.limits.MemoryReservationRatio * a.memOverProvisionFactor())
}

// diskBudgetGB is the post-ratio reservation ceiling for disk. Unlike
// CPU/memory there is no overcommit factor — disk allocations are real
// blocks Docker reserves via --storage-opt size; lying about headroom
// just trades a clean 503 for a noisy ENOSPC mid-write.
func (a *Admitter) diskBudgetGB() int {
	if a.limits.DiskReservationRatio <= 0 || a.host.DiskTotalGB <= 0 {
		return 0
	}
	return int(float64(a.host.DiskTotalGB) * a.limits.DiskReservationRatio)
}

// runtimeSupported reports whether the host advertises support for the named
// runtime. Empty SupportedRuntimes (legacy snapshot from a peer that pre-dates
// the field) is treated as "supports anything" so rolling upgrades don't
// strand pre-D peers from receiving placements.
func (a *Admitter) runtimeSupported(runtime string) bool {
	if len(a.host.SupportedRuntimes) == 0 {
		return true
	}
	for _, r := range a.host.SupportedRuntimes {
		if r == runtime {
			return true
		}
	}
	return false
}

func defaultDiskPath() string {
	if _, err := os.Stat("/var/lib/docker"); err == nil {
		return "/var/lib/docker"
	}
	return "/"
}

func detectDiskGB(path string) (int, int, error) {
	if path == "" {
		path = "/"
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, fmt.Errorf("read host disk: %w", err)
	}
	blockSize := uint64(st.Bsize)
	total := bytesToGB(uint64(st.Blocks) * blockSize)
	free := bytesToGB(uint64(st.Bavail) * blockSize)
	return total, free, nil
}

func bytesToGB(bytes uint64) int {
	if bytes == 0 {
		return 0
	}
	const gib = uint64(1024 * 1024 * 1024)
	gb := bytes / gib
	if gb == 0 {
		return 1
	}
	return int(gb)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
