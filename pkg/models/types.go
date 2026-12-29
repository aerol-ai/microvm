package models

import (
	"encoding/base32"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

type SandboxStatus string

// Sandbox lifecycle states.
//
// SandboxStatusDestroyed marks a sandbox whose container is gone — either
// because the user called DELETE /sandboxes/{id}, or because the container
// died out-of-band and the event monitor noticed. The status exists as a
// transient marker only: the API-driven destroy path deletes the row in the
// same call, and the reconcile loop deletes any row whose container has
// gone missing on its next pass. Destroyed rows are not retained — keeping
// them around would also keep their host_port reservations in
// exposed_ports, slowly exhausting the L4 TCP allocator pool over the
// daemon's lifetime.
const (
	SandboxStatusCreating  SandboxStatus = "creating"
	SandboxStatusStarted   SandboxStatus = "started"
	SandboxStatusStopped   SandboxStatus = "stopped"
	SandboxStatusDestroyed SandboxStatus = "destroyed"
	SandboxStatusError     SandboxStatus = "error"
	// SandboxStatusPassivated marks a WASM sandbox checkpointed to disk,
	// awaiting rehydrate after daemon restart (plans/wasm-runtime.md §4.3).
	SandboxStatusPassivated SandboxStatus = "passivated"
	// SandboxStatusAwaitingRuntime marks a passivated/durable WASM row found
	// when EnableWasm=false — reconcile holds the row until WASM is re-enabled.
	SandboxStatusAwaitingRuntime SandboxStatus = "awaiting_runtime"
	// SandboxStatusPassivateFailed marks a WASM sandbox whose drain checkpoint
	// timed out or failed; durability is preserved for operator inspection.
	SandboxStatusPassivateFailed SandboxStatus = "passivate_failed"
)

// Status reasons say why a sandbox is in its current status
// (Sandbox.StatusReason). The set is small and fixed on purpose: SDKs switch
// on it and the lifecycle metrics use it as a label, so a new value is an API
// change, not a log detail. last_error keeps the free-form detail.
//
// Reasons a sandbox is stopped:
const (
	// StatusReasonUserStop: a stop call (API, SDK, CLI, a facade, or the
	// operator's fleet suspend).
	StatusReasonUserStop = "user_stop"
	// StatusReasonIdle: stopIfIdleFor, or the server's SB_IDLE_TIMEOUT_MIN.
	StatusReasonIdle = "idle"
	// StatusReasonMaxAge: stopAtAge.
	StatusReasonMaxAge = "max_age"
	// StatusReasonOutOfMemory: the sandbox's init was killed for using too
	// much memory. ExitCode is set.
	StatusReasonOutOfMemory = "out_of_memory"
	// StatusReasonDiskLimit: the disk watchdog stopped it for writing more
	// than its disk size.
	StatusReasonDiskLimit = "disk_limit"
	// StatusReasonCrashed: the sandbox went down on its own with a non-zero
	// exit code that nobody asked for. ExitCode is set.
	StatusReasonCrashed = "crashed"
	// StatusReasonReconcile: sandboxd found the sandbox stopped when it
	// checked, without having seen it stop (it was down, or missed the
	// event), so it cannot say more.
	StatusReasonReconcile = "reconcile"
	// StatusReasonFormatConversion: a drain stopped the Firecracker sandbox
	// to start it again from its disks, because no node can load its memory
	// snapshot's format (plans/firecracker-v1.18-kvm.md D10). It is started
	// again at once; a sandbox seen stopped with it is part way through.
	StatusReasonFormatConversion = "format_conversion"
)

// Reasons that also describe a started sandbox:
const (
	// StatusReasonProgramExited: the sandbox's main program ended. On a
	// stopped sandbox, its init exited with code 0 on its own; on a started
	// one, the program run under toolboxd ended and the sandbox is still up
	// (lifecycle.destroyAfterExitFor). ExitCode is set.
	StatusReasonProgramExited = "program_exited"
	// StatusReasonFailover: the sandbox was recreated on another node after
	// its owner node failed; its in-memory state did not survive. In pod
	// mode it is also a sandbox its own node started again, fresh from its
	// image, after its pod's lease ended it while the node was cut off.
	StatusReasonFailover = "failover"
	// StatusReasonRestarted: lifecycle.restartOnFailure started the sandbox
	// again after a crash or an out-of-memory kill. ExitCode is the exit
	// code of that crash.
	StatusReasonRestarted = "restarted"
)

// StatusReasons lists every status reason, in documentation order. Tests and
// the metrics use it so a reason cannot be added in one place only.
var StatusReasons = []string{
	StatusReasonUserStop,
	StatusReasonIdle,
	StatusReasonMaxAge,
	StatusReasonOutOfMemory,
	StatusReasonDiskLimit,
	StatusReasonCrashed,
	StatusReasonProgramExited,
	StatusReasonReconcile,
	StatusReasonFormatConversion,
	StatusReasonFailover,
	StatusReasonRestarted,
}

// ConversionRestore is a stopped sandbox's state that a snapshot format
// conversion saves before it starts the sandbox, and puts back when it
// stops it again: its stop reason, the exit code with it, and its wake
// setting (Sandbox.ConversionRestore).
type ConversionRestore struct {
	Reason    string `json:"reason"`
	ExitCode  *int   `json:"exit_code,omitempty"`
	WakeArmed bool   `json:"wake_armed"`
	// SavedAt is when it was saved.
	SavedAt time.Time `json:"saved_at"`
}

type RegistryAuth struct {
	Server   string `json:"server"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// SandboxRuntimeState is the runtime view of a sandbox returned by the
// container runtime layer (Docker today, gVisor/native runsc tomorrow). It
// carries only what the service needs to reconcile and route — anything else
// belongs on models.Sandbox or stays in the runtime implementation.
type SandboxRuntimeState struct {
	SandboxID   string
	ContainerID string
	ContainerIP string
	Status      SandboxStatus
	// WASM-only: resolved module metadata returned by the wasm driver on create.
	ModuleRef    string
	ModuleDigest string
	// ModulePath / ModuleSizeBytes are the resolved local artifact location and
	// size. The service persists them onto the catalogue row so the row is
	// resolvable by catalogue id instead of a misleading empty-path "ready" row
	// (codex P1). Empty when resolution did not yield a local path.
	ModulePath      string
	ModuleSizeBytes int64
	// AdoptedParkID is non-empty when Create adopted a warm-pool slot; the
	// service uses it to release the park capacity reservation (§4).
	AdoptedParkID string
	// StartedAt is when the run a start or a create began, on the clock the
	// engine's exit events are stamped with: Docker's State.StartedAt, the
	// containerd driver's host clock just before it makes the new task (on
	// a create, once the new container exists), or the kubelet's start of a
	// pod. The service tells an exit event of an earlier run, or an earlier
	// lifetime of the ID, by it (run_starts.go), so it must be no later than
	// anything the new run can report, and no earlier than the exit of the
	// run before or the removal of an earlier container of the same name.
	// Zero when the runtime does not say (Firecracker, WASM and isolate send
	// no exit events).
	StartedAt time.Time
	// LeaseEnded is set, by the kubepod driver only, on a stopped pod whose
	// toolboxd ended it because the worker's lease ran out. Reconcile then
	// records the stop as the lease's, as the die event would have, for a
	// worker that was down when the pod ended: the worker starts it again
	// once the leader proves the sandbox is still its own (#2249).
	LeaseEnded bool
}

// User-facing runtime identifiers. These are the values the API, SDK, and
// stored sandbox row carry — chosen to match what an operator searching for
// "Docker" or "gVisor isolation" would type. The pkg/docker layer translates
// each one to the underlying OCI runtime binary name (runc / runsc / ...)
// when shaping the daemon request.
//
// The empty string is reserved for legacy rows that pre-date the runtime
// field — those resolve to the host default at start time.
const (
	RuntimeDocker = "docker" // Docker's standard runc-backed runtime.
	RuntimeGvisor = "gvisor" // gVisor (runsc). User-space kernel for untrusted workloads.
	RuntimeKata   = "kata"   // Reserved: Kata Containers. Not yet implemented; rejected at create time.
	// RuntimeFirecracker selects the native Firecracker microVM runtime
	// (no Docker in the path). Plumbed through ValidRuntime so the API
	// accepts the identifier ahead of the implementation; CreateSandbox
	// rejects with ErrRuntimeNotImplemented until the per-host operator
	// opts in via SB_ENABLE_FIRECRACKER=true AND the driver has actually
	// landed. See plans/snapshot-clone-fast-boot.md.
	//
	// Distinct from RuntimeKata, which stays reserved for Kata Containers
	// (a different shape — Kata-with-Firecracker abstracts the snapshot
	// API away and is not what this constant refers to).
	RuntimeFirecracker = "firecracker"
	// RuntimeFirecrackerNitro is a Firecracker VM on the Nitro backend:
	// the same driver, run through Nitro Enclaves' direct mode instead of
	// KVM, on ordinary (not metal) EC2 machines
	// (plans/security-gaps-m1-m4.md §4.3). A separate name, so a create for
	// "firecracker" always gets today's KVM VM with snapshots and pause, and
	// is never moved to a backend that has neither. A node offers it only
	// with SB_FIRECRACKER_BACKEND=nitro, and then does not offer
	// "firecracker".
	RuntimeFirecrackerNitro = "firecracker-nitro"
	// RuntimeWasm selects the WASM/WASI runtime (plans/wasm-runtime.md).
	// ValidRuntime accepts the identifier ahead of the implementation; create
	// rejects with ErrRuntimeNotImplemented until SB_ENABLE_WASM lands.
	RuntimeWasm = "wasm"
	// RuntimeIsolate selects the V8-isolate (Workers-model) runtime
	// (plans/isolate-runtime.md). The name is deliberately engine-neutral —
	// "isolate" describes the model (isolates + fetch handler + capability
	// grants), not the workerd engine behind it. ValidRuntime accepts the
	// identifier ahead of the implementation; create rejects with
	// ErrRuntimeNotImplemented until the operator flips SB_ENABLE_ISOLATE
	// AND the driver has landed (same gate shape as firecracker/wasm).
	RuntimeIsolate = "isolate"
)

// Durability class for sandbox restart/survival semantics (plans/wasm-runtime.md §4.2).
const (
	DurabilityEphemeral    = "ephemeral"
	DurabilityPassivatable = "passivatable"
	DurabilityDurable      = "durable"
)

// ErrRuntimeNotImplemented is returned when a runtime is recognized as a valid
// identifier but the implementation has not been wired up yet. Today only
// "kata" hits this path. Surfaced through the API as a 4xx so operators get
// an actionable error instead of a generic 500.
var ErrRuntimeNotImplemented = errors.New("runtime not yet implemented on this build")

// ErrSnapshotSourceNotReady is a snapshot request for a sandbox its runtime
// cannot snapshot in the state it is in: a Firecracker sandbox must be
// stopped, by an agent that flushed its disk first. The wrapping message
// says what to do. HTTP 409.
var ErrSnapshotSourceNotReady = errors.New("sandbox cannot be snapshotted in its current state")

// ErrSandboxExists is returned when a sandbox row with the same primary key
// already exists. Distinct from name conflicts (store.ErrSandboxNameConflict).
var ErrSandboxExists = errors.New("sandbox already exists")

// ErrEarlierCopyPresent is a recreate that must wait: an earlier copy of the
// sandbox has not stopped yet (in pod mode, its old pod, being stopped or
// waiting out its lease fence; plans/security-gaps-m1-m4.md D17). Only time
// ends it, and every node would meet the same copy, so the cluster's owner
// watcher tries again later and never counts it as a failure to move on
// from.
var ErrEarlierCopyPresent = errors.New("an earlier copy of the sandbox has not stopped yet")

// ErrIdempotencyKeyReused is returned when a create's Idempotency-Key was
// already used with a different request. It is answered 422
// (ErrorCodeIdempotencyKeyReused) with no sandbox data.
var ErrIdempotencyKeyReused = errors.New("idempotency key was already used with a different request")

// IdempotencyKeyReusedError is ErrIdempotencyKeyReused naming the key.
type IdempotencyKeyReusedError struct {
	Key string
}

func (e *IdempotencyKeyReusedError) Error() string {
	if e == nil || e.Key == "" {
		return "Idempotency-Key was already used with a different request"
	}
	return fmt.Sprintf("Idempotency-Key %q was already used with a different request", e.Key)
}

// Is makes errors.Is(err, ErrIdempotencyKeyReused) hold.
func (e *IdempotencyKeyReusedError) Is(target error) bool { return target == ErrIdempotencyKeyReused }

// ErrSnapshotCorrupt is returned when a runtime snapshot fails checksum
// verification at load time — the on-disk artifact does not match the
// checksum stamped at capture. Firecracker templates and WASM boundary
// checkpoints both surface this; the service layer intercepts with
// errors.Is to mark the backing artifact unhealthy and kick rebuild.
var ErrSnapshotCorrupt = errors.New("snapshot integrity verification failed")

// ErrSnapshotFenced is returned when a snapshot's clone_generation is older
// than the store row's current token (§4.8 zombie-write guard).
var ErrSnapshotFenced = errors.New("snapshot clone generation fenced")

// ErrTemplateNotRebuildable is returned by RequestTemplateRebuild when the
// row is in a state where re-running the snapshot phase is unsafe or
// unsupported:
//
//   - pending / building_rootfs / snapshotting: the initial build is in
//     flight; the goroutine owns the row's state machine and a concurrent
//     rebuild would race the goroutine's status writes.
//   - ready_no_snapshot on a node that takes no snapshots
//     (SB_FIRECRACKER_SNAPSHOT_ENABLED=false or no snapshotter): there is
//     nothing to run. With snapshots on, it is rebuilt from its rootfs.
//   - failed: terminal state from a failed initial build; operator must
//     delete + recreate. A failed build usually means a bad image, which a
//     retry would not fix.
//
// apihttp.WriteStoreAwareError maps this to 412 Precondition Failed so the
// operator's tooling can distinguish "row not in a rebuildable state" from
// "row missing" (404) and "invalid request" (400).
var ErrTemplateNotRebuildable = errors.New("template not eligible for rebuild")

// GPUVendor identifies the GPU hardware vendor for sandbox GPU allocation.
type GPUVendor string

const (
	// GPUVendorNVIDIA selects NVIDIA GPUs via nvidia-container-runtime.
	// Requires nvidia-container-toolkit installed on the host.
	GPUVendorNVIDIA GPUVendor = "nvidia"
	// GPUVendorAMD selects AMD GPUs via ROCm device bind-mounts (/dev/kfd,
	// /dev/dri). Requires ROCm drivers on the host.
	GPUVendorAMD GPUVendor = "amd"
	// GPUVendorApple selects Apple Silicon GPU via Docker Desktop's
	// experimental Metal support. Only functional on macOS with Docker Desktop;
	// Linux hosts will receive a Docker daemon error at container creation.
	GPUVendorApple GPUVendor = "apple"
)

// GPURequest describes the GPU resources to attach to a sandbox. The parent
// CreateSandboxRequest.GPUs field is a pointer, so omitting it entirely means
// no GPU — this struct only appears when the caller explicitly opts in.
type GPURequest struct {
	// Vendor is required. Allowed values: "nvidia", "amd", "apple".
	Vendor GPUVendor `json:"vendor"`
	// Count is the number of GPUs to allocate. Use -1 to request all GPUs on
	// the host. Zero is treated as 1 (default). Ignored for AMD (all AMD GPUs
	// on the host are exposed via /dev/kfd and /dev/dri).
	Count int `json:"count,omitempty"`
	// DeviceIDs pins the sandbox to specific GPU device indices or UUIDs.
	// For NVIDIA: GPU indices ("0", "1") or UUIDs ("GPU-abc123...").
	// For AMD and Apple: ignored.
	DeviceIDs []string `json:"device_ids,omitempty"`
}

// Validate checks GPURequest fields for consistency.
func (g *GPURequest) Validate() error {
	if g == nil {
		return nil
	}
	switch g.Vendor {
	case GPUVendorNVIDIA, GPUVendorAMD, GPUVendorApple:
	default:
		return fmt.Errorf("unsupported GPU vendor %q (allowed: %s, %s, %s)", g.Vendor, GPUVendorNVIDIA, GPUVendorAMD, GPUVendorApple)
	}
	if g.Count < -1 {
		return fmt.Errorf("gpu count must be -1 (all), 0 (default 1), or a positive integer")
	}
	return nil
}

// IsFirecracker reports a Firecracker VM on either backend: the same driver,
// the same TAP networking, egress rules and agent. Use it where the backend
// does not matter; compare with RuntimeFirecracker where it does (templates,
// memory snapshots, memory moves: KVM only).
func IsFirecracker(runtime string) bool {
	return runtime == RuntimeFirecracker || runtime == RuntimeFirecrackerNitro
}

// ValidRuntime normalizes and validates a user-facing runtime identifier.
// Empty input passes through unchanged so the caller can substitute the host
// default; any other value must be one of the recognized names. The intent
// here is "fail fast at the API boundary" — by the time a request reaches
// the runtime layer, we should already know the value is one we can act on.
func ValidRuntime(value string) (string, error) {
	switch value {
	case "", RuntimeDocker, RuntimeGvisor, RuntimeKata, RuntimeFirecracker, RuntimeFirecrackerNitro, RuntimeWasm, RuntimeIsolate:
		return value, nil
	default:
		return "", fmt.Errorf("unsupported runtime %q (allowed: %s, %s, %s, %s, %s, %s, %s)",
			value, RuntimeDocker, RuntimeGvisor, RuntimeKata, RuntimeFirecracker, RuntimeFirecrackerNitro, RuntimeWasm, RuntimeIsolate)
	}
}

// RuntimeUsesEgressGateway reports whether hostname egress rules on this
// runtime are enforced by the node's egress gateway. WASM and isolate filter
// in their own host-side mediators; Firecracker guests reach the gateway
// through their TAPs (plans/egress-domain-filtering.md Phase 4). Cluster
// placement uses it to route gateway-mode creates only to nodes with a
// ready gateway.
func RuntimeUsesEgressGateway(runtime string) bool {
	switch runtime {
	case "", RuntimeDocker, RuntimeGvisor, RuntimeKata, RuntimeFirecracker, RuntimeFirecrackerNitro:
		return true
	}
	return false
}

// RuntimeMediatesEgress reports whether a runtime filters egress in its own
// host-side mediator (WASM's worker, isolate's egress proxy) rather than the
// node's egress gateway.
func RuntimeMediatesEgress(runtime string) bool {
	return runtime == RuntimeWasm || runtime == RuntimeIsolate
}

// CreateHasEgress reports whether a create sets any egress field. Cluster
// placement sends such a mediated-runtime create only to peers that enforce
// them (capacity Snapshot.MediatedEgress).
func CreateHasEgress(req *CreateSandboxRequest) bool {
	return req != nil && (req.NetworkBlockAll || len(req.NetworkAllowOut) > 0 || len(req.NetworkDenyOut) > 0 ||
		req.NetworkEgressMode != "" || len(req.EgressProfiles) > 0 || len(req.NetworkEgressRules) > 0)
}

// KMSEgressAddsNames reports whether a confidential node with
// SB_CONFIDENTIAL_KMS_KEY_ARN adds the STS and KMS host names its guest
// calls at boot to req's egress policy (internal/service
// withConfidentialKMSEgress): every policy that restricts egress (block-all,
// an allow or deny list, profiles), not one with no restriction or in
// learn mode.
func KMSEgressAddsNames(req *CreateSandboxRequest) bool {
	return req != nil && req.NetworkEgressMode != NetworkEgressModeLearn &&
		(req.NetworkBlockAll || len(req.NetworkAllowOut) > 0 || len(req.EgressProfiles) > 0 || len(req.NetworkDenyOut) > 0)
}

// ConfidentialKMSNeedsGateway reports whether req, placed on a node that
// runs confidential guests, needs that node's egress gateway: a create
// with an AWS role there is a KMS one (a confidential node without KMS
// refuses identity), and only the gateway enforces the host names
// KMSEgressAddsNames adds. Placement reads it for a Firecracker create.
func ConfidentialKMSNeedsGateway(req *CreateSandboxRequest) bool {
	return req != nil && req.Identity != nil && strings.TrimSpace(req.Identity.AWSRoleARN) != "" && KMSEgressAddsNames(req)
}

// ValidDurability normalizes and validates a durability class. Empty input
// passes through so the caller can apply a runtime-specific default.
func ValidDurability(value string) (string, error) {
	switch value {
	case "", DurabilityEphemeral, DurabilityPassivatable, DurabilityDurable:
		return value, nil
	default:
		return "", fmt.Errorf("unsupported durability %q (allowed: %s, %s, %s)",
			value, DurabilityEphemeral, DurabilityPassivatable, DurabilityDurable)
	}
}

// DefaultDurabilityForRuntime returns the API default when the caller omits
// durability on create. WASM and isolate default to ephemeral; container/VM
// runtimes default to passivatable (they survive restarts natively).
func DefaultDurabilityForRuntime(runtime string) string {
	if runtime == RuntimeWasm || runtime == RuntimeIsolate {
		return DurabilityEphemeral
	}
	return DurabilityPassivatable
}

// NormalizeCreateDurability validates req.Durability, applies the runtime
// default when empty, and rejects classes the chosen runtime cannot honor yet.
func NormalizeCreateDurability(value, runtime string) (string, error) {
	normalized, err := ValidDurability(value)
	if err != nil {
		return "", err
	}
	if normalized == "" {
		normalized = DefaultDurabilityForRuntime(runtime)
	}
	// Isolates have nothing to passivate: the bundle IS the image, so a
	// stopped isolate is recreated from it, not resumed from a checkpoint
	// (plans/isolate-runtime.md §4). Rejecting at create keeps the class an
	// honest promise rather than a silent alias for ephemeral.
	if runtime == RuntimeIsolate && normalized == DurabilityPassivatable {
		return "", fmt.Errorf("durability %q is not supported for runtime %q (the bundle is the image; nothing to passivate)", normalized, runtime)
	}
	if normalized == DurabilityDurable {
		// durable is designed for wasm (statekv, shipped behind this gate) and
		// isolate (statekv reattach, plans/isolate-runtime.md Phase 5); other
		// runtimes reject it outright rather than "not yet".
		if runtime != RuntimeWasm && runtime != RuntimeIsolate {
			return "", fmt.Errorf("durability %q is not supported for runtime %q", normalized, runtime)
		}
		return "", fmt.Errorf("durability %q: %w", normalized, ErrRuntimeNotImplemented)
	}
	return normalized, nil
}

// ResolveOCIRuntime maps a user-facing runtime identifier to the OCI runtime
// binary name to set on Docker's HostConfig.Runtime. Returns the binary name
// and true on success, or ErrRuntimeNotImplemented if the identifier is valid
// but the build does not implement it yet (today: kata).
//
// The empty string is treated as "no override" — the caller leaves
// HostConfig.Runtime unset and Docker uses its compiled-in default. The
// "docker" identifier maps to "" for the same reason: avoiding an explicit
// "runc" entry means the daemon is happy even when /etc/docker/daemon.json
// has no runtimes.runc map entry, which is the common case.
func ResolveOCIRuntime(value string) (string, error) {
	switch value {
	case "", RuntimeDocker:
		return "", nil
	case RuntimeGvisor:
		return "runsc", nil
	case RuntimeKata:
		return "", ErrRuntimeNotImplemented
	case RuntimeFirecracker, RuntimeFirecrackerNitro, RuntimeWasm, RuntimeIsolate:
		// Firecracker, WASM, and isolate are not OCI runtimes Docker can shell
		// out to. Reaching this branch means the service layer failed to
		// dispatch the request away from the Docker driver.
		return "", ErrRuntimeNotImplemented
	default:
		return "", fmt.Errorf("unsupported runtime %q", value)
	}
}

// Lifecycle declares automatic stop/destroy timers for a sandbox. Each field
// is a duration; zero means "disabled" for that axis. Idle triggers measure
// time since LastActiveAt (i.e. since the last toolbox/exec/SSH activity).
// Age triggers measure time since CreatedAt — they are absolute deadlines
// that do not reset on Stop+Start, so a "destroy at 24h" sandbox stays
// destroyable even if the user restarts it minutes before the deadline.
//
// Multiple fields can be set; whichever timer fires first wins. Destroy
// supersedes Stop for the same trigger axis. The lifecycle sweep runs every
// minute, so deadlines are honored to roughly that resolution.
type Lifecycle struct {
	StopIfIdleFor    time.Duration `json:"stop_if_idle_for,omitempty"`
	DestroyIfIdleFor time.Duration `json:"destroy_if_idle_for,omitempty"`
	StopAtAge        time.Duration `json:"stop_at_age,omitempty"`
	DestroyAtAge     time.Duration `json:"destroy_at_age,omitempty"`
	// Serverless opts the sandbox into HTTP-wake behavior: stops driven by
	// lifecycle (idle timer / age) or involuntary exits arm the sandbox to
	// be transparently restarted on the next inbound HTTP request. Manual
	// StopSandbox calls clear the arming so the sandbox stays down.
	// Requires StopIfIdleFor to be set explicitly; there is no implicit
	// default — see Validate.
	Serverless bool `json:"serverless,omitempty"`
	// RestartOnFailure starts the sandbox again after it crashes or its init
	// is OOM-killed, with a backoff from 5 s to 5 min that resets after 10
	// minutes of running fine (plans/agent-sandbox-feature-parity.md L1).
	// Off by default. Docker and containerd (gVisor included) only: their
	// die events are the failure signal; the service refuses it for other
	// runtimes. Not a timer, so it does not count for IsZero: a sandbox
	// with only this flag still gets the server's default timers.
	RestartOnFailure bool `json:"restart_on_failure,omitempty"`
	// DestroyAfterExitFor destroys the sandbox this long after its main
	// program (the container command toolboxd runs) ends (L5, owner row
	// P2). The lifecycle sweep reads the program's state from toolboxd's
	// /health and stores the exit, so a daemon restart keeps the timer.
	// Zero is off. WASM and isolate sandboxes have no main program and
	// refuse it.
	DestroyAfterExitFor time.Duration `json:"destroy_after_exit_for,omitempty"`
	// DestroyAt is an input-only clock time (RFC 3339) to destroy the
	// sandbox at (L6). ResolveDestroyAt turns it into DestroyAtAge measured
	// from the sandbox's creation, so only the age is stored, replicated and
	// returned; Validate refuses one left unconverted.
	DestroyAt *time.Time `json:"destroy_at,omitempty"`
}

// MaxLifecycleDuration caps each Lifecycle field. 30 days is generous for
// any reasonable workload while still rejecting typos like "87600h" that
// would otherwise sit in the DB pretending to be useful.
const MaxLifecycleDuration = 30 * 24 * time.Hour

// Validate enforces the invariants we rely on at sweep time:
//   - no negative durations (zero means disabled, negative is meaningless),
//   - each field <= MaxLifecycleDuration,
//   - if both stop and destroy of the same trigger are set, destroy must
//     not fire before stop. Without this we could surprise a user who set
//     "stop at 2h, destroy at 1h" by skipping the stop entirely.
func (l Lifecycle) Validate() error {
	if l.DestroyAt != nil {
		// A path that forgot ResolveDestroyAt would otherwise store the
		// lifecycle without the time the caller asked for.
		return errors.New("destroy_at must be converted to destroy_at_age before validation")
	}
	if l.StopIfIdleFor < 0 || l.DestroyIfIdleFor < 0 || l.StopAtAge < 0 || l.DestroyAtAge < 0 || l.DestroyAfterExitFor < 0 {
		return errors.New("lifecycle durations must be non-negative")
	}
	checks := []struct {
		name string
		v    time.Duration
	}{
		{"stop_if_idle_for", l.StopIfIdleFor},
		{"destroy_if_idle_for", l.DestroyIfIdleFor},
		{"stop_at_age", l.StopAtAge},
		{"destroy_at_age", l.DestroyAtAge},
		{"destroy_after_exit_for", l.DestroyAfterExitFor},
	}
	for _, c := range checks {
		if c.v > MaxLifecycleDuration {
			return fmt.Errorf("%s exceeds maximum of %s", c.name, MaxLifecycleDuration)
		}
	}
	if l.StopIfIdleFor > 0 && l.DestroyIfIdleFor > 0 && l.DestroyIfIdleFor < l.StopIfIdleFor {
		return errors.New("destroy_if_idle_for must be >= stop_if_idle_for")
	}
	if l.StopAtAge > 0 && l.DestroyAtAge > 0 && l.DestroyAtAge < l.StopAtAge {
		return errors.New("destroy_at_age must be >= stop_at_age")
	}
	// Serverless requires an explicit idle timer. We deliberately reject
	// the request rather than substituting a default so the operator has
	// to make a conscious choice about how long an idle sandbox should
	// linger before stopping (and incurring a future wake-time cold
	// start). A silent default would hide cost from the caller and make
	// behavior depend on server build version.
	if l.Serverless && l.StopIfIdleFor == 0 {
		return errors.New("serverless requires stop_if_idle_for to be set explicitly")
	}
	return nil
}

// ResolveDestroyAt turns DestroyAt into DestroyAtAge, the age the sandbox
// created at createdAt has at that time, and clears DestroyAt. now is the
// current time: a DestroyAt that is not after it is refused, as is one set
// together with DestroyAtAge (which would win is unclear) and one more than
// MaxLifecycleDuration after createdAt. A nil DestroyAt is a no-op.
func (l *Lifecycle) ResolveDestroyAt(createdAt, now time.Time) error {
	if l == nil || l.DestroyAt == nil {
		return nil
	}
	at := l.DestroyAt.UTC()
	if l.DestroyAtAge != 0 {
		return errors.New("set destroy_at or destroy_at_age, not both")
	}
	if !at.After(now) {
		return fmt.Errorf("destroy_at %s is not in the future", at.Format(time.RFC3339))
	}
	age := at.Sub(createdAt)
	if age > MaxLifecycleDuration {
		return fmt.Errorf("destroy_at %s is more than %s after the sandbox was created", at.Format(time.RFC3339), MaxLifecycleDuration)
	}
	l.DestroyAtAge = age
	l.DestroyAt = nil
	return nil
}

// ValidateWithBypassFloor runs Validate then additionally enforces the
// activity-floor constraint that HTTP-wake direct-route bypass imposes
// on serverless sandboxes: the netstats poller is the per-sandbox
// activity signal in the bypass shape, and the idle sweep needs at
// least one full netstats tick + one reconcile pass to observe "no
// traffic" without false-stopping a busy sandbox. The floor is
// 2 × pollInterval + reconcileInterval; sub-floor StopIfIdleFor values
// would let the sweep fire between netstats ticks and stop a sandbox
// that was actively serving the whole time.
//
// Callers in the wake-aware (non-bypass) shape must use Validate()
// directly — the floor does not apply when every request still bumps
// LastActiveAt through sandboxd's ingress proxy. See
// plans/warm-direct-route-bypass.md D4.
func (l Lifecycle) ValidateWithBypassFloor(pollInterval, reconcileInterval time.Duration) error {
	if err := l.Validate(); err != nil {
		return err
	}
	if !l.Serverless || l.StopIfIdleFor == 0 {
		return nil
	}
	floor := 2*pollInterval + reconcileInterval
	if l.StopIfIdleFor < floor {
		// The fix comes before the floor's sum: the API cuts an error like
		// this one to 200 bytes (apihttp.Classify's catch-all).
		return fmt.Errorf(
			"stop_if_idle_for %s is below the %s floor of direct-route bypass: raise it, or turn off SB_HTTP_WAKE_DIRECT_BYPASS_ENABLED and SB_L4_WAKE_DIRECT_BYPASS_ENABLED (the floor is 2 × netstats poll interval + reconcile interval)",
			l.StopIfIdleFor, floor,
		)
	}
	return nil
}

// IsZero reports whether every timer is disabled and the sandbox is not
// serverless: a sandbox with no lifecycle of its own, which the server-wide
// defaults apply to. RestartOnFailure is not a timer and does not count.
func (l Lifecycle) IsZero() bool {
	return l.StopIfIdleFor == 0 && l.DestroyIfIdleFor == 0 &&
		l.StopAtAge == 0 && l.DestroyAtAge == 0 && l.DestroyAfterExitFor == 0 && !l.Serverless
}

// UpdateLifecycleRequest is the body for PUT /v1/sandboxes/{id}/lifecycle.
// Full-replacement semantics: send all four fields. To clear a field, set
// it to zero. To preserve a field, send its current value (read it via GET
// first if the caller doesn't already have it).
type UpdateLifecycleRequest struct {
	Lifecycle
}

// DefaultCPU, DefaultMemoryMB, DefaultDiskGB are the values normalizeCreateRequest
// substitutes when the caller leaves them at zero. Exported so any code path that
// has to reason about an un-normalized CreateSandboxRequest (placement scoring on
// the way IN, failover-recreate target selection on the way OUT) uses the same
// numbers — drift here causes placement to score against ghost capacity that
// doesn't match the eventual admission reservation.
const (
	DefaultCPU      float64 = 1
	DefaultMemoryMB int     = 1024
	DefaultDiskGB   int     = 10
)

const (
	ImageDistributionExternalRegistry = "external_registry"
	ImageDistributionAOCR             = "aocr"
	ImageDistributionLocalOnly        = "local_only"
	// ImageDistributionAOCRImported is the post-auto-import distribution mode:
	// the bytes have been re-mounted under the cluster's own AOCR namespace
	// (`cluster/<id>/_imported/...`) and subsequent pulls use the cluster PAT,
	// not the user's upstream credentials. The user-visible Image field is
	// preserved; only the RegistryRef and mode flip. See F21 of the
	// cluster-mirror-and-snapshot-distribution plan for the full rationale —
	// the short version is that this is what makes `failover.policy: recreate`
	// survive upstream credential rotation.
	ImageDistributionAOCRImported = "aocr_imported"
)

// SnapshotPushState tracks the lifecycle of the optional background push of a
// local snapshot to the AOCR registry. The two terminal states a polling SDK
// cares about are "active" (snapshot is ready everywhere it can be) and
// "error" (push failed; the snapshot is still usable on the originating node
// and the reconciler will retry). "pending" / "pushing" are transient.
//
// When SB_SNAPSHOT_PUSH_ENABLED is false, or when the snapshot's image already
// lives in a remote registry, new rows are written with state "active"
// directly — making the response shape identical to today's behavior.
const (
	SnapshotPushStateActive  = "active"
	SnapshotPushStatePending = "pending"
	SnapshotPushStatePushing = "pushing"
	SnapshotPushStateError   = "error"
)

const (
	FailoverPolicyNone     = "none"
	FailoverPolicyRecreate = "recreate"
)

// Failover controls what the cluster should do if the sandbox's owner node is
// declared dead. Empty or omitted means "none": orphan the placement and return
// 410 Gone. "recreate" opts the sandbox into best-effort recreation from its
// replicated create spec on another worker.
type Failover struct {
	Policy string `json:"policy,omitempty"`
}

func NormalizeFailoverPolicy(policy string) (string, error) {
	switch normalized := strings.ToLower(strings.TrimSpace(policy)); normalized {
	case "", FailoverPolicyNone:
		return FailoverPolicyNone, nil
	case FailoverPolicyRecreate:
		return FailoverPolicyRecreate, nil
	default:
		return "", fmt.Errorf("invalid failover policy %q", policy)
	}
}

func (f Failover) NormalizedPolicy() string {
	policy, err := NormalizeFailoverPolicy(f.Policy)
	if err != nil {
		return ""
	}
	return policy
}

func (f Failover) ShouldRecreate() bool {
	return f.NormalizedPolicy() == FailoverPolicyRecreate
}

func (f Failover) Validate() error {
	_, err := NormalizeFailoverPolicy(f.Policy)
	return err
}

// ImageDistributionMetadata describes whether an image can be materialized on
// an arbitrary worker. It is deliberately metadata only: registries, AOCR, and
// cache services remain pluggable deployment choices outside the core daemon.
type ImageDistributionMetadata struct {
	Mode        string     `json:"mode,omitempty"`
	Digest      string     `json:"digest,omitempty"`
	RegistryRef string     `json:"registry_ref,omitempty"`
	VerifiedAt  *time.Time `json:"verified_at,omitempty"`
}

func NormalizeImageDistributionMode(mode string) (string, error) {
	switch normalized := strings.ToLower(strings.TrimSpace(mode)); normalized {
	case "":
		return "", nil
	case ImageDistributionExternalRegistry, ImageDistributionAOCR, ImageDistributionAOCRImported, ImageDistributionLocalOnly:
		return normalized, nil
	default:
		return "", fmt.Errorf("invalid image distribution mode %q", mode)
	}
}

func (m ImageDistributionMetadata) IsZero() bool {
	return strings.TrimSpace(m.Mode) == "" &&
		strings.TrimSpace(m.Digest) == "" &&
		strings.TrimSpace(m.RegistryRef) == "" &&
		m.VerifiedAt == nil
}

type CreateSandboxRequest struct {
	Image string `json:"image"`
	// ImageDistributionMode classifies whether Image can be pulled on any
	// worker (external_registry/aocr) or is pinned to the local node
	// (local_only). Empty is resolved by the service from snapshot metadata
	// or by the default image distribution provider.
	ImageDistributionMode string `json:"image_distribution_mode,omitempty"`
	// ImageDigest, when set, is the manifest digest (sha256:...) the
	// sandbox must start. Normalization rewrites a registry Image to
	// repo@digest, so the runtime pulls and checks exactly that manifest;
	// an Image naming another digest is refused. An image only on this
	// node (a build, a committed snapshot, or any image of a local_only
	// create) is not pulled, so its digest is not looked at.
	ImageDigest      string     `json:"image_digest,omitempty"`
	ImageRegistryRef string     `json:"image_registry_ref,omitempty"`
	ImageVerifiedAt  *time.Time `json:"image_verified_at,omitempty"`
	// CPU is the number of CPU cores to allocate. Fractional values are
	// supported (e.g. 0.5 = half a core, 1.5 = one and a half cores).
	// Translates to Docker's CpuQuota at 100ms periods.
	CPU              float64           `json:"cpu"`
	MemoryMB         int               `json:"memory_mb"`
	DiskGB           int               `json:"disk_gb"`
	Env              map[string]string `json:"env"`
	OSUser           string            `json:"os_user"`
	NetworkBlockAll  bool              `json:"network_block_all"`
	Registry         *RegistryAuth     `json:"registry,omitempty"`
	ContainerCommand []string          `json:"container_command,omitempty"`
	// VerifyRegistryAccess forces the runtime to authorize the image against
	// its registry even when it is already cached on the node, instead of
	// trusting the local image. The service sets it for owner-scoped (validated
	// user-token) callers so one tenant cannot start another tenant's private
	// image just because it is already in the shared local cache. Internal-only
	// (json:"-"): never on the wire, re-derived on the owner node after a
	// cluster forward from the re-authenticated caller.
	VerifyRegistryAccess bool `json:"-"`
	// RequireNonRootUser tells a container runtime to refuse an image whose
	// configured user is root, after it has the image config and before the
	// container exists (the operator create policy's require_non_root rule,
	// CheckImageUserNonRoot). Internal-only (json:"-"): the node that runs the
	// sandbox sets it from its own policy file.
	RequireNonRootUser bool        `json:"-"`
	Mounts             []MountSpec `json:"mounts,omitempty"`
	// PlatformVolumes references named, operator-backed persistent volumes by
	// name only — the user never supplies storage coordinates or credentials.
	// The service translates each entry into a synthesized, tenant-scoped
	// MountSpec against the operator's shared backend (see
	// plans/e2b-volume-mounts.md). All facades (E2B volumeMounts, Daytona
	// volumes) and the native SDKs populate this single neutral field so the
	// translation lives in one version-agnostic place.
	PlatformVolumes []PlatformVolumeMount `json:"platform_volumes,omitempty"`
	Lifecycle       *Lifecycle            `json:"lifecycle,omitempty"`
	Failover        *Failover             `json:"failover,omitempty"`
	// Name is an optional human-readable identifier. When set, it must be
	// unique among the owner's sandboxes (a user token's account, or the
	// operator namespace for PAT callers) — the store enforces this with a
	// per-owner partial unique index, and cluster mode with an
	// owner-qualified Raft name key. Two tenants may use the same name.
	// Empty means no name; the sandbox can only be referenced by ID. The
	// Daytona facade requires names; the native /v1 API and other facades
	// may set or omit it.
	//
	// Duplicate names within one owner are rejected with HTTP 409 Conflict.
	// Names starting with "owner:" or shaped like a generated sandbox ID
	// (sb- plus 16 hex) are reserved and rejected with HTTP 400 (see
	// ValidateSandboxName).
	Name string `json:"name,omitempty"`
	// Tags is an optional free-form key/value map associated with the
	// sandbox. Used by facades that expose label-style metadata (Daytona
	// labels, E2B metadata).
	Tags map[string]string `json:"tags,omitempty"`
	// CompatState carries each facade's per-sandbox compatibility state
	// (sandbox_compat_state) on the FSM-replicated spec so a failover recreate
	// can restore it — the rows are node-local and would otherwise be lost with
	// the dead owner (B11). It is replication-internal: the create path strips
	// any client-supplied value (normalizeCreateRequest), and only the service's
	// own UpsertCompatState write-through populates it. Keyed by facade name →
	// that facade's state JSON.
	CompatState map[string]string `json:"compatState,omitempty"`
	// Runtime selects the container runtime for this sandbox. Empty falls back
	// to the host default (SB_CONTAINER_RUNTIME). Allowed values: "docker"
	// (standard runc-backed Docker runtime, default), "gvisor" (runsc-backed
	// userspace kernel — use for untrusted workloads), or "kata" (reserved,
	// not yet implemented).
	Runtime string `json:"runtime,omitempty"`
	// GPUs attaches GPU resources to the sandbox. Nil means no GPU. GPU access
	// is not supported with the gVisor runtime — the API returns an error if
	// both GPUs and runtime="gvisor" are set.
	GPUs *GPURequest `json:"gpus,omitempty"`
	// Placement limits which nodes may run the sandbox: a zone and/or exact
	// node labels (plans/placement-rules.md). It rides the replicated spec,
	// so failover and recreate keep it. No node matching gives 409
	// placement_unsatisfiable, never a quiet fallback.
	Placement *PlacementRule `json:"placement,omitempty"`
	// NetworkBytesInLimit caps lifetime ingress bytes for the sandbox. Zero
	// means unlimited. When the cumulative counter crosses the limit, the
	// reconcile loop installs an ingress DROP rule. The "we already paid for
	// the bytes you see in the meter" caveat applies — host-side ingress is
	// counted after the NIC has accepted the packet.
	NetworkBytesInLimit int64 `json:"network_bytes_in_limit,omitempty"`
	// NetworkBytesOutLimit caps lifetime egress bytes. Zero means unlimited.
	// Crossing the limit installs an egress DROP rule via the same primitive
	// NetworkBlockAll uses.
	NetworkBytesOutLimit int64 `json:"network_bytes_out_limit,omitempty"`
	// NetworkAllowOut is an egress allowlist: CIDRs, hostnames, *.suffix
	// wildcards and host:port entries (plans/egress-domain-filtering.md §5.1).
	// Alone it allows only these destinations. With NetworkDenyOut the
	// precedence is allow-wins: an allow match passes, then a deny match
	// drops, then the default is accept; a deny of 0.0.0.0/0 makes it an
	// allowlist. Hostnames need the egress gateway on container runtimes.
	NetworkAllowOut []string `json:"network_allow_out,omitempty"`
	// NetworkDenyOut is an egress blocklist of CIDRs (never hostnames): alone,
	// the sandbox may reach anything except these. A deny of 0.0.0.0/0 with
	// no allow list is block-all and is stored as NetworkBlockAll.
	NetworkDenyOut []string `json:"network_deny_out,omitempty"`
	// EgressProfiles names egress profiles whose entries join
	// NetworkAllowOut; the union is capped at 1024 hostnames. A profile
	// update re-applies to every sandbox that references it
	// (plans/egress-domain-filtering.md D21).
	EgressProfiles []string `json:"egress_profiles,omitempty"`
	// NetworkEgressMode is "enforce" (the default) or "learn". Learn mode
	// allows all outbound traffic and records what the sandbox reaches, for
	// GET /network/learned to turn into an allow list. It is open egress by
	// design: trusted runs only. It needs empty lists, no profiles and no
	// block-all (plans/egress-domain-filtering.md CEO D2).
	NetworkEgressMode string `json:"network_egress_mode,omitempty"`
	// NetworkEgressRules are method and path rules that refine hosts the
	// allow list admits (plans/egress-domain-filtering.md §5.9, P3-1). An
	// inspect rule makes the egress gateway terminate TLS on 443 with the
	// node's CA, which the sandbox is given to trust; it has to be set at
	// create.
	NetworkEgressRules []EgressRule `json:"network_egress_rules,omitempty"`
	// EgressWithheldEnv lists env keys the sandbox gets placeholders for
	// instead of values (P3-2). sandboxd keeps it in the replicated spec, so
	// a key an inject rule withheld at create stays withheld after the rule
	// is removed: a recreate on another node must not hand the sandbox a
	// credential it never had. A create may set it to withhold keys itself.
	EgressWithheldEnv []string `json:"egress_withheld_env,omitempty"`
	// AllowPublicTraffic controls whether the sandbox is public from boot. On
	// create, omitted (nil) and false both mean private — no <id>.<domain>
	// ingress route and empty public_url. Pass true to be public from boot.
	// A later expose_port is itself the opt-in: it flips a private sandbox
	// public whether this was omitted or false (enableSandboxPublicTraffic).
	// The sandbox stays reachable via the platform's own paths (toolbox
	// exec/file proxy, SSH gateway), which do not route through the public
	// ingress.
	AllowPublicTraffic *bool `json:"allow_public_traffic,omitempty"`
	// MaskRequestHost, when non-empty, rewrites the upstream Host header on
	// ingress to exposed HTTP ports to this value. Dev servers and frameworks
	// that validate the Host header (Vite allowedHosts, webpack-dev-server,
	// Django ALLOWED_HOSTS, Rails host authorization) reject requests whose
	// Host is the per-sandbox public hostname; masking it to a value the app
	// accepts (e.g. "localhost") unblocks them. Empty = pass through whatever
	// the route would otherwise send (today's behavior). HTTP-only; TCP/TLS
	// exposures ignore it (no Host header in raw passthrough).
	MaskRequestHost string `json:"mask_request_host,omitempty"`
	// CustomDomains attaches operator-provided public hostnames to the
	// sandbox at create time. Each hostname must resolve (via DNS) to the
	// cluster's ingress host before HTTPS can serve traffic — see
	// plans/custom-domains.md. Bare strings on the wire; the response shape
	// (Sandbox.CustomDomains) carries per-hostname status. Capped by
	// MaxCustomDomainsPerCreateRequest.
	CustomDomains []string `json:"custom_domains,omitempty"`
	// CreateRequestDigests are keyed digests ("hmac:<key id>:<hex>", one per
	// server key, the current key's first) of the request an Idempotency-Key
	// create was made with, as the client sent it. Server-internal: the API
	// edge sets it from the decoded request and replaces any client value; it
	// rides a cluster forward and the replicated spec, so the node that runs
	// the sandbox, and a failover recreate, can tell a retry of the same
	// request from a reuse of the key for a different one.
	CreateRequestDigests []string `json:"create_request_digests,omitempty"`
	// TemplateID, when set alongside Runtime="firecracker", skips the
	// per-create OCI→ext4 build and reuses a previously prepared
	// rootfs.ext4 from a Firecracker template (POST /v1/templates). The
	// template must be in status="ready" or Create rejects with a
	// not-ready error. Ignored on the Docker path — templates are a
	// Firecracker-only concept (see plans/snapshot-clone-fast-boot.md
	// Phase 2). Pre-snapshot phase: the rootfs is the only artifact a
	// template provides; Phase 3 layers snapshot.memory/state on top.
	TemplateID string `json:"template_id,omitempty"`
	// OverlaySizeGB, when > 0 and Runtime="firecracker", attaches a
	// per-sandbox writable virtio-blk device (drive_id="overlay") of
	// this size at /dev/vdb. On the snapshot-load fast-boot path the
	// device must exist in the template snapshot's virtio-blk state —
	// templates built before Phase 3 PR-B (has_overlay=false) reject
	// this field with an error pointing at POST /v1/templates for a
	// rebuild. The host allocates a sparse file; the guest is
	// responsible for mkfs and mount (or set SB_FIRECRACKER_OVERLAY_MKFS
	// on the daemon to have the host mkfs.ext4 the file at create time).
	// Ignored on the Docker path. Capped at 1024 GiB by request
	// validation; the daemon's admission control may reject smaller.
	OverlaySizeGB int `json:"overlay_size_gb,omitempty"`
	// Durability selects the sandbox survival class across restarts (§4.2 in
	// plans/wasm-runtime.md). Empty defaults per runtime: passivatable for
	// docker/firecracker/gvisor; ephemeral for wasm. "durable" is WASM-only
	// and not yet implemented on any runtime.
	Durability string `json:"durability,omitempty"`
	// ModuleRef selects the WASM module for runtime=wasm. When set, Image may
	// be omitted; when empty, Image is treated as the module reference.
	// runtime=isolate reuses this field for the JS/TS bundle reference
	// (plans/isolate-runtime.md §9) — no separate bundle_ref field until the
	// demand checkpoint validates the tier.
	ModuleRef string `json:"module_ref,omitempty"`
	// TenantID is the isolate-group key for runtime=isolate: sandboxes with
	// the same tenant share one workerd process; the OS-process boundary
	// between tenants is the REQUIRED cross-tenant isolation boundary
	// (plans/isolate-runtime.md §2.1). SECURITY: this value is
	// server-authorized, never a free-form client value — a caller who could
	// choose an arbitrary group key could force co-residency inside another
	// tenant's process. The service layer rejects values the authenticated
	// identity is not authorized to use; when empty, the group key falls back
	// to the authenticated API identity. Ignored by other runtimes today.
	TenantID string `json:"tenant_id,omitempty"`
	// Identity gives the sandbox a short-lived cloud identity token
	// (plans/sandbox-cloud-identity.md). It rides the replicated spec, so a
	// failover recreate keeps it; it holds no secret.
	Identity *IdentityRequest `json:"identity,omitempty"`
	// Confidential asks for a confidential sandbox (confidential.go): it
	// runs only on a node whose guests the host cannot read, or the create
	// is refused. It rides the replicated spec, so a failover recreate
	// keeps the demand. No facade sets it.
	Confidential *ConfidentialRequest `json:"confidential,omitempty"`
}

func (r CreateSandboxRequest) ImageDistribution() ImageDistributionMetadata {
	return ImageDistributionMetadata{
		Mode:        r.ImageDistributionMode,
		Digest:      r.ImageDigest,
		RegistryRef: r.ImageRegistryRef,
		VerifiedAt:  r.ImageVerifiedAt,
	}
}

func (r *CreateSandboxRequest) ApplyImageDistribution(meta ImageDistributionMetadata) {
	if r == nil {
		return
	}
	r.ImageDistributionMode = strings.TrimSpace(meta.Mode)
	r.ImageDigest = strings.TrimSpace(meta.Digest)
	r.ImageRegistryRef = strings.TrimSpace(meta.RegistryRef)
	r.ImageVerifiedAt = meta.VerifiedAt
}

func (r CreateSandboxRequest) ShouldRecreateOnFailover() bool {
	return r.Failover != nil && r.Failover.ShouldRecreate()
}

type ResizeSandboxRequest struct {
	CPU      float64 `json:"cpu"`
	MemoryMB int     `json:"memory_mb"`
	DiskGB   int     `json:"disk_gb"`
}

type Sandbox struct {
	ID              string            `json:"id"`
	Image           string            `json:"image"`
	Status          SandboxStatus     `json:"status"`
	PublicURL       string            `json:"public_url"`
	ContainerID     string            `json:"container_id,omitempty"`
	ContainerIP     string            `json:"container_ip,omitempty"`
	CPU             float64           `json:"cpu"`
	MemoryMB        int               `json:"memory_mb"`
	DiskGB          int               `json:"disk_gb"`
	OSUser          string            `json:"os_user"`
	Env             map[string]string `json:"env,omitempty"`
	NetworkBlockAll bool              `json:"network_block_all"`
	ToolboxEnabled  bool              `json:"toolbox_enabled"`
	ToolboxToken    string            `json:"-"`
	// CreateRequestDigest is the keyed digest of the request an
	// Idempotency-Key create was made with (CreateSandboxRequest's current
	// one). Stored in sandbox_create_digests, never on the wire.
	CreateRequestDigest string `json:"-"`
	// AuditIncarnationID scopes retained audit evidence to this exact sandbox
	// lifecycle. It is persisted in sandbox_audit_acl, not on the sandbox row,
	// and never crosses the public API or Raft recovery payload.
	AuditIncarnationID string `json:"-"`
	// ToolboxTokenSealed is the at-rest representation used by the store when
	// toolbox-token sealing is enabled. It never crosses API or Raft payloads.
	ToolboxTokenSealed []byte        `json:"-"`
	SSHPublicKey       string        `json:"ssh_public_key,omitempty"`
	ExposedPorts       []ExposedPort `json:"exposed_ports,omitempty"`
	CreatedAt          time.Time     `json:"created_at"`
	UpdatedAt          time.Time     `json:"updated_at"`
	LastActiveAt       time.Time     `json:"last_active_at"`
	LastError          string        `json:"last_error,omitempty"`
	// StatusReason says why the sandbox is in its current status, one of the
	// StatusReason* values. Empty when a call simply created or started it.
	// The store writes it only with a status change (or through a targeted
	// update), so a whole-row write from an older read cannot undo it.
	StatusReason string `json:"status_reason,omitempty"`
	// ExitCode is the exit code behind out_of_memory, crashed,
	// program_exited and restarted; nil for every other reason.
	ExitCode *int `json:"exit_code,omitempty"`
	// RestartFailures, RestartAt and LastRestartedAt are the restart-on-
	// failure backoff state (L1): consecutive failures, when the pending
	// restart is due (nil when none is pending), and when the last restart
	// ran. Stored so a daemon restart keeps the backoff; never on the wire.
	RestartFailures int        `json:"-"`
	RestartAt       *time.Time `json:"-"`
	LastRestartedAt *time.Time `json:"-"`
	// ProgramExitedAt is when the main program ended, as the lifecycle
	// sweep recorded it from toolboxd (L5); nil while it runs, and cleared
	// when the sandbox starts again. destroy_after_exit_for counts from it.
	ProgramExitedAt *time.Time `json:"-"`
	// TokensNotBefore is the unix second before which a sandbox token for
	// this sandbox is refused (pkg/sandboxtoken): set by a revoke and when
	// a row is created, 0 when neither ever happened. It lives only in the
	// owner node's row, never on the wire or in Raft.
	TokensNotBefore int64 `json:"-"`
	// RunGeneration says which run of the sandbox this row was read in: the
	// store adds one each time the sandbox starts. A main-program exit is
	// stored only for the run it was read from. Never on the wire.
	RunGeneration int64 `json:"-"`
	// RollbackPending marks a sandbox whose create the client was told
	// failed but whose rollback could not finish (a cluster create whose
	// rollback destroy needed a Raft leader that was not there). The
	// ownership replay never publishes such a row and reconcile keeps
	// destroying it. Set once, by the rollback; never on the wire or in Raft.
	RollbackPending  bool      `json:"-"`
	ContainerCommand []string  `json:"container_command,omitempty"`
	Lifecycle        Lifecycle `json:"lifecycle"`
	Failover         *Failover `json:"failover,omitempty"`
	// FailoverReady is set on Get/List when failover.policy=recreate: true iff
	// the secret holder count meets HA (owner + ≥1 backup) or the recipient
	// set is single-node (len≤1). Omitted for non-recreate sandboxes.
	FailoverReady *bool `json:"failover_ready,omitempty"`
	// Name is the optional identifier set at create time, unique per owner
	// (see CreateSandboxRequest.Name). Empty when the sandbox was created
	// without one (the common path on /v1 today).
	Name string `json:"name,omitempty"`
	// Tags is the optional key/value bag set at create time. Facades use it
	// for label-style metadata (Daytona labels, E2B metadata) but the field
	// is facade-agnostic — anything that wants attribute-tagged sandboxes
	// can write here.
	Tags map[string]string `json:"tags,omitempty"`
	// Runtime is the container runtime this sandbox uses (one of "docker",
	// "gvisor", or "kata"). Pre-migration rows carry "" and resolve to the
	// host default at start time; new sandboxes always store the resolved
	// value so the choice cannot drift across host restarts.
	Runtime string `json:"runtime"`
	// Engine is the host-level container engine that owns this sandbox's
	// lifecycle (dockerd or native containerd). Pre-migration rows carry ""
	// and resolve to docker so flipping SB_CONTAINER_ENGINE does not strand
	// existing sandboxes on the wrong driver.
	Engine string `json:"engine,omitempty"`
	// Backend is the hardware a VM runtime runs on: the feature table's
	// backend for Runtime (RuntimeBackend), "kvm" for firecracker. Empty for
	// a runtime that is not a VM. Not stored: it follows from Runtime, so
	// the store fills it on every read and a row older than the field has it.
	Backend string `json:"backend,omitempty"`
	// Warm is how the create that made this sandbox started: WarmPoolKindSnapshot
	// (a Firecracker VM the warm pool had already restored), WarmPoolKindParked
	// (a container, WASM worker or workerd host started ahead of time) or
	// WarmPoolKindNone (everything started for this create). The same signal
	// the create metrics count as warm or cold. Stored with the row, so a
	// replayed create and a later read report what the first create did.
	// Empty on a row made before the field. A move to another node: a
	// Firecracker sandbox keeps the value its create recorded (its row comes
	// over in the move bundle); a gVisor sandbox moved with its memory
	// records how it was rebuilt there (the rebuild is a create); a WASM
	// sandbox moved, or a durable WASM sandbox recreated after its node
	// failed, saves none (a fresh row with no create behind it).
	Warm string `json:"warm,omitempty"`
	// GPUs is the GPU configuration this sandbox was created with. Nil means
	// no GPU was requested.
	GPUs *GPURequest `json:"gpus,omitempty"`
	// RegistryAuthSealed is the AES-GCM-encrypted JSON of the original
	// RegistryAuth supplied at create time, or nil/empty when the sandbox
	// pulled from a public registry. Persisted so cluster failover can hand
	// the credentials back to the new owner's docker pull. Never serialized
	// over the API — it is internal store ↔ service plumbing.
	RegistryAuthSealed []byte `json:"-"`
	// RegistryAuth is the transient, UNSEALED registry credential. It is never
	// persisted (no column) nor serialized (json:"-"); the service unseals
	// RegistryAuthSealed into it in-memory right before a WASM start/rehydrate
	// so a failover peer can re-pull a private oci:// module under the tenant's
	// identity (codex C4). Nil on the create/public path.
	RegistryAuth *RegistryAuth `json:"-"`
	// NetworkBytesIn / NetworkBytesOut are cumulative byte counters
	// maintained by the netstats poller. They survive container restarts —
	// a new veth resets in-memory baseline math but the persisted total is
	// preserved.
	NetworkBytesIn  int64 `json:"network_bytes_in"`
	NetworkBytesOut int64 `json:"network_bytes_out"`
	// NetworkBytesInLimit / NetworkBytesOutLimit are the caps the sandbox was
	// created or patched with. Zero = unlimited.
	NetworkBytesInLimit  int64 `json:"network_bytes_in_limit"`
	NetworkBytesOutLimit int64 `json:"network_bytes_out_limit"`
	// NetworkAllowOut / NetworkDenyOut are the egress policy the sandbox was
	// created with, persisted so the start and reconcile paths can reinstall
	// the rules after a restart (parity with NetworkBlockAll). Both may be set:
	// allow-wins precedence (plans/egress-domain-filtering.md D4).
	NetworkAllowOut []string `json:"network_allow_out,omitempty"`
	NetworkDenyOut  []string `json:"network_deny_out,omitempty"`
	// EgressProfiles are the profiles this sandbox references, and
	// EgressProfilesApplied the generation of each that is live, so a caller
	// can see when a profile update has reached it. On the stored row
	// NetworkAllowOut is the effective list (inline entries plus every
	// profile's), which is what enforcement reads; API responses show the
	// inline list instead.
	EgressProfiles        []string           `json:"egress_profiles,omitempty"`
	EgressProfilesApplied []EgressProfileRef `json:"egress_profiles_applied,omitempty"`
	// NetworkEgressMode is "learn" for a sandbox recording its egress, and
	// empty (enforce) otherwise.
	NetworkEgressMode string `json:"network_egress_mode,omitempty"`
	// NetworkEgressRules are the sandbox's method and path rules (P3-1).
	NetworkEgressRules []EgressRule `json:"network_egress_rules,omitempty"`
	// EgressStatus is the hostname-egress state on GET for a sandbox whose
	// policy needs the egress gateway: "active", "held" (attach failed or the
	// stored policy is invalid; no egress until it attaches) or
	// "unavailable" (the gateway is down or lost its table). "unenforced" is
	// any egress policy on a runtime whose host firewall is off on this node
	// (SB_ENABLE_NETWORK_RULES=false): nothing filters the sandbox's traffic.
	// Empty for every other sandbox, and on list responses
	// (plans/egress-domain-filtering.md D16). Response-only: never stored.
	EgressStatus string `json:"egress_status,omitempty"`
	// AllowPublicTraffic is whether the sandbox currently has a public route:
	// only true is public. It starts as the create-time flag and the first
	// ExposePort sets it to true (enableSandboxPublicTraffic), so nil and
	// false behave the same. Persisted so the state survives restarts.
	AllowPublicTraffic *bool `json:"allow_public_traffic,omitempty"`
	// MaskRequestHost mirrors the create-time flag: the value the ingress layer
	// rewrites the upstream Host header to for exposed HTTP ports. Persisted so
	// the direct Caddy route (baked at install time) and the serverless wake
	// proxy (read per request) agree on the same value after a restart.
	MaskRequestHost string `json:"mask_request_host,omitempty"`
	// NetworkQuotaExceeded reflects whether either lifetime byte counter has
	// crossed its limit. The reconcile loop installs DROP rules when this is
	// true; clearing requires raising the limit (or zeroing it for unlimited).
	NetworkQuotaExceeded bool `json:"network_quota_exceeded"`
	// NetworkQuotaExceededAt is the wall-clock time the limit was first
	// observed crossed. Nil while under quota.
	NetworkQuotaExceededAt *time.Time `json:"network_quota_exceeded_at,omitempty"`
	// AutoImportPending is set by the post-pull auto-import path when the
	// AOCR ImportAPI call failed. A background reconciler walks rows with
	// this flag and re-tries the import; once the import succeeds the flag
	// is cleared and the create spec's ImageDistributionMode flips to
	// `aocr_imported`. The flag is local-node bookkeeping — it is not
	// replicated via Raft, since each owner gets one opportunistic shot
	// at the import per pull.
	AutoImportPending bool `json:"-"`
	// WakeArmed indicates the sandbox is currently in the stopped state
	// because of a lifecycle-driven idle timeout or an involuntary exit
	// while Lifecycle.Serverless was true. Wake-aware control-plane proxies
	// transparently start the sandbox on the next inbound request when this
	// is set. Cleared on manual StopSandbox and after a successful wake.
	// Internal-only bookkeeping; never exposed over the wire.
	WakeArmed bool `json:"-"`
	// ConversionRestore is what a stopped sandbox's snapshot format
	// conversion puts back when it stops the sandbox again (the
	// conversion_restore column; plans/firecracker-v1.18-kvm.md D10). Set
	// only while one runs; nil otherwise. Local to the node like WakeArmed:
	// never on the wire, and never carried by a move.
	ConversionRestore *ConversionRestore `json:"-"`
	// CustomDomains carries the per-hostname rows for any operator-attached
	// public hostnames. Status is server-managed (pending_dns → issuing →
	// ready / failed). Nil when the sandbox has no custom domains.
	CustomDomains []CustomDomain `json:"custom_domains,omitempty"`
	// TemplateID records the Firecracker template this sandbox was created
	// from, when one was supplied. Empty for Docker sandboxes and for
	// Firecracker sandboxes built from an ad-hoc Image. The Phase 2 template
	// GC reads this column via IsTemplateReferenced to decide whether a
	// template is still in use; the firecracker driver also reads it on
	// recreate so failover stays on the same rootfs.
	TemplateID string `json:"template_id,omitempty"`
	// OverlaySizeGB is the size of the per-sandbox writable overlay
	// drive (virtio-blk at /dev/vdb), echoed back from the create
	// request so callers can confirm what was provisioned. Zero means
	// no overlay was attached. Persisted because the runtime cleanup
	// path needs to know whether overlay.ext4 was allocated in the
	// per-sandbox runDir.
	OverlaySizeGB int `json:"overlay_size_gb,omitempty"`
	// OwnerRef is the account key this sandbox is attributed to, resolved by
	// the optional fleet control plane from a user token at create time.
	// Empty means operator/PAT-created (the only possibility on the
	// open-source build). Owner scoping uses it to fence user tokens to their
	// own sandboxes; the PAT bypasses scoping. Never exposed over the wire —
	// it is internal attribution, not caller-facing.
	OwnerRef string `json:"-"`
	// FleetSuspended marks a sandbox that was stopped by a fleet standing
	// directive (suspend), as opposed to a user/operator stop. Recovery
	// restarts exactly the sandboxes carrying this marker, then clears it.
	// Internal-only bookkeeping.
	FleetSuspended bool `json:"-"`
	// Durability is the survival class this sandbox was created with. Empty
	// on pre-migration rows resolves to passivatable at read time.
	Durability string `json:"durability,omitempty"`
	// ModuleRef is the WASM module reference when runtime=wasm.
	ModuleRef string `json:"module_ref,omitempty"`
	// ModuleDigest is the sha256 hex digest of the resolved .wasm bytes.
	ModuleDigest string `json:"module_digest,omitempty"`
	// CheckpointPath points at a local §4.8.1 mem.snap directory when status
	// is passivated. Internal-only; not exposed over the wire.
	CheckpointPath string `json:"-"`
	// CloneGeneration is the §4.8 fencing token for checkpoint/clone writes.
	CloneGeneration string `json:"-"`
	// WasmRegistryRef is the AOCR ref for the last pushed durable checkpoint.
	WasmRegistryRef string `json:"-"`
	// WasmRegistryDigest is the manifest digest from the last AOCR push.
	WasmRegistryDigest string `json:"-"`
	// TenantID is the isolate-group key this sandbox was created under
	// (runtime=isolate only; empty for other runtimes and when the group key
	// fell back to the authenticated identity). Persisted so restart
	// reconcile and cluster failover rebuild the same per-tenant group
	// process the security posture is stated in terms of
	// (plans/isolate-runtime.md §2.1).
	TenantID string `json:"tenant_id,omitempty"`
	// Identity is the sandbox's cloud identity, when it was created with
	// one (plans/sandbox-cloud-identity.md). It never carries the token.
	Identity *SandboxIdentity `json:"identity,omitempty"`
	// Confidential is set on a sandbox that runs as a confidential guest:
	// the profile its create got. Only the create writes it, with the row;
	// any path that carries the row to another node carries it unchanged.
	// Nil for any other sandbox and for a row made before the field.
	Confidential *SandboxConfidential `json:"confidential,omitempty"`
}

// ModuleRefForCreate returns the WASM module reference from a create request.
func ModuleRefForCreate(req CreateSandboxRequest) string {
	if ref := strings.TrimSpace(req.ModuleRef); ref != "" {
		return ref
	}
	return strings.TrimSpace(req.Image)
}

// NetworkUsage is the response shape for GET /v1/sandboxes/{id}/network/usage.
// BytesInLimit / BytesOutLimit zero means unlimited.
type NetworkUsage struct {
	SandboxID       string     `json:"sandbox_id"`
	BytesIn         int64      `json:"bytes_in"`
	BytesOut        int64      `json:"bytes_out"`
	BytesInLimit    int64      `json:"bytes_in_limit"`
	BytesOutLimit   int64      `json:"bytes_out_limit"`
	QuotaExceeded   bool       `json:"quota_exceeded"`
	QuotaExceededAt *time.Time `json:"quota_exceeded_at,omitempty"`
	// LastSampledAt is omitted until the netstats poller has produced at
	// least one sample. Pointer + omitempty so we don't serialize the zero
	// time as "0001-01-01T00:00:00Z" before the first tick.
	LastSampledAt *time.Time `json:"last_sampled_at,omitempty"`
}

// UpdateNetworkLimitsRequest is the body for PATCH /v1/sandboxes/{id}/network/limits.
// NetworkPolicyRequest is PUT /v1/sandboxes/{id}/network/policy
// (plans/egress-domain-filtering.md §5.8): a full replace of the sandbox's
// egress policy, with the same fields and rules as create. Sending the same
// body twice is a no-op.
type NetworkPolicyRequest struct {
	NetworkBlockAll bool     `json:"network_block_all"`
	NetworkAllowOut []string `json:"network_allow_out"`
	NetworkDenyOut  []string `json:"network_deny_out"`
	EgressProfiles  []string `json:"egress_profiles"`
	// NetworkEgressMode is "enforce" (empty means the same) or "learn".
	NetworkEgressMode string `json:"network_egress_mode,omitempty"`
	// NetworkEgressRules replaces the method and path rules. Adding an
	// inspect rule needs a sandbox created with one (409 otherwise).
	NetworkEgressRules []EgressRule `json:"network_egress_rules,omitempty"`
}

// NetworkPolicy is the effective egress policy a PUT leaves in force. A 2xx
// means it is stored, replicated in a cluster, and live on a running
// sandbox. EgressStatus is set for a container sandbox in gateway mode, as
// on GET; "unenforced" there means the node's host firewall is off and the
// policy was accepted only under SB_ALLOW_UNENFORCED_NETWORK_POLICY.
type NetworkPolicy struct {
	NetworkBlockAll bool     `json:"network_block_all"`
	NetworkAllowOut []string `json:"network_allow_out"`
	NetworkDenyOut  []string `json:"network_deny_out"`
	EgressProfiles  []string `json:"egress_profiles"`
	// NetworkEgressMode is "enforce" or "learn".
	NetworkEgressMode  string       `json:"network_egress_mode"`
	NetworkEgressRules []EgressRule `json:"network_egress_rules,omitempty"`
	// EffectiveHostnameCount counts the hostname entries in force: inline
	// plus every referenced profile's (at most 1024).
	EffectiveHostnameCount int    `json:"effective_hostname_count"`
	EgressStatus           string `json:"egress_status,omitempty"`
}

// EgressRule is one method and path rule (plans/egress-domain-filtering.md
// §5.9, P3-1). Rules for one host are alternatives: a request to a ruled
// host passes when some rule admits its method and path, and is refused
// with 403 otherwise. A host no rule names keeps its allow-list decision.
type EgressRule struct {
	// Host is an exact name or "*." wildcard the allow list already admits.
	Host string `json:"host"`
	// Ports is [80] by default, or [443] with Inspect; only 80 and 443.
	Ports []uint16 `json:"ports,omitempty"`
	// Methods are exact, upper case; empty allows any.
	Methods []string `json:"methods,omitempty"`
	// Paths are globs: "*" within a segment, "**" as a whole segment for
	// any number of them; empty allows any.
	Paths []string `json:"paths,omitempty"`
	// Inspect terminates TLS on 443 with the node's CA so requests can be
	// checked, and makes the gateway require Host to equal the SNI.
	Inspect bool `json:"inspect,omitempty"`
	// Inject replaces a header on the requests this rule allows with a
	// secret from the sandbox's own env, which the sandbox itself only
	// sees as a placeholder (P3-2). Needs Inspect.
	Inject *EgressInject `json:"inject,omitempty"`
	// Binaries limits the rule to connections opened by these executables
	// (absolute paths inside the sandbox; an interpreter's script counts),
	// on runc sandboxes only (P3-3). A rule with only binaries decides
	// whole connections, on any port the allow list opens.
	Binaries []string `json:"binaries,omitempty"`
}

// EgressInject is a rule's credential injection (plans/egress-domain-
// filtering.md §5.9, P3-2).
type EgressInject struct {
	// Header is replaced, never added to or substituted inside bodies.
	Header string `json:"header"`
	// SecretRef is "env:<KEY>": a key in the sandbox's env, withheld from
	// the sandbox (it gets "aerolvm-placeholder:<KEY>") and handed to the
	// egress gateway instead. Rotating it means recreating the sandbox.
	SecretRef string `json:"secret_ref"`
}

// Egress modes (NetworkEgressMode).
const (
	NetworkEgressModeEnforce = "enforce"
	NetworkEgressModeLearn   = "learn"
)

// NetworkLearned is GET /v1/sandboxes/{id}/network/learned: what a sandbox
// reached while in learn mode, and the allow list that would have allowed
// it. Exactly one of SuggestedAllowOut and SuggestedProfile holds the list:
// the inline list when it fits 64 hostnames, a profile body otherwise.
// Truncated means recording stopped at the cap.
type NetworkLearned struct {
	Mode              string                `json:"mode"`
	Truncated         bool                  `json:"truncated"`
	Entries           []NetworkLearnedEntry `json:"entries"`
	CIDRs             []string              `json:"cidrs"`
	SuggestedAllowOut []string              `json:"suggested_allow_out"`
	SuggestedProfile  *EgressProfileRequest `json:"suggested_profile"`
}

// NetworkLearnedEntry is one destination a learn-mode sandbox reached.
type NetworkLearnedEntry struct {
	Host      string    `json:"host"`
	Ports     []uint16  `json:"ports"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Hits      uint64    `json:"hits"`
}

// EgressProfile is a named allowlist sandboxes reference by name
// (plans/egress-domain-filtering.md D21). Profiles are owner-scoped like
// sandbox names; Generation goes up by one on every change.
type EgressProfile struct {
	Name        string    `json:"name"`
	AllowOut    []string  `json:"allow_out"`
	Description string    `json:"description,omitempty"`
	Generation  int64     `json:"generation"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// EgressProfileRequest is the body of PUT /v1/egress-profiles/{name}, a full
// replace: the same body twice is a no-op.
type EgressProfileRequest struct {
	AllowOut    []string `json:"allow_out"`
	Description string   `json:"description,omitempty"`
}

// EgressProfileList is one page of GET /v1/egress-profiles.
type EgressProfileList struct {
	Profiles   []EgressProfile `json:"profiles"`
	NextCursor string          `json:"next_cursor,omitempty"`
}

// EgressProfileRef is a profile and the generation of it a sandbox has live.
type EgressProfileRef struct {
	Name       string `json:"name"`
	Generation int64  `json:"generation"`
}

// ErrorCodeEgressSpecCommitFailed is returned (503) when a policy update
// could not be committed to the cluster's replicated spec; nothing changed.
const ErrorCodeEgressSpecCommitFailed = "spec_commit_failed"

// ErrorCodeEgressApplyFailedHeld is returned (503) when a policy update is
// stored but could not be made live; a container sandbox is held without
// egress until a retry (the PUT is idempotent) or the reconcile pass
// applies it.
const ErrorCodeEgressApplyFailedHeld = "apply_failed_held"

// ErrorCodeEgressProfileInUse is a profile DELETE while sandboxes reference it.
const ErrorCodeEgressProfileInUse = "egress_profile_in_use"

// ErrorCodeEgressProfileCapExceeded is a profile PUT that would push a
// referencing sandbox past the 1024-hostname union cap.
const ErrorCodeEgressProfileCapExceeded = "egress_profile_cap_exceeded"

// NetworkPolicyCheckRequest is POST /v1/network/policy/check: would a sandbox
// created with these egress fields reach Destination? Destination is "host",
// "host:port", "IP" or "IP:port"; a bare host is checked as the web ports.
// No sandbox is involved (plans/egress-domain-filtering.md P2-9, CEO D5).
type NetworkPolicyCheckRequest struct {
	NetworkBlockAll bool     `json:"network_block_all,omitempty"`
	NetworkAllowOut []string `json:"network_allow_out,omitempty"`
	NetworkDenyOut  []string `json:"network_deny_out,omitempty"`
	Destination     string   `json:"destination"`
}

// NetworkPolicyCheckResponse answers a policy check. MatchedRule is the entry
// that decided, "" when the default verdict did. The check does not resolve
// DNS, so deny CIDRs that a hostname's address would hit at connect time are
// not evaluated. OutsideCeiling names the first allow entry outside this
// deployment's operator ceiling (a create with it would get 400).
type NetworkPolicyCheckResponse struct {
	Allowed        bool   `json:"allowed"`
	MatchedRule    string `json:"matched_rule"`
	DefaultVerdict string `json:"default_verdict"`
	OutsideCeiling string `json:"outside_ceiling,omitempty"`
}

// Each field is a pointer so the handler can distinguish "leave alone" (nil)
// from "set to unlimited" (pointer to zero). Negative values are rejected at
// the service layer.
type UpdateNetworkLimitsRequest struct {
	NetworkBytesInLimit  *int64 `json:"network_bytes_in_limit,omitempty"`
	NetworkBytesOutLimit *int64 `json:"network_bytes_out_limit,omitempty"`
}

// CreateSandboxResponse is what the API returns from POST /v1/sandboxes.
// SSHPrivateKey is generated server-side per sandbox and returned exactly once
// — it is never persisted and never returned again. The corresponding public
// key is stored on the sandbox record and is the only key authorized to SSH
// into that sandbox.
//
// Replayed is server-side only: the create found a sandbox an earlier create
// of the same ID made and answered with it. A caller that rolls a failed
// create back must not roll back a replay — the sandbox is the earlier
// create's, not this request's.
type CreateSandboxResponse struct {
	Sandbox
	SSHPrivateKey string `json:"ssh_private_key,omitempty"`
	Replayed      bool   `json:"-"`
}

// CreateSandboxSnapshotRequest creates a reusable local image snapshot from an
// existing sandbox container. Name is the image reference callers can later
// pass back into CreateSandboxRequest.Image.
type CreateSandboxSnapshotRequest struct {
	Name string `json:"name"`
	// AllowPause says whether the snapshot may pause a running sandbox.
	// Omitted or true: a running sandbox is paused for the copy (Docker
	// pauses the container while it commits it; Firecracker holds the
	// guest's disk writes while it copies the disk) and keeps running
	// afterwards. False: a sandbox that is not stopped is refused with
	// ErrSnapshotSourceNotReady (409) instead, for workloads that must never
	// stall. A stopped sandbox needs no pause either way.
	AllowPause *bool `json:"allow_pause,omitempty"`
}

// SandboxSnapshot is the persisted metadata for a committed sandbox image.
// Image is the reusable image reference; ImageID is the content-addressed
// Docker image ID returned by the runtime after the commit succeeds.
//
// Two creation paths populate this row:
//
//  1. Snapshot-of-a-running-sandbox (legacy) — SourceSandboxID is set,
//     resource fields stay zero, the image is committed by the runtime.
//  2. Snapshot-from-image (Daytona facade) — SourceSandboxID is empty,
//     resource fields and Entrypoint reflect the caller's create payload,
//     and Image is either the caller-supplied imageName or a freshly built
//     tag from a buildInfo Dockerfile.
type SandboxSnapshot struct {
	Name            string    `json:"name"`
	Image           string    `json:"image"`
	ImageID         string    `json:"image_id,omitempty"`
	SourceSandboxID string    `json:"source_sandbox_id"`
	CreatedAt       time.Time `json:"created_at"`
	// Image distribution metadata is the snapshot-level placement contract.
	// Local-only snapshots may be started only on the node whose Docker image
	// store contains Image; external_registry/aocr snapshots may be placed on
	// any worker that can pull RegistryRef/Image.
	ImageDistributionMode string     `json:"image_distribution_mode,omitempty"`
	ImageDigest           string     `json:"image_digest,omitempty"`
	ImageRegistryRef      string     `json:"image_registry_ref,omitempty"`
	ImageVerifiedAt       *time.Time `json:"image_verified_at,omitempty"`

	// Entrypoint is the optional command override the caller wants the
	// runtime to use when starting a sandbox from this snapshot.
	Entrypoint []string `json:"entrypoint,omitempty"`
	// RegionID echoes the region the caller requested when creating the
	// snapshot. The facade persists this verbatim for read-back; region
	// routing itself is not yet wired through the daemon.
	RegionID string `json:"region_id,omitempty"`
	// CPU / MemoryMB / DiskGB / GPU mirror the resource hints the caller
	// supplied on create — surfaced back to clients that poll the snapshot
	// after creation.
	CPU      float64 `json:"cpu,omitempty"`
	MemoryMB int     `json:"memory_mb,omitempty"`
	DiskGB   int     `json:"disk_gb,omitempty"`
	GPU      float64 `json:"gpu,omitempty"`

	// PushState reflects the AOCR-push lifecycle for this snapshot. See the
	// SnapshotPushState* constants above. When push is disabled (or the image
	// already lives in a remote registry) this is "active" from the moment
	// the row is inserted, matching pre-feature behavior. Otherwise it
	// transitions pending → pushing → active|error, and the cluster placement
	// path treats the snapshot as locally-pinned until it hits "active".
	PushState string `json:"push_state,omitempty"`
	// PushError is populated only when PushState is "error" — the last error
	// the reconciler saw, surfaced to the Daytona facade's errorReason field.
	PushError string `json:"push_error,omitempty"`
	// OwnerRef is the account the snapshot belongs to, with the same meaning
	// and scoping rule as Sandbox.OwnerRef. It lives on the snapshot because
	// a snapshot outlives the sandbox it was taken from: once the source is
	// destroyed there is nothing else left to check ownership against. Never
	// exposed over the wire.
	OwnerRef string `json:"-"`
}

func (s SandboxSnapshot) ImageDistribution() ImageDistributionMetadata {
	return ImageDistributionMetadata{
		Mode:        s.ImageDistributionMode,
		Digest:      s.ImageDigest,
		RegistryRef: s.ImageRegistryRef,
		VerifiedAt:  s.ImageVerifiedAt,
	}
}

func (s *SandboxSnapshot) ApplyImageDistribution(meta ImageDistributionMetadata) {
	if s == nil {
		return
	}
	s.ImageDistributionMode = strings.TrimSpace(meta.Mode)
	s.ImageDigest = strings.TrimSpace(meta.Digest)
	s.ImageRegistryRef = strings.TrimSpace(meta.RegistryRef)
	s.ImageVerifiedAt = meta.VerifiedAt
}

// ExposePortRequest is the optional JSON body for POST /v1/sandboxes/{id}/ports/{port}.
// Empty body or empty Protocol falls back to "http" — the historical default —
// so old SDK callers keep working unchanged.
type ExposePortRequest struct {
	Protocol string `json:"protocol,omitempty"`
	// Visibility is "public" (anyone with the URL) or "token" (the URL needs
	// a sandbox token for this port, A2). Omitted, a new exposure is public
	// and a re-expose keeps the visibility it has: only an explicit value
	// changes it, so an older client's retry can never open a gated port.
	Visibility string `json:"visibility,omitempty"`
}

// ExposePortResponse is the JSON body returned by POST /v1/sandboxes/{id}/ports/{port}.
// Protocol is the canonical value the daemon picked ("http", "tcp", or "tls"),
// PublicURL is the dialable URL for the exposure, and Host/HostPort are populated
// only on the raw-TCP path so SDKs can hand them to native protocol clients
// without parsing tcp://host:port out of PublicURL.
type ExposePortResponse struct {
	Protocol  string `json:"protocol"`
	PublicURL string `json:"public_url"`
	Host      string `json:"host,omitempty"`
	HostPort  int    `json:"host_port,omitempty"`
	// Visibility is set only for a token-gated port ("token"); a public
	// port leaves it out, so the body is what it was before A2.
	Visibility string `json:"visibility,omitempty"`
}

type ExposedPort struct {
	SandboxID string `json:"sandbox_id"`
	Port      int    `json:"port"`
	// Protocol is one of "http" (default — Caddy HTTP reverse proxy), "tcp"
	// (caddy-l4 listener bound to HostPort, raw TCP forward to the container),
	// or "tls" (caddy-l4 SNI route on the shared TLS listener). Pre-migration
	// rows carry "http" via the column default.
	Protocol string `json:"protocol"`
	// HostPort is the parent-host TCP listener allocated for protocol="tcp"
	// from the configured pool (default [22000, 23000]). Zero for http/tls
	// modes, which don't reserve a per-exposure host port.
	HostPort  int       `json:"host_port,omitempty"`
	PublicURL string    `json:"public_url"`
	CreatedAt time.Time `json:"created_at"`
	// Visibility is "token" for a port whose public URL needs a sandbox
	// token; empty (public) otherwise. Stored as "public" for every row
	// written before A2 (the column default).
	Visibility string `json:"visibility,omitempty"`
}

// Exposed port visibilities (A2). Public is the default and the meaning of
// every row from before visibility existed.
const (
	ExposedPortVisibilityPublic = "public"
	ExposedPortVisibilityToken  = "token"
)

// ValidExposedPortVisibility checks a requested visibility. "" stays "" (the
// caller asked for no change); anything else must be public or token.
func ValidExposedPortVisibility(value string) (string, error) {
	switch value {
	case "", ExposedPortVisibilityPublic, ExposedPortVisibilityToken:
		return value, nil
	default:
		return "", fmt.Errorf("invalid port visibility %q (allowed: %s, %s)", value, ExposedPortVisibilityPublic, ExposedPortVisibilityToken)
	}
}

// TokenGated reports whether the exposure's public URL needs a sandbox token.
func (p ExposedPort) TokenGated() bool { return p.Visibility == ExposedPortVisibilityToken }

// Exposed port protocols. http is the original behavior (Caddy HTTP reverse
// proxy); tcp and tls are the caddy-l4 paths added with the L4 work.
const (
	ExposedPortProtocolHTTP = "http"
	ExposedPortProtocolTCP  = "tcp"
	ExposedPortProtocolTLS  = "tls"
)

// ValidExposedPortProtocol normalizes "" to http (the historical default) and
// rejects unknown values. Any caller that surfaces user input must run it
// through this before persistence.
func ValidExposedPortProtocol(value string) (string, error) {
	switch value {
	case "", ExposedPortProtocolHTTP:
		return ExposedPortProtocolHTTP, nil
	case ExposedPortProtocolTCP:
		return ExposedPortProtocolTCP, nil
	case ExposedPortProtocolTLS:
		return ExposedPortProtocolTLS, nil
	default:
		return "", fmt.Errorf("invalid port protocol %q (allowed: %s, %s, %s)", value, ExposedPortProtocolHTTP, ExposedPortProtocolTCP, ExposedPortProtocolTLS)
	}
}

type HealthStatus struct {
	Status          string `json:"status"`
	Sandboxes       int    `json:"sandboxes"`
	Docker          string `json:"docker"`
	Caddy           string `json:"caddy"`
	Firecracker     string `json:"firecracker,omitempty"`
	Wasm            string `json:"wasm,omitempty"`
	Isolate         string `json:"isolate,omitempty"`
	SSHGateway      string `json:"ssh_gateway"`
	ClusterTopology string `json:"cluster_topology,omitempty"`
	ClusterNodes    int    `json:"cluster_nodes,omitempty"`
	// KeyCustody is "revoked" while the customer's key store has revoked
	// the server key and the node has stopped processing their data;
	// otherwise empty (plans/customer-key-custody.md §10).
	KeyCustody string `json:"key_custody,omitempty"`
	// ClusterLink is a remote-mode node's link to its control cell
	// (SB_CLUSTER_ORCHESTRATOR=remote); nil on every other node. A down
	// link never changes Status, so liveness passes through a cut
	// (plans/managed-sandbox-plane.md §5.5).
	ClusterLink *ClusterLinkStatus `json:"cluster_link,omitempty"`
	// KeyRing is "insecure-shared" on an orchestrator node that listens
	// for links but keeps one shared key ring on the lab opt-out
	// (SB_CLUSTER_INSECURE_SHARED_RING), so it could open the data plane's
	// sealed data; otherwise empty (plans/managed-sandbox-plane.md 4a).
	KeyRing string `json:"key_ring,omitempty"`
	// RolePins is "insecure-none" on a remote gateway or worker that runs
	// with no role pins on the lab switch (SB_CLUSTER_INSECURE_NO_ROLE_PINS),
	// so it trusts any gateway or worker the orchestrator's CA signs;
	// otherwise empty.
	RolePins string `json:"role_pins,omitempty"`
	// DataRingWrapping is a digest of the wrapping a remote node on
	// Kubernetes starts its data ring from, when the operator manages it:
	// the operator counts the nodes on a rewrap's new wrapping with it. It
	// names no key; empty otherwise (plans/managed-sandbox-plane.md 4a.1).
	DataRingWrapping string `json:"data_ring_wrapping,omitempty"`
	// GatewaySigner is a remote cell's signer gateway's signing phase
	// ("ready", "no-secret", "waiting-for-cell", ...; internal/gatewaysigner
	// Phase); empty on every other node. A phase other than ready never
	// makes the node degraded: the metric aerolvm_gateway_signer and its
	// alert report it (plans/managed-sandbox-plane.md 4b).
	GatewaySigner string `json:"gateway_signer,omitempty"`
	// EdgeReport is what a remote data plane's gateway made of the edge
	// state report it sends its control cell (SB_CLUSTER_EDGE_REPORT_FILE,
	// #2268); nil on every other node. The operator reads it to say on the
	// AerolCluster when the cell refused a report. It never changes Status.
	EdgeReport *EdgeReportStatus `json:"edge_report,omitempty"`
	Version    string            `json:"version"`
}

// EdgeReportStatus is HealthStatus.EdgeReport. /health needs no token, so
// it says only the outcome's state and code (pkg/edgedns
// GatewayReport*, GatewayCode* and ErrCode*), and which report it is for:
// never the cell's reason, which can name what the cell's deny list
// holds, nor the report's addresses.
type EdgeReportStatus struct {
	// State is "waiting", "taken", "refused", "failed" or "bad_file".
	State string `json:"state"`
	Code  string `json:"code,omitempty"`
	// Report is a digest of the report file the outcome is for
	// (edgedns.ReportDigest); empty while there is none.
	Report string `json:"report,omitempty"`
}

// ClusterLinkStatus is HealthStatus.ClusterLink. /health needs no token,
// so it says only whether the link is up: no node, no session count, and
// no time of the last contact, which would tell anyone when a cut began
// (the window in which a token revoked during it still works). The detail
// is on /v1/metrics, which needs metrics.read:
// aerolvm_cluster_cell_link_up and aerolvm_cluster_link_sessions_open.
type ClusterLinkStatus struct {
	// State is "up" or "down".
	State string `json:"state"`
}

type ExecRequest struct {
	Command string `json:"command"`
	// Argv runs a program with these arguments instead of Command, with no
	// shell parsing in between: spaces, quotes, $ and ; reach the program
	// as written. It finds programs the same way Command does, including
	// what the login profile adds to PATH. Set Command or Argv, not both.
	// An agent older than Argv answers "command is required"; the SDKs
	// check /version (exec.argv) first.
	Argv           []string          `json:"argv,omitempty"`
	WorkDir        string            `json:"workdir,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
	// MaxStdoutBytes and MaxStderrBytes keep only the first N bytes of each
	// stream; toolboxd reads and drops the rest, so the command never blocks
	// on a full pipe. 0 means the caller sets no cap: sandboxd may fill in
	// the operator's default (SB_EXEC_OUTPUT_DEFAULT_BYTES), and toolboxd
	// still applies its own hard ceiling. An agent older than these fields
	// ignores them, so the SDKs check /version (exec.max_output_bytes) and
	// refuse rather than send them to it.
	MaxStdoutBytes int64 `json:"max_stdout_bytes,omitempty"`
	MaxStderrBytes int64 `json:"max_stderr_bytes,omitempty"`
}

type ExecResult struct {
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
	// TimedOut is true when the command ran past its timeout and toolboxd
	// killed its whole process group. A sandbox agent older than this field
	// never sets it.
	TimedOut bool `json:"timed_out,omitempty"`
	// StdoutTruncated and StderrTruncated report that the stream printed more
	// than its cap and only the first bytes are in Stdout or Stderr. One flag
	// per stream, because the caps are set per stream: a caller whose stdout
	// is complete can trust it even when noisy stderr was cut, and a single
	// flag would make it compare lengths, which fails when the output is
	// exactly the cap. Output a background job prints after the reply is
	// dropped (B2) and never sets them.
	StdoutTruncated bool `json:"stdout_truncated,omitempty"`
	StderrTruncated bool `json:"stderr_truncated,omitempty"`
	// Signal names the signal that ended the process toolboxd started, such
	// as "SIGKILL" (a timeout) or "SIGSEGV"; empty when it exited on its
	// own. ExitCode stays -1 then, as before this field; the shell
	// convention for the same end is 128 + the signal's number (137 for
	// SIGKILL). A command run by a shell that outlives it reports the
	// shell's 128+n exit code and no signal. Response-only: an older agent
	// leaves it out.
	Signal string `json:"signal,omitempty"`
}

type ErrorResponse struct {
	Error string `json:"error"`
	// Code is an optional stable identifier for errors a client is expected
	// to act on programmatically (retry, re-upload, ...). Absent for errors
	// that are only ever shown to a person.
	Code string `json:"code,omitempty"`
	// Reason is the standard refusal reason on a 401 for an avm_ token or a
	// JWT (expired, not_yet_valid, wrong_audience, ...; plans/
	// identity-and-access.md D17), mirrored in the RFC 6750 WWW-Authenticate
	// error_description. On a 403 for a verified OIDC token that matched no
	// role binding it is no_binding or group_overage (design review DR8).
	// Absent on every other error, including the operator token's 401, so
	// those bodies are byte for byte unchanged.
	Reason string `json:"reason,omitempty"`
	// RequiredPermission and Role are set only on a 403 for an avm_ token or
	// an OIDC caller (plans/identity-and-access.md §5.3, D9): the permission
	// the route needs and the role the caller holds; Error carries the hint.
	// Absent for the operator token and managed callers, so their 403 bodies
	// are byte for byte unchanged.
	RequiredPermission string `json:"required_permission,omitempty"`
	Role               string `json:"role,omitempty"`
	// Issuer, Name and Groups are set only on the "no binding" 403 (Reason
	// no_binding or group_overage): the identity-file name of the issuer
	// the caller signed in through, the caller's display name, and the
	// groups the caller's token carried (none on group_overage). All three
	// are the caller's own claims, so the dashboard and the CLI can show
	// what an admin needs to add a binding (D9, DR8).
	Issuer string   `json:"issuer,omitempty"`
	Name   string   `json:"name,omitempty"`
	Groups []string `json:"groups,omitempty"`
}

// WhoAmI is the body of GET /v1/whoami: the caller's own resolved identity
// (plans/identity-and-access.md §5.2). It only ever describes the caller.
type WhoAmI struct {
	Principal WhoAmIPrincipal `json:"principal"`
	// Role is viewer, runner, auditor, admin, or enrollment (a remote
	// cell's enrollment credential).
	Role string `json:"role"`
	// Team is "*" for a caller that acts on every team, the team name for a
	// team-bound credential, and absent for a managed account.
	Team string `json:"team,omitempty"`
	// ExpiresAt is when the presented credential stops working; absent for
	// one that does not expire (the operator token).
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// CreatedAt is when the presented credential was made; absent when
	// the credential does not say (only an API token does). With
	// ExpiresAt it gives the credential's life: the remote cell's operator
	// renews its enrollment credential at 2/3 of it (#2300).
	CreatedAt *time.Time `json:"created_at,omitempty"`
}

// WhoAmIPrincipal names who the caller is. ID is stable ("operator",
// "node:n3", "controlplane:<subject>", later "tok_…" or "oidc:<issuer>:<sub>");
// Name is for display only.
type WhoAmIPrincipal struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// ErrorCodeArtifactNodeUnavailable is returned (503) when an operation needs
// a node-bound artifact — a js-bundle or a node-built image — and the one
// worker holding it is not available. Such artifacts are single-copy; the
// recovery is to re-create the artifact (re-upload the bundle, rebuild the
// image), which yields a new node-bound ref.
const ErrorCodeArtifactNodeUnavailable = "artifact_node_unavailable"

// ErrorCodeNodeDeleted is on the 404 for a read of a node that `aerolvm
// delete node` removed (GET /v1/cluster/nodes/{id}): its deny record stands,
// so the node cannot come back under its old key, and the delete already
// handed what it owned to the rest of the cluster. The Kubernetes operator
// ends such a worker's decommission at once instead of waiting for its
// deadline. The status stays 404: older readers take it as "not a member".
const ErrorCodeNodeDeleted = "node_deleted"

// ErrorCodeEgressGatewayUnavailable is returned (503, with Retry-After) when
// a sandbox with hostname egress rules can't be filtered right now: the
// node's egress gateway is down, or in a cluster no node has a ready one
// (plans/egress-domain-filtering.md G7, CEO D20). Retrying is the recovery.
const ErrorCodeEgressGatewayUnavailable = "egress_gateway_unavailable"

// ErrorCodeEgressOperatorConfigInvalid is returned (503) for every create
// while the egress operator file is present but invalid at boot: the
// deployment's default egress policy is unknown, so creates fail closed
// (plans/egress-domain-filtering.md §5.10).
const ErrorCodeEgressOperatorConfigInvalid = "egress_operator_config_invalid"

// ErrorCodeIPv6FenceNotReady is returned (503, with Retry-After) for a
// container or Firecracker create while this node's IPv6 fence, which keeps
// IPv6 off the sandbox bridges and TAPs, is not installed for that runtime;
// the node retries it every few seconds.
const ErrorCodeIPv6FenceNotReady = "ipv6_fence_not_ready"

// ErrorCodeNetworkPolicyUnenforced is returned (501) for a create, start,
// policy update or byte-cap update that needs the host firewall on a node
// where it is off (SB_ENABLE_NETWORK_RULES=false, or not a Linux host): the
// docker, containerd and Firecracker runtimes enforce block-all, address
// lists, hostname rules and byte caps with it. Retrying won't help; the
// operator turns the firewall on, or the caller drops the policy or picks a
// runtime that filters egress itself (wasm, isolate).
const ErrorCodeNetworkPolicyUnenforced = "network_policy_unenforced"

// ErrorCodeMountToolUnavailable is returned (501) for a create or start whose
// external-storage or platform-volume mount needs a mount tool (mount-s3,
// sshfs, rclone, mount) that is not installed on this node, as on a local
// install. Retrying won't help, so it is not a 503 (every SDK retries those);
// the operator installs the tool (the server installer does), or the caller
// creates the sandbox without the mount.
const ErrorCodeMountToolUnavailable = "mount_tool_unavailable"

// ErrorCodeMountsUnavailable is returned (501) for a create whose mounts this
// node refuses to serve because its setup could not keep a mount where the
// sandbox is built: a Kubernetes worker pod with external storage off (the
// chart's default). Served anyway, the sandbox would write to local disk.
// Retrying won't help; the operator turns external storage on, or the
// caller creates the sandbox without the mount.
const ErrorCodeMountsUnavailable = "mounts_unavailable"

// ErrorCodeSandboxLinksUnavailable is returned (501) for an expose_port on a
// sandbox this node cannot give a link: a pod-mode sandbox on Kubernetes,
// whose ports answer only its own worker, with no HTTPS edge in front.
// Nothing is changed, so a retry gets the same answer; the sandbox's
// toolbox API still works through the node's API.
const ErrorCodeSandboxLinksUnavailable = "sandbox_links_unavailable"

// ErrorCodeTCPExposeUnavailable is returned (501) for an expose_port with
// protocol=tcp on an install whose ingress publishes no host-port range
// (SB_EXPOSE_TCP=false, as the Helm chart sets it). Nothing is reserved or
// changed, so a retry gets the same answer; protocol=http and
// protocol=tls go through 443 and still work.
const ErrorCodeTCPExposeUnavailable = "tcp_expose_unavailable"

// ErrorCodeOverloaded is returned (503, with Retry-After) when the node shed
// the request: it already runs as many requests of that kind (cluster-wide
// sandbox lists) as it is configured to. Retrying after Retry-After is the
// recovery; nothing is wrong with the request.
const ErrorCodeOverloaded = "overloaded"

// ErrorCodeImagePullUnavailable is returned (503, with Retry-After) for a
// create whose image the registry could not serve just now: it
// rate-limited the pull, failed, or did not answer in time, or it did so
// moments ago and the node's per-image backoff (SB_IMAGE_PULL_FAILURE_BACKOFF)
// is holding off a new pull. Retrying after Retry-After is the recovery;
// the request is fine. A missing image or refused credentials are 400.
const ErrorCodeImagePullUnavailable = "image_pull_unavailable"

// ErrorCodeRateLimited is returned (429, with Retry-After) when the caller's
// own tenant already runs its share of the node's requests of that kind
// (cluster-wide sandbox lists): the node has room, but not for one more from
// this tenant. Other tenants are unaffected. Retrying after Retry-After is
// the recovery; slowing down is the cure.
const ErrorCodeRateLimited = "rate_limited"

// ErrorCodeNodeGuardNotReady is returned (503, with Retry-After) for a
// container or Firecracker create while this node's guard that keeps
// sandboxes off the node's own services is not installed for that runtime;
// the node retries it every few seconds.
const ErrorCodeNodeGuardNotReady = "node_guard_not_ready"

// ErrorCodeEgressFloorNotReady is returned (503, with Retry-After) for a
// container or Firecracker create while this node's egress deny floor, which
// keeps sandboxes off the cloud metadata endpoints and the operator's
// deny_cidrs, is not installed for that runtime; the node retries it every
// few seconds.
const ErrorCodeEgressFloorNotReady = "egress_floor_not_ready"

// ErrorCodeIdempotencyKeyReused is returned (422) for a create whose
// Idempotency-Key was already used with a different request. Retrying the
// same request cannot succeed: send the original request, or a new key.
const ErrorCodeIdempotencyKeyReused = "idempotency_key_reused"

// ErrorCodeCreateInProgress is returned (503, with Retry-After) for a create
// that waited past its bound for another create of the same sandbox ID (the
// same Idempotency-Key) running on the node. Nothing was created; the same
// request retried later gets that create's sandbox.
const ErrorCodeCreateInProgress = "create_in_progress"

// ErrorCodeFailoverRecreateUnavailable is returned (400) for a create with
// failover.policy=recreate of a runtime this node could not stop alone if
// it lost touch with the cluster, on a node whose runtime supervisor holds
// the ownership lease (a Kubernetes worker): WASM and V8-isolate sandboxes,
// Nitro VMs, and Firecracker VMs outside the sandboxes' cgroup. The cluster
// could then recreate the sandbox elsewhere while it still runs here. The
// message says why. Retrying won't help: use failover.policy=none, or a
// container or Firecracker runtime.
const ErrorCodeFailoverRecreateUnavailable = "failover_recreate_unavailable"

// ErrorCodeRemoteModeUnsupported is returned (501, no Retry-After) by a
// gateway or worker whose orchestrator runs elsewhere
// (SB_CLUSTER_ORCHESTRATOR=remote) for a call only the orchestrator could
// serve: such a node never sends a user's call, body or credential to it.
// Retrying won't help: make the call on the orchestrator's own API.
const ErrorCodeRemoteModeUnsupported = "remote_mode_unsupported"

// ErrorCodeOrchestratorUnreachable is returned (503, Retry-After) by a
// gateway or worker whose control cell (SB_CLUSTER_ORCHESTRATOR=remote)
// cannot be reached over the link, for a call that needs the cell: a
// create, a delete, a change the cell records, or a lookup only the cell
// can answer. Nothing ran in the cell; retry after the hint.
const ErrorCodeOrchestratorUnreachable = "orchestrator_unreachable"

// ErrorCodeCreateAtGateway is returned (409) for an API token create on a
// remote cell's server or worker (plans/managed-sandbox-plane.md Phase
// 4i): there the cell's gateways make each token and sign its record, and
// every gateway and worker refuses a record no gateway signed. Retrying
// won't help: send the create to one of the cell's gateways.
const ErrorCodeCreateAtGateway = "create_at_gateway"

// ErrorCodeTokenCreateLimit is returned (503, no Retry-After) by a remote
// cell's gateway for an API token create while the gateways' lists of
// revoked and live tokens are full, so every live token stays revocable.
// Creates start again as listed tokens expire, which can take days; the
// operator gets an alert (SandboxdGatewayTokenCreateLimit).
const ErrorCodeTokenCreateLimit = "token_create_limit"

// ErrorCodeResetPending is returned (503, no Retry-After) by a remote
// cell's gateway for an API token create after the gateways' signer Secret
// was put back from an older backup: the tokens made since still work,
// and the gateways cannot count them. Creates start again once the
// operator rotates the approval key or acknowledges the reset; the
// operator gets an alert (SandboxdGatewaySignerResetPending). Revokes
// still work.
const ErrorCodeResetPending = "reset_pending"

// ErrorCodeRevokeAtGateway is returned (409) for an API token revoke on a
// remote cell's worker (plans/managed-sandbox-plane.md Phase 4i): there
// a gateway lists each revoked token in its signer Secret, so every node
// refuses it, before the cell removes the record. Retrying won't help:
// send the revoke to one of the cell's gateways.
const ErrorCodeRevokeAtGateway = "revoke_at_gateway"

// ErrorCodeRevokedListFull is returned (503, no Retry-After) by a remote
// cell's gateway for an API token revoke whose revoked list is full: the
// token's record was removed from the cell, but the gateways could not
// list it. Only tokens that a Secret restore left out of the gateways'
// count fill the list. The operator gets an alert
// (SandboxdGatewayRevokedListFull) and finds why the gateways' signer
// Secret was restored.
const ErrorCodeRevokedListFull = "revoked_list_full"

// The enrollment credential's renewal (POST /v1/tokens/renew, #2300) and a
// token read (GET /v1/tokens/{id}, #2309):
//   - ErrorCodeEnrollmentCredentialOnly (403): a renewal by any caller but
//     an enrollment credential presenting itself, or a fleet ticket's
//     read of a token that is not an enrollment credential;
//   - ErrorCodeCredentialRenewalRefused (403): the control plane refused
//     the renewal (for example a closed or suspended account);
//   - ErrorCodeCredentialRenewalUnavailable (503): the node holds no
//     server key ring to make the successor with;
//   - ErrorCodeCredentialReplaced (409): the credential was revoked, or
//     replaced by its successor's first use, while the call ran;
//   - ErrorCodeTokenNotFound (404): the token is gone or expired. A revoke
//     deletes the record, so a revoked token reads as one never made.
const (
	ErrorCodeEnrollmentCredentialOnly     = "enrollment_credential_only"
	ErrorCodeCredentialRenewalRefused     = "credential_renewal_refused"
	ErrorCodeCredentialRenewalUnavailable = "credential_renewal_unavailable"
	ErrorCodeCredentialReplaced           = "credential_replaced"
	ErrorCodeTokenNotFound                = "not_found"
)

// Key-store error codes, each returned with 503 when the key store that wraps
// sandbox secrets (SB_SECRET_PROVIDER) answers with one of its five error
// classes (plans/customer-key-custody.md, eng review Section 2). The response
// message is fixed text, never the key store's own response.
const (
	// ErrorCodeKeyStoreUnavailable: the key store could not be reached.
	// Retrying after Retry-After is the recovery.
	ErrorCodeKeyStoreUnavailable = "key_store_unavailable"
	// ErrorCodeKeyStoreThrottled: the key store, or this node's cap on calls
	// to it, is saturated. Retrying after Retry-After is the recovery.
	ErrorCodeKeyStoreThrottled = "key_store_throttled"
	// ErrorCodeKeyStoreDenied: the key store refused this node's credentials
	// or policy. An operator has to fix the grant.
	ErrorCodeKeyStoreDenied = "key_store_denied"
	// ErrorCodeKeyRevoked: the key was disabled or deleted in the key store,
	// so secrets stay sealed until the key owner restores it.
	ErrorCodeKeyRevoked = "key_revoked"
	// ErrorCodeKeyVersionRetired: the secret was wrapped under a key version
	// the key store no longer allows.
	ErrorCodeKeyVersionRetired = "key_version_retired"
)

// Facade names used by sandbox_compat_state, snapshot_aliases, and
// request_idempotency. The string is the only thing persisted, so renaming
// a facade later would require a one-shot UPDATE.
const (
	FacadeDaytona = "daytona"
	FacadeE2B     = "e2b"
	FacadeRunloop = "runloop"
)

// SandboxCompatState carries facade-private state that has no native
// meaning on its own — opaque wire-shape sugar like Daytona's `target` or
// E2B's `template_id`. The store treats StateJSON as a byte string;
// facades own the schema inside it.
type SandboxCompatState struct {
	SandboxID string
	Facade    string
	StateJSON string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// SnapshotAlias maps a facade-shaped alternate identifier (e.g. E2B's
// base64-encoded `snapshot_*` token) onto a native sandbox_snapshots.name.
// ExtraNames carries additional facade-visible names that point at the
// same native snapshot.
type SnapshotAlias struct {
	Alias        string
	SnapshotName string
	// OwnerRef is the tenant that owns the snapshot this alias points at.
	// Snapshot names are unique per owner, so the alias carries the owner to
	// name a single snapshot and to cascade-delete with the right one.
	OwnerRef   string
	Facade     string
	ExtraNames []string
	// StateJSON is facade-private state for the snapshot, opaque to the
	// store (the snapshot counterpart of SandboxCompatState.StateJSON).
	StateJSON string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Idempotent-request states for request_idempotency.state. Pending means
// a write is in flight and holds the row's lock; Ready means the write
// completed and retries within ReplayUntil should replay TargetID instead
// of running again.
const (
	RequestStatePending = "pending"
	RequestStateReady   = "ready"
)

// IdempotentRequestRecord is the row shape for request_idempotency. Scope
// is a facade-defined namespace string (e.g. "e2b.create") so the same
// fingerprint hash can be reused across facades without collision. The
// generic store helpers stay facade-agnostic — only the scope string says
// which caller owns the row.
type IdempotentRequestRecord struct {
	Scope       string
	Fingerprint string
	TargetID    string
	State       string
	LockedUntil time.Time
	ReplayUntil time.Time
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// TemplateStatus tracks a Firecracker template through its async build.
// pending is the wire-visible state immediately after POST /v1/templates
// (matches Phase 2 — clients that simply poll for ready keep working).
// building_rootfs and snapshotting are intermediate states the Phase 3
// two-phase build goroutine walks through. ready means rootfs+snapshot
// are both on disk; ready_no_snapshot means rootfs is fine but the
// snapshot phase failed (CID alloc, snapshotter error) — sandboxes can
// still cold-boot from this template, just without fast-boot. failed
// means even the rootfs phase did not complete; LastError carries the
// reason for the operator to inspect. unhealthy is the Phase 6 PR-A
// terminal state for "snapshot was ready and worked at least once, then
// a load-time checksum mismatch proved the on-disk artifact is corrupt"
// — distinct from ready_no_snapshot (which is build-time degradation)
// so operators can alert on the runtime regression specifically. Cold-
// boot still works against unhealthy because the rootfs is unaffected;
// the service layer kicks an async rebuild that transitions back to
// ready once the snapshot phase succeeds.
type TemplateStatus string

const (
	TemplateStatusPending         TemplateStatus = "pending"
	TemplateStatusBuildingRootfs  TemplateStatus = "building_rootfs"
	TemplateStatusSnapshotting    TemplateStatus = "snapshotting"
	TemplateStatusReady           TemplateStatus = "ready"
	TemplateStatusReadyNoSnapshot TemplateStatus = "ready_no_snapshot"
	TemplateStatusFailed          TemplateStatus = "failed"
	TemplateStatusUnhealthy       TemplateStatus = "unhealthy"
)

// TemplatePushState tracks the lifecycle of the optional background push of a
// Firecracker template's artifacts (rootfs.ext4 + snapshot.memory + snapshot.state
// + manifest.json) to the AOCR registry under `cluster/<id>/templates/<tid>:latest`.
// Mirrors SnapshotPushState* — operators see one push-state vocabulary across
// snapshots and templates.
//
// "active" is the terminal value (push succeeded OR push is disabled / not
// applicable on this node). New rows on a daemon with push disabled stay
// "active" forever; the reconciler only picks "pending" and "error".
const (
	TemplatePushStateActive  = "active"
	TemplatePushStatePending = "pending"
	TemplatePushStatePushing = "pushing"
	TemplatePushStateError   = "error"
)

// Template is the persisted record for a Firecracker rootfs template.
// See plans/snapshot-clone-fast-boot.md Phase 2: an image is converted
// once into a rootfs.ext4 and many sandboxes can boot from it without
// re-running the skopeo+umoci+mkfs pipeline.
//
// RootfsPath is the absolute on-disk location of the prepared
// rootfs.ext4 (`<FirecrackerTemplatesDir>/<id>/rootfs.ext4`). It is
// json:"-" — the path is a server-internal detail that should not leak
// to API callers; clients reference templates by ID.
//
// Snapshot* fields are populated by the Phase 3 second build phase.
// HasSnapshot is the API-facing "this template fast-boots" flag — the
// path/checksum/CID fields stay json:"-" because they are pure server
// detail. SnapshotError carries the reason a template ended up
// ready_no_snapshot (rootfs is usable, snapshot phase failed) so the
// operator does not have to grep daemon logs.
type Template struct {
	ID                 string         `json:"id"`
	Image              string         `json:"image"`
	Status             TemplateStatus `json:"status"`
	RootfsPath         string         `json:"-"`
	RootfsSizeBytes    int64          `json:"rootfs_size_bytes,omitempty"`
	MinSizeMiB         int            `json:"min_size_mib,omitempty"`
	LastError          string         `json:"last_error,omitempty"`
	CreatedAt          time.Time      `json:"created_at"`
	UpdatedAt          time.Time      `json:"updated_at"`
	ReadyAt            *time.Time     `json:"ready_at,omitempty"`
	SnapshotMemoryPath string         `json:"-"`
	SnapshotStatePath  string         `json:"-"`
	SnapshotSizeBytes  int64          `json:"snapshot_size_bytes,omitempty"`
	SnapshotChecksum   string         `json:"-"`
	SnapshotVsockCID   uint32         `json:"-"`
	SnapshotError      string         `json:"snapshot_error,omitempty"`
	HasSnapshot        bool           `json:"has_snapshot"`
	// HasOverlay is the API-facing "this template was built with a
	// per-sandbox overlay drive placeholder baked into its snapshot
	// state" flag. PR-A templates have it false; the snapshot-load path
	// rejects an OverlaySizeGB request against a HasOverlay=false
	// template because Firecracker cannot add a virtio-blk device
	// post-load — only PATCH an existing one's backing path. Operators
	// rebuild the template via POST /v1/templates to upgrade.
	HasOverlay bool `json:"has_overlay"`
	// SnapshotNestedVirt is the SB_FIRECRACKER_NESTED_VIRT setting the
	// snapshot's VM booted under: "off", "on", or "" for a snapshot saved
	// before the setting was recorded (pkg/firecracker.NestedVirt). Server
	// side only.
	SnapshotNestedVirt string `json:"-"`
	// SnapshotSavedAt is when the snapshot was last saved (its build, a
	// rebuild, or a save again); nil when not recorded: a snapshot saved
	// before the time was, or none yet. Server side only.
	SnapshotSavedAt *time.Time `json:"-"`
	// SnapshotFormat is the Firecracker snapshot format of the template's
	// snapshot ("v9.0.0"; pkg/firecracker.SnapshotFormat), or "" when not
	// known: saved before the format was recorded, and not yet described
	// by the node's binary. A node whose binary cannot load it boots the
	// template's disks for each create and saves the snapshot again.
	// Server side only.
	SnapshotFormat string `json:"-"`
	// PushState reflects the AOCR-push lifecycle for this template's
	// artifacts (Phase 6 PR 6-B.1). See the TemplatePushState* constants.
	// When push is disabled (or this is a warm-upgrade row) the value is
	// "active" from the moment the row is inserted, matching pre-feature
	// behaviour. Otherwise it transitions pending → pushing → active|error
	// driven by TemplateArtifactPushReconciler.
	PushState string `json:"push_state,omitempty"`
	// PushError is populated only when PushState is "error" — the last
	// error the reconciler saw, surfaced to operator-facing API responses.
	PushError string `json:"push_error,omitempty"`
	// RegistryRef is the canonical destination ref the push pipeline
	// wrote (`<host>/cluster/<id>/templates/<tid>:latest`). Populated
	// after a successful push; empty until then. Read by consumer-side
	// code in PR 6-B.2 to know where peers can pull the template from.
	RegistryRef string `json:"registry_ref,omitempty"`
	// PushDigest is the manifest digest (`sha256:...`) the registry
	// assigned to the pushed tag, as reported by the Docker push stream's
	// `aux` payload. Empty when the daemon did not surface one — older
	// daemons or registries that don't return a manifest digest leave
	// this blank.
	PushDigest string `json:"push_digest,omitempty"`
}

// CreateTemplateRequest is the body for POST /v1/templates. ID is
// optional — empty means "service generates one"; supplying an explicit
// ID lets a deploy pipeline assert idempotency across retries (the
// store rejects a duplicate ID with ErrTemplateIDConflict → API 409).
// Image is the skopeo-style ref ("docker://python:3.11",
// "oci-archive:/path.tar", etc.) passed through verbatim to
// pkg/oci.Builder. MinSizeMiB is an optional floor for the ext4 image —
// useful when the unpacked rootfs is small but the operator expects
// guests to write substantially more.
type CreateTemplateRequest struct {
	ID         string `json:"id,omitempty"`
	Image      string `json:"image"`
	MinSizeMiB int    `json:"min_size_mib,omitempty"`
}

// WasmModuleStatus is the catalogue lifecycle for POST /v1/wasm-modules rows.
type WasmModuleStatus string

const (
	WasmModuleStatusReady  WasmModuleStatus = "ready"
	WasmModuleStatusFailed WasmModuleStatus = "failed"
)

// WasmModule is one row in the wasm_modules catalogue (plans/wasm-runtime.md).
type WasmModule struct {
	ID              string           `json:"id"`
	ModuleRef       string           `json:"module_ref"`
	Status          WasmModuleStatus `json:"status"`
	ModulePath      string           `json:"-"`
	ModuleSizeBytes int64            `json:"module_size_bytes,omitempty"`
	Digest          string           `json:"digest,omitempty"`
	Entrypoint      string           `json:"entrypoint,omitempty"`
	HasWarm         bool             `json:"has_warm"`
	LastError       string           `json:"last_error,omitempty"`
	CreatedAt       time.Time        `json:"created_at"`
	UpdatedAt       time.Time        `json:"updated_at"`
	ReadyAt         *time.Time       `json:"ready_at,omitempty"`
}

// CreateWasmModuleRequest is the body for POST /v1/wasm-modules. ID is
// optional — empty means the service uses the module digest as the
// catalogue id. ModuleRef is resolved synchronously on this host.
type CreateWasmModuleRequest struct {
	ID         string `json:"id,omitempty"`
	ModuleRef  string `json:"module_ref"`
	Entrypoint string `json:"entrypoint,omitempty"`
}

// PushWasmModuleOptions is the SDK-side input for a BYO module upload. The
// wire form is the raw .wasm body plus name/tag query params and the caller's
// registry credentials as headers; this struct is the Go SDK's ergonomic shape.
type PushWasmModuleOptions struct {
	Name             string
	Tag              string
	Module           []byte
	RegistryUsername string
	RegistryToken    string
}

// PushWasmModuleResponse is returned by POST /v1/wasm-modules/push after the
// daemon validates a BYO .wasm upload and forwards it to the registry. The
// daemon stores nothing; the caller references ModuleRef (an oci:// ref) on a
// subsequent create.
type PushWasmModuleResponse struct {
	ModuleRef string `json:"module_ref"`
	Digest    string `json:"digest"`
	SizeBytes int64  `json:"size_bytes"`
}

const jsBundleNodeRefPrefix = "node:"

var clusterNodeIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var templateIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ValidClusterNodeID is the single delimiter-safe grammar for identities that
// cross certificates, headers, gossip, and node-bound artifact references.
func ValidClusterNodeID(nodeID string) bool {
	return clusterNodeIDPattern.MatchString(nodeID)
}

// ValidTemplateID keeps operator-supplied IDs safe as SQL keys, filesystem
// path components, URL segments, and registry repository components. Requiring
// an alphanumeric first byte excludes dot-segment traversal.
func ValidTemplateID(templateID string) bool {
	return templateIDPattern.MatchString(templateID)
}

// sandboxIDPattern is the delimiter-safe grammar for a sandbox ID. It matches
// what Service.NewSandboxID produces ("sb-" + hex) and the warm-slot / facade IDs
// (fc-*, wasm-*, iso-*), and it is the grammar the firecracker and containerd
// drivers already enforce. Disallowing '.', '/', and every other separator is
// what makes an ID safe to use as a filesystem path component, a URL segment,
// and a SQL key: '..' and './' cannot be expressed.
var sandboxIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// ValidateSandboxID rejects any ID that is empty, over 128 bytes, or carries a
// character outside [A-Za-z0-9_-]. It is the single guard every path that uses
// a sandbox ID as a host path component relies on (the mount manager, per-
// sandbox state dirs). A sandbox ID can originate from a caller-influenced
// source — the X-Cluster-Create-ID forward header — so it must be validated at
// the create entry and at the point of use, never trusted because "IDs are
// generated".
func ValidateSandboxID(id string) error {
	if id == "" {
		return errors.New("sandbox ID is required")
	}
	if len(id) > 128 {
		return fmt.Errorf("sandbox ID exceeds 128 chars (%d)", len(id))
	}
	if !sandboxIDPattern.MatchString(id) {
		return fmt.Errorf("invalid sandbox ID %q: only letters, digits, '-' and '_' are allowed", id)
	}
	return nil
}

// EncodeNodeAffinity returns the URL/tag-safe encoding shared by node-bound
// artifacts. Invalid node IDs are rejected at this boundary as well as config.
func EncodeNodeAffinity(nodeID string) (string, bool) {
	nodeID = strings.TrimSpace(nodeID)
	if !ValidClusterNodeID(nodeID) {
		return "", false
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(nodeID))), true
}

// DecodeNodeAffinity reverses EncodeNodeAffinity and reapplies the node-ID
// grammar so caller-supplied references cannot introduce protocol delimiters.
func DecodeNodeAffinity(encoded string) (string, bool) {
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(encoded)))
	if err != nil || len(raw) == 0 || len(raw) > 128 {
		return "", false
	}
	nodeID := string(raw)
	if !ValidClusterNodeID(nodeID) || strings.TrimSpace(nodeID) != nodeID {
		return "", false
	}
	return nodeID, true
}

// JSBundleRefForNode binds a node-local isolate bundle reference to its owner
// worker. The node ID is base32-encoded so the reference remains safe in JSON,
// URLs, and CLI arguments without accepting delimiter injection.
func JSBundleRefForNode(localRef, nodeID string) string {
	localRef = strings.TrimSpace(localRef)
	nodeID = strings.TrimSpace(nodeID)
	if localRef == "" || nodeID == "" {
		return localRef
	}
	encoded, ok := EncodeNodeAffinity(nodeID)
	if !ok {
		return localRef
	}
	return jsBundleNodeRefPrefix + encoded + ":" + localRef
}

// ParseJSBundleNodeRef returns the required worker and the worker-local ref.
// Cluster upload responses use this encoding so later create placement remains
// O(1) and never probes or replicates a bundle across the fleet.
func ParseJSBundleNodeRef(ref string) (nodeID, localRef string, ok bool) {
	ref = strings.TrimSpace(ref)
	if !strings.HasPrefix(ref, jsBundleNodeRefPrefix) {
		return "", ref, false
	}
	rest := strings.TrimPrefix(ref, jsBundleNodeRefPrefix)
	encoded, localRef, found := strings.Cut(rest, ":")
	if !found || encoded == "" || strings.TrimSpace(localRef) == "" {
		return "", ref, false
	}
	nodeID, ok = DecodeNodeAffinity(encoded)
	if !ok {
		return "", ref, false
	}
	return nodeID, strings.TrimSpace(localRef), true
}

// CreateJSBundleRequest is the body for POST /v1/js-bundles — the "no image,
// no registry" upload path for the isolate runtime (plans/isolate-runtime.md
// §8). The bundle is the JS/TS a workerd isolate runs. A one-file bundle sets
// Source (+ optional MainModule name); a multi-module bundle sets Modules
// directly. Name is an optional human alias the caller can reference on create
// instead of the digest; it is scoped to the caller's identity. The API is
// EXPERIMENTAL until the §10.1 demand checkpoint passes.
type CreateJSBundleRequest struct {
	Name              string            `json:"name,omitempty"`
	MainModule        string            `json:"main_module,omitempty"`
	Source            string            `json:"source,omitempty"`
	Modules           map[string]string `json:"modules,omitempty"`
	CompatibilityDate string            `json:"compatibility_date,omitempty"`
}

// JSBundle is the catalogue view of a stored bundle (POST/GET /v1/js-bundles).
// ModuleRef is the "sha256:<digest>" form a create request passes as
// module_ref; Name, when set, is the alias that also resolves on create.
type JSBundle struct {
	Digest     string `json:"digest"`
	ModuleRef  string `json:"module_ref"`
	Name       string `json:"name,omitempty"`
	MainModule string `json:"main_module"`
	SizeBytes  int64  `json:"size_bytes"`
}
