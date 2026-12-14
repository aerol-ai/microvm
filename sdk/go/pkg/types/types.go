package types

import (
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

type CreateSandboxOptions = models.CreateSandboxRequest
type ResizeSandboxOptions = models.ResizeSandboxRequest
type Lifecycle = models.Lifecycle
type Failover = models.Failover

// PlacementRule limits which cluster nodes may run a sandbox, by zone and
// node labels (CreateSandboxOptions.Placement). No matching node makes the
// create fail with 409 placement_unsatisfiable.
type PlacementRule = models.PlacementRule
type UpdateLifecycleOptions = models.UpdateLifecycleRequest
type ExecRequest = models.ExecRequest
type ExecResult = models.ExecResult
type ExposedPort = models.ExposedPort

// ExposeResult is the structured outcome of a successful expose call. Host
// and HostPort are populated only when Protocol == ExposeProtocolTCP — for
// HTTP and TLS exposures the dialable URL is in URL alone.
type ExposeResult = models.ExposePortResponse
type SandboxSnapshot = models.SandboxSnapshot

// SnapshotList is one page of ListSnapshots. HasMore mirrors the wire
// `has_more` flag — true when more snapshots remain after this page, so a
// caller can keep paging by passing the last name as StartingAfter.
// Partial mirrors the wire `partial` flag — true when this page may be
// missing some of your snapshots. Most often a cluster node that holds some
// of them did not answer: list again with the same StartingAfter. The server
// leaves it out when the page is complete.
type SnapshotList struct {
	Snapshots []SandboxSnapshot `json:"snapshots"`
	HasMore   bool              `json:"has_more"`
	Partial   bool              `json:"partial,omitempty"`
}

// ListSnapshotsOptions pages ListSnapshots by name. Both fields are optional:
// Limit caps the page size and StartingAfter is the exclusive name cursor —
// pass the last name of the previous page to fetch the next one.
type ListSnapshotsOptions struct {
	Limit         int
	StartingAfter string
}

// Template is the server's Firecracker rootfs template row. Re-exported
// verbatim from pkg/models so the SDK stays aligned with the wire format.
type Template = models.Template

// CreateTemplateOptions is the request body for Client.CreateTemplate.
// Supplying an explicit ID lets retries be idempotent — a duplicate ID
// returns 409 so a re-run CI step does not register two rows for the same
// logical template.
type CreateTemplateOptions = models.CreateTemplateRequest

// TemplateStatus is the lifecycle of a Firecracker rootfs template.
// See plans/snapshot-clone-fast-boot.md for the state machine.
type TemplateStatus = models.TemplateStatus

const (
	TemplateStatusPending         = models.TemplateStatusPending
	TemplateStatusBuildingRootfs  = models.TemplateStatusBuildingRootfs
	TemplateStatusSnapshotting    = models.TemplateStatusSnapshotting
	TemplateStatusReady           = models.TemplateStatusReady
	TemplateStatusReadyNoSnapshot = models.TemplateStatusReadyNoSnapshot
	TemplateStatusFailed          = models.TemplateStatusFailed
	TemplateStatusUnhealthy       = models.TemplateStatusUnhealthy
)

// WasmModule is one row in the wasm_modules catalogue.
type WasmModule = models.WasmModule

// CreateWasmModuleOptions is the request body for Client.CreateWasmModule.
type CreateWasmModuleOptions = models.CreateWasmModuleRequest

// PushWasmModuleOptions is the input for Client.PushWasmModule (BYO upload).
type PushWasmModuleOptions = models.PushWasmModuleOptions

// PushWasmModuleResponse is the result of Client.PushWasmModule.
type PushWasmModuleResponse = models.PushWasmModuleResponse

// WasmModuleStatus is the catalogue lifecycle for WASM modules.
type WasmModuleStatus = models.WasmModuleStatus

const (
	WasmModuleStatusReady  = models.WasmModuleStatusReady
	WasmModuleStatusFailed = models.WasmModuleStatusFailed
)

// ExposeProtocol selects the wire surface an exposure publishes through.
type ExposeProtocol string

// ExposeVisibility says who can open a port's URL (Sandbox.ExposePort's
// WithVisibility). Token-gated URLs need a server with a domain and work
// for HTTP ports only.
type ExposeVisibility string

const (
	// ExposeVisibilityPublic: anyone with the URL.
	ExposeVisibilityPublic ExposeVisibility = "public"
	// ExposeVisibilityToken: only a visitor with a sandbox token for this
	// port (Sandbox.CreateToken with Port set).
	ExposeVisibilityToken ExposeVisibility = "token"
)

const (
	FailoverPolicyNone     = models.FailoverPolicyNone
	FailoverPolicyRecreate = models.FailoverPolicyRecreate
)

const (
	// ExposeProtocolHTTP is the default — Caddy HTTP reverse proxy at
	// https://<id>-<port>.<domain> (or the path-mode equivalent on an
	// IP-only deployment).
	ExposeProtocolHTTP ExposeProtocol = "http"
	// ExposeProtocolTCP allocates a parent-host port from the configured
	// pool and forwards raw bytes to the container via caddy-l4.
	ExposeProtocolTCP ExposeProtocol = "tcp"
	// ExposeProtocolTLS adds a TLS-SNI route to the shared layer4 server.
	// Requires the daemon to have a domain configured AND
	// SB_L4_TLS_LISTEN set.
	ExposeProtocolTLS ExposeProtocol = "tls"
)

type HealthStatus = models.HealthStatus
type Sandbox = models.Sandbox
type RegistryAuth = models.RegistryAuth
type MountSpec = models.MountSpec
type MountSpecRedacted = models.MountSpecRedacted
type PlatformVolumeMount = models.PlatformVolumeMount
type MountType = models.MountType
type CreateSessionOptions = models.CreateSessionRequest
type Session = models.Session
type SessionStatus = models.SessionStatus

// Status reasons say why a sandbox is in its current status
// (Sandbox.StatusReason). ExitCode is set for out_of_memory, crashed,
// program_exited and restarted. StatusReasonFormatConversion is a sandbox
// a drain stopped to boot it again from its disks, so it can move to
// another node; it is started again at once.
const (
	StatusReasonUserStop         = models.StatusReasonUserStop
	StatusReasonIdle             = models.StatusReasonIdle
	StatusReasonMaxAge           = models.StatusReasonMaxAge
	StatusReasonOutOfMemory      = models.StatusReasonOutOfMemory
	StatusReasonDiskLimit        = models.StatusReasonDiskLimit
	StatusReasonCrashed          = models.StatusReasonCrashed
	StatusReasonReconcile        = models.StatusReasonReconcile
	StatusReasonFormatConversion = models.StatusReasonFormatConversion
	StatusReasonProgramExited    = models.StatusReasonProgramExited
	StatusReasonFailover         = models.StatusReasonFailover
	StatusReasonRestarted        = models.StatusReasonRestarted
)

const (
	SessionStatusRunning = models.SessionStatusRunning
	SessionStatusExited  = models.SessionStatusExited
	SessionStatusKilled  = models.SessionStatusKilled
	SessionStatusFailed  = models.SessionStatusFailed
)

const (
	MountTypeS3     = models.MountTypeS3
	MountTypeNFS    = models.MountTypeNFS
	MountTypeSSHFS  = models.MountTypeSSHFS
	MountTypeRclone = models.MountTypeRclone
)

const (
	RuntimeDocker      = models.RuntimeDocker
	RuntimeGvisor      = models.RuntimeGvisor
	RuntimeKata        = models.RuntimeKata
	RuntimeFirecracker = models.RuntimeFirecracker
	// RuntimeFirecrackerNitro is a Firecracker VM through AWS Nitro on an
	// ordinary EC2 machine: no snapshots, pause or memory moves.
	RuntimeFirecrackerNitro = models.RuntimeFirecrackerNitro
	RuntimeWasm             = models.RuntimeWasm
	RuntimeIsolate          = models.RuntimeIsolate
)

const (
	DurabilityEphemeral    = models.DurabilityEphemeral
	DurabilityPassivatable = models.DurabilityPassivatable
	DurabilityDurable      = models.DurabilityDurable
)

type NetworkUsage = models.NetworkUsage

// NetworkPolicyCheckOptions asks whether a sandbox created with these egress
// fields would reach Destination ("host", "host:port", "IP" or "IP:port").
type NetworkPolicyCheckOptions = models.NetworkPolicyCheckRequest

// NetworkPolicyCheckResult is the answer: Allowed, the deciding MatchedRule
// ("" for the default verdict), DefaultVerdict, and OutsideCeiling when an
// allow entry is outside this deployment's ceiling.
type NetworkPolicyCheckResult = models.NetworkPolicyCheckResponse
type SetNetworkLimitsOptions = models.UpdateNetworkLimitsRequest

// NetworkPolicyOptions is a sandbox's whole egress policy for
// SetNetworkPolicy. It replaces the current policy: a field left empty is
// cleared, so the zero value means open egress.
type NetworkPolicyOptions = models.NetworkPolicyRequest

// NetworkPolicy is the policy a sandbox enforces after SetNetworkPolicy, with
// EgressStatus ("active", "held", "unavailable") for hostname rules on a
// container, or "unenforced" when the server's firewall is off and nothing
// filters the sandbox.
type NetworkPolicy = models.NetworkPolicy

// NetworkLearned is what a sandbox reached in learn mode and the allow list
// that would have allowed it (Sandbox.Learned).
type NetworkLearned = models.NetworkLearned

// NetworkLearnedEntry is one destination a learn-mode sandbox reached.
type NetworkLearnedEntry = models.NetworkLearnedEntry

// EgressRule is one method, path or program rule for NetworkEgressRules. It
// refines a host the allow list already admits: a request to a ruled host
// passes when some rule for it admits the program, method and path, and gets
// 403 otherwise. Ports default to [80], or [443] with Inspect, which makes
// the egress gateway terminate TLS with the node's CA (set at create).
// Binaries limits the rule to connections opened by those executables
// (absolute paths inside the sandbox, at most 16; an interpreter's script
// counts, so "/usr/local/bin/pip" works). A rule with only Binaries decides
// whole connections, on any port the allow list opens. Runc sandboxes only
// (docker and containerd); least privilege, not a security boundary.
type EgressRule = models.EgressRule

// EgressInject is an EgressRule's credential injection, {Header,
// SecretRef}. SecretRef is "env:<KEY>", a key in the create's Env whose value
// is the whole header value (e.g. "Bearer ghp_..."). A container sandbox
// sees "aerolvm-placeholder:<KEY>" in its env instead, and the egress gateway
// replaces Header with the real value on each request the rule allows. Needs
// Inspect; rotating the value means recreating the sandbox.
type EgressInject = models.EgressInject

// Egress modes for NetworkEgressMode.
const (
	NetworkEgressModeEnforce = models.NetworkEgressModeEnforce
	NetworkEgressModeLearn   = models.NetworkEgressModeLearn
)

// EgressProfile is a named allowlist sandboxes reference through
// EgressProfiles; Generation goes up on every change.
type EgressProfile = models.EgressProfile

// EgressProfileOptions is the body of PutEgressProfile: a full replace.
type EgressProfileOptions = models.EgressProfileRequest

// TeamQuotaOptions is the body of PutTeamQuota: MaxSandboxes, MaxCPU and
// MaxMemoryMB. A zero limit is no limit; at least one must be set.
type TeamQuotaOptions = models.TeamQuotaRequest

// TeamQuota is a team's quota, with Usage (what the team holds now) when
// read back.
type TeamQuota = models.TeamQuota

// TeamQuotaUsage is what a team holds: every sandbox not deleted, at the
// size it asked for.
type TeamQuotaUsage = models.TeamQuotaUsage

// EgressProfileList is one page of ListEgressProfiles.
type EgressProfileList = models.EgressProfileList

// EgressProfileRef is a referenced profile and the generation of it live on
// a sandbox (Sandbox.EgressProfilesApplied).
type EgressProfileRef = models.EgressProfileRef

// WarmPool is a warm-pool entry: how many ready sandboxes every server with a
// warm pool keeps for one image. Status is set by GetWarmPool and
// ListWarmPools.
type WarmPool = models.WarmPool

// WarmPoolOptions is the body of PutWarmPool: a full replace.
type WarmPoolOptions = models.WarmPoolRequest

// WarmPoolStatus is ready and target slots in total and per server.
type WarmPoolStatus = models.WarmPoolStatus

// WarmPoolServerStatus is one server's pool for an image.
type WarmPoolServerStatus = models.WarmPoolServerStatus

// What a warm pool does when its image changes (WarmPoolOptions.OnImageChange).
const (
	WarmPoolReplaceNow    = models.WarmPoolReplaceNow
	WarmPoolReplaceAsUsed = models.WarmPoolReplaceAsUsed
)

// ListEgressProfilesOptions pages ListEgressProfiles.
type ListEgressProfilesOptions struct {
	Cursor string
	Limit  int
}

// IdentityOptions is CreateSandboxOptions.Identity: a short-lived cloud
// identity token for the sandbox. RoleTag must be on the team's allow list
// (PutIdentityRole); Audience defaults to "sts.amazonaws.com".
type IdentityOptions = models.IdentityRequest

// SandboxIdentity is Sandbox.Identity: what the sandbox's tokens say and
// where the token is. It never carries the token.
type SandboxIdentity = models.SandboxIdentity

// ConfidentialOptions is CreateSandboxOptions.Confidential: run the sandbox
// only on a node the host cannot read into (AWS Nitro), or fail the create.
// Profile ("sealed" or "open") is optional; empty takes any. The runtime
// becomes firecracker-nitro, the image must be named by its digest
// (repo@sha256:...), and plain Env is refused.
type ConfidentialOptions = models.ConfidentialRequest

// SandboxConfidential is Sandbox.Confidential: the profile a confidential
// sandbox runs. Nil for any other sandbox.
type SandboxConfidential = models.SandboxConfidential

// ConfidentialInfo is what Client.ConfidentialInfo returns: whether a
// confidential create can be placed now, and the profiles it can ask for.
type ConfidentialInfo = models.ConfidentialInfo

// IdentityRole is one role tag on a team's identity allow list.
type IdentityRole = models.IdentityRole

// IdentityRoleList is one page of ListIdentityRoles.
type IdentityRoleList = models.IdentityRoleList

// IdentityRoleOptions is PutIdentityRole's body and the team it changes.
// MinRole is "runner" or "admin"; an empty Team is the operator namespace
// (sandboxes the operator token creates).
type IdentityRoleOptions struct {
	MinRole string
	Team    string
}

// ListIdentityRolesOptions pages ListIdentityRoles.
type ListIdentityRolesOptions struct {
	Team   string
	Cursor string
	Limit  int
}

// WhoAmI is Client.WhoAmI: the caller's own principal, role, team ("*" for
// every team, absent for a managed account) and credential expiry (nil for
// one that does not expire, such as the operator token).
type WhoAmI = models.WhoAmI

// WhoAmIPrincipal names the caller: a Kind such as "operator", "token" or
// "oidc", a stable ID ("operator", "tok_…") and a display Name.
type WhoAmIPrincipal = models.WhoAmIPrincipal

// APIToken is one scoped API token as Tokens().List returns it. It never
// carries the secret.
type APIToken = models.APIToken

// CreatedAPIToken is Tokens().Create's result: the stored token plus Token,
// the secret, which the server returns this once and never stores.
type CreatedAPIToken = models.CreatedAPIToken

// CreateAPITokenOptions is the body of Tokens().Create. Role is viewer,
// runner, auditor or admin; Team is a team name or "*" (auditor and admin
// require "*"); ExpiresIn is required ("90d", "720h", any Go duration).
type CreateAPITokenOptions = models.CreateAPITokenRequest

// APITokenList is Tokens().List's result.
type APITokenList = models.APITokenList

// RuntimeInfo is one runtime as Runtimes().List returns it: a name a create
// accepts (Runtime on CreateSandboxRequest), its Isolation ("container",
// "user-space-kernel", "hardware-vm", "wasm" or "v8-isolate"), the Backend
// a VM runtime runs on ("kvm"; empty for the rest), what it can do, fixed
// Limits (nil when it has none), and Available: whether at least one node
// offers it now. Nodes is how many nodes offer it; the server sends it to
// fleet admins only, so for everyone else it is nil. No node names are ever
// sent.
type RuntimeInfo = models.RuntimeListEntry

// RuntimeFeatures is what a runtime can do. Moves is "memory", "disk" or
// "none": what a sandbox keeps when the cluster moves it to another node.
// WarmPool is "snapshot", "parked" or "none": how a create can start warm,
// if the operator runs a pool.
type RuntimeFeatures = models.RuntimeFeatures

// RuntimeLimits are fixed limits a runtime has whatever the operator sets.
// MinMemoryMB is the least memory a create may ask for (256 for
// firecracker-nitro); MaxCheckpointMemoryMB is the most memory a checkpoint
// can restore. Zero means no such limit.
type RuntimeLimits = models.RuntimeLimits

// RuntimeFree is RuntimeInfo.Free: the free room, now, on the nodes that
// offer a runtime and share one node pool (Pool, their aerolvm.io/pool
// label; empty without one). CPU and MemoryMB are what their admitters
// would still admit; NitroVCPUs and NitroMemoryMB are set on
// firecracker-nitro when the nodes report them. The server sends Free to
// fleet admins only, like Nodes.
type RuntimeFree = models.RuntimeFree

// CreateSandboxTokenOptions is the body of Sandbox.CreateToken: a signed
// token for one sandbox that can be handed to a browser or an end user.
// ExpiresIn is required ("15m", "2h", "1d") and capped by the server (24h
// by default). Port makes a public-port token; without it the token is for
// the sandbox's toolbox. PathPrefix and Methods narrow it further.
type CreateSandboxTokenOptions = models.CreateSandboxTokenRequest

// SandboxToken is Sandbox.CreateToken's result. Token (avmst_…) is shown
// only here: the server keeps no copy. TokenID (stk_…) is safe to log.
type SandboxToken = models.SandboxToken

// RevokeSandboxTokensResult is Sandbox.RevokeTokens' result: every token
// issued for the sandbox before TokensNotBefore no longer works.
type RevokeSandboxTokensResult = models.RevokeSandboxTokensResponse

// AuditEvent is one record from a sandbox's audit log (Sandbox.Audit). Kind
// "egress" covers outbound connections and denials; a denial has Result
// "failure" and the policy Reason ("host_not_allowed", "sni_not_allowed", …).
type AuditEvent struct {
	Time          time.Time `json:"time"`
	Kind          string    `json:"kind,omitempty"`
	Result        string    `json:"result"`
	Reason        string    `json:"reason,omitempty"`
	Destination   string    `json:"destination,omitempty"`
	Network       string    `json:"network,omitempty"`
	Actor         string    `json:"actor,omitempty"`
	Ref           string    `json:"ref,omitempty"`
	EventID       string    `json:"event_id,omitempty"`
	IncarnationID string    `json:"incarnation_id,omitempty"`
	// Dropped counts records lost at this point (a gap record).
	Dropped int64 `json:"dropped,omitempty"`
}

// AuditCoverage reports which nodes answered an audit read. Partial is
// true when the page may lack records: Missing nodes did not answer this
// time (ask again), and Removed nodes left the cluster for good, so their
// records are only in the audit export (Hint says how to search it).
type AuditCoverage struct {
	Answered []string `json:"answered"`
	Missing  []string `json:"missing"`
	Removed  []string `json:"removed,omitempty"`
	Hint     string   `json:"hint,omitempty"`
	Partial  bool     `json:"partial"`
}

// AuditPage is one page of a sandbox's audit log.
type AuditPage struct {
	Events   []AuditEvent  `json:"events"`
	Coverage AuditCoverage `json:"coverage"`
	// NextCursor, when set, reads the next page via AuditOptions.Cursor.
	NextCursor string `json:"next_cursor,omitempty"`
}

// AuditOptions filters and pages Sandbox.Audit. Zero values are omitted.
type AuditOptions struct {
	Kind          string
	Limit         int
	Cursor        string
	IncarnationID string
	// Caller keeps only records by this caller: an id such as
	// "system:lifecycle", or "system:*" for everything the server did on
	// its own (automatic stops, deletes, restarts and recreates).
	Caller string
}

// CustomDomain is the per-hostname row attached to a sandbox. Status moves
// pending_dns → issuing → ready (or failed), driven server-side by Caddy's
// on-demand TLS asks; clients read but never write Status.
type CustomDomain = models.CustomDomain

// CustomDomainStatus enumerates the lifecycle states surfaced on
// CustomDomain.Status.
type CustomDomainStatus = models.CustomDomainStatus

const (
	CustomDomainPendingDNS = models.CustomDomainPendingDNS
	CustomDomainIssuing    = models.CustomDomainIssuing
	CustomDomainReady      = models.CustomDomainReady
	CustomDomainFailed     = models.CustomDomainFailed
)

// IngressTarget is the cluster-published address(es) DNS for a custom domain
// must point at. Source disambiguates the shape: "hostname" — Hostname holds
// a stable name to CNAME at; "ips" — IPs holds one or more raw IPs to A/AAAA
// at; "mixed" — both are populated; "unknown" — neither is set, the cluster
// has not gossiped a public address yet.
type IngressTarget = models.IngressTarget

// IngressTarget Source values.
const (
	IngressTargetSourceHostname = models.IngressTargetSourceHostname
	IngressTargetSourceIPs      = models.IngressTargetSourceIPs
	IngressTargetSourceMixed    = models.IngressTargetSourceMixed
	IngressTargetSourceUnknown  = models.IngressTargetSourceUnknown
)

// DNSRecord is one ready-to-paste DNS row for a custom domain. Hostname is
// the full hostname; Name is the leftmost label (or "@" for apex); Value is
// the target. Notes carries provider-specific gotchas the daemon pre-renders.
type DNSRecord = models.DNSRecord

// DNS record types emitted in CustomDomainDNSRecords. ANAME and ALIAS are
// apex-flattening alternatives to CNAME, emitted only for an apex domain on a
// hostname ingress; add the one your provider supports (see DNSRecord.Notes).
const (
	DNSRecordTypeCNAME = models.DNSRecordTypeCNAME
	DNSRecordTypeA     = models.DNSRecordTypeA
	DNSRecordTypeAAAA  = models.DNSRecordTypeAAAA
	DNSRecordTypeANAME = models.DNSRecordTypeANAME
	DNSRecordTypeALIAS = models.DNSRecordTypeALIAS
)

// CustomDomainDNSRecords is the response body for the per-sandbox
// custom-domain DNS helper. Records is the flat list (one row per custom
// domain × per ingress address); Target is the raw aggregation Records was
// composed from, useful when callers want to render their own UI.
type CustomDomainDNSRecords = models.CustomDomainDNSRecords

// BuildImagePushOptions describes the per-request push directive for
// Client.BuildImageWithOptions. Credentials are forwarded to the daemon
// as a one-shot X-Registry-Auth header on the push call and are never
// persisted.
type BuildImagePushOptions struct {
	// Registry is the destination repository, e.g. "ghcr.io/my-org/my-image".
	Registry string
	// Tag is the destination tag. The daemon defaults to "latest" when empty.
	Tag string
	// Server is the registry serveraddress, e.g. "ghcr.io". Sent inside
	// X-Registry-Auth.
	Server   string
	Username string
	Password string
}

// BuildImageOptions are optional knobs for Client.BuildImageWithOptions.
type BuildImageOptions struct {
	Push *BuildImagePushOptions
}

// BuildImageResult is the response from Client.BuildImageWithOptions.
type BuildImageResult struct {
	// Image is the local content-addressed tag (always returned).
	Image string
	// Pushed is the pushed reference (e.g. "ghcr.io/x/y:v1") when push was
	// requested, otherwise empty.
	Pushed string
}

// CloneGeneration is a sandbox's clone-generation marker. Generation changes
// every time the sandbox is resumed from a snapshot (i.e. it is a clone). A
// long-lived process running inside the sandbox can poll this and reseed its
// own userspace PRNGs when the token changes — two clones otherwise share the
// snapshot's frozen seed state. Read-only: the SDK cannot reseed an in-guest
// process from the client side. See the "Randomness in cloned sandboxes" docs.
type CloneGeneration struct {
	// Generation is an opaque token that changes on every resume-from-snapshot.
	Generation string `json:"generation"`
	// ResumedAt is the host wall-clock of the last resume, in unix nanoseconds.
	// 0 means the sandbox has never been resumed.
	ResumedAt int64 `json:"resumedAt"`
}

// RegisterSnapshotOptions is the input shape for Client.RegisterSnapshot.
// Exactly one of Image (a pre-built registry reference) or
// DockerfileContent (build inputs the daemon will compile) must be set.
//
// The remaining fields capture the resource hints the snapshot will report
// when listed or used in CreateSandboxOptions.Snapshot.
type RegisterSnapshotOptions struct {
	// Name is the human-readable identifier other callers use to reference
	// this snapshot in CreateSandboxOptions.Snapshot. Required.
	Name string
	// Image is a pre-built registry image reference (e.g. "python:3.12").
	// Mutually exclusive with DockerfileContent.
	Image string
	// DockerfileContent is the literal Dockerfile the daemon will build.
	// Mutually exclusive with Image. Use Image.Dockerfile() to obtain this
	// from an Image-builder graph, or RegisterSnapshotFromImage to skip the
	// indirection entirely.
	DockerfileContent string
	// ContextHashes references blobs uploaded ahead of time so COPY/ADD
	// steps in DockerfileContent can resolve. Requires the daemon to have
	// SB_IMAGE_BUILD_CONTEXT_ENABLED set; the resolver itself is not
	// implemented yet, so non-empty values currently return 501.
	ContextHashes []string
	// Entrypoint overrides the image's entrypoint. Echoed back on the
	// snapshot row so future sandbox-create calls inherit it.
	Entrypoint []string
	// RegionID pins the snapshot to a specific region for multi-region
	// deployments. Persisted on the row but not yet used for routing.
	RegionID string
	// CPU, GPU, MemoryMB, DiskGB are resource hints surfaced to clients.
	CPU      float64
	GPU      float64
	MemoryMB int
	DiskGB   int
}

type GPURequest = models.GPURequest
type GPUVendor = models.GPUVendor

const (
	GPUVendorNVIDIA = models.GPUVendorNVIDIA
	GPUVendorAMD    = models.GPUVendorAMD
	GPUVendorApple  = models.GPUVendorApple
)
