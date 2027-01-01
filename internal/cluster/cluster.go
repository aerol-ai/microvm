// Package cluster implements Phase-1 cluster mode for sandboxd.
//
// Architecture (Phase 1):
//
//   - Membership: SWIM gossip via hashicorp/memberlist. Gossip carries
//     identity and role metadata only so memberlist's 512-byte NodeMeta limit
//     cannot strip Raft addresses.
//
//   - Capacity heartbeats: server-role nodes fetch authenticated
//     capacity.Snapshot payloads from worker-capable peers and require a fresh
//     heartbeat before placement can target that worker.
//
//   - Placement map: server-role nodes run a small Raft FSM (hashicorp/raft)
//     holding sandbox_id -> owner_node_id plus replicated recovery metadata.
//     Mutations happen on the leader; server reads are local from the FSM.
//     Worker/ingress-only nodes run Agent instead: they gossip identity and
//     receive owner API forwards, but all placement reads/writes go to the
//     server quorum over authenticated RPC. They do not store the FSM and do
//     not join Raft as non-voters.
//
//   - Owner-sharded execution: once a sandbox is placed on node N, all of its
//     state and lifecycle stays on N. The local SQLite store is unchanged.
//     Cross-node API calls (toolbox, sessions, port forwards) are transparently
//     reverse-proxied to the owner via internal/cluster.ForwardHTTP.
//
//   - No central control plane: any node can accept any request. Mutating
//     requests for sandbox X are forwarded to X's owner; CreateSandbox forwards
//     to the placement target chosen by power-of-two-choices.
//
// Single-node mode (cfg.EnableCluster = false) uses Noop so that callsites can
// stay unconditional.
package cluster

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	secretspkg "github.com/aerol-ai/microvm/pkg/secrets"
)

// ErrNotLeader is returned by mutating Cluster operations when this node is not
// the Raft leader. Callers should retry against the leader (which Client
// resolves automatically by following raft leadership).
var ErrNotLeader = errors.New("cluster: not raft leader")

// ErrNoLeader is returned when no leader is seated yet — an election is in
// flight, or this node has just started and has not learned who the leader
// is. Distinct from ErrNotLeader ("someone else is the leader"), but in the
// same class for callers: both mean "ask again shortly", neither means the
// data is bad.
var ErrNoLeader = errors.New("cluster: timed out waiting for leader")

// IsLeaderUnavailable reports whether an error means only that leadership was
// not reachable at this instant.
//
// This is the distinction that decides whether a caller may treat a failure
// as fatal. A boot-time validation that exits(1) on ErrNoLeader turns a
// routine election into a node that never starts — and with systemd's
// restart limit, never starts AGAIN. Leadership being momentarily unsettled
// is the normal state of a cluster that is starting up; it is not evidence
// that anything is wrong with what was being validated.
func IsLeaderUnavailable(err error) bool {
	return errors.Is(err, ErrNotLeader) || errors.Is(err, ErrNoLeader)
}

// ErrMembershipPending means a control-plane server refused this node only
// because its gossip view does not (yet) list the node as alive.
//
// A restarting node hits this on every boot: its clean shutdown broadcast a
// gossip Leave, and its first control-plane call lands ~100ms after start —
// before the server has processed the rejoin. The live hetero run (T18,
// 2026-09-27) lost a worker permanently to it: enterprise treated the 403 as
// fatal, each restart re-broadcast the Leave and re-lost the same race, and
// systemd's restart limit made it final.
var ErrMembershipPending = errors.New("cluster: peer membership not yet recognised by the control plane")

// PeerNotInMembershipMessage is the 403 body every peer check (the internal
// listener, the v1 apply route, the peer middleware) answers a node it does
// not see alive in gossip. The callers match it to restore
// ErrMembershipPending, so it is one constant, never retyped.
const PeerNotInMembershipMessage = "cluster peer not in membership"

// IsControlPlaneUnavailable reports whether err means only that the control
// plane could not serve this node at this instant — no leader seated, or the
// server not yet seeing this node in gossip. Neither says anything about the
// data being validated, so neither may be treated as fatal at boot.
func IsControlPlaneUnavailable(err error) bool {
	return IsLeaderUnavailable(err) || errors.Is(err, ErrMembershipPending)
}

// ErrUnknownSandbox is returned by OwnerOf when no placement record exists for
// the given sandbox ID. Callers should treat this as "owned locally" only when
// they have just-created the sandbox and not yet committed its placement.
var ErrUnknownSandbox = errors.New("cluster: unknown sandbox placement")

// ErrHostPortReserved is returned when the FSM rejects a raw-TCP exposure
// because another placement already owns the requested cluster-wide host port.
// Callers can retry with another candidate instead of surfacing a random
// expose failure to the user.
var ErrHostPortReserved = errors.New("cluster: tcp host port already reserved")

// ErrNameConflict is returned when the placement FSM rejects an opPlace /
// opUpsertSpec because a different sandbox already owns the requested Name.
// Sandbox names are unique cluster-wide; without this check, two concurrent
// creates landing on different owners could each succeed locally and present
// ambiguous name-based lookups to facades like Daytona that resolve sandboxes
// by name. Callers handle this by rolling back the local create and surfacing
// 409 Conflict to the user.
var ErrNameConflict = errors.New("cluster: sandbox name already in use")

// ErrOrphaned is returned by OwnerOf when a placement exists but its owner has
// been auto-evicted and the dead-owner reconciler has cleared the pointer.
// This is the terminal state for default non-HA sandboxes; callers should
// surface 410 Gone. Sandboxes that opted into failover.policy=recreate are
// reassigned before the remaining dead-owner placements are orphaned.
var ErrOrphaned = errors.New("cluster: sandbox owner is dead, placement orphaned")

// ErrOrphanClaimConflict is returned when a node tries to reclaim an orphaned
// placement that was explicitly orphaned from a different previous owner.
// This prevents a returning node from stealing another dead node's sandbox
// just because it has a stale local row with the same ID.
var ErrOrphanClaimConflict = errors.New("cluster: orphaned placement belongs to a different previous owner")

// ErrCapacityExceeded is returned when an opReserve apply finds that the
// chosen target no longer has headroom for the request once concurrent
// in-flight reservations are added to its gossiped reserved totals. Routers
// translate this to 503 so the client retries; the next SelectPlacement
// will see the new reservation and pick a different node.
var ErrCapacityExceeded = errors.New("cluster: target capacity exceeded after pending reservations")

// ErrCreateBackpressure is returned when the leader-side create queue for a
// worker is full. This is intentionally distinct from ErrCapacityExceeded:
// capacity means "pick another worker or wait for resources"; backpressure means
// "too many creates are already in-flight to this worker, retry shortly."
var ErrCreateBackpressure = errors.New("cluster: create backpressure")

// ErrReservationConflict is returned when opReserve tries to reserve a
// sandbox ID that already has a non-expired placement (placed or actively
// reserved by a different owner). Indicates either a router racing a
// completed sandbox or a router with a stale view.
var ErrReservationConflict = errors.New("cluster: sandbox already placed or reserved")

// ErrSecretRecipientsCASMismatch is returned when opUpdateSecretRecipients
// carries expected incarnation / seal-generation pretenses that no longer
// match the live placement (stale reseal loser).
var ErrSecretRecipientsCASMismatch = errors.New("cluster: secret recipients CAS mismatch")

// ErrInvalidSecretHandle rejects partial, generation-less, or cross-lifecycle
// provider handles before they can enter replicated placement state.
var ErrInvalidSecretHandle = errors.New("cluster: invalid secret handle")

// ErrIncarnationConflict fences a placement update carrying secret state for
// a different lifetime of the same sandbox ID.
var ErrIncarnationConflict = errors.New("cluster: sandbox incarnation conflict")

// ErrPlacementDeleted refuses an opPlace that would write back the placement
// of a lifetime (sandbox ID + incarnation) the cluster already deleted. It is
// what a node that was cut off gets when its ownership replay tries to place
// a sandbox someone deleted meanwhile; that node must destroy its copy.
var ErrPlacementDeleted = errors.New("cluster: sandbox lifecycle was deleted")

// ErrNoPlacementTarget is returned when no alive worker-capable node can
// accept a new sandbox. This is distinct from "self wins": a pure server or
// ingress node must not silently fall back to local Docker ownership.
var ErrNoPlacementTarget = errors.New("cluster: no worker placement target available")

// ErrArtifactNodeUnavailable is ErrNoPlacementTarget's specific form for a
// request pinned to one node by an artifact it holds (a node-bound js-bundle
// or built image) when that node is not a live, capacity-reporting member.
// errors.Is(err, ErrNoPlacementTarget) stays true; the API adds a code so a
// client can tell "re-create the artifact" from "wait for capacity".
var ErrArtifactNodeUnavailable = fmt.Errorf("cluster: the node holding this artifact is unavailable: %w", ErrNoPlacementTarget)

// ErrNoEgressGatewayTarget is ErrNoPlacementTarget's form for a gateway-mode
// create (hostname egress rules) when no candidate node has a ready egress
// gateway (plans/egress-domain-filtering.md CEO D20). It stays an
// ErrNoPlacementTarget so every existing 503 mapping still applies.
var ErrNoEgressGatewayTarget = fmt.Errorf("%w: no node has a ready egress gateway for hostname egress rules", ErrNoPlacementTarget)

// ErrClusterAtCapacity is ErrNoPlacementTarget's form when every worker that
// could run the request is full: its CPU, memory or disk budget is spent, or
// its network-slot pool for the runtime has no free slot. It stays an
// ErrNoPlacementTarget so every existing 503 + Retry-After mapping applies;
// its message says "capacity", so a client reading it can tell a full fleet
// from a fleet that cannot run the request at all.
var ErrClusterAtCapacity = fmt.Errorf("%w: every worker that can run this sandbox is at capacity (cpu, memory, disk or network slots)", ErrNoPlacementTarget)

// ErrPlacementUnsatisfiable is a create whose placement rule (zone and node
// labels, plans/placement-rules.md) no live worker's heartbeat satisfies. It
// is deliberately NOT an ErrNoPlacementTarget: that is a retryable 503, and
// waiting does not make a node grow a label. The API answers 409
// placement_unsatisfiable naming the rule.
var ErrPlacementUnsatisfiable = models.ErrPlacementUnsatisfiable

// ErrPlacementRulesUnsupported is a create with a placement rule that reached
// a control plane too old to filter on labels (it answered without saying it
// checked them). The agent fails closed rather than trust a target picked
// without the rule; it stays an ErrNoPlacementTarget, so the create is a
// retryable 503 that succeeds once the server tier is upgraded.
var ErrPlacementRulesUnsupported = fmt.Errorf("%w: the control plane runs a build that cannot apply placement rules yet", ErrNoPlacementTarget)

// ErrConfidentialUnavailable is a confidential create (the create's
// confidential field) that no live worker can take: none runs confidential
// guests on a build that takes the field, or none runs the profile asked
// for. Like ErrPlacementUnsatisfiable it is NOT an ErrNoPlacementTarget:
// the API answers 409 confidential_unavailable, and the create never falls
// back to an ordinary node.
var ErrConfidentialUnavailable = models.ErrConfidentialUnavailable

// ErrConfidentialPlacementUnsupported is a confidential create that reached
// a control plane too old to filter on it (it answered without saying it
// checked). The agent fails closed, as for ErrPlacementRulesUnsupported: a
// retryable 503 that succeeds once the server tier is upgraded.
var ErrConfidentialPlacementUnsupported = fmt.Errorf("%w: the control plane runs a build that cannot place confidential sandboxes yet", ErrNoPlacementTarget)

// ErrDefaultRuntimePlacementUnsupported is a create that names no runtime,
// from a node whose own default is not runc, that reached a control plane
// too old to hold it to that default (it answered without saying it
// checked): that build places such a create on any node, which might fill
// in a weaker default. The agent fails closed, as for
// ErrPlacementRulesUnsupported: a retryable 503 that succeeds once the
// server tier is upgraded. A create that names a runtime is not affected.
var ErrDefaultRuntimePlacementUnsupported = fmt.Errorf("%w: the control plane runs a build that cannot hold a create with no runtime to this deployment's default yet; name a runtime or upgrade the servers", ErrNoPlacementTarget)

// ErrInvalidTopology is returned when the live cluster shape violates a
// production topology invariant. API layers translate this to 503 so clients
// retry after the operator fixes membership instead of treating it as a
// malformed request.
var ErrInvalidTopology = errors.New("cluster: invalid topology")

// ErrUnknownMember is returned when an operator asks to remove a node that is
// not present in the current raft configuration.
var ErrUnknownMember = errors.New("cluster: unknown raft member")

// ErrMemberStillAlive protects operators from accidentally removing a live
// control-plane node. Stop the node first, or pass force through the public
// lifecycle API when intentionally retiring a live member.
var ErrMemberStillAlive = errors.New("cluster: raft member is still alive")

// ErrLastVoter prevents an explicit removal from deleting the last voting raft
// server and leaving the cluster with no quorum path.
var ErrLastVoter = errors.New("cluster: cannot remove last raft voter")

// ErrCustomHostnameConflict is returned when an opAddCustomDomain entry asks
// the FSM to claim a hostname already held by a different sandbox. Maps to
// the same 409 the local SQLite custom-domains insert returns — the FSM is
// the cluster-wide tiebreaker that catches the race where two sandboxes on
// different owners try to claim the same hostname concurrently. The
// API/service layer surfaces this as models.ErrCustomDomainConflict after
// reading the raft Apply result.
var ErrCustomHostnameConflict = errors.New("cluster: custom hostname already in use")

const (
	// CreateBackpressureRetryAfterSeconds is the public Retry-After hint for
	// queue/concurrency backpressure. Keep it short: these rejects are caused by
	// transient in-flight create fan-in, not by a long operator action.
	CreateBackpressureRetryAfterSeconds = 5
	CapacityRetryAfterSeconds           = 30
	// InvalidTopologyRetryAfterSeconds is the hint for ErrInvalidTopology
	// rejects, which only clear when an operator reshapes the cluster
	// (promoting servers or adding workers). A long back-off keeps clients
	// from busy-retrying while the human change is in flight.
	InvalidTopologyRetryAfterSeconds = 300
	// LeaderChangeRetryAfterSeconds is the hint for a write that found no
	// reachable leader (IsLeaderUnavailable). An election settles within a
	// few heartbeats, so a short back-off.
	LeaderChangeRetryAfterSeconds = 2
)

// PlacementState distinguishes a reservation (capacity held, no docker yet)
// from a placement (sandbox materialized). Empty defaults to Placed so
// pre-reservation snapshots restore correctly: every old row is a real
// placement, never a pending reservation.
type PlacementState string

const (
	PlacementStatePlaced   PlacementState = "" // empty = legacy/placed
	PlacementStateReserved PlacementState = "reserved"
	// PlacementStateDeleting is a distributed lifecycle fence. The current
	// owner has committed delete intent, so failover/recreate and mutations
	// must stop while durable secret/artifact cleanup completes.
	PlacementStateDeleting PlacementState = "deleting"
)

// IsReserved reports whether p is a reservation awaiting promotion.
func (p Placement) IsReserved() bool { return p.State == PlacementStateReserved }

// IsDeleting reports whether lifecycle-wide finalization owns the placement.
func (p Placement) IsDeleting() bool { return p.State == PlacementStateDeleting }

// PlacementOwnerState records the ownership lifecycle independently from the
// reservation lifecycle. Empty means the placement has an active owner.
type PlacementOwnerState string

const (
	PlacementOwnerStateActive   PlacementOwnerState = ""
	PlacementOwnerStateOrphaned PlacementOwnerState = "orphaned"
)

// IsOrphaned reports whether the placement has no active owner.
func (p Placement) IsOrphaned() bool {
	return p.OwnerNodeID == "" || p.OwnerState == PlacementOwnerStateOrphaned
}

// PlacementSecrets is the recoverability handle paired with a redacted
// placement spec. It carries a secret provider reference only — the encrypted
// secret payload lives behind the service secret provider, never in Raft
// state. There is deliberately no field for raw sealed bytes: the raft log
// and FSM snapshots are not erasable per-sandbox, so making the field
// unrepresentable is what enforces the "no secret material in the log" rule.
type PlacementSecrets struct {
	Ref     string `json:"ref,omitempty"`
	Version int    `json:"version,omitempty"`
	// Recipients is the seal recipient set chosen at reserve time for
	// failover.policy=recreate. It rides opReserve onto Placement.SecretRecipients
	// (node IDs only — never ciphertext). Reserved promotes normally repeat the
	// same set; boot ownership replay carries the durable local set so rebuilding
	// a missing placement cannot silently downgrade HA to one holder.
	Recipients []string `json:"recipients,omitempty"`
	// OwnerRef is the control-plane tenant account for this sandbox. Not
	// secret material — rides Place/Reserve so failover recreate preserves
	// tenancy when the owner-watcher uses an unscoped internal context.
	OwnerRef string `json:"owner_ref,omitempty"`
	// IncarnationID tags this placement lifetime for secret binding. Minted at
	// reserve and preserved across reassign.
	IncarnationID string `json:"incarnation_id,omitempty"`
	// SealGeneration is the seal generation last coordinated via Raft
	// (reseal / recipient expansion).
	SealGeneration int64 `json:"seal_generation,omitempty"`
}

func validatePlacementSecretHandle(sandboxID string, handle PlacementSecrets) error {
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID := strings.TrimSpace(handle.IncarnationID)
	if sandboxID == "" || strings.TrimSpace(handle.Ref) == "" || handle.Version != secretspkg.RefVersion ||
		incarnationID == "" || handle.SealGeneration <= 0 {
		return fmt.Errorf("%w: sandbox, current ref/version, incarnation, and positive generation are required", ErrInvalidSecretHandle)
	}
	parsed, err := secretspkg.ParseRef(handle.Ref)
	if err != nil || parsed.SandboxID != sandboxID || parsed.IncarnationID != incarnationID || parsed.Version != handle.Version {
		return fmt.Errorf("%w: ref does not match sandbox lifecycle", ErrInvalidSecretHandle)
	}
	return nil
}

// validateSecretRecipientUpdate enforces the one-way reseal contract before
// a recipient transition can enter Raft. Both client wrappers and the FSM call
// it so malformed or unfenced internal commands cannot publish a generation.
func validateSecretRecipientUpdate(sandboxID string, recipients []string, next PlacementSecrets, expectedIncarnationID string, expectedSealGeneration int64) error {
	sandboxID = strings.TrimSpace(sandboxID)
	expectedIncarnationID = strings.TrimSpace(expectedIncarnationID)
	if sandboxID == "" || len(normalizeSecretRecipientIDs(recipients)) == 0 {
		return fmt.Errorf("%w: sandbox id and recipients are required", ErrSecretRecipientsCASMismatch)
	}
	if expectedIncarnationID == "" || expectedSealGeneration <= 0 {
		return fmt.Errorf("%w: positive expected generation and incarnation are required", ErrSecretRecipientsCASMismatch)
	}
	if strings.TrimSpace(next.IncarnationID) != expectedIncarnationID || next.Version != secretspkg.RefVersion || next.SealGeneration <= expectedSealGeneration {
		return fmt.Errorf("%w: replacement handle must advance the current lifecycle generation", ErrSecretRecipientsCASMismatch)
	}
	parsed, err := secretspkg.ParseRef(next.Ref)
	if err != nil || parsed.SandboxID != sandboxID || parsed.IncarnationID != expectedIncarnationID || parsed.Version != next.Version {
		return fmt.Errorf("%w: replacement secret ref does not match the current lifecycle", ErrSecretRecipientsCASMismatch)
	}
	return nil
}

func (s PlacementSecrets) hasUpdate() bool {
	return s.Ref != "" || s.Version != 0 || s.SealGeneration != 0
}

func secretsFromPlacement(p Placement) PlacementSecrets {
	var recipients []string
	if len(p.SecretRecipients) > 0 {
		recipients = append([]string(nil), p.SecretRecipients...)
	}
	return PlacementSecrets{
		Ref:            p.SecretRef,
		Version:        p.SecretVersion,
		Recipients:     recipients,
		OwnerRef:       p.OwnerRef,
		IncarnationID:  p.IncarnationID,
		SealGeneration: p.SecretSealGeneration,
	}
}

func cloneBytes(in []byte) []byte {
	if len(in) == 0 {
		return nil
	}
	return append([]byte(nil), in...)
}

// Placement is one row of the FSM's placement map. Spec is the replicated
// sandbox creation request used by the new owner to re-materialize a sandbox
// after its previous owner died (see owner_watcher.go). Spec is a pointer so
// older snapshots written before spec replication still decode cleanly.
//
// SecretRef/SecretVersion identify the secret provider record that can
// rehydrate the redacted Spec on the owner or an authorized recovery target.
// They are a handle, not secret material — raw sealed bytes have no field
// anywhere in cluster state, so Raft can never fan secret material out to
// every participant.
//
// ExposedPortRoute is the replicated routing intent for one exposed sandbox
// port. Protocol drives which Caddy surface is used. HostPort is populated for
// raw TCP so every node can bind/proxy the same cluster-wide port.
type ExposedPortRoute struct {
	Protocol  string `json:"protocol"`
	HostPort  int    `json:"host_port,omitempty"`
	PublicURL string `json:"public_url,omitempty"`
	// Visibility is "token" for a port whose public URL needs a sandbox
	// token (A2), so a failover recreate gates it again; omitted for a
	// public port, so every placement written before it decodes the same.
	Visibility string `json:"visibility,omitempty"`
}

// ExposedPorts is the legacy replicated set of port→protocol intents. Newer
// code also fills ExposedPortRoutes with HostPort/PublicURL metadata so remote
// ingress nodes can install owner-aware data-plane routes. Both fields are kept
// so older snapshots still restore cleanly.
type Placement struct {
	SandboxID           string              `json:"sandbox_id"`
	OwnerNodeID         string              `json:"owner_node_id"`
	OwnerAPIURL         string              `json:"owner_api_url"`
	OwnerDataPlaneHost  string              `json:"owner_data_plane_host,omitempty"`
	OwnerState          PlacementOwnerState `json:"owner_state,omitempty"`
	OrphanedOwnerNodeID string              `json:"orphaned_owner_node_id,omitempty"`
	OrphanedUnix        int64               `json:"orphaned_unix,omitempty"`
	// OwnerSinceUnixNano is when OwnerNodeID took the placement over from
	// another node: the leader's append time (raft.Log.AppendedAt) of the
	// entry that moved it, never a clock read in apply, so every replica and
	// every replay computes the same value. 0 means no takeover is known: the
	// placement still has the owner it was created (reserved or placed)
	// with, the entry carried no append time, or an older build applied it.
	// Orphaning, and a claim back by the node it was orphaned from, keep the
	// value, as no other node owned the sandbox in between. The owner reads
	// it when it reuses a local row from an earlier ownership, to refuse the
	// sandbox tokens issued before the takeover (another node may have
	// revoked them): Service.RecreateSandboxReport.
	OwnerSinceUnixNano int64 `json:"owner_since_unix_nano,omitempty"`
	// OwnerEpoch is the Raft log index of the entry that last changed
	// OwnerNodeID: the entry that wrote the row, and every reassign, orphaning
	// and claim since (invariant I2, plan C4 part 4). Unlike
	// OwnerSinceUnixNano it is a log index, not a leader's clock, so a later
	// owner change always has a larger epoch, even across leader changes. A
	// forward carries the epoch the edge saw (HeaderOwnerEpoch), and the owner
	// compares it with its own reading. 0 means unknown (a row written by an
	// older build, or restored from its snapshot): readers then fall back to
	// looking the owner up.
	OwnerEpoch  uint64 `json:"owner_epoch,omitempty"`
	Version     uint64 `json:"version"`
	CreatedUnix int64  `json:"created_unix"`
	UpdatedUnix int64  `json:"updated_unix"`
	// Name is the small, hot copy of Spec.Name used to rebuild the cluster-wide
	// uniqueness index without loading the larger recovery spec payload.
	Name string `json:"name,omitempty"`
	// RecoveryRef points at the out-of-snapshot recovery payload for this row.
	// Spec/secret fields are hydrated from that store only for point lookups and
	// recreate flows.
	RecoveryRef string                       `json:"-"`
	Spec        *models.CreateSandboxRequest `json:"spec,omitempty"`
	// PublicTraffic mirrors Spec.AllowPublicTraffic on the HOT row.
	//
	// Spec is split into the recovery store on write and redacted from every
	// paged/point read, so a dedicated ingress node — which has no FSM and
	// reads only those pages — never saw it. The ingress route builder skips
	// any placement whose public-traffic flag it cannot see, so on a hetero
	// cluster it installed no L4 route for any remote sandbox: raw TCP
	// exposures were unreachable (T18, UC-34). HTTP kept working only through
	// the per-request ingress proxy fallback. One bool rides the row instead.
	//
	// false means "not public, or recorded by a build that predates this
	// field"; placementAllowsPublicTraffic still consults Spec when present,
	// so a legacy row behaves exactly as before until its next write.
	PublicTraffic bool `json:"public_traffic,omitempty"`
	// FailoverRecreate mirrors Spec.Failover.ShouldRecreate() on the HOT row,
	// for the same reason as PublicTraffic: an ingress reads only redacted
	// pages and feed rows. When it loses the servers past the ownership
	// lease it puts only these sandboxes in flux, since only they can be
	// handed to another worker behind its back (placementMovableOnFailover).
	// false means "no recreate policy, or recorded by a build that predates
	// this field"; a row read with its Spec still consults the Spec.
	FailoverRecreate bool `json:"failover_recreate,omitempty"`
	// EgressProfiles / EgressInlineHostnames mirror Spec.EgressProfiles and
	// the hostname count of Spec.NetworkAllowOut on the HOT row, for the
	// FSM's profile reference index and union-cap check (D21). Empty for a
	// sandbox without profiles.
	EgressProfiles        []string `json:"egress_profiles,omitempty"`
	EgressInlineHostnames int      `json:"egress_inline_hostnames,omitempty"`
	// KubeClaim says whether the sandbox was made by an agent-sandbox
	// claim (its spec's KubeClaimTag), so a claim list skips every other
	// sandbox without reading its spec (C17). Derived from the spec on the
	// hot row, as FailoverRecreate is. Zero is "not known": a row an older
	// build wrote or rewrote, which a reader checks against the spec.
	KubeClaim KubeClaimMark `json:"kube_claim,omitempty"`
	// QuotaCPU / QuotaMemoryMB mirror the size a team's sandbox asked for
	// (Spec.CPU / Spec.MemoryMB with server defaults) on the HOT row, so the
	// FSM's team-usage index is rebuilt on Restore without hydrating specs
	// (fsm_team_quotas.go). Zero for a sandbox no team owns.
	QuotaCPU      float64 `json:"quota_cpu,omitempty"`
	QuotaMemoryMB int     `json:"quota_memory_mb,omitempty"`
	SecretRef     string  `json:"secret_ref,omitempty"`
	SecretVersion int     `json:"secret_version,omitempty"`
	// SecretRecipients is the seal recipient set recorded at reserve time
	// (owner + N backups). The create target seals to this set and must not
	// recompute it. It is empty only when the placement has no replicated
	// credential payload.
	SecretRecipients []string `json:"secret_recipients,omitempty"`
	// IncarnationID uniquely tags this placement lifetime for secret refs /
	// seal bindings. Minted at reserve and preserved on reassign/promote.
	IncarnationID string `json:"incarnation_id,omitempty"`
	// SecretSealGeneration is the last Raft-coordinated seal generation for
	// this placement (reseal CAS). It is 0 only when no secret was sealed.
	SecretSealGeneration int64 `json:"secret_seal_generation,omitempty"`
	// OwnerRef is the control-plane tenant account (tenancy). Distinct from
	// OwnerNodeID (which cluster node hosts the sandbox).
	OwnerRef string `json:"owner_ref,omitempty"`
	// Confidential, ConfidentialImage, ConfidentialCommand and
	// ConfidentialEnv are the server's record that the sandbox runs as a
	// confidential guest, of the image its create named, of the program
	// it runs (PCR16's cmd= text: "image", or the SHA-256 of the create's
	// container_command) and of its sealed env (PCR16's env= text: the
	// box's digest, or "none"): set by a server's reservation only, kept
	// by every later write (fsm_confidential.go). A server releases the
	// guest's token against them, never against the spec, which the owner
	// node writes.
	Confidential        bool   `json:"confidential,omitempty"`
	ConfidentialImage   string `json:"confidential_image,omitempty"`
	ConfidentialCommand string `json:"confidential_command,omitempty"`
	ConfidentialEnv     string `json:"confidential_env,omitempty"`
	// AuditNodeIDs is the bounded history of nodes that have owned this
	// sandbox and may therefore hold local audit evidence. It lets audit reads
	// remain O(owner changes), rather than fanning out to every worker after a
	// failover or delete. AuditNodesTruncated forces the reader to fall back to
	// full worker fan-out so the bound can never create a silent evidence gap.
	AuditNodeIDs        []string `json:"audit_node_ids,omitempty"`
	AuditNodesTruncated bool     `json:"audit_nodes_truncated,omitempty"`
	// AuditHandoffs are the newest snapshot moves of this sandbox that
	// carried its audit records, as the leader recorded them after each
	// swap (fsm_move_audit.go). The audit read checks that the node a move
	// went to still holds what it took in. Newest maxPlacementAuditHandoffs.
	AuditHandoffs []AuditHandoff `json:"audit_handoffs,omitempty"`

	ExposedPorts      map[int]string           `json:"exposed_ports,omitempty"`
	ExposedPortRoutes map[int]ExposedPortRoute `json:"exposed_port_routes,omitempty"`
	// CustomHostnames is the replicated set of user-bound hostnames pointing at
	// this sandbox. Kept sorted and lower-cased so snapshot bytes are stable
	// across rebuilds and every node derives the same Caddy matcher order. The
	// FSM additionally maintains a hostname→sandboxID index so the TLS-ask
	// resolver and ingress reconciler can look up ownership in O(1) from any
	// node, including the ingress-only ones that don't run the local SQLite
	// custom-domains table. Hostnames are added/removed via the
	// opAddCustomDomain/opRemoveCustomDomain raft commands; opPlace preserves
	// the existing slice the same way ExposedPorts is preserved so a
	// re-place/reassign cannot erase domains a prior raft entry installed.
	CustomHostnames []string `json:"custom_hostnames,omitempty"`
	// State is empty for materialized placements, PlacementStateReserved for
	// capacity-only intents, and PlacementStateDeleting while lifecycle-wide
	// finalization owns the row. Reserved and deleting states are eligible for
	// TTL-driven reconciliation; opPlace promotes a reservation to empty.
	State PlacementState `json:"state,omitempty"`
	// ExpiresUnix bounds reserved and deleting states. The leader reconciler
	// cancels expired reservations and completes abandoned exact-lifecycle
	// deletes after their finalization lease expires.
	ExpiresUnix int64 `json:"expires_unix,omitempty"`
	// ReservedWhenFenced marks a reservation that opBeginDelete fenced while
	// the cut-off window was open: a failed reserved create rolling back. Its
	// opDelete then writes no cut-off tombstone, like a cancelled reservation
	// (recordCutoffTombstoneLocked). Set only while the window is open, so a
	// cell that never opens it keeps the same rows and snapshots, and every
	// replica sets it alike: the window opens only once every server's build
	// knows this field (cutoffSharesFSMOpsVersion).
	ReservedWhenFenced bool `json:"reserved_when_fenced,omitempty"`
	// ReservedBy is the node that sent a reservation, as the leader saw it
	// (stampProposal); with the reservation's target, the only worker or
	// gateway that may cancel it (peer_proposals.go). Empty on a placed row
	// and on a reservation from before the leader recorded it.
	ReservedBy string `json:"reserved_by,omitempty"`
	// RunState is the run state the owner last reported (opSetRunStates,
	// fsm_run_state.go); empty until it reports one. RunStateIndex is the
	// Raft index of that report. Neither moves Version: merge two copies of
	// a row with placementAtLeast.
	RunState       RunState `json:"run_state,omitempty"`
	RunStateReason string   `json:"run_state_reason,omitempty"`
	RunStateIndex  uint64   `json:"run_state_index,omitempty"`
}

// AuditACL is the minimal post-delete existence/authorization and evidence-node
// record retained in Raft. OwnerRef may be empty for operator-owned local
// workflows. It deliberately carries no spec, routes, secret refs, or events.
type AuditACL struct {
	SandboxID           string   `json:"sandbox_id"`
	IncarnationID       string   `json:"incarnation_id,omitempty"`
	OwnerRef            string   `json:"owner_ref"`
	AuditNodeIDs        []string `json:"audit_node_ids,omitempty"`
	AuditNodesTruncated bool     `json:"audit_nodes_truncated,omitempty"`
	// AuditHandoffs are the placement's at its delete: the post-delete
	// audit read checks them as it checks a live one's.
	AuditHandoffs []AuditHandoff `json:"audit_handoffs,omitempty"`
	ExpiresUnix   int64          `json:"expires_unix,omitempty"`
	// RetainedVersion is the Raft log index of the delete that created this
	// row. It provides a deterministic latest-lifecycle ordering without wall
	// clocks or a second replicated table.
	RetainedVersion uint64 `json:"retained_version"`
	// AwaitNodes are the nodes that may still hold a copy and have not
	// said it is gone (delete_proof_await.go). While any is left, the
	// record outlives its expiry and the cap.
	AwaitNodes []string `json:"await_nodes,omitempty"`
}

type AuditACLResponse struct {
	ACL    AuditACL `json:"acl"`
	Exists bool     `json:"exists"`
}

// Member is a snapshot of a peer's gossiped state.
type Member struct {
	NodeID string `json:"node_id"`
	// NodeName is the operator-friendly display label (SB_NODE_NAME). Empty
	// for peers running pre-NodeName builds; dashboards fall back to NodeID.
	NodeName      string `json:"node_name,omitempty"`
	APIURL        string `json:"api_url"`
	DataPlaneHost string `json:"data_plane_host,omitempty"`
	RaftAddr      string `json:"raft_addr,omitempty"`
	// InternalURL is the required cluster-internal mTLS endpoint used for peer
	// RPC and leader-forwarded applies.
	InternalURL string `json:"internal_url,omitempty"`
	// GossipAddr is where memberlist reaches the member: its IP and gossip
	// port, from memberlist's own node table, not from the gossiped record.
	// So it is an IP even when every other address is a name, and it is
	// still here when the record was cut down to fit (gossipwire.Fit); it
	// costs the record no bytes. Empty for a member known without memberlist
	// (a Noop node, or a server's answer from an older build).
	GossipAddr string `json:"gossip_addr,omitempty"`
	// Role is the peer's gossiped SB_NODE_ROLE. Empty for older builds that
	// pre-date the field; callers treat empty as the legacy "mixed" default.
	Role string `json:"role,omitempty"`
	// PublicHost is the peer's gossiped public ingress address
	// (config.EffectivePublicHost). Aggregated by Cluster.IngressTargets to
	// answer the DNS-helper API. Empty for peers without a public host set
	// or running pre-PublicHost builds.
	PublicHost string `json:"public_host,omitempty"`
	// FSMOpsVersion is the peer's gossiped FSM op set (0 for older builds).
	FSMOpsVersion int               `json:"fsm_ops_version,omitempty"`
	Alive         bool              `json:"alive"`
	Capacity      capacity.Snapshot `json:"capacity"`
	// CapacityUpdatedUnix is when this node's last capacity heartbeat was
	// observed by the scheduler. CapacityStale means the last heartbeat is
	// missing or too old for placement admission.
	CapacityUpdatedUnix int64 `json:"capacity_updated_unix,omitempty"`
	CapacityStale       bool  `json:"capacity_stale,omitempty"`
	// PATScope is the peer's gossiped SB_PAT_SCOPE: "host", or empty for
	// the default "any" (and for older builds). It feeds the
	// aerolvm_pat_scope_drift gauge and grants nothing.
	PATScope string `json:"pat_scope,omitempty"`
	// Version is the peer's gossiped sandboxd build ("bv"). Empty for a peer
	// on a build that predates the field.
	Version string `json:"version,omitempty"`
	// Arch is the peer's gossiped CPU type ("ar"). Empty for a peer on a
	// build that predates the field.
	Arch string `json:"arch,omitempty"`
	// Restarting says the node announced a restart on SIGTERM ("rs", C8):
	// placement sends it nothing new, and the leader waits the restart
	// window, not only the grace, before moving its sandboxes.
	Restarting bool `json:"restarting,omitempty"`
	// CellLinked says the node is a remote-mode gateway that holds a link
	// to its control cell ("cl"). False on every other node, and on a
	// peer on a build that predates the field.
	CellLinked bool `json:"cell_linked,omitempty"`
	// LinkServer says the node serves the BYOC link ("lk"): a remote cell.
	LinkServer bool `json:"link_server,omitempty"`
	// CAKeyHeld says whether a server holds the cluster CA key ("ck",
	// #2473). Nil on a gateway or worker, in external-CA mode, on a peer
	// on an older build, and when its record had to be cut to fit.
	CAKeyHeld *bool `json:"ca_key_held,omitempty"`
	// JoinProxy is the join listener a server runs behind trusted proxies
	// ("jp", #2785): joinproxy.Token of its ranges and mode, such as
	// "r:ef0c6a94f7e3c89b". Empty on a server with no trusted range, on a
	// gateway or worker, on a peer on an older build, and when its record
	// had to be cut to fit. The Kubernetes operator reads it to know every
	// server takes the link routers' PROXY header before it asks them to
	// send one.
	JoinProxy string `json:"join_proxy,omitempty"`
	// Voter and Leader come from the Raft configuration and leadership, not
	// gossip, so only a Raft server can fill them in (AnnotateRaftRoles).
	// Both stay false for workers, ingress nodes and any member listed
	// without a Raft view; an agent's Members() carries a server's answer.
	Voter  bool `json:"voter,omitempty"`
	Leader bool `json:"leader,omitempty"`
}

// LocalSandboxState is one entry in the boot-time AssertOwnership payload.
// Carrying Spec + ExposedPorts (rather than just an ID) lets the boot replay
// backfill the FSM with everything a future failover-recreate needs — without
// this, sandboxes that pre-date cluster mode (or pre-date the spec/ports
// replication features) would never gain a replicated spec until their next
// mutating call.
//
// Spec MUST be redacted (no plaintext registry password / mount credentials)
// before being handed to AssertOwnership; Secrets carries the provider ref
// that the new owner re-merges on recreate. cmd/sandboxd takes care of this
// via service.SealAndDistribute + RedactClusterSecrets so the
// cluster layer never sees plaintext. Secrets may be empty when the sandbox
// has no secrets to ship.
type LocalSandboxState struct {
	ID           string
	Spec         *models.CreateSandboxRequest
	Secrets      PlacementSecrets
	ExposedPorts map[int]ExposedPortRoute
	// CustomHostnames is the per-sandbox bound hostname set known to the
	// local store. Carried through AssertOwnership so a sandbox created before
	// the FSM learned about its hostnames (e.g. cluster mode enabled after the
	// sandbox already had custom domains) backfills the replicated set on
	// boot — without this a failover-recreate would lose the user's TLS
	// matchers.
	CustomHostnames []string
}

// PlacementTarget is returned by SelectPlacement.
type PlacementTarget struct {
	NodeID        string
	APIURL        string
	DataPlaneHost string
	// InternalURL is the peer's required cluster-internal mTLS URL.
	InternalURL string
	IsSelf      bool
}

// PlacementReservation is one item in a leader-side batch reservation request.
// Redacted MUST have plaintext credentials stripped before the caller passes it
// in; Secrets carries only a provider handle (and optional Recipients for the
// reserve-time seal set).
type PlacementReservation struct {
	SandboxID string
	Target    PlacementTarget
	Redacted  *models.CreateSandboxRequest
	Secrets   PlacementSecrets
	TTL       time.Duration
}

// OwnerInfo is returned by OwnerOf.
type OwnerInfo struct {
	NodeID string
	APIURL string
	// InternalURL is the owner's required cluster-internal mTLS URL.
	InternalURL string
	IsSelf      bool
	// Epoch is the placement's OwnerEpoch when it was read (0: unknown).
	Epoch uint64
}

// Endpoint binds a peer identity to its cluster-internal mTLS URL. APIURL is
// response metadata; ForwardHTTP never uses it as a downgrade.
type Endpoint struct {
	NodeID      string
	InternalURL string
	APIURL      string
}

// SandboxRecreator is the cluster's escape hatch back into the service layer
// for the failover-recreate path. The owner watcher (see owner_watcher.go)
// invokes RecreateSandbox for any FSM placement that points to self but has
// no corresponding local sandbox — typically because the previous owner died
// and the dead-owner reconciler reassigned the placement here.
//
// exposedPorts carries the replicated port routing intents the previous owner
// had recorded; the implementation is expected to re-issue ExposePort for each
// entry after the create succeeds. Raw TCP entries include the original
// HostPort so the recreated owner can preserve the public endpoint when the
// port is available on the new node.
//
// Implementations MUST be idempotent: the watcher polls and may invoke
// RecreateSandbox multiple times for the same id while a previous attempt is
// still in flight or after an unexpected restart.
//
// secrets is the provider ref that can rehydrate the redacted spec. Legacy
// sealed bytes may be present only for old placement rows. The implementation
// is expected to resolve and re-merge it before instantiating the container —
// without this step, recreated sandboxes would lose access to the user's
// private registry / mount credentials.
type SandboxRecreator interface {
	RecreateSandbox(ctx context.Context, id string, spec models.CreateSandboxRequest, secrets PlacementSecrets, exposedPorts map[int]ExposedPortRoute) error
}

// SandboxRecreateReporter is the optional outcome-reporting form of
// SandboxRecreator. attempted is false only for a successful steady-state
// no-op where the sandbox and its replicated routes were already present.
// Failures always report attempted=true so retry/error metrics retain the
// signal that drives stuck-placement reassignment.
//
// ownerSinceUnixNano is the placement's OwnerSinceUnixNano, handed over from
// the row the watcher already read: an owner that finds a local row from an
// earlier ownership refuses the sandbox tokens issued before it took the
// placement back. Reading the placement again in the service instead would
// cost a worker one control-plane round trip per owned sandbox per tick.
type SandboxRecreateReporter interface {
	RecreateSandboxReport(ctx context.Context, id string, spec models.CreateSandboxRequest, secrets PlacementSecrets, exposedPorts map[int]ExposedPortRoute, ownerSinceUnixNano int64) (attempted bool, err error)
}

// Client is the surface the rest of the daemon (Service, API handlers)
// interacts with. Both *Cluster and *Noop satisfy it so callsites stay
// unconditional.
type Client interface {
	// SelfNodeID returns this node's stable cluster identifier.
	SelfNodeID() string
	// SelfAPIURL returns this node's externally-reachable API base URL.
	SelfAPIURL() string

	// OwnerOf returns the node currently owning sandboxID, or
	// ErrUnknownSandbox if no placement record exists.
	OwnerOf(sandboxID string) (OwnerInfo, error)

	// OwnerOfName resolves a sandbox name within ownerRef's namespace to its
	// sandbox ID and current owner. Names are unique per owner and indexed
	// from replicated specs (see name_key.go); ownerRef "" is the operator
	// namespace. Returns ErrUnknownSandbox if no placement in that namespace
	// claims name.
	OwnerOfName(ownerRef, name string) (string, OwnerInfo, error)

	// OwnerOfNameKey resolves one raw nameIndex key with no owner filtering.
	// Only the cluster-internal placement-by-name endpoint uses it; callers
	// that act for a user go through OwnerOfName.
	OwnerOfNameKey(key string) (string, OwnerInfo, error)

	// SelectPlacement chooses a node to host a new sandbox with the given
	// resource request. In single-node mode it always returns self.
	SelectPlacement(req capacity.Request) (PlacementTarget, error)

	// SelectPlacementWithCandidates is SelectPlacement plus the filtered
	// candidate slice used to build the secret recipient set at reserve time.
	// Callers that only need the winner keep using SelectPlacement.
	SelectPlacementWithCandidates(req capacity.Request) (PlacementTarget, []Member, error)

	// RecordPlacement commits sandboxID -> self into the FSM along with the
	// (optional) creation spec used to re-materialize the sandbox after a
	// failover. Idempotent — re-recording with the same owner is a no-op, and
	// passing spec=nil preserves any spec that was previously replicated for
	// this id (so a boot-time replay can't erase a richer record written by
	// the original CreateSandbox call).
	//
	// spec MUST be redacted (no plaintext credentials) before being passed in;
	// secrets is the provider handle produced by the service layer. Passing an
	// empty handle preserves any previously replicated ref (mirrors the
	// spec-preservation rule — a boot-time replay that has the spec but not
	// the secrets can't erase the original create's recoverability handle).
	RecordPlacement(ctx context.Context, sandboxID string, spec *models.CreateSandboxRequest, secrets PlacementSecrets) error

	// ClaimOrphan promotes an orphaned placement back to self. It succeeds
	// only when the placement is currently orphaned and either has no recorded
	// previous owner (legacy row) or was orphaned from this node. It preserves
	// any replicated spec/secrets when the caller passes nil.
	ClaimOrphan(ctx context.Context, sandboxID string, spec *models.CreateSandboxRequest, secrets PlacementSecrets) error

	// UpsertSpec replaces the replicated spec for sandboxID without touching
	// ownership. Mutating handlers (resize, lifecycle) call this after a
	// successful local mutation so the FSM stays current — otherwise a
	// failover-recreated sandbox would revert to its create-time shape.
	//
	// spec MUST be redacted. An empty secrets handle preserves the previously
	// replicated ref — resize/lifecycle never touch credentials, so passing an
	// empty handle is the right choice for those callers; the "real" secrets
	// are only re-shipped when the user re-runs create or rotates them
	// explicitly.
	UpsertSpec(ctx context.Context, sandboxID string, spec *models.CreateSandboxRequest, secrets PlacementSecrets) error

	// SelectPlacementForCreate is SelectPlacement plus the seal recipients for
	// sandboxID, chosen where the membership already lives. It exists so a
	// create never has to ship the candidate fleet to the caller: at 2,000
	// nodes SelectPlacementWithCandidates makes every create's answer O(fleet)
	// in bytes and allocations to produce at most a handful of node ids.
	// recipientBackups <= 0 means the create wants no fan-out and skips the
	// selection entirely.
	SelectPlacementForCreate(req capacity.Request, sandboxID string, recipientBackups int) (PlacementTarget, []string, error)

	// UpdatePlacementSecretRecipients replaces Placement.SecretRecipients
	// (and optionally the seal handle after a reseal) without touching
	// ownership or IncarnationID. expectedIncarnationID / expectedOwnerNodeID /
	// expectedSealGeneration are CAS pretenses: when the live placement
	// differs, the FSM rejects with ErrSecretRecipientsCASMismatch.
	//
	// expectedOwnerNodeID is not redundant with the other two. opReassign
	// changes the owner while preserving both the incarnation and the seal
	// generation, so without it a node that has just lost the lifecycle can
	// still land a reseal it started as owner. Pass the node this caller
	// believes coordinates the secret: itself when it owns the placement, or
	// "" for the leader-coordinated ownerless case (the empty expectation is
	// still an expectation — the FSM compares it).
	UpdatePlacementSecretRecipients(ctx context.Context, sandboxID string, recipients []string, secrets PlacementSecrets, expectedIncarnationID, expectedOwnerNodeID string, expectedSealGeneration int64) error

	// SpecOf returns the most-recently-replicated CreateSandboxRequest for
	// sandboxID, or nil if no spec is recorded (pre-cluster sandbox, or no
	// placement). The returned spec is REDACTED — no plaintext secrets. Use
	// SecretsOf to retrieve the matching provider handle if you need to
	// reconstruct the full spec for a recreate.
	SpecOf(sandboxID string) *models.CreateSandboxRequest

	// SecretsOf returns the secret provider handle paired with SpecOf's spec.
	// Empty when the sandbox was created without any private-registry / mount
	// credentials, or when the placement predates secret replication.
	SecretsOf(sandboxID string) PlacementSecrets

	// AddExposedPort records intent that sandboxID has port exposed. Raw TCP
	// routes include HostPort so every ingress node can bind/proxy the same
	// cluster-wide endpoint. Idempotent when the route metadata is unchanged.
	AddExposedPort(ctx context.Context, sandboxID string, port int, route ExposedPortRoute) error

	// RemoveExposedPort drops a port intent from the placement. Idempotent.
	RemoveExposedPort(ctx context.Context, sandboxID string, port int) error

	// ExposedPortsOf returns a copy of the replicated port route map for
	// sandboxID, or nil if none. Used by the recreator and ingress reconciler.
	ExposedPortsOf(sandboxID string) map[int]ExposedPortRoute

	// AddCustomDomain records intent that sandboxID owns hostname (already
	// canonicalized lower-case) cluster-wide. Returns ErrCustomHostnameConflict
	// when a different sandbox already holds it. Idempotent for the same
	// (sandbox, hostname) pair so retries are safe.
	AddCustomDomain(ctx context.Context, sandboxID, hostname string) error

	// RemoveCustomDomain drops hostname from sandboxID's set. No-op when the
	// hostname isn't claimed by this sandbox (the local row may already be
	// gone after a Delete) so callers can retry without special-casing.
	RemoveCustomDomain(ctx context.Context, sandboxID, hostname string) error

	// CustomDomainsOf returns a copy of the replicated hostname set for
	// sandboxID, or nil when no placement exists or the set is empty. The
	// ingress reconciler uses it to populate Caddy matchers on every node.
	CustomDomainsOf(sandboxID string) []string

	// ResolveCustomDomain answers "which sandbox owns this hostname?" from
	// the local FSM in O(1). Used by the TLS-ask handler on ingress nodes
	// that may not own the sandbox row themselves. hostname is matched
	// case-insensitively. Returns sandboxID, true when known.
	ResolveCustomDomain(hostname string) (string, bool)

	// DeletePlacement removes sandboxID from the FSM. Idempotent.
	DeletePlacement(ctx context.Context, sandboxID string) error
	// DeletePlacementExact removes only the placement lifecycle still owned by
	// expectedOwnerNodeID. It is the destroy/finalizer primitive: a delayed
	// cleanup must not erase an ID-reused or concurrently reassigned placement.
	DeletePlacementExact(ctx context.Context, sandboxID, expectedOwnerNodeID, expectedIncarnationID string) error
	// BeginDeletePlacementExact atomically freezes an exact owner/lifecycle
	// before irreversible secret and external-artifact cleanup. It is
	// idempotent for the same lifecycle and rejects reassignment races.
	BeginDeletePlacementExact(ctx context.Context, sandboxID, expectedOwnerNodeID, expectedIncarnationID string) error
	// AuditOwnerRef resolves the bounded, short-grace routing stub Raft keeps
	// for a deleted sandbox (owner_ref + evidence nodes). The stub exists only
	// for SB_AUDIT_DELETED_GRACE and under SB_AUDIT_DELETED_INDEX_MAX; the
	// durable authorization record is the evidence node's sandbox_audit_acl
	// row, and long-term history is the export backend's. PruneAuditACL
	// removes expired stubs through a deterministic Raft command.
	AuditOwnerRef(ctx context.Context, sandboxID string) (string, bool, error)
	// AuditACLForSandbox resolves an exact retained lifecycle when
	// incarnationID is non-empty, or the newest retained lifecycle otherwise.
	AuditACLForSandbox(ctx context.Context, sandboxID, incarnationID string) (AuditACL, bool, error)
	PruneAuditACL(ctx context.Context, cutoff time.Time) error

	// ReserveOnTarget writes opReserve into the FSM holding capacity + name
	// for target before the body is forwarded to it. The reservation carries
	// the redacted spec + secret ref so the target's RecordPlacement promote
	// step can run with nil Spec/empty Secrets and inherit them
	// atomically. ttl bounds how long the reservation can hold capacity if
	// the target never promotes (the leader's GC sweep cancels expired rows
	// at ~5s tick cadence). Spec MUST already be redacted — the raft log
	// must NOT carry plaintext credentials.
	ReserveOnTarget(ctx context.Context, sandboxID string, target PlacementTarget, redacted *models.CreateSandboxRequest, secrets PlacementSecrets, ttl time.Duration) error

	// CancelReservation drops a pending reservation from the FSM. No-op on
	// missing or already-promoted (Placed) rows, so router rollback / TTL GC
	// / late successful promote can race harmlessly.
	CancelReservation(ctx context.Context, sandboxID string) error

	// RenewReservation moves this node's own live reservation of sandboxID,
	// for incarnationID, to expire ttl (at most MaxReservationRenewTTL)
	// after the leader appends the renew. The target sends it while a
	// create longer than a third of the TTL runs, so the id cannot be
	// reserved again elsewhere under it (reservation_owner_fence.go). It
	// refuses and writes nothing when the row is gone, placed, expired, or
	// another node's or lifetime's (ErrReservationConflict,
	// ErrIncarnationConflict): the create must stop. It answers
	// ErrReservationRenewUnavailable, sending nothing, until every server
	// applies a renew.
	RenewReservation(ctx context.Context, sandboxID, incarnationID string, ttl time.Duration) error

	// SetNodeDrainState marks nodeID as drained (excluded from
	// SelectPlacement) or restores it to the candidate pool. Idempotent on
	// both edges. The mark lives in the FSM and survives the drained node
	// going away — the operator's intent must outlast the process they're
	// about to stop.
	SetNodeDrainState(ctx context.Context, nodeID string, drained bool) error

	// ReassignPlacement moves sandboxID to target without touching the
	// replicated spec or port intents. Used by WASM live migration once the
	// receiving node has imported a §4.8.1 checkpoint.
	ReassignPlacement(ctx context.Context, sandboxID string, target PlacementTarget) error

	// Platform-volume metadata replication. These keep a Daytona volume's
	// id/name/source consistent cluster-wide so get/list/delete-by-id survive the
	// tenant's API ownership moving between nodes. The data itself is
	// deterministic in S3/NFS and is never replicated.
	//
	// VolumeUpsert is an idempotent get-or-create: a duplicate (tenant, name)
	// converges on the existing row. It returns the canonical row and whether
	// this call created it, or ErrVolumeQuotaExceeded.
	VolumeUpsert(ctx context.Context, v models.Volume, maxPerTenant int) (models.Volume, bool, error)
	// VolumeDelete removes the (tenant, id) row, or returns ErrUnknownVolume.
	VolumeDelete(ctx context.Context, tenant, id string) error
	// VolumeByID / VolumeByName resolve a single row or return ErrUnknownVolume.
	VolumeByID(ctx context.Context, tenant, id string) (models.Volume, error)
	VolumeByName(ctx context.Context, tenant, name string) (models.Volume, error)
	// VolumesForTenant lists the tenant's rows, newest first.
	VolumesForTenant(ctx context.Context, tenant string) ([]models.Volume, error)
	// VolumeExistsForSource reports whether any replicated row points at source
	// (the reclaim worker's cluster-wide live-data guard).
	VolumeExistsForSource(ctx context.Context, source string) (bool, error)
	// VolumeAttachmentCount returns the cluster-wide live attachment count for a
	// volume. Put/Delete keep this index in the same raft log as volume metadata
	// so Daytona delete cannot miss a sandbox that lives on another worker.
	VolumeAttachmentCount(ctx context.Context, tenant, id string) (int, error)
	// VolumeAttachmentsForSandbox lists the attachments one sandbox holds
	// (a destroy finds its delete_with_sandbox volumes with it). Read-only;
	// an agent asks a server, which answers from its replicated FSM.
	VolumeAttachmentsForSandbox(ctx context.Context, sandboxID string) ([]models.VolumeAttachment, error)
	PutVolumeAttachments(ctx context.Context, attachments []models.VolumeAttachment) error
	DeleteVolumeAttachmentsForSandbox(ctx context.Context, sandboxID, incarnationID string) error

	// RegisterSnapshotNode records which node holds a snapshot's image, so a
	// snapshot-by-id GET/DELETE that lands on another node can be routed to it.
	// Idempotent and move-safe (re-register overwrites). ForgetSnapshotNode
	// drops the entry on delete. SnapshotHomeNode resolves the holder, or
	// returns ok=false when there is no entry (serve locally). Snapshots live in
	// per-node SQLite with no node column, so this replicated index is the only
	// cluster-wide home lookup.
	RegisterSnapshotNode(ctx context.Context, snapshotName, nodeID string) error
	ForgetSnapshotNode(ctx context.Context, snapshotName string) error
	SnapshotHomeNode(ctx context.Context, snapshotName string) (string, bool, error)
	// SnapshotIndexPage reads the same index in name order: up to limit of
	// owner's snapshots named after `after` (allOwners: every owner's,
	// ordered by name, then owner), each with the node that holds it. A
	// cluster-wide snapshot list asks only the nodes of one such page.
	// ready=false means the answer may be short: the replica is still
	// catching up after a restart. A snapshot whose best-effort register
	// failed is not in the index, so only its own node lists it.
	SnapshotIndexPage(ctx context.Context, owner string, allOwners bool, after string, limit int) (entries []SnapshotIndexEntry, ready bool, err error)

	// RemoveMember explicitly removes nodeID from the raft configuration after
	// marking it drained and orphaning any placements it owned. Unknown raft
	// members return ErrUnknownMember. Live members require force=true so an
	// operator cannot accidentally cut out a healthy server by typo.
	RemoveMember(ctx context.Context, nodeID string, force bool) error

	// IsNodeDrained reports whether nodeID is currently marked drained.
	// Reads the local FSM (no network hop). Used by observability endpoints
	// — placement scoring uses an internal accessor that takes one lock for
	// the whole sweep.
	IsNodeDrained(nodeID string) bool

	// ApplyEncoded is the receiving end of leader-forwarded raft writes. The
	// internal API endpoint pipes the request body through here on the leader
	// so any owner-side mutating call (Record/Upsert/Add/Remove/Delete) made on
	// a follower can transparently land on the leader's raft. Returns
	// ErrNotLeader if leadership has shifted; the forwarder retries.
	ApplyEncoded(ctx context.Context, payload []byte) error

	// AssertOwnership ensures the FSM lists self as owner for every entry in
	// local, and backfills any missing Spec / ExposedPorts so failover-recreate
	// works for sandboxes that pre-date the spec-replication features. Used at
	// boot. Idempotent.
	AssertOwnership(ctx context.Context, local []LocalSandboxState) error

	// ForwardHTTP reverse-proxies r to the given peer. Target NodeID and
	// InternalURL are required and the TLS leaf is pinned to node:<NodeID>.
	ForwardHTTP(target Endpoint, w http.ResponseWriter, r *http.Request)

	// AttachInternalHandler wires the API server's HTTP handler into the
	// cluster-internal mTLS listener so peers can reverse-proxy owner API calls
	// over the cert-pinned channel (not just leader-forwarded raft applies).
	// No-op for Noop and for Cluster instances with SB_CLUSTER_TLS_DIR unset.
	// Safe to call exactly once after construction; subsequent calls overwrite.
	AttachInternalHandler(h http.Handler)

	// Members returns a snapshot of all known cluster members.
	Members() []Member

	// LocalMembers returns the local gossip membership view without a
	// control-plane HTTP round-trip. Hot paths (list failover_ready) prefer
	// this over Members() on agent nodes so a page of sandboxes does not
	// fan out N membership RPCs.
	LocalMembers() []Member

	// IngressTargets aggregates live ingress-role nodes' gossiped PublicHost
	// values into the set of public addresses users must point DNS at for
	// custom domains. Hostnames and raw IPs are partitioned via net.ParseIP;
	// duplicates are removed; output ordering is stable so the API response
	// is byte-identical across calls when membership is unchanged. Source
	// reflects whether the cluster published a hostname, IPs, both, or
	// nothing usable (see models.IngressTargetSource*). Service-layer
	// IngressDNSTarget wraps this; clients hit GET /v1/ingress/dns.
	IngressTargets() models.IngressTarget

	// Placements returns the local FSM's hot placement snapshot. Recovery
	// payloads (Spec/secrets) are omitted; use PlacementOf/SpecOf for point
	// lookups that need them.
	Placements() []Placement

	// PlacementsForShards returns only placements whose sandbox ID belongs to
	// one of the requested placement shards. Ingress nodes use this instead of
	// pulling the full global placement map; server nodes serve it from the
	// FSM shard index and agent nodes delegate it to a server-role control
	// plane peer. Empty Shards means "all placements." Returned rows are hot
	// rows without Spec/secrets.
	PlacementsForShards(filter PlacementShardFilter) []Placement

	// PlacementPage returns a bounded global placement-index page sorted by
	// sandbox ID. It is the scalable read path for operators/control planes
	// that need to enumerate large clusters without asking every worker for
	// its local DB. Returned rows are hot rows without Spec/secrets.
	PlacementPage(req PlacementPageRequest) PlacementPageResponse

	// PlacementOf returns the full Placement record for sandboxID and true,
	// or a zero Placement and false if no record exists. Operator/debug
	// endpoints use this for convergence-status reads where the per-aspect
	// getters (OwnerOf/ExposedPortsOf) would lose the placement.Version
	// needed to compute "is this sandbox's route installed yet on this node".
	PlacementOf(sandboxID string) (Placement, bool)

	// PlacementsByIDs returns hot placement rows for the requested sandbox IDs
	// without dumping the full Placements() view. Missing IDs are omitted.
	// Used by list/get failover_ready batching so a page of N sandboxes does
	// not pay for a full FSM scan.
	PlacementsByIDs(ids []string) map[string]Placement

	// AuthoritativePlacementsByIDs returns the same bounded point set from the
	// current Raft leader. Unlike PlacementsByIDs, an unavailable or changing
	// leader is an error rather than an empty result. Destructive reconcilers
	// use this so a stale follower/control-plane outage cannot masquerade as
	// placement absence and retire live lifecycle data.
	AuthoritativePlacementsByIDs(ctx context.Context, ids []string) (map[string]Placement, error)

	// PlacementVersion is the FSM's monotonic apply counter — bumps on every
	// raft log entry the FSM applied. Exposed for metrics/observability and
	// as a tie-breaker for tests; the ingress reconciler now uses
	// SubscribePlacement to wake on apply rather than polling this counter.
	// Zero means "no version data" (Noop or fresh cluster).
	PlacementVersion() uint64

	// PlacementViewForShards is PlacementsForShards with the placement
	// version that view is current to, decided with the view itself: the
	// FSM's applied index read before the view on a Raft node; on an Agent
	// the delta feed's cursor read with its rows (deletes included), a
	// fresh page walk's highest row or the highest of the walks that
	// finished before it started (deletes of rows they saw), or, when the
	// walk failed, the cached view's own highest row. Point reads (PlacementOf, OwnerOf,
	// PlacementsByIDs) never count, though they move PlacementVersion: a
	// row a point read saw may not be in the view yet. The ingress
	// reconciler records it as installed after a good pass. Zero means "no
	// version data" (Noop).
	PlacementViewForShards(filter PlacementShardFilter) ([]Placement, uint64)

	// SubscribePlacement returns a buffered (cap=1) channel that receives a
	// signal after every FSM apply on this node. The channel is fed directly
	// from FSM.Apply, so a leader-side commit reaches every node's
	// subscribers as soon as raft delivers the log entry — no poll interval.
	//
	// Multiple applies between reads collapse into one wake (cap=1, drops on
	// full). Cancel ctx (or the returned cancel func) to deregister; both
	// are safe to call multiple times. Callers MUST tolerate spurious wakes —
	// the channel says "something changed in the FSM," not "the placement
	// you care about changed."
	//
	// In single-node mode (Noop) the returned channel never fires; this is
	// safe to use in a select{} alongside a ticker because Go's select treats
	// a never-firing nil channel as permanently un-ready, not an error.
	SubscribePlacement(ctx context.Context) <-chan struct{}

	// Leader returns the node ID of the current Raft leader, empty if none.
	Leader() string

	// Close shuts down the cluster cleanly.
	Close() error
}
