package cluster

import (
	"bytes"
	"container/heap"
	"context"
	"encoding/gob"
	"encoding/json"
	"expvar"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/subcawire"
	"github.com/google/btree"
	"github.com/hashicorp/raft"
)

// Operation codes for raft log entries.
type opCode uint8

const (
	maxPlacementAuditNodes = 64

	opPlace                  opCode = 1
	opDelete                 opCode = 2
	opReassign               opCode = 3
	opUpsertSpec             opCode = 4  // overwrite Placement.Spec without touching ownership
	opAddExposedPort         opCode = 5  // record one (port, protocol) intent
	opRemoveExposedPort      opCode = 6  // drop one port intent
	opReserve                opCode = 7  // hold capacity + name for a chosen owner before docker
	opCancelReserve          opCode = 8  // release a pending reservation (rollback or TTL GC)
	opSetNodeDrainState      opCode = 9  // operator-set "exclude from placement" mark for a node
	opOrphanOwner            opCode = 10 // atomically orphan all placements owned by a dead node
	opClaimOrphan            opCode = 11 // reclaim an orphaned placement back to its previous owner
	opReserveBatch           opCode = 12 // hold capacity + names for a create burst in one raft entry
	opAddCustomDomain        opCode = 13 // bind one user hostname to a placement (cluster-wide unique)
	opRemoveCustomDomain     opCode = 14 // release one previously-bound hostname
	opUpsertVolume           opCode = 15 // get-or-create a platform-volume metadata row (cluster-wide)
	opDeleteVolume           opCode = 16 // remove a platform-volume metadata row
	opPutVolumeAttach        opCode = 17 // upsert platform-volume attachment rows (cluster-wide)
	opDeleteVolumeAttach     opCode = 18 // drop all platform-volume attachments for one sandbox
	opPruneAuditACL          opCode = 19 // bounded-retention cleanup for post-delete owner ACLs
	opUpdateSecretRecipients opCode = 20 // replace Placement.SecretRecipients (+ optional secret handle) without touching ownership/incarnation
	opBeginDelete            opCode = 21 // freeze one exact owner/lifecycle before irreversible finalization
	opRetireNodeStorage      opCode = 22 // operator attestation that a node's storage was destroyed
	opRevokeNodeStorage      opCode = 23 // withdraw such an attestation
	opPublishArtifactCatalog opCode = 24 // replace one node's slice of a template / JS-bundle catalogue
	opAllocateArtifactEpoch  opCode = 25 // issue one publisher its fencing token for a catalogue kind
	// opReportStorageObligations = 26: owner delete-outbox snapshots folded by
	// the leader (storage_obligations.go).
	// 26 is opReportStorageObligations (storage_obligations.go); 27/28 are the
	// egress-profile ops (fsm_egress_profiles.go); 31/32 are the API-token
	// ops (fsm_tokens.go); 33/34 are the warm-pool ops (fsm_warm_pools.go);
	// 35-37 are the identity ops (fsm_identity.go); 38/39 are the team-quota
	// ops (fsm_team_quotas.go); 40/41 are the volume-reclaim ops
	// (fsm_volume_reclaims.go); 42 is opDenyNode (fsm_node_deny.go); 43-47
	// are the join ops (fsm_join.go); 48-50 are the active version and
	// rollout ops (fsm_rollout.go); 51 is opSetRunStates (fsm_run_state.go);
	// 52 is opAdmitNodeByCert (fsm_join.go); 53 is opSetKubeWarmDepths
	// (fsm_kube_warm.go); 54 is opMoveHandoff (fsm_move_handoff.go); 55 is
	// opPutServerSigning (fsm_server_signing.go); 56 is opRecordMoveAudit
	// (fsm_move_audit.go); 57/58 are the brake ops (brake.go); 59 is
	// opPutGatewayKeys (fsm_gateway_keys.go); 60/61 are the sign-in ops
	// (fsm_signin.go); 62 is opSetOperatorVersion (operator_skew.go); 63 is
	// opSubCARenewal (fsm_subca_renewal.go); 64 is opSetCreateControl
	// (fsm_create_control.go); 65 is opSetCellGeneration
	// (fsm_cell_generation.go); 66-68 are the cut-off share ops
	// (fsm_cutoff_shares.go) and 69 opCutoffWindow (fsm_cutoff_window.go);
	// 70 is opActionLog (fsm_action_log.go); 71 is opUncarryAPITokens
	// (fsm_token_uncarry.go); 72 is opConfirmRestoredPlacements
	// (restore_holds.go); 73 is opRegisterCutoff (fsm_cutoff_register.go);
	// 74 is opReportRestoreHolds (restore_hold_reports.go; a placeholder);
	// 75 is opAdminEndFreeze (unplaced_decide.go; a placeholder); 76 is
	// opConfirmDestroyed (delete_proof_await.go; a placeholder); 77 is
	// opMarkAPITokenFirstUse (fsm_token_first_use.go; a placeholder).
	opRegisterSnapshotNode opCode = 29 // record which node holds a snapshot's image (name → node, cluster-wide)
	opForgetSnapshotNode   opCode = 30 // drop a snapshot's name → node entry (on delete / node death)
)

// command is the wire format for one raft log entry. Recovery payloads ride
// inline: Spec plus the SecretRef/SecretVersion provider handle travel in the
// entry itself, quorum-committed with the placement they describe (see
// recovery_replication.go for the size cap). Any Spec MUST be redacted of
// plaintext credentials before encoding — there is deliberately no field for
// raw sealed bytes, because log entries and FSM snapshots are not erasable
// per-sandbox.
// Port/Protocol carry one (port, protocol) tuple for opAddExposedPort and
// opRemoveExposedPort — replicated as intent-only so the new owner picks a
// fresh host port from its own pool.
//
// Secrets follow the same preserve-on-empty rule as Spec at the FSM level: an
// opPlace or opUpsertSpec that omits SecretRef/SecretVersion does NOT erase a
// previously-replicated handle. That lets resize/lifecycle write-throughs
// (which never touch credentials) leave the secret ref alone, and lets
// boot-time replays that have the spec but not the secret provider handle
// avoid clobbering the original.
type command struct {
	Op                 opCode                       `json:"op"`
	SandboxID          string                       `json:"sandbox_id"`
	OwnerNodeID        string                       `json:"owner_node_id,omitempty"`
	OwnerAPIURL        string                       `json:"owner_api_url,omitempty"`
	OwnerDataPlaneHost string                       `json:"owner_data_plane_host,omitempty"`
	Spec               *models.CreateSandboxRequest `json:"spec,omitempty"`
	SecretRef          string                       `json:"secret_ref,omitempty"`
	SecretVersion      int                          `json:"secret_version,omitempty"`
	// SecretRecipients rides opReserve and is preserved by opPlace.
	SecretRecipients []string `json:"secret_recipients,omitempty"`
	// IncarnationID rides opReserve and is preserved by opPlace/opReassign.
	IncarnationID string `json:"incarnation_id,omitempty"`
	// SecretSealGeneration accompanies the provider handle on initial place and
	// later recipient reseals.
	SecretSealGeneration int64 `json:"secret_seal_generation,omitempty"`
	// ExpectedIncarnationID fences mutations of an existing placement from
	// applying to another sandbox lifetime. ExpectedOwnerNodeID additionally
	// fences destructive owner-side cleanup from a concurrent reassignment.
	// ExpectedOwnerNodeIDSet distinguishes "expect orphaned owner" (the empty
	// owner ID) from commands which do not request an owner comparison.
	// ExpectedSealGeneration is the opUpdateSecretRecipients generation CAS.
	ExpectedIncarnationID  string `json:"expected_incarnation_id,omitempty"`
	ExpectedOwnerNodeID    string `json:"expected_owner_node_id,omitempty"`
	ExpectedOwnerNodeIDSet bool   `json:"expected_owner_node_id_set,omitempty"`
	ExpectedSealGeneration int64  `json:"expected_seal_generation,omitempty"`
	// CheckRestoredFrozen makes opReassign refuse, and opOrphanOwner keep, a
	// row from before the cell's restore (restored_frozen.go). Only the
	// leader sets it, once every Raft server applies it.
	CheckRestoredFrozen bool `json:"check_restored_frozen,omitempty"`
	// ExpectedPlacementVersion is opUpsertSpec's compare-and-set: the
	// Placement.Version of the spec the writer read and patched. Apply
	// refuses the write (ErrSpecVersionConflict) when the placement has
	// moved since. Zero asks for no check, which is every entry written
	// before the fence and every one a proposer writes while an older server
	// is still in the cluster (spec_version_fence.go).
	ExpectedPlacementVersion uint64 `json:"expected_placement_version,omitempty"`
	// MoveToken is opMoveHandoff's token: set, the leader opens a snapshot
	// move's handoff; empty, the owner aborts it (fsm_move_handoff.go).
	// ExpectedMoveToken is opReassign's check of that handoff: the swap
	// lands only while the placement still holds it. Both are omitted when
	// empty, so commands from before them replay byte for byte.
	MoveToken         string `json:"move_token,omitempty"`
	ExpectedMoveToken string `json:"expected_move_token,omitempty"`
	// MoveAudit is opRecordMoveAudit's summary (fsm_move_audit.go).
	MoveAudit *AuditHandoff `json:"move_audit,omitempty"`
	// OwnerRef is the control-plane tenant account.
	OwnerRef  string `json:"owner_ref,omitempty"`
	Port      int    `json:"port,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	HostPort  int    `json:"host_port,omitempty"`
	PublicURL string `json:"public_url,omitempty"`
	// Visibility is opAddExposedPort's port visibility ("token" for a
	// sandbox-token-gated port, A2). Omitted for public, so commands from
	// before it replay byte for byte.
	Visibility string `json:"visibility,omitempty"`
	// ExpiresUnix is set on opReserve to bound how long a reservation holds
	// capacity before the leader GC sweep cancels it. Ignored by every other
	// op; promotion via opPlace clears the reservation's expiry implicitly by
	// transitioning State back to Placed.
	ExpiresUnix int64 `json:"expires_unix,omitempty"`
	// ReservedBy is the node that sent an opReserve or opReserveBatch. The
	// leader writes it (stampProposal), whatever the sender put here.
	ReservedBy string `json:"reserved_by,omitempty"`
	// Confidential, ConfidentialImage, ConfidentialCommand and
	// ConfidentialEnv ride a server's opReserve: the placement's
	// confidential record (fsm_confidential.go). Only a server's command
	// may carry them (peerMayPropose).
	Confidential        bool   `json:"confidential,omitempty"`
	ConfidentialImage   string `json:"confidential_image,omitempty"`
	ConfidentialCommand string `json:"confidential_command,omitempty"`
	ConfidentialEnv     string `json:"confidential_env,omitempty"`
	// AuditIndexMax caps the retained post-delete audit index. Carried in the
	// command (not read from node config) so every replica evicts identically;
	// zero means the compiled-in default.
	AuditIndexMax int64 `json:"audit_index_max,omitempty"`
	// ArtifactKind/ArtifactTenant/ArtifactRows carry one node's published
	// slice of a template or JS-bundle catalogue (see artifact_catalog.go).
	// NodeID names the publisher. Replicating this metadata is what turns a
	// fleet-wide list fan-out into a local read.
	ArtifactKind string               `json:"artifact_kind,omitempty"`
	ArtifactRows []ArtifactCatalogRow `json:"artifact_rows,omitempty"`
	// ArtifactEpoch + ArtifactRevision version one publisher's snapshot;
	// ArtifactChunkFirst/Final delimit its chunk sequence.
	ArtifactEpoch      int64 `json:"artifact_epoch,omitempty"`
	ArtifactRevision   int64 `json:"artifact_revision,omitempty"`
	ArtifactChunkFirst bool  `json:"artifact_chunk_first,omitempty"`
	ArtifactChunkFinal bool  `json:"artifact_chunk_final,omitempty"`
	// ArtifactWithdraw removes the publisher's coverage instead of replacing
	// its inventory.
	ArtifactWithdraw bool `json:"artifact_withdraw,omitempty"`
	// ArtifactHolder identifies the PROCESS asking for a token on
	// opAllocateArtifactEpoch. It makes a retried allocation idempotent: the
	// same holder is handed back the epoch it was already issued instead of
	// burning a new one on every lost response.
	ArtifactHolder string `json:"artifact_holder,omitempty"`
	// StorageRetirement carries the operator attestation for
	// opRetireNodeStorage (NodeID names the attested node). Deletion
	// obligations live on whichever node owns them, so the attestation has to
	// be replicated administrative metadata rather than a row on whichever
	// node the operator's request happened to reach.
	StorageRetirement *NodeStorageRetirement `json:"storage_retirement,omitempty"`
	// ObligationReports carries owner delete-outbox snapshots for
	// opReportStorageObligations (storage_obligations.go).
	ObligationReports []StorageObligationReport `json:"obligation_reports,omitempty"`
	// StampUnixNano is the proposer's clock, carried IN the entry so every
	// replica applies the same time: the leader's batch receive time for
	// opReportStorageObligations, the drain time for opSetNodeDrainState.
	// Apply must never read the wall clock.
	StampUnixNano int64 `json:"stamp_unix_nano,omitempty"`
	// NodeID + Drained are populated by opSetNodeDrainState. NodeID is the
	// target of the drain mark; Drained is the desired state (true = exclude
	// from SelectPlacement, false = uncordon). All other ops leave them zero.
	NodeID  string `json:"node_id,omitempty"`
	Drained bool   `json:"drained,omitempty"`
	// RolloutDrain marks opSetNodeDrainState as the rollout leader's own
	// cordon or uncordon (rollout_driver.go), not the operator's. From
	// rolloutCordonFSMOpsVersion the FSM keeps the operator's cordon
	// through the rollout by it (fsm_rollout.go). Below that version it
	// changes nothing, and an older build drops it.
	RolloutDrain bool `json:"rollout_drain,omitempty"`
	// Hostname carries the single custom-domain hostname for
	// opAddCustomDomain/opRemoveCustomDomain. Callers MUST canonicalize
	// (trim + lower-case) before encoding so the replicated index uses
	// identical keys cluster-wide.
	Hostname string `json:"hostname,omitempty"`

	// ReassignCause tags WHY an opReassign was issued. Observability only —
	// the FSM's state transition is identical regardless of cause, so an
	// entry replayed from an older node (which never set the field) applies
	// exactly the same placement change. Additive + omitempty, so mixed-
	// version clusters and pre-upgrade log entries decode cleanly to "".
	//
	// It exists because opReassign has four producers: two failover paths and
	// two operator/live-migration paths (Cluster.ReassignPlacement,
	// Agent.ReassignPlacement). The failover counter must not silently absorb
	// a WASM live migration, so the cause has to ride with the command rather
	// than be inferred at apply time.
	ReassignCause string `json:"reassign_cause,omitempty"`

	// Reservations is populated by opReserveBatch. The single opReserve fields
	// above are retained for wire compatibility and the normal one-create path.
	Reservations []reservationCommand `json:"reservations,omitempty"`

	// Volume / VolumeTenant / VolumeID / MaxPerTenant carry platform-volume
	// metadata for opUpsertVolume / opDeleteVolume. The volume row is replicated
	// so any node answers Daytona get/list/delete-by-id after tenant ownership
	// moves; the data itself is deterministic in S3/NFS and never in raft.
	Volume            *models.Volume            `json:"volume,omitempty"`
	VolumeTenant      string                    `json:"volume_tenant,omitempty"`
	VolumeID          string                    `json:"volume_id,omitempty"`
	MaxPerTenant      int                       `json:"max_per_tenant,omitempty"`
	VolumeAttachments []models.VolumeAttachment `json:"volume_attachments,omitempty"`
	VolumeSandboxID   string                    `json:"volume_sandbox_id,omitempty"`
	// VolumeReclaimNodeID asks the FSM to record a VolumeReclaim (stamped
	// StampUnixNano, drained by this node; fsm_volume_reclaims.go): on
	// opDelete for every delete_with_sandbox volume the deleted sandbox was
	// the last holder of, on opDeleteVolume for the deleted volume.
	// VolumeReclaimSource is opDeleteVolume's source for a row stored without
	// one. Empty: no record, the older behaviour.
	VolumeReclaimNodeID string `json:"volume_reclaim_node_id,omitempty"`
	VolumeReclaimSource string `json:"volume_reclaim_source,omitempty"`
	// VolumeReclaim names the entry opAckVolumeReclaim drops or
	// opClaimVolumeReclaim moves to NodeID.
	VolumeReclaim *VolumeReclaim `json:"volume_reclaim,omitempty"`
	// EgressProfile carries the profile for opPutEgressProfile, and its owner
	// and name for opDeleteEgressProfile (fsm_egress_profiles.go).
	EgressProfile *EgressProfileRecord `json:"egress_profile,omitempty"`
	// SnapshotName carries the (global) snapshot name for
	// opRegisterSnapshotNode / opForgetSnapshotNode. The holding node rides in
	// the existing NodeID field. The name → node row is replicated so any node
	// can route a snapshot-by-id GET/DELETE to the node that holds the image,
	// which a snapshot's local-only SQLite catalogue row cannot answer after
	// the request lands elsewhere.
	SnapshotName string `json:"snapshot_name,omitempty"`
	// APIToken carries the record for opPutAPIToken (its secret hash, never
	// the secret); APITokenID names the token opDeleteAPIToken removes
	// (fsm_tokens.go).
	APIToken   *identity.TokenRecord `json:"api_token,omitempty"`
	APITokenID string                `json:"api_token_id,omitempty"`
	// APITokenExpired, on opDeleteAPIToken, marks the expiry sweep's
	// delete: it leaves the token's pending renewal, which a revoke ends
	// (fsm_tokens.go). Only the leader's own sweep sets it
	// (SweepExpiredAPITokens); the raw forward refuses it.
	APITokenExpired bool `json:"api_token_expired,omitempty"`
	// APITokenReplaceHash, on an opPutAPIToken of a renewal's successor,
	// is the secret hash of the stored successor the record may replace
	// while it is unused; APITokenFirstUse carries opMarkAPITokenFirstUse
	// (fsm_token_first_use.go).
	APITokenReplaceHash []byte            `json:"api_token_replace_hash,omitempty"`
	APITokenFirstUse    *APITokenFirstUse `json:"api_token_first_use,omitempty"`
	// WarmPool carries the entry for opPutWarmPool, and its image for
	// opDeleteWarmPool (fsm_warm_pools.go).
	WarmPool *WarmPoolRecord `json:"warm_pool,omitempty"`
	// KubeWarm carries opSetKubeWarmDepths' whole set (fsm_kube_warm.go).
	KubeWarm []KubeWarmDepth `json:"kube_warm,omitempty"`
	// ServerSigning carries opPutServerSigning (fsm_server_signing.go).
	ServerSigning *ServerSigningWrite `json:"server_signing,omitempty"`
	// GatewayKeys carries opPutGatewayKeys (fsm_gateway_keys.go).
	GatewayKeys *GatewayKeys `json:"gateway_keys,omitempty"`
	// SignInProposal carries opSignInProposal, SignInApprove
	// opApproveSignIn (fsm_signin.go).
	SignInProposal *SignInProposalWrite `json:"signin_proposal,omitempty"`
	SignInApprove  *SignInApproveWrite  `json:"signin_approve,omitempty"`
	// RunStates carries opSetRunStates' batch (fsm_run_state.go).
	RunStates []RunStateReport `json:"run_states,omitempty"`
	// IdentityKeys carries opPutIdentityKeys; IdentityRole carries
	// opPutIdentityRole and names the tag opDeleteIdentityRole removes
	// (fsm_identity.go).
	IdentityKeys *IdentityKeysWrite  `json:"identity_keys,omitempty"`
	IdentityRole *IdentityRoleRecord `json:"identity_role,omitempty"`
	// TeamQuota carries the quota for opPutTeamQuota, and its team for
	// opDeleteTeamQuota (fsm_team_quotas.go).
	TeamQuota *TeamQuotaRecord `json:"team_quota,omitempty"`
	// QuotaAdmit marks an opPlace that can grow a team's usage (a create
	// that skipped the reservation), so the leader admits it against the
	// team's quota like a reservation. A spec write needs no mark: the leader
	// checks every one that grows a team's sandbox (teamQuotaAsks), because a
	// worker on an older build never sets it. Apply ignores it: an older
	// replica reads the same state from the entry.
	QuotaAdmit bool `json:"quota_admit,omitempty"`
	// QuotaReplay marks an opUpsertSpec that records what a sandbox already
	// is (the boot backfill of a spec the row never had), so the leader does
	// not refuse it. It can only loosen the check for builds that know quotas;
	// an older build never sets it, so its spec writes are always checked.
	// Apply ignores it.
	QuotaReplay bool `json:"quota_replay,omitempty"`
	// RefuseDeletedLifecycle asks opPlace to refuse a missing row whose
	// (SandboxID, IncarnationID) has a post-delete record
	// (deletedLifecycleRetainedLocked). Entries written before the fence carry
	// false and apply exactly as they did, so a log replay reaches the same
	// state. A proposer sets it only once every server applies it
	// (deletedLifecycleFenceFSMOpsVersion), so a mixed-version server tier
	// never splits on one entry.
	RefuseDeletedLifecycle bool `json:"refuse_deleted_lifecycle,omitempty"`
	// RenewOnly makes an opReserve the renewal its own target sends while a
	// long create runs (renewReservationLocked): it moves a live Reserved
	// row's expiry forward when the owner and incarnation match, and refuses
	// anything else without a write. RefuseOtherOwnerReservation asks opPlace
	// to refuse a Reserved row another node owns, so a promote never moves a
	// reassigned reservation back. Entries written before the fence carry
	// false and apply as they did. A proposer sets either only once every
	// server applies it (reservationOwnerFenceFSMOpsVersion in
	// reservation_owner_fence.go).
	RenewOnly                   bool `json:"renew_only,omitempty"`
	RefuseOtherOwnerReservation bool `json:"refuse_other_owner_reservation,omitempty"`
	// RenewTTLSeconds is a renew's hold. The FSM moves the expiry to the
	// entry's own time plus it, capped at MaxReservationRenewTTL, so the
	// proposer's clock never decides the expiry. ExpectedExpiresUnix, on the
	// reservation sweep's opCancelReserve, is the expiry the sweep saw: a
	// row whose expiry moved since (a renew landed) is left alone. Same
	// gate as RenewOnly; zero on every other entry.
	RenewTTLSeconds     int64 `json:"renew_ttl_seconds,omitempty"`
	ExpectedExpiresUnix int64 `json:"expected_expires_unix,omitempty"`
	// NodeDeny carries the deleted node for opDenyNode (fsm_node_deny.go).
	NodeDeny *NodeDenyRecord `json:"node_deny,omitempty"`
	// JoinToken carries opPutJoinToken, JoinTokenID opDeleteJoinToken,
	// JoinAdmit opAdmitNode, JoinAdopt opAdoptNodes and JoinRekey
	// opRekeyNode (fsm_join.go).
	JoinToken   *JoinTokenRecord  `json:"join_token,omitempty"`
	JoinTokenID string            `json:"join_token_id,omitempty"`
	JoinAdmit   *JoinAdmitCommand `json:"join_admit,omitempty"`
	JoinAdopt   *JoinAdoptCommand `json:"join_adopt,omitempty"`
	JoinRekey   *JoinRekeyCommand `json:"join_rekey,omitempty"`
	// ActiveVersion carries opSetActiveVersion, RolloutCmd opRolloutCommand
	// and RolloutNode opRolloutNode (fsm_rollout.go).
	ActiveVersion *ActiveVersionCommand `json:"active_version,omitempty"`
	RolloutCmd    *RolloutCommand       `json:"rollout_cmd,omitempty"`
	RolloutNode   *RolloutNodeUpdate    `json:"rollout_node,omitempty"`
	// Brake carries opSetBrake and BrakeRelease opReleaseBrake (brake.go).
	Brake        *BrakeChange  `json:"brake,omitempty"`
	BrakeRelease *BrakeRelease `json:"brake_release,omitempty"`
	// CreateControl carries opSetCreateControl (fsm_create_control.go).
	CreateControl *CreateControlChange `json:"create_control,omitempty"`
	// OperatorVersion carries opSetOperatorVersion (operator_skew.go).
	OperatorVersion *OperatorVersionRecord `json:"operator_version,omitempty"`
	// SubCARenewal carries opSubCARenewal (fsm_subca_renewal.go).
	SubCARenewal *SubCARenewalStep `json:"sub_ca_renewal,omitempty"`
	// CellGeneration carries opSetCellGeneration (fsm_cell_generation.go).
	CellGeneration *CellGenerationChange `json:"cell_generation,omitempty"`
	// ActionLog carries opActionLog. ActionLogStamp, on any other op, is the
	// action-log event its apply writes once it took the change
	// (fsm_action_log.go); only the leader puts one in an entry
	// (admitActionLog).
	ActionLog      *actionLogOp    `json:"action_log,omitempty"`
	ActionLogStamp *ActionLogEvent `json:"action_log_stamp,omitempty"`
	// Proposer, on a delete the change feeds serve (opDelete, opBeginDelete,
	// opDeleteAPIToken), is who proposed it: "node:<id>" for a worker or
	// gateway, from its certificate, or "server:<id>". Only the leader sets
	// it (stampProposal, WriteAPIToken), from
	// actionLogOriginFSMOpsVersion (action_log_proposer.go).
	Proposer string `json:"proposer,omitempty"`
	// CutoffShare carries opIssueCutoffShare, opAckCutoffShare and
	// opExpireCutoffShare; CutoffWindow carries opCutoffWindow
	// (fsm_cutoff_shares.go, fsm_cutoff_window.go).
	CutoffShare  *CutoffShareCommand  `json:"cutoff_share,omitempty"`
	CutoffWindow *CutoffWindowCommand `json:"cutoff_window,omitempty"`
	// TokenUncarry carries opUncarryAPITokens (fsm_token_uncarry.go).
	TokenUncarry *identity.TokenUncarry `json:"token_uncarry,omitempty"`
	// RestoredConfirm carries opConfirmRestoredPlacements (restore_holds.go).
	RestoredConfirm *RestoredPlacementsConfirm `json:"restored_confirm,omitempty"`
	// CutoffRegister carries opRegisterCutoff (fsm_cutoff_register.go).
	CutoffRegister *CutoffRegisterCommand `json:"cutoff_register,omitempty"`
	// RestoreHoldReport carries opReportRestoreHolds
	// (restore_hold_reports.go).
	RestoreHoldReport *RestoreHoldReport `json:"restore_hold_report,omitempty"`
	// AdminEndFreeze carries opAdminEndFreeze (unplaced_decide.go).
	AdminEndFreeze *AdminEndFreeze `json:"admin_end_freeze,omitempty"`
	// AwaitOwnerConfirm, on opDelete and opAdminEndFreeze, keeps the
	// delete's record until the nodes that may hold a copy say it is gone
	// (delete_proof_await.go). Only the leader sets it
	// (awaitsDeleteConfirmStamp); the apply honors it only at
	// deleteProofAwaitFSMOpsVersion.
	AwaitOwnerConfirm bool `json:"await_owner_confirm,omitempty"`
	// AuditAwaitMax is the leader's SB_AUDIT_DELETED_AWAIT_MAX, stamped
	// with AwaitOwnerConfirm: past it a delete keeps an ordinary record.
	AuditAwaitMax int64 `json:"audit_await_max,omitempty"`
	// DestroyedConfirm carries opConfirmDestroyed (delete_proof_await.go).
	DestroyedConfirm *DestroyedConfirm `json:"destroyed_confirm,omitempty"`
}

type reservationCommand struct {
	SandboxID            string                       `json:"sandbox_id"`
	OwnerNodeID          string                       `json:"owner_node_id,omitempty"`
	OwnerAPIURL          string                       `json:"owner_api_url,omitempty"`
	OwnerDataPlaneHost   string                       `json:"owner_data_plane_host,omitempty"`
	Spec                 *models.CreateSandboxRequest `json:"spec,omitempty"`
	SecretRef            string                       `json:"secret_ref,omitempty"`
	SecretVersion        int                          `json:"secret_version,omitempty"`
	SecretSealGeneration int64                        `json:"secret_seal_generation,omitempty"`
	SecretRecipients     []string                     `json:"secret_recipients,omitempty"`
	IncarnationID        string                       `json:"incarnation_id,omitempty"`
	OwnerRef             string                       `json:"owner_ref,omitempty"`
	ExpiresUnix          int64                        `json:"expires_unix,omitempty"`
	Confidential         bool                         `json:"confidential,omitempty"`
	ConfidentialImage    string                       `json:"confidential_image,omitempty"`
	ConfidentialCommand  string                       `json:"confidential_command,omitempty"`
	ConfidentialEnv      string                       `json:"confidential_env,omitempty"`
}

// artifactEpochApplyResult carries the token opAllocateArtifactEpoch issued
// back to the caller that submitted the entry. Followers apply the same entry
// and reach the same number; only the submitting leader reads the response.
type artifactEpochApplyResult struct {
	Epoch int64
	// Retry: the same holder asked again and got the token it holds.
	Retry bool
}

// reassignApplyResult is returned only for failover-tagged opReassign entries.
// Raft exposes the leader FSM's response to applyEncodedLocal, allowing that
// single authoritative apply path to count a real transition without counting
// the same replicated log entry again on every follower.
type reassignApplyResult struct {
	Changed bool
}

// reservationConflictPlaced is the refusal for a write to a sandbox that
// another owner already holds. It names the sandbox and not the owner: the
// text reaches tenants through the API (a v1 create's placement-commit 503,
// a facade's 400), and tenants never see node names. The owner is in the
// placement row for an operator to read.
func reservationConflictPlaced(sandboxID string) error {
	return fmt.Errorf("%w: %s is already placed", ErrReservationConflict, sandboxID)
}

func encodeCommand(c command) ([]byte, error) {
	return json.Marshal(c)
}

func decodeCommand(b []byte) (command, error) {
	var c command
	if err := json.Unmarshal(b, &c); err != nil {
		return command{}, err
	}
	return c, nil
}

func (c command) placementSecrets() PlacementSecrets {
	return PlacementSecrets{
		Ref:            c.SecretRef,
		Version:        c.SecretVersion,
		IncarnationID:  c.IncarnationID,
		SealGeneration: c.SecretSealGeneration,
	}
}

func reservationFromCommand(c command) reservationCommand {
	return reservationCommand{
		SandboxID:            c.SandboxID,
		OwnerNodeID:          c.OwnerNodeID,
		OwnerAPIURL:          c.OwnerAPIURL,
		OwnerDataPlaneHost:   c.OwnerDataPlaneHost,
		Spec:                 c.Spec,
		SecretRef:            c.SecretRef,
		SecretVersion:        c.SecretVersion,
		SecretSealGeneration: c.SecretSealGeneration,
		SecretRecipients:     append([]string(nil), c.SecretRecipients...),
		IncarnationID:        c.IncarnationID,
		OwnerRef:             c.OwnerRef,
		ExpiresUnix:          c.ExpiresUnix,
		Confidential:         c.Confidential,
		ConfidentialImage:    c.ConfidentialImage,
		ConfidentialCommand:  c.ConfidentialCommand,
		ConfidentialEnv:      c.ConfidentialEnv,
	}
}

func commandFromReservation(r reservationCommand) command {
	return command{
		Op:                   opReserve,
		SandboxID:            r.SandboxID,
		OwnerNodeID:          r.OwnerNodeID,
		OwnerAPIURL:          r.OwnerAPIURL,
		OwnerDataPlaneHost:   r.OwnerDataPlaneHost,
		Spec:                 r.Spec,
		SecretRef:            r.SecretRef,
		SecretVersion:        r.SecretVersion,
		SecretSealGeneration: r.SecretSealGeneration,
		SecretRecipients:     append([]string(nil), r.SecretRecipients...),
		IncarnationID:        r.IncarnationID,
		OwnerRef:             r.OwnerRef,
		ExpiresUnix:          r.ExpiresUnix,
		Confidential:         r.Confidential,
		ConfidentialImage:    r.ConfidentialImage,
		ConfidentialCommand:  r.ConfidentialCommand,
		ConfidentialEnv:      r.ConfidentialEnv,
	}
}

func reservationCommands(c command) []reservationCommand {
	if c.Op == opReserveBatch {
		return c.Reservations
	}
	return []reservationCommand{reservationFromCommand(c)}
}

func (c command) hasSecretUpdate() bool {
	return c.placementSecrets().hasUpdate()
}

// requireReservationExpiry refuses a reservation with no expiry before it
// enters Raft (#2435). The FSM reads ExpiresUnix 0 three ways: the sweep
// never ends such a row (reservationExpiredAt), a new reserve overwrites it
// as expired (checkReservationLocked), and its owner's renew is refused as
// expired (renewReservationLocked). The apply side keeps those readings: a
// new refusal there would change how old logs replay. No proposer sends 0
// (ReserveOnTarget refuses a ttl of 0 or less), so this keeps a bug or a
// hand-made forward from writing the one value the FSM has no single
// meaning for. A renew carries no expiry (RenewTTLSeconds) and is not
// checked here.
func requireReservationExpiry(sandboxID string, expiresUnix int64) error {
	if expiresUnix <= 0 {
		return fmt.Errorf("cluster: reservation of %q has no expiry (expires_unix %d); a reservation must expire", sandboxID, expiresUnix)
	}
	return nil
}

// validateCommandLifecycle rejects unfenced lifecycle and secret mutations
// before they enter Raft. The FSM repeats secret-handle validation so direct
// apply tests and future callers cannot bypass the one-way provider contract.
func validateCommandLifecycle(c command) error {
	requireIncarnation := func(sandboxID, incarnationID, operation string) error {
		if strings.TrimSpace(sandboxID) == "" || strings.TrimSpace(incarnationID) == "" {
			return fmt.Errorf("%w: %s requires sandbox and incarnation", ErrIncarnationConflict, operation)
		}
		return nil
	}
	validateSecret := func(cmd command) error {
		if !cmd.hasSecretUpdate() {
			return nil
		}
		return validatePlacementSecretHandle(cmd.SandboxID, cmd.placementSecrets())
	}

	switch c.Op {
	case opPlace, opReserve:
		if err := requireIncarnation(c.SandboxID, c.IncarnationID, "placement write"); err != nil {
			return err
		}
		if c.Op == opReserve && !c.RenewOnly {
			if err := requireReservationExpiry(c.SandboxID, c.ExpiresUnix); err != nil {
				return err
			}
		}
		return validateSecret(c)
	case opReserveBatch:
		for _, reservation := range c.Reservations {
			cmd := commandFromReservation(reservation)
			if err := requireIncarnation(cmd.SandboxID, cmd.IncarnationID, "reservation"); err != nil {
				return err
			}
			if err := requireReservationExpiry(cmd.SandboxID, cmd.ExpiresUnix); err != nil {
				return err
			}
			if err := validateSecret(cmd); err != nil {
				return err
			}
		}
	case opClaimOrphan:
		if err := requireIncarnation(c.SandboxID, c.IncarnationID, "orphan claim"); err != nil {
			return err
		}
		return validateSecret(c)
	case opDelete, opBeginDelete, opCancelReserve, opReassign, opAddExposedPort, opRemoveExposedPort, opAddCustomDomain, opRemoveCustomDomain:
		return requireIncarnation(c.SandboxID, c.ExpectedIncarnationID, "placement mutation")
	case opConfirmRestoredPlacements:
		return c.RestoredConfirm.validate()
	case opReportRestoreHolds:
		return c.RestoreHoldReport.validate()
	case opAdminEndFreeze:
		return c.AdminEndFreeze.validate()
	case opConfirmDestroyed:
		return c.DestroyedConfirm.validate()
	case opPutVolumeAttach:
		for _, attachment := range c.VolumeAttachments {
			if err := requireIncarnation(attachment.SandboxID, attachment.IncarnationID, "volume attachment write"); err != nil {
				return err
			}
		}
	case opDeleteVolumeAttach:
		return requireIncarnation(c.VolumeSandboxID, c.ExpectedIncarnationID, "volume attachment delete")
	case opUpsertSpec:
		if c.Spec == nil && !c.hasSecretUpdate() {
			return nil
		}
		if err := requireIncarnation(c.SandboxID, c.ExpectedIncarnationID, "spec update"); err != nil {
			return err
		}
		if c.hasSecretUpdate() && strings.TrimSpace(c.IncarnationID) != strings.TrimSpace(c.ExpectedIncarnationID) {
			return fmt.Errorf("%w: secret handle and spec fence differ", ErrIncarnationConflict)
		}
		return validateSecret(c)
	case opUpdateSecretRecipients:
		return validateSecretRecipientUpdate(c.SandboxID, c.SecretRecipients, c.placementSecrets(), c.ExpectedIncarnationID, c.ExpectedSealGeneration)
	}
	return nil
}

func applyCommandSecretUpdate(existing Placement, exists bool, cmd command) PlacementSecrets {
	if !cmd.hasSecretUpdate() && exists {
		return secretsFromPlacement(existing)
	}
	return PlacementSecrets{Ref: cmd.SecretRef, Version: cmd.SecretVersion, IncarnationID: cmd.IncarnationID, SealGeneration: cmd.SecretSealGeneration}
}

// placementFSM is the raft.FSM implementation. It keeps hot routing/admission
// fields separate from larger recovery payloads so ingress/page reads do not
// clone specs or secret handles for every sandbox.
type placementFSM struct {
	mu sync.RWMutex
	// localClockSkew moves this FSM's local-clock fallback (applyNow) for
	// an entry with no AppendedAt. It is 0 except in -tags fsmskew test
	// builds (fsm_clock_skew.go), where each new FSM gets its own, so a
	// test that compares two runs of hand-built entries fails at once
	// instead of only across a second boundary. A real entry always has
	// AppendedAt, so it never reads this.
	localClockSkew int64
	// changes is the node-local placement change log behind the delta feed
	// (placement_changelog.go). Guarded by mu; never snapshotted.
	changes *placementChangeLog
	// placements is the hot row map. Values deliberately keep Placement.Spec,
	// SecretRef, SecretVersion, and SealedSecrets empty; those larger recovery
	// fields live behind Placement.RecoveryRef and are attached only for point
	// lookups and failover/recreate flows.
	placements map[string]Placement
	// recovery is a legacy/in-memory fallback for tests and old snapshots that
	// contained inline recovery payloads. New snapshots do not persist it.
	recovery      map[string]placementRecovery
	recoveryStore placementRecoveryStore
	// recoveryResolver fetches missing content-addressed recovery blobs from
	// peer servers during log replay or point lookup. It is optional so unit
	// tests and single-process FSM use can stay local-only.
	recoveryResolver func(context.Context, string) (RecoveryBlob, bool, error)
	version          uint64
	// nameIndex maps a sandbox name key → SandboxID for name uniqueness. Names
	// are unique per owner: tenant specs carry an owner-qualified key and
	// operator specs a plain name, both written by the proposer so apply
	// stays byte-deterministic (name_key.go). Empty names are NOT indexed (anonymous sandboxes don't conflict, matching
	// the local SQLite partial unique index that allows many empty names but
	// rejects duplicate non-empty names). Updated inside Apply alongside the
	// placement write so the index can never lag the authoritative map; rebuilt
	// from placements on Restore so older snapshots without an index still load.
	nameIndex map[string]string
	// shardIndex maps stable placement shard -> sandbox IDs in that shard.
	// Ingress/control-plane reads use this to pull a bounded slice instead of
	// scanning/copying the entire placement map for every shard-owned worker.
	// The shard ID derives only from SandboxID, so ownership/spec/port changes
	// update the placement row without touching this index.
	shardIndex map[int]map[string]struct{}
	// placementIDs is a sorted sandbox ID index used by PlacementPage so a
	// bounded page does not allocate/sort the full placement map.
	placementIDs *btree.BTreeG[string]
	// ownerRefIndex maps tenant OwnerRef -> sorted sandbox IDs. PlacementPage
	// with OwnerRef uses this instead of scanning/sorting the full map under
	// the FSM lock (enterprise multi-tenant list fan-out).
	ownerRefIndex map[string]*btree.BTreeG[string]
	// hostPortIndex maps a raw-TCP public host port to the placement exposure
	// that owns it. This is the cluster-wide raw TCP capacity index: AddPort
	// rejects collisions in O(1) under the FSM lock instead of scanning every
	// placement at 100k-row scale.
	hostPortIndex map[int]hostPortClaim
	// ownerIndex maps active owner nodeID -> placed sandbox IDs, ordered.
	// Dead-owner eviction reads this instead of scanning the full placement
	// table. It is a btree (not a set) so PlacementPage can seek a cursor and
	// walk one page of a single owner's rows in O(log n + limit): at
	// 100k sandboxes across 2k workers, each worker reconciles by paging its
	// own ~50 rows instead of downloading the global map. Pending reservations
	// are tracked separately below because they are capacity holds, not
	// materialized sandboxes.
	ownerIndex map[string]*btree.BTreeG[string]
	// pendingReservationClaims is the per-reservation ledger behind
	// pendingReservationCapacity. SelectPlacement reads the aggregate instead
	// of scanning every placement row on each create. Expiries are tracked in
	// pendingReservationExpiries so stale reservations can be removed lazily in
	// O(expired log reservations) without waiting for the leader GC sweep.
	pendingReservationClaims     map[string]pendingReservationClaim
	pendingReservationCapacity   map[string]capacity.Request
	pendingReservationIDsByOwner map[string]map[string]struct{}
	pendingReservationExpiries   pendingReservationExpiryHeap
	// pendingReservationRuntimes counts the same live reservations by owner
	// and runtime. A reserved create has not taken its network slot yet, so
	// the owner's capacity heartbeat cannot show it; placement subtracts
	// these from the owner's advertised free slots (placement.go slotsFit).
	// Like pendingReservationCapacity it is derived, never persisted: the
	// same claim/release paths rebuild it on log replay and Restore, so
	// every replica holds the same counts.
	pendingReservationRuntimes map[string]map[string]int
	// reservedIndex tracks rows that are still State=Reserved even after their
	// capacity claim has been pruned as expired. The leader GC uses it to find
	// expired reservation rows without scanning every placed sandbox.
	reservedIndex map[string]struct{}
	// deletingIndex bounds leader cleanup of abandoned delete fences to the
	// number of in-flight deletions rather than the full placement fleet.
	deletingIndex map[string]struct{}
	// orphanedRecoveryIndex holds the orphaned placements whose sandbox
	// wants a failover recreate: those no node had room for when their
	// owner died, or that a target refused for capacity (R14). The leader's
	// retryOrphanedRecoveries pages it, so its work follows that backlog,
	// not the fleet. Derived from the rows, never persisted: every write
	// (storePlacementLocked) and delete keeps it, and Restore rebuilds it,
	// so every replica holds the same set and no FSM format changes. It is
	// ordered oldest orphan first (orphanKey), the order G1 promises;
	// orphanedRecoveryKeys finds a row's key by its ID.
	orphanedRecoveryIndex *btree.BTreeG[orphanKey]
	orphanedRecoveryKeys  map[string]int64
	// drainedNodes holds the set of nodeIDs an operator has marked as
	// "exclude from SelectPlacement candidate set". Stored in the FSM (not in
	// gossip) so the state survives the drained node going away — operators
	// drain a node precisely because they want to stop it, and a gossip-only
	// flag would vanish at the same moment it mattered most. Empty map is the
	// no-drains steady state; cleared rows are deleted so the map size tracks
	// active drains, not historical ones.
	drainedNodes map[string]bool

	// storageRetirements holds operator attestations that a node's storage was
	// destroyed, keyed by node id. Bounded by the number of nodes an operator
	// has ever decommissioned. It lives here, not in a node-local table,
	// because the nodes that hold the deletion obligations an attestation
	// discharges are never the node the operator's API call reached.
	storageRetirements map[string]NodeStorageRetirement

	// storageObligations is one open job per drained node that still owes a
	// wipe (UC-160; storage_obligations.go). Bounded by concurrent drains.
	storageObligations map[string]StorageObligation
	// obligationReports is each owner's latest snapshot of the deletes it
	// owes, REPLACED (never summed) on every newer report. Bounded by the
	// number of sandbox-owning nodes; idle entries age out by log time.
	obligationReports map[string]StorageObligationReport
	// orphanedReports are the last reports of owners deleted since they
	// made them, from storageCoverIndexFSMOpsVersion on, keyed by owner and
	// delete stamp (orphanedReportKey; storage_cover_index.go). The owner
	// never reports again, so each is kept as the record of the copies it
	// counted: the view's OrphanedCopies. Bounded by the owners deleted
	// while they still owed deletes.
	orphanedReports map[string]StorageObligationReport
	// owedNoJobPublished is what publishOwedNoJobLocked last put in
	// owedNoJobGauge (storageOwedNoJob on the FSM New gives Raft; nil, so
	// no publish, on any other), so the next publish sets only what
	// changed and deletes the series of a node no longer owed. Derived
	// from the two maps above and the attestations; never in the snapshot.
	owedNoJobPublished map[string]int
	owedNoJobGauge     *expvar.Map
	// orphanedCopiesPublished and orphanedCopiesGauge are the same for
	// storageOrphanedCopies (orphanedCopiesLocked).
	orphanedCopiesPublished map[string]int
	orphanedCopiesGauge     *expvar.Map
	// restoreHoldReports is each node's latest held list after a restore
	// (restore_hold_reports.go), REPLACED on every report. Bounded by the
	// nodes times MaxRestoreHoldReportRows; a list under an older id or of
	// a denied node is dropped with the next report.
	restoreHoldReports map[string]RestoreHoldReport

	// artifactCatalog is the replicated template / JS-bundle metadata, keyed
	// by KIND. Tenancy lives on the row so a publisher's coverage can answer
	// for a tenant it holds nothing for. See artifact_catalog.go.
	artifactCatalog map[string]*artifactCatalogKindState
	// customHostnameIndex maps a canonical (lower-case, trimmed) hostname to
	// the sandbox ID currently holding it. This is the cluster-wide TLS-ask
	// answer source — ingress nodes that don't own a sandbox themselves can
	// still resolve "is this hostname known?" in O(1) under the FSM read lock
	// without scanning every placement. Rebuilt on Restore from the
	// Placement.CustomHostnames slices so older snapshots still load cleanly.
	customHostnameIndex map[string]string
	// auditACLs retains post-delete existence, tenant ownership when present,
	// and the bounded evidence-node index. This lets any ingress authorize an
	// operator or tenant query without probing 2,000 workers. Expiry is
	// replicated and pruning is an explicit Raft command.
	auditACLs map[string]AuditACL
	// auditACLLatest indexes the newest retained lifecycle per sandbox for
	// O(1) implicit audit lookups. It is derived from auditACLs on restore.
	auditACLLatest map[string]string
	// auditACLBySandbox groups retained lifecycles per sandbox so the latest
	// pointer is repaired in O(k) when one is pruned or evicted.
	auditACLBySandbox map[string]map[string]struct{}
	// auditACLByVersion / auditACLByExpiry are derived orderings that make cap
	// eviction (oldest log index first) and TTL prune (earliest expiry first)
	// O(log N) instead of a full-map scan under the write lock. The snapshot
	// carries only the map; both trees are rebuilt on Restore.
	auditACLByVersion *btree.BTreeG[auditACLOrder]
	auditACLByExpiry  *btree.BTreeG[auditACLOrder]
	// auditACLAwaitByNode indexes the records that wait for a node (their
	// AwaitNodes), in row order, and auditACLAwaiting counts those records.
	// A waiting record is in neither ordering above. Both are derived from
	// auditACLs on Restore (delete_proof_await.go). Ordered, so a page read
	// and a deny's batch walk only the rows they take, not the node's whole
	// set (100,000 rows took 25-31 ms a page as a set).
	auditACLAwaitByNode map[string]*btree.BTreeG[DestroyedRow]
	auditACLAwaiting    int

	// volumes holds replicated platform-volume metadata rows, keyed by
	// volumeKey(tenant, id). volumeNameIndex maps volumeNameKey(tenant, name) →
	// id for get-by-name, idempotent get-or-create, and per-tenant quota. These
	// live in the FSM (not per-node SQLite) so a Daytona volume's id/name/source
	// survive the tenant's API ownership moving to another node. The backing data
	// is deterministic in S3/NFS, so only this small metadata table is replicated.
	volumes         map[string]models.Volume
	volumeNameIndex map[string]string
	// snapshotNodeIndex maps a (global) snapshot name → the node that holds its
	// image. Snapshots live in per-node SQLite with no node column, so only this
	// replicated index lets any node route a snapshot-by-id GET/DELETE to the
	// holder. The entry is tiny (name + node), carries no recovery payload, and
	// is dropped when the snapshot is deleted or its node leaves the cluster.
	snapshotNodeIndex map[string]string
	// snapshotsByOwner (owner, name) and snapshotsByName (name, owner) order
	// snapshotNodeIndex's name keys, each with its node. They are derived and
	// never replicated: a cluster-wide snapshot list reads one page of them
	// and asks only the nodes that page names. setSnapshotHomeLocked and
	// dropSnapshotHomeLocked keep them in step; Restore rebuilds them.
	snapshotsByOwner *btree.BTreeG[snapshotIndexItem]
	snapshotsByName  *btree.BTreeG[snapshotIndexItem]
	// volumeAttachments is the cluster-wide live-reference index. It mirrors the
	// single-node SQLite volume_attachments table but lives in raft so a delete
	// request on any node sees sandboxes attached on every worker.
	volumeAttachments          map[string]models.VolumeAttachment
	volumeAttachmentsByVolume  map[string]map[string]struct{}
	volumeAttachmentsBySandbox map[string]map[string]struct{}
	// volumeReclaims are the delete_with_sandbox volumes still owed a
	// backend delete, by volumeKey (fsm_volume_reclaims.go, snapshotted).
	// volumeReclaimsByNode indexes them by the node that drains them
	// (derived, rebuilt on Restore).
	volumeReclaims       map[string]VolumeReclaim
	volumeReclaimsByNode map[string]map[string]struct{}
	// egressProfiles are the replicated named egress profiles (snapshotted).
	// egressProfileRefs is derived: which placements reference each profile,
	// kept in step with f.placements by reindexEgressProfilesLocked and
	// rebuilt on Restore from the rows.
	egressProfiles    map[EgressProfileKey]*EgressProfileRecord
	egressProfileRefs map[EgressProfileKey]map[string]struct{}
	// teamQuotas are the replicated team quotas (snapshotted). teamUsage and
	// teamUsageEntries are derived: each team's usage and each sandbox's
	// share of it, kept in step with f.placements by
	// reindexTeamUsageLocked and rebuilt on Restore (fsm_team_quotas.go).
	teamQuotas       map[string]*TeamQuotaRecord
	teamUsage        map[string]*models.TeamQuotaUsage
	teamUsageEntries map[string]teamUsageEntry
	// tokens is the replicated API-token table and its change ring
	// (fsm_tokens.go, snapshotted rows, node-local ring). It has its own
	// lock: token reads on the request path never take mu.
	tokens       *apiTokenState
	apiTokenInit sync.Once
	// warmPools are the replicated warm-pool entries by image
	// (fsm_warm_pools.go, snapshotted). warmPoolsVersion is the Raft index
	// of the last change to them, the cursor workers poll with.
	warmPools        map[string]*WarmPoolRecord
	warmPoolsVersion uint64
	// kubeWarm is the agent-sandbox API's warm-pool depths, by image and
	// runtime (fsm_kube_warm.go, snapshotted). A change to it moves
	// warmPoolsVersion too: workers read both in one poll.
	kubeWarm []KubeWarmDepth
	// moveHandoffs are the snapshot moves in flight, by sandbox: the token
	// their swap must carry (fsm_move_handoff.go, snapshotted). One entry
	// per move, cleared by its swap, an abort, an orphaning or a delete.
	moveHandoffs map[string]string
	// serverSigning is the servers' signing seed, sealed
	// (fsm_server_signing.go, snapshotted). nil until the first write.
	serverSigning *ServerSigning
	// gatewayKeys is a remote cell's gateways' signed key entries
	// (fsm_gateway_keys.go, snapshotted). nil until the first write.
	gatewayKeys *GatewayKeys
	// signIn is a split cell's current identity file and its waiting
	// proposals (fsm_signin.go, snapshotted). nil until the first write.
	signIn *signInState
	// identity is the cloud-identity signing keys and role allow lists
	// (fsm_identity.go, snapshotted). nil until the first write.
	identity *identityState
	// deniedNodes are the deleted node IDs (fsm_node_deny.go, snapshotted).
	// deniedNodesVersion is the Raft index of the last change to them, the
	// cursor workers poll with.
	deniedNodes        map[string]NodeDenyRecord
	deniedNodesVersion uint64
	// deniedSet is deniedNodes' keys, published copy-on-write on every
	// change so the hot readers (gossip, the peer authorizer) never take mu.
	deniedSet atomic.Pointer[map[string]bool]
	// Join state (fsm_join.go, snapshotted): join tokens by id, the one
	// admitted key per node ID (and its reverse index) and the revoked-key
	// tombstones. A change to the tombstones moves deniedNodesVersion too,
	// because workers mirror them with the deny set. peerTrust is the
	// published copy the per-request peer check reads without mu.
	joinTokens    map[string]*JoinTokenRecord
	admitted      map[string]AdmittedNode
	admittedByKey map[string]string
	revokedKeys   map[string]RevokedKey
	peerTrust     atomic.Pointer[peerTrustView]
	// The active cluster version and the one rollout (fsm_rollout.go,
	// snapshotted). activeFV is the active version's FV, published for the
	// lock-free readers (write gates, voter auto-join); rolloutVersion
	// counts changes to the rollout.
	activeVersion  *ActiveVersion
	activeFV       atomic.Int64
	rollout        *RolloutRecord
	rolloutVersion uint64
	// brake is the mass-death brake's record (brake.go, snapshotted).
	brake BrakeRecord
	// actionLog is the action log's outbox (fsm_action_log.go,
	// snapshotted); actionLogBytes is what its events count against the
	// byte cap, worked out again on a restore.
	actionLog      ActionLogOutbox
	actionLogBytes int
	// applyUnchanged marks an apply that answers only nil or an error and
	// changed nothing the op names: a delete of an entry that is not there,
	// a drain of a drained node, a token uncarry of ids already lifted.
	// The entry's stamp then writes no event (recordStampedActionLocked),
	// as a result that says "unchanged" does.
	// apply clears it before each entry; never snapshotted.
	applyUnchanged bool
	// applyOrigin is the proposer and call of the entry being applied, for
	// the change rings (action_log_proposer.go): set by apply for a delete
	// that names a proposer, nil otherwise; never snapshotted.
	applyOrigin *changeOrigin
	// createControl is the pause and the cut-off grant
	// (fsm_create_control.go, snapshotted).
	createControl CreateControl
	// createsPausedNow mirrors createControl.Paused for the leader's early
	// refusals, which run on every create: a read with no lock, so it never
	// waits behind an apply. Set wherever createControl is.
	createsPausedNow atomic.Bool
	// operatorVersion is the release the customer's operator last
	// reported (operator_skew.go, snapshotted); nil when none did.
	operatorVersion *OperatorVersionRecord
	// subCARenewal is the orchestrator sub-CA's renewal, the open one or the
	// last (fsm_subca_renewal.go, snapshotted); nil when there never was one.
	subCARenewal *subcawire.Renewal
	// cellGen is the cell generation id and its recent history
	// (fsm_cell_generation.go, snapshotted).
	cellGen CellGenerationState
	// cutoff is the cut-off share ledger and window (fsm_cutoff_shares.go,
	// fsm_cutoff_window.go, snapshotted).
	cutoff cutoffLedger

	// subMu guards subscribers. Separate from mu so a slow subscriber accept
	// can't block FSM reads — Apply takes mu briefly to write, releases it,
	// then takes subMu to fan out.
	subMu       sync.Mutex
	subscribers []chan<- struct{}

	// unreported receives load an apply stops counting as pending before
	// the owner's capacity heartbeat can show it (capacity_unreported.go).
	// It is this server's, written by apply and never read by it, and not
	// in snapshots, so replicated state stays a function of the log alone.
	// Atomic so a test can install one beside a running raft; nil records
	// nothing.
	unreported atomic.Pointer[unreportedLoad]
	// bootGuard is set only while setupRaft restores this server's own
	// snapshot at start (boot_version_guard.go): Restore asks it whether
	// this build may start on that state. nil at every other time, so a
	// snapshot the leader sends later restores as before.
	bootGuard atomic.Pointer[bootVersionGuard]
	// pageRowSize measures a placement page row for the byte budget
	// (measurePageRow). nil, the only production value, is
	// encodedPlacementSize; a test sets it before any read, to check that
	// placementPage measures its rows after it releases mu.
	pageRowSize func(Placement) int
}

type placementRecovery struct {
	Spec          *models.CreateSandboxRequest
	SecretRef     string
	SecretVersion int
}

type hostPortClaim struct {
	SandboxID string
	Port      int
}

type pendingReservationClaim struct {
	OwnerNodeID string
	Request     capacity.Request
	ExpiresUnix int64
}

type pendingReservationExpiry struct {
	SandboxID   string
	ExpiresUnix int64
}

type pendingReservationExpiryHeap []pendingReservationExpiry

func (h pendingReservationExpiryHeap) Len() int { return len(h) }
func (h pendingReservationExpiryHeap) Less(i, j int) bool {
	return h[i].ExpiresUnix < h[j].ExpiresUnix
}
func (h pendingReservationExpiryHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h *pendingReservationExpiryHeap) Push(x any) {
	*h = append(*h, x.(pendingReservationExpiry))
}

func (h *pendingReservationExpiryHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[:n-1]
	return x
}

func newPlacementFSM() *placementFSM {
	return newPlacementFSMWithRecoveryStore(newPlacementRecoveryMemoryStore())
}

func newPlacementFSMWithRecoveryStore(store placementRecoveryStore) *placementFSM {
	return &placementFSM{
		localClockSkew:               newFSMClockSkew(),
		placements:                   make(map[string]Placement),
		recovery:                     make(map[string]placementRecovery),
		recoveryStore:                store,
		nameIndex:                    make(map[string]string),
		shardIndex:                   make(map[int]map[string]struct{}),
		placementIDs:                 newPlacementIDIndex(),
		ownerRefIndex:                make(map[string]*btree.BTreeG[string]),
		hostPortIndex:                make(map[int]hostPortClaim),
		ownerIndex:                   make(map[string]*btree.BTreeG[string]),
		pendingReservationClaims:     make(map[string]pendingReservationClaim),
		pendingReservationCapacity:   make(map[string]capacity.Request),
		pendingReservationIDsByOwner: make(map[string]map[string]struct{}),
		pendingReservationRuntimes:   make(map[string]map[string]int),
		reservedIndex:                make(map[string]struct{}),
		deletingIndex:                make(map[string]struct{}),
		orphanedRecoveryIndex:        newOrphanKeyIndex(),
		orphanedRecoveryKeys:         make(map[string]int64),
		drainedNodes:                 make(map[string]bool),
		storageRetirements:           make(map[string]NodeStorageRetirement),
		storageObligations:           make(map[string]StorageObligation),
		obligationReports:            make(map[string]StorageObligationReport),
		orphanedReports:              make(map[string]StorageObligationReport),
		artifactCatalog:              make(map[string]*artifactCatalogKindState),
		customHostnameIndex:          make(map[string]string),
		auditACLs:                    make(map[string]AuditACL),
		auditACLLatest:               make(map[string]string),
		auditACLBySandbox:            make(map[string]map[string]struct{}),
		volumes:                      make(map[string]models.Volume),
		volumeNameIndex:              make(map[string]string),
		snapshotNodeIndex:            make(map[string]string),
		snapshotsByOwner:             newSnapshotsByOwner(),
		snapshotsByName:              newSnapshotsByName(),
		volumeAttachments:            make(map[string]models.VolumeAttachment),
		volumeAttachmentsByVolume:    make(map[string]map[string]struct{}),
		volumeAttachmentsBySandbox:   make(map[string]map[string]struct{}),
		volumeReclaims:               make(map[string]VolumeReclaim),
		volumeReclaimsByNode:         make(map[string]map[string]struct{}),
		egressProfiles:               make(map[EgressProfileKey]*EgressProfileRecord),
		egressProfileRefs:            make(map[EgressProfileKey]map[string]struct{}),
		teamQuotas:                   make(map[string]*TeamQuotaRecord),
		teamUsage:                    make(map[string]*models.TeamQuotaUsage),
		teamUsageEntries:             make(map[string]teamUsageEntry),
		tokens:                       newAPITokenState(),
		warmPools:                    make(map[string]*WarmPoolRecord),
		deniedNodes:                  make(map[string]NodeDenyRecord),
		joinTokens:                   make(map[string]*JoinTokenRecord),
		admitted:                     make(map[string]AdmittedNode),
		admittedByKey:                make(map[string]string),
		revokedKeys:                  make(map[string]RevokedKey),
	}
}

// volumeKey / volumeNameKey are the FSM index keys. The NUL separator can't
// appear in a tenant scope (hash hex) or a sanitized volume name, so the
// concatenation is unambiguous.
func volumeKey(tenant, id string) string       { return tenant + "\x00" + id }
func volumeNameKey(tenant, name string) string { return tenant + "\x00" + name }
func volumeAttachmentKey(tenant, volumeID, sandboxID, target string) string {
	return tenant + "\x00" + volumeID + "\x00" + sandboxID + "\x00" + target
}

func newPlacementIDIndex() *btree.BTreeG[string] {
	return btree.NewG[string](32, func(a, b string) bool { return a < b })
}

// orphanKey orders the orphaned-recovery backlog: by when the row was
// orphaned (Placement.OrphanedUnix, the log's time, the same on every
// replica), then by sandbox ID.
type orphanKey struct {
	unix int64
	id   string
}

func newOrphanKeyIndex() *btree.BTreeG[orphanKey] {
	return btree.NewG[orphanKey](32, func(a, b orphanKey) bool {
		if a.unix != b.unix {
			return a.unix < b.unix
		}
		return a.id < b.id
	})
}

// maxRetainedAuditACLs is the post-delete audit index cap applied when a
// command carries none (log entries written before the connector split) and
// on Restore. It bounds FSM memory and snapshot size whatever the delete
// rate. A var only so tests can lower it; production never changes it.
var maxRetainedAuditACLs int64 = 100_000

// auditACLOrder is the key shared by the two derived orderings.
type auditACLOrder struct {
	Version uint64
	Expires int64
	Key     string
}

func auditACLByVersionLess(a, b auditACLOrder) bool {
	if a.Version != b.Version {
		return a.Version < b.Version
	}
	return a.Key < b.Key
}

func auditACLByExpiryLess(a, b auditACLOrder) bool {
	if a.Expires != b.Expires {
		return a.Expires < b.Expires
	}
	return auditACLByVersionLess(a, b)
}

func newAuditACLIndexes() (byVersion, byExpiry *btree.BTreeG[auditACLOrder]) {
	return btree.NewG[auditACLOrder](32, auditACLByVersionLess), btree.NewG[auditACLOrder](32, auditACLByExpiryLess)
}

func auditACLOrderOf(key string, acl AuditACL) auditACLOrder {
	return auditACLOrder{Version: acl.RetainedVersion, Expires: acl.ExpiresUnix, Key: key}
}

func (f *placementFSM) ensureAuditACLIndexesLocked() {
	if f.auditACLs == nil {
		f.auditACLs = make(map[string]AuditACL)
	}
	if f.auditACLLatest == nil {
		f.auditACLLatest = make(map[string]string)
	}
	if f.auditACLBySandbox == nil {
		f.auditACLBySandbox = make(map[string]map[string]struct{})
	}
	if f.auditACLByVersion == nil || f.auditACLByExpiry == nil {
		// Derive every index from the map in one pass so a map populated
		// without going through retainAuditACLLocked (older snapshots, tests)
		// still gets correct eviction, prune, and latest-pointer behaviour.
		f.auditACLByVersion, f.auditACLByExpiry = newAuditACLIndexes()
		f.auditACLBySandbox = make(map[string]map[string]struct{})
		f.auditACLAwaitByNode, f.auditACLAwaiting = nil, 0
		for key, acl := range f.auditACLs {
			if len(acl.AwaitNodes) > 0 {
				f.awaitAuditACLLocked(acl)
			} else {
				ord := auditACLOrderOf(key, acl)
				f.auditACLByVersion.ReplaceOrInsert(ord)
				f.auditACLByExpiry.ReplaceOrInsert(ord)
			}
			set := f.auditACLBySandbox[acl.SandboxID]
			if set == nil {
				set = make(map[string]struct{}, 1)
				f.auditACLBySandbox[acl.SandboxID] = set
			}
			set[key] = struct{}{}
		}
		for sandboxID := range f.auditACLBySandbox {
			f.refreshAuditACLLatestLocked(sandboxID)
		}
	}
}

// retainAuditACLLocked stores one post-delete routing stub and enforces the
// cap by evicting the oldest log index first. This is a grace-window index
// for routing an audit read to the nodes that hold evidence — never history:
// ExpiresUnix <= 0 means "do not retain", which is what
// SB_AUDIT_DELETED_GRACE=0 (and the old retention=0) now mean instead of
// "forever". The result is order-independent (a streaming top-k by version),
// so Restore can feed it from a map.
//
// A record that waits for its nodes (AwaitNodes, delete_proof_await.go) is
// kept whatever its expiry, outside the cap: only the others count and are
// evicted. A record kept again for the same lifetime keeps the nodes the
// first one waits for, so a later write never shortens the proof.
func (f *placementFSM) retainAuditACLLocked(acl AuditACL, cap int64) {
	f.putAuditACLLocked(acl, cap, defaultAwaitMax)
}

// putAuditACLLocked is retainAuditACLLocked. awaitMax is the safety cap on
// waiting records (the leader's SB_AUDIT_DELETED_AWAIT_MAX, from the
// entry): past it a new record waits for no one. Restore passes 0, no cap:
// a snapshot holds only what its applies let in, and with a cap a map's
// order would pick which records wait.
func (f *placementFSM) putAuditACLLocked(acl AuditACL, cap, awaitMax int64) {
	acl.SandboxID = strings.TrimSpace(acl.SandboxID)
	acl.IncarnationID = strings.TrimSpace(acl.IncarnationID)
	if acl.SandboxID == "" || acl.IncarnationID == "" {
		return
	}
	key := auditACLKey(acl.SandboxID, acl.IncarnationID)
	f.ensureAuditACLIndexesLocked()
	old, had := f.auditACLs[key]
	switch {
	case had && len(old.AwaitNodes) > 0:
		acl.AwaitNodes = mergeAwaitNodes(old.AwaitNodes, acl.AwaitNodes)
	case len(acl.AwaitNodes) > 0 && awaitMax > 0 && int64(f.auditACLAwaiting) >= awaitMax:
		acl.AwaitNodes = nil
	}
	if acl.ExpiresUnix <= 0 && len(acl.AwaitNodes) == 0 {
		f.removeAuditACLLocked(key)
		return
	}
	if had {
		f.unindexAuditACLLocked(key, old)
	}
	f.auditACLs[key] = acl
	if len(acl.AwaitNodes) > 0 {
		f.awaitAuditACLLocked(acl)
	} else {
		ord := auditACLOrderOf(key, acl)
		f.auditACLByVersion.ReplaceOrInsert(ord)
		f.auditACLByExpiry.ReplaceOrInsert(ord)
	}
	set := f.auditACLBySandbox[acl.SandboxID]
	if set == nil {
		set = make(map[string]struct{}, 1)
		f.auditACLBySandbox[acl.SandboxID] = set
	}
	set[key] = struct{}{}
	f.refreshAuditACLLatestLocked(acl.SandboxID)
	if cap <= 0 {
		cap = maxRetainedAuditACLs
	}
	for int64(len(f.auditACLs)-f.auditACLAwaiting) > cap {
		oldest, ok := f.auditACLByVersion.Min()
		if !ok {
			break
		}
		before := len(f.auditACLs)
		f.removeAuditACLLocked(oldest.Key)
		if len(f.auditACLs) == before {
			// An ordering entry with no map row cannot happen by construction;
			// if it ever did, dropping it is the only way this apply terminates.
			f.auditACLByVersion.Delete(oldest)
			f.auditACLByExpiry.Delete(oldest)
		}
	}
}

// deletedLifecycleRetainedLocked reports whether opDelete left a post-delete
// record for this exact lifetime. It checks presence, not ExpiresUnix, so it
// needs no clock: the record leaves the map only through opPruneAuditACL or
// cap eviction, both log entries, so every replica gives the same answer at
// the same index. A record past its expiry but not pruned yet still proves
// the delete.
func (f *placementFSM) deletedLifecycleRetainedLocked(sandboxID, incarnationID string) bool {
	incarnationID = strings.TrimSpace(incarnationID)
	if incarnationID == "" {
		return false
	}
	_, ok := f.auditACLs[auditACLKey(sandboxID, incarnationID)]
	return ok
}

func (f *placementFSM) removeAuditACLLocked(key string) {
	acl, ok := f.auditACLs[key]
	if !ok {
		return
	}
	delete(f.auditACLs, key)
	f.unindexAuditACLLocked(key, acl)
	if set := f.auditACLBySandbox[acl.SandboxID]; set != nil {
		delete(set, key)
		if len(set) == 0 {
			delete(f.auditACLBySandbox, acl.SandboxID)
		}
	}
	f.refreshAuditACLLatestLocked(acl.SandboxID)
}

// refreshAuditACLLatestLocked repairs the per-sandbox latest pointer from the
// few lifecycles a sandbox ID ever had, so a prune never rescans the map.
func (f *placementFSM) refreshAuditACLLatestLocked(sandboxID string) {
	if f.auditACLLatest == nil {
		f.auditACLLatest = make(map[string]string)
	}
	set := f.auditACLBySandbox[sandboxID]
	if len(set) == 0 {
		delete(f.auditACLLatest, sandboxID)
		return
	}
	bestKey := ""
	var best AuditACL
	for key := range set {
		acl := f.auditACLs[key]
		if bestKey == "" || auditACLNewer(key, acl, bestKey, best) {
			bestKey, best = key, acl
		}
	}
	f.auditACLLatest[sandboxID] = bestKey
}

// pruneAuditACLLocked removes every stub expiring at or before cutoff, in
// O(expired · log N) from the expiry ordering — never a scan of the live set.
func (f *placementFSM) pruneAuditACLLocked(cutoff int64) int {
	f.ensureAuditACLIndexesLocked()
	removed := 0
	for {
		first, ok := f.auditACLByExpiry.Min()
		if !ok || first.Expires <= 0 || first.Expires > cutoff {
			return removed
		}
		before := len(f.auditACLs)
		f.removeAuditACLLocked(first.Key)
		if len(f.auditACLs) == before {
			f.auditACLByVersion.Delete(first)
			f.auditACLByExpiry.Delete(first)
			continue
		}
		removed++
	}
}

// Apply is invoked by raft for every committed log entry on every node.
func (f *placementFSM) Apply(log *raft.Log) interface{} {
	start := time.Now()
	res := f.apply(log)
	recordFSMApply(log.AppendedAt, start)
	// Notify subscribers AFTER releasing the FSM lock so the ingress
	// reconciler (or any other watcher) can immediately re-read placements
	// without contending with the next Apply. Non-blocking by design — see
	// notifySubscribers.
	f.notifySubscribers()
	return res
}

// applyNow is the time an entry is applied "at": the leader's timestamp from
// when it first appended the entry. Every decision apply makes from time
// (whether a reservation or a delete fence has expired) must come out the
// same on every server and on every replay, and the applying server's own
// clock does not: a lagging follower, or a server replaying its log after a
// restart, read a later time than the leader and could overwrite a
// reservation the leader had refused, leaving servers that disagree on a
// sandbox's owner and incarnation. raft sets AppendedAt once on the leader,
// the transport sends it with the entry, and both log stores (raft-boltdb
// and raft-wal) persist it. An entry without one (built by hand in tests)
// falls back to the local clock, moved by skew (the FSM's localClockSkew,
// 0 outside -tags fsmskew builds). Apply reads the clock only here
// (TestFSMApplyReadsNoClock).
func applyNow(log *raft.Log, skew int64) int64 {
	if log != nil && !log.AppendedAt.IsZero() {
		return log.AppendedAt.Unix()
	}
	return time.Now().Unix() + skew
}

// ownerSinceAfter is the OwnerSinceUnixNano a placement carries once the
// entry log makes newOwner its owner; prev is the row before the entry and
// existed is false for a new row. A new row has had no other owner, so it
// starts at 0 even though it has an owner: a create that runs locally first
// writes its sandbox row before the opPlace that records the owner, and
// stamping that first owner would refuse the tokens the create's caller
// issues straight after it. The time is the leader's append time from the
// entry itself, so replicas and replays agree; an entry without one (an old
// log, a test) records 0, which reads as "no takeover known".
func ownerSinceAfter(prev Placement, existed bool, newOwner string, log *raft.Log) int64 {
	if !existed {
		return 0
	}
	newOwner = strings.TrimSpace(newOwner)
	previous := strings.TrimSpace(prev.OwnerNodeID)
	if prev.IsOrphaned() {
		previous = strings.TrimSpace(prev.OrphanedOwnerNodeID)
	}
	// Orphaning hands the sandbox to nobody, and a claim back by the node it
	// was orphaned from is the same owner returning: neither is a takeover.
	if newOwner == "" || newOwner == previous {
		return prev.OwnerSinceUnixNano
	}
	if log == nil || log.AppendedAt.IsZero() {
		return 0
	}
	return log.AppendedAt.UnixNano()
}

// ownerEpochAfter is the OwnerEpoch a placement carries once the entry at
// index makes newOwner its owner; prev is the row before the entry and existed
// is false for a new row. A new row, and any change of OwnerNodeID (an
// orphaning to "" and a claim back included), take the entry's index; any
// other write keeps the epoch. index 0 (no log entry, in tests) records 0,
// which readers treat as unknown.
func ownerEpochAfter(prev Placement, existed bool, newOwner string, index uint64) uint64 {
	if existed && strings.TrimSpace(newOwner) == strings.TrimSpace(prev.OwnerNodeID) {
		return prev.OwnerEpoch
	}
	return index
}

// setPlacementOwner moves an existing placement to owner ("" orphans it; the
// caller keeps the orphan bookkeeping) and keeps OwnerSinceUnixNano in step.
// Every apply that changes the owner of an existing row goes through it, so
// the takeover time cannot drift from the owner it describes.
func setPlacementOwner(p *Placement, owner, apiURL, dataPlaneHost string, log *raft.Log) {
	p.OwnerSinceUnixNano = ownerSinceAfter(*p, true, owner, log)
	var index uint64
	if log != nil {
		index = log.Index
	}
	p.OwnerEpoch = ownerEpochAfter(*p, true, owner, index)
	p.OwnerNodeID = owner
	p.OwnerAPIURL = apiURL
	p.OwnerDataPlaneHost = dataPlaneHost
}

func (f *placementFSM) apply(log *raft.Log) interface{} {
	cmd, err := decodeCommand(log.Data)
	if err != nil {
		return fmt.Errorf("placementFSM: decode: %w", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	// Use the raft log index as the FSM version. Raft guarantees it is
	// strictly monotonic and globally ordered across the cluster, so it
	// doubles as a durable watch revision — survives snapshots (because the
	// raft log carries it) and matches between leader/follower without any
	// extra bookkeeping. The previous "f.version++" counter was per-process
	// and reset to 0 on every cold restart, which broke watchers that
	// expected a monotonic revision across restores (B9).
	f.version = log.Index
	now := applyNow(log, f.localClockSkew)
	// The pending-load index is replicated state, so only apply prunes it,
	// and by the entry's time: every server then drops the same claims at the
	// same log position. Reads used to prune with the reading server's clock,
	// which made servers disagree once apply stopped reading the clock (C1).
	f.pruneExpiredPendingReservationsLocked(now)
	f.applyUnchanged = false
	f.applyOrigin = changeOriginOf(cmd, f.activeFVValue())
	res := f.applyOpLocked(cmd, log, now)
	f.recordStampedActionLocked(cmd, log.Index, res)
	return res
}

// applyOpLocked applies one decoded entry; apply holds the lock, and writes
// the entry's action-log stamp after it. The cut-off register op also runs
// opPlace's and opCancelReserve's applies through it, under the same lock
// and index, instead of copying them; only the outer entry is stamped.
func (f *placementFSM) applyOpLocked(cmd command, log *raft.Log, now int64) interface{} {
	switch cmd.Op {
	case opPlace:
		if cmd.hasSecretUpdate() {
			if err := validatePlacementSecretHandle(cmd.SandboxID, cmd.placementSecrets()); err != nil {
				return err
			}
		}
		// Idempotency: re-placing the same id with the same owner AND the same
		// spec payload is a no-op when the existing row is already a placement.
		// A reservation-state row with the same owner still needs the State
		// transition + UpdatedUnix bump even when Spec/Secrets are empty
		// (the reservation already holds them) — so we fall through to the
		// write path below in that case.
		existing, exists := f.fullPlacementLocked(cmd.SandboxID)
		if exists {
			expected := strings.TrimSpace(cmd.ExpectedIncarnationID)
			current := strings.TrimSpace(existing.IncarnationID)
			if expected == "" || current != expected {
				return fmt.Errorf("%w: want %q have %q", ErrIncarnationConflict, expected, current)
			}
			if existing.IsDeleting() {
				return fmt.Errorf("%w: %s is being deleted", ErrReservationConflict, cmd.SandboxID)
			}
		}
		// A missing row is not proof the lifetime is new: a node that was cut
		// off while the cluster deleted its sandbox replays the old
		// incarnation here. Without this the placement came back (C2).
		if !exists && cmd.RefuseDeletedLifecycle && f.deletedLifecycleRetainedLocked(cmd.SandboxID, cmd.IncarnationID) {
			return fmt.Errorf("%w: %s incarnation %q", ErrPlacementDeleted, cmd.SandboxID, strings.TrimSpace(cmd.IncarnationID))
		}
		if err := f.checkUnreservedPromotePausedLocked(cmd, exists); err != nil {
			return err
		}
		if exists && existing.OwnerNodeID == cmd.OwnerNodeID && cmd.Spec == nil && !cmd.hasSecretUpdate() && !existing.IsReserved() {
			// Writes nothing, so its stamp writes no event either, from
			// applyFixesFSMOpsVersion (#2608, fsm_apply_fixes.go).
			f.applyUnchanged = f.applyFixesOn()
			return nil
		}
		if exists && existing.IsOrphaned() {
			return fmt.Errorf("%w: %s is orphaned; use ClaimOrphan", ErrReservationConflict, cmd.SandboxID)
		}
		if exists && existing.IsReserved() && len(existing.SecretRecipients) > 0 && len(cmd.SecretRecipients) > 0 &&
			!sameSecretRecipientSet(existing.SecretRecipients, cmd.SecretRecipients) {
			return fmt.Errorf("%w: reservation recipient set changed during promotion", ErrInvalidSecretHandle)
		}
		if exists && !existing.IsReserved() && existing.OwnerNodeID != "" && existing.OwnerNodeID != cmd.OwnerNodeID {
			return reservationConflictPlaced(cmd.SandboxID)
		}
		if exists && cmd.RefuseOtherOwnerReservation && existing.IsReserved() && existing.OwnerNodeID != "" && existing.OwnerNodeID != cmd.OwnerNodeID {
			return reservedForAnotherNode(cmd.SandboxID, existing.OwnerNodeID)
		}
		// Cluster-wide name uniqueness. Without this, two concurrent creates
		// with the same Name landing on different owners would both succeed
		// (each owner's local SQLite is a separate name namespace) and any
		// name-based facade lookup (e.g. Daytona) would resolve ambiguously.
		// Done before any state mutation so a conflict leaves the FSM
		// untouched and the leader's apply path returns the sentinel for the
		// API handler to roll back the local create.
		name := specName(cmd.Spec)
		if cmd.Spec == nil && exists {
			name = placementName(existing)
		}
		if err := f.validateNameUniqueLocked(cmd.SandboxID, name); err != nil {
			return err
		}
		created := now
		if exists {
			created = existing.CreatedUnix
		}
		spec := cmd.Spec
		if spec == nil && exists {
			// Preserve the previously-replicated spec — never erase it via a
			// later opPlace that omits the payload.
			spec = existing.Spec
		} else if exists {
			spec = f.specKeepingIdentityLocked(cmd.Spec, existing.Spec)
		}
		// Same preservation rule as Spec: a partial replay must not erase the
		// secret provider handle the original create stored.
		secrets := applyCommandSecretUpdate(existing, exists, cmd)
		var ports map[int]string
		var portRoutes map[int]ExposedPortRoute
		var customHostnames []string
		var secretRecipients []string
		var incarnationID string
		var secretSealGeneration int64
		var auditNodeIDs []string
		var auditNodesTruncated bool
		var auditHandoffs []AuditHandoff
		ownerRef := strings.TrimSpace(cmd.OwnerRef)
		if exists {
			// Same preservation rule as Spec: opPlace is the "owner + spec"
			// write and must not erase the port intents accumulated by
			// opAddExposedPort calls between creates.
			ports = existing.ExposedPorts
			portRoutes = existing.ExposedPortRoutes
			// Mirror the ExposedPorts preservation: a re-place / reservation
			// promote must not drop user-bound hostnames that
			// opAddCustomDomain installed earlier in the log.
			customHostnames = existing.CustomHostnames
			// Preserve the reserve-time recipient set unless the command
			// explicitly supplies a new one (normal promote leaves it empty).
			secretRecipients = append([]string(nil), existing.SecretRecipients...)
			incarnationID = existing.IncarnationID
			secretSealGeneration = existing.SecretSealGeneration
			auditNodeIDs = append([]string(nil), existing.AuditNodeIDs...)
			auditNodesTruncated = existing.AuditNodesTruncated
			auditHandoffs = append([]AuditHandoff(nil), existing.AuditHandoffs...)
			if ownerRef == "" {
				ownerRef = existing.OwnerRef
			}
		}
		if secrets.SealGeneration > 0 {
			secretSealGeneration = secrets.SealGeneration
		}
		if len(cmd.SecretRecipients) > 0 {
			secretRecipients = append([]string(nil), cmd.SecretRecipients...)
		}
		if id := strings.TrimSpace(cmd.IncarnationID); id != "" && incarnationID == "" {
			incarnationID = id
		}
		dataPlaneHost := cmd.OwnerDataPlaneHost
		if dataPlaneHost == "" && exists {
			dataPlaneHost = existing.OwnerDataPlaneHost
		}
		// Drop the OLD name from the index before writing the new placement —
		// otherwise a re-place with a renamed spec would leave a phantom
		// nameIndex entry pointing at this sandbox under its previous name.
		if exists {
			f.releaseNameLocked(cmd.SandboxID, placementName(existing))
			f.releaseOwnerLocked(cmd.SandboxID, existing)
			f.releaseOwnerRefLocked(cmd.SandboxID, existing.OwnerRef)
			if existing.IsReserved() {
				f.releasePendingReservationLocked(cmd.SandboxID)
				f.releasePendingReservationOwnerLocked(cmd.SandboxID, existing.OwnerNodeID)
			}
		}
		p := Placement{
			SandboxID:            cmd.SandboxID,
			OwnerNodeID:          cmd.OwnerNodeID,
			OwnerAPIURL:          cmd.OwnerAPIURL,
			OwnerDataPlaneHost:   dataPlaneHost,
			OwnerSinceUnixNano:   ownerSinceAfter(existing, exists, cmd.OwnerNodeID, log),
			OwnerEpoch:           ownerEpochAfter(existing, exists, cmd.OwnerNodeID, f.version),
			Version:              f.version,
			CreatedUnix:          created,
			UpdatedUnix:          now,
			Name:                 name,
			Spec:                 spec,
			SecretRef:            secrets.Ref,
			SecretVersion:        secrets.Version,
			SecretRecipients:     secretRecipients,
			IncarnationID:        incarnationID,
			SecretSealGeneration: secretSealGeneration,
			OwnerRef:             ownerRef,
			AuditNodeIDs:         auditNodeIDs,
			AuditNodesTruncated:  auditNodesTruncated,
			AuditHandoffs:        auditHandoffs,
			ExposedPorts:         ports,
			ExposedPortRoutes:    portRoutes,
			CustomHostnames:      customHostnames,
			// Carried like ports/hostnames: if the spec could not be
			// re-joined from the recovery store, splitPlacement has nothing
			// to recompute it from and must not silently make the sandbox
			// private. A present spec still overrides it.
			PublicTraffic: exists && existing.PublicTraffic,
			// Same rule for the failover policy mirror.
			FailoverRecreate: exists && existing.FailoverRecreate,
			// The confidential record is a server's, from the reservation:
			// a place (the owner's write) keeps it and never sets it.
			Confidential:        exists && existing.Confidential,
			ConfidentialImage:   keptConfidentialImage(existing, exists),
			ConfidentialCommand: keptConfidentialCommand(existing, exists),
			ConfidentialEnv:     keptConfidentialEnv(existing, exists),
			// opPlace is the promotion path for reservations: writing the
			// empty State here transitions a Reserved row back to Placed.
			// ExpiresUnix is cleared by the zero-value as well so the GC
			// sweep ignores promoted rows.
			State:       PlacementStatePlaced,
			ExpiresUnix: 0,
		}
		// A retry of a place that landed (its answer was lost) writes the
		// row it finds. From applyFixesFSMOpsVersion its stamp writes no
		// second event (#2608, fsm_apply_fixes.go). Only re-places pay for
		// the compare; a create or a reservation's promote is a change.
		unchanged := exists && !existing.IsReserved() && f.applyFixesOn() && placeChangesNothing(existing, p)
		if err := f.storePlacementLocked(cmd.SandboxID, p); err != nil {
			return err
		}
		f.applyUnchanged = unchanged
		f.claimNameLocked(cmd.SandboxID, name)
		f.claimShardLocked(cmd.SandboxID)
		f.claimOwnerRefLocked(cmd.SandboxID, ownerRef)
		f.claimOwnerLocked(cmd.SandboxID, p)
		if exists && existing.IsReserved() {
			// The reservation's pending load was released above, and the
			// owner's next heartbeat has not been taken yet.
			f.recordUnreportedLocked(cmd.OwnerNodeID, cmd.SandboxID, spec)
		}
		return nil
	case opReserve:
		// Reservations are the first-half of the two-step create: the router
		// commits intent here, the chosen owner promotes via opPlace once the
		// local create succeeds. The intent carries the redacted spec and,
		// when the caller has a globally-resolvable provider, a secret ref so a
		// TTL-expired-then-reclaimed reservation can be promoted by a future
		// re-attempt without re-sealing. The FSM-side name uniqueness check
		// uses the redacted spec's Name.
		if cmd.RenewOnly {
			return f.renewReservationLocked(cmd, now)
		}
		if err := f.reservePlacementLocked(cmd, now); err != nil {
			return err
		}
		return nil
	case opReserveBatch:
		if len(cmd.Reservations) == 0 {
			return fmt.Errorf("placementFSM: opReserveBatch requires at least one reservation")
		}
		if err := f.validateReservationBatchLocked(cmd.Reservations, now); err != nil {
			return err
		}
		for _, r := range cmd.Reservations {
			item := commandFromReservation(r)
			item.ReservedBy = cmd.ReservedBy
			if err := f.reservePlacementLocked(item, now); err != nil {
				return err
			}
		}
		return nil
	case opCancelReserve:
		// Only cancel reservations — never delete a placed sandbox, even if a
		// stale rollback attempt arrives after a successful promote. This is
		// the safety property that lets the router fire CancelReservation
		// freely on any failure without worrying about a racing successful
		// promote.
		existing, exists := f.fullPlacementLocked(cmd.SandboxID)
		if !exists || !existing.IsReserved() {
			return nil
		}
		expectedIncarnationID := strings.TrimSpace(cmd.ExpectedIncarnationID)
		if expectedIncarnationID == "" {
			return fmt.Errorf("%w: cancel reservation requires current incarnation", ErrIncarnationConflict)
		}
		if strings.TrimSpace(existing.IncarnationID) != expectedIncarnationID {
			// A delayed rollback for an older reuse of this ID is already
			// satisfied and must not cancel the current reservation.
			return nil
		}
		if cmd.ExpectedExpiresUnix != 0 && existing.ExpiresUnix != cmd.ExpectedExpiresUnix {
			// The sweep read the row expired, and a renew moved it before
			// this entry: the create still runs and holds it.
			return nil
		}
		f.releaseNameLocked(cmd.SandboxID, placementName(existing))
		f.releaseShardLocked(cmd.SandboxID)
		f.releaseOwnerRefLocked(cmd.SandboxID, existing.OwnerRef)
		f.releaseAllHostPortsLocked(cmd.SandboxID, existing)
		f.releaseAllCustomHostnamesLocked(cmd.SandboxID, existing)
		f.releasePendingReservationLocked(cmd.SandboxID)
		f.releasePendingReservationOwnerLocked(cmd.SandboxID, existing.OwnerNodeID)
		f.releaseVolumeAttachmentsForIncarnationLocked(cmd.SandboxID, expectedIncarnationID)
		f.deletePlacementRecoveryLocked(cmd.SandboxID)
		f.releaseEgressProfilesLocked(cmd.SandboxID)
		f.reindexTeamUsageLocked(cmd.SandboxID, nil)
		delete(f.placements, cmd.SandboxID)
		f.unindexDeletedPlacementLocked(cmd.SandboxID)
		f.recordPlacementChangeLocked(cmd.SandboxID, true)
		return nil
	case opBeginDelete:
		existing, ok := f.fullPlacementLocked(cmd.SandboxID)
		if !ok {
			return ErrUnknownSandbox
		}
		expectedIncarnationID := strings.TrimSpace(cmd.ExpectedIncarnationID)
		if strings.TrimSpace(existing.IncarnationID) != expectedIncarnationID {
			return fmt.Errorf("%w: begin delete want %q have %q", ErrIncarnationConflict, expectedIncarnationID, existing.IncarnationID)
		}
		expectedOwnerNodeID := strings.TrimSpace(cmd.ExpectedOwnerNodeID)
		if !cmd.ExpectedOwnerNodeIDSet || strings.TrimSpace(existing.OwnerNodeID) != expectedOwnerNodeID {
			return fmt.Errorf("%w: begin delete: %s moved to another owner", ErrReservationConflict, cmd.SandboxID)
		}
		if existing.IsOrphaned() {
			return fmt.Errorf("%w: sandbox %s is not an active placement", ErrReservationConflict, cmd.SandboxID)
		}
		if existing.IsDeleting() {
			return nil
		}
		// Reserved creates can already have a local runtime and sealed peer
		// copies when create or promotion fails. Move the exact reservation into
		// the same delete fence so rollback can finish immediately instead of
		// waiting for reservation expiry and a later reconcile pass.
		if existing.IsReserved() {
			f.releasePendingReservationLocked(cmd.SandboxID)
			f.releasePendingReservationOwnerLocked(cmd.SandboxID, existing.OwnerNodeID)
			existing.ReservedWhenFenced = f.cutoff.window.open
		}
		existing.State = PlacementStateDeleting
		existing.ExpiresUnix = cmd.ExpiresUnix
		existing.Version = f.version
		existing.UpdatedUnix = now
		return f.storePlacementLocked(cmd.SandboxID, existing)
	case opDelete:
		if existing, ok := f.fullPlacementLocked(cmd.SandboxID); ok {
			expectedIncarnationID := strings.TrimSpace(cmd.ExpectedIncarnationID)
			if expectedIncarnationID == "" {
				return fmt.Errorf("%w: delete placement requires current incarnation", ErrIncarnationConflict)
			}
			if strings.TrimSpace(existing.IncarnationID) != expectedIncarnationID {
				// A stale destroy that arrives after ID reuse ACKs without deleting
				// the replacement lifecycle or its routing/index state.
				return nil
			}
			expectedOwnerNodeID := strings.TrimSpace(cmd.ExpectedOwnerNodeID)
			if (cmd.ExpectedOwnerNodeIDSet || expectedOwnerNodeID != "") &&
				strings.TrimSpace(existing.OwnerNodeID) != expectedOwnerNodeID {
				// The lifecycle was reassigned while its previous owner was
				// finalizing local state. That old owner must ACK the stale delete
				// without removing the new owner's authoritative placement.
				return nil
			}
			recordPlacementAuditNode(&existing, existing.OwnerNodeID)
			recordPlacementAuditNode(&existing, existing.OrphanedOwnerNodeID)
			if incarnationID := strings.TrimSpace(existing.IncarnationID); incarnationID != "" {
				f.putAuditACLLocked(AuditACL{
					SandboxID:           cmd.SandboxID,
					IncarnationID:       incarnationID,
					OwnerRef:            strings.TrimSpace(existing.OwnerRef),
					AuditNodeIDs:        append([]string(nil), existing.AuditNodeIDs...),
					AuditNodesTruncated: existing.AuditNodesTruncated,
					AuditHandoffs:       append([]AuditHandoff(nil), existing.AuditHandoffs...),
					ExpiresUnix:         cmd.ExpiresUnix,
					RetainedVersion:     log.Index,
					AwaitNodes:          f.deleteAwaitNodesLocked(cmd, existing),
				}, cmd.AuditIndexMax, awaitMaxOf(cmd))
			}
			// A reservation never became a sandbox: deleting one, fenced or
			// not, is a failed create's rollback, which writes no tombstone.
			if !existing.IsReserved() && !existing.ReservedWhenFenced {
				f.recordCutoffTombstoneLocked(cmd.SandboxID, existing.OwnerRef, log.Index)
			}
			f.releaseNameLocked(cmd.SandboxID, placementName(existing))
			f.releaseShardLocked(cmd.SandboxID)
			f.releaseOwnerRefLocked(cmd.SandboxID, existing.OwnerRef)
			f.releaseAllHostPortsLocked(cmd.SandboxID, existing)
			f.releaseAllCustomHostnamesLocked(cmd.SandboxID, existing)
			f.releaseOwnerLocked(cmd.SandboxID, existing)
			if existing.IsReserved() {
				f.releasePendingReservationLocked(cmd.SandboxID)
				f.releasePendingReservationOwnerLocked(cmd.SandboxID, existing.OwnerNodeID)
			}
		}
		// The attachments below are the last link from a sandbox to a
		// delete_with_sandbox volume: record what they leave owed first.
		if cmd.VolumeReclaimNodeID != "" {
			f.recordVolumeReclaimsLocked(cmd.SandboxID, cmd.VolumeReclaimNodeID, cmd.StampUnixNano)
		}
		f.releaseVolumeAttachmentsForSandboxLocked(cmd.SandboxID)
		f.deletePlacementRecoveryLocked(cmd.SandboxID)
		f.releaseEgressProfilesLocked(cmd.SandboxID)
		f.reindexTeamUsageLocked(cmd.SandboxID, nil)
		delete(f.placements, cmd.SandboxID)
		f.unindexDeletedPlacementLocked(cmd.SandboxID)
		f.recordPlacementChangeLocked(cmd.SandboxID, true)
		return nil
	case opPruneAuditACL:
		f.pruneAuditACLLocked(cmd.ExpiresUnix)
		return nil
	case opReassign:
		expectedIncarnationID := strings.TrimSpace(cmd.ExpectedIncarnationID)
		if expectedIncarnationID == "" {
			return fmt.Errorf("%w: reassign placement requires current incarnation", ErrIncarnationConflict)
		}
		existing, exists := f.fullPlacementLocked(cmd.SandboxID)
		if !exists {
			// Reassigning a non-existent placement is a no-op (could happen
			// if a delete and a reassign race; delete wins).
			if cmd.ReassignCause == reassignCauseFailover {
				return reassignApplyResult{}
			}
			return nil
		}
		if strings.TrimSpace(existing.IncarnationID) != expectedIncarnationID {
			return fmt.Errorf("%w: reassign want %q have %q", ErrIncarnationConflict, expectedIncarnationID, existing.IncarnationID)
		}
		// Owner fence. opReassign PRESERVES the incarnation, so the
		// incarnation CAS above cannot tell a placement that is still stuck
		// on the owner the caller read from one that has already been moved.
		// Commands written before this fence existed carry no expectation
		// (the ...Set flag is false) and stay replay-safe.
		if cmd.ExpectedOwnerNodeIDSet {
			expectedOwnerNodeID := strings.TrimSpace(cmd.ExpectedOwnerNodeID)
			if strings.TrimSpace(existing.OwnerNodeID) != expectedOwnerNodeID {
				return fmt.Errorf("%w: reassign owner want %q have %q", ErrStuckReassignNotOwner, expectedOwnerNodeID, existing.OwnerNodeID)
			}
		}
		if existing.IsDeleting() {
			return fmt.Errorf("%w: %s is being deleted", ErrReservationConflict, cmd.SandboxID)
		}
		// A row the restored cell cannot prove is not moved by anyone but
		// its owner's confirm or the admin (restored_frozen.go). The
		// leader checked before it proposed; this is the backstop for a
		// proposal that raced the restore's id.
		if cmd.CheckRestoredFrozen && f.restoredFrozenLocked(existing) {
			return fmt.Errorf("%w: %s", ErrRestoredRowFrozen, cmd.SandboxID)
		}
		// A snapshot move's swap: refused once its source took the
		// sandbox back (N3, fsm_move_handoff.go).
		if err := f.moveHandoffRefusesReassign(cmd); err != nil {
			return err
		}
		// Any reassign ends a handoff: the move it guarded either is this
		// swap or can no longer be.
		delete(f.moveHandoffs, cmd.SandboxID)
		wasReserved := existing.IsReserved()
		if wasReserved {
			f.releasePendingReservationLocked(cmd.SandboxID)
			f.releasePendingReservationOwnerLocked(cmd.SandboxID, existing.OwnerNodeID)
		}
		f.releaseOwnerLocked(cmd.SandboxID, existing)
		previousOwner := existing.OwnerNodeID
		ownerChanged := previousOwner != cmd.OwnerNodeID
		recordPlacementAuditNode(&existing, previousOwner)
		setPlacementOwner(&existing, cmd.OwnerNodeID, cmd.OwnerAPIURL, cmd.OwnerDataPlaneHost, log)
		if cmd.OwnerNodeID == "" {
			existing.OwnerState = PlacementOwnerStateOrphaned
			if existing.OrphanedOwnerNodeID == "" {
				existing.OrphanedOwnerNodeID = previousOwner
			}
			if existing.OrphanedUnix == 0 {
				existing.OrphanedUnix = now
			}
		} else {
			existing.OwnerState = PlacementOwnerStateActive
			existing.OrphanedOwnerNodeID = ""
			existing.OrphanedUnix = 0
		}
		existing.Version = f.version
		existing.UpdatedUnix = now
		if err := f.storePlacementLocked(cmd.SandboxID, existing); err != nil {
			return err
		}
		if wasReserved {
			f.claimPendingReservationLocked(cmd.SandboxID, existing)
		} else {
			f.claimOwnerLocked(cmd.SandboxID, existing)
		}
		if cmd.ReassignCause == reassignCauseFailover {
			// A reserved row keeps its load pending under the new owner
			// (claimed just above). A placed one was never pending, so
			// without this the new owner looked as empty as its last
			// heartbeat to every reassign after this one in the same
			// eviction. It counts until the new owner's next heartbeat; one
			// taken before the owner watcher there recreates the sandbox
			// still misses it (live run UC-478: a heartbeat half way through
			// an eviction over-assigned both survivors). The worker's
			// admitter then refuses the overflow and the owner watcher
			// hands it back (handBackRefusedPlacement). Only failover moves
			// count: a WASM migrate reassigns to the node that already
			// holds the sandbox.
			if !wasReserved && ownerChanged {
				f.recordUnreportedLocked(cmd.OwnerNodeID, cmd.SandboxID, existing.Spec)
			}
			return reassignApplyResult{Changed: ownerChanged}
		}
		return nil
	case opOrphanOwner:
		if cmd.NodeID == "" {
			return fmt.Errorf("placementFSM: opOrphanOwner requires node_id")
		}
		for _, id := range f.ownedPlacementIDsLocked(cmd.NodeID) {
			existing, ok := f.fullPlacementLocked(id)
			if !ok || existing.IsReserved() || existing.IsDeleting() || existing.OwnerNodeID != cmd.NodeID {
				continue
			}
			if f.orphanKeepsFrozenLocked(cmd, existing) {
				continue
			}
			f.releaseOwnerLocked(id, existing)
			recordPlacementAuditNode(&existing, cmd.NodeID)
			setPlacementOwner(&existing, "", "", "", log)
			delete(f.moveHandoffs, id)
			existing.OwnerState = PlacementOwnerStateOrphaned
			existing.OrphanedOwnerNodeID = cmd.NodeID
			existing.OrphanedUnix = now
			existing.Version = f.version
			existing.UpdatedUnix = now
			if err := f.storePlacementLocked(id, existing); err != nil {
				return err
			}
		}
		for _, id := range f.pendingReservationIDsLocked(cmd.NodeID) {
			existing, ok := f.fullPlacementLocked(id)
			if !ok || !existing.IsReserved() || existing.OwnerNodeID != cmd.NodeID {
				continue
			}
			f.releaseNameLocked(id, placementName(existing))
			f.releaseShardLocked(id)
			f.releaseOwnerRefLocked(id, existing.OwnerRef)
			f.releaseAllCustomHostnamesLocked(id, existing)
			f.releasePendingReservationLocked(id)
			f.releasePendingReservationOwnerLocked(id, existing.OwnerNodeID)
			f.releaseVolumeAttachmentsForIncarnationLocked(id, existing.IncarnationID)
			f.deletePlacementRecoveryLocked(id)
			f.releaseEgressProfilesLocked(id)
			f.reindexTeamUsageLocked(id, nil)
			delete(f.placements, id)
			f.unindexDeletedPlacementLocked(id)
			f.recordPlacementChangeLocked(id, true)
		}
		// Drop the dead node's snapshot-home entries: its local SQLite catalogue
		// rows went with it, so the snapshots are gone from the cluster (if the
		// image was pushed to a registry the bytes survive, but the catalogue
		// metadata that a GET/DELETE needs does not). A left entry would route
		// callers to a node that is no longer there. The scan is bounded by the
		// index size and runs only on a node death. Mirrors how the loops above
		// release the dead node's placements.
		for name, node := range f.snapshotNodeIndex {
			if node == cmd.NodeID {
				f.dropSnapshotHomeLocked(name)
			}
		}
		return nil
	case opClaimOrphan:
		if cmd.SandboxID == "" || cmd.OwnerNodeID == "" {
			return fmt.Errorf("placementFSM: opClaimOrphan requires sandbox_id and owner_node_id")
		}
		existing, exists := f.fullPlacementLocked(cmd.SandboxID)
		if !exists {
			return ErrUnknownSandbox
		}
		claimIncarnationID := strings.TrimSpace(cmd.IncarnationID)
		if claimIncarnationID == "" || strings.TrimSpace(existing.IncarnationID) != claimIncarnationID {
			return fmt.Errorf("%w: claim want %q have %q", ErrIncarnationConflict, claimIncarnationID, existing.IncarnationID)
		}
		if cmd.hasSecretUpdate() {
			if err := validatePlacementSecretHandle(cmd.SandboxID, cmd.placementSecrets()); err != nil {
				return err
			}
		}
		if existing.IsReserved() {
			return fmt.Errorf("%w: %s is a pending reservation", ErrReservationConflict, cmd.SandboxID)
		}
		if existing.IsDeleting() {
			return fmt.Errorf("%w: %s is being deleted", ErrReservationConflict, cmd.SandboxID)
		}
		if !existing.IsOrphaned() {
			if existing.OwnerNodeID == cmd.OwnerNodeID {
				return nil
			}
			return reservationConflictPlaced(cmd.SandboxID)
		}
		if existing.OrphanedOwnerNodeID != "" && existing.OrphanedOwnerNodeID != cmd.OwnerNodeID {
			return fmt.Errorf("%w: %s orphaned from %s", ErrOrphanClaimConflict, cmd.SandboxID, existing.OrphanedOwnerNodeID)
		}
		if cmd.Spec != nil {
			oldName := placementName(existing)
			newName := specName(cmd.Spec)
			if newName != oldName {
				if err := f.validateNameUniqueLocked(cmd.SandboxID, newName); err != nil {
					return err
				}
				f.releaseNameLocked(cmd.SandboxID, oldName)
				f.claimNameLocked(cmd.SandboxID, newName)
			}
			existing.Name = newName
			existing.Spec = f.specKeepingIdentityLocked(cmd.Spec, existing.Spec)
		}
		if cmd.hasSecretUpdate() {
			secrets := applyCommandSecretUpdate(existing, true, cmd)
			existing.SecretRef = secrets.Ref
			existing.SecretVersion = secrets.Version
			existing.SecretSealGeneration = secrets.SealGeneration
			if len(cmd.SecretRecipients) > 0 {
				existing.SecretRecipients = normalizeSecretRecipientIDs(cmd.SecretRecipients)
			}
		}
		recordPlacementAuditNode(&existing, existing.OrphanedOwnerNodeID)
		setPlacementOwner(&existing, cmd.OwnerNodeID, cmd.OwnerAPIURL, cmd.OwnerDataPlaneHost, log)
		existing.OwnerState = PlacementOwnerStateActive
		existing.OrphanedOwnerNodeID = ""
		existing.OrphanedUnix = 0
		existing.Version = f.version
		existing.UpdatedUnix = now
		if err := f.storePlacementLocked(cmd.SandboxID, existing); err != nil {
			return err
		}
		f.claimOwnerLocked(cmd.SandboxID, existing)
		return nil
	case opUpsertSpec:
		existing, exists := f.fullPlacementLocked(cmd.SandboxID)
		if !exists {
			// No placement to attach the spec to. Treat as no-op: the
			// mutating handler that produced this entry will have already
			// failed locally if the sandbox truly doesn't exist.
			return nil
		}
		if existing.IsDeleting() {
			return fmt.Errorf("%w: %s is being deleted", ErrReservationConflict, cmd.SandboxID)
		}
		if cmd.Spec == nil && !cmd.hasSecretUpdate() {
			return nil
		}
		expectedIncarnationID := strings.TrimSpace(cmd.ExpectedIncarnationID)
		if expectedIncarnationID == "" || strings.TrimSpace(existing.IncarnationID) != expectedIncarnationID {
			return fmt.Errorf("%w: spec update want %q have %q", ErrIncarnationConflict, expectedIncarnationID, existing.IncarnationID)
		}
		if err := specVersionFence(cmd, existing.Version); err != nil {
			return err
		}
		if cmd.hasSecretUpdate() {
			if err := validatePlacementSecretHandle(cmd.SandboxID, cmd.placementSecrets()); err != nil {
				return err
			}
		}
		if cmd.Spec != nil {
			oldName := placementName(existing)
			newName := specName(cmd.Spec)
			if newName != oldName {
				if err := f.validateNameUniqueLocked(cmd.SandboxID, newName); err != nil {
					return err
				}
				f.releaseNameLocked(cmd.SandboxID, oldName)
				f.claimNameLocked(cmd.SandboxID, newName)
			}
			existing.Name = newName
			existing.Spec = f.specKeepingIdentityLocked(cmd.Spec, existing.Spec)
		}
		// Replace the provider handle only when the caller supplied one.
		// Resize / lifecycle write-throughs leave it empty, preserving the
		// original secrets — the only call sites that ship a fresh handle are
		// create (opPlace, not here) and an explicit credential rotation.
		if cmd.hasSecretUpdate() {
			secrets := applyCommandSecretUpdate(existing, true, cmd)
			existing.SecretRef = secrets.Ref
			existing.SecretVersion = secrets.Version
			existing.SecretSealGeneration = secrets.SealGeneration
			if len(cmd.SecretRecipients) > 0 {
				existing.SecretRecipients = normalizeSecretRecipientIDs(cmd.SecretRecipients)
			}
		}
		wasReserved := existing.IsReserved()
		if wasReserved {
			f.releasePendingReservationLocked(cmd.SandboxID)
		}
		existing.Version = f.version
		existing.UpdatedUnix = now
		if err := f.storePlacementLocked(cmd.SandboxID, existing); err != nil {
			return err
		}
		if wasReserved {
			f.claimPendingReservationLocked(cmd.SandboxID, existing)
		}
		return nil
	case opUpdateSecretRecipients:
		// Dead-target expansion / reseal coordination: replace the frozen
		// recipient set and seal handle while preserving ownership and
		// IncarnationID. The transition is always generation/incarnation fenced;
		// there is no unfenced compatibility form.
		expectedIncarnationID := strings.TrimSpace(cmd.ExpectedIncarnationID)
		if err := validateSecretRecipientUpdate(cmd.SandboxID, cmd.SecretRecipients, PlacementSecrets{
			Ref:            cmd.SecretRef,
			Version:        cmd.SecretVersion,
			IncarnationID:  expectedIncarnationID,
			SealGeneration: cmd.SecretSealGeneration,
		}, expectedIncarnationID, cmd.ExpectedSealGeneration); err != nil {
			return err
		}
		existing, exists := f.fullPlacementLocked(cmd.SandboxID)
		if !exists {
			return ErrUnknownSandbox
		}
		if existing.IsDeleting() {
			return fmt.Errorf("%w: %s is being deleted", ErrReservationConflict, cmd.SandboxID)
		}
		if cur := strings.TrimSpace(existing.IncarnationID); cur != expectedIncarnationID {
			return fmt.Errorf("%w: incarnation want %q have %q", ErrSecretRecipientsCASMismatch, expectedIncarnationID, cur)
		}
		if cur := existing.SecretSealGeneration; cur != cmd.ExpectedSealGeneration {
			return fmt.Errorf("%w: seal_generation want %d have %d", ErrSecretRecipientsCASMismatch, cmd.ExpectedSealGeneration, cur)
		}
		// Owner fence. opReassign moves ownership while PRESERVING the
		// incarnation and the seal generation, so those two CASes alone let a
		// former owner land a reseal it started before it lost the lifecycle,
		// publishing a recipient set coordinated by the wrong node. Commands
		// written before this fence existed carry no expectation (the ...Set
		// flag is false) and stay replay-safe.
		if cmd.ExpectedOwnerNodeIDSet {
			expectedOwnerNodeID := strings.TrimSpace(cmd.ExpectedOwnerNodeID)
			if strings.TrimSpace(existing.OwnerNodeID) != expectedOwnerNodeID {
				return fmt.Errorf("%w: owner want %q have %q", ErrSecretRecipientsCASMismatch, expectedOwnerNodeID, existing.OwnerNodeID)
			}
		}
		existing.SecretRecipients = append([]string(nil), cmd.SecretRecipients...)
		secrets := applyCommandSecretUpdate(existing, true, cmd)
		existing.SecretRef = secrets.Ref
		existing.SecretVersion = secrets.Version
		existing.SecretSealGeneration = cmd.SecretSealGeneration
		existing.Version = f.version
		existing.UpdatedUnix = now
		return f.storePlacementLocked(cmd.SandboxID, existing)
	case opAddExposedPort:
		existing, exists := f.fullPlacementLocked(cmd.SandboxID)
		if !exists || cmd.Port <= 0 {
			return nil
		}
		if existing.IsDeleting() {
			return fmt.Errorf("%w: %s is being deleted", ErrReservationConflict, cmd.SandboxID)
		}
		if err := requireCurrentPlacementIncarnation(existing, cmd.ExpectedIncarnationID, "add exposed port"); err != nil {
			return err
		}
		route := ExposedPortRoute{
			Protocol:   cmd.Protocol,
			HostPort:   cmd.HostPort,
			PublicURL:  cmd.PublicURL,
			Visibility: cmd.Visibility,
		}
		if route.Protocol == "" {
			route.Protocol = existing.ExposedPorts[cmd.Port]
		}
		if err := f.validateHostPortAvailableLocked(cmd.SandboxID, cmd.Port, route); err != nil {
			return err
		}
		if existing.ExposedPorts == nil {
			existing.ExposedPorts = make(map[int]string)
		}
		if existing.ExposedPortRoutes == nil {
			existing.ExposedPortRoutes = make(map[int]ExposedPortRoute)
		}
		// Same-route re-add is a no-op; protocol/host-port updates overwrite
		// only after the service layer has accepted the local mutation.
		if existing.ExposedPorts[cmd.Port] == route.Protocol && existing.ExposedPortRoutes[cmd.Port] == route {
			return nil
		}
		f.releaseHostPortLocked(cmd.SandboxID, cmd.Port, existing.ExposedPortRoutes[cmd.Port])
		existing.ExposedPorts[cmd.Port] = route.Protocol
		existing.ExposedPortRoutes[cmd.Port] = route
		f.claimHostPortLocked(cmd.SandboxID, cmd.Port, route)
		existing.Version = f.version
		existing.UpdatedUnix = now
		if err := f.storePlacementLocked(cmd.SandboxID, existing); err != nil {
			return err
		}
		return nil
	case opRemoveExposedPort:
		existing, exists := f.fullPlacementLocked(cmd.SandboxID)
		if !exists || cmd.Port <= 0 {
			return nil
		}
		if existing.IsDeleting() {
			return fmt.Errorf("%w: %s is being deleted", ErrReservationConflict, cmd.SandboxID)
		}
		if err := requireCurrentPlacementIncarnation(existing, cmd.ExpectedIncarnationID, "remove exposed port"); err != nil {
			return err
		}
		if _, present := existing.ExposedPorts[cmd.Port]; !present {
			return nil
		}
		f.releaseHostPortLocked(cmd.SandboxID, cmd.Port, existing.ExposedPortRoutes[cmd.Port])
		delete(existing.ExposedPorts, cmd.Port)
		if len(existing.ExposedPorts) == 0 {
			existing.ExposedPorts = nil
		}
		delete(existing.ExposedPortRoutes, cmd.Port)
		if len(existing.ExposedPortRoutes) == 0 {
			existing.ExposedPortRoutes = nil
		}
		existing.Version = f.version
		existing.UpdatedUnix = now
		if err := f.storePlacementLocked(cmd.SandboxID, existing); err != nil {
			return err
		}
		return nil
	case opAddCustomDomain:
		// Cluster-wide hostname uniqueness check. The service layer already
		// rejects a same-sandbox duplicate locally, but two creates racing on
		// different owners could both pass their local validation and end up
		// at the FSM. The hostname index is the single tiebreaker — first
		// committed log entry wins, the loser's owner returns
		// ErrCustomHostnameConflict so the local row can roll back.
		if cmd.SandboxID == "" || cmd.Hostname == "" {
			return fmt.Errorf("placementFSM: opAddCustomDomain requires sandbox_id and hostname")
		}
		existing, exists := f.fullPlacementLocked(cmd.SandboxID)
		if !exists {
			// No row to attach the hostname to — the local create on the
			// owner has either failed or hasn't promoted yet. Treat as no-op
			// rather than error: the next AddCustomDomain after a successful
			// create will redrive this safely (and the service layer never
			// surfaces it to a user).
			return nil
		}
		if existing.IsDeleting() {
			return fmt.Errorf("%w: %s is being deleted", ErrReservationConflict, cmd.SandboxID)
		}
		if err := requireCurrentPlacementIncarnation(existing, cmd.ExpectedIncarnationID, "add custom domain"); err != nil {
			return err
		}
		if owner, claimed := f.customHostnameIndex[cmd.Hostname]; claimed && owner != cmd.SandboxID {
			return fmt.Errorf("%w: %q held by %s", ErrCustomHostnameConflict, cmd.Hostname, owner)
		}
		if existingHasHostname(existing, cmd.Hostname) {
			// Idempotent re-add: the hostname is already on the placement
			// and the index already points here. Skip the version bump.
			return nil
		}
		existing.CustomHostnames = insertSortedHostname(existing.CustomHostnames, cmd.Hostname)
		existing.Version = f.version
		existing.UpdatedUnix = now
		if err := f.storePlacementLocked(cmd.SandboxID, existing); err != nil {
			return err
		}
		f.claimCustomHostnameLocked(cmd.SandboxID, cmd.Hostname)
		return nil
	case opRemoveCustomDomain:
		if cmd.SandboxID == "" || cmd.Hostname == "" {
			return fmt.Errorf("placementFSM: opRemoveCustomDomain requires sandbox_id and hostname")
		}
		existing, exists := f.fullPlacementLocked(cmd.SandboxID)
		if !exists {
			// Stale replay against an already-deleted placement is harmless.
			// Make sure the index doesn't still point at the now-gone id.
			f.releaseCustomHostnameLocked(cmd.SandboxID, cmd.Hostname)
			return nil
		}
		if existing.IsDeleting() {
			return fmt.Errorf("%w: %s is being deleted", ErrReservationConflict, cmd.SandboxID)
		}
		if err := requireCurrentPlacementIncarnation(existing, cmd.ExpectedIncarnationID, "remove custom domain"); err != nil {
			return err
		}
		if !existingHasHostname(existing, cmd.Hostname) {
			return nil
		}
		existing.CustomHostnames = removeHostname(existing.CustomHostnames, cmd.Hostname)
		existing.Version = f.version
		existing.UpdatedUnix = now
		if err := f.storePlacementLocked(cmd.SandboxID, existing); err != nil {
			return err
		}
		f.releaseCustomHostnameLocked(cmd.SandboxID, cmd.Hostname)
		return nil
	case opSetNodeDrainState:
		// Drain marks live in the FSM so an operator-issued drain persists past
		// the drained node going down — the very next moment after a drain the
		// operator typically stops the process. Idempotent on both edges: a
		// drain of an already-drained node is a no-op, and uncordon of a node
		// that isn't drained drops nothing.
		if cmd.NodeID == "" {
			return fmt.Errorf("placementFSM: opSetNodeDrainState requires node_id")
		}
		applies, flipped := f.rolloutDrainAppliesLocked(cmd)
		if !applies {
			// The rollout's uncordon of a node the operator cordoned: the
			// cordon and its wipe job stay (fsm_rollout.go).
			f.applyUnchanged = true
			return nil
		}
		// The drain mark and the operator's cordon mark in the rollout
		// record are the op's own changes. The obligation below follows
		// them, so a repeat that only touches the obligation logs nothing
		// (#2098 R3-1; #2149 review P3-1).
		f.applyUnchanged = !flipped && f.drainedNodes[cmd.NodeID] == cmd.Drained
		if cmd.Drained {
			if f.drainedNodes == nil {
				f.drainedNodes = make(map[string]bool)
			}
			f.drainedNodes[cmd.NodeID] = true
		} else {
			delete(f.drainedNodes, cmd.NodeID)
		}
		// The drain is the decommission job's trigger: a node that still
		// holds or is owed secret material gets one visible obligation;
		// uncordon withdraws it (the node is staying). UC-160.
		f.applyDrainObligationLocked(cmd.NodeID, cmd.Drained, cmd.StampUnixNano)
		return nil
	case opReportStorageObligations:
		f.applyObligationReportsLocked(cmd.ObligationReports, cmd.StampUnixNano, log.Index)
		return nil
	case opPublishArtifactCatalog:
		// One chunk of one node's snapshot. Chunks accumulate in Pending and
		// only become visible when the final one lands, so a publish that is
		// interrupted part way leaves the previous committed answer standing
		// instead of a truncated inventory that the aggregator would treat as
		// complete coverage.
		kind := artifactCatalogKindKey(cmd.ArtifactKind)
		nodeID := strings.TrimSpace(cmd.NodeID)
		if kind == "" || nodeID == "" || cmd.ArtifactEpoch <= 0 || cmd.ArtifactRevision <= 0 {
			return fmt.Errorf("placementFSM: opPublishArtifactCatalog requires kind, node_id, epoch and revision")
		}
		if len(cmd.ArtifactRows) > MaxArtifactCatalogChunkRows {
			return fmt.Errorf("placementFSM: opPublishArtifactCatalog carries %d rows, over the %d chunk cap", len(cmd.ArtifactRows), MaxArtifactCatalogChunkRows)
		}
		if f.artifactCatalog == nil {
			f.artifactCatalog = make(map[string]*artifactCatalogKindState)
		}
		state := f.artifactCatalog[kind]
		if state == nil {
			state = &artifactCatalogKindState{
				Committed: make(map[string]artifactCatalogNodeState),
				Pending:   make(map[string]artifactCatalogNodeState),
			}
			f.artifactCatalog[kind] = state
		}
		if state.Committed == nil {
			state.Committed = make(map[string]artifactCatalogNodeState)
		}
		if state.Pending == nil {
			state.Pending = make(map[string]artifactCatalogNodeState)
		}
		committed := state.Committed[nodeID]
		// A publication whose exact version is already committed is a REPLAY
		// after a lost acknowledgement: the state it asks for is in place, so
		// it succeeds. Anything else at or below the committed version is
		// superseded, and says so — silence would let the publisher mark
		// itself clean.
		if committed.Epoch == cmd.ArtifactEpoch && committed.Revision == cmd.ArtifactRevision && !committed.Withdrawn {
			clearPendingForPublication(state, nodeID, cmd.ArtifactEpoch, cmd.ArtifactRevision)
			return nil
		}
		if !committed.supersedes(cmd.ArtifactEpoch, cmd.ArtifactRevision) {
			clearPendingForPublication(state, nodeID, cmd.ArtifactEpoch, cmd.ArtifactRevision)
			return fmt.Errorf("%w: %s/%s epoch %d revision %d is not newer than the committed epoch %d revision %d",
				ErrArtifactCatalogSuperseded, kind, nodeID, cmd.ArtifactEpoch, cmd.ArtifactRevision,
				committed.Epoch, committed.Revision)
		}
		// It must also be newer than whatever is being ASSEMBLED. Ordering
		// against the committed state alone let a delayed first chunk from an
		// older epoch — still newer than what was committed — reset a newer
		// publication mid-flight, and the newer final chunk then found a
		// mismatched pending snapshot and was acknowledged anyway.
		if assembling, ok := state.Pending[nodeID]; ok &&
			!(assembling.Epoch == cmd.ArtifactEpoch && assembling.Revision == cmd.ArtifactRevision) &&
			!assembling.supersedes(cmd.ArtifactEpoch, cmd.ArtifactRevision) {
			return fmt.Errorf("%w: %s/%s epoch %d revision %d is not newer than the publication being assembled at epoch %d revision %d",
				ErrArtifactCatalogSuperseded, kind, nodeID, cmd.ArtifactEpoch, cmd.ArtifactRevision,
				assembling.Epoch, assembling.Revision)
		}
		if cmd.ArtifactWithdraw {
			// An explicit "I cannot represent my inventory": rows and
			// coverage go, the epoch watermark stays.
			state.Committed[nodeID] = artifactCatalogNodeState{
				Epoch:     cmd.ArtifactEpoch,
				Revision:  cmd.ArtifactRevision,
				Withdrawn: true,
				Rows:      map[string]ArtifactCatalogRow{},
			}
			delete(state.Pending, nodeID)
			return nil
		}
		pending, building := state.Pending[nodeID]
		if cmd.ArtifactChunkFirst {
			pending = artifactCatalogNodeState{
				Epoch:    cmd.ArtifactEpoch,
				Revision: cmd.ArtifactRevision,
				Rows:     make(map[string]ArtifactCatalogRow, len(cmd.ArtifactRows)),
			}
		} else if !building {
			// A continuation chunk whose snapshot was never started here.
			// Answering success would tell the publisher its revision is
			// published and stop it retrying, so this is an ERROR: the
			// publisher stays dirty and re-sends from its first chunk.
			// Deterministic on every replica, because every replica sees the
			// same log and the same restored snapshot.
			return fmt.Errorf("placementFSM: opPublishArtifactCatalog continuation for %s/%s revision %d has no pending snapshot",
				kind, nodeID, cmd.ArtifactRevision)
		} else if pending.Epoch != cmd.ArtifactEpoch || pending.Revision != cmd.ArtifactRevision {
			// A newer snapshot replaced the one this chunk belongs to. The
			// newer publication owns the node now, and this one is NOT
			// published — saying otherwise is how a publisher marked itself
			// clean while none of its inventory was committed.
			return fmt.Errorf("%w: %s/%s epoch %d revision %d was replaced mid-publication by epoch %d revision %d",
				ErrArtifactCatalogSuperseded, kind, nodeID, cmd.ArtifactEpoch, cmd.ArtifactRevision,
				pending.Epoch, pending.Revision)
		}
		for _, row := range cmd.ArtifactRows {
			id := strings.TrimSpace(row.ID)
			if id == "" || len(row.Payload) > maxArtifactCatalogRowBytes {
				continue
			}
			tenant := strings.TrimSpace(row.Tenant)
			// Keyed by (tenant, id): a content digest is not unique across
			// tenants, and collapsing them silently drops one tenant's row
			// from a node the catalogue still claims to cover.
			pending.Rows[artifactCatalogRowKey(tenant, id)] = ArtifactCatalogRow{ID: id, Tenant: tenant, Payload: row.Payload}
		}
		if !cmd.ArtifactChunkFinal {
			state.Pending[nodeID] = pending
			return nil
		}
		state.Committed[nodeID] = pending
		delete(state.Pending, nodeID)
		return nil
	case opPutTeamQuota:
		result, err := f.applyPutTeamQuotaLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opDeleteTeamQuota:
		if err := f.applyDeleteTeamQuotaLocked(cmd); err != nil {
			return err
		}
		return nil
	case opPutEgressProfile:
		result, err := f.applyPutEgressProfileLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opDeleteEgressProfile:
		if err := f.applyDeleteEgressProfileLocked(cmd); err != nil {
			return err
		}
		return nil
	case opPutAPIToken:
		result, err := f.applyPutAPITokenLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opDeleteAPIToken:
		result, err := f.applyDeleteAPITokenLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opMarkAPITokenFirstUse:
		result, err := f.applyMarkAPITokenFirstUseLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opPutWarmPool:
		result, err := f.applyPutWarmPoolLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opDeleteWarmPool:
		if err := f.applyDeleteWarmPoolLocked(cmd); err != nil {
			return err
		}
		return nil
	case opMoveHandoff:
		return f.applyMoveHandoffLocked(cmd)
	case opRecordMoveAudit:
		return f.applyRecordMoveAuditLocked(cmd, log.Index)
	case opSetBrake:
		return f.applySetBrakeLocked(cmd)
	case opReleaseBrake:
		return f.applyReleaseBrakeLocked(cmd, log.Index)
	case opActionLog:
		return f.applyActionLogLocked(cmd, log.Index)
	case opSetCreateControl:
		return f.applySetCreateControlLocked(cmd, log.Index)
	case opIssueCutoffShare, opAckCutoffShare, opExpireCutoffShare:
		return f.applyCutoffShareOpLocked(cmd, log.Index)
	case opCutoffWindow:
		return f.applyCutoffWindowLocked(cmd, log.Index)
	case opRegisterCutoff:
		return f.applyCutoffRegisterLocked(cmd, log, now)
	case opSetOperatorVersion:
		result, err := f.applySetOperatorVersionLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opSubCARenewal:
		result, err := f.applySubCARenewalLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opSetCellGeneration:
		return f.applySetCellGenerationLocked(cmd, log.Index)
	case opUncarryAPITokens:
		return f.applyUncarryAPITokensLocked(cmd, log.Index)
	case opConfirmRestoredPlacements:
		return f.applyConfirmRestoredPlacementsLocked(cmd, now)
	case opReportRestoreHolds:
		return f.applyReportRestoreHoldsLocked(cmd)
	case opAdminEndFreeze:
		return f.applyAdminEndFreezeLocked(cmd, log, now)
	case opConfirmDestroyed:
		return f.applyConfirmDestroyedLocked(cmd)
	case opPutServerSigning:
		result, err := f.applyPutServerSigningLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opPutGatewayKeys:
		result, err := f.applyPutGatewayKeysLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opSignInProposal:
		result, err := f.applySignInProposalLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opApproveSignIn:
		result, err := f.applyApproveSignInLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opSetKubeWarmDepths:
		result, err := f.applySetKubeWarmDepthsLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opSetRunStates:
		result, err := f.applySetRunStatesLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opDenyNode:
		result, err := f.applyDenyNodeLocked(cmd, log.Index)
		if err != nil {
			return err
		}
		return result
	case opPutJoinToken:
		result, err := f.applyPutJoinTokenLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opDeleteJoinToken:
		if err := f.applyDeleteJoinTokenLocked(cmd); err != nil {
			return err
		}
		return nil
	case opAdmitNode:
		result, err := f.applyAdmitNodeLocked(cmd, log.Index)
		if err != nil {
			return err
		}
		return result
	case opAdmitNodeByCert:
		result, err := f.applyAdmitNodeByCertLocked(cmd, log.Index)
		if err != nil {
			return err
		}
		return result
	case opAdoptNodes:
		result, err := f.applyAdoptNodesLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opRekeyNode:
		result, err := f.applyRekeyNodeLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opSetActiveVersion:
		result, err := f.applySetActiveVersionLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opRolloutCommand:
		result, err := f.applyRolloutCommandLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opRolloutNode:
		result, err := f.applyRolloutNodeLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opAckVolumeReclaim:
		if err := f.applyAckVolumeReclaimLocked(cmd); err != nil {
			return err
		}
		return nil
	case opClaimVolumeReclaim:
		if err := f.applyClaimVolumeReclaimLocked(cmd); err != nil {
			return err
		}
		return nil
	case opPutIdentityKeys:
		result, err := f.applyPutIdentityKeysLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opPutIdentityRole:
		result, err := f.applyPutIdentityRoleLocked(cmd)
		if err != nil {
			return err
		}
		return result
	case opDeleteIdentityRole:
		if err := f.applyDeleteIdentityRoleLocked(cmd); err != nil {
			return err
		}
		return nil
	case opAllocateArtifactEpoch:
		// Issue a publisher its fencing token. This is an ALLOCATION, not a
		// read: a process that reads the current epoch and locally picks "one
		// more" has claimed nothing, so two processes that both read before
		// either published choose the same number and the loser's revisions
		// then outrank the winner's. Handing the number out through the log
		// makes every token distinct and ordered against every other.
		kind := artifactCatalogKindKey(cmd.ArtifactKind)
		nodeID := strings.TrimSpace(cmd.NodeID)
		holder := strings.TrimSpace(cmd.ArtifactHolder)
		if kind == "" || nodeID == "" || holder == "" {
			return fmt.Errorf("placementFSM: opAllocateArtifactEpoch requires kind, node_id and holder")
		}
		if f.artifactCatalog == nil {
			f.artifactCatalog = make(map[string]*artifactCatalogKindState)
		}
		state := f.artifactCatalog[kind]
		if state == nil {
			state = &artifactCatalogKindState{
				Committed: make(map[string]artifactCatalogNodeState),
				Pending:   make(map[string]artifactCatalogNodeState),
			}
			f.artifactCatalog[kind] = state
		}
		if state.Issued == nil {
			state.Issued = make(map[string]artifactCatalogIssuedEpoch)
		}
		// A retry from the same process is answered with the token it already
		// holds. Without this, every lost response burns an epoch and the
		// publisher's own in-flight chunks are fenced by its own retry.
		if held, ok := state.Issued[nodeID]; ok && held.Holder == holder && held.Epoch > 0 {
			return artifactEpochApplyResult{Epoch: held.Epoch, Retry: true}
		}
		next := state.Issued[nodeID].Epoch
		if committed := state.Committed[nodeID].Epoch; committed > next {
			next = committed
		}
		if pending := state.Pending[nodeID].Epoch; pending > next {
			next = pending
		}
		next++
		state.Issued[nodeID] = artifactCatalogIssuedEpoch{Epoch: next, Holder: holder}
		return artifactEpochApplyResult{Epoch: next}
	case opRetireNodeStorage:
		// Idempotent: re-attesting the same node replaces the record rather
		// than adding a second. Recorded with the attestation time the leader
		// stamped, so every replica agrees on the fence the discharge rule
		// compares against.
		nodeID := strings.TrimSpace(cmd.NodeID)
		if nodeID == "" {
			return fmt.Errorf("placementFSM: opRetireNodeStorage requires node_id")
		}
		if cmd.StorageRetirement == nil {
			return fmt.Errorf("placementFSM: opRetireNodeStorage requires the attestation")
		}
		if f.storageRetirements == nil {
			f.storageRetirements = make(map[string]NodeStorageRetirement)
		}
		rec := *cmd.StorageRetirement
		rec.NodeID = nodeID
		// The cover's index is the FSM's own word, never the proposer's
		// (storage_cover_index.go); below the version it stays 0, as an
		// older build, which drops the field, records it.
		rec.CoverIndex = 0
		if f.storageCoverIndexOn() {
			rec.CoverIndex = f.attestationCoverIndexLocked(nodeID, log.Index)
		}
		f.storageRetirements[nodeID] = rec
		// The attestation discharges the decommission job; the attestation
		// row itself stays listed as the lasting proof.
		f.closeObligationLocked(nodeID)
		// A node whose storage was destroyed can never publish the corrective
		// empty inventory, so this attestation is also the terminal boundary
		// for its artifact metadata: rows and coverage go, the epoch
		// watermark stays to fence anything still in flight from it.
		f.withdrawArtifactCatalogCoverageLocked(nodeID)
		return nil
	case opRevokeNodeStorage:
		nodeID := strings.TrimSpace(cmd.NodeID)
		if nodeID == "" {
			return fmt.Errorf("placementFSM: opRevokeNodeStorage requires node_id")
		}
		delete(f.storageRetirements, nodeID)
		// Debts the attestation hid from the gauge count again.
		f.publishOwedNoJobLocked()
		return nil
	case opUpsertVolume:
		// Idempotent get-or-create. A duplicate create (same tenant+name)
		// converges on the existing row rather than inserting a second, so the
		// op is safe under retry and concurrent duplicate calls. Quota is
		// enforced here, on the authoritative ordered log, so two creates for
		// different names can't both observe the same pre-insert count.
		if cmd.Volume == nil {
			return fmt.Errorf("placementFSM: opUpsertVolume requires a volume")
		}
		v := *cmd.Volume
		tenant := strings.TrimSpace(v.Tenant)
		name := strings.TrimSpace(v.Name)
		id := strings.TrimSpace(v.ID)
		if tenant == "" || name == "" || id == "" || strings.TrimSpace(v.Backend) == "" {
			return fmt.Errorf("placementFSM: opUpsertVolume requires tenant, name, id, backend")
		}
		if _, exists := f.volumeNameIndex[volumeNameKey(tenant, name)]; exists {
			// Already present — keep the existing row (idempotent). Readers fetch
			// the canonical row by name afterward.
			return nil
		}
		if cmd.MaxPerTenant > 0 {
			count := 0
			for k := range f.volumes {
				if strings.HasPrefix(k, tenant+"\x00") {
					count++
				}
			}
			if count >= cmd.MaxPerTenant {
				return ErrVolumeQuotaExceeded
			}
		}
		if v.CreatedAt.IsZero() {
			v.CreatedAt = time.Unix(now, 0).UTC()
		}
		v.Tenant, v.Name, v.ID = tenant, name, id
		f.volumes[volumeKey(tenant, id)] = v
		f.volumeNameIndex[volumeNameKey(tenant, name)] = id
		return nil
	case opDeleteVolume:
		tenant := strings.TrimSpace(cmd.VolumeTenant)
		id := strings.TrimSpace(cmd.VolumeID)
		if tenant == "" || id == "" {
			return fmt.Errorf("placementFSM: opDeleteVolume requires tenant and id")
		}
		key := volumeKey(tenant, id)
		row, ok := f.volumes[key]
		if !ok {
			return ErrUnknownVolume
		}
		if n := f.volumeAttachmentCountLocked(tenant, id); n > 0 {
			return fmt.Errorf("%w: %d attachments", ErrVolumeInUse, n)
		}
		delete(f.volumes, key)
		delete(f.volumeNameIndex, volumeNameKey(tenant, row.Name))
		// The row was the last record of where the bytes are: record what
		// they are owed in the same apply.
		if cmd.VolumeReclaimNodeID != "" {
			f.recordDeletedVolumeReclaimLocked(row, cmd)
		}
		return nil
	case opRegisterSnapshotNode:
		// Idempotent get-or-set-or-move: a re-register with the same name
		// overwrites the node (a snapshot re-committed on a different node moves
		// its home), so the op is safe under retry and a re-create.
		name := strings.TrimSpace(cmd.SnapshotName)
		node := strings.TrimSpace(cmd.NodeID)
		if name == "" || node == "" {
			return fmt.Errorf("placementFSM: opRegisterSnapshotNode requires snapshot_name and node_id")
		}
		f.setSnapshotHomeLocked(name, node)
		return nil
	case opForgetSnapshotNode:
		name := strings.TrimSpace(cmd.SnapshotName)
		if name == "" {
			return fmt.Errorf("placementFSM: opForgetSnapshotNode requires snapshot_name")
		}
		// Idempotent: forgetting an unknown name is a no-op (a delete that races
		// a never-registered snapshot, or a double delete).
		f.dropSnapshotHomeLocked(name)
		return nil
	case opPutVolumeAttach:
		if len(cmd.VolumeAttachments) == 0 {
			return nil
		}
		cleaned := make([]models.VolumeAttachment, 0, len(cmd.VolumeAttachments))
		for _, a := range cmd.VolumeAttachments {
			tenant := strings.TrimSpace(a.Tenant)
			volumeID := strings.TrimSpace(a.VolumeID)
			sandboxID := strings.TrimSpace(a.SandboxID)
			incarnationID := strings.TrimSpace(a.IncarnationID)
			target := strings.TrimSpace(a.Target)
			source := strings.TrimSpace(a.Source)
			if tenant == "" || volumeID == "" || sandboxID == "" || incarnationID == "" || target == "" || source == "" {
				return fmt.Errorf("placementFSM: opPutVolumeAttach requires tenant, volume_id, sandbox_id, incarnation_id, target, and source")
			}
			if _, ok := f.volumes[volumeKey(tenant, volumeID)]; !ok {
				return ErrUnknownVolume
			}
			placement, ok := f.placements[sandboxID]
			if !ok {
				return fmt.Errorf("%w: volume attachment placement %q does not exist", ErrIncarnationConflict, sandboxID)
			}
			if placement.IsDeleting() {
				return fmt.Errorf("%w: volume attachment placement %q is being deleted", ErrReservationConflict, sandboxID)
			}
			if err := requireCurrentPlacementIncarnation(placement, incarnationID, "put volume attachment"); err != nil {
				return err
			}
			a.Tenant, a.VolumeID, a.SandboxID, a.IncarnationID, a.Target, a.Source = tenant, volumeID, sandboxID, incarnationID, target, source
			if a.CreatedAt.IsZero() {
				a.CreatedAt = time.Unix(now, 0).UTC()
			}
			cleaned = append(cleaned, a)
		}
		for _, a := range cleaned {
			f.putVolumeAttachmentLocked(a)
		}
		return nil
	case opDeleteVolumeAttach:
		sandboxID := strings.TrimSpace(cmd.VolumeSandboxID)
		if sandboxID == "" {
			return fmt.Errorf("placementFSM: opDeleteVolumeAttach requires sandbox_id")
		}
		existing, ok := f.placements[sandboxID]
		if !ok {
			return fmt.Errorf("%w: volume attachment placement %q does not exist", ErrIncarnationConflict, sandboxID)
		}
		if err := requireCurrentPlacementIncarnation(existing, cmd.ExpectedIncarnationID, "delete volume attachments"); err != nil {
			return err
		}
		f.releaseVolumeAttachmentsForIncarnationLocked(sandboxID, cmd.ExpectedIncarnationID)
		return nil
	default:
		return fmt.Errorf("placementFSM: unknown op %d", cmd.Op)
	}
}

func requireCurrentPlacementIncarnation(existing Placement, expected, operation string) error {
	expected = strings.TrimSpace(expected)
	current := strings.TrimSpace(existing.IncarnationID)
	if expected == "" || current == "" || expected != current {
		return fmt.Errorf("%w: %s want %q have %q", ErrIncarnationConflict, operation, expected, current)
	}
	return nil
}

// specName returns the trimmed Name field, or "" if spec is nil. Centralized
// so the conflict-check, claim, and release paths all derive the index key
// the same way — a mismatch would silently leak nameIndex entries.
func specName(spec *models.CreateSandboxRequest) string {
	if spec == nil {
		return ""
	}
	return strings.TrimSpace(spec.Name)
}

func placementName(p Placement) string {
	if name := strings.TrimSpace(p.Name); name != "" {
		return name
	}
	return specName(p.Spec)
}

// validateReservationBatchLocked refuses an opReserveBatch before any item is
// written, so a batch is all-or-nothing. Each item must pass
// checkReservationLocked, the same check a single opReserve makes, against
// the state before the batch; a hand-copied subset here once let a later
// item fail after earlier items were stored. On top of that no two items may
// share a sandbox id or a name. Items cannot unblock each other: with ids
// unique, an earlier write touches only its own row plus the name index,
// which the name check below already covers.
func (f *placementFSM) validateReservationBatchLocked(reservations []reservationCommand, now int64) error {
	seenIDs := make(map[string]struct{}, len(reservations))
	seenNames := make(map[string]string, len(reservations))
	for _, r := range reservations {
		if r.SandboxID == "" || r.OwnerNodeID == "" {
			return fmt.Errorf("placementFSM: opReserveBatch requires sandbox_id and owner_node_id")
		}
		if _, dup := seenIDs[r.SandboxID]; dup {
			return fmt.Errorf("%w: duplicate reservation for %s in batch", ErrReservationConflict, r.SandboxID)
		}
		seenIDs[r.SandboxID] = struct{}{}

		existing, exists := f.fullPlacementLocked(r.SandboxID)
		if err := f.checkReservationLocked(commandFromReservation(r), existing, exists, now); err != nil {
			return err
		}

		name := specName(r.Spec)
		if name == "" {
			continue
		}
		if prior, ok := seenNames[name]; ok && prior != r.SandboxID {
			return fmt.Errorf("%w: %q appears more than once in reservation batch", ErrNameConflict, name)
		}
		seenNames[name] = r.SandboxID
	}
	return nil
}

// isReservationRetry reports whether cmd re-reserves a live reservation from
// the same owner. The check and the write share it so they cannot disagree
// about which branch a command takes.
func isReservationRetry(existing Placement, cmd command, now int64) bool {
	return existing.OwnerNodeID == cmd.OwnerNodeID && now <= existing.ExpiresUnix
}

// checkReservationLocked returns the error reservePlacementLocked would
// return for cmd, without writing anything. It is the single list of
// opReserve rejections: validateReservationBatchLocked runs it for every
// batch item before the first write, so a rule added here is enforced
// atomically for batches too. existing/exists are the caller's
// fullPlacementLocked lookup, passed in so the hot opReserve path hydrates
// the recovery payload once.
func (f *placementFSM) checkReservationLocked(cmd command, existing Placement, exists bool, now int64) error {
	if cmd.SandboxID == "" || cmd.OwnerNodeID == "" {
		return fmt.Errorf("placementFSM: opReserve requires sandbox_id and owner_node_id")
	}
	if err := checkConfidentialRecord(cmd, f.activeFVValue()); err != nil {
		return err
	}
	if cmd.hasSecretUpdate() {
		if err := validatePlacementSecretHandle(cmd.SandboxID, cmd.placementSecrets()); err != nil {
			return err
		}
	}
	if exists {
		// Reject when the slot is already materialized — a router racing a
		// completed sandbox should back off and let the caller see 409.
		if !existing.IsReserved() {
			return reservationConflictPlaced(cmd.SandboxID)
		}
		if isReservationRetry(existing, cmd, now) {
			// A retry refreshes the TTL only, so it must be the same create:
			// same incarnation and, when it carries one, the same secret
			// handle. The name is not re-checked because a retry keeps the
			// row's spec.
			if strings.TrimSpace(existing.IncarnationID) != strings.TrimSpace(cmd.IncarnationID) {
				return fmt.Errorf("%w: reservation retry changed its incarnation", ErrIncarnationConflict)
			}
			if cmd.hasSecretUpdate() && (existing.SecretRef != cmd.SecretRef || existing.SecretVersion != cmd.SecretVersion ||
				existing.SecretSealGeneration != cmd.SecretSealGeneration) {
				return fmt.Errorf("%w: reservation retry changed its secret handle", ErrInvalidSecretHandle)
			}
			return nil
		}
		if now <= existing.ExpiresUnix {
			return fmt.Errorf("%w: %s is reserved by a create in flight", ErrReservationConflict, cmd.SandboxID)
		}
		// Expired: the write path releases the old row's indexes and
		// overwrites it. The old row's own name maps to this same sandbox
		// id, so it never blocks the check below.
	}
	// An admin's pause (fsm_create_control.go) refuses a new create here,
	// after the branches above: a keyed retry of a create that landed
	// still gets its conflict and replays the sandbox, and a retry of a
	// reservation made before the pause still refreshes its TTL, so a
	// create already on its way finishes. In this list, so a batch fails
	// before its first write.
	if err := f.checkCreatesPausedLocked(); err != nil {
		return err
	}
	return f.validateNameUniqueLocked(cmd.SandboxID, specName(cmd.Spec))
}

func (f *placementFSM) reservePlacementLocked(cmd command, now int64) error {
	existing, exists := f.fullPlacementLocked(cmd.SandboxID)
	if err := f.checkReservationLocked(cmd, existing, exists, now); err != nil {
		return err
	}
	if exists {
		// Re-reserve from the same owner before expiry is an idempotent retry —
		// refresh the TTL (and recipient set when supplied) and treat it as a
		// no-op otherwise.
		if isReservationRetry(existing, cmd, now) {
			existing.ExpiresUnix = cmd.ExpiresUnix
			existing.Version = f.version
			existing.UpdatedUnix = now
			if len(cmd.SecretRecipients) > 0 {
				existing.SecretRecipients = append([]string(nil), cmd.SecretRecipients...)
			}
			oldOwnerRef := existing.OwnerRef
			if ref := strings.TrimSpace(cmd.OwnerRef); ref != "" {
				existing.OwnerRef = ref
			}
			if err := f.storePlacementLocked(cmd.SandboxID, existing); err != nil {
				return err
			}
			if existing.OwnerRef != oldOwnerRef {
				f.releaseOwnerRefLocked(cmd.SandboxID, oldOwnerRef)
				f.claimOwnerRefLocked(cmd.SandboxID, existing.OwnerRef)
			}
			f.refreshPendingReservationExpiryLocked(cmd.SandboxID, cmd.ExpiresUnix)
			return nil
		}
		// checkReservationLocked refused a live reservation held by another
		// owner, so this row has expired and a fresh reservation overwrites it.
		f.releasePendingReservationLocked(cmd.SandboxID)
		f.releasePendingReservationOwnerLocked(cmd.SandboxID, existing.OwnerNodeID)
		f.releaseNameLocked(cmd.SandboxID, placementName(existing))
		f.releaseShardLocked(cmd.SandboxID)
		f.releaseOwnerRefLocked(cmd.SandboxID, existing.OwnerRef)
		f.releaseVolumeAttachmentsForIncarnationLocked(cmd.SandboxID, existing.IncarnationID)
	}
	name := specName(cmd.Spec)
	secrets := applyCommandSecretUpdate(Placement{}, false, cmd)
	p := Placement{
		SandboxID:            cmd.SandboxID,
		OwnerNodeID:          cmd.OwnerNodeID,
		OwnerAPIURL:          cmd.OwnerAPIURL,
		OwnerDataPlaneHost:   cmd.OwnerDataPlaneHost,
		OwnerEpoch:           f.version,
		Version:              f.version,
		CreatedUnix:          now,
		UpdatedUnix:          now,
		Name:                 name,
		Spec:                 cmd.Spec,
		SecretRef:            secrets.Ref,
		SecretVersion:        secrets.Version,
		SecretSealGeneration: secrets.SealGeneration,
		SecretRecipients:     append([]string(nil), cmd.SecretRecipients...),
		IncarnationID:        strings.TrimSpace(cmd.IncarnationID),
		OwnerRef:             strings.TrimSpace(cmd.OwnerRef),
		State:                PlacementStateReserved,
		ExpiresUnix:          cmd.ExpiresUnix,
		ReservedBy:           strings.TrimSpace(cmd.ReservedBy),
	}
	f.applyConfidentialRecordLocked(&p, cmd)
	if err := f.storePlacementLocked(cmd.SandboxID, p); err != nil {
		return err
	}
	f.claimNameLocked(cmd.SandboxID, name)
	f.claimShardLocked(cmd.SandboxID)
	f.claimOwnerRefLocked(cmd.SandboxID, p.OwnerRef)
	f.claimPendingReservationLocked(cmd.SandboxID, p)
	return nil
}

// validateNameUniqueLocked checks that no other placement currently claims
// name. Empty name is always allowed (anonymous sandboxes don't conflict);
// matches the local SQLite partial-unique-index behavior.
func (f *placementFSM) validateNameUniqueLocked(sandboxID, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	if owner, ok := f.nameIndex[name]; ok && owner != sandboxID {
		return fmt.Errorf("%w: %q is held by %s", ErrNameConflict, name, owner)
	}
	return nil
}

// claimNameLocked records sandboxID as the owner of name. Empty name is a
// no-op — anonymous sandboxes don't enter the index.
func (f *placementFSM) claimNameLocked(sandboxID, name string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	if f.nameIndex == nil {
		f.nameIndex = make(map[string]string)
	}
	f.nameIndex[name] = sandboxID
}

// releaseNameLocked drops name from the index when sandboxID is the recorded
// owner. The owner-check guards against a delete-then-place race in raft log
// order: if the rename's claim already wrote the new owner, a stale release
// for the old name could otherwise unmap the new placement.
func (f *placementFSM) releaseNameLocked(sandboxID, name string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	if owner, ok := f.nameIndex[name]; ok && owner == sandboxID {
		delete(f.nameIndex, name)
	}
}

func (f *placementFSM) claimOwnerLocked(sandboxID string, p Placement) {
	if sandboxID == "" || p.IsReserved() || p.IsOrphaned() || p.OwnerNodeID == "" {
		return
	}
	if f.ownerIndex == nil {
		f.ownerIndex = make(map[string]*btree.BTreeG[string])
	}
	ids := f.ownerIndex[p.OwnerNodeID]
	if ids == nil {
		ids = newPlacementIDIndex()
		f.ownerIndex[p.OwnerNodeID] = ids
	}
	ids.ReplaceOrInsert(sandboxID)
}

func (f *placementFSM) releaseOwnerLocked(sandboxID string, p Placement) {
	if sandboxID == "" || p.OwnerNodeID == "" || f.ownerIndex == nil {
		return
	}
	ids := f.ownerIndex[p.OwnerNodeID]
	if ids == nil {
		return
	}
	ids.Delete(sandboxID)
	if ids.Len() == 0 {
		delete(f.ownerIndex, p.OwnerNodeID)
	}
}

// ownedPlacementIDsLocked returns every sandbox ID owned by nodeID, sorted.
// The btree already holds them in order, so no sort is needed here.
func (f *placementFSM) ownedPlacementIDsLocked(nodeID string) []string {
	if nodeID == "" {
		return nil
	}
	ids := f.ownerIndex[nodeID]
	if ids == nil {
		return nil
	}
	out := make([]string, 0, ids.Len())
	ids.Ascend(func(id string) bool {
		out = append(out, id)
		return true
	})
	return out
}

func (f *placementFSM) claimShardLocked(sandboxID string) {
	if sandboxID == "" {
		return
	}
	if f.shardIndex == nil {
		f.shardIndex = make(map[int]map[string]struct{})
	}
	shard := PlacementShardForSandbox(sandboxID, DefaultPlacementShardCount)
	ids := f.shardIndex[shard]
	if ids == nil {
		ids = make(map[string]struct{})
		f.shardIndex[shard] = ids
	}
	ids[sandboxID] = struct{}{}
	if f.placementIDs == nil {
		f.placementIDs = newPlacementIDIndex()
	}
	f.placementIDs.ReplaceOrInsert(sandboxID)
}

func (f *placementFSM) releaseShardLocked(sandboxID string) {
	if sandboxID == "" {
		return
	}
	if f.shardIndex != nil {
		shard := PlacementShardForSandbox(sandboxID, DefaultPlacementShardCount)
		ids := f.shardIndex[shard]
		if ids != nil {
			delete(ids, sandboxID)
			if len(ids) == 0 {
				delete(f.shardIndex, shard)
			}
		}
	}
	if f.placementIDs != nil {
		f.placementIDs.Delete(sandboxID)
	}
}

func (f *placementFSM) claimOwnerRefLocked(sandboxID, ownerRef string) {
	sandboxID = strings.TrimSpace(sandboxID)
	ownerRef = strings.TrimSpace(ownerRef)
	if sandboxID == "" || ownerRef == "" {
		return
	}
	if f.ownerRefIndex == nil {
		f.ownerRefIndex = make(map[string]*btree.BTreeG[string])
	}
	tree := f.ownerRefIndex[ownerRef]
	if tree == nil {
		tree = newPlacementIDIndex()
		f.ownerRefIndex[ownerRef] = tree
	}
	tree.ReplaceOrInsert(sandboxID)
}

func (f *placementFSM) releaseOwnerRefLocked(sandboxID, ownerRef string) {
	sandboxID = strings.TrimSpace(sandboxID)
	ownerRef = strings.TrimSpace(ownerRef)
	if sandboxID == "" || ownerRef == "" || f.ownerRefIndex == nil {
		return
	}
	tree := f.ownerRefIndex[ownerRef]
	if tree == nil {
		return
	}
	tree.Delete(sandboxID)
	if tree.Len() == 0 {
		delete(f.ownerRefIndex, ownerRef)
	}
}

func (f *placementFSM) claimHostPortLocked(sandboxID string, port int, route ExposedPortRoute) {
	if route.Protocol != models.ExposedPortProtocolTCP || route.HostPort <= 0 {
		return
	}
	if f.hostPortIndex == nil {
		f.hostPortIndex = make(map[int]hostPortClaim)
	}
	f.hostPortIndex[route.HostPort] = hostPortClaim{SandboxID: sandboxID, Port: port}
}

func (f *placementFSM) releaseHostPortLocked(sandboxID string, port int, route ExposedPortRoute) {
	if route.Protocol != models.ExposedPortProtocolTCP || route.HostPort <= 0 || f.hostPortIndex == nil {
		return
	}
	claim, ok := f.hostPortIndex[route.HostPort]
	if ok && claim.SandboxID == sandboxID && claim.Port == port {
		delete(f.hostPortIndex, route.HostPort)
	}
}

func (f *placementFSM) releaseAllHostPortsLocked(sandboxID string, p Placement) {
	for port, route := range exposedPortRoutesForPlacement(p) {
		f.releaseHostPortLocked(sandboxID, port, route)
	}
}

func (f *placementFSM) claimCustomHostnameLocked(sandboxID, hostname string) {
	if sandboxID == "" || hostname == "" {
		return
	}
	if f.customHostnameIndex == nil {
		f.customHostnameIndex = make(map[string]string)
	}
	f.customHostnameIndex[hostname] = sandboxID
}

// releaseCustomHostnameLocked drops hostname from the secondary index when
// sandboxID is the recorded owner. The owner guard prevents a stale release
// from a since-orphaned-and-reclaimed sandbox from unmapping a new claim — the
// same delete-then-place race that releaseNameLocked guards against.
func (f *placementFSM) releaseCustomHostnameLocked(sandboxID, hostname string) {
	if hostname == "" || f.customHostnameIndex == nil {
		return
	}
	if owner, ok := f.customHostnameIndex[hostname]; ok && (sandboxID == "" || owner == sandboxID) {
		delete(f.customHostnameIndex, hostname)
	}
}

func (f *placementFSM) releaseAllCustomHostnamesLocked(sandboxID string, p Placement) {
	for _, h := range p.CustomHostnames {
		f.releaseCustomHostnameLocked(sandboxID, h)
	}
}

// existingHasHostname reports whether hostname is already present in the
// placement's hostname slice. Linear in the slice but the per-sandbox cap
// (models.MaxCustomDomainsPerSandbox) bounds it tightly.
func existingHasHostname(p Placement, hostname string) bool {
	for _, h := range p.CustomHostnames {
		if h == hostname {
			return true
		}
	}
	return false
}

// insertSortedHostname returns a new slice with hostname inserted in sorted
// order. Sorted slices keep snapshot bytes deterministic across rebuilds and
// give every node the same Caddy matcher order for free.
func insertSortedHostname(existing []string, hostname string) []string {
	if hostname == "" {
		return existing
	}
	out := make([]string, 0, len(existing)+1)
	inserted := false
	for _, h := range existing {
		if !inserted && hostname < h {
			out = append(out, hostname)
			inserted = true
		}
		if h == hostname {
			// Defensive: existingHasHostname guards the caller, but if a
			// stale path slipped through, return the unchanged sorted slice.
			return existing
		}
		out = append(out, h)
	}
	if !inserted {
		out = append(out, hostname)
	}
	return out
}

func removeHostname(existing []string, hostname string) []string {
	for i, h := range existing {
		if h != hostname {
			continue
		}
		// Keep the slice sorted by splicing rather than swap-remove.
		out := make([]string, 0, len(existing)-1)
		out = append(out, existing[:i]...)
		out = append(out, existing[i+1:]...)
		if len(out) == 0 {
			return nil
		}
		return out
	}
	return existing
}

func (f *placementFSM) validateHostPortAvailableLocked(sandboxID string, port int, route ExposedPortRoute) error {
	if route.Protocol != models.ExposedPortProtocolTCP || route.HostPort <= 0 {
		return nil
	}
	if f.hostPortIndex == nil {
		f.hostPortIndex = make(map[int]hostPortClaim)
		for id, placement := range f.placements {
			for placementPort, placementRoute := range exposedPortRoutesForPlacement(placement) {
				if placementRoute.Protocol == models.ExposedPortProtocolTCP && placementRoute.HostPort > 0 {
					f.hostPortIndex[placementRoute.HostPort] = hostPortClaim{SandboxID: id, Port: placementPort}
				}
			}
		}
	}
	if claim, ok := f.hostPortIndex[route.HostPort]; ok && (claim.SandboxID != sandboxID || claim.Port != port) {
		return fmt.Errorf("%w: %d reserved by %s:%d", ErrHostPortReserved, route.HostPort, claim.SandboxID, claim.Port)
	}
	return nil
}

// recordUnreportedLocked hands owner's new load to this server's unreported
// ledger. It runs on every server and on log replay; a replayed entry is
// counted until the owner's next heartbeat, which is over-counting, the safe
// direction.
func (f *placementFSM) recordUnreportedLocked(owner, sandboxID string, spec *models.CreateSandboxRequest) {
	u := f.unreported.Load()
	if u == nil || owner == "" {
		return
	}
	u.recordFor(owner, sandboxID, capacityRequestFromSpec(spec))
}

func (f *placementFSM) claimPendingReservationLocked(sandboxID string, p Placement) {
	if sandboxID == "" || !p.IsReserved() {
		return
	}
	if f.pendingReservationClaims == nil {
		f.pendingReservationClaims = make(map[string]pendingReservationClaim)
	}
	if f.pendingReservationCapacity == nil {
		f.pendingReservationCapacity = make(map[string]capacity.Request)
	}
	if f.pendingReservationIDsByOwner == nil {
		f.pendingReservationIDsByOwner = make(map[string]map[string]struct{})
	}
	if f.reservedIndex == nil {
		f.reservedIndex = make(map[string]struct{})
	}
	if old, ok := f.pendingReservationClaims[sandboxID]; ok {
		f.subtractPendingCapacityLocked(old.OwnerNodeID, old.Request)
		if old.OwnerNodeID != p.OwnerNodeID {
			f.releasePendingReservationOwnerLocked(sandboxID, old.OwnerNodeID)
		}
	}
	req := capacityRequestFromSpec(p.Spec)
	claim := pendingReservationClaim{
		OwnerNodeID: p.OwnerNodeID,
		Request:     req,
		ExpiresUnix: p.ExpiresUnix,
	}
	f.pendingReservationClaims[sandboxID] = claim
	f.addPendingCapacityLocked(claim.OwnerNodeID, claim.Request)
	f.claimPendingReservationOwnerLocked(sandboxID, claim.OwnerNodeID)
	f.reservedIndex[sandboxID] = struct{}{}
	if claim.ExpiresUnix > 0 {
		heap.Push(&f.pendingReservationExpiries, pendingReservationExpiry{SandboxID: sandboxID, ExpiresUnix: claim.ExpiresUnix})
	}
}

func (f *placementFSM) releasePendingReservationLocked(sandboxID string) {
	f.releasePendingReservationClaimLocked(sandboxID)
	delete(f.reservedIndex, sandboxID)
}

func (f *placementFSM) releasePendingReservationClaimLocked(sandboxID string) {
	if f.pendingReservationClaims == nil {
		return
	}
	claim, ok := f.pendingReservationClaims[sandboxID]
	if !ok {
		return
	}
	f.subtractPendingCapacityLocked(claim.OwnerNodeID, claim.Request)
	delete(f.pendingReservationClaims, sandboxID)
}

func (f *placementFSM) claimPendingReservationOwnerLocked(sandboxID, owner string) {
	if sandboxID == "" || owner == "" {
		return
	}
	if f.pendingReservationIDsByOwner == nil {
		f.pendingReservationIDsByOwner = make(map[string]map[string]struct{})
	}
	ids := f.pendingReservationIDsByOwner[owner]
	if ids == nil {
		ids = make(map[string]struct{})
		f.pendingReservationIDsByOwner[owner] = ids
	}
	ids[sandboxID] = struct{}{}
}

func (f *placementFSM) releasePendingReservationOwnerLocked(sandboxID, owner string) {
	if sandboxID == "" || owner == "" || f.pendingReservationIDsByOwner == nil {
		return
	}
	ids := f.pendingReservationIDsByOwner[owner]
	if ids == nil {
		return
	}
	delete(ids, sandboxID)
	if len(ids) == 0 {
		delete(f.pendingReservationIDsByOwner, owner)
	}
}

func (f *placementFSM) pendingReservationIDsLocked(owner string) []string {
	if owner == "" || f.pendingReservationIDsByOwner == nil {
		return nil
	}
	ids := f.pendingReservationIDsByOwner[owner]
	if ids == nil {
		return nil
	}
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func (f *placementFSM) livePendingReservationCount(owner string, now int64) int {
	if owner == "" {
		return 0
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.livePendingReservationCountLocked(owner, now)
}

// livePendingReservationCountLocked is livePendingReservationCount for a
// caller that holds f.mu.
func (f *placementFSM) livePendingReservationCountLocked(owner string, now int64) int {
	if owner == "" || f.pendingReservationIDsByOwner == nil {
		return 0
	}
	// No prune here: see pendingReservationLoadByNode. Expired claims are
	// skipped below instead.
	ids := f.pendingReservationIDsByOwner[owner]
	if len(ids) == 0 {
		return 0
	}
	count := 0
	for id := range ids {
		claim, ok := f.pendingReservationClaims[id]
		if !ok {
			continue
		}
		if claim.ExpiresUnix <= 0 || now <= claim.ExpiresUnix {
			count++
		}
	}
	return count
}

func (f *placementFSM) refreshPendingReservationExpiryLocked(sandboxID string, expiresUnix int64) {
	claim, ok := f.pendingReservationClaims[sandboxID]
	if !ok {
		// Apply prunes claims by entry time. Entry times normally rise, but a
		// new leader's clock can run behind the old one's, so a retry stamped
		// before the old expiry can follow an entry that already pruned this
		// claim. The caller has just stored the row, still reserved, with its
		// new expiry: count its load again rather than lose it (I4).
		if p, exists := f.fullPlacementLocked(sandboxID); exists && p.IsReserved() {
			f.claimPendingReservationLocked(sandboxID, p)
		}
		return
	}
	claim.ExpiresUnix = expiresUnix
	f.pendingReservationClaims[sandboxID] = claim
	if expiresUnix > 0 {
		heap.Push(&f.pendingReservationExpiries, pendingReservationExpiry{SandboxID: sandboxID, ExpiresUnix: expiresUnix})
	}
}

func (f *placementFSM) pruneExpiredPendingReservationsLocked(now int64) {
	if now <= 0 {
		return
	}
	for len(f.pendingReservationExpiries) > 0 {
		next := f.pendingReservationExpiries[0]
		if next.ExpiresUnix <= 0 || now <= next.ExpiresUnix {
			return
		}
		heap.Pop(&f.pendingReservationExpiries)
		claim, ok := f.pendingReservationClaims[next.SandboxID]
		if !ok || claim.ExpiresUnix != next.ExpiresUnix {
			continue
		}
		f.releasePendingReservationClaimLocked(next.SandboxID)
	}
}

func (f *placementFSM) addPendingCapacityLocked(owner string, req capacity.Request) {
	if owner == "" {
		return
	}
	cur := f.pendingReservationCapacity[owner]
	cur.CPU += req.CPU
	cur.MemoryMB += req.MemoryMB
	cur.DiskGB += req.DiskGB
	cur.GPUs += req.GPUs
	f.pendingReservationCapacity[owner] = cur
	if f.pendingReservationRuntimes == nil {
		f.pendingReservationRuntimes = make(map[string]map[string]int)
	}
	byRuntime := f.pendingReservationRuntimes[owner]
	if byRuntime == nil {
		byRuntime = make(map[string]int)
		f.pendingReservationRuntimes[owner] = byRuntime
	}
	byRuntime[req.Runtime]++
}

func (f *placementFSM) subtractPendingCapacityLocked(owner string, req capacity.Request) {
	if owner == "" {
		return
	}
	if byRuntime := f.pendingReservationRuntimes[owner]; byRuntime != nil {
		if byRuntime[req.Runtime] <= 1 {
			delete(byRuntime, req.Runtime)
		} else {
			byRuntime[req.Runtime]--
		}
		if len(byRuntime) == 0 {
			delete(f.pendingReservationRuntimes, owner)
		}
	}
	if f.pendingReservationCapacity == nil {
		return
	}
	cur := f.pendingReservationCapacity[owner]
	cur.CPU -= req.CPU
	cur.MemoryMB -= req.MemoryMB
	cur.DiskGB -= req.DiskGB
	cur.GPUs -= req.GPUs
	if cur.CPU == 0 && cur.MemoryMB == 0 && cur.DiskGB == 0 && cur.GPUs == 0 {
		delete(f.pendingReservationCapacity, owner)
		return
	}
	f.pendingReservationCapacity[owner] = cur
}

func (f *placementFSM) fullPlacementLocked(id string) (Placement, bool) {
	p, ok := f.placements[id]
	if !ok {
		return Placement{}, false
	}
	if p.RecoveryRef != "" {
		if rec, ok, err := f.resolveRecoveryRef(p.RecoveryRef); err == nil && ok {
			return attachPlacementRecovery(p, rec), true
		}
	}
	if rec, ok := f.recovery[id]; ok {
		p = attachPlacementRecovery(p, rec)
	}
	return p, true
}

func attachPlacementRecovery(p Placement, rec placementRecovery) Placement {
	p.Spec = rec.Spec
	p.SecretRef = rec.SecretRef
	p.SecretVersion = rec.SecretVersion
	return p
}

// resolveRecoveryRef serves ROW-level recovery hydration: FSM snapshots carry
// hot rows with a RecoveryRef but not the payload, so a voter that joins from
// a snapshot must fetch each payload from a peer exactly once (fetch-on-miss,
// cached into the local store). Commands never carry refs — payloads ride
// inline in the raft entry — so this is the only remote-recovery path left.
// Pinned by TestFSMSnapshotJoinFetchOnMiss.
func (f *placementFSM) resolveRecoveryRef(ref string) (placementRecovery, bool, error) {
	if f.recoveryStore != nil {
		rec, ok, err := f.recoveryStore.Get(ref)
		if err != nil {
			return placementRecovery{}, false, err
		}
		if ok {
			return rec, true, nil
		}
	}
	if f.recoveryResolver == nil {
		return placementRecovery{}, false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), controlPlanePlacementRequestTimeout)
	defer cancel()
	blob, ok, err := f.recoveryResolver(ctx, ref)
	if err != nil || !ok {
		return placementRecovery{}, ok, err
	}
	if err := f.storeRecoveryBlob(blob); err != nil {
		return placementRecovery{}, false, err
	}
	return blob.recovery(), true, nil
}

func (f *placementFSM) storeRecoveryBlob(blob RecoveryBlob) error {
	if f.recoveryStore == nil {
		return nil
	}
	ref, err := f.recoveryStore.Put(blob.SandboxID, blob.recovery())
	if err != nil {
		return err
	}
	if ref != blob.Ref {
		return fmt.Errorf("placement recovery blob ref mismatch: got %s want %s", ref, blob.Ref)
	}
	// A fetched blob belongs to a snapshot row: no log entry here would
	// write it again after a crash, so it is made durable now.
	if syncer, ok := f.recoveryStore.(recoveryStoreSyncer); ok {
		return syncer.SyncRef(ref)
	}
	return nil
}

func (f *placementFSM) storePlacementLocked(id string, p Placement) error {
	// Recorded up front: a change that then fails to store is harmless,
	// because readers take the value from f.placements at serve time.
	f.recordPlacementChangeLocked(id, false)
	hot, rec := splitPlacement(p)
	if old, ok := f.placements[id]; ok {
		f.reindexEgressProfilesLocked(id, &old, &hot)
	} else {
		f.reindexEgressProfilesLocked(id, nil, &hot)
	}
	f.reindexTeamUsageLocked(id, &hot)
	if rec.empty() {
		if hot.RecoveryRef == "" {
			delete(f.recovery, id)
		}
		f.placements[id] = hot
		f.indexDeletingStateLocked(id, hot)
		return nil
	}
	if f.recoveryStore != nil {
		ref, err := f.recoveryStore.Put(id, rec)
		if err != nil {
			return err
		}
		hot.RecoveryRef = ref
		delete(f.recovery, id)
	} else {
		if f.recovery == nil {
			f.recovery = make(map[string]placementRecovery)
		}
		f.recovery[id] = clonePlacementRecovery(rec)
	}
	f.placements[id] = hot
	f.indexDeletingStateLocked(id, hot)
	return nil
}

func (f *placementFSM) indexDeletingStateLocked(id string, p Placement) {
	f.indexOrphanedRecoveryLocked(id, p)
	if f.deletingIndex == nil {
		f.deletingIndex = make(map[string]struct{})
	}
	if p.IsDeleting() {
		f.deletingIndex[id] = struct{}{}
		return
	}
	delete(f.deletingIndex, id)
}

// indexOrphanedRecoveryLocked keeps id in orphanedRecoveryIndex exactly
// while its hot row p is orphaned and still wants a failover recreate,
// under the time it was orphaned.
func (f *placementFSM) indexOrphanedRecoveryLocked(id string, p Placement) {
	if f.orphanedRecoveryIndex == nil {
		f.orphanedRecoveryIndex, f.orphanedRecoveryKeys = newOrphanKeyIndex(), make(map[string]int64)
	}
	old, had := f.orphanedRecoveryKeys[id]
	if p.IsOrphaned() && placementMovableOnFailover(p) {
		if had && old == p.OrphanedUnix {
			return
		}
		if had {
			f.orphanedRecoveryIndex.Delete(orphanKey{old, id})
		}
		f.orphanedRecoveryIndex.ReplaceOrInsert(orphanKey{p.OrphanedUnix, id})
		f.orphanedRecoveryKeys[id] = p.OrphanedUnix
		return
	}
	f.dropOrphanedRecoveryLocked(id)
}

func (f *placementFSM) dropOrphanedRecoveryLocked(id string) {
	if f.orphanedRecoveryIndex == nil {
		return
	}
	if old, had := f.orphanedRecoveryKeys[id]; had {
		f.orphanedRecoveryIndex.Delete(orphanKey{old, id})
		delete(f.orphanedRecoveryKeys, id)
	}
}

// unindexDeletedPlacementLocked drops a deleted row from the indexes kept
// by state.
func (f *placementFSM) unindexDeletedPlacementLocked(id string) {
	delete(f.moveHandoffs, id)
	delete(f.deletingIndex, id)
	f.dropOrphanedRecoveryLocked(id)
}

// orphanedRecoveryLen is the size of orphanedRecoveryIndex.
func (f *placementFSM) orphanedRecoveryLen() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.orphanedRecoveryIndex == nil {
		return 0
	}
	return f.orphanedRecoveryIndex.Len()
}

// orphanedRecoveryPage returns up to limit keys from orphanedRecoveryIndex
// after the cursor (the zero key: from the oldest), oldest first, and
// whether the walk reached the end.
func (f *placementFSM) orphanedRecoveryPage(after orphanKey, limit int) ([]orphanKey, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.orphanedRecoveryIndex == nil || limit <= 0 {
		return nil, true
	}
	keys := make([]orphanKey, 0, limit)
	end := true
	f.orphanedRecoveryIndex.AscendGreaterOrEqual(after, func(k orphanKey) bool {
		if after.id != "" && k == after {
			return true
		}
		if len(keys) == limit {
			end = false
			return false
		}
		keys = append(keys, k)
		return true
	})
	return keys, end
}

// orphanedRecoveryOldest is when the oldest row of the backlog was
// orphaned; ok is false for an empty backlog.
func (f *placementFSM) orphanedRecoveryOldest() (unix int64, ok bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.orphanedRecoveryIndex == nil {
		return 0, false
	}
	k, ok := f.orphanedRecoveryIndex.Min()
	return k.unix, ok
}

func (f *placementFSM) deletePlacementRecoveryLocked(id string) {
	delete(f.recovery, id)
}

func splitPlacement(p Placement) (Placement, placementRecovery) {
	rec := placementRecovery{
		Spec:          p.Spec,
		SecretRef:     p.SecretRef,
		SecretVersion: p.SecretVersion,
	}
	if p.Name == "" {
		p.Name = specName(p.Spec)
	}
	// Recompute from the spec whenever one is present, so a later write that
	// flips AllowPublicTraffic is reflected; with no spec in hand, keep what
	// the hot row already carries rather than clearing it.
	if p.Spec != nil {
		p.PublicTraffic = p.Spec.AllowPublicTraffic != nil && *p.Spec.AllowPublicTraffic
		// The failover policy rides the hot row for the same readers: an
		// ingress's age limit reads it to put only movable sandboxes in flux.
		p.FailoverRecreate = specWantsFailoverRecreate(p.Spec)
		// Egress profile references ride the hot row too: the FSM's
		// reference index and apply-time cap check read them without
		// hydrating the spec.
		p.EgressProfiles = append([]string(nil), p.Spec.EgressProfiles...)
		p.EgressInlineHostnames = egressInlineHostnames(p.Spec)
		p.KubeClaim = kubeClaimMarkOf(p.Spec)
		// A team's sandbox carries its size on the hot row, so the quota
		// index is rebuilt on Restore without hydrating every spec. Other
		// owners pay nothing for it.
		if models.TeamOfOwnerRef(p.OwnerRef) != "" {
			p.QuotaCPU, p.QuotaMemoryMB = models.QuotaSize(p.Spec.CPU, p.Spec.MemoryMB)
		}
	}
	p.Spec = nil
	p.SecretRef = ""
	p.SecretVersion = 0
	return p, rec
}

func (r placementRecovery) empty() bool {
	return r.Spec == nil && r.SecretRef == "" && r.SecretVersion == 0
}

// get returns the placement for id, or zero-value + false if absent.
func (f *placementFSM) get(id string) (Placement, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	p, ok := f.fullPlacementLocked(id)
	if !ok {
		return Placement{}, false
	}
	return clonePlacement(p), true
}

// getHot is get without the recovery payload (spec and secrets): the hot
// row every replica holds in memory. A reader that needs only the owner, its
// epoch, the incarnation or the state uses it, so it never reads the
// recovery store from disk (F30: at 1,174 creates a second, owner lookups
// that missed the cache spent 8% of the leader's CPU there).
func (f *placementFSM) getHot(id string) (Placement, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	p, ok := f.placements[id]
	if !ok {
		return Placement{}, false
	}
	return cloneHotPlacement(p), true
}

// placementsByIDs returns hot clones for the requested IDs. Missing IDs are
// omitted. Holds the FSM read lock once for the whole batch.
func (f *placementFSM) placementsByIDs(ids []string) map[string]Placement {
	out := make(map[string]Placement, len(ids))
	if len(ids) == 0 {
		return out
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if p, ok := f.placements[id]; ok {
			out[id] = cloneHotPlacement(p)
		}
	}
	return out
}

// sandboxIDByCustomHostname returns the sandbox ID currently claiming
// hostname in the replicated custom-domain index. hostname is matched
// verbatim — callers are expected to canonicalize (lower-case, trim) before
// looking up, matching how opAddCustomDomain stores it.
func (f *placementFSM) sandboxIDByCustomHostname(hostname string) (string, bool) {
	hostname = strings.ToLower(strings.TrimSpace(hostname))
	if hostname == "" {
		return "", false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	id, ok := f.customHostnameIndex[hostname]
	return id, ok
}

// customHostnamesForSandbox returns a sorted copy of the hostname set for
// sandboxID, or nil when none. Callers must not mutate the returned slice;
// it is cloned so a follow-up Apply doesn't perturb the snapshot a reader is
// using.
func (f *placementFSM) customHostnamesForSandbox(sandboxID string) []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	p, ok := f.placements[sandboxID]
	if !ok || len(p.CustomHostnames) == 0 {
		return nil
	}
	out := make([]string, len(p.CustomHostnames))
	copy(out, p.CustomHostnames)
	return out
}

// sandboxIDByName returns the sandbox ID currently claiming name in the
// replicated name index.
func (f *placementFSM) sandboxIDByName(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	id, ok := f.nameIndex[name]
	return id, ok
}

// sandboxIDByOwnerName resolves name within ownerRef's namespace (see
// name_key.go): the owner-qualified key first, then a legacy plain key whose
// placement belongs to the same owner. One read lock covers both probes.
func (f *placementFSM) sandboxIDByOwnerName(ownerRef, name string) (string, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return resolveOwnerName(ownerRef, name, func(key string) (string, string, bool) {
		id, ok := f.nameIndex[key]
		if !ok {
			return "", "", false
		}
		p, ok := f.placements[id]
		if !ok {
			return "", "", false
		}
		return id, p.OwnerRef, true
	})
}

// ownerRefOf returns the replicated OwnerRef for sandboxID from the hot
// placement row, without loading the recovery spec the way get does.
// Proposers use it to qualify a spec name when the caller didn't pass one.
func (f *placementFSM) ownerRefOf(sandboxID string) (string, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	p, ok := f.placements[sandboxID]
	if !ok {
		return "", false
	}
	return p.OwnerRef, true
}

// idsOwnedBy returns the sandbox IDs whose current owner is nodeID. Used by
// the dead-owner reconciler to enumerate orphan candidates.
func (f *placementFSM) idsOwnedBy(nodeID string) []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.ownedPlacementIDsLocked(nodeID)
}

// currentVersion returns the FSM's monotonic apply counter. The cluster
// ingress reconciler reads it from a fast-poll loop to detect placement
// changes within a fraction of the slow reconcile interval — without this,
// the worst-case wait between an FSM apply and an ingress route update is
// the full reconcile period.
func (f *placementFSM) currentVersion() uint64 {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.version
}

// pendingReservationsByNode returns the indexed capacity demand of every live
// (not yet expired) reservation, keyed by the owner node ID. SelectPlacement
// uses this to subtract still-in-flight reservations from a peer's gossiped
// headroom so two creates routed to the same node back-to-back can't both pass
// scoring before the first reservation reaches the gossip ledger.
//
// The FSM is the source of truth here: it serializes every opReserve through
// raft, so two routers racing the same target see the second reservation land
// strictly after the first in the log — and the second create's
// SelectPlacement will read the updated aggregate. Expired claims are pruned
// lazily from the expiry heap, so this path does not scan the full placement
// table at 100k-sandbox scale.
func (f *placementFSM) pendingReservationsByNode(now int64) map[string]capacity.Request {
	out, _ := f.pendingReservationLoadByNode(now)
	return out
}

// pendingReservationLoadByNode is pendingReservationsByNode plus the same
// reservations counted by owner and runtime, read under one lock so the two
// agree. Placement needs both: the aggregate for CPU, memory and disk, the
// counts for network slots (a pool serves some runtimes, not others).
//
// It never prunes: the index is replicated state that only apply may change
// (see apply). Claims that expired after the last applied entry are left out
// of the answer instead, so a read at a later time still sees the right load.
func (f *placementFSM) pendingReservationLoadByNode(now int64) (map[string]capacity.Request, map[string]map[string]int) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.pendingReservationLoadByNodeLocked(now)
}

// pendingReservationLoadByNodeLocked is pendingReservationLoadByNode for a
// caller that holds f.mu. The maps it returns are copies.
func (f *placementFSM) pendingReservationLoadByNodeLocked(now int64) (map[string]capacity.Request, map[string]map[string]int) {
	out := make(map[string]capacity.Request, len(f.pendingReservationCapacity))
	for owner, req := range f.pendingReservationCapacity {
		out[owner] = req
	}
	runtimes := make(map[string]map[string]int, len(f.pendingReservationRuntimes))
	for owner, byRuntime := range f.pendingReservationRuntimes {
		cp := make(map[string]int, len(byRuntime))
		for rt, n := range byRuntime {
			cp[rt] = n
		}
		runtimes[owner] = cp
	}
	f.forEachExpiredClaimLocked(now, func(claim pendingReservationClaim) {
		subtractPendingLoad(out, runtimes, claim.OwnerNodeID, claim.Request)
	})
	return out, runtimes
}

// heldReservation is a reservation the leader has admitted and proposed but
// has not yet seen applied: one item of an admission hold
// (admission_ledger.go).
type heldReservation struct {
	SandboxID     string
	OwnerNodeID   string
	IncarnationID string
	Request       capacity.Request
}

// admissionPendingLoad is the pending load the leader admits a reservation
// against: live claims in the index (pendingReservationLoadByNode), the live
// pending count of each of owners (livePendingReservationCount), and every
// held reservation the index does not count yet.
//
// All of it is read under one lock. A hold is released only after apply has
// added its claim to the index, and the caller holds the admission lock, so
// no hold leaves while this runs; the claims may still change. Deciding "is
// this hold in the index already?" from the same read as the index totals is
// what counts every reservation exactly once: as a claim or as a hold. From
// two reads, an apply in between could hide one from both (I4), or show it
// in both and refuse a create that fits.
//
// A hold counts unless the index has a live claim for the same sandbox on
// the same owner with the same load: that claim is the hold's own entry,
// already applied, or the reservation it retries. Anything else (no claim,
// an expired one, another owner or size) is counted again, which can only
// over-count. Holds for the same sandbox, owner and incarnation are one
// create sent twice and count once.
//
// Less the claims each owner's heartbeat lists as admitting
// (capacity_admitting.go), whose IDs it returns for the unreported ledger
// to skip. Holds are added in full: a hold is a reservation not applied
// yet, so no worker has admitted it.
func (f *placementFSM) admissionPendingLoad(now int64, owners []string, held []heldReservation, admitting map[string][]capacity.AdmittingReservation) (map[string]capacity.Request, map[string]map[string]int, map[string]int, map[string][]string) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	load, runtimes := f.pendingReservationLoadByNodeLocked(now)
	claimed := f.subtractAdmittedClaimsLocked(load, admitting, now)
	counts := make(map[string]int, len(owners))
	for _, owner := range owners {
		if _, ok := counts[owner]; !ok {
			counts[owner] = f.livePendingReservationCountLocked(owner, now)
		}
	}
	f.forEachUncountedHoldLocked(now, held, func(h heldReservation) {
		addPendingLoad(load, runtimes, h.OwnerNodeID, h.Request)
		if _, ok := counts[h.OwnerNodeID]; ok {
			counts[h.OwnerNodeID]++
		}
	})
	return load, runtimes, counts, claimed
}

// forEachUncountedHoldLocked calls fn once per create in held that the
// index does not count yet, by admissionPendingLoad's rule: a hold whose
// own claim (same sandbox, owner and load, live) is in the index is
// skipped, and holds of one create sent twice count once. Caller holds
// f.mu for reading and the admission lock.
func (f *placementFSM) forEachUncountedHoldLocked(now int64, held []heldReservation, fn func(heldReservation)) {
	type heldKey struct{ sandbox, owner, incarnation string }
	seen := make(map[heldKey]struct{}, len(held))
	for _, h := range held {
		if h.SandboxID == "" || h.OwnerNodeID == "" {
			continue
		}
		key := heldKey{h.SandboxID, h.OwnerNodeID, h.IncarnationID}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		if claim, ok := f.pendingReservationClaims[h.SandboxID]; ok && claim.OwnerNodeID == h.OwnerNodeID &&
			(claim.ExpiresUnix <= 0 || now <= claim.ExpiresUnix) && samePendingLoad(claim.Request, h.Request) {
			continue
		}
		fn(h)
	}
}

// pendingCreatesOn is admissionPendingLoad's count for one node alone: its
// live claims plus the holds for it the index does not count yet, each
// create once. It builds none of the per-node load maps, which a read for
// one node under the admission lock does not need. Only nodeID's holds
// are worth passing.
func (f *placementFSM) pendingCreatesOn(now int64, nodeID string, held []heldReservation) int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	n := f.livePendingReservationCountLocked(nodeID, now)
	f.forEachUncountedHoldLocked(now, held, func(h heldReservation) {
		if h.OwnerNodeID == nodeID {
			n++
		}
	})
	return n
}

// samePendingLoad compares the fields the pending index sums.
func samePendingLoad(a, b capacity.Request) bool {
	return a.CPU == b.CPU && a.MemoryMB == b.MemoryMB && a.DiskGB == b.DiskGB && a.GPUs == b.GPUs && a.Runtime == b.Runtime
}

// addPendingLoad adds one reservation to a copy of the pending aggregates,
// the same way addPendingCapacityLocked does on the index.
func addPendingLoad(load map[string]capacity.Request, runtimes map[string]map[string]int, owner string, req capacity.Request) {
	cur := load[owner]
	cur.CPU += req.CPU
	cur.MemoryMB += req.MemoryMB
	cur.DiskGB += req.DiskGB
	cur.GPUs += req.GPUs
	load[owner] = cur
	byRuntime := runtimes[owner]
	if byRuntime == nil {
		byRuntime = make(map[string]int)
		runtimes[owner] = byRuntime
	}
	byRuntime[req.Runtime]++
}

// forEachExpiredClaimLocked calls fn once for every claim that has expired
// by now but is still in the index (apply has not yet reached an entry past
// its expiry). It walks only the expired part of the expiry min-heap: a node
// that has not expired has no expired descendants, so the cost is the number
// of expired entries, not the number of reservations. Heap entries left by a
// refresh (an older expiry for the same claim) are skipped. Caller holds f.mu
// for reading.
func (f *placementFSM) forEachExpiredClaimLocked(now int64, fn func(pendingReservationClaim)) {
	h := f.pendingReservationExpiries
	if now <= 0 || len(h) == 0 {
		return
	}
	var seen map[string]struct{}
	stack := []int{0}
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if i >= len(h) {
			continue
		}
		e := h[i]
		if e.ExpiresUnix <= 0 || now <= e.ExpiresUnix {
			continue
		}
		stack = append(stack, 2*i+1, 2*i+2)
		claim, ok := f.pendingReservationClaims[e.SandboxID]
		if !ok || claim.ExpiresUnix != e.ExpiresUnix {
			continue
		}
		if _, dup := seen[e.SandboxID]; dup {
			continue
		}
		if seen == nil {
			seen = make(map[string]struct{})
		}
		seen[e.SandboxID] = struct{}{}
		fn(claim)
	}
}

// subtractPendingLoad removes one claim from a copy of the pending
// aggregates, the same way subtractPendingCapacityLocked does on the index.
func subtractPendingLoad(load map[string]capacity.Request, runtimes map[string]map[string]int, owner string, req capacity.Request) {
	if owner == "" {
		return
	}
	if byRuntime := runtimes[owner]; byRuntime != nil {
		if byRuntime[req.Runtime] <= 1 {
			delete(byRuntime, req.Runtime)
		} else {
			byRuntime[req.Runtime]--
		}
		if len(byRuntime) == 0 {
			delete(runtimes, owner)
		}
	}
	cur, ok := load[owner]
	if !ok {
		return
	}
	cur.CPU -= req.CPU
	cur.MemoryMB -= req.MemoryMB
	cur.DiskGB -= req.DiskGB
	cur.GPUs -= req.GPUs
	if cur.CPU == 0 && cur.MemoryMB == 0 && cur.DiskGB == 0 && cur.GPUs == 0 {
		delete(load, owner)
		return
	}
	load[owner] = cur
}

func (f *placementFSM) expiredReservationIDs(now int64) []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if now <= 0 || len(f.reservedIndex) == 0 {
		return nil
	}
	out := make([]string, 0)
	for id := range f.reservedIndex {
		p, ok := f.placements[id]
		if !reservationExpiredAt(p, ok, now) {
			continue
		}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// reservationExpiredAt reports whether p (ok: the row exists) is a
// reservation whose expiry has passed at now. A row expires the second
// after ExpiresUnix, not at it. The leader's sweep lists rows by this rule
// (expiredReservationIDs) and checks each again by it at its read
// (reconcileReservations), so the two can never disagree on a row. A row
// with ExpiresUnix 0 never expires here; no proposal can write one
// (requireReservationExpiry).
func reservationExpiredAt(p Placement, ok bool, now int64) bool {
	return ok && p.IsReserved() && p.ExpiresUnix != 0 && now > p.ExpiresUnix
}

func (f *placementFSM) expiredDeletingPlacements(now int64) []Placement {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if now <= 0 || len(f.deletingIndex) == 0 {
		return nil
	}
	out := make([]Placement, 0, len(f.deletingIndex))
	for id := range f.deletingIndex {
		p, ok := f.placements[id]
		if !ok || !p.IsDeleting() || p.ExpiresUnix == 0 || now <= p.ExpiresUnix {
			continue
		}
		out = append(out, cloneHotPlacement(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SandboxID < out[j].SandboxID })
	return out
}

func (f *placementFSM) fullPlacementsForOwner(nodeID string) map[string]Placement {
	f.mu.RLock()
	defer f.mu.RUnlock()
	ids := f.ownedPlacementIDsLocked(nodeID)
	out := make(map[string]Placement, len(ids))
	for _, id := range ids {
		if p, ok := f.fullPlacementLocked(id); ok {
			out[id] = clonePlacement(p)
		}
	}
	return out
}

// snapshot copies the full placement map for correctness-sensitive tests and
// recovery paths. Ingress/list reads use placementsForShards and placementPage,
// which intentionally return hot rows without recovery payloads.
func (f *placementFSM) snapshot() map[string]Placement {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make(map[string]Placement, len(f.placements))
	for k := range f.placements {
		p, _ := f.fullPlacementLocked(k)
		out[k] = clonePlacement(p)
	}
	return out
}

func (f *placementFSM) placementsForShards(filter PlacementShardFilter) []Placement {
	filter = filter.Normalize()
	if filter.noShards() {
		return nil
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	if filter.allShards() {
		out := make([]Placement, 0, len(f.placements))
		for _, p := range f.placements {
			out = append(out, cloneHotPlacement(p))
		}
		return out
	}

	// The in-memory shard index is built for the default shard space. If an
	// operator ever asks for a different count, fall back to a scan rather
	// than returning a subtly wrong slice.
	if filter.ShardCount != DefaultPlacementShardCount {
		want := make(map[int]struct{}, len(filter.Shards))
		for _, shard := range filter.Shards {
			want[shard] = struct{}{}
		}
		out := make([]Placement, 0)
		for id, p := range f.placements {
			if _, ok := want[PlacementShardForSandbox(id, filter.ShardCount)]; ok {
				out = append(out, cloneHotPlacement(p))
			}
		}
		return out
	}

	out := make([]Placement, 0)
	for _, shard := range filter.Shards {
		for id := range f.shardIndex[shard] {
			if p, ok := f.placements[id]; ok {
				out = append(out, cloneHotPlacement(p))
			}
		}
	}
	return out
}

func (f *placementFSM) placementPage(req PlacementPageRequest) PlacementPageResponse {
	req = req.Normalize()
	shardFilter := req.ShardFilter.Normalize()
	if shardFilter.noShards() {
		return PlacementPageResponse{Placements: []Placement{}, Authoritative: true}
	}
	allShards := shardFilter.allShards()
	wantShards := make(map[int]struct{}, len(shardFilter.Shards))
	for _, shard := range shardFilter.Shards {
		wantShards[shard] = struct{}{}
	}

	ids, rows, hasMore := f.copyPageRows(req, shardFilter, allShards, wantShards)

	// Measure the rows for the byte budget only now, with the read lock
	// released: the copies cannot change, and the JSON marshal behind each
	// measure is most of a page's cost, which Raft applies would otherwise
	// wait out (#1987). The handler already encodes these same copies with
	// no lock held, so measuring them here adds no new kind of unlocked read.
	//
	// out keeps the kept rows in rows' own array: it is written at an index
	// no greater than the one being read, so no row is overwritten unread.
	out := rows[:0]
	var skipped []string
	budget := placementPageByteBudget
	trimmed := false
	for i, row := range rows {
		id := ids[i]
		size := f.measurePageRow(row)
		if size > budget && len(out) == 0 {
			// One row alone does not fit. Skipping it is the only way the
			// walk can progress; naming it is what keeps the caller from
			// reading the hole as "this placement is gone".
			skipped = append(skipped, id)
			continue
		}
		if size > budget {
			// Stop here and let the cursor carry the rest. The row count is
			// a poor proxy for the response size: route metadata, including
			// up to models.MaxCustomDomainsPerSandbox custom hostnames, lives
			// in these hot rows, so a full page of valid wide rows encodes
			// past the 16 MiB ceiling and the whole read fails.
			ids = ids[:i]
			hasMore = true
			trimmed = true
			break
		}
		budget -= size
		out = append(out, row)
	}
	next := ""
	// Only emit a cursor when a later ID exists — exact limit boundaries
	// (e.g. 100000 rows @ page size 100) must end with an empty token.
	if hasMore && len(ids) > 0 {
		next = ids[len(ids)-1]
	}
	if trimmed && next == "" && len(out) > 0 {
		// Defensive: a trim must always leave a cursor, or the rows behind it
		// are unreachable.
		next = out[len(out)-1].SandboxID
	}
	return PlacementPageResponse{Placements: out, NextPageToken: next, Authoritative: true, SkippedSandboxIDs: skipped}
}

// copyPageRows picks a placement page's ids and copies their hot rows under
// one hold of the read lock, so every row of the page comes from the same
// FSM state. hasMore says a row exists past the last id.
func (f *placementFSM) copyPageRows(req PlacementPageRequest, shardFilter PlacementShardFilter, allShards bool, wantShards map[int]struct{}) (ids []string, rows []Placement, hasMore bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	// Fetch Limit+1 so we can tell an exact-full page from a true last page.
	peekReq := req
	peekReq.Limit = req.Limit + 1
	ids = f.pagePlacementIDsLocked(peekReq, shardFilter, allShards, wantShards)
	hasMore = len(ids) > req.Limit
	if hasMore {
		ids = ids[:req.Limit]
	}
	rows = make([]Placement, len(ids))
	for i, id := range ids {
		rows[i] = cloneHotPlacement(f.placements[id])
	}
	return ids, rows, hasMore
}

// placementPageByteBudget keeps one page inside the agent's JSON response
// ceiling (maxControlPlaneJSONResponseBytes) with room for the envelope and
// for encoders that are less compact than encodedPlacementSize measures.
const placementPageByteBudget = 12 << 20

// measurePageRow is encodedPlacementSize, unless a test set pageRowSize.
func (f *placementFSM) measurePageRow(p Placement) int {
	if f.pageRowSize != nil {
		return f.pageRowSize(p)
	}
	return encodedPlacementSize(p)
}

// encodedPlacementSize is the row's JSON cost, plus one byte for the comma.
// Marshalling twice (once here, once in the handler) is the price of a real
// byte budget; estimating from field lengths silently under-counts the moment
// a field is added.
func encodedPlacementSize(p Placement) int {
	b, err := json.Marshal(p)
	if err != nil {
		// Unmeasurable rows are charged the whole budget so they cannot
		// smuggle an oversized response past the check.
		return placementPageByteBudget + 1
	}
	return len(b) + 1
}

func (f *placementFSM) pagePlacementIDsLocked(req PlacementPageRequest, shardFilter PlacementShardFilter, allShards bool, wantShards map[int]struct{}) []string {
	// Owner-node paging is the narrowest filter, so it wins: a worker asking
	// for its own rows must never pay a scan of the global table.
	if ownerNodeID := strings.TrimSpace(req.OwnerNodeID); ownerNodeID != "" {
		if f.ownerIndex != nil {
			return f.pagePlacementIDsByOwnerNodeLocked(req, ownerNodeID, shardFilter, allShards, wantShards)
		}
		// Index missing (partial restore) — fall back to scan.
		return f.pagePlacementIDsByScanLocked(req, shardFilter, allShards, wantShards)
	}
	if ownerRef := strings.TrimSpace(req.OwnerRef); ownerRef != "" {
		if f.ownerRefIndex != nil {
			return f.pagePlacementIDsByOwnerRefLocked(req, ownerRef, shardFilter, allShards, wantShards)
		}
		// Index missing (partial restore) — fall back to scan.
		return f.pagePlacementIDsByScanLocked(req, shardFilter, allShards, wantShards)
	}
	if f.placementIDs == nil {
		return f.pagePlacementIDsByScanLocked(req, shardFilter, allShards, wantShards)
	}
	if allShards || shardFilter.ShardCount != DefaultPlacementShardCount || len(shardFilter.Shards) > 1024 {
		return f.pagePlacementIDsFromTreeLocked(req, shardFilter, allShards, wantShards)
	}

	ids := make([]string, 0, req.Limit)
	for _, shard := range shardFilter.Shards {
		for id := range f.shardIndex[shard] {
			if req.PageToken != "" && id <= req.PageToken {
				continue
			}
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > req.Limit {
		ids = ids[:req.Limit]
	}
	return ids
}

func (f *placementFSM) pagePlacementIDsByOwnerRefLocked(req PlacementPageRequest, ownerRef string, shardFilter PlacementShardFilter, allShards bool, wantShards map[int]struct{}) []string {
	tree := f.ownerRefIndex[ownerRef]
	if tree == nil {
		return nil
	}
	ids := make([]string, 0, req.Limit)
	shardCount := shardFilter.ShardCount
	if shardCount <= 0 {
		shardCount = DefaultPlacementShardCount
	}
	tree.AscendGreaterOrEqual(req.PageToken, func(id string) bool {
		if req.PageToken != "" && id <= req.PageToken {
			return true
		}
		if !allShards {
			if _, ok := wantShards[PlacementShardForSandbox(id, shardCount)]; !ok {
				return true
			}
		}
		ids = append(ids, id)
		return len(ids) < req.Limit
	})
	return ids
}

// pagePlacementIDsByOwnerNodeLocked walks one owner's ordered ID set from the
// cursor. Mirrors the OwnerRef variant; the tree keeps this O(log n + limit)
// rather than O(total placements) per page.
func (f *placementFSM) pagePlacementIDsByOwnerNodeLocked(req PlacementPageRequest, ownerNodeID string, shardFilter PlacementShardFilter, allShards bool, wantShards map[int]struct{}) []string {
	tree := f.ownerIndex[ownerNodeID]
	if tree == nil {
		return nil
	}
	ids := make([]string, 0, req.Limit)
	shardCount := shardFilter.ShardCount
	if shardCount <= 0 {
		shardCount = DefaultPlacementShardCount
	}
	tree.AscendGreaterOrEqual(req.PageToken, func(id string) bool {
		if req.PageToken != "" && id <= req.PageToken {
			return true
		}
		if !allShards {
			if _, ok := wantShards[PlacementShardForSandbox(id, shardCount)]; !ok {
				return true
			}
		}
		ids = append(ids, id)
		return len(ids) < req.Limit
	})
	return ids
}

func (f *placementFSM) pagePlacementIDsByScanLocked(req PlacementPageRequest, shardFilter PlacementShardFilter, allShards bool, wantShards map[int]struct{}) []string {
	ids := make([]string, 0, len(f.placements))
	shardCount := shardFilter.ShardCount
	if shardCount <= 0 {
		shardCount = DefaultPlacementShardCount
	}
	ownerRef := strings.TrimSpace(req.OwnerRef)
	ownerNodeID := strings.TrimSpace(req.OwnerNodeID)
	for id, p := range f.placements {
		if req.PageToken != "" && id <= req.PageToken {
			continue
		}
		// Match the owner index's contract exactly: it only tracks
		// materialized rows, so the scan fallback must skip reservations and
		// orphans too or a degraded FSM would hand back a wider set than the
		// indexed path and the reconciler would act on rows it doesn't own.
		if ownerNodeID != "" {
			if strings.TrimSpace(p.OwnerNodeID) != ownerNodeID || p.IsReserved() || p.IsOrphaned() {
				continue
			}
		}
		placeOwner := strings.TrimSpace(p.OwnerRef)
		// Never match empty OwnerRef into a tenant page — partial restores can
		// leave blank ownership that would otherwise pollute cursors.
		if ownerRef != "" && (placeOwner == "" || placeOwner != ownerRef) {
			continue
		}
		if !allShards {
			if _, ok := wantShards[PlacementShardForSandbox(id, shardCount)]; !ok {
				continue
			}
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) > req.Limit {
		ids = ids[:req.Limit]
	}
	return ids
}

func (f *placementFSM) pagePlacementIDsFromTreeLocked(req PlacementPageRequest, shardFilter PlacementShardFilter, allShards bool, wantShards map[int]struct{}) []string {
	ids := make([]string, 0, req.Limit)
	shardCount := shardFilter.ShardCount
	if shardCount <= 0 {
		shardCount = DefaultPlacementShardCount
	}
	f.placementIDs.AscendGreaterOrEqual(req.PageToken, func(id string) bool {
		if req.PageToken != "" && id <= req.PageToken {
			return true
		}
		if !allShards {
			if _, ok := wantShards[PlacementShardForSandbox(id, shardCount)]; !ok {
				return true
			}
		}
		ids = append(ids, id)
		return len(ids) < req.Limit
	})
	return ids
}

// nodeStorageRetirementsSnapshot copies the attestation set. Callers compare
// obligation provenance against these times, so they must not hold the FSM
// lock while doing it.
func (f *placementFSM) nodeStorageRetirementsSnapshot() []NodeStorageRetirement {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if len(f.storageRetirements) == 0 {
		return nil
	}
	out := make([]NodeStorageRetirement, 0, len(f.storageRetirements))
	for _, rec := range f.storageRetirements {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// isNodeDrained reports whether nodeID has been marked drained via
// opSetNodeDrainState. SelectPlacement reads this to filter the candidate set;
// callers outside placement scoring can use it for observability (e.g. the
// members endpoint surfacing drain status).
func (f *placementFSM) isNodeDrained(nodeID string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.drainedNodes[nodeID]
}

func auditACLKey(sandboxID, incarnationID string) string {
	return strings.TrimSpace(sandboxID) + "\x00" + strings.TrimSpace(incarnationID)
}

// auditACLUsable: a record that waits for its nodes stays the proof of
// the delete past its expiry (delete_proof_await.go).
func auditACLUsable(acl AuditACL, nowUnix int64) bool {
	return strings.TrimSpace(acl.SandboxID) != "" && strings.TrimSpace(acl.IncarnationID) != "" &&
		(acl.ExpiresUnix <= 0 || acl.ExpiresUnix > nowUnix || len(acl.AwaitNodes) > 0)
}

func auditACLNewer(candidateKey string, candidate AuditACL, currentKey string, current AuditACL) bool {
	return candidate.RetainedVersion > current.RetainedVersion ||
		(candidate.RetainedVersion == current.RetainedVersion && candidateKey > currentKey)
}

func (f *placementFSM) auditACLForSandbox(sandboxID, incarnationID string, nowUnix int64) (AuditACL, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if sandboxID == "" {
		return AuditACL{}, false
	}
	if incarnationID != "" {
		acl, ok := f.auditACLs[auditACLKey(sandboxID, incarnationID)]
		if !ok || !auditACLUsable(acl, nowUnix) {
			return AuditACL{}, false
		}
		return cloneAuditACL(acl), true
	}
	key, ok := f.auditACLLatest[sandboxID]
	acl := f.auditACLs[key]
	if !ok || !auditACLUsable(acl, nowUnix) {
		return AuditACL{}, false
	}
	return cloneAuditACL(acl), true
}

// drainedNodesSnapshot returns a copy of the drained node set. SelectPlacement
// uses this once per call instead of N isNodeDrained reads to avoid taking the
// FSM lock for every candidate.
func (f *placementFSM) drainedNodesSnapshot() map[string]bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if len(f.drainedNodes) == 0 {
		return nil
	}
	out := make(map[string]bool, len(f.drainedNodes))
	for k, v := range f.drainedNodes {
		out[k] = v
	}
	return out
}

// fsmSnapshotPayload is the on-disk envelope for an FSM snapshot. Rows is the
// compact current format: hot placement fields plus a small RecoveryRef. The
// bulky recovery spec/secret payload lives in the local recovery store, not in
// snapshot bytes. Placements/Recovery are retained for older envelope snapshots,
// and Restore also accepts the original bare map[string]Placement format.
// DrainedNodes is optional; older snapshots decode it as nil and the FSM treats
// that as "no drains."
type fsmSnapshotPayload struct {
	Version      uint64
	Rows         []placementSnapshotRow
	Placements   map[string]Placement
	Recovery     map[string]placementRecovery
	DrainedNodes map[string]bool
	AuditACLs    map[string]AuditACL
	// Volumes is the replicated platform-volume metadata. Optional; older
	// snapshots decode it as nil and the FSM treats that as "no volumes."
	Volumes           []models.Volume
	VolumeAttachments []models.VolumeAttachment
	// StorageRetirements is the operator attestation set. Optional; older
	// snapshots decode it as nil and the FSM treats that as "none".
	StorageRetirements map[string]NodeStorageRetirement
	// StorageObligations / ObligationReports are the UC-160 decommission
	// jobs and owner reports. Optional; older snapshots decode them nil.
	StorageObligations map[string]StorageObligation
	ObligationReports  map[string]StorageObligationReport
	// OrphanedObligationReports are the deleted owners' last reports
	// (storage_cover_index.go). Optional; a snapshot from before
	// storageCoverIndexFSMOpsVersion decodes it nil.
	OrphanedObligationReports map[string]StorageObligationReport
	// ArtifactCatalog is the replicated template / JS-bundle metadata, keyed
	// by kind. It carries the half-delivered publications as well as the
	// committed ones, so restoring it and replaying the log suffix reaches
	// the same state as a replica that never restored. Optional; an older
	// snapshot decodes it as nil, which reads as "nobody has published", and
	// the list path falls back to the fan-out.
	ArtifactCatalog map[string]artifactCatalogSnapshotState
	// EgressProfiles is the replicated named-profile set. Optional; an older
	// snapshot decodes it as nil, which reads as "no profiles".
	EgressProfiles []EgressProfileRecord
	// SnapshotNodes is the replicated snapshot name → holding-node index.
	// Optional; an older snapshot decodes it as nil, which reads as "no
	// snapshot-home entries" and routing falls back to local serving.
	SnapshotNodes map[string]string
	// APITokens is the replicated API-token table (hashes, never secrets).
	// Optional; an older snapshot decodes it as nil, which reads as "no
	// tokens". An older build decoding a newer snapshot ignores the field.
	APITokens []identity.TokenRecord
	// APITokenUncarry is the token uncarry record (fsm_token_uncarry.go).
	// Optional: an older snapshot decodes it as nil, no record. Nothing
	// writes it until every server applies the op
	// (tokenUncarryFSMOpsVersion).
	APITokenUncarry *identity.TokenUncarry
	// WarmPools is the replicated warm-pool entry set. Optional; an older
	// snapshot decodes it as nil, which reads as "no entries". An older
	// build decoding a newer snapshot ignores the field, which is safe
	// because no entry can be written until every server runs a build with
	// it (warmPoolFSMOpsVersion).
	WarmPools []WarmPoolRecord
	// KubeWarm is the agent-sandbox API's warm-pool depths. Optional, as
	// WarmPools; nothing is written until every server applies
	// opSetKubeWarmDepths (kubeWarmFSMOpsVersion).
	KubeWarm []KubeWarmDepth
	// MoveHandoffs are the snapshot moves in flight (fsm_move_handoff.go).
	// Optional; an older snapshot decodes it as nil, "none in flight", and
	// an older build ignores it, which is safe because none is written
	// until every server applies opMoveHandoff (moveHandoffFSMOpsVersion).
	MoveHandoffs map[string]string
	// ServerSigning is the servers' signing seed, sealed. Optional; an
	// older snapshot decodes it as nil, "no record", and an older build
	// ignores it, which is safe because none is written until the active
	// cluster version reaches serverSigningFSMOpsVersion.
	ServerSigning *ServerSigning
	// GatewayKeys is a remote cell's gateways' signed key entries.
	// Optional; an older snapshot decodes it as nil, "none yet", and an
	// older build ignores it, which is safe because none is written until
	// every Raft server applies opPutGatewayKeys (gatewayKeysFSMOpsVersion).
	GatewayKeys *GatewayKeys
	// SignIn is a split cell's current identity file and waiting
	// proposals. Optional; an older snapshot decodes it as nil, "none yet",
	// and an older build ignores it, which is safe because none is written
	// until every Raft server applies the ops (signInFSMOpsVersion).
	SignIn *SignInState
	// IdentityKeys and IdentityRoles are the cloud-identity signing keys
	// (sealed) and role allow lists. Optional; an older snapshot decodes
	// them as nil, which reads as "no keys, no roles".
	IdentityKeys  *cloudidentity.KeySet
	IdentityRoles []IdentityRoleRecord
	// TeamQuotas is the replicated team-quota set. Optional; an older
	// snapshot decodes it as nil, which reads as "no quotas".
	TeamQuotas []TeamQuotaRecord
	// VolumeReclaims are the delete_with_sandbox volumes still owed a
	// backend delete. Optional; an older snapshot decodes it as nil, which
	// reads as "none owed". An older build ignores the field, which is safe
	// because no entry is written until every server runs a build with it
	// (volumeReclaimFSMOpsVersion).
	VolumeReclaims []VolumeReclaim
	// DeniedNodes are the deleted node IDs. Optional; an older snapshot
	// decodes it as nil, which reads as "none denied". An older build ignores
	// the field, which is safe because no record is written until every
	// server runs a build with it (nodeDenyFSMOpsVersion).
	DeniedNodes []NodeDenyRecord
	// JoinTokens, AdmittedNodes and RevokedKeys are the join state
	// (fsm_join.go). Optional; an older snapshot decodes them as nil, which
	// reads as nothing issued, admitted or revoked. An older build ignores
	// them, which is safe because nothing is written until every server runs
	// a build with them (joinFSMOpsVersion).
	JoinTokens    []JoinTokenRecord
	AdmittedNodes []AdmittedNode
	RevokedKeys   []RevokedKey
	// ActiveVersion and Rollout are the active cluster version and the
	// rollout (fsm_rollout.go). Optional; an older snapshot decodes them as
	// nil, which reads as "never written, no rollout". An older build
	// ignores them, which is safe because nothing is written until every
	// server runs a build with them (rolloutFSMOpsVersion).
	ActiveVersion *ActiveVersion
	Rollout       *RolloutRecord
	// Brake is the mass-death brake (brake.go). Optional: an older
	// snapshot decodes it as nil, a brake that never held. Nothing writes
	// it until every server applies the brake ops (brakeFSMOpsVersion).
	Brake *BrakeRecord
	// CreateControl is the pause and the cut-off grant
	// (fsm_create_control.go). Optional, like Brake: nil is one never
	// written, and nothing writes it before createControlFSMOpsVersion.
	CreateControl *CreateControl
	// OperatorVersion is the release the customer's operator last
	// reported (operator_skew.go). Optional: an older snapshot decodes it
	// as nil, none reported. Nothing writes it until every server applies
	// opSetOperatorVersion (operatorSkewFSMOpsVersion).
	OperatorVersion *OperatorVersionRecord
	// SubCARenewal is the orchestrator sub-CA's renewal
	// (fsm_subca_renewal.go). Optional: an older snapshot decodes it as nil,
	// none. Nothing writes it until every server applies opSubCARenewal
	// (subCARenewalFSMOpsVersion).
	SubCARenewal *subcawire.Renewal
	// CellGeneration is the cell generation id and its history
	// (fsm_cell_generation.go). Optional: an older snapshot decodes it as
	// nil, a cell with no id yet. Nothing writes it until every server
	// applies the op (cellGenerationFSMOpsVersion).
	CellGeneration *CellGenerationState
	// ActionLog is the action log's outbox (fsm_action_log.go). Optional:
	// an older snapshot decodes it as nil, a cell that never wrote an
	// event. Nothing writes it until every server applies opActionLog
	// (actionLogFSMOpsVersion).
	ActionLog *ActionLogOutbox
	// Cutoff is the cut-off share ledger and window (fsm_cutoff_shares.go).
	// Optional: nil is one never used, and nothing writes it before
	// cutoffSharesFSMOpsVersion.
	Cutoff *cutoffLedgerSnapshot
	// RestoreHoldReports is each node's held list
	// (restore_hold_reports.go). Optional: nil is none, and nothing writes
	// it before restoreHoldReportFSMOpsVersion.
	RestoreHoldReports map[string]RestoreHoldReport `json:",omitempty"`
}

type placementSnapshotRow struct {
	Placement Placement
	// Recovery is retained only so Restore can read snapshots produced by the
	// previous hot/cold FSM format. New snapshots leave it empty.
	Recovery placementRecovery
}

// Snapshot returns a raft.FSMSnapshot capturing current placement state.
func (f *placementFSM) Snapshot() (raft.FSMSnapshot, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	version := f.version
	rows := make([]placementSnapshotRow, 0, len(f.placements))
	recoveryRefs := make([]string, 0, len(f.placements))
	for _, p := range f.placements {
		rows = append(rows, placementSnapshotRow{Placement: cloneHotPlacement(p)})
		if p.RecoveryRef != "" {
			recoveryRefs = append(recoveryRefs, p.RecoveryRef)
		}
	}
	drained := make(map[string]bool, len(f.drainedNodes))
	for k, v := range f.drainedNodes {
		drained[k] = v
	}
	snapshotNodes := make(map[string]string, len(f.snapshotNodeIndex))
	for k, v := range f.snapshotNodeIndex {
		snapshotNodes[k] = v
	}
	auditACLs := make(map[string]AuditACL, len(f.auditACLs))
	for id, acl := range f.auditACLs {
		auditACLs[id] = cloneAuditACL(acl)
	}
	retirements := make(map[string]NodeStorageRetirement, len(f.storageRetirements))
	for id, rec := range f.storageRetirements {
		retirements[id] = rec
	}
	obligations := make(map[string]StorageObligation, len(f.storageObligations))
	for id, job := range f.storageObligations {
		obligations[id] = job
	}
	obligationReports := make(map[string]StorageObligationReport, len(f.obligationReports))
	for id, r := range f.obligationReports {
		r.Owed = normalizeOwed(r.Owed)
		obligationReports[id] = r
	}
	var orphanedReports map[string]StorageObligationReport
	if len(f.orphanedReports) > 0 {
		orphanedReports = make(map[string]StorageObligationReport, len(f.orphanedReports))
		for key, r := range f.orphanedReports {
			r.Owed = normalizeOwed(r.Owed)
			orphanedReports[key] = r
		}
	}
	// BOTH the committed snapshots and the half-delivered ones. Pending state
	// is replicated state: the first chunk of a publication changed it, so a
	// snapshot that omits it does not describe the log position it claims to.
	// A replica restored from such a snapshot then replays the final chunk,
	// finds nothing to attach it to, and drops a publication every other
	// replica committed — diverging permanently while the publisher is told
	// it succeeded.
	catalog := make(map[string]artifactCatalogSnapshotState, len(f.artifactCatalog))
	for kind, state := range f.artifactCatalog {
		if state == nil {
			continue
		}
		catalog[kind] = artifactCatalogSnapshotState{
			Committed: cloneArtifactCatalogNodes(state.Committed),
			Pending:   cloneArtifactCatalogNodes(state.Pending),
			Issued:    cloneArtifactCatalogIssued(state.Issued),
		}
	}
	identityKeys, identityRoles := f.identitySnapshotLocked()
	activeVersion, rollout := f.rolloutSnapshotLocked()
	brake := f.brakeSnapshotLocked()
	cellGen := f.cellGenerationSnapshotLocked()
	return &fsmSnapshot{
		version:            version,
		rows:               rows,
		drainedNodes:       drained,
		storageRetirements: retirements,
		storageObligations: obligations,
		obligationReports:  obligationReports,
		orphanedReports:    orphanedReports,
		artifactCatalog:    catalog,
		auditACLs:          auditACLs,
		volumes:            f.volumesSnapshotLocked(),
		volumeAttachments:  f.volumeAttachmentsSnapshotLocked(),
		volumeReclaims:     f.volumeReclaimsSnapshotLocked(),
		egressProfiles:     f.egressProfilesSnapshotLocked(),
		teamQuotas:         f.teamQuotasSnapshotLocked(),
		snapshotNodes:      snapshotNodes,
		apiTokens:          f.apiTokens().snapshot(),
		apiTokenUncarry:    f.apiTokens().uncarrySnapshot(),
		warmPools:          f.warmPoolsSnapshotLocked(),
		kubeWarm:           f.kubeWarmSnapshotLocked(),
		moveHandoffs:       f.moveHandoffsSnapshotLocked(),
		serverSigning:      f.serverSigningSnapshotLocked(),
		gatewayKeys:        f.gatewayKeysSnapshotLocked(),
		signIn:             f.signInSnapshotLocked(),
		identityKeys:       identityKeys,
		identityRoles:      identityRoles,
		deniedNodes:        f.deniedNodesSnapshotLocked(),
		joinTokens:         f.joinTokensSnapshotLocked(),
		admittedNodes:      f.admittedSnapshotLocked(),
		revokedKeys:        f.revokedSnapshotLocked(),
		activeVersion:      activeVersion,
		rollout:            rollout,
		brake:              brake,
		createControl:      f.createControl.clone(),
		operatorVersion:    cloneOperatorVersion(f.operatorVersion),
		subCARenewal:       cloneSubCARenewal(f.subCARenewal),
		cellGen:            cellGen,
		actionLog:          f.actionLogSnapshotLocked(),
		cutoff:             f.cutoffSnapshotLocked(),
		restoreHoldReports: f.restoreHoldReportsSnapshotLocked(),
		recoveryStore:      f.recoveryStore,
		recoveryRefs:       recoveryRefs,
		guard:              beginRecoverySnapshot(f.recoveryStore),
	}, nil
}

// beginRecoverySnapshot starts the store's tracking of Puts for a snapshot
// (recoveryStoreSnapshotGuard). The caller holds the FSM lock, so no Put
// can fall between the rows the snapshot read and this call.
func beginRecoverySnapshot(store placementRecoveryStore) recoveryStoreSnapshotGuard {
	guard, ok := store.(recoveryStoreSnapshotGuard)
	if !ok {
		return nil
	}
	guard.BeginSnapshot()
	return guard
}

// Restore loads state from a previously written snapshot. Replaces in-memory
// placements wholesale — raft only calls Restore on a cold start or follower
// resync.
func (f *placementFSM) Restore(rc io.ReadCloser) (err error) {
	start := time.Now()
	defer func() { recordSnapshotRestore(time.Since(start), err) }()
	defer rc.Close()
	raw, err := io.ReadAll(rc)
	if err != nil {
		return fmt.Errorf("placementFSM: restore read: %w", err)
	}
	return f.restoreSnapshot(raw)
}

// restoreSnapshot is Restore on a snapshot already read. The boot version
// guard's replay (boot_version_guard.go) restores the bytes Restore read
// into a throwaway FSM through it: no second copy of the snapshot, and no
// restore in this node's metrics.
func (f *placementFSM) restoreSnapshot(raw []byte) error {
	var payload fsmSnapshotPayload
	if decErr := gob.NewDecoder(bytes.NewReader(raw)).Decode(&payload); decErr != nil {
		// Legacy on-disk format is the bare map. Fall back so a snapshot
		// taken before the version envelope was added still loads.
		var legacy map[string]Placement
		if legacyErr := gob.NewDecoder(bytes.NewReader(raw)).Decode(&legacy); legacyErr != nil {
			return fmt.Errorf("placementFSM: restore: %w", decErr)
		}
		payload.Placements = legacy
		// No envelope version in the legacy snapshot — derive a non-zero
		// lower bound from existing Placement.Version values so watchers
		// don't see the revision regress. Raft will Apply any post-snapshot
		// log entries next, which will overwrite f.version with log.Index
		// (guaranteed strictly greater than the snapshot's index).
		for _, p := range legacy {
			if p.Version > payload.Version {
				payload.Version = p.Version
			}
		}
	}
	// At start, a server whose build is below the cluster's active version
	// refuses here, before this restore changes anything.
	if g := f.bootGuard.Load(); g != nil {
		if err := g.checkRestore(raw, payload.ActiveVersion, payload.Version); err != nil {
			return err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(payload.Rows) > 0 {
		payload.Placements = make(map[string]Placement, len(payload.Rows))
		payload.Recovery = make(map[string]placementRecovery, len(payload.Rows))
		for _, row := range payload.Rows {
			id := row.Placement.SandboxID
			if id == "" {
				continue
			}
			payload.Placements[id] = row.Placement
			if !row.Recovery.empty() {
				payload.Recovery[id] = row.Recovery
			}
		}
	} else if payload.Placements == nil {
		payload.Placements = make(map[string]Placement)
	}
	f.placements = make(map[string]Placement, len(payload.Placements))
	f.recovery = make(map[string]placementRecovery, len(payload.Recovery))
	f.version = payload.Version
	// The change log is node-local and not in the snapshot. Anything it held
	// is from before this state, so cursors below the snapshot version get
	// resnapshot. The rows re-stored below also record changes; those are
	// discarded when Restore finishes (see the reset at the end).
	f.resetPlacementChangesLocked(payload.Version)
	// Rebuild nameIndex from placements. Snapshots don't carry the index
	// (older snapshots predate it), and rebuilding keeps the FSM the single
	// source of truth even after a cold restart.
	f.nameIndex = make(map[string]string, len(payload.Placements))
	f.shardIndex = make(map[int]map[string]struct{})
	f.placementIDs = newPlacementIDIndex()
	f.ownerRefIndex = make(map[string]*btree.BTreeG[string])
	f.hostPortIndex = make(map[int]hostPortClaim)
	f.ownerIndex = make(map[string]*btree.BTreeG[string])
	f.pendingReservationClaims = make(map[string]pendingReservationClaim)
	f.pendingReservationCapacity = make(map[string]capacity.Request)
	f.pendingReservationIDsByOwner = make(map[string]map[string]struct{})
	f.pendingReservationRuntimes = make(map[string]map[string]int)
	f.pendingReservationExpiries = nil
	f.reservedIndex = make(map[string]struct{})
	f.deletingIndex = make(map[string]struct{})
	f.orphanedRecoveryIndex, f.orphanedRecoveryKeys = newOrphanKeyIndex(), make(map[string]int64)
	f.customHostnameIndex = make(map[string]string)
	f.egressProfileRefs = make(map[EgressProfileKey]map[string]struct{})
	f.restoreEgressProfilesLocked(payload.EgressProfiles)
	// Usage is derived from the rows re-stored below; the quotas are state.
	f.teamUsage = make(map[string]*models.TeamQuotaUsage)
	f.teamUsageEntries = make(map[string]teamUsageEntry)
	f.restoreTeamQuotasLocked(payload.TeamQuotas)
	f.apiTokens().restore(payload.APITokens, payload.Version)
	f.apiTokens().restoreUncarry(payload.APITokenUncarry)
	f.restoreWarmPoolsLocked(payload.WarmPools, payload.Version)
	f.restoreKubeWarmLocked(payload.KubeWarm)
	f.restoreIdentityLocked(payload.IdentityKeys, payload.IdentityRoles)
	f.restoreJoinStateLocked(payload.JoinTokens, payload.AdmittedNodes, payload.RevokedKeys)
	f.restoreDeniedNodesLocked(payload.DeniedNodes, payload.Version, len(payload.RevokedKeys) > 0)
	f.restoreRolloutLocked(payload.ActiveVersion, payload.Rollout)
	f.restoreBrakeLocked(payload.Brake)
	f.restoreCreateControlLocked(payload.CreateControl)
	f.restoreOperatorVersionLocked(payload.OperatorVersion)
	f.restoreSubCARenewalLocked(payload.SubCARenewal)
	f.restoreCellGenerationLocked(payload.CellGeneration)
	f.restoreActionLogLocked(payload.ActionLog)
	f.restoreCutoffLocked(payload.Cutoff)
	f.restoreRestoreHoldReportsLocked(payload.RestoreHoldReports)
	f.auditACLs = make(map[string]AuditACL, len(payload.AuditACLs))
	f.auditACLLatest = make(map[string]string)
	f.auditACLBySandbox = make(map[string]map[string]struct{})
	f.auditACLByVersion, f.auditACLByExpiry = newAuditACLIndexes()
	f.auditACLAwaitByNode, f.auditACLAwaiting = nil, 0
	// A snapshot written before the connector split can carry far more than
	// the cap and "forever" (0) expiries. Feeding it through the same retain
	// path bounds both, so a rejoining node never inherits unbounded history.
	// The records that wait for their nodes come back as they were: the
	// applies that wrote the snapshot already held them to their cap.
	for _, acl := range payload.AuditACLs {
		f.putAuditACLLocked(cloneAuditACL(acl), maxRetainedAuditACLs, 0)
	}
	// Rebuild the replicated volume table + name index from the snapshot.
	f.volumes = make(map[string]models.Volume, len(payload.Volumes))
	f.volumeNameIndex = make(map[string]string, len(payload.Volumes))
	f.volumeAttachments = make(map[string]models.VolumeAttachment, len(payload.VolumeAttachments))
	f.volumeAttachmentsByVolume = make(map[string]map[string]struct{})
	f.volumeAttachmentsBySandbox = make(map[string]map[string]struct{})
	for _, v := range payload.Volumes {
		tenant := strings.TrimSpace(v.Tenant)
		id := strings.TrimSpace(v.ID)
		if tenant == "" || id == "" {
			continue
		}
		f.volumes[volumeKey(tenant, id)] = v
		if name := strings.TrimSpace(v.Name); name != "" {
			f.volumeNameIndex[volumeNameKey(tenant, name)] = id
		}
	}
	for _, a := range payload.VolumeAttachments {
		a.Tenant = strings.TrimSpace(a.Tenant)
		a.VolumeID = strings.TrimSpace(a.VolumeID)
		a.SandboxID = strings.TrimSpace(a.SandboxID)
		a.IncarnationID = strings.TrimSpace(a.IncarnationID)
		a.Target = strings.TrimSpace(a.Target)
		a.Source = strings.TrimSpace(a.Source)
		if a.Tenant == "" || a.VolumeID == "" || a.SandboxID == "" || a.IncarnationID == "" || a.Target == "" || a.Source == "" {
			continue
		}
		if _, ok := f.volumes[volumeKey(a.Tenant, a.VolumeID)]; !ok {
			continue
		}
		placement, ok := payload.Placements[a.SandboxID]
		if !ok || strings.TrimSpace(placement.IncarnationID) != a.IncarnationID {
			continue
		}
		f.putVolumeAttachmentLocked(a)
	}
	f.restoreVolumeReclaimsLocked(payload.VolumeReclaims)
	for id, p := range payload.Placements {
		full := p
		if full.SandboxID == "" {
			full.SandboxID = id
		}
		_, legacyRec := splitPlacement(p)
		rec := legacyRec
		if payload.Recovery != nil {
			if payloadRec, ok := payload.Recovery[id]; ok {
				rec = payloadRec
			}
		}
		if !rec.empty() {
			full.Spec = rec.Spec
			full.SecretRef = rec.SecretRef
			full.SecretVersion = rec.SecretVersion
		}
		if err := f.storePlacementLocked(id, full); err != nil {
			return err
		}
		indexed, _ := f.fullPlacementLocked(id)
		if name := placementName(indexed); name != "" {
			f.nameIndex[name] = id
		}
		f.claimShardLocked(id)
		f.claimOwnerRefLocked(id, indexed.OwnerRef)
		for port, route := range exposedPortRoutesForPlacement(indexed) {
			f.claimHostPortLocked(id, port, route)
		}
		for _, h := range indexed.CustomHostnames {
			f.claimCustomHostnameLocked(id, h)
		}
		if indexed.IsReserved() {
			f.claimPendingReservationLocked(id, indexed)
		} else {
			f.claimOwnerLocked(id, indexed)
		}
	}
	// After the rows: a handoff of a placement the snapshot lacks is dropped.
	f.restoreMoveHandoffsLocked(payload.MoveHandoffs)
	f.restoreServerSigningLocked(payload.ServerSigning)
	f.restoreGatewayKeysLocked(payload.GatewayKeys)
	f.restoreSignInLocked(payload.SignIn)
	// Pre-drain snapshots have a nil DrainedNodes — initialize empty so the
	// add path can write without a nil-map panic. Active drains carried in
	// the envelope are copied across verbatim; raft will apply any
	// post-snapshot opSetNodeDrainState entries next to bring us current.
	if payload.DrainedNodes == nil {
		f.drainedNodes = make(map[string]bool)
	} else {
		f.drainedNodes = payload.DrainedNodes
	}
	// Snapshots written before the snapshot-home index existed carry none —
	// initialize empty so the register path never nil-panics; raft replays any
	// post-snapshot opRegisterSnapshotNode entries to bring us current.
	if payload.SnapshotNodes == nil {
		f.snapshotNodeIndex = make(map[string]string)
	} else {
		f.snapshotNodeIndex = payload.SnapshotNodes
	}
	f.rebuildSnapshotIndexesLocked()
	// Snapshots written before storage retirement existed carry none.
	if payload.StorageRetirements == nil {
		f.storageRetirements = make(map[string]NodeStorageRetirement)
	} else {
		f.storageRetirements = payload.StorageRetirements
	}
	// Snapshots written before UC-160 carry no jobs or reports.
	f.storageObligations = payload.StorageObligations
	if f.storageObligations == nil {
		f.storageObligations = make(map[string]StorageObligation)
	}
	f.obligationReports = payload.ObligationReports
	if f.obligationReports == nil {
		f.obligationReports = make(map[string]StorageObligationReport)
	}
	// Snapshots from before storageCoverIndexFSMOpsVersion carry no
	// orphaned reports.
	f.orphanedReports = payload.OrphanedObligationReports
	if f.orphanedReports == nil {
		f.orphanedReports = make(map[string]StorageObligationReport)
	}
	// The gauges follow the restored jobs, reports and attestations, and
	// drop a node the snapshot no longer counts.
	f.publishOwedNoJobLocked()
	f.artifactCatalog = make(map[string]*artifactCatalogKindState, len(payload.ArtifactCatalog))
	for kind, state := range payload.ArtifactCatalog {
		committed := state.Committed
		if committed == nil {
			committed = make(map[string]artifactCatalogNodeState)
		}
		pending := state.Pending
		if pending == nil {
			pending = make(map[string]artifactCatalogNodeState)
		}
		issued := state.Issued
		if issued == nil {
			issued = make(map[string]artifactCatalogIssuedEpoch)
		}
		f.artifactCatalog[kind] = &artifactCatalogKindState{Committed: committed, Pending: pending, Issued: issued}
	}
	// Discard the changes recorded while the rows were re-stored above: they
	// describe no new state, only this restore.
	f.resetPlacementChangesLocked(payload.Version)
	return nil
}

type fsmSnapshot struct {
	version            uint64
	rows               []placementSnapshotRow
	drainedNodes       map[string]bool
	storageRetirements map[string]NodeStorageRetirement
	storageObligations map[string]StorageObligation
	obligationReports  map[string]StorageObligationReport
	orphanedReports    map[string]StorageObligationReport
	artifactCatalog    map[string]artifactCatalogSnapshotState
	auditACLs          map[string]AuditACL
	volumes            []models.Volume
	volumeAttachments  []models.VolumeAttachment
	volumeReclaims     []VolumeReclaim
	egressProfiles     []EgressProfileRecord
	snapshotNodes      map[string]string
	apiTokens          []identity.TokenRecord
	apiTokenUncarry    *identity.TokenUncarry
	warmPools          []WarmPoolRecord
	kubeWarm           []KubeWarmDepth
	moveHandoffs       map[string]string
	serverSigning      *ServerSigning
	gatewayKeys        *GatewayKeys
	signIn             *SignInState
	identityKeys       *cloudidentity.KeySet
	identityRoles      []IdentityRoleRecord
	teamQuotas         []TeamQuotaRecord
	deniedNodes        []NodeDenyRecord
	joinTokens         []JoinTokenRecord
	admittedNodes      []AdmittedNode
	revokedKeys        []RevokedKey
	activeVersion      *ActiveVersion
	rollout            *RolloutRecord
	brake              BrakeRecord
	createControl      CreateControl
	operatorVersion    *OperatorVersionRecord
	subCARenewal       *subcawire.Renewal
	cellGen            *CellGenerationState
	actionLog          *ActionLogOutbox
	cutoff             *cutoffLedgerSnapshot
	restoreHoldReports map[string]RestoreHoldReport
	recoveryStore      placementRecoveryStore
	recoveryRefs       []string
	// guard is the store's Put tracking this snapshot began; Release ends
	// it, once.
	guard       recoveryStoreSnapshotGuard
	releaseOnce sync.Once
}

func (s *fsmSnapshot) Persist(sink raft.SnapshotSink) (err error) {
	start := time.Now()
	counting := &countingSnapshotSink{SnapshotSink: sink}
	defer func() {
		recordSnapshotPersist(time.Since(start), counting.bytes, len(s.rows), err)
	}()
	// The snapshot stands in for the log entries that wrote its rows'
	// recovery blobs once it is closed, and raft may then compact them
	// away, so the blobs go to disk first (recoveryStoreSyncer).
	if syncer, ok := s.recoveryStore.(recoveryStoreSyncer); ok {
		if err := syncer.Sync(); err != nil {
			_ = sink.Cancel()
			return fmt.Errorf("fsmSnapshot: %w", err)
		}
	}
	enc := gob.NewEncoder(counting)
	if err := enc.Encode(fsmSnapshotPayload{
		Version:            s.version,
		Rows:               s.rows,
		DrainedNodes:       s.drainedNodes,
		StorageRetirements: s.storageRetirements,
		StorageObligations: s.storageObligations,
		ObligationReports:  s.obligationReports,
		ArtifactCatalog:    s.artifactCatalog,
		AuditACLs:          s.auditACLs,
		Volumes:            s.volumes,
		VolumeAttachments:  s.volumeAttachments,
		VolumeReclaims:     s.volumeReclaims,
		EgressProfiles:     s.egressProfiles,
		SnapshotNodes:      s.snapshotNodes,
		APITokens:          s.apiTokens,
		APITokenUncarry:    s.apiTokenUncarry,
		WarmPools:          s.warmPools,
		KubeWarm:           s.kubeWarm,
		MoveHandoffs:       s.moveHandoffs,
		ServerSigning:      s.serverSigning,
		GatewayKeys:        s.gatewayKeys,
		SignIn:             s.signIn,
		IdentityKeys:       s.identityKeys,
		IdentityRoles:      s.identityRoles,
		TeamQuotas:         s.teamQuotas,
		DeniedNodes:        s.deniedNodes,
		JoinTokens:         s.joinTokens,
		AdmittedNodes:      s.admittedNodes,
		RevokedKeys:        s.revokedKeys,
		ActiveVersion:      s.activeVersion,
		Rollout:            s.rollout,
		Brake:              s.brakePayload(),
		CreateControl:      s.createControlPayload(),
		OperatorVersion:    s.operatorVersion,
		SubCARenewal:       s.subCARenewal,
		CellGeneration:     s.cellGen,
		ActionLog:          s.actionLog,
		Cutoff:             s.cutoff,
		RestoreHoldReports: s.restoreHoldReports,

		// Nil below storageCoverIndexFSMOpsVersion, so gob writes nothing
		// for it and the snapshot reads as an older build's.
		OrphanedObligationReports: s.orphanedReports,
	}); err != nil {
		_ = sink.Cancel()
		return fmt.Errorf("fsmSnapshot: encode: %w", err)
	}
	if err := sink.Close(); err != nil {
		return err
	}
	if s.recoveryStore != nil {
		_ = s.recoveryStore.RetainSnapshotRefs(s.recoveryRefs)
	}
	return nil
}

// Release ends the store's Put tracking (recoveryStoreSnapshotGuard). Raft
// calls it after Persist, whether Persist worked or not.
func (s *fsmSnapshot) Release() {
	s.releaseOnce.Do(func() {
		if s.guard != nil {
			s.guard.EndSnapshot()
		}
	})
}

type countingSnapshotSink struct {
	raft.SnapshotSink
	bytes int64
}

func (s *countingSnapshotSink) Write(p []byte) (int, error) {
	n, err := s.SnapshotSink.Write(p)
	s.bytes += int64(n)
	return n, err
}

func cloneHotPlacement(p Placement) Placement {
	p.Spec = nil
	p.SecretRef = ""
	p.SecretVersion = 0
	if len(p.SecretRecipients) > 0 {
		p.SecretRecipients = append([]string(nil), p.SecretRecipients...)
	}
	if len(p.AuditNodeIDs) > 0 {
		p.AuditNodeIDs = append([]string(nil), p.AuditNodeIDs...)
	}
	if len(p.AuditHandoffs) > 0 {
		p.AuditHandoffs = append([]AuditHandoff(nil), p.AuditHandoffs...)
	}
	if len(p.ExposedPorts) > 0 {
		ports := make(map[int]string, len(p.ExposedPorts))
		for k, v := range p.ExposedPorts {
			ports[k] = v
		}
		p.ExposedPorts = ports
	}
	if len(p.ExposedPortRoutes) > 0 {
		routes := make(map[int]ExposedPortRoute, len(p.ExposedPortRoutes))
		for k, v := range p.ExposedPortRoutes {
			routes[k] = v
		}
		p.ExposedPortRoutes = routes
	}
	if len(p.CustomHostnames) > 0 {
		p.CustomHostnames = append([]string(nil), p.CustomHostnames...)
	}
	return p
}

func clonePlacementRecovery(r placementRecovery) placementRecovery {
	r.Spec = cloneCreateSandboxRequest(r.Spec)
	return r
}

func clonePlacement(p Placement) Placement {
	p.Spec = cloneCreateSandboxRequest(p.Spec)
	if len(p.SecretRecipients) > 0 {
		p.SecretRecipients = append([]string(nil), p.SecretRecipients...)
	}
	if len(p.AuditNodeIDs) > 0 {
		p.AuditNodeIDs = append([]string(nil), p.AuditNodeIDs...)
	}
	if len(p.AuditHandoffs) > 0 {
		p.AuditHandoffs = append([]AuditHandoff(nil), p.AuditHandoffs...)
	}
	if len(p.ExposedPorts) > 0 {
		ports := make(map[int]string, len(p.ExposedPorts))
		for k, v := range p.ExposedPorts {
			ports[k] = v
		}
		p.ExposedPorts = ports
	}
	if len(p.ExposedPortRoutes) > 0 {
		routes := make(map[int]ExposedPortRoute, len(p.ExposedPortRoutes))
		for k, v := range p.ExposedPortRoutes {
			routes[k] = v
		}
		p.ExposedPortRoutes = routes
	}
	if len(p.CustomHostnames) > 0 {
		p.CustomHostnames = append([]string(nil), p.CustomHostnames...)
	}
	return p
}

func cloneAuditACL(acl AuditACL) AuditACL {
	if len(acl.AuditNodeIDs) > 0 {
		acl.AuditNodeIDs = append([]string(nil), acl.AuditNodeIDs...)
	}
	if len(acl.AuditHandoffs) > 0 {
		acl.AuditHandoffs = append([]AuditHandoff(nil), acl.AuditHandoffs...)
	}
	if len(acl.AwaitNodes) > 0 {
		acl.AwaitNodes = append([]string(nil), acl.AwaitNodes...)
	}
	return acl
}

// recordPlacementAuditNode retains a bounded, insertion-ordered owner history.
// Once the bound is exceeded, AuditNodesTruncated stays sticky. Readers then
// fail with explicit incomplete-coverage status instead of performing an
// unbounded fleet scan or silently omitting evidence.
func recordPlacementAuditNode(p *Placement, nodeID string) {
	if p == nil {
		return
	}
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return
	}
	for _, existing := range p.AuditNodeIDs {
		if existing == nodeID {
			return
		}
	}
	if len(p.AuditNodeIDs) >= maxPlacementAuditNodes {
		p.AuditNodesTruncated = true
		return
	}
	p.AuditNodeIDs = append(p.AuditNodeIDs, nodeID)
}

func cloneCreateSandboxRequest(in *models.CreateSandboxRequest) *models.CreateSandboxRequest {
	if in == nil {
		return nil
	}
	out := *in
	out.Env = cloneStringMap(in.Env)
	out.Tags = cloneStringMap(in.Tags)
	out.CompatState = cloneStringMap(in.CompatState)
	if len(in.ContainerCommand) > 0 {
		out.ContainerCommand = append([]string(nil), in.ContainerCommand...)
	}
	if len(in.Mounts) > 0 {
		out.Mounts = make([]models.MountSpec, len(in.Mounts))
		for i := range in.Mounts {
			out.Mounts[i] = in.Mounts[i]
			out.Mounts[i].Options = cloneStringMap(in.Mounts[i].Options)
			out.Mounts[i].Credentials = cloneStringMap(in.Mounts[i].Credentials)
		}
	}
	if len(in.PlatformVolumes) > 0 {
		out.PlatformVolumes = append([]models.PlatformVolumeMount(nil), in.PlatformVolumes...)
	}
	if in.Registry != nil {
		registry := *in.Registry
		out.Registry = &registry
	}
	if in.Lifecycle != nil {
		lifecycle := *in.Lifecycle
		out.Lifecycle = &lifecycle
	}
	if in.Failover != nil {
		failover := *in.Failover
		out.Failover = &failover
	}
	if in.GPUs != nil {
		gpus := *in.GPUs
		if len(in.GPUs.DeviceIDs) > 0 {
			gpus.DeviceIDs = append([]string(nil), in.GPUs.DeviceIDs...)
		}
		out.GPUs = &gpus
	}
	return &out
}

// subscribe registers ch to receive a non-blocking signal after every Apply.
// The caller is expected to use a buffered channel of capacity 1 so a missed
// signal collapses into the next one (the watcher only needs "something
// changed", not the count of changes). Returns a cancel func that removes the
// subscriber and is safe to call multiple times.
// subscribe and its cancel replace f.subscribers with a new slice instead of
// editing it in place: notifySubscribers walks the slice it read under
// subMu after releasing the lock, so an in-place append or removal would
// write into the array a fan-out is reading. Subscribing is rare; the
// fan-out runs on every Apply, so the copy belongs here.
func (f *placementFSM) subscribe(ch chan<- struct{}) (cancel func()) {
	f.subMu.Lock()
	next := make([]chan<- struct{}, len(f.subscribers), len(f.subscribers)+1)
	copy(next, f.subscribers)
	f.subscribers = append(next, ch)
	f.subMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			f.subMu.Lock()
			defer f.subMu.Unlock()
			for i, c := range f.subscribers {
				if c == ch {
					next := make([]chan<- struct{}, 0, len(f.subscribers)-1)
					next = append(next, f.subscribers[:i]...)
					f.subscribers = append(next, f.subscribers[i+1:]...)
					return
				}
			}
		})
	}
}

// notifySubscribers fires every registered channel non-blocking. A subscriber
// that's already armed (buffered slot full) drops the signal — exactly the
// behaviour we want, because "more than one apply since last wake" is still
// just "wake up and reconcile."
func (f *placementFSM) notifySubscribers() {
	f.subMu.Lock()
	subs := f.subscribers // never mutated in place; see subscribe
	f.subMu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
