package cluster

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Named egress profiles in the Raft FSM (plans/egress-domain-filtering.md
// D21, CEO D19). Profiles are replicated objects; the FSM also keeps a
// profile → referencing-sandbox index, derived from each placement's spec,
// so delete-in-use and the union cap are decided at apply time and every
// replica reaches the same answer however writes race.
const (
	opPutEgressProfile    opCode = 27 // create or replace one owner's named egress profile
	opDeleteEgressProfile opCode = 28 // remove one, refused while a placement references it
)

// fsmOpsVersion is the FSM op set this build applies, advertised in gossip
// meta ("fv"). An old build fails an op it doesn't know, so a leader accepts
// a write that needs a newer op only once every Raft server reports at least
// that version (egressProfileWritesAllowed).
//
// fv is also the build's cross-node format version: a feature that writes
// something an older build cannot read back gates on it the same way. Bump
// it once per release that adds such a feature, and give the feature its
// own constant naming the version that introduced it.
const (
	fsmOpsVersion              = 55
	egressProfileFSMOpsVersion = 1 // opPutEgressProfile, opDeleteEgressProfile
	// auditCallerFSMOpsVersion: audit records carry a hash-covered caller
	// field (AuditCallerWritesAllowed).
	auditCallerFSMOpsVersion = 2
	// apiTokenFSMOpsVersion: opPutAPIToken, opDeleteAPIToken (fsm_tokens.go).
	apiTokenFSMOpsVersion = 3
	// ServerKeyRingFSMOpsVersion: the server key is a ring and sealed blobs
	// may name their key (ServerKeyRingAllowed). No FSM op: the version
	// gates `sandboxd key rotate --stage`, which writes a ring file older
	// builds refuse to boot from.
	ServerKeyRingFSMOpsVersion = 4
	// sshSessionOwnerRecordFSMOpsVersion: the owner honours
	// X-Cluster-Ssh-Gateway, writing the ssh record of a session another
	// node's SSH gateway bridged to it (SSHSessionOwnerRecordAllowed). No
	// FSM op. It is not 4: that value is unreleased but already names the
	// key-ring build, and a build with fv 4 and without this would drop the
	// record the gateway handed it.
	sshSessionOwnerRecordFSMOpsVersion = 5
	// tokenPortFSMOpsVersion: the cluster's port record carries a port's
	// visibility, so a failover recreate gates a token port again
	// (TokenPortsAllowed). No FSM op: an older build decodes the record and
	// drops the field, which would recreate the port as public.
	tokenPortFSMOpsVersion = 6
	// warmPoolFSMOpsVersion: opPutWarmPool, opDeleteWarmPool
	// (fsm_warm_pools.go).
	warmPoolFSMOpsVersion = 7
	// identityFSMOpsVersion: opPutIdentityKeys, opPutIdentityRole,
	// opDeleteIdentityRole (fsm_identity.go) and the identity create option
	// a worker must understand; the token_issued audit record needs no gate
	// (IdentityAllowed).
	identityFSMOpsVersion = 8
)

// fsmOpsVersion 9 is P2's team quotas (teamQuotaFSMOpsVersion in
// fsm_team_quotas.go); 10 is the delete_with_sandbox volume reclaim ledger
// (volumeReclaimFSMOpsVersion in fsm_volume_reclaims.go); 11 is the
// deleted-lifecycle fence on opPlace (deletedLifecycleFenceFSMOpsVersion in
// deleted_lifecycle.go); 12 is the node deny records (nodeDenyFSMOpsVersion
// in fsm_node_deny.go); 13 is the join tokens, admitted keys and tombstones
// (joinFSMOpsVersion in fsm_join.go); 14 is the active cluster version and
// the rollout record (rolloutFSMOpsVersion in fsm_rollout.go); 15 is peer
// calls by node cert alone, which lets a join leave the PAT out
// (peerCertAuthFSMOpsVersion in peer_cert_auth.go, no FSM op); 16 is the
// rollout node's operator flag (rolloutOperatorFSMOpsVersion in
// rollout_operator.go); 17 is opUpsertSpec's version check
// (specVersionFenceFSMOpsVersion in spec_version_fence.go); 18 is
// opSetRunStates (runStateFSMOpsVersion in fsm_run_state.go); 19 is
// opAdmitNodeByCert (externalCAFSMOpsVersion in fsm_join.go); 20 is
// opSetKubeWarmDepths (kubeWarmFSMOpsVersion in fsm_kube_warm.go); 21 is
// opMoveHandoff and opReassign's ExpectedMoveToken (moveHandoffFSMOpsVersion
// in fsm_move_handoff.go); 22 is opPutServerSigning and the server-only
// signing it carries (serverSigningFSMOpsVersion in fsm_server_signing.go);
// 23 is a placement's confidential record (confidentialRecordFSMOpsVersion
// in fsm_confidential.go); 24 is the program in that record
// (confidentialCommandFSMOpsVersion in fsm_confidential.go); 25 is the
// sealed env's digest in that record (confidentialEnvFSMOpsVersion in
// fsm_confidential.go); 26 is the next cloud identity signing key, in the
// JWKS before it signs (identityPendingKeyFSMOpsVersion in fsm_identity.go);
// 27 is opRecordMoveAudit, a snapshot move's audit summary on its placement
// (moveAuditFSMOpsVersion in fsm_move_audit.go); 28 is an apply that turns a
// failed or stopped rollback forward again (rolloutForwardFSMOpsVersion in
// fsm_rollout.go); 29 is a rollout that keeps a cordon the operator adds
// while it runs (rolloutCordonFSMOpsVersion in fsm_rollout.go); 30 is an
// API token with role enrollment, which an older apply refuses
// (enrollmentTokenFSMOpsVersion in enrollment.go, no new op); 31 is the
// mass-death brake, opSetBrake and opReleaseBrake (brakeFSMOpsVersion in
// brake.go); 32 is a rollout's scope, one half of the cluster, and the
// version floor of a servers-only finalize (rolloutScopeFSMOpsVersion in
// fsm_rollout.go, no new op); 33 is the customer's operator's reported
// release, opSetOperatorVersion, and the leader's refusal of a rollout too
// far past it (operatorSkewFSMOpsVersion in operator_skew.go); 34 is
// opPutGatewayKeys, a remote cell's gateways' signed key entries
// (gatewayKeysFSMOpsVersion in fsm_gateway_keys.go); 35 is a
// customer-signed API token record, which an older build would store with
// its signature dropped (signedTokensFSMOpsVersion in fsm_tokens.go, no
// new op); 36 is opSignInProposal and opApproveSignIn, a split cell's
// sign-in proposals and approved identity file (signInFSMOpsVersion in
// fsm_signin.go); 37 is the cell generation id, opSetCellGeneration
// (cellGenerationFSMOpsVersion in fsm_cell_generation.go); 38 is the
// orchestrator sub-CA's renewal, opSubCARenewal (subCARenewalFSMOpsVersion
// in fsm_subca_renewal.go); 39 is the create control, opSetCreateControl
// (createControlFSMOpsVersion in fsm_create_control.go); 40 is the cut-off
// shares, opIssueCutoffShare, opAckCutoffShare, opExpireCutoffShare and
// opCutoffWindow (cutoffSharesFSMOpsVersion in fsm_cutoff_shares.go); 41
// is the action log, opActionLog and the stamp on any command
// (actionLogFSMOpsVersion in fsm_action_log.go); 42 is the token uncarry,
// opUncarryAPITokens (tokenUncarryFSMOpsVersion in fsm_token_uncarry.go);
// 43 is a sub-CA renewal request that replaces an open renewal that
// cannot be installed over the certificate now in the cell's CA Secret
// (Replaces, subCARenewalReplaceFSMOpsVersion in fsm_subca_renewal.go);
// 44 is the owner's confirm of its restored rows,
// opConfirmRestoredPlacements (restoreHoldFSMOpsVersion in
// restore_holds.go); 45 is the cut-off register op, opRegisterCutoff,
// and its stored outcomes (cutoffRegisterFSMOpsVersion in
// fsm_cutoff_register.go); 46 is the action log's origin, the call kept
// in a rollout record (actionLogOriginFSMOpsVersion in
// rollout_action_log.go); 47 is the restored-row freeze, the
// CheckRestoredFrozen check on opReassign and opOrphanOwner, no new op
// (restoredFrozenFSMOpsVersion in restored_frozen.go; a placeholder that
// moves to the next free version when it merges); 48 is a node's held
// list after a restore, opReportRestoreHolds
// (restoreHoldReportFSMOpsVersion in restore_hold_reports.go; a
// placeholder too); 49 is the admin's keep and delete of those rows,
// opAdminEndFreeze and the holder's route (adminEndFreezeFSMOpsVersion
// in unplaced_decide.go; a placeholder too); 50 is a delete's record that
// waits for the nodes that may hold a copy, opDelete's AwaitOwnerConfirm
// and opConfirmDestroyed (deleteProofAwaitFSMOpsVersion in
// delete_proof_await.go; a placeholder too); 51 is a token's first use,
// opMarkAPITokenFirstUse, and a renewal's successor on opPutAPIToken
// (apiTokenFirstUseFSMOpsVersion in fsm_token_first_use.go; a placeholder
// too); 52 is a reservation renew, opPlace's refusal of a reservation
// another node owns, and the sweep's cancel that skips a renewed row:
// RenewOnly with RenewTTLSeconds, RefuseOtherOwnerReservation and
// ExpectedExpiresUnix, no new op (reservationOwnerFenceFSMOpsVersion in
// reservation_owner_fence.go; a placeholder too).
// Versions
// 6 to 8 are the gates in the block above.

// FSMOpsVersion returns fsmOpsVersion, so `sandboxd version` can print it
// without a cluster: an operator compares it across nodes before and during
// a rolling upgrade, when gossip may not be up yet. A function, not an
// exported constant, so code outside this package cannot gate on it at
// compile time and skip the per-member checks.
func FSMOpsVersion() int { return fsmOpsVersion }

var (
	// ErrEgressProfileInUse is a delete of a profile placements reference.
	ErrEgressProfileInUse = errors.New("cluster: egress profile is referenced by sandboxes")
	// ErrEgressProfileCapExceeded is a profile change that would push a
	// referencing sandbox past the union hostname cap.
	ErrEgressProfileCapExceeded = errors.New("cluster: egress profile change would exceed a referencing sandbox's hostname cap")
	// ErrClusterVersion is a write that needs an FSM op some Raft server's
	// build doesn't apply yet; it succeeds once the rolling upgrade is done.
	ErrClusterVersion = errors.New("cluster: not every server runs a build that supports this write yet")
)

// EgressProfileKey names one owner's profile.
type EgressProfileKey struct {
	Owner string `json:"owner"`
	Name  string `json:"name"`
}

// EgressProfileRecord is one replicated profile. HostnameCount is computed by
// the proposer (the entries are canonical) so the apply-time cap check needs
// only counts.
type EgressProfileRecord struct {
	Owner           string   `json:"owner"`
	Name            string   `json:"name"`
	AllowOut        []string `json:"allow_out"`
	Description     string   `json:"description,omitempty"`
	HostnameCount   int      `json:"hostname_count"`
	Generation      int64    `json:"generation"`
	CreatedUnixNano int64    `json:"created_unix_nano"`
	UpdatedUnixNano int64    `json:"updated_unix_nano"`
}

func (r EgressProfileRecord) key() EgressProfileKey { return EgressProfileKey{r.Owner, r.Name} }

func cloneEgressProfileRecord(r EgressProfileRecord) EgressProfileRecord {
	r.AllowOut = append([]string(nil), r.AllowOut...)
	return r
}

// egressProfileApplyResult is the leader FSM's answer to opPutEgressProfile.
type egressProfileApplyResult struct {
	Profile EgressProfileRecord
	Changed bool
}

// egressInlineHostnames counts a spec's inline hostname entries for the
// hot row. The spec was validated at the API; an entry that no longer
// parses counts as a hostname, which can only make the cap stricter.
func egressInlineHostnames(spec *models.CreateSandboxRequest) int {
	if spec == nil || len(spec.EgressProfiles) == 0 {
		return 0
	}
	entries, err := egresspolicy.ParseAllowList(egresspolicy.FieldAllowOut, spec.NetworkAllowOut, egresspolicy.MaxUnionHostnames)
	if err != nil {
		return len(spec.NetworkAllowOut)
	}
	return egresspolicy.CountHostnames(entries)
}

func (f *placementFSM) applyPutEgressProfileLocked(cmd command) (any, error) {
	in := cmd.EgressProfile
	if in == nil || strings.TrimSpace(in.Name) == "" {
		return nil, fmt.Errorf("placementFSM: opPutEgressProfile requires a profile")
	}
	key := in.key()
	old, exists := f.egressProfiles[key]
	if exists && slices.Equal(old.AllowOut, in.AllowOut) && old.Description == in.Description {
		return egressProfileApplyResult{Profile: cloneEgressProfileRecord(*old)}, nil
	}
	if over := f.egressProfileCapOverLocked(key, in.HostnameCount); len(over) > 0 {
		return nil, fmt.Errorf("%w: with this change %s would hold more than %d hostname entries across their allow list and profiles",
			ErrEgressProfileCapExceeded, strings.Join(over, ", "), egresspolicy.MaxUnionHostnames)
	}
	rec := cloneEgressProfileRecord(*in)
	rec.Generation, rec.CreatedUnixNano = 1, cmd.StampUnixNano
	if exists {
		rec.Generation, rec.CreatedUnixNano = old.Generation+1, old.CreatedUnixNano
	}
	rec.UpdatedUnixNano = cmd.StampUnixNano
	f.egressProfiles[key] = &rec
	return egressProfileApplyResult{Profile: cloneEgressProfileRecord(rec), Changed: true}, nil
}

func (f *placementFSM) applyDeleteEgressProfileLocked(cmd command) error {
	in := cmd.EgressProfile
	if in == nil || strings.TrimSpace(in.Name) == "" {
		return fmt.Errorf("placementFSM: opDeleteEgressProfile requires a profile")
	}
	key := in.key()
	if refs := f.egressProfileRefs[key]; len(refs) > 0 {
		return fmt.Errorf("%w: %d sandbox(es) reference %s", ErrEgressProfileInUse, len(refs), key.Name)
	}
	delete(f.egressProfiles, key)
	return nil
}

// egressProfileCapOverLocked returns the sandboxes referencing key that a
// profile of newCount hostnames would push past MaxUnionHostnames, counting
// each list's hostnames (duplicates across lists included) exactly as the
// service does at create and policy PUT.
func (f *placementFSM) egressProfileCapOverLocked(key EgressProfileKey, newCount int) []string {
	var over []string
	for id := range f.egressProfileRefs[key] {
		p, ok := f.placements[id]
		if !ok {
			continue
		}
		total := p.EgressInlineHostnames
		for _, name := range p.EgressProfiles {
			k := EgressProfileKey{p.OwnerRef, name}
			if k == key {
				total += newCount
			} else if rec, ok := f.egressProfiles[k]; ok {
				total += rec.HostnameCount
			}
		}
		if total > egresspolicy.MaxUnionHostnames {
			over = append(over, id)
		}
	}
	sort.Strings(over)
	return over
}

// reindexEgressProfilesLocked moves a placement's entries in the reference
// index from its old hot row to its new one (nil removes it). Every write
// and delete of f.placements passes through here, so the index can't drift
// from the rows it is derived from.
func (f *placementFSM) reindexEgressProfilesLocked(id string, old, nu *Placement) {
	if old != nil {
		for _, name := range old.EgressProfiles {
			k := EgressProfileKey{old.OwnerRef, name}
			if refs := f.egressProfileRefs[k]; refs != nil {
				delete(refs, id)
				if len(refs) == 0 {
					delete(f.egressProfileRefs, k)
				}
			}
		}
	}
	if nu != nil {
		for _, name := range nu.EgressProfiles {
			k := EgressProfileKey{nu.OwnerRef, name}
			refs := f.egressProfileRefs[k]
			if refs == nil {
				refs = make(map[string]struct{})
				f.egressProfileRefs[k] = refs
			}
			refs[id] = struct{}{}
		}
	}
}

// releaseEgressProfilesLocked drops a placement about to be deleted from the
// reference index.
func (f *placementFSM) releaseEgressProfilesLocked(id string) {
	if old, ok := f.placements[id]; ok {
		f.reindexEgressProfilesLocked(id, &old, nil)
	}
}

func (f *placementFSM) egressProfile(owner, name string) (EgressProfileRecord, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	rec, ok := f.egressProfiles[EgressProfileKey{owner, name}]
	if !ok {
		return EgressProfileRecord{}, false
	}
	return cloneEgressProfileRecord(*rec), true
}

// egressProfilesPage returns up to limit of owner's profiles by name, after
// the name in after.
func (f *placementFSM) egressProfilesPage(owner, after string, limit int) []EgressProfileRecord {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var names []string
	for k := range f.egressProfiles {
		if k.Owner == owner && k.Name > after {
			names = append(names, k.Name)
		}
	}
	sort.Strings(names)
	if limit > 0 && len(names) > limit {
		names = names[:limit]
	}
	out := make([]EgressProfileRecord, 0, len(names))
	for _, n := range names {
		out = append(out, cloneEgressProfileRecord(*f.egressProfiles[EgressProfileKey{owner, n}]))
	}
	return out
}

func (f *placementFSM) egressProfilesSnapshotLocked() []EgressProfileRecord {
	out := make([]EgressProfileRecord, 0, len(f.egressProfiles))
	for _, rec := range f.egressProfiles {
		out = append(out, cloneEgressProfileRecord(*rec))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Owner != out[j].Owner {
			return out[i].Owner < out[j].Owner
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func (f *placementFSM) restoreEgressProfilesLocked(records []EgressProfileRecord) {
	f.egressProfiles = make(map[EgressProfileKey]*EgressProfileRecord, len(records))
	for _, r := range records {
		rec := cloneEgressProfileRecord(r)
		f.egressProfiles[rec.key()] = &rec
	}
}
