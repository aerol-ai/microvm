package service

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
	secretspkg "github.com/aerol-ai/microvm/pkg/secrets"
)

// ReplayClusterOwnership pushes local sandbox truth into the cluster placement
// FSM. It is the local-store -> global-index repair path used at boot and by
// the periodic reconciler after Docker confirms a container still exists.
func (s *Service) ReplayClusterOwnership(ctx context.Context) (int, error) {
	ctx = withAuditSubsystem(ctx, auditSubsystemBootRestore)
	sandboxes, err := s.store.List(ctx)
	if err != nil {
		return 0, err
	}
	return s.assertClusterOwnership(ctx, sandboxes, nil)
}

func (s *Service) reconcileLocalClusterOwnership(ctx context.Context, sandboxes []*models.Sandbox, managed map[string]*models.SandboxRuntimeState) {
	count, err := s.assertClusterOwnership(ctx, sandboxes, managed)
	// The replay skips held rows, so it never looks at an unproven hold
	// again; this pass does (unproven_hold_recheck.go). It runs whatever
	// the replay's result: one row's failure says nothing about the holds.
	s.recheckUnprovenHolds(ctx)
	if err != nil {
		switch {
		case s.logger == nil:
		case onlyLockBusy(err):
			// Not a failure: another step held these sandboxes, and the
			// next pass settles them.
			s.logger.Info("cluster: local ownership reconcile left sandboxes another step holds for the next pass", "error", err)
		default:
			s.logger.Warn("cluster: local ownership reconcile failed; will retry", "error", err)
		}
		return
	}
	if count > 0 && s.logger != nil {
		s.logger.Info("cluster: local ownership reconciled", "sandboxes", count)
	}
}

func (s *Service) assertClusterOwnership(ctx context.Context, sandboxes []*models.Sandbox, managed map[string]*models.SandboxRuntimeState) (int, error) {
	if !s.cfg.EnableCluster {
		return 0, nil
	}
	c := s.Cluster()
	if c == nil {
		return 0, nil
	}
	states := make([]cluster.LocalSandboxState, 0)
	var firstErr error
	now := time.Now()
	for _, sb := range sandboxes {
		if sb == nil || sb.ID == "" || sb.Status == models.SandboxStatusDestroyed {
			continue
		}
		// A row the cell has not decided yet goes through registration, never
		// here: settleUnplacedRow would destroy it once it is an hour old,
		// and AssertOwnership would place it by opPlace, outside the
		// register op's rules.
		if s.skipCellHeld(sb.ID, cellPathUnplacedRow) {
			continue
		}
		// A create still running places its own sandbox. One that made no
		// reservation stays marked through its seal and promote (CreateHold):
		// placed here instead, it would skip the team quota and a create
		// pause, which only its marked promote is checked against.
		if s.createsInFlight.running(sb.ID) {
			continue
		}
		if sb.RollbackPending {
			// The client was told this create failed. Publishing the row
			// would promote its reservation or place it afresh: the failed
			// create would come back. reconcileRollbackPending destroys it.
			continue
		}
		if managed != nil {
			if _, ok := managed[sb.ID]; !ok {
				if !isStoppedFirecrackerSnapshotRow(sb) {
					continue
				}
			}
		}
		placement, placed := c.PlacementOf(sb.ID)
		if !placementNeedsReplay(c.SelfNodeID(), placement, placed, sb) {
			continue
		}
		if !placed {
			// Decided before the row is sealed: a row that is destroyed must
			// not get its secrets fanned out to peers again on the way out.
			place, err := s.settleUnplacedRow(ctx, c, sb, now)
			if err != nil {
				firstErr = keepReplayErr(firstErr, err)
			}
			if !place {
				continue
			}
		}
		state, stateErr := s.localSandboxStateForCluster(ctx, c, sb)
		if stateErr != nil {
			// One corrupt or temporarily unreadable local row must not starve
			// ownership repair for every other sandbox on the node. Keep that row
			// out of Raft, reconcile the safe rows, and report the failure for retry.
			firstErr = keepReplayErr(firstErr, stateErr)
			continue
		}
		states = append(states, state)
	}
	if len(states) == 0 {
		return 0, firstErr
	}
	return len(states), errors.Join(firstErr, c.AssertOwnership(ctx, states))
}

// clusterLifecycleDeleted reports whether the cluster deleted the lifecycle of
// a local row that has no placement: a post-delete record exists for its exact
// incarnation. That happens when this node was cut off while the sandbox was
// moved and deleted, or deleted as an orphan. It also returns the incarnation
// it asked about. Never asks without an incarnation: the newest record for the
// id could belong to another lifetime.
//
// A server answers from its own replica, so it must have caught up first: a
// restarted node that has not applied the delete yet would answer "no record",
// and settleUnplacedRow would then decide on a false premise.
func (s *Service) clusterLifecycleDeleted(ctx context.Context, c cluster.Client, sb *models.Sandbox) (string, bool, error) {
	if !cluster.CaughtUp(c) {
		return "", false, fmt.Errorf("ownership replay of %s: %w", sb.ID, cluster.ErrNotCaughtUp)
	}
	incarnationID, err := s.localSandboxAuditIncarnation(ctx, sb)
	if err != nil || incarnationID == "" {
		return "", false, err
	}
	_, deleted, err := c.AuditACLForSandbox(ctx, sb.ID, incarnationID)
	if err != nil {
		return "", false, fmt.Errorf("ownership replay of %s: post-delete record lookup: %w", sb.ID, err)
	}
	return incarnationID, deleted, nil
}

// Outcomes for a local row with no placement that the replay does not place,
// counted in aerolvm_cluster_ownership_replay_unplaced_total.
const (
	unplacedDestroyedDeleted  = "destroyed_deleted"
	unplacedDestroyedUnproven = "destroyed_unproven"
	unplacedKeptGraceOff      = "kept_grace_off"
	unplacedKeptNoIncarnation = "kept_no_incarnation"
	// unplacedHeldUnproven: a remote cell's unproven row, held for the
	// admin (holdUnprovenLocalSandbox).
	unplacedHeldUnproven = "held_unproven"
	// unplacedKeptNoGeneration: a remote cell's unproven row on a node
	// with no cell id yet, so no list to hold it in. Kept and logged; the
	// next pass holds it.
	unplacedKeptNoGeneration = "kept_no_generation"
	// unplacedStoppedDeleted: a held unproven copy whose exact lifetime
	// the cell has deleted since: stopped, its disk kept, and still held
	// for the admin (unproven_hold_stop.go).
	unplacedStoppedDeleted = "stopped_deleted"
	// unplacedRunningKeepsFiles: such a copy left running, because a stop
	// would lose its files (stopLosesFiles). Counted on each pass that
	// finds it.
	unplacedRunningKeepsFiles = "kept_running_files"
)

var clusterUnplacedRows = expvar.NewMap("aerolvm_cluster_ownership_replay_unplaced_total")

// unplacedReplayClockSkew is the clock difference unplacedRowPlaceable allows
// between the node that stamped a post-delete record's expiry (the deleter),
// the leader that prunes it, and this node, which stamped the row's
// CreatedAt.
const unplacedReplayClockSkew = time.Minute

// unplacedRowPlaceable reports whether a local row with no placement and no
// post-delete record is provably not a deleted sandbox, so it may be placed:
//
//   - soleServer: this node is the only Raft server. Nothing commits without
//     it, so no delete happened while it was away. This is how a single node
//     turned into a cluster seed (setup/cluster.md) keeps its sandboxes.
//   - the row is younger than grace less clock skew. A delete after it was
//     created would still have its record.
//
// The zero CreatedAt counts as old.
func unplacedRowPlaceable(createdAt, now time.Time, grace time.Duration, soleServer bool) bool {
	if soleServer {
		return true
	}
	window := grace - unplacedReplayClockSkew
	if window <= 0 || createdAt.IsZero() {
		return false
	}
	return now.Sub(createdAt) < window
}

// settleUnplacedRow decides what happens to a local row the cluster has no
// placement for, and reports whether the caller should hand it to
// AssertOwnership to be placed. Everything else it does itself.
//
// The rule (user decision on C2): destroy the row unless it is provably not
// a deleted sandbox. A post-delete record for its incarnation means deleted;
// unplacedRowPlaceable is the proof of the opposite; anything in between is
// unproven and destroyed too. A cut-off node's placements are orphaned or
// moved, not removed, so an old row with no placement at all is one that was
// deleted, or a create that never finished, in almost every case.
//
// Two guards keep the rule from destroying on no evidence at all:
//
//   - SB_AUDIT_DELETED_GRACE=0 keeps no records, so every outage, however
//     short, would count as "away longer than the grace". The row is kept
//     and logged (a flat cluster; a remote cell holds it, below).
//   - A row with no incarnation cannot be matched to a record, nor finalized
//     by the cluster destroy path. It is kept and logged.
//
// In a remote cell an unproven row is held, not destroyed
// (holdUnprovenLocalSandbox): there a delete's record waits for every
// node that may hold a copy, so no record is not the evidence of a delete
// it is in a flat cluster. That includes SB_AUDIT_DELETED_GRACE=0: a row
// kept with no hold is in no list, and in a remote cell the operator must
// see what the node will not decide (the coordinator's ruling on N1
// point 1).
//
// A failed lookup, or a replica that has not caught up, changes nothing.
func (s *Service) settleUnplacedRow(ctx context.Context, c cluster.Client, sb *models.Sandbox, now time.Time) (bool, error) {
	incarnationID, deleted, err := s.clusterLifecycleDeleted(ctx, c, sb)
	if err != nil {
		return false, err
	}
	if deleted {
		return false, s.destroyUnplacedLocalSandbox(ctx, sb.ID, incarnationID, unplacedDestroyedDeleted)
	}
	if unplacedRowPlaceable(sb.CreatedAt, now, s.cfg.AuditDeletedGrace, cluster.SoleRaftServer(c)) {
		return true, nil
	}
	switch {
	case s.cfg.AuditDeletedGrace <= 0 && !s.cfg.OrchestratorRemote():
		s.keepUnplacedRow(sb, unplacedKeptGraceOff,
			"cluster: local sandbox has no placement; SB_AUDIT_DELETED_GRACE=0 keeps no delete records, so it is neither placed nor destroyed")
		return false, nil
	case incarnationID == "":
		s.keepUnplacedRow(sb, unplacedKeptNoIncarnation,
			"cluster: local sandbox has no placement and no incarnation to check; it is neither placed nor destroyed")
		return false, nil
	}
	if s.cfg.OrchestratorRemote() {
		return false, s.holdUnprovenLocalSandbox(ctx, c, sb, incarnationID)
	}
	return false, s.destroyUnplacedLocalSandbox(ctx, sb.ID, incarnationID, unplacedDestroyedUnproven)
}

// holdUnprovenLocalSandbox holds a remote cell's unproven row for the
// admin: it shows in the unplaced list with reason unproven, keeps
// running, and nothing cell-side starts, moves or destroys it until the
// admin keeps or deletes it (restore_hold_decide.go), or a strict read on a
// later Reconcile pass shows the cell places this very copy here
// (recheckUnprovenHolds). One cell-side step does reach it: once the cell
// has a record that it deleted this very lifetime, a later pass stops the
// copy and keeps its disk (unproven_hold_stop.go). It is the
// coordinator's rule for N1: in a remote cell a delete's record waits
// for this node (delete_proof_await.go), so a row with no record and no
// placement was almost never deleted while the node was away. The cases
// left are ones only the admin can judge: a delete past
// SB_AUDIT_DELETED_AWAIT_MAX, which keeps an ordinary record that the
// grace removes; a delete from before the cell turned the wait on; and a
// create that never finished. Destroying would end a live sandbox in the
// rare case it is one; holding costs its capacity until the admin acts.
//
// The checks are destroyUnplacedLocalSandbox's, under the same lock: the
// row is still this lifetime, not held by now, and a strict read of the
// cell shows no placement. A node with no cell id has no list to show the
// hold in; the row is kept and logged, and the next pass holds it. While
// another step holds the lock, the row is left as it is and reported as
// errLifecycleLockBusy, and the next pass holds it (tryReconcileLock).
func (s *Service) holdUnprovenLocalSandbox(ctx context.Context, c cluster.Client, sb *models.Sandbox, incarnationID string) error {
	gen := ""
	if g, ok := c.(interface{ CellGeneration() string }); ok {
		gen = g.CellGeneration()
	}
	if gen == "" {
		s.keepUnplacedRow(sb, unplacedKeptNoGeneration,
			"cluster: local sandbox has no placement and no delete record; this node has no cell id yet, so it is kept and held on a later pass")
		return nil
	}
	unlock, ok := s.tryReconcileLock(sb.ID, lockSkipUnprovenHold)
	if !ok {
		return fmt.Errorf("ownership replay of %s: hold: %w", sb.ID, errLifecycleLockBusy)
	}
	defer unlock()
	current, err := s.store.Get(ctx, sb.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if s.skipCellHeld(sb.ID, cellPathUnplacedRow) {
		return nil
	}
	if inc, err := s.localSandboxAuditIncarnation(ctx, current); err != nil || inc != incarnationID {
		return err
	}
	placements, err := cluster.StrictPlacementsByIDs(ctx, c, []string{sb.ID})
	if err != nil {
		return fmt.Errorf("ownership replay of %s: confirm no placement before hold: %w", sb.ID, err)
	}
	if _, ok := placements[sb.ID]; ok {
		return nil
	}
	opened, err := s.store.HoldUnprovenCopy(ctx, sb.ID, incarnationID, gen, time.Now())
	if err != nil || !opened {
		return err
	}
	clusterUnplacedRows.Add(unplacedHeldUnproven, 1)
	if s.logger != nil {
		s.logger.Warn("cluster: holding local sandbox for the admin; it has no placement, and no delete record proves it deleted",
			"sandbox_id", sb.ID, "incarnation_id", incarnationID, "created_at", current.CreatedAt, "cell_generation", gen)
	}
	s.publishRestoreHolds(ctx)
	return nil
}

func (s *Service) keepUnplacedRow(sb *models.Sandbox, outcome, message string) {
	clusterUnplacedRows.Add(outcome, 1)
	if s.logger != nil {
		s.logger.Warn(message, "sandbox_id", sb.ID, "created_at", sb.CreatedAt,
			"audit_deleted_grace", s.cfg.AuditDeletedGrace)
	}
}

// destroyUnplacedLocalSandbox destroys this node's copy of a sandbox the
// cluster has no placement for: one whose lifecycle it deleted
// (unplacedDestroyedDeleted), or one nothing proves is live
// (unplacedDestroyedUnproven). It is the ordinary destroy: with no
// placement, its delete fence and placement delete are no-ops, and the
// lifetime-wide cleanup (exact-incarnation secrets, routes, runtime) is right
// because no node owns that lifetime.
//
// Under the lifecycle lock it reads the row again (left alone if gone or
// another lifetime by now) and asks the cluster with a strict read
// (cluster.StrictPlacementsByIDs) whether the id has a placement. A worker's
// PlacementOf reports "none" when its lookup fails, and destroying a placed
// sandbox from here would run the full user delete, placement included. A
// leader read with no barrier of its own can also say "none" from before
// the placement (reapStaleCandidates has why). Any placement leaves the row
// to the paths that handle placed rows.
//
// While another step holds the lifecycle lock, the row is left as it is
// and reported as errLifecycleLockBusy, and the next pass decides it again
// (tryReconcileLock): nothing is destroyed without the lock and the checks
// under it.
func (s *Service) destroyUnplacedLocalSandbox(ctx context.Context, sandboxID, incarnationID, outcome string) error {
	c := s.Cluster()
	if c == nil {
		return fmt.Errorf("%w: placement client unavailable", ErrClusterFinalizationUnavailable)
	}
	unlock, ok := s.tryReconcileLock(sandboxID, lockSkipUnplacedDestroy)
	if !ok {
		return fmt.Errorf("ownership replay of %s: destroy: %w", sandboxID, errLifecycleLockBusy)
	}
	defer unlock()
	current, err := s.store.Get(ctx, sandboxID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	// Again under the lock: a hold written since the pass skipped held
	// rows (a restore hold, say) wins over this cell-side destroy.
	if s.skipCellHeld(sandboxID, cellPathUnplacedRow) {
		return nil
	}
	currentIncarnation, err := s.localSandboxAuditIncarnation(ctx, current)
	if err != nil {
		return err
	}
	if currentIncarnation != incarnationID {
		return nil
	}
	placements, err := cluster.StrictPlacementsByIDs(ctx, c, []string{sandboxID})
	if err != nil {
		return fmt.Errorf("ownership replay of %s: confirm no placement before destroy: %w", sandboxID, err)
	}
	if _, ok := placements[sandboxID]; ok {
		return nil
	}
	action := systemActionClusterDeleted
	message := "cluster: destroying local sandbox; the cluster deleted it while this node was away"
	if outcome == unplacedDestroyedUnproven {
		action = systemActionClusterUnproven
		message = "cluster: destroying local sandbox; it has no placement and nothing proves it was not deleted while this node was away"
	}
	if s.logger != nil {
		s.logger.Warn(message, "sandbox_id", sandboxID, "incarnation_id", incarnationID, "created_at", current.CreatedAt)
	}
	done := s.beginSystemAction(ctx, sandboxID, action)
	err = s.destroySandboxLocked(ctx, sandboxID)
	if errors.Is(err, store.ErrNotFound) {
		err = nil
	}
	if errors.Is(err, store.ErrCellHeld) {
		// Layer 1 caught a hold written after the check above. Nothing
		// was torn down, so no system-action record (done would write a
		// delete); a skip, so the replay pass goes on.
		cellHoldSkips.Add(cellPathUnplacedRow, 1)
		return nil
	}
	done(err)
	if err == nil {
		clusterUnplacedRows.Add(outcome, 1)
	}
	return err
}

// placementNeedsReplay reports whether the ownership replay must hand sb to
// AssertOwnership, given the placement (p, ok) this node sees for it.
func placementNeedsReplay(self string, p cluster.Placement, ok bool, sb *models.Sandbox) bool {
	if !ok {
		return true
	}
	if placementCanBeClaimedBySelf(p, self) {
		return true
	}
	if p.OwnerNodeID != self || p.IsOrphaned() {
		return false
	}
	if p.IsReserved() {
		return true
	}
	if p.Spec == nil {
		return true
	}
	if isStoppedFirecrackerSnapshotRow(sb) && p.Spec.ShouldRecreateOnFailover() {
		return true
	}
	if p.Spec.TemplateID != sb.TemplateID || p.Spec.OverlaySizeGB != sb.OverlaySizeGB {
		return true
	}
	if placementMissingLocalPorts(p, sb) {
		return true
	}
	return placementMissingLocalCustomHostnames(p, sb)
}

func placementCanBeClaimedBySelf(p cluster.Placement, self string) bool {
	if !p.IsOrphaned() {
		return false
	}
	return p.OrphanedOwnerNodeID == "" || p.OrphanedOwnerNodeID == self
}

// placementMissingLocalCustomHostnames returns true when the local sandbox
// has bound hostnames the FSM placement doesn't yet list. This is the boot
// catch-up signal: the FSM was added after the sandbox already had domains
// (cluster mode flipped on, or PR #3 deploy), or a prior AssertOwnership
// failed to ship them. Force a replay so the failover-recreate target has
// the user's TLS matchers.
func placementMissingLocalCustomHostnames(p cluster.Placement, sb *models.Sandbox) bool {
	local := sandboxCustomHostnamesList(sb)
	if len(local) == 0 {
		return false
	}
	have := make(map[string]struct{}, len(p.CustomHostnames))
	for _, h := range p.CustomHostnames {
		have[h] = struct{}{}
	}
	for _, h := range local {
		if _, ok := have[h]; !ok {
			return true
		}
	}
	return false
}

func placementMissingLocalPorts(p cluster.Placement, sb *models.Sandbox) bool {
	if len(sb.ExposedPorts) == 0 {
		return false
	}
	routes := cluster.ExposedPortRoutesForPlacement(p)
	for _, port := range sb.ExposedPorts {
		if port.Port <= 0 {
			continue
		}
		route, ok := routes[port.Port]
		if !ok {
			return true
		}
		if route.Protocol != port.Protocol || route.HostPort != port.HostPort || route.PublicURL != port.PublicURL {
			return true
		}
	}
	return false
}

func (s *Service) localSandboxStateForCluster(ctx context.Context, c cluster.Client, sb *models.Sandbox) (cluster.LocalSandboxState, error) {
	spec, err := s.specFromSandbox(ctx, sb)
	if err != nil {
		return cluster.LocalSandboxState{}, err
	}
	var secrets cluster.PlacementSecrets
	if spec != nil {
		// Reuse the exact durable seal when possible and otherwise preserve (or
		// restore) the HA recipient width. Boot replay has no reservation from
		// which RecordPlacement could recover that set. Never put the unredacted
		// recovery spec into Raft: a sealing failure leaves this row pending for
		// the next reconciliation pass instead of leaking credentials.
		handle, sealErr := s.secretHandleForOwnershipReplay(ctx, c, sb, *spec)
		if sealErr != nil {
			return cluster.LocalSandboxState{}, fmt.Errorf("seal sandbox %s for ownership replay: %w", sb.ID, sealErr)
		}
		if handle.Ref != "" {
			secrets = handle
		}
		redacted := RedactClusterSecrets(*spec)
		spec = &redacted
	}
	// A sandbox without credentials still has a lifecycle. Carry the durable
	// audit incarnation into Raft so a later credential rotation and audit
	// authorization cannot attach to two different lifetimes.
	if secrets.IncarnationID == "" {
		var err error
		secrets.IncarnationID, err = s.localSandboxAuditIncarnation(ctx, sb)
		if err != nil {
			return cluster.LocalSandboxState{}, err
		}
	}
	secrets.OwnerRef = sb.OwnerRef
	return cluster.LocalSandboxState{
		ID:              sb.ID,
		Spec:            spec,
		Secrets:         secrets,
		ExposedPorts:    clusterPortsFromSandbox(sb),
		CustomHostnames: sandboxCustomHostnamesList(sb),
	}, nil
}

func (s *Service) secretHandleForOwnershipReplay(ctx context.Context, c cluster.Client, sb *models.Sandbox, spec models.CreateSandboxRequest) (cluster.PlacementSecrets, error) {
	if secretsFromRequest(spec).IsEmpty() {
		return cluster.PlacementSecrets{}, nil
	}
	selfID := strings.TrimSpace(c.SelfNodeID())
	placement, placed := c.PlacementOf(sb.ID)
	incarnationID := strings.TrimSpace(sb.AuditIncarnationID)
	if placed && strings.TrimSpace(placement.IncarnationID) != "" {
		incarnationID = strings.TrimSpace(placement.IncarnationID)
	}

	var local *store.ClusterSecretRecord
	if s.store != nil && incarnationID != "" {
		rec, err := s.store.GetClusterSecretForSandboxIncarnation(ctx, sb.ID, incarnationID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return cluster.PlacementSecrets{}, fmt.Errorf("load durable secret for ownership replay: %w", err)
		}
		local = rec
	}

	recipients := secretspkg.NormalizeRecipients(placement.SecretRecipients)
	if local != nil && (len(recipients) == 0 || local.SealGeneration > placement.SecretSealGeneration) {
		recipients = secretspkg.NormalizeRecipients(local.Recipients)
	}
	if len(recipients) == 0 {
		recipients = []string{selfID}
	}

	// A previously buggy replay may have published only self. Widen active or
	// missing placements immediately; an orphan is first reclaimed with its
	// existing valid seal and the periodic recipient reconciler widens it once
	// peers will accept owner-authorized PUTs again.
	if spec.ShouldRecreateOnFailover() && (!placed || !placement.IsOrphaned()) &&
		len(nonSelfRecipients(recipients, selfID)) < s.SecretRecipientBackupCount() {
		if replacements := s.selectReplacementRecipients(sb.ID, selfID, s.SecretRecipientBackupCount()); len(nonSelfRecipients(replacements, selfID)) > len(nonSelfRecipients(recipients, selfID)) {
			recipients = replacements
		}
	}

	if local != nil && sameStringSlice(secretspkg.NormalizeRecipients(local.Recipients), secretspkg.NormalizeRecipients(recipients)) {
		return cluster.PlacementSecrets{
			Ref: local.Ref, Version: local.Version, Recipients: append([]string(nil), local.Recipients...),
			IncarnationID: incarnationID, SealGeneration: local.SealGeneration,
		}, nil
	}
	return s.sealAndDistributeForIncarnation(ctx, sb.ID, spec, recipients, incarnationID)
}

func (s *Service) specFromSandbox(ctx context.Context, sb *models.Sandbox) (*models.CreateSandboxRequest, error) {
	if sb == nil {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	spec := &models.CreateSandboxRequest{
		Image:              sb.Image,
		CPU:                sb.CPU,
		MemoryMB:           sb.MemoryMB,
		DiskGB:             sb.DiskGB,
		Env:                sb.Env,
		OSUser:             sb.OSUser,
		NetworkBlockAll:    sb.NetworkBlockAll,
		NetworkAllowOut:    sb.NetworkAllowOut,
		NetworkDenyOut:     sb.NetworkDenyOut,
		NetworkEgressMode:  sb.NetworkEgressMode,
		NetworkEgressRules: sb.NetworkEgressRules,
		AllowPublicTraffic: sb.AllowPublicTraffic,
		ContainerCommand:   sb.ContainerCommand,
		Runtime:            sb.Runtime,
		GPUs:               sb.GPUs,
		Failover:           sb.Failover,
		TemplateID:         sb.TemplateID,
		OverlaySizeGB:      sb.OverlaySizeGB,
	}
	// The row stores the effective allow list; a replay needs the inline
	// list and the references, so profile changes keep reaching it.
	if s.store != nil {
		profiles, err := s.store.GetSandboxEgressProfiles(ctx, sb.ID)
		if err != nil {
			return nil, fmt.Errorf("load egress profiles for ownership replay %s: %w", sb.ID, err)
		}
		if st, err := s.store.GetEgressState(ctx, sb.ID); err == nil {
			spec.EgressWithheldEnv = st.Withheld
		}
		if len(profiles.Refs) > 0 {
			// Profiles and block-all are exclusive; a block-all row with
			// references is a replay held until its profiles resolve.
			spec.NetworkBlockAll = false
			spec.NetworkAllowOut = profiles.Inline
			for _, r := range profiles.Refs {
				spec.EgressProfiles = append(spec.EgressProfiles, r.Name)
			}
		}
	}
	lc := sb.Lifecycle
	spec.Lifecycle = &lc
	if isStoppedFirecrackerSnapshotRow(sb) {
		spec.Failover = nil
	}

	auth, err := s.UnsealRegistry(ctx, sb.ID, sb.RegistryAuthSealed)
	if err != nil {
		return nil, fmt.Errorf("unseal registry auth for ownership replay %s: %w", sb.ID, err)
	}
	spec.Registry = auth
	if s.store != nil && s.dataRing() != nil {
		mounts, err := s.loadMounts(ctx, sb.ID)
		if err != nil {
			return nil, fmt.Errorf("load mounts for ownership replay %s: %w", sb.ID, err)
		} else if len(mounts) > 0 {
			spec.Mounts = mounts
		}
		if env, envErr := s.loadEnv(ctx, sb.ID, sb.AuditIncarnationID); envErr != nil {
			return nil, fmt.Errorf("load environment for ownership replay %s: %w", sb.ID, envErr)
		} else if len(env) > 0 {
			spec.Env = env
		}
	}
	return spec, nil
}

// isStoppedFirecrackerSnapshotRow reports a stopped Firecracker sandbox,
// on either backend: no VM runs, and what Start needs (a KVM memory
// snapshot, or a Nitro VM's kept disk) is only on this node's disk. It is
// every row reconcile keeps with no VM (reconcileKeepsUnlistedFirecracker):
// a move's import that an older build left in error after a failed start
// is such a sandbox too. The periodic replay looks only at these among the
// rows with no VM, and it is the one path that settles a row whose
// placement is deleted; a row it skipped kept its disk for good.
func isStoppedFirecrackerSnapshotRow(sb *models.Sandbox) bool {
	return sb != nil && models.IsFirecracker(sb.Runtime) && reconcileKeepsUnlistedFirecracker(sb)
}

func clusterPortsFromSandbox(sb *models.Sandbox) map[int]cluster.ExposedPortRoute {
	if sb == nil || len(sb.ExposedPorts) == 0 {
		return nil
	}
	out := make(map[int]cluster.ExposedPortRoute, len(sb.ExposedPorts))
	for _, p := range sb.ExposedPorts {
		if p.Port <= 0 {
			continue
		}
		out[p.Port] = cluster.ExposedPortRoute{
			Protocol:   p.Protocol,
			HostPort:   p.HostPort,
			PublicURL:  p.PublicURL,
			Visibility: p.Visibility,
		}
	}
	return out
}
