package clustercreate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// OverlapPhase names which step failed on the overlapped reserved-path create.
// Handlers use errors.As(*OverlapFailure) to map to the right HTTP status.
const (
	OverlapPhaseCreate  = "create"
	OverlapPhaseSeal    = "seal"
	OverlapPhasePromote = "promote"
)

// overlapCommitTimeout bounds the seal (concurrent with the create) and,
// separately, the promote that runs after the create+seal join. A var so tests
// can shrink it.
var overlapCommitTimeout = 5 * time.Second

// OverlapFailure is returned when the create leg, seal leg, or the post-join
// promote fails. Retract has already been attempted; the handler should
// surface Err (not invent a new shape). Phase distinguishes create vs seal vs
// promote for status mapping.
type OverlapFailure struct {
	Phase string
	Err   error
}

func (f *OverlapFailure) Error() string {
	if f == nil || f.Err == nil {
		return "clustercreate: overlap failure"
	}
	return f.Err.Error()
}

func (f *OverlapFailure) Unwrap() error {
	if f == nil {
		return nil
	}
	return f.Err
}

// OverlapOptions configures reserved-path create∥seal.
type OverlapOptions struct {
	// PromoteWithSpec includes the redacted create request in RecordPlacement.
	// v1 always wants true; Daytona/E2B facades pass true; helpers that rely
	// on the reservation-held spec pass false.
	PromoteWithSpec bool
	Timing          *createtiming.CreateTiming
}

type createLegResult struct {
	resp *models.CreateSandboxResponse
	err  error
}

type sealLegResult struct {
	secrets cluster.PlacementSecrets
	err     error
}

// OverlapCreateAndPromote runs CreateSandboxWithID in parallel with
// SealAndDistribute (the seal), joins both, and only then
// promotes via RecordPlacement
// (plans/warm-create-latency-tier1.5-seal-promote-overlap.md).
//
// Promote is deliberately NOT overlapped with the create. The FSM releases
// the pending-reservation accounting on opPlace, and that accounting is what
// ClusterCreateMaxPendingPerWorker backpressure and SelectPlacement's
// double-booking guard count — promoting early would uncharge an in-flight
// local create. It is also what keeps the placement invisible to the owner
// watcher, which would otherwise start a concurrent recreate of a
// failover-enabled sandbox whose local create outlives one 5s watcher tick.
// The row must stay Reserved until the local create has succeeded.
//
// Reserved path only — reservationID must be non-empty. The local-image
// CreateSandbox path (no ID) stays sequential at the call site.
func OverlapCreateAndPromote(
	ctx context.Context,
	svc *service.Service,
	logger *slog.Logger,
	req models.CreateSandboxRequest,
	reservationID string,
	opts OverlapOptions,
) (*models.CreateSandboxResponse, error) {
	reservationID = strings.TrimSpace(reservationID)
	if reservationID == "" {
		return nil, errors.New("clustercreate: OverlapCreateAndPromote requires reservationID")
	}
	if svc == nil {
		return nil, errors.New("clustercreate: service is nil")
	}
	if !svc.ClusterEnabled() {
		return svc.CreateSandboxWithID(ctx, req, reservationID)
	}
	c := svc.Cluster()
	if c == nil {
		return svc.CreateSandboxWithID(ctx, req, reservationID)
	}

	// One create of an id runs on this node at a time, from here through the
	// promote or the retract (service create_lease.go). A failed leg retracts
	// the reservation and destroys the sandbox under its id, so a second
	// create of the id running alongside — an Idempotency-Key retry routed
	// here while the first is still pulling its image — would, on failing,
	// tear down the first. It waits instead, bounded by ctx and the create
	// timeout, and then sees what the first left. A different request under
	// the key is refused at once, before the replay below and before either
	// leg. The create leg's CreateSandboxWithID joins this lease.
	ctx, release, err := svc.BeginSandboxCreate(ctx, reservationID, req.CreateRequestDigests)
	if err != nil {
		return nil, err
	}
	defer release()

	// Idempotent replay: if a sandbox already exists locally under this id, the
	// create + promote already happened. This path is reached when an
	// Idempotency-Key retry (or a lost-ack retry) hits the reservation-conflict
	// replay in Prepare, which routes the retry back here with the existing id
	// once the sandbox is already Placed, and when a retry waited above for
	// the create it repeats. Re-binding its (now consumed) reservation would
	// fail with "reserved placement is no longer authoritative", so return
	// the existing sandbox instead. The id is owner-namespaced for derived
	// keys, so GetSandbox only matches the caller's own sandbox; when nothing
	// is here yet this create runs the normal create+promote below, and when
	// the create it waited for failed, its retract already cancelled the
	// reservation, so the binding below answers ErrReservedPlacementGone
	// (503): the client's next retry reserves afresh.
	if existing, err := svc.GetSandbox(ctx, reservationID); err == nil && existing != nil {
		if !existing.RollbackPending {
			return &models.CreateSandboxResponse{Sandbox: *existing, Replayed: true}, nil
		}
		// The create it would replay failed and its rollback has not
		// finished (service rollback_pending.go). Finish it now, once, under
		// this create's lease; on failure answer ErrCreateRollbackPending
		// (503) and leave it to reconcile. On success the binding below
		// decides: the failed create's own reservation went with its destroy
		// (its lifetime's secrets are tombed and cannot be reused), so this
		// retry answers ErrReservedPlacementGone (503, "retry to create
		// afresh") as after any finished rollback; a newer reservation of
		// the id, made by the edge after the old one expired, binds and the
		// create runs now.
		if err := svc.FinishRollbackPending(ctx, reservationID); err != nil {
			return nil, err
		}
	}

	// Platform volumes: the seal and the promoted spec need concrete
	// MountSpecs (a failover recreate has no caller identity to scope the
	// tenant, and S3 keys must land in the sealed bag), but the create leg
	// must keep the bare references. Its resolvePlatformVolumes is what makes
	// a first-use volume's row under the tenant quota, records the attachment
	// that stops an in-use volume being deleted, and removes the row again if
	// the create fails. Resolving req in place here (as the callers used to)
	// 404'd every first-use volume and skipped the attachment, so resolve a
	// copy with its own Mounts array: the create leg appends to req.Mounts
	// while the seal leg reads this one.
	replicated := req
	if len(req.PlatformVolumes) > 0 {
		replicated.Mounts = slices.Clone(req.Mounts)
		if err := svc.ResolvePlatformVolumesForReplication(ctx, &replicated); err != nil {
			// Nothing local has started; release only the reservation.
			cancelReservation(context.Background(), c, logger, reservationID)
			return nil, err
		}
	}

	// commitCtx is derived from the request so an overall deadline still
	// bounds seal+promote, but we NEVER treat cancelling it as cleanup: a
	// Raft apply can fail client-side and still land in the FSM (§2.2).
	commitCtx, commitCancel := context.WithTimeout(ctx, overlapCommitTimeout)
	defer commitCancel()
	sealStart := time.Now()
	binding, reservedUntil, bindingErr := svc.ReservedSecretBindingAndExpiry(commitCtx, reservationID)
	if bindingErr != nil {
		if opts.Timing != nil {
			opts.Timing.RecordStage("cluster_seal", time.Since(sealStart))
		}
		// No local side effect has started. Release only this reservation; its
		// incarnation-fenced CancelReservation implementation makes a delayed
		// cleanup harmless after ID reuse. A reservation this node does not
		// hold (gone, expired, another node's) is not this request's to
		// cancel: CancelReservation cancels whatever reservation of the id is
		// current, and after a retry waited out a failed create of the id
		// that may already be the client's next retry's.
		if !errors.Is(bindingErr, service.ErrReservedPlacementGone) {
			if err := c.CancelReservation(commitCtx, reservationID); err != nil && logger != nil {
				logger.Warn("cluster: cancel reservation after binding failure",
					"sandbox_id", reservationID, "err", err)
			}
		}
		return nil, &OverlapFailure{Phase: OverlapPhaseSeal, Err: bindingErr}
	}
	// The create leg can outlast the reservation (a cold pull). The renew
	// loop keeps the row while the legs run, and a lost reservation stops
	// the create leg (reservation_renew.go). The seal leg is bounded by
	// commitCtx, far below the first renew.
	legsCtx, stopLegs := context.WithCancelCause(ctx)
	defer stopLegs(nil)
	stopRenew := holdReservation(ctx, c, logger, reservationID, binding.IncarnationID, reservationHeldUntil(reservedUntil), stopLegs)
	createCtx := secrets.ContextWithIncarnationID(legsCtx, binding.IncarnationID)
	sealCtx := secrets.ContextWithIncarnationID(commitCtx, binding.IncarnationID)

	createCh := make(chan createLegResult, 1)
	sealCh := make(chan sealLegResult, 1)

	// Both legs run in bare goroutines, where a panic is fatal to the whole
	// daemon — net/http's per-request recover does not extend to goroutines
	// the handler spawns. Convert panics to leg failures so the join +
	// retract path runs and the request degrades to an error response, the
	// same blast radius the sequential code had.
	go func() {
		defer func() {
			if r := recover(); r != nil {
				createCh <- createLegResult{err: fmt.Errorf("clustercreate: create leg panicked: %v", r)}
			}
		}()
		start := time.Now()
		resp, err := svc.CreateSandboxWithID(createCtx, req, reservationID)
		if opts.Timing != nil {
			opts.Timing.RecordStage("create_with_id", time.Since(start))
		}
		createCh <- createLegResult{resp: resp, err: err}
	}()

	go func() {
		defer func() {
			if r := recover(); r != nil {
				sealCh <- sealLegResult{err: fmt.Errorf("clustercreate: seal leg panicked: %v", r)}
			}
		}()
		// HA creates: local seal only on this path; async fan-out is off-path
		// (plans/secrets-hardening §3e). cluster_seal timing stays local seal.
		sealed, err := svc.SealAndDistribute(sealCtx, reservationID, replicated, binding.Recipients)
		if opts.Timing != nil {
			opts.Timing.RecordStage("cluster_seal", time.Since(sealStart))
		}
		sealCh <- sealLegResult{secrets: sealed, err: err}
	}()

	cr := <-createCh
	sr := <-sealCh
	if lostErr := stopRenew(); lostErr != nil {
		// Whatever the legs did, the id may be another create's now: no
		// promote, no cancel. The client's retry reserves afresh (503).
		retractLostReservation(context.Background(), svc, logger, reservationID, binding.IncarnationID)
		return nil, &OverlapFailure{Phase: OverlapPhaseCreate, Err: fmt.Errorf("%w: %v", service.ErrReservedPlacementGone, lostErr)}
	}

	if cr.err != nil || sr.err != nil {
		// Promote was never attempted, so the FSM row is still Reserved —
		// CancelReservation is the correct release; no ambiguity to resolve.
		retractReservedCreate(context.Background(), svc, c, logger, reservationID, cr.err)
		if cr.err != nil {
			return nil, &OverlapFailure{Phase: OverlapPhaseCreate, Err: cr.err}
		}
		return nil, &OverlapFailure{Phase: OverlapPhaseSeal, Err: sr.err}
	}
	if cr.resp != nil {
		if sr.secrets.IncarnationID == "" {
			sr.secrets.IncarnationID = cr.resp.Sandbox.AuditIncarnationID
		}
		sr.secrets.OwnerRef = cr.resp.Sandbox.OwnerRef
	}

	// The promote runs only after the create and seal legs have joined, so it
	// must not share the seal's commitCtx: that 5s clock started before the
	// create leg, so a create slower than 5s (a cold image pull or boot) would
	// leave commitCtx already expired and fail the promote with a deadline even
	// though the sandbox is up (B13). Give the promote its own fresh 5s.
	promoteCtx, promoteCancel := context.WithTimeout(ctx, overlapCommitTimeout)
	defer promoteCancel()
	promoteStart := time.Now()
	var promoteErr error
	if opts.PromoteWithSpec {
		redacted := service.RedactClusterSecrets(replicated)
		SetRanRuntime(&redacted, cr.resp)
		promoteErr = c.RecordPlacement(promoteCtx, reservationID, &redacted, sr.secrets)
	} else {
		promoteErr = c.RecordPlacement(promoteCtx, reservationID, nil, sr.secrets)
	}
	if opts.Timing != nil {
		opts.Timing.RecordStage("cluster_promote", time.Since(promoteStart))
	}
	if promoteErr != nil {
		retractFailedPromote(context.Background(), svc, logger, reservationID)
		return nil, &OverlapFailure{Phase: OverlapPhasePromote, Err: promoteErr}
	}
	return cr.resp, nil
}

// retractReservedCreate cleans up after a create- or seal-leg failure, while
// the FSM row is still Reserved. Order matters: DestroySandbox runs FIRST,
// because a local sandbox that outlives its reservation gets re-asserted into
// a fresh placement by ReplayClusterOwnership — resurrecting a create the
// client was told failed. Only after the local truth is gone do we release
// the reservation and the sealed secrets. The original leg error is what the
// caller surfaces; retract failures are operational (metric + log).
//
// Before the destroy, the local row (when the create leg left one) is marked
// rollback-pending: if the destroy cannot finish, the replay skips the row
// and reconcile retries the destroy (markRollbackPending).
func retractReservedCreate(
	ctx context.Context,
	svc *service.Service,
	c cluster.Client,
	logger *slog.Logger,
	sandboxID string,
	createErr error,
) {
	rbCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	result := "ok"
	markRollbackPending(rbCtx, svc, logger, sandboxID)
	destroyErr := svc.DestroySandbox(rbCtx, sandboxID)
	if destroyErr != nil {
		switch {
		case errors.Is(destroyErr, service.ErrClusterFinalizationUnavailable):
			result = "delete_placement_failed"
			if logger != nil {
				logger.Error("cluster: rollback placement finalization failed; local row kept for the reconcile rollback sweep",
					"sandbox_id", sandboxID, "err", destroyErr)
			}
		case createErr == nil:
			// Create succeeded (seal failed) — this destroy failure leaves a
			// live local sandbox that ownership replay can resurrect.
			result = "destroy_failed"
			if logger != nil {
				logger.Error("cluster: rollback destroy after overlap failure failed",
					"sandbox_id", sandboxID, "err", destroyErr)
			}
		case errors.Is(destroyErr, store.ErrNotFound):
			// Create already failed → Destroy sees not-found after the service
			// rolled back its own partial state. This is the expected outcome,
			// not a rollback failure; keep the metric at ok and the log quiet.
			if logger != nil {
				logger.Warn("cluster: best-effort destroy after create failure",
					"sandbox_id", sandboxID, "err", destroyErr)
			}
		default:
			// The create leg failed AND destroy failed for a reason other than
			// not-found — the create's own rollback may have left runtime state
			// behind. The metric must not report ok, or the only rollback
			// failure signal is a Warn log nobody alerts on.
			result = "destroy_failed"
			if logger != nil {
				logger.Error("cluster: rollback destroy after create failure failed",
					"sandbox_id", sandboxID, "err", destroyErr,
					"create_err", errString(createErr))
			}
		}
	}

	// DestroySandbox already removes secrets when it succeeds. A create-leg
	// failure commonly leaves no sandbox row; in that one expected not-found
	// case, clean the independently completed seal against the still-live
	// reservation. Any other destroy failure may mean a live runtime remains,
	// so retain secrets and placement together for reconciliation.
	destroyComplete := destroyErr == nil || (createErr != nil && errors.Is(destroyErr, store.ErrNotFound))
	secretCleanupOK := true
	if destroyComplete && destroyErr != nil {
		if err := svc.DeleteClusterSecretsForAuthoritativePlacement(rbCtx, sandboxID); err != nil {
			secretCleanupOK = false
			if result == "ok" {
				result = "delete_secrets_failed"
			}
			if logger != nil {
				logger.Warn("cluster: DeleteClusterSecrets after overlap failure failed",
					"sandbox_id", sandboxID, "err", err)
			}
		}
	}

	// A successful DestroySandbox already removed the exact self-owned
	// reservation before deleting the local row. Only the expected create-leg
	// not-found case still needs an explicit reservation cancel.
	if c != nil && destroyErr != nil && destroyComplete && secretCleanupOK {
		if err := c.CancelReservation(rbCtx, sandboxID); err != nil {
			if result == "ok" {
				result = "cancel_failed"
			}
			if logger != nil {
				logger.Warn("cluster: cancel reservation after overlap failure failed",
					"sandbox_id", sandboxID, "err", err,
					"create_err", errString(createErr))
			}
		}
	}

	service.RecordPromoteRetract(result)
}

// retractFailedPromote handles a promote that errored after a successful
// create+seal. DestroySandbox performs the owner+incarnation-fenced placement
// delete after runtime/secret finalization and before removing the local row,
// so an ambiguous Raft promote cannot leave a recreatable ghost placement.
//
// A promote that failed because the leader is gone usually means the destroy
// fails too: its fence needs the same leader. So the row is marked
// rollback-pending first (markRollbackPending), and a destroy that cannot
// finish is retried by reconcile instead of the row being published by the
// ownership replay.
func retractFailedPromote(
	ctx context.Context,
	svc *service.Service,
	logger *slog.Logger,
	sandboxID string,
) {
	rbCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	result := "ok"
	markRollbackPending(rbCtx, svc, logger, sandboxID)
	destroyErr := svc.DestroySandbox(rbCtx, sandboxID)
	if destroyErr != nil {
		result = "destroy_failed"
		if errors.Is(destroyErr, service.ErrClusterFinalizationUnavailable) {
			result = "delete_placement_failed"
		}
		if logger != nil {
			logger.Error("cluster: rollback destroy after promote failure failed",
				"sandbox_id", sandboxID, "err", destroyErr)
		}
	}

	service.RecordPromoteRetract(result)
}

// markRollbackPending marks the local row of a failed create before its
// rollback destroys it (plan item C5). Marking first covers both ways the
// destroy can fail to finish: an error (no leader for its fence) and the
// daemon dying before it ends. A failed mark is logged and the destroy runs
// anyway: it is still the primary cleanup.
func markRollbackPending(ctx context.Context, svc *service.Service, logger *slog.Logger, sandboxID string) {
	if err := svc.MarkRollbackPending(ctx, sandboxID); err != nil && logger != nil {
		logger.Error("cluster: could not mark failed create rollback-pending; if its destroy also fails, ownership replay may publish it",
			"sandbox_id", sandboxID, "err", err)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// AsOverlapFailure extracts an OverlapFailure from err, if present.
func AsOverlapFailure(err error) (*OverlapFailure, bool) {
	return errors.AsType[*OverlapFailure](err)
}

// FormatSealError matches the v1 handler's historical seal-fail message.
func FormatSealError(err error) string {
	return fmt.Sprintf("cluster: store secret ref: %v", err)
}

// FormatPromoteError matches the v1 handler's historical promote-fail message.
func FormatPromoteError(err error) string {
	return fmt.Sprintf("cluster: placement commit failed: %v", err)
}
