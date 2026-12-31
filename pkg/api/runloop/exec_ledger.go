package runloop

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The durable row-state policy of the execution ledger moved to
// internal/service (service.ExecOutcome + the ClaimExecLedger/CompleteExecLedger
// family), so any surface can get durable exec dedup (D14). What stays here is
// Runloop-specific: the fingerprint scheme (which bytes identify an execution),
// the wire-error shapes a replay returns, and the restart recovery pass that
// re-attaches a per-execution watcher — the watcher itself lives in
// executions.go and is coupled to Runloop's toolbox sessions.

// recoveryPageRows is one page of the restart pass. The pass walks every page;
// the bound keeps each store read, and each burst of new watchers, small.
const recoveryPageRows = 500

// recoveryBackoff is the first pause between restart-pass attempts; it doubles
// after each failure. recoveryPagePause spaces the pass's pages, so a large
// backlog's watchers start their toolbox reads in waves rather than all at once.
// Variables so tests can shorten them.
var (
	recoveryBackoff   = time.Second
	recoveryPagePause = 50 * time.Millisecond
)

// errExecutionLost answers a read of a lost execution.
var errExecutionLost = errors.New("execution not found: its session ended before its result was recorded")

// lostError answers a read of a lost execution, with why when its outcome
// says (a watcher that gave up, watch_bounds.go).
func lostError(outcome service.ExecOutcome) error {
	if outcome.Reason == "" {
		return errExecutionLost
	}
	return fmt.Errorf("%w: %s", errExecutionLost, outcome.Reason)
}

// lostConflict answers a retry of a lost execution's command id. The command
// may have run, so running it again is the caller's decision.
func lostConflict(outcome service.ExecOutcome) error {
	why := "its devbox restarted or its submission failed"
	if outcome.Reason != "" {
		why = outcome.Reason
	}
	return conflict("this command id's execution was lost before its result was recorded (" + why + "); it may have run, so retry with a new command id")
}

// errRecoveryDeferred: a recovery pass met the watcher caps and left some
// pending rows unwatched. The pass runs again after recoveryCapRetry.
var errRecoveryDeferred = errors.New("runloop execution recovery: the watcher caps are full; some pending executions wait for a slot")

func ledgerKey(devboxID string, ref execRef) string { return resultKey(devboxID, ref.id()) }

// namedLedgerKey keys a named-shell execution by its caller-supplied id: its
// execution id is only known once the toolbox has accepted the command. The
// rln- prefix never parses as an execution id, so recovery skips these rows.
func namedLedgerKey(devboxID, shellName, key string) string {
	return devboxID + "/rln-" + shortHash(devboxID, shellName, key)
}

// claimLedger claims a plain execution's row (the obligation hold).
func (h *handlers) claimLedger(ctx context.Context, fingerprint string) (*models.IdempotentRequestRecord, bool, error) {
	return h.deps.Service.ClaimExecLedger(ctx, fingerprint, false)
}

// claimNamedLedger claims a named execution's row (a lock that lapses).
func (h *handlers) claimNamedLedger(ctx context.Context, fingerprint string) (*models.IdempotentRequestRecord, bool, error) {
	return h.deps.Service.ClaimExecLedger(ctx, fingerprint, true)
}

// releaseLedger drops a claim whose command the toolbox refused, so a retry
// with the same id starts it fresh.
func (h *handlers) releaseLedger(ctx context.Context, fingerprint string) {
	err := h.deps.Service.ReleaseExecLedger(ctx, fingerprint)
	if err != nil && !errors.Is(err, store.ErrNotFound) && h.deps.Logger != nil {
		h.deps.Logger.Warn("runloop execution claim release failed", "claim", fingerprint, "error", err)
	}
}

// completeLedger marks the row ready with target (an encoded outcome, or a
// named execution's id).
func (h *handlers) completeLedger(ctx context.Context, fingerprint, target string) error {
	return h.deps.Service.CompleteExecLedger(ctx, fingerprint, target)
}

// ledgerOutcome returns the recorded outcome of a finished (or lost) plain
// execution. owed reports that its session may still exist (the row is not
// ready yet), so a watcher has to see the cleanup through.
func (h *handlers) ledgerOutcome(ctx context.Context, devboxID string, ref execRef) (outcome service.ExecOutcome, owed, ok bool) {
	if ref.command != "" {
		return service.ExecOutcome{}, false, false
	}
	return h.deps.Service.ExecLedgerOutcome(ctx, ledgerKey(devboxID, ref))
}

// execRecovery re-attaches watchers to the executions a previous process left
// pending. It follows the lazy-bootstrap latch shape
// (Service.EnsureLayer4Ready): done latches once a pass has walked every page,
// mu keeps two triggers from running it twice. after and cutoff let a retried
// pass resume where a failed read stopped it.
type execRecovery struct {
	done   atomic.Bool
	mu     sync.Mutex
	after  string
	cutoff time.Time
	// deferred is how many pending rows the last pass left for the caps.
	deferred atomic.Int64
}

// recoverExecutions starts a watcher for every pending plain execution in the
// ledger, walking it page by page to the end. Its context carries no caller:
// the toolbox and store calls are internal, fleet-wide ones, which is what a
// restart-time sweep needs.
func (h *handlers) recoverExecutions(ctx context.Context) error {
	if h.recovery.done.Load() {
		return nil
	}
	h.recovery.mu.Lock()
	defer h.recovery.mu.Unlock()
	if h.recovery.done.Load() {
		return nil
	}
	if h.recovery.cutoff.IsZero() {
		// Rows claimed from here on belong to requests of this process, which
		// start their own watchers once they have submitted. Watching one
		// earlier could see its session missing only because the request has
		// not created it yet.
		h.recovery.cutoff = time.Now()
	}
	deferred := 0
	for {
		rows, err := h.deps.Service.ListPendingExecLedger(ctx, h.recovery.after, recoveryPageRows)
		if err != nil {
			return err
		}
		for _, row := range rows {
			h.recovery.after = row.Fingerprint
			if !row.CreatedAt.Before(h.recovery.cutoff) {
				continue
			}
			devboxID, execID, ok := strings.Cut(row.Fingerprint, "/")
			if !ok {
				continue
			}
			ref, ok := parseExecID(execID)
			if !ok || ref.command != "" {
				continue // named claims (rln-) are locks the shell owns
			}
			if started, refused := h.startWatcherWith(context.Background(), devboxID, ref, false, true); !started && refused != "" {
				deferred++
			}
		}
		if len(rows) < recoveryPageRows {
			break
		}
		time.Sleep(recoveryPagePause)
	}
	h.recovery.deferred.Store(int64(deferred))
	recoveryDeferred.Set(int64(deferred))
	if deferred > 0 {
		// The caps were full. The rows stay pending in the ledger: the next
		// pass walks them all again, and one that has a watcher by then, or
		// has settled, is passed over.
		h.recovery.after = ""
		return fmt.Errorf("%w (%d deferred)", errRecoveryDeferred, deferred)
	}
	h.recovery.done.Store(true)
	return nil
}

// recoverExecutionsInBackground runs the restart pass off the boot path,
// retrying a failed store read a few times.
func (h *handlers) recoverExecutionsInBackground() {
	backoff, retry := recoveryBackoff, recoveryCapRetry
	go func() {
		logged := int64(-1)
		for attempt := 0; attempt < 5; attempt++ {
			err := h.recoverExecutions(context.Background())
			if err == nil {
				return
			}
			if errors.Is(err, errRecoveryDeferred) {
				// Not a failure: wait for slots, for as long as it takes.
				// Logged when the number waiting changes, not every pass
				// (aerolvm_runloop_exec_recovery_deferred has it always).
				if n := h.recovery.deferred.Load(); n != logged && h.deps.Logger != nil {
					h.deps.Logger.Warn("runloop execution recovery waits for watcher slots", "deferred", n, "retry_in", retry)
					logged = n
				}
				time.Sleep(retry)
				attempt--
				continue
			}
			if h.deps.Logger != nil {
				h.deps.Logger.Warn("runloop execution recovery failed", "attempt", attempt+1, "error", err)
			}
			time.Sleep(backoff)
			backoff *= 2
		}
	}()
}
