package actionlogmatch

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
)

// CheckStore is a node's command records, as the Checker reads and
// decides them.
type CheckStore interface {
	PendingCellCommands(ctx context.Context, receivedBy time.Time, limit int) ([]store.CellCommandRecord, error)
	DecideCellCommand(ctx context.Context, id int64, state string, seq uint64, at time.Time) (bool, error)
	PendingCellCommandCount(ctx context.Context) (int, error)
	PruneCellCommands(ctx context.Context, cutoff time.Time) (int64, error)
}

// Asker asks a gateway about calls: the gateway's own Answer on a gateway,
// cluster Agent.MatchActionLogCalls on a worker.
type Asker func(ctx context.Context, calls []cluster.ActionLogMatchQuery) ([]cluster.ActionLogMatchAnswer, error)

// Checker decides a node's pending command records.
type Checker struct {
	store  CheckStore
	ask    Asker
	logger *slog.Logger
	// Now is the clock: time.Now, unless a test sets another before Run.
	Now   func() time.Time
	every time.Duration
	// keep is how long a matched or unverified record stays.
	keep      time.Duration
	lastPrune time.Time
}

// NewChecker is a Checker over st that asks with ask.
func NewChecker(st CheckStore, ask Asker, logger *slog.Logger) *Checker {
	if logger == nil {
		logger = slog.Default()
	}
	return &Checker{store: st, ask: ask, logger: logger, Now: time.Now, every: 30 * time.Second, keep: GiveUp}
}

// Pass decides the records older than Grace, up to ActionLogMatchMax.
// A command that named no call is decided here: unlogged when every server
// sends one (a gap the cell made), unverified when not (an older cell).
// The rest are asked about. found is matched and missing is unlogged; an
// unknown answer waits for the next pass, up to GiveUp.
func (c *Checker) Pass(ctx context.Context) error {
	now := c.Now()
	defer c.publishPending(ctx)
	if now.Sub(c.lastPrune) >= time.Hour {
		if _, err := c.store.PruneCellCommands(ctx, now.Add(-c.keep)); err != nil {
			return err
		}
		c.lastPrune = now
	}
	recs, err := c.store.PendingCellCommands(ctx, now.Add(-Grace), cluster.ActionLogMatchMax)
	if err != nil {
		return err
	}
	var asked []store.CellCommandRecord
	var calls []cluster.ActionLogMatchQuery
	for _, r := range recs {
		if r.CallID == "" {
			state := store.CellCommandUnverified
			if r.ExpectCall {
				state = store.CellCommandUnlogged
			}
			if err := c.decide(ctx, r, state, 0, now); err != nil {
				return err
			}
			continue
		}
		asked = append(asked, r)
		calls = append(calls, cluster.ActionLogMatchQuery{CallID: r.CallID, Route: r.Route, ReceivedUnixMilli: r.ReceivedAt.UnixMilli()})
	}
	if len(calls) == 0 {
		return nil
	}
	answers, err := c.ask(ctx, calls)
	if err != nil {
		// No gateway could say (none runs the export, or none answers):
		// a record that waited GiveUp is unverified all the same.
		for _, r := range asked {
			if now.Sub(r.ReceivedAt) >= GiveUp {
				if derr := c.decide(ctx, r, store.CellCommandUnverified, 0, now); derr != nil {
					return derr
				}
			}
		}
		return err
	}
	if len(answers) != len(calls) {
		return errors.New("action-log match: the gateway's answer does not fit the question")
	}
	for i, a := range answers {
		r := asked[i]
		if a.CallID != r.CallID {
			return errors.New("action-log match: the gateway's answer does not fit the question")
		}
		switch a.State {
		case cluster.ActionLogMatchFound:
			err = c.decide(ctx, r, store.CellCommandMatched, a.Seq, now)
		case cluster.ActionLogMatchMissing:
			var why []any
			if a.Route != "" {
				// The call is logged, but as a call of another kind.
				why = []any{"event_route", a.Route, "event_seq", a.Seq}
			}
			err = c.decide(ctx, r, store.CellCommandUnlogged, 0, now, why...)
		default:
			if now.Sub(r.ReceivedAt) >= GiveUp {
				err = c.decide(ctx, r, store.CellCommandUnverified, 0, now)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// decide records the outcome of r, and counts and logs one the cell left
// out of its log, with why's extra log fields.
func (c *Checker) decide(ctx context.Context, r store.CellCommandRecord, state string, seq uint64, now time.Time, why ...any) error {
	changed, err := c.store.DecideCellCommand(ctx, r.ID, state, seq, now)
	if err != nil || !changed {
		return err
	}
	switch state {
	case store.CellCommandUnlogged:
		unloggedTotal.Add(1)
		c.logger.Error("action-log match: the cell ran a command on this node that its action log does not show",
			append([]any{"route", r.Route, "target", r.Target, "call_id", r.CallID, "received", r.ReceivedAt.UTC().Format(time.RFC3339)}, why...)...)
	case store.CellCommandUnverified:
		unverifiedTotal.Add(1)
	}
	return nil
}

func (c *Checker) publishPending(ctx context.Context) {
	if n, err := c.store.PendingCellCommandCount(ctx); err == nil {
		pendingGauge.Set(int64(n))
	}
}

// Run passes every 30 s until ctx ends. A failed pass is counted and
// logged once for each new error.
func (c *Checker) Run(ctx context.Context) {
	t := time.NewTicker(c.every)
	defer t.Stop()
	last := ""
	for {
		if err := c.Pass(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			checkFailuresTotal.Add(1)
			if err.Error() != last {
				c.logger.Warn("action-log match: check failed; the records wait for the next pass", "err", err)
			}
			last = err.Error()
		} else {
			last = ""
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
