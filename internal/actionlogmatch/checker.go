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
	PendingCellCommands(ctx context.Context, receivedBy time.Time, afterID int64, limit int) ([]store.CellCommandRecord, error)
	DecideCellCommand(ctx context.Context, id int64, state string, seq uint64, at time.Time) (bool, error)
	PendingCellCommandStats(ctx context.Context) (int, time.Time, error)
	PruneCellCommands(ctx context.Context, cutoff time.Time) (int64, error)
}

// Asker asks the gateways about calls: on a gateway its own Answer first,
// then the other gateways (cluster Agent.MatchActionLogCallsAfter); on a
// worker the gateways (Agent.MatchActionLogCalls).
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
	// after is the last record id the previous pass read when it read a
	// full page: the next pass reads on from there, and a short page
	// starts again from the first.
	after int64
}

// NewChecker is a Checker over st that asks with ask.
func NewChecker(st CheckStore, ask Asker, logger *slog.Logger) *Checker {
	if logger == nil {
		logger = slog.Default()
	}
	return &Checker{store: st, ask: ask, logger: logger, Now: time.Now, every: 30 * time.Second, keep: GiveUp}
}

// Why a record is unlogged, in its log line.
const (
	whyNoCall      = "the command named no call, though every server sends one"
	whyUntimedCall = "the call names no start time, though every server makes timed calls"
	whyCallLater   = "the call began after the command came"
	whyCallStale   = "the call began more than an hour before a command its request sends at once"
	whyCallTooOld  = "the call began longer before the rollout step than any rollout runs on its own"
	whyOtherRoute  = "the call is logged, but as a call that makes no such command"
	whyNoEvent     = "a gateway that read every event from before the call to after the command found none for it"
	whyLostByAll   = "every gateway lost the call from its index after it began, though one indexed the cell before it"
)

// Pass decides up to ActionLogMatchMax records older than Grace, a page
// after the last one it read (CheckStore.PendingCellCommands), so the
// records no gateway can answer for yet never hold back newer ones.
//
// The node first checks what the cell sent against itself (precheck): a
// command with no call is unlogged when every server sends one and
// unverified when not; a call with no start time is unlogged when every
// server makes timed calls; a call that began after the command, more
// than callLookback before a command that is not a rollout step, or more
// than MaxCallAge before a rollout step, is unlogged. The rest
// are asked about: found is matched and missing is unlogged. Uncovered,
// from every gateway that answered, is unverified, unless one of their
// indexes started before the call (IndexStartUnixMilli) and none holds it
// now: unlogged, since the cell's log was indexed when the call began
// and every gateway lost it since (lostByAll). An unknown answer waits
// for the next pass, up to GiveUp.
func (c *Checker) Pass(ctx context.Context) error {
	now := c.Now()
	defer c.publishPending(ctx, now)
	if now.Sub(c.lastPrune) >= time.Hour {
		if _, err := c.store.PruneCellCommands(ctx, now.Add(-c.keep)); err != nil {
			return err
		}
		c.lastPrune = now
	}
	recs, err := c.store.PendingCellCommands(ctx, now.Add(-Grace), c.after, cluster.ActionLogMatchMax)
	if err != nil {
		return err
	}
	c.after = 0
	if len(recs) == cluster.ActionLogMatchMax {
		c.after = recs[len(recs)-1].ID
	}
	var asked []store.CellCommandRecord
	var calls []cluster.ActionLogMatchQuery
	for _, r := range recs {
		if state, why, ok := precheck(r); ok {
			if err := c.decide(ctx, r, state, 0, now, why); err != nil {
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
				if derr := c.decide(ctx, r, store.CellCommandUnverified, 0, now, ""); derr != nil {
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
			err = c.decide(ctx, r, store.CellCommandMatched, a.Seq, now, "")
		case cluster.ActionLogMatchMissing:
			why, extra := whyNoEvent, []any(nil)
			if a.Route != "" {
				why, extra = whyOtherRoute, []any{"event_route", a.Route, "event_seq", a.Seq}
			}
			err = c.decide(ctx, r, store.CellCommandUnlogged, 0, now, why, extra...)
		case cluster.ActionLogMatchUncovered:
			if lostByAll(r, a) {
				err = c.decide(ctx, r, store.CellCommandUnlogged, 0, now, whyLostByAll,
					"index_start", time.UnixMilli(a.IndexStartUnixMilli).UTC().Format(time.RFC3339))
			} else {
				err = c.decide(ctx, r, store.CellCommandUnverified, 0, now, "")
			}
		default:
			if now.Sub(r.ReceivedAt) >= GiveUp {
				err = c.decide(ctx, r, store.CellCommandUnverified, 0, now, "")
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// precheck decides r from the node's own record, before any gateway is
// asked: ok with the state and why, or not ok, to ask.
func precheck(r store.CellCommandRecord) (string, string, bool) {
	if r.CallID == "" {
		if r.ExpectCall {
			return store.CellCommandUnlogged, whyNoCall, true
		}
		return store.CellCommandUnverified, "", true
	}
	began, timed := cluster.ActionLogCallTime(r.CallID)
	switch {
	case !timed && r.ExpectTimedCall:
		return store.CellCommandUnlogged, whyUntimedCall, true
	case !timed:
		return "", "", false
	case began.After(r.ReceivedAt.Add(Slack)):
		return store.CellCommandUnlogged, whyCallLater, true
	case r.Route != rolloutStepRoute && began.Before(r.ReceivedAt.Add(-callLookback)):
		return store.CellCommandUnlogged, whyCallStale, true
	case began.Before(r.ReceivedAt.Add(-MaxCallAge)):
		return store.CellCommandUnlogged, whyCallTooOld, true
	}
	return "", "", false
}

// lostByAll reports whether a, uncovered from every gateway that answered,
// is a contradiction: the oldest of their indexes started (restarts not
// counted) by the time it had to reach back to for r's call (callSince),
// so it once held the call's event, and now no gateway covers it. Only a
// restart of every index since the call explains that (a gap marker, a
// jump the export could not fill, a lost write), and the cell causes most
// of those. The prune raises the start too, so a call older than the
// index keeps is never one.
func lostByAll(r store.CellCommandRecord, a cluster.ActionLogMatchAnswer) bool {
	if a.IndexStartUnixMilli <= 0 {
		return false
	}
	since, ok := callSince(r.CallID, r.Route, r.ReceivedAt)
	return ok && !time.UnixMilli(a.IndexStartUnixMilli).After(since)
}

// decide records the outcome of r, and counts and logs one the cell left
// out of its log (with why and its extra log fields) or one no gateway
// can check.
func (c *Checker) decide(ctx context.Context, r store.CellCommandRecord, state string, seq uint64, now time.Time, why string, extra ...any) error {
	changed, err := c.store.DecideCellCommand(ctx, r.ID, state, seq, now)
	if err != nil || !changed {
		return err
	}
	fields := []any{"route", r.Route, "target", r.Target, "call_id", r.CallID, "received", r.ReceivedAt.UTC().Format(time.RFC3339)}
	switch state {
	case store.CellCommandUnlogged:
		unloggedTotal.Add(1)
		c.logger.Error("action-log match: the cell ran a command on this node that its action log does not show",
			append(append(fields, "why", why), extra...)...)
	case store.CellCommandUnverified:
		unverifiedTotal.Add(1)
		c.logger.Warn("action-log match: nothing can check a command the cell ran on this node", fields...)
	}
	return nil
}

// publishPending sets the pending gauges: how many records wait, and how
// long the oldest has.
func (c *Checker) publishPending(ctx context.Context, now time.Time) {
	n, oldest, err := c.store.PendingCellCommandStats(ctx)
	if err != nil {
		return
	}
	pendingGauge.Set(int64(n))
	age := int64(0)
	if !oldest.IsZero() {
		age = max(int64(now.Sub(oldest)/time.Second), 0)
	}
	oldestPendingSeconds.Set(age)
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
