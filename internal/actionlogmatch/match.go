// Package actionlogmatch is the second record of Aerol's action log on a
// remote cell (plans/managed-sandbox-plane.md Phase 4g, O2 / CEO-D15; gap
// row R2b). The cell writes the log, so a changed cell could leave an
// event out, and the log alone would never show it. So each customer node
// records every command the cell made it run (Recorder), and a Checker
// asks a gateway, after a grace time, whether the log holds an event for
// the admin call each command named (internal/cluster
// action_log_command_call.go). A gateway answers from the call ids its
// exporter wrote (Answer). A command whose call is in no event, once the
// gateway has read past it, raises SandboxdActionLogCommandUnlogged.
//
// What it cannot see: an admin action that never reaches a customer node
// (only the cell records those), and an event that fell in a gap marker
// (SandboxdActionLogGap fires for that first).
package actionlogmatch

import (
	"context"
	"expvar"
	"net/http"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

const (
	// Grace is how long a command waits before it is checked: the
	// exporter's pass every 5 s and a confirm cycle fit well inside it.
	Grace = 5 * time.Minute
	// Slack covers the clocks of the node and the gateway, and the Raft
	// commit of the command's event: a gateway says missing only once it
	// read the cell to its end this long after the command.
	Slack = 2 * time.Minute
	// rolloutLookback is how far before a rollout's step its event can be:
	// the step names the rollout's start call, and a held rollout waits for
	// its operator. A shorter lookback answers unknown, never missing.
	rolloutLookback = 7 * 24 * time.Hour
	// callLookback is the same for the other commands: each names the call
	// of the admin request that sends it, whose intent event is written just
	// before.
	callLookback = time.Hour
	// GiveUp is when a command no gateway could answer for is unverified.
	GiveUp = 30 * 24 * time.Hour
)

// The command routes a cell sends a customer node (internal/routetable's
// command rows, the writes).
const (
	// rolloutStepRoute's call is the rollout command that last moved the
	// rollout by hand (RolloutRecord.Call).
	rolloutStepRoute = "POST " + cluster.PublicNodesPath + "{id}" + cluster.NodeUpgradeStepSuffix
	moveRoute        = "POST " + cluster.PublicNodesPath + "{id}" + cluster.MoveSuffix
	prepareRoute     = "POST " + cluster.PublicInternalUpgradePreparePath
	restoreHoldRoute = "POST " + cluster.PublicNodesPath + "{id}" + cluster.RestoreHoldActionSuffix
)

// makers is, for each command route, the admin routes whose call can send
// it: the route its event carries (the edge sets it from the admin
// request's pattern, pkg/api newActionLogCall). A command whose call is on
// any other route is not explained by that call: a changed cell that
// reuses a logged call's id for a command of another kind is caught.
var makers = map[string][]string{
	// A rollout's step carries the call of the rollout command that last
	// moved the rollout by hand (rollout_action_log.go).
	rolloutStepRoute: {
		"POST " + upgradewire.ClusterUpgradePath, "POST " + upgradewire.ClusterUpgradeStopPath,
		"POST " + upgradewire.ClusterUpgradeResumePath, "POST " + upgradewire.ClusterUpgradeRollbackPath,
		"POST " + upgradewire.ClusterUpgradeFinalizePath,
	},
	// Every move action, a converted or audited one included, comes from an
	// evacuate (Cluster.EvacuateNode).
	moveRoute: {"POST " + cluster.PublicNodesPath + "{id}/evacuate"},
	// The pre-step is sent only by the admin's prepare of that node.
	prepareRoute: {"POST " + cluster.PublicNodesPath + "{id}" + upgradewire.ClusterNodeUpgradePrepareSuffix},
	// A hold's view, keep and delete come from aerolvm unplaced keep|delete.
	restoreHoldRoute: {"POST /v1/cluster/unplaced/keep", "POST /v1/cluster/unplaced/delete"},
}

// madeBy reports whether an admin call on eventRoute can send a command on
// commandRoute. A command route with no makers is explained by no call.
func madeBy(commandRoute, eventRoute string) bool {
	for _, r := range makers[commandRoute] {
		if r == eventRoute {
			return true
		}
	}
	return false
}

var (
	recordedTotal       = expvar.NewInt("aerolvm_action_log_commands_recorded_total")
	recordFailuresTotal = expvar.NewInt("aerolvm_action_log_command_record_failures_total")
	unloggedTotal       = expvar.NewInt("aerolvm_action_log_commands_unlogged_total")
	unverifiedTotal     = expvar.NewInt("aerolvm_action_log_commands_unverified_total")
	pendingGauge        = expvar.NewInt("aerolvm_action_log_commands_pending")
	checkFailuresTotal  = expvar.NewInt("aerolvm_action_log_command_check_failures_total")
)

// lookback is how far before the command its event can be.
func lookback(route string) time.Duration {
	if route == rolloutStepRoute {
		return rolloutLookback
	}
	return callLookback
}

// IndexReader is the gateway's index of the call ids its exporter wrote
// (store action_log_commands.go).
type IndexReader interface {
	ActionLogCallsIndexed(ctx context.Context, callIDs []string) (map[string]store.ActionLogCallIndexEntry, error)
	ActionLogIndexStateNow(ctx context.Context) (store.ActionLogIndexState, bool, error)
}

// ErrNoIndex is a gateway that has indexed nothing yet: it runs no
// exporter, or has not finished a pass.
var ErrNoIndex = errNoIndex{}

type errNoIndex struct{}

func (errNoIndex) Error() string {
	return "action-log match: this gateway holds no index of the action log yet"
}

// Answer is a gateway's answer for calls. A call is found when an event
// the gateway exported carries it on a route that makes the command's kind
// (makers). An event that carries it on another route makes it missing at
// once: every event of one call names the same route, so no event of the
// right kind carries it. With no event, it is missing only when the index
// reaches back past the command's lookback and the gateway read the cell to
// its end Slack after the command: the event, written before the command
// was sent, would be in the index by then. Anything else is unknown.
//
// The time of the event is not matched to the time of the command (see
// the PR's "Not in this PR"): a changed cell could still send a second
// command of the same kind under a call it logged once.
func Answer(ctx context.Context, idx IndexReader, calls []cluster.ActionLogMatchQuery) ([]cluster.ActionLogMatchAnswer, error) {
	st, ok, err := idx.ActionLogIndexStateNow(ctx)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNoIndex
	}
	ids := make([]string, 0, len(calls))
	for _, q := range calls {
		if q.CallID != "" {
			ids = append(ids, q.CallID)
		}
	}
	found, err := idx.ActionLogCallsIndexed(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make([]cluster.ActionLogMatchAnswer, len(calls))
	for i, q := range calls {
		out[i] = cluster.ActionLogMatchAnswer{CallID: q.CallID, State: cluster.ActionLogMatchUnknown}
		if q.CallID == "" {
			continue
		}
		if e, ok := found[q.CallID]; ok {
			out[i].Seq, out[i].Route = e.Seq, e.Route
			out[i].State = cluster.ActionLogMatchMissing
			if madeBy(q.Route, e.Route) {
				out[i].State = cluster.ActionLogMatchFound
			}
			continue
		}
		received := time.UnixMilli(q.ReceivedUnixMilli)
		if !st.CoveredSince.After(received.Add(-lookback(q.Route))) && !st.CaughtUpAt.Before(received.Add(Slack)) {
			out[i].State = cluster.ActionLogMatchMissing
		}
	}
	return out, nil
}

// RecordStore keeps a node's command records.
type RecordStore interface {
	RecordCellCommand(ctx context.Context, r store.CellCommandRecord) (int64, error)
}

// Recorder records the commands the cell sends this node.
type Recorder struct {
	store RecordStore
	// expect reports whether every server sends the call on its commands
	// (cluster Agent.CommandCallsStamped).
	expect func() bool
	now    func() time.Time
	warn   func(msg string, args ...any)
}

// NewRecorder is a Recorder over st.
func NewRecorder(st RecordStore, expect func() bool, warn func(msg string, args ...any)) *Recorder {
	return &Recorder{store: st, expect: expect, now: time.Now, warn: warn}
}

// Record keeps r, a command on route that the cell sent: every method but
// a read. It never refuses the command: a node that cannot write its
// record still runs what its cell asks, and counts the failure
// (aerolvm_action_log_command_record_failures_total).
//
// The call is taken only when fromServer: the caller's certificate is a
// cell server's (pkg/api's wall says so). X-Cluster-* headers pass the
// API's guard from any live peer (clusterControlHeaderGuard), so a call
// from any other caller would be one nobody vouches for. The command is
// then kept with no call, which every server at version 53 would have
// sent, so it pages.
//
// A server's command that says it runs for no call (cluster.ActionLogNoCall)
// is expected to carry one even while this node still sees a server at
// the version before: the server says so only once the cell's active
// version is at 53. From anyone else the mark counts for nothing.
func (rc *Recorder) Record(r *http.Request, route string, fromServer bool) {
	if rc == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return
	}
	rec := store.CellCommandRecord{Route: route, Target: r.URL.Path, ReceivedAt: rc.now(), ExpectCall: rc.expect()}
	if fromServer {
		if call := cluster.ActionLogCallFromHeader(r.Header); call != nil {
			rec.CallID = cluster.ActionLogEventCallID(call.ID)
		} else if cluster.ActionLogNoCallFromHeader(r.Header) {
			rec.ExpectCall = true
		}
	}
	if _, err := rc.store.RecordCellCommand(r.Context(), rec); err != nil {
		recordFailuresTotal.Add(1)
		rc.warn("action-log match: the cell's command is not recorded", "route", route, "call_id", rec.CallID, "err", err)
		return
	}
	recordedTotal.Add(1)
}
