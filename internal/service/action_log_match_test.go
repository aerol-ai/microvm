package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/actionlogmatch"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/auditexport"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A remote cell's node runs on a cluster.Agent: the type assertions in
// action_log_match.go find these.
var (
	_ interface{ CommandCallsStamped() bool } = (*cluster.Agent)(nil)
	_ interface{ CommandCallsTimed() bool }   = (*cluster.Agent)(nil)
	_ interface {
		MatchActionLogCallsAfter(context.Context, []cluster.ActionLogMatchQuery, []cluster.ActionLogMatchAnswer) ([]cluster.ActionLogMatchAnswer, error)
	} = (*cluster.Agent)(nil)
)

// matchView is a remote node's cluster: whether the cell stamps its
// commands and times their calls, and the other gateways' answer: found
// at 99 for each call this node's own answer left open.
type matchView struct {
	*cluster.Noop
	stamped, timed bool
	asked          *[]cluster.ActionLogMatchQuery
}

func (v matchView) CommandCallsStamped() bool { return v.stamped }
func (v matchView) CommandCallsTimed() bool   { return v.timed }

func (v matchView) MatchActionLogCallsAfter(_ context.Context, calls []cluster.ActionLogMatchQuery, have []cluster.ActionLogMatchAnswer) ([]cluster.ActionLogMatchAnswer, error) {
	out := make([]cluster.ActionLogMatchAnswer, len(calls))
	for i, q := range calls {
		if have != nil && cluster.ActionLogMatchDecided(have[i].State) {
			out[i] = have[i]
			continue
		}
		*v.asked = append(*v.asked, q)
		out[i] = cluster.ActionLogMatchAnswer{CallID: q.CallID, State: cluster.ActionLogMatchFound, Seq: 99}
	}
	return out, nil
}

func newMatchService(t *testing.T, cfg config.Config, view cluster.Client, withStore bool) (*Service, *store.Store) {
	t.Helper()
	var st *store.Store
	if withStore {
		var err error
		if st, err = store.Open(filepath.Join(t.TempDir(), "state.db")); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
	}
	s := New(cfg, slog.New(slog.DiscardHandler), st, nil, nil, nil, nil, nil, nil)
	if view != nil {
		s.AttachCluster(view)
	}
	return s, st
}

func remoteCfg(role string) config.Config {
	return config.Config{EnableCluster: true, NodeRole: role, ClusterOrchestratorRemote: true}
}

func cellCommand(t *testing.T, call string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/v1/cluster/nodes/w-1/move", nil)
	if call != "" {
		raw, _ := json.Marshal(cluster.ActionLogCall{ID: call})
		r.Header.Set(cluster.HeaderActionLogCall, base64.RawURLEncoding.EncodeToString(raw))
	}
	return r
}

// Only a remote cell's node records the cell's commands, with whether the
// cell stamps them and times their calls.
func TestRecordCellCommand(t *testing.T) {
	var asked []cluster.ActionLogMatchQuery
	view := matchView{Noop: cluster.NewNoop("w-1", "http://w-1", ""), stamped: true, timed: true, asked: &asked}
	ctx := context.Background()
	t0 := time.Now().Add(time.Hour)

	s, st := newMatchService(t, remoteCfg(config.NodeRoleWorker), view, true)
	s.RecordCellCommand(cellCommand(t, "call-1"), "POST /v1/cluster/nodes/{id}/move", true)
	recs, err := st.PendingCellCommands(ctx, t0, 0, 10)
	if err != nil || len(recs) != 1 || recs[0].CallID != "call-1" || !recs[0].ExpectCall || !recs[0].ExpectTimedCall {
		t.Fatalf("records = %+v, %v", recs, err)
	}
	// With no agent the cell is not known to stamp its commands.
	s.AttachCluster(cluster.NewNoop("w-1", "http://w-1", ""))
	s.RecordCellCommand(cellCommand(t, ""), "POST /v1/cluster/nodes/{id}/move", true)
	if recs, _ := st.PendingCellCommands(ctx, t0, 0, 10); len(recs) != 2 || recs[1].ExpectCall || recs[1].ExpectTimedCall {
		t.Fatalf("records with no agent = %+v", recs)
	}

	flat := remoteCfg(config.NodeRoleWorker)
	flat.ClusterOrchestratorRemote = false
	s, st = newMatchService(t, flat, view, true)
	s.RecordCellCommand(cellCommand(t, "call-1"), "POST /v1/cluster/nodes/{id}/move", true)
	if recs, _ := st.PendingCellCommands(ctx, t0, 0, 10); len(recs) != 0 {
		t.Fatalf("a flat cluster's node recorded %+v", recs)
	}
	s, _ = newMatchService(t, remoteCfg(config.NodeRoleWorker), view, false)
	s.RecordCellCommand(cellCommand(t, "call-1"), "POST /v1/cluster/nodes/{id}/move", true)
	var none *Service
	none.RecordCellCommand(cellCommand(t, ""), "POST /v1/cluster/nodes/{id}/move", true)
	(&Service{}).warnActionLogMatch("no logger")
}

// A remote gateway answers from its index once it has one; any other node
// holds none. A gateway with an index answers its own checker; a worker,
// or a gateway with none, asks a gateway through its agent.
func TestActionLogMatchOnANode(t *testing.T) {
	var asked []cluster.ActionLogMatchQuery
	view := matchView{Noop: cluster.NewNoop("gw-1", "http://gw-1", ""), stamped: true, asked: &asked}
	ctx := context.Background()
	q := []cluster.ActionLogMatchQuery{{CallID: "call-1", Route: "POST /v1/cluster/nodes/{id}/move", ReceivedUnixMilli: time.Now().UnixMilli()}}

	gw, st := newMatchService(t, remoteCfg(config.NodeRoleIngress), view, true)
	if _, err := gw.AnswerActionLogMatch(ctx, q); !errors.Is(err, ErrActionLogMatchOff) {
		t.Fatalf("a gateway with no index = %v", err)
	}
	if got, err := gw.askActionLogMatch(ctx, q); err != nil || got[0].Seq != 99 || len(asked) != 1 {
		t.Fatalf("a gateway with no index asks another: %+v, %v", got, err)
	}
	now := time.Now()
	if err := st.IndexActionLogCalls(ctx, store.ActionLogIndexPass{Cell: "cell-a", Started: now, Now: now,
		Entries: []store.ActionLogCallIndexEntry{{CallID: "call-1", Route: "POST /v1/cluster/nodes/{id}/evacuate", Seq: 4}}}); err != nil {
		t.Fatal(err)
	}
	if got, err := gw.AnswerActionLogMatch(ctx, q); err != nil || got[0].State != cluster.ActionLogMatchFound || got[0].Seq != 4 {
		t.Fatalf("a gateway's answer = %+v, %v", got, err)
	}
	if got, err := gw.askActionLogMatch(ctx, q); err != nil || got[0].Seq != 4 || len(asked) != 1 {
		t.Fatalf("a gateway answers itself: %+v, %v", got, err)
	}
	// What it cannot decide itself (it has not read the cell to its end
	// yet), it asks the other gateways about.
	q2 := append(q, cluster.ActionLogMatchQuery{CallID: "call-2", Route: "POST /v1/cluster/nodes/{id}/move", ReceivedUnixMilli: now.UnixMilli()})
	if got, err := gw.askActionLogMatch(ctx, q2); err != nil || got[0].Seq != 4 || got[1].Seq != 99 || len(asked) != 2 || asked[1].CallID != "call-2" {
		t.Fatalf("a gateway asks the others what it cannot decide: %+v, %v, asked %+v", got, err, asked)
	}
	// With no agent it keeps its own answer.
	alone, ast := newMatchService(t, remoteCfg(config.NodeRoleIngress), cluster.NewNoop("gw-2", "http://gw-2", ""), true)
	if err := ast.IndexActionLogCalls(ctx, store.ActionLogIndexPass{Cell: "cell-a", Started: now, Now: now}); err != nil {
		t.Fatal(err)
	}
	if got, err := alone.askActionLogMatch(ctx, q); err != nil || got[0].State != cluster.ActionLogMatchUnknown {
		t.Fatalf("a gateway with no agent: %+v, %v", got, err)
	}
	if _, err := alone.askActionLogMatch(ctx, q[:0]); err != nil {
		t.Fatalf("an empty question: %v", err)
	}

	// A worker never answers, even with index rows in its store, and
	// neither does a gateway outside a remote cell.
	worker, wst := newMatchService(t, remoteCfg(config.NodeRoleWorker), view, true)
	if err := wst.IndexActionLogCalls(ctx, store.ActionLogIndexPass{Cell: "cell-a", Started: now, Now: now,
		Entries: []store.ActionLogCallIndexEntry{{CallID: "call-1", Route: "POST /v1/cluster/nodes/{id}/evacuate", Seq: 4}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := worker.AnswerActionLogMatch(ctx, q); !errors.Is(err, ErrActionLogMatchOff) {
		t.Fatalf("a worker answered: %v", err)
	}
	flat := remoteCfg(config.NodeRoleIngress)
	flat.ClusterOrchestratorRemote = false
	flatGW, fst := newMatchService(t, flat, view, true)
	if err := fst.IndexActionLogCalls(ctx, store.ActionLogIndexPass{Cell: "cell-a", Started: now, Now: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := flatGW.AnswerActionLogMatch(ctx, q); !errors.Is(err, ErrActionLogMatchOff) {
		t.Fatalf("a flat cluster's gateway answered: %v", err)
	}
	if got, err := worker.askActionLogMatch(ctx, q); err != nil || got[0].Seq != 99 || len(asked) != 3 {
		t.Fatalf("a worker asks a gateway: %+v, %v", got, err)
	}
	bare, _ := newMatchService(t, remoteCfg(config.NodeRoleWorker), cluster.NewNoop("w-1", "http://w-1", ""), true)
	if _, err := bare.askActionLogMatch(ctx, q); !errors.Is(err, ErrActionLogMatchOff) {
		t.Fatalf("a node with no agent = %v", err)
	}
	// A gateway whose index read fails says so.
	broken, bst := newMatchService(t, remoteCfg(config.NodeRoleIngress), view, true)
	_ = bst.Close()
	if _, err := broken.askActionLogMatch(ctx, q); err == nil || errors.Is(err, ErrActionLogMatchOff) {
		t.Fatalf("a gateway whose store fails = %v", err)
	}
}

// The checker starts only on a remote cell's node with a store, and ends
// with its context.
func TestStartActionLogCommandCheck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		cfg       config.Config
		withStore bool
	}{{remoteCfg(config.NodeRoleWorker), true}, {remoteCfg(config.NodeRoleWorker), false}, {config.Config{}, true}} {
		s, _ := newMatchService(t, tc.cfg, nil, tc.withStore)
		s.StartActionLogCommandCheck(ctx)
	}
}

// A gateway's exporter indexes the calls it exports into the node's
// store, for the nodes' check.
func TestActionLogExporterIndexesIntoTheStore(t *testing.T) {
	dir := t.TempDir()
	cfg := actionLogGatewayCfg(filepath.Join(dir, "sandboxd.db"))
	view := gatewayView()
	view.event.CallID = "call-1"
	view.event.Route = "POST /v1/cluster/nodes/{id}/evacuate"
	view.event.Hash = cluster.ActionLogChainHash("", view.event)
	s, st := newMatchService(t, cfg, view, true)
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	b, err := auditexport.Open(auditexport.Config{Backend: auditexport.BackendFile, File: auditexport.FileConfig{Path: filepath.Join(dir, "audit.jsonl")}})
	if err != nil {
		t.Fatal(err)
	}
	s.auditBackend = b
	x, err := s.actionLogExporter()
	if err != nil || x == nil {
		t.Fatalf("exporter = %v, %v", x, err)
	}
	if _, err := x.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := actionlogmatch.Answer(context.Background(), st, []cluster.ActionLogMatchQuery{{CallID: "call-1", Route: "POST /v1/cluster/nodes/{id}/move"}})
	if err != nil || got[0].State != cluster.ActionLogMatchFound || got[0].Seq != 1 || got[0].Route != view.event.Route {
		t.Fatalf("answer after a pass = %+v, %v (logs %s)", got, err, logs.String())
	}
}

// A remote cell's node reads its cell ids and the cell's lowest version
// from its agent: the type assertions in action_log_match.go find these.
var (
	_ cellIDsCluster                     = (*cluster.Agent)(nil)
	_ interface{ CellServerFloor() int } = (*cluster.Agent)(nil)
)

// gateView is a remote node's cluster whose cell reports the two gates as
// the pointed-to bools say, under its own CA pin's cell ids.
type gateView struct {
	*cluster.Noop
	stamped, timed *bool
	cells          []string
}

func (v gateView) CommandCallsStamped() bool { return *v.stamped }
func (v gateView) CommandCallsTimed() bool   { return *v.timed }
func (v gateView) CellIDs() []string         { return v.cells }
func (v gateView) CellServerFloor() int      { return 52 }

// The command-call gates' latch on a node (#2691): once the cell reported
// a gate on, a command recorded while it reports an older version is
// still expected to carry its call, also after a restart of the node.
// Only the node's operator lowers the latch, with a ticket, audited.
func TestRecordCellCommandKeepsTheLatchedGates(t *testing.T) {
	stamped, timed := true, true
	view := gateView{Noop: cluster.NewNoop("w-1", "http://w-1", ""), stamped: &stamped, timed: &timed, cells: []string{"sha256:cell-a"}}
	ctx := context.Background()
	t0 := time.Now().Add(time.Hour)
	s, st := newMatchService(t, remoteCfg(config.NodeRoleWorker), view, true)
	sink := &memSecretAuditSink{}
	s.secretAudit = sink
	s.secretAuditOnce.Do(func() {})
	last := func(t *testing.T) store.CellCommandRecord {
		t.Helper()
		recs, err := st.PendingCellCommands(ctx, t0, 0, 100)
		if err != nil || len(recs) == 0 {
			t.Fatalf("records = %+v, %v", recs, err)
		}
		return recs[len(recs)-1]
	}
	move := "POST /v1/cluster/nodes/{id}/move"
	s.RecordCellCommand(cellCommand(t, ""), move, true)
	stamped, timed = false, false
	s.RecordCellCommand(cellCommand(t, ""), move, true)
	if r := last(t); !r.ExpectCall || !r.ExpectTimedCall {
		t.Fatalf("a command while the cell reports older versions = %+v, want both gates kept on", r)
	}

	// A restart: a new service over the same store keeps them.
	again := New(remoteCfg(config.NodeRoleWorker), slog.New(slog.DiscardHandler), st, nil, nil, nil, nil, nil, nil)
	again.AttachCluster(view)
	again.RecordCellCommand(cellCommand(t, ""), move, true)
	if r := last(t); !r.ExpectCall || !r.ExpectTimedCall {
		t.Fatalf("after a restart = %+v, want both gates kept on", r)
	}

	view2, err := s.ActionLogCommandGates(nodeOperatorCtx())
	if err != nil || view2.NodeID != "w-1" || len(view2.Cells) != 1 || view2.CellVersionsFrom != 52 || len(view2.Gates) != 2 {
		t.Fatalf("show = %+v, %v", view2, err)
	}
	if g := view2.Gates[0]; g.Name != "CommandCallsStamped" || g.Version != 53 || g.Reported || !g.Latched || g.LatchedAt == nil || !g.Held {
		t.Fatalf("show's stamped gate = %+v", g)
	}

	// Refusals: not the operator, a gate that does not exist, no ticket.
	if _, err := s.LowerActionLogCommandGate(ctx, models.ActionLogCommandGateLowerRequest{Gate: "CommandCallsStamped", Ticket: "CHG-1"}); !errors.Is(err, ErrActionLogGateOperatorOnly) {
		t.Fatalf("lower by no caller = %v", err)
	}
	if _, err := s.ActionLogCommandGates(ctx); !errors.Is(err, ErrActionLogGateOperatorOnly) {
		t.Fatalf("show by no caller = %v", err)
	}
	for _, req := range []models.ActionLogCommandGateLowerRequest{
		{Gate: "Nope", Ticket: "CHG-1"},
		{Gate: "CommandCallsStamped"},
		{Gate: "CommandCallsStamped", Ticket: strings.Repeat("x", 129)},
	} {
		if _, err := s.LowerActionLogCommandGate(nodeOperatorCtx(), req); !errors.Is(err, ErrActionLogGateInvalid) {
			t.Fatalf("lower %+v = %v", req, err)
		}
	}

	out, err := s.LowerActionLogCommandGate(nodeOperatorCtx(), models.ActionLogCommandGateLowerRequest{Gate: " CommandCallsStamped ", Ticket: "CHG-1"})
	if err != nil || !out.Lowered || out.Gate != "CommandCallsStamped" {
		t.Fatalf("lower = %+v, %v", out, err)
	}
	s.RecordCellCommand(cellCommand(t, ""), move, true)
	if r := last(t); r.ExpectCall || !r.ExpectTimedCall {
		t.Fatalf("after the lowering = %+v, want the stamped gate as the cell reports it and the timed one kept", r)
	}
	if out, err := s.LowerActionLogCommandGate(nodeOperatorCtx(), models.ActionLogCommandGateLowerRequest{Gate: "CommandCallsStamped", Ticket: "CHG-1"}); err != nil || out.Lowered {
		t.Fatalf("a second lowering = %+v, %v", out, err)
	}
	var done, refused int
	for _, ev := range sink.Events() {
		if ev.Kind != auditlog.KindActionLogCommandGate {
			continue
		}
		switch {
		case ev.Result == "success" && ev.Reason == "gate:lower" && strings.Contains(ev.Ref, "gate=CommandCallsStamped") && strings.Contains(ev.Ref, `ticket="CHG-1"`) && strings.Contains(ev.Ref, "sha256:cell-a"):
			done++
		case ev.Result == "failure" && strings.HasPrefix(ev.Reason, "refused:"):
			refused++
		}
	}
	if done != 2 || refused != 1 {
		t.Fatalf("audit records: %d lowerings, %d refusals; want 2 and 1: %+v", done, refused, sink.Events())
	}
}

// The gates live only on a remote cell's node with a store.
func TestActionLogCommandGatesNotHere(t *testing.T) {
	stamped, timed := true, true
	view := gateView{Noop: cluster.NewNoop("w-1", "http://w-1", ""), stamped: &stamped, timed: &timed, cells: []string{"c"}}
	flat := remoteCfg(config.NodeRoleWorker)
	flat.ClusterOrchestratorRemote = false
	s, _ := newMatchService(t, flat, view, true)
	if _, err := s.ActionLogCommandGates(nodeOperatorCtx()); !errors.Is(err, ErrActionLogGateNotHere) {
		t.Fatalf("show on a flat cluster's node = %v", err)
	}
	s, _ = newMatchService(t, remoteCfg(config.NodeRoleWorker), view, false)
	if _, err := s.LowerActionLogCommandGate(nodeOperatorCtx(), models.ActionLogCommandGateLowerRequest{Gate: "CommandCallsStamped", Ticket: "CHG-1"}); !errors.Is(err, ErrActionLogGateNotHere) {
		t.Fatalf("lower with no store = %v", err)
	}
	// With no store the gates are as the cell reports them.
	if !s.commandCallsStamped() {
		t.Fatal("a gate the cell reports on is off with no store")
	}
}

// durableGateSink keeps what EmitDurable writes, or fails it.
type durableGateSink struct {
	memSecretAuditSink
	fail bool
}

func (d *durableGateSink) EmitDurable(ev SecretAuditEvent) error {
	if d.fail {
		return errors.New("disk full")
	}
	d.Emit(ev)
	return nil
}

// callerGateView is gateView on a cluster whose members all write the
// audit caller.
type callerGateView struct{ gateView }

func (callerGateView) AuditCallerWritesAllowed() bool { return true }

// The lowering's audit record (#2733 review P3): written durably with the
// caller when the cluster takes it; a durable write that fails leaves the
// lowering done and logs a WARN only; a refused caller's record names its
// principal and dashes for what it left out; with no sink there is no
// record and the lowering still stands.
func TestActionLogGateLowerAudit(t *testing.T) {
	stamped, timed := true, true
	view := callerGateView{gateView{Noop: cluster.NewNoop("w-1", "http://w-1", ""), stamped: &stamped, timed: &timed, cells: []string{"sha256:cell-a"}}}
	s, _ := newMatchService(t, remoteCfg(config.NodeRoleWorker), view, true)
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	sink := &durableGateSink{}
	s.secretAudit = sink
	s.secretAuditOnce.Do(func() {})
	lower := models.ActionLogCommandGateLowerRequest{Gate: "CommandCallsTimed", Ticket: "CHG-2"}
	s.RecordCellCommand(cellCommand(t, ""), "POST /v1/cluster/nodes/{id}/move", true)

	out, err := s.LowerActionLogCommandGate(nodeOperatorCtx(), lower)
	evs := sink.Events()
	if err != nil || !out.Lowered || len(evs) != 1 || evs[0].Caller == nil || evs[0].Caller.Kind != string(controlplane.PrincipalOperator) ||
		!strings.Contains(evs[0].Ref, "by_kind=operator") {
		t.Fatalf("a durable lowering = %+v, %v; records %+v", out, err, evs)
	}

	sink.fail = true
	s.RecordCellCommand(cellCommand(t, ""), "POST /v1/cluster/nodes/{id}/move", true)
	if out, err := s.LowerActionLogCommandGate(nodeOperatorCtx(), lower); err != nil || !out.Lowered {
		t.Fatalf("a lowering whose record failed = %+v, %v; want it done", out, err)
	}
	if !strings.Contains(logs.String(), "action_log_command_gate: record not written") || len(sink.Events()) != 1 {
		t.Fatalf("a failed record: log %q, records %d", logs.String(), len(sink.Events()))
	}

	sink.fail = false
	ci := controlplane.ContextWithAccess(context.Background(), controlplane.Access{Fleet: true, Role: controlplane.RoleAdmin,
		Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok_1", Name: "ci"}})
	if _, err := s.LowerActionLogCommandGate(ci, models.ActionLogCommandGateLowerRequest{}); !errors.Is(err, ErrActionLogGateOperatorOnly) {
		t.Fatalf("a token's lowering = %v", err)
	}
	evs = sink.Events()
	if last := evs[len(evs)-1]; last.Result != "failure" || !strings.Contains(last.Ref, `gate=- cells= ticket="-" by_kind=token by_name="ci"`) {
		t.Fatalf("the refused record = %+v", last)
	}

	s.secretAudit = nil
	s.RecordCellCommand(cellCommand(t, ""), "POST /v1/cluster/nodes/{id}/move", true)
	if out, err := s.LowerActionLogCommandGate(nodeOperatorCtx(), lower); err != nil || !out.Lowered {
		t.Fatalf("a lowering with no audit sink = %+v, %v", out, err)
	}
}
