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
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/actionlogmatch"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/auditexport"
)

// A remote cell's node runs on a cluster.Agent: the type assertions in
// action_log_match.go find these.
var (
	_ interface{ CommandCallsStamped() bool } = (*cluster.Agent)(nil)
	_ interface {
		MatchActionLogCalls(context.Context, []cluster.ActionLogMatchQuery) ([]cluster.ActionLogMatchAnswer, error)
	} = (*cluster.Agent)(nil)
)

// matchView is a remote node's cluster: whether the cell stamps its
// commands, and a gateway's answer.
type matchView struct {
	*cluster.Noop
	stamped bool
	asked   *[]cluster.ActionLogMatchQuery
}

func (v matchView) CommandCallsStamped() bool { return v.stamped }

func (v matchView) MatchActionLogCalls(_ context.Context, calls []cluster.ActionLogMatchQuery) ([]cluster.ActionLogMatchAnswer, error) {
	*v.asked = append(*v.asked, calls...)
	out := make([]cluster.ActionLogMatchAnswer, len(calls))
	for i, q := range calls {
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
// cell stamps them.
func TestRecordCellCommand(t *testing.T) {
	var asked []cluster.ActionLogMatchQuery
	view := matchView{Noop: cluster.NewNoop("w-1", "http://w-1", ""), stamped: true, asked: &asked}
	ctx := context.Background()
	t0 := time.Now().Add(time.Hour)

	s, st := newMatchService(t, remoteCfg(config.NodeRoleWorker), view, true)
	s.RecordCellCommand(cellCommand(t, "call-1"), "POST /v1/cluster/nodes/{id}/move", true)
	recs, err := st.PendingCellCommands(ctx, t0, 10)
	if err != nil || len(recs) != 1 || recs[0].CallID != "call-1" || !recs[0].ExpectCall {
		t.Fatalf("records = %+v, %v", recs, err)
	}
	// With no agent the cell is not known to stamp its commands.
	s.AttachCluster(cluster.NewNoop("w-1", "http://w-1", ""))
	s.RecordCellCommand(cellCommand(t, ""), "POST /v1/cluster/nodes/{id}/move", true)
	if recs, _ := st.PendingCellCommands(ctx, t0, 10); len(recs) != 2 || recs[1].ExpectCall {
		t.Fatalf("records with no agent = %+v", recs)
	}

	flat := remoteCfg(config.NodeRoleWorker)
	flat.ClusterOrchestratorRemote = false
	s, st = newMatchService(t, flat, view, true)
	s.RecordCellCommand(cellCommand(t, "call-1"), "POST /v1/cluster/nodes/{id}/move", true)
	if recs, _ := st.PendingCellCommands(ctx, t0, 10); len(recs) != 0 {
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

	worker, _ := newMatchService(t, remoteCfg(config.NodeRoleWorker), view, true)
	if _, err := worker.AnswerActionLogMatch(ctx, q); !errors.Is(err, ErrActionLogMatchOff) {
		t.Fatalf("a worker answered: %v", err)
	}
	if got, err := worker.askActionLogMatch(ctx, q); err != nil || got[0].Seq != 99 || len(asked) != 2 {
		t.Fatalf("a worker asks a gateway: %+v, %v", got, err)
	}
	bare, _ := newMatchService(t, remoteCfg(config.NodeRoleWorker), cluster.NewNoop("w-1", "http://w-1", ""), true)
	if _, err := bare.askActionLogMatch(ctx, q); !errors.Is(err, ErrActionLogMatchOff) {
		t.Fatalf("a node with no agent = %v", err)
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
