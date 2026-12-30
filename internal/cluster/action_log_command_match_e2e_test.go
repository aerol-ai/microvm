package cluster_test

import (
	"bytes"
	"context"
	"expvar"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/actionlogexport"
	"github.com/aerol-ai/microvm/internal/actionlogmatch"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/api"
	"github.com/aerol-ai/microvm/pkg/auditexport"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// leaderPull is the gateway's pull and confirm, served by the cell's leader
// in process. The lab's server answers no pull route over mTLS (its extra
// handler in remote_cell_test.go answers any route it does not know with
// a stub body, which reads as an empty page); the pull's wire is R1's
// test (action_log_pull_test.go). The cell's id is the gateway's own.
type leaderPull struct {
	*cluster.Cluster
	gw *cluster.Agent
}

func (p leaderPull) FetchActionLog(_ context.Context, since uint64, limit int) (cluster.ActionLogPage, error) {
	return p.ActionLogSince(since, limit), nil
}

func (p leaderPull) CellIDs() []string { return p.gw.CellIDs() }

// TestCommandRecordsMatchTheActionLog is R2b on a real remote cell: the
// cell's real Raft leader and link, the gateway's and the worker's real
// service, API and store, and the gateway's exporter on a file export.
// The cell sends the worker four upgrade pre-steps, each with a body the
// worker refuses, so nothing runs: one whose call has a prepare's event in
// the log, one whose call has none, one under a logged keep's call, and
// one with no call though every server sends one. The worker's wall
// records all four. The gateway's exporter indexes the events' calls and
// routes. The worker's checker asks the gateway over mTLS: the prepare's
// call matches, and the other three are counted unlogged.
//
// The exporter's clock starts two hours back, so its index reaches back
// past the commands' hour. The checker's clock runs six minutes ahead,
// past the grace time.
func TestCommandRecordsMatchTheActionLog(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	dir := t.TempDir()
	open := func(name string) *store.Store {
		st, err := store.Open(filepath.Join(dir, name+".db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return st
	}
	// The worker's service and API, built before the lab as in
	// route_wall_e2e_test.go: the lab serves them on the worker's mTLS
	// listener.
	wCfg := config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker, ClusterOrchestratorRemote: true}
	wStore := open("w-1")
	wSvc := service.New(wCfg, logger, wStore, nil, nil, nil, nil, nil, nil)
	orch, gw, w := cluster.RemoteCellGatewayAndWorkerForTest(t, api.NewServer(logger, wSvc, nil, nil, wCfg, "", nil).Handler())
	wSvc.AttachCluster(w)

	gwCfg := cluster.AgentConfigForTest(gw)
	gwStore := open("gw-1")
	gwSvc := service.New(gwCfg, logger, gwStore, nil, nil, nil, nil, nil, nil)
	gwSvc.AttachCluster(gw)
	gw.AttachInternalHandler(api.NewServer(logger, gwSvc, nil, nil, gwCfg, "", nil).Handler())

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// Timed ids, as every server of this build makes them: once the cell's
	// servers all do (CommandCallsTimed), the checker takes an untimed id
	// as unlogged on every route, whatever the log holds.
	logged, ghost, otherKind := cluster.NewActionLogCallID(), cluster.NewActionLogCallID(), cluster.NewActionLogCallID()
	// The logged call's event, written before its command is sent, as a
	// steps row writes its intent first, on the admin route that makes a
	// pre-step. The other event is a logged call of another kind (a keep),
	// whose id a changed cell could put on a pre-step.
	for _, e := range []cluster.ActionLogEvent{
		{Phase: cluster.ActionLogPhaseIntent, Action: "node.upgrade-prepare", Actor: "fleet", ActorKind: "fleet_ticket",
			CallID: logged, Route: "POST /v1/cluster/nodes/{id}/upgrade-prepare"},
		{Phase: cluster.ActionLogPhaseIntent, Action: "unplaced.keep", Actor: "fleet", ActorKind: "fleet_ticket",
			CallID: otherKind, Route: "POST /v1/cluster/unplaced/keep"},
	} {
		if err := orch.AppendActionLog(ctx, e); err != nil {
			t.Fatal(err)
		}
	}

	backend, err := auditexport.Open(auditexport.Config{Backend: auditexport.BackendFile, File: auditexport.FileConfig{Path: filepath.Join(dir, "audit.jsonl")}})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	clock := time.Now().Add(-2 * time.Hour)
	x, err := actionlogexport.New(actionlogexport.Config{Source: leaderPull{orch, gw}, Stream: backend.(auditexport.ActionLogStream),
		CursorPath: filepath.Join(dir, "action_log_export.json"), Index: gwStore,
		Now: func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }})
	if err != nil {
		t.Fatal(err)
	}
	// A pass that fails (a confirm the new leader is not ready for) is run
	// again from the cursor, as Run's would be.
	var passErrs []string
	pass := func() {
		t.Helper()
		var err error
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if _, err = x.Pass(ctx); err == nil {
				return
			}
			passErrs = append(passErrs, err.Error())
		}
		t.Fatalf("pass: %v", err)
	}
	pass()
	// Both logged calls are in the gateway's index, with their routes.
	if got, err := gwStore.ActionLogCallsIndexed(ctx, []string{logged, otherKind}); err != nil || len(got) != 2 ||
		got[logged].Route != "POST /v1/cluster/nodes/{id}/upgrade-prepare" || got[otherKind].Route != "POST /v1/cluster/unplaced/keep" {
		st, _, _ := gwStore.ActionLogIndexStateNow(ctx)
		var exported []string
		for seq := uint64(1); seq <= 8; seq++ {
			call, ok, rerr := backend.(auditexport.ActionLogCallReader).ActionLogCall(ctx, st.Cell, seq)
			exported = append(exported, fmt.Sprintf("%d:%+v/%v/%v", seq, call, ok, rerr))
		}
		t.Fatalf("the gateway's index after its first pass = %+v, %v (failed passes: %q; index state %+v; export %v)", got, err, passErrs, st, exported)
	}

	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
		}
	}
	waitFor("the cell to see the worker's version", func() bool {
		m, ok := orch.LookupMember("w-1")
		return ok && m.FSMOpsVersion >= cluster.CommandCallFSMOpsVersionForTest
	})
	waitFor("the worker to see every server send calls", w.CommandCallsStamped)

	const route = "POST " + cluster.PublicInternalUpgradePreparePath
	calls := []string{logged, ghost, otherKind, ""}
	for _, id := range calls {
		cctx := ctx
		if id != "" {
			cctx = cluster.ContextWithActionLogCall(ctx, &cluster.ActionLogCall{ID: id, Route: "POST /v1/cluster/nodes/{id}/upgrade-prepare", Actor: "fleet"})
		}
		// The worker refuses the budget (400, its own refusal, which comes
		// back as an answer) after its wall kept the command.
		ans, err := orch.UpgradePrepareOnPeer(cctx, "w-1", &upgradewire.UpgradePrepareRequest{Budget: "never"})
		if err != nil || ans.Code != http.StatusBadRequest || ans.Refusal.Error == "" {
			t.Fatalf("the worker's answer to a bad budget (call %q) = %+v, %v", id, ans, err)
		}
	}
	recs, err := wStore.PendingCellCommands(ctx, time.Now().Add(time.Hour), 0, 10)
	if err != nil || len(recs) != len(calls) {
		t.Fatalf("the worker recorded %+v, %v; want the %d commands", recs, err, len(calls))
	}
	for i, id := range calls {
		if r := recs[i]; r.CallID != id || !r.ExpectCall || r.Route != route {
			t.Fatalf("record %d = %+v, want call %q on %s", i, r, id, route)
		}
	}

	// The gateway's pass after the commands reads the cell to its end, so
	// its index covers them.
	mu.Lock()
	clock = time.Now().Add(3 * time.Minute)
	mu.Unlock()
	pass()

	counter := func(name string) int64 { return expvar.Get(name).(*expvar.Int).Value() }
	unlogged, unverified := counter("aerolvm_action_log_commands_unlogged_total"), counter("aerolvm_action_log_commands_unverified_total")
	var checkLogs bytes.Buffer
	c := actionlogmatch.NewChecker(wStore, w.MatchActionLogCalls, slog.New(slog.NewTextHandler(&checkLogs, nil)))
	c.Now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	if err := c.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	// Nothing pending, three unlogged and none unverified: the logged call
	// matched.
	if n, _, err := wStore.PendingCellCommandStats(ctx); err != nil || n != 0 {
		t.Fatalf("%d records still pending, %v", n, err)
	}
	if got := counter("aerolvm_action_log_commands_unlogged_total") - unlogged; got != 3 {
		t.Fatalf("%d commands counted unlogged, want 3: the call with no event, the call of another kind, and the command with no call (checker logs: %s)", got, checkLogs.String())
	}
	if !strings.Contains(checkLogs.String(), `event_route="POST /v1/cluster/unplaced/keep"`) || strings.Contains(checkLogs.String(), logged) {
		t.Fatalf("the checker's logs do not name the keep's route for the call of another kind, or name the logged call: %s", checkLogs.String())
	}
	// Each of the three for its own reason, not for an id with no time.
	if strings.Contains(checkLogs.String(), "names no start time") {
		t.Fatalf("the checker took a timed id as untimed: %s", checkLogs.String())
	}
	if got := counter("aerolvm_action_log_commands_unverified_total") - unverified; got != 0 {
		t.Fatalf("%d commands counted unverified, want 0", got)
	}
}
