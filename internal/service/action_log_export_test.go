package service

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/actionlogexport"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/auditexport"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// A remote cell's gateway runs on a cluster.Agent: the type assertion in
// actionLogExporter finds it.
var _ actionlogexport.Source = (*cluster.Agent)(nil)

// actionLogGatewayView is a gateway's cluster that holds one action-log
// event and takes its confirm.
type actionLogGatewayView struct {
	*cluster.Noop
	event cluster.ActionLogEvent
}

func (v actionLogGatewayView) FetchActionLog(_ context.Context, since uint64, _ int) (cluster.ActionLogPage, error) {
	p := cluster.ActionLogPage{Last: 1, Head: v.event.Hash}
	if since < 1 {
		p.Events = []cluster.ActionLogEvent{v.event}
	}
	return p, nil
}

func (actionLogGatewayView) ConfirmActionLog(context.Context, uint64, string) (cluster.ActionLogConfirmAnswer, error) {
	return cluster.ActionLogConfirmAnswer{Trimmed: 1}, nil
}
func (actionLogGatewayView) CellIDs() []string      { return []string{"cell-a"} }
func (actionLogGatewayView) CellGeneration() string { return "gen-1" }

// plainBackend is an audit export backend that holds no action-log stream.
type plainBackend struct{}

func (plainBackend) Name() string                                    { return "plain" }
func (plainBackend) Export(context.Context, auditexport.Batch) error { return nil }
func (plainBackend) Healthy(context.Context) error                   { return nil }

func actionLogGatewayCfg(dbPath string) config.Config {
	return config.Config{EnableCluster: true, NodeRole: config.NodeRoleIngress, ClusterOrchestratorRemote: true, DBPath: dbPath}
}

func newActionLogService(t *testing.T, cfg config.Config, view cluster.Client, logs *bytes.Buffer) *Service {
	t.Helper()
	s := New(cfg, slog.New(slog.NewTextHandler(logs, nil)), nil, nil, nil, nil, nil, nil, nil)
	// New opens the secret-audit sink in DBPath's audit folder, with its
	// writer and a prune that runs at once, off the caller's goroutine.
	// Left open, they can add a file there while TempDir's RemoveAll runs
	// ("directory not empty", #2689). The caller made its TempDir first,
	// so this runs before that removal.
	t.Cleanup(s.CloseSecretAuditSink)
	if view != nil {
		s.AttachCluster(view)
	}
	return s
}

// setAuditExport sets the audit export as the daemon's wiring would, under
// auditExportMu. New has already started the secret-audit prune ticker,
// whose first pass reads the exporter at once (PruneSecretAudit), so a
// plain write races it (#2689).
func setAuditExport(s *Service, backend auditexport.Backend, ex controlplane.AuditExporter) {
	s.auditExportMu.Lock()
	defer s.auditExportMu.Unlock()
	if backend != nil {
		s.auditBackend = backend
	}
	if ex != nil {
		s.auditExporter = ex
	}
}

func gatewayView() actionLogGatewayView {
	e := cluster.ActionLogEvent{Seq: 1, V: 1, At: time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC),
		Phase: cluster.ActionLogPhaseOutcome, Action: "drain", Actor: "fleet"}
	e.Hash = cluster.ActionLogChainHash("", e)
	return actionLogGatewayView{Noop: cluster.NewNoop("gw-1", "http://gw-1", ""), event: e}
}

// Only a remote cell's gateway with an audit export that holds the stream
// runs an exporter; every other node runs none and says nothing, and a
// gateway that cannot run one says why.
func TestActionLogExporterRunsOnlyOnARemoteGateway(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "sandboxd.db")
	fileBackend := func(t *testing.T) auditexport.Backend {
		b, err := auditexport.Open(auditexport.Config{Backend: auditexport.BackendFile, File: auditexport.FileConfig{Path: filepath.Join(dir, "audit.jsonl")}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	worker := actionLogGatewayCfg(db)
	worker.NodeRole = config.NodeRoleWorker
	flat := actionLogGatewayCfg(db)
	flat.ClusterOrchestratorRemote = false
	for _, tc := range []struct {
		name     string
		cfg      config.Config
		view     cluster.Client
		backend  bool
		injected bool
		plain    bool
		wantErr  error
		wantLog  string
		want     bool
	}{
		{name: "not a cluster", cfg: config.Config{DBPath: db}},
		{name: "a remote cell's worker", cfg: worker, view: gatewayView(), backend: true},
		{name: "a flat cluster's gateway", cfg: flat, view: gatewayView(), backend: true},
		{name: "a gateway with no agent", cfg: actionLogGatewayCfg(db), view: cluster.NewNoop("gw-1", "http://gw-1", ""), backend: true},
		{name: "no audit export", cfg: actionLogGatewayCfg(db), view: gatewayView(), wantLog: "no audit export is set"},
		{name: "an injected exporter", cfg: actionLogGatewayCfg(db), view: gatewayView(), injected: true, wantErr: errNoActionLogStream},
		{name: "a backend with no stream", cfg: actionLogGatewayCfg(db), view: gatewayView(), plain: true, wantErr: errNoActionLogStream},
		{name: "no data folder", cfg: actionLogGatewayCfg(""), view: gatewayView(), backend: true},
		{name: "a gateway with a stream", cfg: actionLogGatewayCfg(db), view: gatewayView(), backend: true, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			s := newActionLogService(t, tc.cfg, tc.view, &logs)
			switch {
			case tc.backend:
				setAuditExport(s, fileBackend(t), nil)
			case tc.plain:
				setAuditExport(s, plainBackend{}, nil)
			case tc.injected:
				setAuditExport(s, nil, backendExporter{})
			}
			x, err := s.actionLogExporter()
			if tc.name == "no data folder" {
				if err == nil || !strings.Contains(err.Error(), "data folder") {
					t.Fatalf("err = %v, want the data folder named", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) || (x != nil) != tc.want {
				t.Fatalf("exporter %v, err %v; want an exporter %v, err %v", x != nil, err, tc.want, tc.wantErr)
			}
			if tc.wantLog != "" && !strings.Contains(logs.String(), tc.wantLog) {
				t.Fatalf("logs %q, want %q", logs.String(), tc.wantLog)
			}
		})
	}
}

// StartActionLogExport on a gateway copies the cell's events into the
// node's audit export and keeps its cursor in the node's audit folder; on a
// gateway that cannot run one it logs why and starts nothing; elsewhere it
// does nothing.
func TestStartActionLogExport(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "sandboxd.db")
	view := gatewayView()
	var logs bytes.Buffer
	s := newActionLogService(t, actionLogGatewayCfg(db), view, &logs)
	b, err := auditexport.Open(auditexport.Config{Backend: auditexport.BackendFile, File: auditexport.FileConfig{Path: filepath.Join(dir, "audit.jsonl")}})
	if err != nil {
		t.Fatal(err)
	}
	setAuditExport(s, b, nil)
	ctx, cancel := context.WithCancel(context.Background())
	// Registered after TempDir's, so it runs first: the exporter stops and
	// its last cursor write ends before the folder is removed. A deferred
	// cancel alone does not wait for that write.
	t.Cleanup(func() {
		cancel()
		s.actionLogExportLoop.Wait()
	})
	s.StartActionLogExport(ctx)
	object := filepath.Join(dir, filepath.FromSlash(auditexport.ActionLogKey("", "cell-a", 1)))
	cursor := filepath.Join(dir, "audit", actionLogCursorFile)
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, oerr := os.Stat(object)
		_, cerr := os.Stat(cursor)
		if oerr == nil && cerr == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("object %v, cursor %v", oerr, cerr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if hash, ok, err := b.(auditexport.ActionLogStream).ActionLogHash(ctx, "cell-a", 1); err != nil || !ok || hash != view.event.Hash {
		t.Fatalf("exported hash %q %v %v", hash, ok, err)
	}

	var warn bytes.Buffer
	refused := newActionLogService(t, actionLogGatewayCfg(db), gatewayView(), &warn)
	setAuditExport(refused, plainBackend{}, nil)
	refused.StartActionLogExport(ctx)
	if !strings.Contains(warn.String(), "action-log export: not started") {
		t.Fatalf("logs %q", warn.String())
	}

	var quiet bytes.Buffer
	newActionLogService(t, config.Config{}, nil, &quiet).StartActionLogExport(ctx)
	(*Service)(nil).StartActionLogExport(ctx)
	if quiet.Len() != 0 {
		t.Fatalf("a node that is not a gateway logged %q", quiet.String())
	}
}
