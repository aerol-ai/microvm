package service

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/aerol-ai/microvm/internal/actionlogexport"
	"github.com/aerol-ai/microvm/pkg/auditexport"
)

// actionLogCursorFile is a gateway's cursor in the cell's action log, in
// the node's audit folder next to its own export cursor.
const actionLogCursorFile = "action_log_export.json"

// errNoActionLogStream is a configured audit export backend that cannot
// hold the action-log stream (a managed build's injected exporter, or a
// backend from before the stream).
var errNoActionLogStream = errors.New("the audit export holds no action-log stream")

// StartActionLogExport runs this gateway's action-log exporter while ctx
// lives (internal/actionlogexport): on a remote cell's gateway, when the
// node exports its audit to a backend that holds the stream. Every gateway
// of the cell runs one; their writes are idempotent by key. A no-op on a
// worker, on a server, in a flat cluster and outside a cluster. With no
// audit export the cell's outbox keeps the newest events up to its cap,
// and nothing is lost until the customer sets one up: the first confirm
// starts the export's gap rule (fsm_action_log.go).
//
// Nothing here is on the boot path's critical part: it builds the
// exporter (one small file read) and starts a goroutine.
func (s *Service) StartActionLogExport(ctx context.Context) {
	x, err := s.actionLogExporter()
	if err != nil {
		if s.logger != nil {
			s.logger.Warn("action-log export: not started; Aerol's action log stays in the cell's outbox", "err", err)
		}
		return
	}
	if x == nil {
		return
	}
	s.actionLogExportLoop.Go(func() { x.Run(ctx) })
}

// actionLogExporter builds the exporter, or nil where none runs.
func (s *Service) actionLogExporter() (*actionlogexport.Exporter, error) {
	if s == nil || !s.remoteDataNode() || !s.cfg.IsIngress() {
		return nil, nil
	}
	src, ok := s.Cluster().(actionlogexport.Source)
	if !ok {
		return nil, nil
	}
	s.auditExportMu.Lock()
	backend := s.auditBackend
	hasExporter := s.auditExporter != nil
	s.auditExportMu.Unlock()
	if backend == nil {
		if hasExporter {
			return nil, fmt.Errorf("%w: an injected audit exporter", errNoActionLogStream)
		}
		if s.logger != nil {
			s.logger.Info("action-log export: no audit export is set; Aerol's action log stays in the cell's outbox, which keeps the newest events up to its cap")
		}
		return nil, nil
	}
	stream, ok := backend.(auditexport.ActionLogStream)
	if !ok {
		return nil, fmt.Errorf("%w: backend %q", errNoActionLogStream, backend.Name())
	}
	dataDir := secretAuditDataDir(s.cfg.DBPath)
	if dataDir == "" {
		return nil, errors.New("action-log export: needs a data folder (DBPath) for its cursor")
	}
	cfg := actionlogexport.Config{
		Source:     src,
		Stream:     stream,
		CursorPath: filepath.Join(dataDir, "audit", actionLogCursorFile),
		Logger:     s.logger,
	}
	if s.store != nil {
		// The calls it exports, for the nodes' check of their commands
		// (action_log_match.go).
		cfg.Index = s.store
	}
	return actionlogexport.New(cfg)
}
