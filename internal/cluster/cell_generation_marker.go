package cluster

import (
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/raftlogdir"
)

// A marker is a server's durable note that the history it holds was put
// back (design note 1.3): a restore of its Raft files, or recover-quorum.
// It is written at boot inside setupRaft, before Raft starts, and removed
// once the server's generation loop has committed the new id. While it is
// there this server answers no agent (wrapper rule 0) and changes no Raft
// membership (cell_generation.go), so no other server can hold the put-back
// history before the new id names it.
//
// A marker is written only when the configuration that will run has one
// voter and it is this server. With more voters this is a server restored
// into a live cell, whose history never went back. With one voter this
// server leads the new history, so every entry at or below the cut is the
// old history and every entry above it the new one; the carry-over relies
// on that.

const cellGenerationMarkerName = "cell-generation.marker"

type cellGenerationMarker struct {
	Nonce    string               `json:"nonce"`
	CutIndex uint64               `json:"cut_index"`
	Reason   CellGenerationReason `json:"reason"`
	// WrittenUnix is for the operator reading the file; nothing compares it.
	WrittenUnix int64 `json:"written_unix"`
}

var (
	cellGenerationMarkerPendingGauge = expvar.NewInt("aerolvm_cluster_generation_marker_pending")
	// cellGenerationMarkerSkipped counts the cases that put a history back
	// and write no marker: key=live_quorum (a restore into a live cell),
	// multi_voter (a hand-written peers.json with several voters), stale
	// (a marker 8 changes old).
	cellGenerationMarkerSkipped = expvar.NewMap("aerolvm_cluster_generation_marker_skipped_total")
)

func cellGenerationMarkerPath(dataDir string) string {
	return filepath.Join(dataDir, cellGenerationMarkerName)
}

// readCellGenerationMarker returns the pending marker in dataDir, if any.
func readCellGenerationMarker(dataDir string) (*cellGenerationMarker, error) {
	b, err := os.ReadFile(cellGenerationMarkerPath(dataDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cell generation marker: %w", err)
	}
	var m cellGenerationMarker
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("cell generation marker %s: %w", cellGenerationMarkerPath(dataDir), err)
	}
	if !validCellGenerationID(m.Nonce) || !m.Reason.valid() || m.Reason == CellGenerationBootstrap {
		return nil, fmt.Errorf("cell generation marker %s: not a marker this build writes", cellGenerationMarkerPath(dataDir))
	}
	return &m, nil
}

// writeCellGenerationMarker writes a marker for a history put back with the
// given cut. A marker still pending from an earlier boot (its op never
// committed) keeps its nonce and reason and takes the smaller cut: the
// history held now went back at least that far, and a smaller cut only
// carries less over.
func writeCellGenerationMarker(dataDir string, cut uint64, reason CellGenerationReason, now time.Time) (*cellGenerationMarker, error) {
	prev, err := readCellGenerationMarker(dataDir)
	if err != nil {
		return nil, err
	}
	m := cellGenerationMarker{CutIndex: cut, Reason: reason, WrittenUnix: now.Unix()}
	if prev != nil {
		m.Nonce, m.Reason = prev.Nonce, prev.Reason
		m.CutIndex = min(prev.CutIndex, cut)
	} else if m.Nonce, err = newCellGenerationID(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if err := writeFileDurable(cellGenerationMarkerPath(dataDir), b); err != nil {
		return nil, fmt.Errorf("cell generation marker: %w", err)
	}
	return &m, nil
}

// removeCellGenerationMarker removes the marker once its op committed. A
// marker already gone is fine: two removals race only with themselves.
func removeCellGenerationMarker(dataDir string) error {
	err := os.Remove(cellGenerationMarkerPath(dataDir))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cell generation marker: %w", err)
	}
	return syncDirOf(cellGenerationMarkerPath(dataDir))
}

// writeFileDurable writes path through a temporary file, a sync, a rename
// and a sync of the directory: a crash leaves the old file or the new one.
func writeFileDurable(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDirOf(path)
}

func syncDirOf(path string) error {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// putBackCutIndex is the last index of the history this server holds: the
// larger of its log's last index and its newest snapshot's. A restored node
// whose log was compacted past its snapshot has no log at all.
func putBackCutIndex(logs raft.LogStore, snaps raft.SnapshotStore) (uint64, error) {
	last, err := logs.LastIndex()
	if err != nil {
		return 0, fmt.Errorf("cell generation: log last index: %w", err)
	}
	metas, err := snaps.List()
	if err != nil {
		return 0, fmt.Errorf("cell generation: list snapshots: %w", err)
	}
	for _, m := range metas {
		last = max(last, m.Index)
	}
	return last, nil
}

// putBackConfiguration is the Raft configuration this server will start
// with: its newest snapshot's, then any configuration entry in the log
// after it. Read only when a restore asks, so a whole-log scan is fine.
func putBackConfiguration(logs raft.LogStore, snaps raft.SnapshotStore) (raft.Configuration, error) {
	var conf raft.Configuration
	var from uint64
	metas, err := snaps.List()
	if err != nil {
		return conf, fmt.Errorf("cell generation: list snapshots: %w", err)
	}
	if len(metas) > 0 {
		// List is newest first.
		conf, from = metas[0].Configuration, metas[0].Index+1
	}
	first, err := logs.FirstIndex()
	if err != nil {
		return conf, fmt.Errorf("cell generation: log first index: %w", err)
	}
	last, err := logs.LastIndex()
	if err != nil {
		return conf, fmt.Errorf("cell generation: log last index: %w", err)
	}
	for i := max(first, from); i != 0 && i <= last; i++ {
		var entry raft.Log
		if err := logs.GetLog(i, &entry); err != nil {
			if errors.Is(err, raft.ErrLogNotFound) {
				continue
			}
			return conf, fmt.Errorf("cell generation: read log %d: %w", i, err)
		}
		if entry.Type == raft.LogConfiguration {
			conf = raft.DecodeConfiguration(entry.Data)
		}
	}
	return conf, nil
}

// onlyVoterIs reports whether conf has exactly one voter and it is nodeID.
func onlyVoterIs(conf raft.Configuration, nodeID string) bool {
	voters := 0
	self := false
	for _, s := range conf.Servers {
		if s.Suffrage != raft.Voter {
			continue
		}
		voters++
		self = self || string(s.ID) == nodeID
	}
	return voters == 1 && self
}

// markRestoredGeneration is the restore writer. `sandboxd restore` leaves a
// request file when it put Raft files back; this boot decides from the
// configuration those files hold, then removes the request.
func markRestoredGeneration(dataDir, nodeID string, logs raft.LogStore, snaps raft.SnapshotStore, logger *slog.Logger) error {
	req := filepath.Join(dataDir, raftlogdir.RestoreRequestName)
	if _, err := os.Lstat(req); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("cell generation: restore request: %w", err)
	}
	conf, err := putBackConfiguration(logs, snaps)
	if err != nil {
		return err
	}
	if onlyVoterIs(conf, nodeID) {
		cut, err := putBackCutIndex(logs, snaps)
		if err != nil {
			return err
		}
		m, err := writeCellGenerationMarker(dataDir, cut, CellGenerationRestore, time.Now())
		if err != nil {
			return err
		}
		logMarker(logger, "restore", m)
	} else {
		cellGenerationMarkerSkipped.Add("live_quorum", 1)
		if logger != nil {
			logger.Warn("cell generation: restored into a live cell; no new generation",
				"voters", len(conf.Servers))
		}
	}
	if err := os.Remove(req); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cell generation: remove restore request: %w", err)
	}
	return syncDirOf(req)
}

// markRecoverQuorumGeneration is the recover-quorum writer, called with the
// peers file's configuration after raft.RecoverCluster and before peers.json
// is renamed (raft_recovery.go). A refused recovery leaves no marker, and a
// crash in between recovers again at the next boot, which keeps the
// marker's nonce and the smaller cut.
func markRecoverQuorumGeneration(dataDir, nodeID string, conf raft.Configuration, logs raft.LogStore, snaps raft.SnapshotStore, logger *slog.Logger) error {
	if !onlyVoterIs(conf, nodeID) {
		cellGenerationMarkerSkipped.Add("multi_voter", 1)
		if logger != nil {
			logger.Warn("cell generation: recovery peers file names more than one voter; no new generation (use sandboxd recover-quorum, which writes one)",
				"servers", len(conf.Servers))
		}
		return nil
	}
	cut, err := putBackCutIndex(logs, snaps)
	if err != nil {
		return err
	}
	m, err := writeCellGenerationMarker(dataDir, cut, CellGenerationRecoverQuorum, time.Now())
	if err != nil {
		return err
	}
	logMarker(logger, "recover-quorum", m)
	return nil
}

func logMarker(logger *slog.Logger, what string, m *cellGenerationMarker) {
	if logger == nil {
		return
	}
	logger.Warn("cell generation: history put back; the cell gets a new generation id once this server leads, "+
		"and every node reloads its copy of the cell's state. Until then this server refuses agents and joins. "+
		"If other servers of this cell still run, stop now: this server would split the cell",
		"by", what, "cut_index", m.CutIndex, "nonce", m.Nonce)
}
