package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"time"
)

// Live cell caps (plans/managed-sandbox-plane.md Phase 6 item 6, "caps
// change live"; trial PR 6): SB_CLUSTER_LIMITS_FILE.
//
// A trial's caps change without a restart. The operator writes them into a
// ConfigMap that is mounted into each server (key limits.json), and every
// server reads the file again when it changes. The leader checks the caps
// before it proposes, as before (cell_limits.go): nothing is in the FSM,
// so there is no Raft entry, no version gate and no second writer. The
// cost: after a change, servers may disagree for up to kubelet's sync
// window (a minute or two). A commercial cap can take that. A server whose
// caps stay behind the spec's raises AerolVMCellLimitsBehind.
//
// The file is {"max_sandboxes": N, "max_workers": N, "generation": N}.
// Both caps must be there (0 is no cap, as in the settings), so a cap
// left out never reads as no cap. A field this build does not know is
// passed over, for a newer operator.
//
//   - A file that does not read, does not parse or is out of bounds keeps
//     the caps in force (the last good file's, or the settings'). The
//     server logs it and counts it in
//     aerolvm_cluster_cell_limits_file_errors_total. It never falls open
//     to no cap.
//   - No file at the start: the settings, SB_CLUSTER_MAX_SANDBOXES and
//     SB_CLUSTER_MAX_WORKERS, which the operator also sets as the caps a
//     server starts with.
//   - A file that goes away after it was read keeps the caps of its last
//     good version. The settings are the caps the pod was made with, and
//     a change since then reached this server only through the file, so
//     they may be old. A pod made again starts with the settings of that
//     moment.
//   - kubelet changes a ConfigMap volume by swapping its ..data link. The
//     poll stats the path through the link every cellLimitsFilePoll, and
//     reads the file again when it is another file, or its size or time
//     changed.
//
// The server reads the file once in New, before it serves, so its first
// admission already has the file's caps.

const (
	cellLimitsFilePoll = 10 * time.Second

	maxCellSandboxCap = 1_000_000
	maxCellWorkerCap  = 10_000
	// maxCellLimitsFileBytes bounds the read: the file is three numbers.
	maxCellLimitsFileBytes = 64 << 10
)

var (
	// The caps in force on this server, and the generation of the file
	// they came from: 0 while the file is set but not in force (the
	// settings' caps are), -1 with no file set. Every server sets them, so
	// AerolVMCellLimitsBehind can compare each server that reads a file
	// with the spec.
	cellMaxSandboxesGauge     = expvar.NewInt("aerolvm_cluster_cell_max_sandboxes")
	cellMaxWorkersGauge       = expvar.NewInt("aerolvm_cluster_cell_max_workers")
	cellLimitsGenerationGauge = expvar.NewInt("aerolvm_cluster_cell_limits_generation")
	// cellLimitsFileErrors counts the reads of the file that kept the caps
	// in force: a read error, a file that does not parse, a cap out of
	// bounds.
	cellLimitsFileErrors = expvar.NewInt("aerolvm_cluster_cell_limits_file_errors_total")
)

// Every expvar name stays a literal at its NewInt call: the support
// bundle's guard reads them from the code.
func init() { cellLimitsGenerationGauge.Set(-1) }

// fileCaps are caps a server read from SB_CLUSTER_LIMITS_FILE.
type fileCaps struct {
	maxSandboxes, maxWorkers int
	generation               int64
}

// sandboxCap is the sandbox cap in force: the file's while one is, else
// SB_CLUSTER_MAX_SANDBOXES.
func (c *Cluster) sandboxCap() int {
	if f := c.cellFileCaps.Load(); f != nil {
		return f.maxSandboxes
	}
	return c.cfg.ClusterMaxSandboxes
}

// workerCap is the worker cap in force, as sandboxCap.
func (c *Cluster) workerCap() int {
	if f := c.cellFileCaps.Load(); f != nil {
		return f.maxWorkers
	}
	return c.cfg.ClusterMaxWorkers
}

// publishCellCaps sets the gauges to the caps in force.
func (c *Cluster) publishCellCaps() {
	gen := int64(-1)
	if c.cfg.ClusterLimitsFile != "" {
		gen = 0
	}
	if f := c.cellFileCaps.Load(); f != nil {
		gen = f.generation
	}
	cellMaxSandboxesGauge.Set(int64(c.sandboxCap()))
	cellMaxWorkersGauge.Set(int64(c.workerCap()))
	cellLimitsGenerationGauge.Set(gen)
}

// parseCellLimitsFile reads the file's caps.
func parseCellLimitsFile(raw []byte) (fileCaps, error) {
	var f struct {
		MaxSandboxes *int   `json:"max_sandboxes"`
		MaxWorkers   *int   `json:"max_workers"`
		Generation   *int64 `json:"generation"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&f); err != nil {
		return fileCaps{}, fmt.Errorf("not JSON: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fileCaps{}, errors.New("more than one JSON value")
	}
	switch {
	case f.MaxSandboxes == nil || f.MaxWorkers == nil || f.Generation == nil:
		return fileCaps{}, errors.New("max_sandboxes, max_workers and generation must all be set")
	case *f.MaxSandboxes < 0 || *f.MaxSandboxes > maxCellSandboxCap:
		return fileCaps{}, fmt.Errorf("max_sandboxes %d is not from 0 (no cap) to %d", *f.MaxSandboxes, maxCellSandboxCap)
	case *f.MaxWorkers < 0 || *f.MaxWorkers > maxCellWorkerCap:
		return fileCaps{}, fmt.Errorf("max_workers %d is not from 0 (no cap) to %d", *f.MaxWorkers, maxCellWorkerCap)
	case *f.Generation < 0:
		return fileCaps{}, fmt.Errorf("generation %d is below 0", *f.Generation)
	}
	return fileCaps{maxSandboxes: *f.MaxSandboxes, maxWorkers: *f.MaxWorkers, generation: *f.Generation}, nil
}

// cellLimitsFile follows SB_CLUSTER_LIMITS_FILE for one server.
type cellLimitsFile struct {
	c    *Cluster
	path string
	log  *slog.Logger
	// read is the file last read, good or bad; nil when there was none.
	// A bad file is not read again until it changes, so it is logged and
	// counted once per change.
	read os.FileInfo
}

// poll reads the file again if it changed, and puts its caps in force.
func (w *cellLimitsFile) poll() {
	info, err := os.Stat(w.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// The last good file's caps stay: the settings may be older than
		// them (see above). Read again once it is back.
		if w.read != nil {
			w.log.Warn("cluster: the cell limits file is gone; the caps of its last version stay in force", "path", w.path,
				"max_sandboxes", w.c.sandboxCap(), "max_workers", w.c.workerCap())
		}
		w.read = nil
		return
	case err != nil:
		w.fail(err)
		return
	}
	if w.read != nil && os.SameFile(w.read, info) && w.read.Size() == info.Size() && w.read.ModTime().Equal(info.ModTime()) {
		return
	}
	raw, err := readCellLimitsFile(w.path)
	if err != nil {
		// Not noted as read: the next poll tries again.
		w.fail(err)
		return
	}
	w.read = info
	caps, err := parseCellLimitsFile(raw)
	if err != nil {
		w.fail(err)
		return
	}
	old := w.c.cellFileCaps.Swap(&caps)
	w.c.publishCellCaps()
	if old == nil || *old != caps {
		w.log.Info("cluster: cell caps from the limits file", "path", w.path,
			"max_sandboxes", caps.maxSandboxes, "max_workers", caps.maxWorkers, "generation", caps.generation)
	}
}

// fail keeps the caps in force, and says so.
func (w *cellLimitsFile) fail(err error) {
	cellLimitsFileErrors.Add(1)
	w.log.Error("cluster: the cell limits file cannot be used; the caps in force stay", "path", w.path, "error", err.Error(),
		"max_sandboxes", w.c.sandboxCap(), "max_workers", w.c.workerCap())
}

func readCellLimitsFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxCellLimitsFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxCellLimitsFileBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxCellLimitsFileBytes)
	}
	return raw, nil
}

// readCellLimitsFileFirst reads the file once, before the server serves,
// and returns what follows it; nil with no SB_CLUSTER_LIMITS_FILE, which
// only sets the gauges.
func (c *Cluster) readCellLimitsFileFirst() *cellLimitsFile {
	c.publishCellCaps()
	if c.cfg.ClusterLimitsFile == "" {
		return nil
	}
	w := &cellLimitsFile{c: c, path: c.cfg.ClusterLimitsFile, log: c.logger}
	w.poll()
	if c.cellFileCaps.Load() == nil {
		c.logger.Warn("cluster: no usable cell limits file yet; the settings' caps are in force", "path", w.path,
			"max_sandboxes", c.cfg.ClusterMaxSandboxes, "max_workers", c.cfg.ClusterMaxWorkers)
	}
	return w
}

// startCellLimitsFilePoll reads the file again every every until Close.
func (c *Cluster) startCellLimitsFilePoll(w *cellLimitsFile, every time.Duration) {
	if w == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cellLimitsFileStop = cancel
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				w.poll()
			}
		}
	}()
}
