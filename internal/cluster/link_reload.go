package cluster

// Orchestrator file reload: Phase 2 item 1 of plans/managed-sandbox-plane.md
// (ER6 item 3, threat row 3). A gateway re-reads SB_CLUSTER_ORCHESTRATOR_FILE
// and moves its links to the endpoints it lists, with no restart. A file
// that fails config.ParseOrchestratorFile (no endpoints, a bad one, a typo
// in a field) or cannot be read is refused: the gateway keeps the last
// good file and its links, counts the refusal and logs it. A Kubernetes
// Secret or ConfigMap update swaps the mounted file in one step, so a
// poll never sees half a file; a hand edit that does is refused, and the
// next poll takes the finished one.
//
// Trust is not in this file. The link trusts the cluster CA loaded at boot
// (ca.crt, the customer's root in BYOC), and which sub-CA may sign the
// orchestrator role is the role pins file's (SB_CLUSTER_CA_PINS_FILE,
// ca_pins.go), which reloads on its own and closes a link its new pins
// refuse.

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/loglimit"
)

// orchestratorFileEvery is how often a gateway re-reads its orchestrator
// file. A read of a small local file; an endpoint change takes effect
// within this.
var orchestratorFileEvery = 5 * time.Second

// orchestratorFileWatch is a gateway's reload loop.
type orchestratorFileWatch struct {
	path string
	// every is the poll; 0 means orchestratorFileEvery.
	every time.Duration
	// good is the file in use; bad is the last refused read, so one bad
	// file is counted and logged once, not every poll.
	good, bad []byte
	apply     func(eps []string) (added, removed int)
	logger    *slog.Logger
	log       loglimit.Limiter
}

func (w *orchestratorFileWatch) run(ctx context.Context) {
	every := w.every
	if every <= 0 {
		every = orchestratorFileEvery
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.check()
		}
	}
}

// check reads the file once and applies it if it changed and checks out.
func (w *orchestratorFileWatch) check() {
	data, err := os.ReadFile(w.path)
	if err == nil && bytes.Equal(data, w.good) {
		w.setBad(nil)
		return
	}
	var f config.OrchestratorFile
	if err == nil {
		f, err = config.ParseOrchestratorFile(data)
	}
	if err != nil {
		// A read error has no bytes; its text stands for them.
		seen := data
		if seen == nil {
			seen = []byte(err.Error())
		}
		if !bytes.Equal(seen, w.bad) {
			w.setBad(seen)
			linkOrchestratorFileRejected.Add(1)
			w.log.Warn(w.logger, w.path, "cluster link: refused the orchestrator file; kept the last good one",
				"path", w.path, "error", err)
		}
		return
	}
	added, removed := w.apply(f.Endpoints)
	w.good = data
	w.setBad(nil)
	linkOrchestratorFileReloads.Add(1)
	if w.logger != nil {
		w.logger.Info("cluster link: orchestrator file reloaded",
			"path", w.path, "endpoints", f.Endpoints, "added", added, "removed", removed)
		logUnknownOrchestratorFields(w.logger, w.path, f)
	}
}

// logUnknownOrchestratorFields says once per file read which of its fields
// this build skipped (config.ParseOrchestratorFile): a newer operator
// wrote it, and this gateway runs without what the field asks for.
func logUnknownOrchestratorFields(logger *slog.Logger, path string, f config.OrchestratorFile) {
	if logger != nil && len(f.Unknown) > 0 {
		logger.Warn("cluster link: the orchestrator file has fields this build does not know; skipped them",
			"path", path, "fields", f.Unknown)
	}
}

// setBad records the refused read, and the gauge that says the file on
// disk is not the one in use.
func (w *orchestratorFileWatch) setBad(b []byte) {
	w.bad = b
	if b == nil {
		linkOrchestratorFileBad.Set(0)
		return
	}
	linkOrchestratorFileBad.Set(1)
}
