package identity

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// FilePollInterval is how often a changed identity file is noticed without
// a SIGHUP: a deny_subjects entry applies within one poll of the file
// reaching the node (§5.5).
const FilePollInterval = 10 * time.Second

// ErrInvalidAtBoot marks an identity file that was missing or invalid when
// the daemon started. OIDC tokens get 503 until a good file loads; the PAT
// and avm_ tokens are unaffected (§11).
var ErrInvalidAtBoot = errors.New("identity file invalid at boot")

// Watcher keeps the last good identity file, the same machinery as the
// egress operator file: strict load, last good kept in an atomic pointer,
// an mtime poll plus Reload (SIGHUP), and a hash metric for drift between
// nodes. An invalid reload keeps the last good file and counts an error.
type Watcher struct {
	path string
	cur  atomic.Pointer[Config]
	// tried is the mtime of the last attempt, good or bad, so the poll
	// loads one version of the file once and a broken edit counts one
	// error, not one per tick.
	tried    atomic.Int64
	reloadMu sync.Mutex
	bootErr  error
	log      *slog.Logger
	// changed is signalled (never blocking) after every load whose hash
	// differs from the file before it, including the first. RecordChanges
	// drains it.
	changed chan struct{}
	// onReload runs after every Reload but the boot load (see OnReload).
	onReload atomic.Pointer[func()]

	// On a split cell's gateway or worker the file in force is one the
	// customer approved (ApprovedFiles), never the path's file unchecked.
	// waiting is set from Hold until the node's source first answers:
	// nothing is in force meanwhile. approved is set once a version
	// passed: from then on the path's file is never used.
	waiting  atomic.Bool
	approved atomic.Bool
}

// NewWatcher loads path once. A file that is missing or invalid leaves
// BootError set; the poll picks up the fix. An empty path (a split cell's
// data node with no SB_IDENTITY_FILE) loads nothing: such a node uses only
// an approved file (UseApproved).
func NewWatcher(path string, log *slog.Logger) *Watcher {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	w := &Watcher{path: path, log: log, changed: make(chan struct{}, 1)}
	if path == "" {
		return w
	}
	if err := w.Reload(); err != nil {
		w.bootErr = errors.Join(ErrInvalidAtBoot, err)
	}
	return w
}

// Current returns the file in force, or nil when there is none: none has
// loaded yet, or the node waits for its first approved-file answer.
func (w *Watcher) Current() *Config {
	if w == nil || w.waiting.Load() {
		return nil
	}
	return w.cur.Load()
}

// BootError reports a missing or invalid file at startup, until a good one
// loads.
func (w *Watcher) BootError() error {
	if w == nil || w.cur.Load() != nil {
		return nil
	}
	return w.bootErr
}

// Hold puts nothing in force until UseApproved or UsePathFile (pkg/daemon,
// before the API serves). A split cell's data node cannot tell at boot
// whether the customer approved a version that replaced the path's file
// (the Helm file), and using that file even briefly could bring back a
// binding an approved version removed. So until its source first answers,
// a token the file would check gets 503 (ErrIdentityUnavailable); API
// tokens and the operator token never read the file and work throughout.
func (w *Watcher) Hold() {
	if w == nil || w.approved.Load() {
		return
	}
	w.waiting.Store(true)
	identityWaiting.Set(1)
}

// Waiting reports whether the node waits for its first approved-file
// answer.
func (w *Watcher) Waiting() bool { return w != nil && w.waiting.Load() }

// Approved reports whether an approved version is in force.
func (w *Watcher) Approved() bool { return w != nil && w.approved.Load() }

// LastGood is the last good file whether or not it is in force: during
// the wait, the path's file. The approved-file check reads it as the base
// of a first console version (ApprovedFiles.Offer).
func (w *Watcher) LastGood() *Config {
	if w == nil {
		return nil
	}
	return w.cur.Load()
}

// UsePathFile ends the wait with the path's file in force: the node's
// source answered that the customer approved no version yet. It does
// nothing once an approved version is in force.
func (w *Watcher) UsePathFile() {
	if w == nil || w.approved.Load() || !w.waiting.Swap(false) {
		return
	}
	identityWaiting.Set(0)
	publishFileSource(FileSourceHelm, 0)
	if cfg := w.cur.Load(); cfg != nil {
		w.log.Info("identity: the customer approved no identity file yet; using the installed file", "path", w.path, "hash", cfg.Hash())
	} else {
		w.log.Info("identity: the customer approved no identity file yet, and this node has none installed; sign-in through an identity provider stays off", "path", w.path)
	}
	w.signalChanged()
	w.runHook()
}

// UseApproved puts cfg, version of the approved file, in force from now
// on, in place of the path's file and any earlier version. Only
// ApprovedFiles' check hands it one. The reload hook runs, so the issuers'
// keys are fetched for the new file.
func (w *Watcher) UseApproved(cfg *Config, version uint64) {
	if w == nil || cfg == nil {
		return
	}
	w.reloadMu.Lock()
	prev := w.cur.Load()
	w.approved.Store(true)
	w.cur.Store(cfg)
	wasWaiting := w.waiting.Swap(false)
	w.reloadMu.Unlock()
	identityWaiting.Set(0)
	publishFileHash(cfg.Hash())
	publishFileSource(FileSourceApproved, version)
	old := ""
	if prev != nil {
		old = prev.Hash()
	}
	w.log.Info("identity: using an identity file the customer approved", "version", version, "hash", cfg.Hash(), "old_hash", old, "was_waiting", wasWaiting)
	w.signalChanged()
	w.runHook()
}

func (w *Watcher) signalChanged() {
	select {
	case w.changed <- struct{}{}:
	default:
	}
}

func (w *Watcher) runHook() {
	if fn := w.onReload.Load(); fn != nil {
		(*fn)()
	}
}

// OnReload registers fn to run after every later Reload, a SIGHUP or an
// edit the poll noticed, whether or not the file changed and whether or not
// it was valid. The daemon registers Verifier.RefetchKeys here before it
// starts the poll and the SIGHUP handler: the keys belong to the file in
// force, and a SIGHUP with an unchanged file is exactly how an operator
// asks for them to be fetched again after a key compromise. fn must not
// block; it runs on the reloading goroutine, after the reload lock is
// released.
func (w *Watcher) OnReload(fn func()) {
	if w == nil || fn == nil {
		return
	}
	w.onReload.Store(&fn)
}

// Reload re-reads the file now. An unchanged hash swaps nothing and signals
// no change; an invalid file keeps the last good one. Either way the
// OnReload hook runs afterwards.
func (w *Watcher) Reload() error {
	err := w.reload()
	w.runHook()
	return err
}

func (w *Watcher) reload() error {
	w.reloadMu.Lock()
	defer w.reloadMu.Unlock()
	// Once an approved version is in force the path's file is not used:
	// a SIGHUP still refetches the keys (the hook), and reads nothing.
	if w.approved.Load() || w.path == "" {
		return nil
	}
	st, err := os.Stat(w.path)
	if err != nil {
		w.loadFailed(err)
		return err
	}
	w.tried.Store(st.ModTime().UnixNano())
	cfg, err := Load(w.path)
	if err != nil {
		w.loadFailed(err)
		return err
	}
	prev := w.cur.Load()
	if prev != nil && prev.Hash() == cfg.Hash() {
		return nil
	}
	w.cur.Store(cfg)
	if w.waiting.Load() {
		// Not in force yet: UsePathFile publishes and signals it.
		w.log.Info("identity file loaded; waiting for the first approved-file answer before using it", "path", w.path, "hash", cfg.Hash())
		return nil
	}
	publishFileHash(cfg.Hash())
	if prev != nil {
		w.log.Info("identity file reloaded", "path", w.path, "old_hash", prev.Hash(), "new_hash", cfg.Hash())
	} else {
		w.log.Info("identity file loaded", "path", w.path, "hash", cfg.Hash())
	}
	w.signalChanged()
	return nil
}

func (w *Watcher) loadFailed(err error) {
	identityFileLoadErrors.Add(1)
	w.log.Error("identity file invalid; keeping the last good one", "path", w.path, "error", err)
}

// Run polls the file's mtime every interval until ctx ends.
func (w *Watcher) Run(ctx context.Context, interval time.Duration) {
	if w == nil || w.path == "" {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if w.approved.Load() {
				return
			}
			st, err := os.Stat(w.path)
			if err != nil || st.ModTime().UnixNano() == w.tried.Load() {
				continue
			}
			_ = w.Reload()
		}
	}
}

// RecordChanges writes the identity_config evidence (D20) until ctx ends:
// after every change the watcher signals, and at start for the file it
// loaded at boot, it hands the file in force to record. record reports
// whether it is done; while it is not (the cluster audit gate is closed,
// or a durable write failed) it is retried every retry interval. One
// goroutine records, always with the current file, so a slow retry can
// never write an older file over a newer one.
func RecordChanges(ctx context.Context, w *Watcher, record func(Summary) bool, retry time.Duration) {
	if w == nil || record == nil {
		return
	}
	t := time.NewTicker(retry)
	defer t.Stop()
	pending := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.changed:
		case <-t.C:
			if !pending {
				continue
			}
		}
		if cfg := w.Current(); cfg != nil {
			pending = !record(cfg.Summary())
		}
	}
}
