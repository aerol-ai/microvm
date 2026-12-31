package runloop

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"sort"
	"time"

	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A plain execution's watcher is the only owner of its toolbox session: it
// ends once the command is done and the session is gone, a 404 says the
// session is gone, or the devbox is deleted. The toolbox runs in the guest,
// which the tenant controls, so a toolbox can fail every read for ever, and
// an execute with a new key starts another watcher each time. Two bounds keep
// that from costing the node without end:
//
//   - watchErrorLifetime: a watcher that has seen nothing but errors (any but
//     a 404) from a running devbox's toolbox for that long gives up. It
//     settles the execution as lost, with watchGiveUpReason, so a reader gets
//     a terminal answer, and ends. The session, if any, stays in the guest.
//   - maxPlainWatchersPerDevbox and maxPlainWatchers: how many plain
//     watchers may be live at once, per devbox so one tenant cannot take
//     everyone's share, and per node as a backstop. A watcher idling on a
//     stopped devbox counts too. Past either, a new plain execution is
//     refused with a 503 and Retry-After before anything is claimed or
//     submitted, and a restart's recovery waits recoveryCapRetry and tries
//     again: it never drops a pending row.
var (
	watchErrorLifetime        = 24 * time.Hour
	maxPlainWatchersPerDevbox = 64
	maxPlainWatchers          = 4096
	capRetryAfter             = 30 // seconds
	recoveryCapRetry          = time.Minute
	// watchNow is the watchers' clock for watchErrorLifetime; tests move it.
	watchNow = time.Now
)

// watchGiveUpReason is the reason a given-up execution is settled with.
func watchGiveUpReason(d time.Duration) string {
	return fmt.Sprintf("the devbox's toolbox did not answer for %s, so this execution's result is unknown; it may have run", d)
}

// The watchers' metrics, on /debug/vars.
var (
	plainWatchersGauge = expvar.NewInt("aerolvm_runloop_exec_watchers")
	watchGiveUps       = expvar.NewInt("aerolvm_runloop_exec_watch_giveups_total")
	watchCapRefusals   = expvar.NewMap("aerolvm_runloop_exec_watch_cap_refusals_total")
)

// capRefusal says which cap refused a plain watcher: "devbox" or "node", or
// "" when it fits.
func (t *execTracker) capRefusalLocked(devbox string) string {
	switch {
	case t.plainByDevbox[devbox] >= t.perDevboxCap:
		return "devbox"
	case len(t.plainLive)+len(t.reserved) >= t.nodeCap:
		return "node"
	}
	return ""
}

func (t *execTracker) takeSlotLocked(devbox string) {
	t.plainByDevbox[devbox]++
	plainWatchersGauge.Set(int64(len(t.plainLive) + len(t.reserved)))
}

func (t *execTracker) releaseSlotLocked(devbox string) {
	if t.plainByDevbox[devbox]--; t.plainByDevbox[devbox] <= 0 {
		delete(t.plainByDevbox, devbox)
	}
	plainWatchersGauge.Set(int64(len(t.plainLive) + len(t.reserved)))
}

// reserve holds a plain-watcher slot for key before its execution is claimed,
// so a request the caps refuse leaves nothing behind. It takes no slot when
// key already has a watcher or a reservation: a retry with the same key never
// counts twice, and never starts a second watcher. added says whether this
// call took the slot (release it with unreserve). refused is the cap that
// refused it, or "".
func (t *execTracker) reserve(devbox, key string) (added bool, refused string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.watchers[key]; ok {
		return false, ""
	}
	if _, ok := t.reserved[key]; ok {
		return false, ""
	}
	if why := t.capRefusalLocked(devbox); why != "" {
		watchCapRefusals.Add(why, 1)
		return false, why
	}
	t.reserved[key] = devbox
	t.takeSlotLocked(devbox)
	return true, ""
}

// unreserve gives key's reserved slot back, unless a watcher took it.
func (t *execTracker) unreserve(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if devbox, ok := t.reserved[key]; ok {
		delete(t.reserved, key)
		t.releaseSlotLocked(devbox)
	}
}

// watchPlain registers a plain execution's watcher for key. It takes key's
// reserved slot, or a free one; started is false when key has a watcher
// already, or when the caps leave no slot (refused names which).
func (t *execTracker) watchPlain(devbox, key string) (started bool, refused string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.watchers[key]; ok {
		return false, ""
	}
	if _, ok := t.reserved[key]; ok {
		delete(t.reserved, key)
	} else {
		if why := t.capRefusalLocked(devbox); why != "" {
			watchCapRefusals.Add(why, 1)
			return false, why
		}
		t.takeSlotLocked(devbox)
	}
	t.plainLive[key] = devbox
	t.watchers[key] = watcherState{lastRead: time.Now()}
	return true, ""
}

// plainWatchers is how many plain-watcher slots devbox holds ("" for the
// node), live and reserved.
func (t *execTracker) plainWatchers(devbox string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if devbox == "" {
		return len(t.plainLive) + len(t.reserved)
	}
	return t.plainByDevbox[devbox]
}

// topDevboxes lists the n devboxes holding the most plain-watcher slots, for
// the log line of a node-cap refusal.
func (t *execTracker) topDevboxes(n int) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	type held struct {
		devbox string
		n      int
	}
	all := make([]held, 0, len(t.plainByDevbox))
	for d, c := range t.plainByDevbox {
		all = append(all, held{d, c})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].n != all[j].n {
			return all[i].n > all[j].n
		}
		return all[i].devbox < all[j].devbox
	})
	var out []string
	for _, h := range all[:min(n, len(all))] {
		out = append(out, fmt.Sprintf("%s=%d", h.devbox, h.n))
	}
	return out
}

// capRefused is the answer to a plain execution the caps refuse.
func (h *handlers) capRefused(devboxID, refused string) error {
	perDevbox, node := h.execs.caps()
	if h.deps.Logger != nil {
		if refused == "node" {
			h.deps.Logger.Warn("runloop execution refused: this node's watchers are at their cap", "devbox_id", devboxID, "cap", node, "top_devboxes", h.execs.topDevboxes(5))
		} else {
			h.deps.Logger.Warn("runloop execution refused: this devbox's watchers are at their cap", "devbox_id", devboxID, "cap", perDevbox)
		}
	}
	if refused == "node" {
		return unavailable(fmt.Sprintf("this node follows %d executions already; retry later", node), capRetryAfter)
	}
	return unavailable(fmt.Sprintf("this devbox has %d executions running already; retry once one ends", perDevbox), capRetryAfter)
}

// giveUp settles a plain execution whose devbox's toolbox failed every read
// for pace.errorLifetime as lost, with watchGiveUpReason, so its readers get
// a terminal answer instead of waiting on a toolbox that does not answer. A
// row that already holds an outcome keeps it. It reports whether nothing is
// owed any more; false leaves the watcher to try again.
func (h *handlers) giveUp(ctx context.Context, devboxID string, ref execRef, pace watchPace, last error) bool {
	reason := watchGiveUpReason(pace.errorLifetime)
	fingerprint := ledgerKey(devboxID, ref)
	rec, err := h.deps.Service.GetExecLedger(ctx, fingerprint)
	switch {
	case errors.Is(err, store.ErrNotFound):
		// Released by a refused submit: nothing ran, nothing is owed.
	case err != nil:
		return false
	case rec.State != models.RequestStatePending:
		// Settled meanwhile.
	default:
		target := rec.TargetID
		if _, ok := service.DecodeExecOutcome(target); !ok {
			target = service.ExecOutcome{Lost: true, Reason: reason}.Encode()
		}
		if err := h.completeLedger(ctx, fingerprint, target); err != nil && !errors.Is(err, store.ErrNotFound) {
			if h.deps.Logger != nil {
				h.deps.Logger.Warn("runloop execution watcher: could not settle a given-up execution", "devbox_id", devboxID, "execution_id", ref.id(), "error", err)
			}
			return false
		}
	}
	watchGiveUps.Add(1)
	if h.deps.Logger != nil {
		h.deps.Logger.Warn("runloop execution watcher gave up: the devbox's toolbox failed every read", "devbox_id", devboxID, "execution_id", ref.id(), "for", pace.errorLifetime, "last_error", last)
	}
	return true
}

// caps returns the tracker's per-devbox and node caps.
func (t *execTracker) caps() (perDevbox, node int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.perDevboxCap, t.nodeCap
}
