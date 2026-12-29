package actionlogexport

import (
	"context"
	"fmt"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/auditexport"
)

// The gateway's index of the cell's calls (internal/actionlogmatch). A
// node asks a gateway whether the log holds the call of a command the
// cell made it run, and the gateway answers "missing" only for a time its
// index covers. So the index must hold every event's call, with its route,
// from its coverage start on, and a pass that cannot promise that starts
// the coverage again:
//
//   - a gap marker, the cell's or the gateway's own: the events it stands
//     for are gone;
//   - a stub for an event the gateway refused: its call is not known;
//   - a jump of the cursor: the cell dropped events another gateway
//     exported and confirmed before this one pulled them. The pass reads
//     their calls back from the stream (S3 and file backends); when it
//     cannot (a webhook, a bus, a missing object, a jump over
//     indexFillMax), it starts the coverage again;
//   - a fresh cursor: what came before is not this gateway's to know;
//   - an index write that failed: the calls of that pass are lost.
//
// The index never moves the cursor: the export comes first, and an index
// that starts again only makes the gateway answer "unknown" for a while.

// indexPass is what one pass adds to the index; nil with no index.
type indexPass struct {
	x       *Exporter
	started time.Time
	entries []store.ActionLogCallIndexEntry
	restart bool
	// caughtUp: the pass read the cell to its end, and holds nothing.
	caughtUp bool
}

// startIndexPass begins a pass's index work, after pickCell. A fresh
// cursor starts the coverage on this process's first write; after that,
// a cursor still at 0 has passed nothing.
func (x *Exporter) startIndexPass() *indexPass {
	if x.index == nil {
		return nil
	}
	return &indexPass{x: x, started: x.now(), restart: x.cur.IndexRestart || (x.cur.Seq == 0 && !x.indexWrote)}
}

// saw takes e, the cell's event, just written.
func (p *indexPass) saw(e cluster.ActionLogEvent) {
	if p == nil {
		return
	}
	if e.Phase == cluster.ActionLogPhaseGap {
		p.restart = true
		return
	}
	if e.CallID != "" {
		p.entries = append(p.entries, store.ActionLogCallIndexEntry{CallID: e.CallID, Route: e.Route, Seq: e.Seq})
	}
}

// lost starts the coverage again: the pass passed events whose calls it
// cannot know.
func (p *indexPass) lost() {
	if p != nil {
		p.restart = true
	}
}

// jump takes events lo..hi, which the cursor passes with no event from
// the cell: their calls are read back from the stream, or the coverage
// starts again.
func (p *indexPass) jump(ctx context.Context, lo, hi uint64) {
	if p == nil || p.restart {
		return
	}
	x := p.x
	r, ok := x.stream.(auditexport.ActionLogCallReader)
	if !ok || hi-lo+1 > indexFillMax {
		p.restart = true
		return
	}
	var got []store.ActionLogCallIndexEntry
	for seq := lo; seq <= hi; seq++ {
		call, found, err := r.ActionLogCall(ctx, x.cur.Cell, seq)
		if err != nil || !found {
			x.logger.Debug("action-log export: could not read a passed event's call back; the index starts again", "seq", seq, "err", err)
			p.restart = true
			return
		}
		if call.ID != "" {
			got = append(got, store.ActionLogCallIndexEntry{CallID: call.ID, Route: call.Route, Seq: seq})
		}
	}
	p.entries = append(p.entries, got...)
}

// flush writes the pass to the index, once. A pass that holds no call and
// did not read the cell to its end writes nothing: a restart it carries
// waits in the cursor for the next write, so no write in between claims
// the time it lost. An idle pass within indexIdleWrite of the last write
// writes nothing either. When the index cannot take the pass, the cursor
// says so (cursor.IndexRestart), the next write starts the coverage
// again, and this pass fails. The pass flushes before every save of the
// cursor (Pass's defers run in turn; maybeConfirm saves after the flush),
// so a crash never leaves a saved cursor past calls the index lost
// without saying so.
func (p *indexPass) flush(ctx context.Context) error {
	if p == nil || p.x.ix != p {
		return nil
	}
	x := p.x
	x.ix = nil
	if len(p.entries) == 0 && !p.caughtUp {
		if p.restart {
			x.cur.IndexRestart = true
		}
		return nil
	}
	if len(p.entries) == 0 && !p.restart && p.started.Sub(x.lastIndexed) < indexIdleWrite {
		return nil
	}
	now := x.now()
	err := x.index.IndexActionLogCalls(ctx, store.ActionLogIndexPass{Cell: x.cur.Cell, Entries: p.entries,
		Started: p.started, CaughtUp: p.caughtUp, Restart: p.restart, Now: now})
	if err != nil {
		x.cur.IndexRestart = true
		return fmt.Errorf("action-log export: index the calls: %w", err)
	}
	x.cur.IndexRestart, x.indexWrote = false, true
	if p.caughtUp {
		x.lastIndexed = p.started
	}
	if now.Sub(x.lastPruned) >= time.Hour {
		if _, err := x.index.PruneActionLogCallIndex(ctx, now.Add(-indexKeep)); err != nil {
			x.logger.Debug("action-log export: could not prune the call index", "err", err)
		} else {
			x.lastPruned = now
		}
	}
	return nil
}
