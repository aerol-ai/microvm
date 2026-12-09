package main

import (
	"context"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/auditwitness"
)

// Records a move carried to another node (pkg/auditlog handoff.go): verify
// looks each handoff up in its source's witness, and search shows a carried
// record once, not once per node that holds a copy.

// witnessPins answers auditlog.PinLookup from the witness. A node's heads
// are read once, from the day before the earliest handoff asked about;
// the nodes verify walks seed it with what they already read.
type witnessPins struct {
	reader *auditwitness.Reader
	mu     sync.Mutex
	heads  map[string]pinnedHeads
}

type pinnedHeads struct {
	since time.Time
	at    map[string]time.Time
}

// newWitnessPins is nil without a witness: the walk then checks the frames
// only, and says so.
func newWitnessPins(reader *auditwitness.Reader) *witnessPins {
	if reader == nil {
		return nil
	}
	return &witnessPins{reader: reader, heads: map[string]pinnedHeads{}}
}

// seed keeps heads a node's own walk read, so a handoff in its window costs
// no second read.
func (p *witnessPins) seed(nodeID string, since time.Time, hist auditwitness.History) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if have, ok := p.heads[nodeID]; ok && !since.Before(have.since) {
		return
	}
	p.heads[nodeID] = pinnedHeadsOf(since, hist)
}

func pinnedHeadsOf(since time.Time, hist auditwitness.History) pinnedHeads {
	ph := pinnedHeads{since: since, at: make(map[string]time.Time, len(hist.Heads)+1)}
	if hp := hist.Prior; hp != nil {
		ph.at[hp.HeadHex] = hp.LastModified
	}
	for _, h := range hist.Heads {
		// The first time the witness locked a head is when it was pinned.
		if _, dup := ph.at[h.HeadHex]; !dup {
			ph.at[h.HeadHex] = h.LastModified
		}
	}
	return ph
}

// Pinned reports whether nodeID's witness holds head, and since when.
func (p *witnessPins) Pinned(ctx context.Context, nodeID, head string, near time.Time) (time.Time, bool, error) {
	// History reads from the day before since, so this covers a ship that
	// landed just after midnight on the witness's clock.
	since := near.UTC().Add(-time.Hour)
	p.mu.Lock()
	ph, ok := p.heads[nodeID]
	p.mu.Unlock()
	if !ok || since.Before(ph.since) {
		hist, err := p.reader.History(ctx, nodeID, since)
		if err != nil {
			return time.Time{}, false, err
		}
		ph = pinnedHeadsOf(since, hist)
		p.mu.Lock()
		p.heads[nodeID] = ph
		p.mu.Unlock()
	}
	at, ok := ph.at[head]
	return at, ok, nil
}

// carriedCopies remembers the carried records search has shown. Only the
// carried kinds can have copies, and they are few, so the set stays small
// next to a search over every record.
type carriedCopies struct {
	shown map[string]bool
}

// seen reports whether ev was already shown, from any node.
func (c *carriedCopies) seen(ev auditlog.Event) bool {
	if !auditlog.IsCarriedKind(ev.Kind) {
		return false
	}
	key := ev.EventID + "|" + auditlog.ContentHash(ev)
	if c.shown[key] {
		return true
	}
	if c.shown == nil {
		c.shown = map[string]bool{}
	}
	c.shown[key] = true
	return false
}
