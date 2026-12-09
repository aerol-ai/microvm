package main

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/auditwitness"
)

// Records a move carried to another node (pkg/auditlog handoff.go): verify
// looks each handoff up in its source's witness, and search shows a carried
// record once, not once per node that holds a copy.

// witnessPins answers auditlog.PinLookup from the witness. A move's pinned
// head is shipped the moment its handoff is written, so it is looked for
// on the handoff's day and the days either side, one day key at a time,
// and only for the sources a node's imports name. Memory is the head
// hashes of the days asked about, never a whole node's window.
type witnessPins struct {
	reader *auditwitness.Reader
	mu     sync.Mutex
	// days holds, by node and UTC day, the heads read and when the witness
	// first locked each.
	days map[pinDay]map[string]time.Time
}

type pinDay struct{ node, day string }

// newWitnessPins is nil without a witness: the walk then checks the frames
// only, and says so.
func newWitnessPins(reader *auditwitness.Reader) *witnessPins {
	if reader == nil {
		return nil
	}
	return &witnessPins{reader: reader, days: map[pinDay]map[string]time.Time{}}
}

// Pinned reports whether nodeID's witness holds head, and since when.
func (p *witnessPins) Pinned(ctx context.Context, nodeID, head string, near time.Time) (time.Time, bool, error) {
	for _, d := range []int{0, -1, 1} {
		day := near.UTC().AddDate(0, 0, d)
		heads, err := p.day(ctx, nodeID, day)
		if err != nil {
			return time.Time{}, false, err
		}
		if at, ok := heads[head]; ok {
			return at, true, nil
		}
	}
	return time.Time{}, false, nil
}

func (p *witnessPins) day(ctx context.Context, nodeID string, day time.Time) (map[string]time.Time, error) {
	key := pinDay{nodeID, day.Format("2006-01-02")}
	p.mu.Lock()
	heads, ok := p.days[key]
	p.mu.Unlock()
	if ok {
		return heads, nil
	}
	list, err := p.reader.HeadsOn(ctx, nodeID, day)
	if err != nil {
		return nil, err
	}
	heads = make(map[string]time.Time, len(list))
	for _, h := range list {
		// The first time the witness locked a head is when it was pinned.
		if _, dup := heads[h.HeadHex]; !dup {
			heads[h.HeadHex] = h.LastModified
		}
	}
	p.mu.Lock()
	p.days[key] = heads
	p.mu.Unlock()
	return heads, nil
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

// handoffsByTarget reads the handoff notes of nodes (one listing each,
// pkg/auditwitness Handoffs) and files them under the node each move went
// to. The caller passes every node in the witness, so a move to a verified
// node is checked even when its source is not verified. bad lists, by
// source, the keys that held something else.
func handoffsByTarget(ctx context.Context, reader *auditwitness.Reader, nodes []string, since time.Time) (map[string][]auditlog.ExpectedImport, map[string][]string, error) {
	expected := map[string][]auditlog.ExpectedImport{}
	bad := map[string][]string{}
	for _, src := range nodes {
		recs, wrong, err := reader.Handoffs(ctx, src, since)
		if err != nil {
			return nil, nil, fmt.Errorf("node %s: %w", src, err)
		}
		bad[src] = wrong
		for _, r := range recs {
			expected[r.Note.Target] = append(expected[r.Note.Target], auditlog.ExpectedImport{
				Source: src, Head: r.HeadHex, At: r.At, Records: r.Note.Records, Sandbox: r.Note.Sandbox,
			})
		}
	}
	return expected, bad, nil
}
