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
	// days holds, by node and UTC day, the heads read: when the witness
	// first locked each, and that version's move note.
	days map[pinDay]map[string]auditlog.Pin
}

type pinDay struct{ node, day string }

// newWitnessPins is nil without a witness: the walk then checks the frames
// only, and says so.
func newWitnessPins(reader *auditwitness.Reader) *witnessPins {
	if reader == nil {
		return nil
	}
	return &witnessPins{reader: reader, days: map[pinDay]map[string]auditlog.Pin{}}
}

// Pinned reports whether nodeID's witness holds head, since when, and the
// move note it carries.
func (p *witnessPins) Pinned(ctx context.Context, nodeID, head string, near time.Time) (auditlog.Pin, bool, error) {
	for _, d := range []int{0, -1, 1} {
		day := near.UTC().AddDate(0, 0, d)
		heads, err := p.day(ctx, nodeID, day)
		if err != nil {
			return auditlog.Pin{}, false, err
		}
		if pin, ok := heads[head]; ok {
			return pin, true, nil
		}
	}
	return auditlog.Pin{}, false, nil
}

func (p *witnessPins) day(ctx context.Context, nodeID string, day time.Time) (map[string]auditlog.Pin, error) {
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
	heads = make(map[string]auditlog.Pin, len(list))
	for _, h := range list {
		// The first time the witness locked a head is when it was pinned,
		// and that version's note is the one the source wrote with it.
		if _, dup := heads[h.HeadHex]; !dup {
			pin := auditlog.Pin{At: h.LastModified}
			if n := h.Handoff; n != nil {
				pin.Note = &auditlog.PinNote{Target: n.Target, Records: n.Records, Sandbox: n.Sandbox}
			}
			heads[h.HeadHex] = pin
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
// node is checked even when its source is not verified; with a large
// fleet that is many listings, so up to parallel run at once. bad lists,
// by source, the keys that held something else.
func handoffsByTarget(ctx context.Context, reader *auditwitness.Reader, nodes []string, since time.Time, parallel int) (map[string][]auditlog.ExpectedImport, map[string][]string, error) {
	type result struct {
		src   string
		recs  []auditwitness.HandoffRecord
		wrong []string
		err   error
	}
	results := make([]result, len(nodes))
	sem := make(chan struct{}, max(parallel, 1))
	var wg sync.WaitGroup
	for i, src := range nodes {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			recs, wrong, err := reader.Handoffs(ctx, src, since)
			results[i] = result{src: src, recs: recs, wrong: wrong, err: err}
		}()
	}
	wg.Wait()
	expected := map[string][]auditlog.ExpectedImport{}
	bad := map[string][]string{}
	for _, r := range results {
		if r.err != nil {
			return nil, nil, fmt.Errorf("node %s: %w", r.src, r.err)
		}
		bad[r.src] = r.wrong
		for _, h := range r.recs {
			expected[h.Note.Target] = append(expected[h.Note.Target], auditlog.ExpectedImport{
				Source: r.src, Head: h.HeadHex, At: h.At, Records: h.Note.Records, Sandbox: h.Note.Sandbox, RetentionDays: h.Note.RetentionDays,
			})
		}
	}
	return expected, bad, nil
}
