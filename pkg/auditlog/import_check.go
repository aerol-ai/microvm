package auditlog

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// What `aerolvm audit verify` checks of the records a move carried onto the
// node it walks (handoff.go). A frame is an audit_import header, the
// handoff, then the listed records, written as one batch, so nothing else
// sits inside it. Frames nest: a sandbox that moved twice carries the first
// move's frame inside the second's, unchanged, because a copy keeps its
// content and only its links change.

// PinLookup answers whether nodeID's witness locked head, and when (the
// witness's own clock). near is the handoff's time: a reader loads the
// node's heads from about then.
type PinLookup interface {
	Pinned(ctx context.Context, nodeID, head string, near time.Time) (at time.Time, ok bool, err error)
}

// ImportReport is one frame the walk checked.
type ImportReport struct {
	SandboxID string `json:"sandbox_id"`
	// Source wrote the handoff; Importer wrote the header.
	Source    string    `json:"source"`
	Importer  string    `json:"importer"`
	HandoffID string    `json:"handoff_event_id"`
	Handoff   string    `json:"handoff_hash"`
	At        time.Time `json:"handoff_time"`
	Records   int       `json:"records"`
	// Expired counts listed records retention has since cut to stubs. A
	// stub's content is gone, so only its time is checked, against the list.
	Expired int `json:"expired,omitempty"`
	// HandoffExpired is true when retention cut the handoff itself: then
	// every listed record must be a stub too, and nothing of the frame can
	// be checked against the source.
	HandoffExpired bool  `json:"handoff_expired,omitempty"`
	Gaps           int64 `json:"gaps,omitempty"`
	Truncated      int   `json:"truncated,omitempty"`
	// Depth is 0 for a move onto this node, 1 for the move before it, ...
	Depth int `json:"depth,omitempty"`
	// OK is false when the frame contradicts its handoff (a FAIL).
	OK bool `json:"ok"`
	// Pinned is true when the source's witness holds the handoff's hash.
	Pinned   bool       `json:"pinned"`
	PinnedAt *time.Time `json:"pinned_at,omitempty"`
}

// maxImportReports bounds the frames one node report lists.
const maxImportReports = 1000

type importFrame struct {
	hdr    ImportHeader
	pos    int // records of the frame seen so far: 0 means the handoff is next
	report *ImportReport
	// oldestLive and newestStub are the frame's members so far. Retention
	// cuts by time, oldest first, so a stub newer than a whole member of the
	// same frame was not cut by retention.
	oldestLive, newestStub time.Time
}

type importChecker struct {
	open    []*importFrame
	reports []*ImportReport
	extra   int
}

// add takes one record that linked into the chain, in chain order.
func (c *importChecker) add(v *nodeVerifier, ev Event, where string) {
	stub := ev.Kind == KindRetentionRedacted
	for _, f := range c.open {
		c.step(v, f, ev, stub, where)
	}
	// c.open runs outermost first. A frame inside another ends with it or
	// before it; one that would outlive the frame around it was not written
	// as one batch.
	for i, f := range c.open {
		if f.pos <= f.hdr.Records {
			continue
		}
		for _, inner := range c.open[i+1:] {
			if inner.pos <= inner.hdr.Records {
				v.fail("%s: the import of %s's handoff %s runs past the end of the frame it sits in", where, inner.hdr.Source, inner.hdr.HandoffID)
				inner.report.OK = false
			}
		}
		c.open = c.open[:i]
		break
	}
	if ev.Kind != KindAuditImport {
		return
	}
	hdr, err := ParseImportHeader(ev.Ref)
	if err != nil {
		v.fail("%s: import header %s: %v", where, ev.EventID, err)
		return
	}
	rep := &ImportReport{SandboxID: ev.SandboxID, Source: hdr.Source, Importer: ev.NodeID, HandoffID: hdr.HandoffID,
		Handoff: hdr.Hash, Records: hdr.Records, Depth: len(c.open), OK: true}
	if len(c.reports) < maxImportReports {
		c.reports = append(c.reports, rep)
	} else {
		c.extra++
	}
	c.open = append(c.open, &importFrame{hdr: hdr, report: rep})
}

func (c *importChecker) step(v *nodeVerifier, f *importFrame, ev Event, stub bool, where string) {
	defer func() { f.pos++ }()
	fail := func(format string, args ...any) {
		v.fail("%s: "+format, append([]any{where}, args...)...)
		f.report.OK = false
	}
	if f.pos == 0 {
		// The handoff. Its time is newer than every record it lists, so
		// once retention cuts it, every listed record is a stub too.
		f.report.At = ev.Time.UTC()
		if stub {
			f.report.HandoffExpired = true
			return
		}
		h, err := CheckHandoff(f.hdr, ev, f.report.Importer)
		if err != nil {
			fail("%v", err)
			return
		}
		f.report.Gaps, f.report.Truncated = h.Gaps, h.Truncated
		return
	}
	hash, listedAt, _ := splitCarriedEntry(f.hdr.Hashes[f.pos-1])
	at := ev.Time.UTC()
	switch {
	case stub && !at.Equal(listedAt):
		fail("the stub at position %d of the import of %s's handoff %s has time %s, but the handoff listed %s there",
			f.pos, f.hdr.Source, f.hdr.HandoffID, at.Format(time.RFC3339Nano), listedAt.Format(time.RFC3339Nano))
	case stub && !f.oldestLive.IsZero() && f.oldestLive.Before(at):
		fail("the stub at position %d of the import of %s's handoff %s is newer than a record of the same import that is still whole: retention cuts the oldest first",
			f.pos, f.hdr.Source, f.hdr.HandoffID)
	case stub:
		if at.After(f.newestStub) {
			f.newestStub = at
		}
		f.report.Expired++
	case f.report.HandoffExpired:
		fail("record %s is still whole, but the handoff %s it follows (from %s) was cut to a stub: retention cuts the older records first",
			ev.EventID, f.hdr.HandoffID, f.hdr.Source)
	case ContentHash(ev) != hash || !at.Equal(listedAt):
		fail("record %s is not the one %s's handoff %s listed at position %d", ev.EventID, f.hdr.Source, f.hdr.HandoffID, f.pos)
	case at.Before(f.newestStub):
		fail("record %s of the import of %s's handoff %s is older than a stub of the same import: retention cuts the oldest first",
			ev.EventID, f.hdr.Source, f.hdr.HandoffID)
	default:
		if f.oldestLive.IsZero() || at.Before(f.oldestLive) {
			f.oldestLive = at
		}
	}
}

// reset drops the open frames: the walk resumed past a gap, so the records
// between are not in the evidence and a frame cannot be checked.
func (c *importChecker) reset(v *nodeVerifier, why string) {
	for _, f := range c.open {
		v.warn("the import of %s's handoff %s could not be checked to its end: %s", f.hdr.Source, f.hdr.HandoffID, why)
	}
	c.open = nil
}

// finish reports frames the evidence ends inside, then looks each checked
// frame's handoff up in its source's witness.
func (c *importChecker) finish(ctx context.Context, v *nodeVerifier) error {
	if len(c.open) > 0 {
		c.reset(v, "the evidence ends inside it (the rest is not exported yet, or the local copy is short)")
	}
	pins := v.in.Pins
	for _, r := range c.reports {
		if !r.OK || r.At.IsZero() {
			continue
		}
		if pins == nil {
			continue
		}
		at, ok, err := pins.Pinned(ctx, r.Source, r.Handoff, r.At)
		if err != nil {
			return fmt.Errorf("look up node %s's witnessed heads: %w", r.Source, err)
		}
		if ok {
			t := at.UTC()
			r.Pinned, r.PinnedAt = true, &t
			continue
		}
		if r.HandoffExpired {
			v.warn("the import of %s's handoff %s (sandbox %s, %s) has expired here, and %s's witness holds no head %s either: nothing ties this import to %s",
				r.Source, r.HandoffID, r.SandboxID, r.At.Format(time.RFC3339), r.Source, short(r.Handoff), r.Source)
			continue
		}
		v.warn("%d records of sandbox %s carried from %s (handoff %s at %s) are not proven to be %s's: its witness holds no head %s. Its witness ship may have failed at the move, or the records were made up on this node",
			r.Records, r.SandboxID, r.Source, r.HandoffID, r.At.Format(time.RFC3339), r.Source, short(r.Handoff))
	}
	if pins == nil && len(c.reports) > 0 {
		v.warn("no witness given: %d imports were checked against their handoffs, but no handoff against its source's witness", len(c.reports))
	}
	for _, r := range c.reports {
		v.rep.Imports = append(v.rep.Imports, *r)
	}
	if c.extra > 0 {
		v.warn("%d more imports were checked than this report lists", c.extra)
	}
	return nil
}

// ImportSummary is one line for a human report.
func ImportSummary(r ImportReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d records of sandbox %s from %s", r.Records, r.SandboxID, r.Source)
	if r.Depth > 0 {
		fmt.Fprintf(&b, " (an earlier move, via %s)", r.Importer)
	}
	switch {
	case !r.OK:
		b.WriteString(": FAIL")
	case r.HandoffExpired:
		b.WriteString(": expired, not checked")
		if r.Pinned {
			fmt.Fprintf(&b, " (the handoff %s was witnessed %s)", short(r.Handoff), r.PinnedAt.Format(time.RFC3339))
		}
		return b.String()
	case r.Pinned:
		fmt.Fprintf(&b, ": match the handoff %s witnessed %s", short(r.Handoff), r.PinnedAt.Format(time.RFC3339))
	default:
		fmt.Fprintf(&b, ": match the handoff %s, which is not witnessed", short(r.Handoff))
	}
	if r.Expired > 0 {
		fmt.Fprintf(&b, "; %d expired", r.Expired)
	}
	if r.Gaps > 0 || r.Truncated > 0 {
		fmt.Fprintf(&b, "; the source wrote %d gap markers and left %d records behind", r.Gaps, r.Truncated)
	}
	return b.String()
}
