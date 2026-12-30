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

// PinLookup answers whether nodeID's witness locked head, when (the
// witness's own clock), and with what move note. near is the handoff's
// time: a reader loads the node's heads from about then.
type PinLookup interface {
	Pinned(ctx context.Context, nodeID, head string, near time.Time) (pin Pin, ok bool, err error)
}

// Pin is a head a node's witness locked: when it first did, and the move
// note that version carries (nil for none).
type Pin struct {
	At   time.Time
	Note *PinNote
}

// PinNote is a pinned head's move note (pkg/auditwitness HandoffNote): the
// node the records went to, how many, and the sandbox's HandoffSandboxKey.
type PinNote struct {
	Target  string
	Records int
	Sandbox string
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
	HandoffExpired bool `json:"handoff_expired,omitempty"`
	// Retention is what the frame's stubs were judged by: the longer of the
	// source's pinned retention and --retention ("30d"), "never" when the
	// source never cuts records, empty when no retention is known.
	Retention string `json:"retention,omitempty"`
	Gaps      int64  `json:"gaps,omitempty"`
	Truncated int    `json:"truncated,omitempty"`
	// Depth is 0 for a move onto this node, 1 for the move before it, ...
	Depth int `json:"depth,omitempty"`
	// OK is false when the frame contradicts its handoff (a FAIL).
	OK bool `json:"ok"`
	// Pinned is true when the source's witness holds the handoff's hash.
	Pinned   bool       `json:"pinned"`
	PinnedAt *time.Time `json:"pinned_at,omitempty"`
	// ProvesStubs is true when the pin also proves what the frame's stubs
	// stood for (importChecker.proof): the handoff is whole, the pinned
	// head's note names this move, and no frame before it used that pin.
	// Even then the frame's last stub needs a head after it (stubProof).
	ProvesStubs bool `json:"proves_stubs,omitempty"`

	// parent is the frame this one sits in (nil at depth 0); target is the
	// node the move must have gone to: this node, or the parent's source;
	// sandboxKey is HandoffSandboxKey of the header's sandbox.
	parent             *ImportReport
	target, sandboxKey string
	// afterNamed is true when the header follows a whole record a
	// witnessed head names (stubProof); namedAt is when the witness first
	// stored such a head.
	afterNamed bool
	namedAt    time.Time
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
	// keep is how long retention keeps a record (retentionFor); known is
	// false when nothing says, never true when records are never cut.
	keep         time.Duration
	known, never bool
}

type importChecker struct {
	open    []*importFrame
	reports []*ImportReport
	extra   int
	// warned keeps one warning per source and pinned retention.
	warned map[string]bool
}

// retentionFor sets the retention f's stubs are judged by: the longer of
// the source's pinned one (pinned, when the handoff is whole) and
// --retention. A pinned 0 means the source never cuts records. A flag
// shorter than the pinned retention is warned about once per source: the
// pinned one is used, so a short flag cannot pass a stub.
func (c *importChecker) retentionFor(v *nodeVerifier, f *importFrame, pinned *Handoff) {
	flag := v.in.Retention
	switch {
	case pinned != nil && pinned.RetentionDays == 0:
		f.known, f.never, f.report.Retention = true, true, "never"
		return
	case pinned != nil:
		f.known, f.keep = true, max(flag, pinned.Retention())
		if flag > 0 && flag < pinned.Retention() {
			key := fmt.Sprintf("%s/%d", f.hdr.Source, pinned.RetentionDays)
			if !c.warned[key] {
				if c.warned == nil {
					c.warned = map[string]bool{}
				}
				c.warned[key] = true
				v.warn("node %s's handoffs pin a retention of %dd, longer than --retention %s: stubs of the records it handed off are judged by %dd",
					f.hdr.Source, pinned.RetentionDays, formatDays(flag), pinned.RetentionDays)
			}
		}
	case flag > 0:
		f.known, f.keep = true, flag
	}
	if f.known {
		f.report.Retention = formatDays(f.keep)
	}
}

// formatDays prints a retention as whole days, or hours under a day.
func formatDays(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	return d.String()
}

// retentionCut reports why retention could not have cut a record of f
// listed at at, or "" when it could have: the record is older than the
// retention period at the verification time.
func (f *importFrame) retentionCut(at, now time.Time) string {
	switch {
	case !f.known:
		return "no retention is known for it (give --retention)"
	case f.never:
		return "its source never cuts audit records (its handoff pins no retention)"
	case !at.Before(now.Add(-f.keep)):
		return fmt.Sprintf("it is %s old, inside the retention of %s", now.Sub(at).Round(time.Minute), formatDays(f.keep))
	}
	return ""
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
		Handoff: hdr.Hash, Records: hdr.Records, Depth: len(c.open), OK: true,
		target: v.in.NodeID, sandboxKey: HandoffSandboxKey(ev.SandboxID, ev.IncarnationID)}
	if n := len(c.open); n > 0 {
		rep.parent, rep.target = c.open[n-1].report, c.open[n-1].hdr.Source
	}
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
			c.retentionFor(v, f, nil)
			v.expected.hold(f.hdr.Hash, true)
			return
		}
		h, err := CheckHandoff(f.hdr, ev, f.report.Importer)
		if err != nil {
			fail("%v", err)
			return
		}
		c.retentionFor(v, f, &h)
		v.expected.hold(f.hdr.Hash, false)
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
	case stub && f.retentionCut(at, v.in.Now) != "":
		fail("the stub at position %d of the import of %s's handoff %s cannot be retention's: %s",
			f.pos, f.hdr.Source, f.hdr.HandoffID, f.retentionCut(at, v.in.Now))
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

// innermost is the report of the innermost frame open now: the one whose
// listed records the next record falls in. nil when none is.
func (c *importChecker) innermost() *ImportReport {
	if len(c.open) == 0 {
		return nil
	}
	return c.open[len(c.open)-1].report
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
	used := map[[2]string]bool{}
	for _, r := range c.reports {
		if !r.OK || r.At.IsZero() {
			continue
		}
		if pins == nil {
			c.expiredHandoff(v, r)
			continue
		}
		pin, ok, err := pins.Pinned(ctx, r.Source, r.Handoff, r.At)
		if err != nil {
			return fmt.Errorf("look up node %s's witnessed heads: %w", r.Source, err)
		}
		if ok {
			t := pin.At.UTC()
			r.Pinned, r.PinnedAt = true, &t
			c.expiredHandoff(v, r)
			c.proof(v, r, pin.Note, used)
			continue
		}
		if r.HandoffExpired {
			c.expiredHandoff(v, r)
			v.warn("the import of %s's handoff %s (sandbox %s, %s) has expired here, and %s's witness has no head %s near that time (the day before or after it) either: nothing ties this import to %s",
				r.Source, r.HandoffID, r.SandboxID, r.At.Format(time.RFC3339), r.Source, short(r.Handoff), r.Source)
			continue
		}
		v.warn("%d records of sandbox %s carried from %s (handoff %s at %s) are not proven to be %s's: its witness has no head %s near that time (the day before or after it). Its witness ship may have failed at the move, the handoff's time may be wrong, or the records were made up on this node",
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

// proof decides whether r's pin proves what its stubs stood for (#2666
// review). A pin proves only the head it names: a copy of a pinned move, or
// a made-up frame that names any head its source's witness ever stored,
// must prove nothing. So the handoff must be whole (its list is then the
// pinned one), the head's note must name the node the move went to, the
// header's record count and its sandbox, and each pin proves one frame:
// the first in the chain.
func (c *importChecker) proof(v *nodeVerifier, r *ImportReport, note *PinNote, used map[[2]string]bool) {
	key := [2]string{r.Source, r.Handoff}
	first := !used[key]
	used[key] = true
	switch {
	case !r.OK || r.HandoffExpired:
	case note == nil || note.Target != r.target || note.Records != r.Records || note.Sandbox != r.sandboxKey:
		if r.Expired > 0 {
			v.warn("the import of %s's handoff %s (sandbox %s) holds %d stubs, but the pinned head's note does not name this move (node %s, %d records, this sandbox): the pin proves none of them",
				r.Source, r.HandoffID, r.SandboxID, r.Expired, r.target, r.Records)
		}
	case !first:
		v.warn("the handoff %s of node %s is imported by more than one frame here: only the first can prove its stubs", r.HandoffID, r.Source)
	default:
		r.ProvesStubs = true
	}
}

// expiredHandoff fails a frame whose handoff is a stub though retention
// could not have cut it yet: judged by when the source's witness locked
// it when it did, else by the stub's own time, and by --retention, since
// the pinned retention went with the handoff.
func (c *importChecker) expiredHandoff(v *nodeVerifier, r *ImportReport) {
	if !r.HandoffExpired || !r.OK {
		return
	}
	at := r.At
	if r.PinnedAt != nil {
		at = *r.PinnedAt
	}
	f := importFrame{report: &ImportReport{}}
	c.retentionFor(v, &f, nil)
	if why := f.retentionCut(at, v.in.Now); why != "" {
		v.fail("the handoff %s of the import from %s (sandbox %s) is a stub, but it cannot be retention's: %s", r.HandoffID, r.Source, r.SandboxID, why)
		r.OK = false
	}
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
		fmt.Fprintf(&b, ": expired, not checked (retention %s)", r.Retention)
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
		fmt.Fprintf(&b, "; %d expired (retention %s)", r.Expired, r.Retention)
	}
	if r.Gaps > 0 || r.Truncated > 0 {
		fmt.Fprintf(&b, "; the source wrote %d gap markers and left %d records behind", r.Gaps, r.Truncated)
	}
	return b.String()
}

// ExpectedImport is a handoff another node's witness says went to the node
// being verified: a pinned head with a note (pkg/auditwitness HandoffNote).
type ExpectedImport struct {
	// Source is the node whose witness holds the head.
	Source string `json:"source"`
	// Head is the handoff record's hash; At is when the witness locked it.
	Head    string    `json:"handoff_hash"`
	At      time.Time `json:"pinned_at"`
	Records int       `json:"records"`
	// Sandbox is the note's HandoffSandboxKey.
	Sandbox string `json:"sandbox_key,omitempty"`
	// RetentionDays is the source's retention as the note pins it (0: it
	// never cuts records). Nil only in a note no release wrote: a move held
	// only as stubs under it is not held (expectedChecker.holds).
	RetentionDays *int `json:"retention_days,omitempty"`
}

// expectedChecker tracks, for the handoffs other nodes say came here, which
// ones this node imported and whether it wrote anything of their sandbox
// afterwards: the sign that the move finished.
type expectedChecker struct {
	want map[string][]ExpectedImport // by sandbox key
	// keys caches a record's sandbox key by sandbox and lifetime, so each
	// pair is hashed once.
	keys map[[2]string]string
	// last is the newest record time of each wanted sandbox on this node.
	last map[string]time.Time
	// held are the handoffs this node imported, by hash, as the import
	// checker found them after the handoff checked out: true when retention
	// has since cut the handoff to a stub. A header alone holds nothing.
	held map[string]bool
	// now and retention (--retention) decide, with the pinned retention,
	// whether a stub may be retention's.
	now       time.Time
	retention time.Duration
	warned    map[string]bool
}

func newExpectedChecker(in []ExpectedImport, since, now time.Time, retention time.Duration) *expectedChecker {
	c := &expectedChecker{want: map[string][]ExpectedImport{}, keys: map[[2]string]string{}, last: map[string]time.Time{},
		held: map[string]bool{}, now: now, retention: retention}
	seen := map[[2]string]bool{}
	for _, e := range in {
		// A handoff before the window is not this audit's to check: the
		// target's records of it may have expired already. A note read
		// twice (a re-shipped pin writes a second version) counts once.
		if e.At.Before(since) || e.Head == "" || seen[[2]string{e.Source, e.Head}] {
			continue
		}
		seen[[2]string{e.Source, e.Head}] = true
		c.want[e.Sandbox] = append(c.want[e.Sandbox], e)
	}
	return c
}

// see takes one record that linked into the chain.
func (c *expectedChecker) see(ev Event) {
	if len(c.want) == 0 || ev.SandboxID == "" || ev.Kind == KindRetentionRedacted {
		return
	}
	pair := [2]string{ev.SandboxID, ev.IncarnationID}
	key, ok := c.keys[pair]
	if !ok {
		key = HandoffSandboxKey(ev.SandboxID, ev.IncarnationID)
		c.keys[pair] = key
	}
	if _, wanted := c.want[key]; wanted && ev.Time.After(c.last[key]) {
		c.last[key] = ev.Time
	}
}

// hold records that a frame of this node imported head: stub is true when
// retention has cut its handoff to a stub. A whole handoff wins.
func (c *expectedChecker) hold(head string, stub bool) {
	if c == nil {
		return
	}
	if prev, ok := c.held[head]; ok && !prev {
		return
	}
	c.held[head] = stub
}

// keep is how long retention keeps the records of e's move: the longer of
// --retention and the retention the source pinned in the note, which the
// new node cannot change. never is true when the source never cuts
// records. A flag shorter than the pin is warned about. The caller has
// made sure the note names a retention (holds).
func (c *expectedChecker) keep(v *nodeVerifier, e ExpectedImport) (keep time.Duration, never bool) {
	switch {
	case e.RetentionDays == nil:
		return 0, false
	case *e.RetentionDays == 0:
		return 0, true
	}
	pinned := time.Duration(*e.RetentionDays) * 24 * time.Hour
	if c.retention > 0 && c.retention < pinned {
		c.warnOnce(v, fmt.Sprintf("%s/%d", e.Source, *e.RetentionDays), "node %s's move notes pin a retention of %dd, longer than --retention %s: %dd is used for them",
			e.Source, *e.RetentionDays, formatDays(c.retention), *e.RetentionDays)
	}
	return max(c.retention, pinned), false
}

func (c *expectedChecker) warnOnce(v *nodeVerifier, key, format string, args ...any) {
	if c.warned[key] {
		return
	}
	if c.warned == nil {
		c.warned = map[string]bool{}
	}
	c.warned[key] = true
	v.warn(format, args...)
}

// holds reports whether this node holds e's import. A handoff retention
// cut counts only when its pin is older than the retention period: a
// stub of a newer one is not retention's, so verify cannot show the
// records were kept.
// A note that names no retention fails closed: nothing this stack writes
// lacks one, so such a note is not trusted to excuse a stubbed move, and
// --retention alone could be shorter than the real one.
func (c *expectedChecker) holds(v *nodeVerifier, e ExpectedImport) bool {
	stub, ok := c.held[e.Head]
	if !ok {
		return false
	}
	if !stub {
		return true
	}
	if e.RetentionDays == nil {
		return false
	}
	keep, never := c.keep(v, e)
	return !never && keep > 0 && e.At.Before(c.now.Add(-keep))
}

// finish fails a node that wrote records of a sandbox after a move to it
// finished but holds no import of that move's handoff. A handoff with no
// such records is a warning: the move may have failed after the source
// pinned it (the next try pins another), or the export is behind.
func (c *expectedChecker) finish(ctx context.Context, v *nodeVerifier) error {
	for key, list := range c.want {
		// A move tried again pins a new handoff. An earlier try that this
		// node never took in is not a drop once a later one is here.
		var newestHeld time.Time
		for _, e := range list {
			if c.holds(v, e) && e.At.After(newestHeld) {
				newestHeld = e.At
			}
		}
		for _, e := range list {
			if c.holds(v, e) || e.At.Before(newestHeld) {
				continue
			}
			stubbed := false
			if stub, ok := c.held[e.Head]; ok && stub {
				stubbed = true
			}
			label := fmt.Sprintf("node %s's witness lists a handoff of %d records to this node, pinned %s (head %s)",
				e.Source, e.Records, e.At.UTC().Format(time.RFC3339), short(e.Head))
			if last := c.last[key]; last.After(e.At.Add(pendingSkew)) {
				// The note is trusted only with its head: one the source
				// never pinned is a write by someone else.
				if v.in.Pins != nil {
					_, ok, err := v.in.Pins.Pinned(ctx, e.Source, e.Head, e.At)
					if err != nil {
						return fmt.Errorf("look up node %s's witnessed heads: %w", e.Source, err)
					}
					if !ok {
						v.warn("%s, but that head is not among node %s's witnessed heads: the note was not written by its source, so it is not checked", label, e.Source)
						continue
					}
				}
				if stubbed {
					keep, never := c.keep(v, e)
					why := "the pin is newer than the retention period (" + formatDays(keep) + ")"
					switch {
					case e.RetentionDays == nil:
						why = "the move's note names no retention, so nothing shows that retention could have cut it"
					case never:
						why = "the source never cuts audit records"
					}
					v.fail("%s, and this node wrote records of that sandbox after it (until %s), but its evidence holds that import only as a retention stub, though %s: verify cannot show the records were kept",
						label, last.UTC().Format(time.RFC3339), why)
				} else {
					v.fail("%s, and this node wrote records of that sandbox after it (until %s), but its evidence holds no import of that handoff: the records were dropped",
						label, last.UTC().Format(time.RFC3339))
				}
				v.rep.MissingImports = append(v.rep.MissingImports, e)
				continue
			}
			v.warn("%s that its evidence does not hold, and it wrote nothing of that sandbox after it: the move did not finish, or the evidence is behind", label)
		}
	}
	return nil
}
