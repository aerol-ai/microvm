package auditlog

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"
)

// Offline verification of one node's audit chain against the heads its
// witness recorded (plans/open-audit-witness.md, D5, D15, D21, D22).
//
// The daemon's boot check compares the local chain with the LATEST
// witnessed head only, so a node that rewrote its history and then
// witnessed a new head matching the rewrite passes it. This verifier closes
// that gap: every head witnessed inside the auditor's window must be
// reached, in witness order, by one walk over the chain records, and the
// records come from the off-node export first and the local log last,
// because retention prunes the local log and leaves only a checkpoint the
// node writes about itself.
//
// Memory is bounded by the witness head list plus one day's batch index,
// never by the record count: the walk streams records through the same
// ChainVerifier the daemon uses.

// Result is a node's verdict.
type Result string

const (
	// ResultPass means every head in the window links to the next one.
	ResultPass Result = "PASS"
	// ResultFail means the evidence contradicts the witness, or is missing
	// for part of the window.
	ResultFail Result = "FAIL"
	// ResultIncomplete means some heads are newer than the evidence and have
	// been waiting for it longer than the allowed lag, records come after
	// the newest witnessed head of a node that stopped shipping heads, or a
	// retention stub is not proven to be retention's (stubProof). Never
	// a pass: a node that stopped exporting could otherwise hide a forged
	// newest head, and records added after a dead node's last head link to
	// it but no head vouches for them.
	ResultIncomplete Result = "INCOMPLETE"
)

// pendingSkew absorbs the gap between the node's clock (record times) and
// the witness's clock (head times) when deciding whether a head is newer
// than the evidence. A head inside it is pending, never failed.
const pendingSkew = 2 * time.Minute

// maxProblems caps the problems a report lists, so a badly broken history
// still produces a readable report.
const maxProblems = 50

// maxUncheckedRanges caps the stretches a walk keeps for Unchecked, one per
// stub that follows a record no head names. An honest log has few: the
// spill drain cuts runs of stubs, and only the first of a run follows a
// whole record. Past the cap the last stretch is widened to the new stub
// instead, which marks more records unchecked, never fewer. A var so a
// test can lower it.
var maxUncheckedRanges = 1 << 20

// WitnessedHead is one head as the witness recorded it.
type WitnessedHead struct {
	HeadHex string
	// At is the witness's own time for the head (S3 LastModified).
	At time.Time
	// Ref says where the head is stored, for messages.
	Ref string
}

// RetentionAnchorMargin is the slack after a day's end in which the witness
// may still store that day's head. A node names the day key by its own
// clock and ships every 30 s, so an honest version lands a few seconds
// past midnight; an hour covers a node clock that is somewhat behind.
const RetentionAnchorMargin = time.Hour

// RetentionAnchor is the retention anchor for one node (#2666): the head
// its witness stored last under one day's key, a day and
// RetentionAnchorMargin before the retention cutoff. A retention stub
// before it in the chain stood for a record that existed before the
// cutoff, so retention may have cut it.
type RetentionAnchor struct {
	// Head is the key's current version; At is when the witness stored it.
	Head WitnessedHead
	// Day is the key's UTC day.
	Day time.Time
}

// AnchorDayFor is the newest day whose head key can anchor stubs at cutoff:
// a version stored honestly on it (by the end of its day, plus
// RetentionAnchorMargin) was stored before cutoff. The writer
// (internal/service, before it cuts a stub) and the verifier both take the
// newest day key on or before it.
func AnchorDayFor(cutoff time.Time) time.Time {
	return cutoff.UTC().Add(-24*time.Hour - RetentionAnchorMargin).Truncate(24 * time.Hour)
}

// StoredInItsDay reports whether the witness stored the anchor within its
// own day, plus RetentionAnchorMargin. Anyone who can write the node's head
// key can add a version to an old day's key later, and the key's current
// version is then the late one: it is never trusted as old.
func (a RetentionAnchor) StoredInItsDay() bool {
	return !a.Head.At.Before(a.Day) && !a.Head.At.After(a.Day.Add(24*time.Hour+RetentionAnchorMargin))
}

// ExportSource reads a node's exported batches in the export layout:
// node=<id>/YYYY/MM/DD/<batch>.jsonl. Batch names are never used for order;
// the walk follows the chain itself.
type ExportSource interface {
	// Days lists the UTC dates ("2006-01-02") holding batches for nodeID,
	// ascending, starting at from.
	Days(ctx context.Context, nodeID, from string) ([]string, error)
	// Batches lists one day's batch names.
	Batches(ctx context.Context, nodeID, day string) ([]string, error)
	// Open reads one batch: one JSON event per line.
	Open(ctx context.Context, nodeID, day, batch string) (io.ReadCloser, error)
}

// NodeInput is everything the verifier knows about one node.
type NodeInput struct {
	NodeID string
	// Heads are the witnessed heads in witness order, oldest first. Heads
	// before Since may be included; they are listed, not checked.
	Heads []WitnessedHead
	// Prior is the newest head witnessed before the earliest of Heads, when
	// known: a head equal to it needs no records to link.
	Prior *WitnessedHead
	// Since is the window start the auditor chose. It must come from the
	// auditor, never from the evidence: a node that deletes its oldest
	// records must not shrink what gets checked (D22).
	Since time.Time
	// Now is the verification time; zero means time.Now.
	Now time.Time
	// MaxLag is how long a head may wait for its records to be exported.
	MaxLag time.Duration
	// Export supplies exported batches; nil means none.
	Export ExportSource
	// Local is a copy of the node's secrets.jsonl; nil means none.
	Local io.Reader
	// HiddenKeys are witness keys that carry a delete marker.
	HiddenKeys []string
	// BadDayKeys are witness folders that start with "day=" but name no
	// date: skipped as days, and warned about.
	BadDayKeys []string
	// FutureDayKeys are witness day folders after tomorrow: skipped as days,
	// so one cannot become NewestWitnessDay and hide a silent node, and
	// warned about.
	FutureDayKeys []string
	// NewestWitnessDay is the newest day with any witnessed version.
	NewestWitnessDay string
	// NoWitness says the caller has no witness to compare against (an
	// `aerolvm audit search` without --witness): the walk still proves every
	// record links to the one before it, but no head is checked and the
	// node is not reported silent for having none.
	NoWitness bool
	// Pins looks up the handoff each move onto this node names in its
	// source's witness (import_check.go); nil checks the frames only.
	Pins PinLookup
	// Retention is the audit log's retention on the nodes
	// (SB_SECRET_AUDIT_RETENTION_DAYS). A carried record cut to a stub must
	// be older than the longer of this and the retention its source pinned
	// on the handoff (import_check.go). Zero: only the pinned one counts,
	// and a stubbed handoff, which took its pinned retention with it,
	// cannot be judged, so it fails.
	Retention time.Duration
	// Anchor is the node's retention anchor for the cutoff Now - Retention
	// (the head key of AnchorDayFor, or the newest day before it); nil when
	// the witness holds none. With the heads that the witness stored before
	// the cutoff, it proves the retention stubs before it (stubProof).
	Anchor *RetentionAnchor
	// Expected are the handoffs other nodes' witnesses say went to this node
	// (pinned heads with a note). One this node took no import of, though it
	// wrote records of the sandbox afterwards, is a FAIL.
	Expected []ExpectedImport
}

// PendingHead is a head newer than the evidence.
type PendingHead struct {
	HeadHex string    `json:"head"`
	At      time.Time `json:"witnessed_at"`
	Ref     string    `json:"ref,omitempty"`
	// Stale is true once the head has waited longer than MaxLag.
	Stale bool `json:"stale"`
}

// NodeReport is the verdict for one node and what it rests on.
type NodeReport struct {
	NodeID            string        `json:"node_id"`
	Result            Result        `json:"result"`
	WindowStart       time.Time     `json:"window_start"`
	HeadsBeforeWindow int           `json:"heads_before_window"`
	HeadsInWindow     int           `json:"heads_in_window"`
	HeadsLinked       int           `json:"heads_linked"`
	Pending           []PendingHead `json:"pending,omitempty"`
	Problems          []string      `json:"problems,omitempty"`
	Warnings          []string      `json:"warnings,omitempty"`
	Silent            bool          `json:"silent"`
	RecordsChecked    int64         `json:"records_checked"`
	EvidenceFrom      *time.Time    `json:"evidence_from,omitempty"`
	EvidenceTo        *time.Time    `json:"evidence_to,omitempty"`
	ExportBatches     int           `json:"export_batches"`
	// UnreachedBatches were never on the walk: re-sends and overlapping
	// re-exports of records already checked, or forks.
	UnreachedBatches int `json:"export_batches_unreached"`
	// Imports are the records moves carried onto this node, frame by frame.
	Imports []ImportReport `json:"imports,omitempty"`
	// MissingImports are the Expected handoffs this node dropped.
	MissingImports []ExpectedImport `json:"missing_imports,omitempty"`
	// RecordsAfterNewestHead counts the records checked after the last one
	// a witnessed head names. A head vouches for its record and every one
	// before it back to the last gap in the export or retention stub, as
	// each of those hashes into the next; it says nothing about the records
	// after it, or before that gap or stub. A stub's hash is not recomputed,
	// so whoever wrote it chose it and could link forged records through
	// it. A running node ships a head every witness interval (30 s by
	// default), so a few are normal there. Zero with NoWitness, which
	// checks no head.
	RecordsAfterNewestHead int64 `json:"records_after_newest_head,omitempty"`
	// AfterNewestHeadStale: there are records after the newest head, and
	// the witness has had no new head from the node for longer than MaxLag.
	// The node stopped writing, or someone added the records after it did,
	// so the verdict is INCOMPLETE. Judged by the witness's clock, never by
	// the records' own times: whoever wrote the records chose those.
	AfterNewestHeadStale bool `json:"records_after_newest_head_stale,omitempty"`
	// StubsInWindow counts the retention stubs the walk met inside the
	// window: what those records said is gone, so a search or a re-apply
	// cannot see it. A stub that stands where a real record stood, with
	// that record's own links, still links, and every head still matches:
	// only this count shows the record is gone (#2649 review, probe E3).
	// A stub is in the window when its time is, or a record of the window
	// comes before it, or no head the witness stored before Since comes
	// after it: its writer chose its time, never the witness's. With
	// NoWitness only times decide. Stubs lists the first few.
	StubsInWindow int64           `json:"retention_stubs_in_window,omitempty"`
	Stubs         []RetentionStub `json:"retention_stubs,omitempty"`
	// UnprovenStubs counts the retention stubs the walk met that nothing
	// proves retention cut (stubProof, #2666), in or before the window. A
	// stub's hash is its writer's choice, so an unproven one may stand for
	// a record never written, or hide one that was: the verdict is
	// INCOMPLETE, never PASS. With NoWitness every stub counts: nothing can
	// prove one. UnprovenStubList lists the first few, by place.
	UnprovenStubs    int64           `json:"retention_stubs_unproven,omitempty"`
	UnprovenStubList []RetentionStub `json:"retention_stubs_unproven_list,omitempty"`
	// AnchorRewritten: the witness stored the retention anchor after its
	// day ended (RetentionAnchor.StoredInItsDay). It proves nothing, and the
	// verdict is INCOMPLETE.
	AnchorRewritten bool `json:"retention_anchor_rewritten,omitempty"`
	// RefutedStubs counts the retention stubs the witness refutes
	// (stubProof): retention cut no such stub, so the verdict is FAIL.
	// RefutedStubList lists the first few, by place, each with why.
	RefutedStubs    int64           `json:"retention_stubs_refuted,omitempty"`
	RefutedStubList []RetentionStub `json:"retention_stubs_refuted_list,omitempty"`
	// StubsAfterAnchor counts the stubs after the retention anchor's record
	// that no head stored after the cutoff comes before (stubProof): this
	// release never cuts one there, an older one did. The verdict is
	// INCOMPLETE. StubsAfterAnchorList lists the first few, by place.
	StubsAfterAnchor     int64           `json:"retention_stubs_after_anchor,omitempty"`
	StubsAfterAnchorList []RetentionStub `json:"retention_stubs_after_anchor_list,omitempty"`
	// RetentionCutoff is the cutoff stubs were judged against: Now minus
	// Retention, which the auditor gives (--retention). Nil with no
	// retention or no witness: then no stub is judged.
	RetentionCutoff *time.Time `json:"retention_cutoff,omitempty"`
	// CheckpointCutoff is the newest cutoff the node's retention
	// checkpoints state (their time): where its own retention stood at its
	// last prune. Its writer chose it, so it never loosens the cutoff. It
	// can only make the verdict stricter (CheckpointEarlier).
	CheckpointCutoff *time.Time `json:"retention_checkpoint_cutoff,omitempty"`
	// CheckpointEarlier: the node pruned with a cutoff more than
	// pruneCadence before RetentionCutoff, so it keeps records longer than
	// the retention given, and stubs were judged against too late a
	// cutoff. With stubs met, the verdict is INCOMPLETE at best.
	CheckpointEarlier bool `json:"retention_checkpoint_earlier,omitempty"`
	// StubsAfterUnnamed counts the UnprovenStubs that follow a whole record
	// no witnessed head names: the records before each, back to the last
	// one a head vouches for, may have been written in place of the real
	// ones (Unchecked).
	StubsAfterUnnamed int64 `json:"retention_stubs_after_unnamed,omitempty"`
	stubsAfterUnnamed []RetentionStub
	// stubsMet counts every retention stub the walk met, proven or not.
	stubsMet int64
	// unchecked are the stretches before those stubs, by place.
	unchecked []placeRange

	problems int
	// vouched are the places (Witnessed) the witnessed heads vouch for: one
	// range per stretch of chain the walk followed with no gap and no
	// retention stub, from its first record to the last one a head names. A
	// head says nothing about the records before a gap or a stub: nothing
	// it can check links them to it.
	vouched []placeRange
}

// placeRange is the places from and through, both included.
type placeRange struct{ from, through int64 }

// RetentionStub is one retention stub the walk met in the window: where
// it stands and what it keeps of the record it replaced.
type RetentionStub struct {
	EventID string    `json:"event_id"`
	Time    time.Time `json:"time"`
	// Place is where the walk checked it, as SearchNodeAt numbers places.
	Place int64 `json:"place"`
	// Refuted says how the witness refutes it, in RefutedStubList only.
	Refuted string `json:"refuted,omitempty"`
}

// stubWindow sorts the stubs the walk meets into in and out of the window
// (StubsInWindow). A stub that is not in the window by the time it is met
// waits until a witnessed head comes after it: one the witness stored
// before Since puts it out, any other puts it in. Memory is the count and
// the first few, whatever the history holds.
type stubWindow struct {
	open     bool // a record of the window was walked
	waiting  int64
	firstFew []RetentionStub
}

// see takes one record that linked, at place. headAt is the witness's
// first time for the head ev's hash names, ok false when none does.
func (s *stubWindow) see(rep *NodeReport, since time.Time, ev Event, place int64, headAt time.Time, ok bool) {
	if ev.Kind == KindRetentionRedacted {
		st := RetentionStub{EventID: ev.EventID, Time: ev.Time.UTC(), Place: place}
		if s.open || !ev.Time.Before(since) {
			s.count(rep, 1, []RetentionStub{st})
			return
		}
		s.waiting++
		if len(s.firstFew) < maxProblems {
			s.firstFew = append(s.firstFew, st)
		}
		return
	}
	if !ev.Time.Before(since) {
		s.open = true
	}
	if ok {
		s.decide(rep, !headAt.Before(since))
	}
}

// decide puts the waiting stubs in the window or out of it.
func (s *stubWindow) decide(rep *NodeReport, in bool) {
	if in {
		s.count(rep, s.waiting, s.firstFew)
	}
	s.waiting, s.firstFew = 0, s.firstFew[:0]
}

func (s *stubWindow) count(rep *NodeReport, n int64, sts []RetentionStub) {
	rep.StubsInWindow += n
	for _, st := range sts {
		if len(rep.Stubs) < maxProblems {
			rep.Stubs = append(rep.Stubs, st)
		}
	}
}

// stubProof checks that retention cut each stub the walk meets (#2666). A
// stub's event_hash cannot be recomputed, so its writer chose it: a stub
// can stand for a record never written (probes D and D2) or hide one that
// was (probe E3). Two things prove a stub:
//
//   - A head the witness stored before the retention cutoff (one of the
//     input's heads, or the anchor) names it, or names a record after it
//     with only whole records between. A whole record's hash covers its
//     prev_hash, so that head fixes the stub's hash: a record with that
//     hash stood there before the cutoff, and retention may cut it. It
//     fixes nothing before the stub: a stub's prev_hash is not covered by
//     its hash. So of two stubs in a row only the second can be proven this
//     way, and a gap in the export ends it too. The writer cuts a stub only
//     before its own anchor (internal/service), which is never newer than
//     the verifier's.
//   - It sits in a move's import frame whose pin proves its stubs
//     (importChecker.proof), and a later stub of the same frame settled it.
//     The pinned list fixes what each carried record was, and the frame
//     checks its listed time against retention (import_check.go). But a
//     list holds content, not links: the frame's last stub carries a hash
//     its writer chose, which records after the frame link to, so it needs
//     a head like any other stub (#2666 review, P1 and P2).
//
// And either way, when a whole record comes right before the stub, a
// witnessed head must name that record. Otherwise the records before the
// stub, back to the last one a head vouches for, may have been written in
// place of the real ones, with the stub to rejoin the chain; only the
// stub's hash was proven. A pin does not name a record: it fixes a move's
// content, not its links, so a writer could put forged records and a copy
// of a pinned move's header and handoff in front of the move's stubs. One
// case is let through: a whole record inside a move's frame whose header
// follows a whole record a witnessed head names, when that move's pin
// proves its stubs. The pin fixes the hash and place of every record the
// frame carries, an earlier move's frame inside it included, and one pin
// proves one move. So a move's oldest carried record, right after its
// whole handoff, counts; so does the oldest of an earlier move it carried,
// right after that move's handoff, which no head on this node can name.
// The head on the record before the header must have been stored by
// pinnedHeaderWindow after the pin. One pin proves one move only within a
// walk, so an old pinned move, copied in after a record a head named long
// after the move, would otherwise prove its copy (#2685 review r2, P2-2).
//
// Anything else is unproven. A record's own time never proves anything:
// its writer chose that too. An unproven stub the witness refutes makes
// the verdict FAIL (#2666): retention cut no such stub. The witness stores
// heads in chain order, a head names the node's newest record when it is
// stored, and an honest writer cuts a stub only at or before its anchor's
// record, a head stored before its cutoff. So it refutes a stub, outside
// a move's frame, when a head on a record before it was first stored after
// the cutoff (plus pendingSkew): the stub's record was written after that,
// too new for retention. So the first head after it was stored after the
// cutoff too; the head before it is the one the walk can rely on seeing,
// while one it does not see may come first after it.
//
// A stub after the anchor's record is one this release never cuts, but
// v0.8.0 and older cut every record older than the cutoff, anchor or not
// (#2682 came after). So such a stub is honest if an older release cut it,
// or forged if not: never a PASS, but INCOMPLETE, not FAIL (#2732 review
// P2-1). A day later the anchor comes after it. Nothing the node writes may
// tell the two apart: a taken-over writer would forge it.
//
// The rule holds only while the servers' retention is at least the one given
// (--retention): with a longer one given, the cutoff is too early and an
// honest stub after it fails. Any other unproven stub stays INCOMPLETE:
// no witness or no retention given, no head stored after the cutoff
// before it, or a stub a pin must prove (moves carry old stubs onto a node
// long after their cutoff). A stub after a record no head names, before a
// head stored before the cutoff, is one of them: old releases cut runs of
// stubs that look so (the spill drain), and the witness's times do not
// tell those from forged ones.
type stubProof struct {
	// provers are the hashes of the heads stored before the cutoff.
	provers map[string]bool
	// waiting is the last stub met, while only whole records have come
	// after it: a prover can still fix its hash. nil when there is none.
	waiting *waitingStub
	// unproven are the stubs no prover can fix any more, by what can still
	// excuse them (stubKey): pins are looked up when the walk ends. Memory
	// is a count and the first few per key.
	unproven map[stubKey]*stubGroup
	// named are the hashes of every witnessed head, and of the anchor when
	// it was stored in its day: a record one names is the witness's own.
	// Only with a witness (witnessed): without one nothing is named.
	named     map[string]bool
	witnessed bool
	// namedAt is when the witness first stored a head that names each
	// hash in named.
	namedAt map[string]time.Time
	// ranges are the places of the records before each stub that follows
	// a record no head names, back to the start of its stretch, in walk
	// order. rangePin holds, by index, the move whose pin vouches for a
	// range's records when it proves the move; most ranges have none.
	ranges   []placeRange
	rangePin map[int]*ImportReport
	// prev is the last record met: the one right before the next record,
	// unless a gap came between.
	prev lastRecord
	// headerNamed is true while the last record met is a move's header that
	// follows a whole record a witnessed head names. The frame it opens is
	// marked (ImportReport.afterNamed) when its handoff comes next, with
	// headerAt: namedAt of the record before the header.
	headerNamed bool
	headerAt    time.Time

	// What the witness refutes (#2666). cutoff is zero when nothing can
	// judge a stub: no witness, or no retention given.
	cutoff time.Time
	// lateBefore: the walk passed a record a head first stored after the
	// cutoff names. anchorHash is the anchor when it can refute (stored in
	// its day, before the cutoff); anchorBefore: the walk passed its record.
	lateBefore   bool
	anchorHash   string
	anchorBefore bool
	refuted      stubGroup
	afterAnchor  stubGroup
}

// lastRecord is the record the walk met last; ok is false at the start and
// after a gap.
type lastRecord struct {
	ok, whole bool
	hash      string
}

type waitingStub struct {
	st    RetentionStub
	frame *ImportReport
	// pin, when not nil, is the move whose pin must prove its stubs for
	// the record before this stub to count as named (see stubProof).
	pin *ImportReport
}

// stubKey is what can still excuse a group of stubs. Each is unproven
// unless a pin proves frame proof (provedByPin; nil for none). And when
// after is set, each follows a whole record no head names, unless a pin
// proves frame pin. Each needs its own check: pin may be proof, a frame
// around it, or one inside it.
type stubKey struct {
	proof, pin *ImportReport
	after      bool
}

type stubGroup struct {
	n     int64
	first []RetentionStub
}

// see takes one record that linked, at place, inside frame. from is the
// place where its stretch began: the first record since the last stub or
// gap.
func (p *stubProof) see(ev Event, place, from int64, frame *ImportReport) {
	headed := p.witnessed && p.named[ev.EventHash]
	if ev.Kind == KindRetentionRedacted {
		// Its prev_hash is its writer's choice: nothing after it fixes the
		// hash of the stub before it.
		p.settle(frame)
		st := RetentionStub{EventID: ev.EventID, Time: ev.Time.UTC(), Place: place}
		if frame == nil {
			p.judgeStub(st)
		}
		switch named := namedFrame(frame); {
		case !p.witnessed || !p.prev.ok || !p.prev.whole || p.named[p.prev.hash]:
			p.waiting = &waitingStub{st: st, frame: frame}
		case named != nil:
			// A move whose header follows a named record carries the
			// record before it, in its own frame or in an earlier move's
			// inside it. It counts only if that move's pin proves its
			// stubs: until then its range is kept too.
			p.waiting = &waitingStub{st: st, frame: frame, pin: named}
			p.addRange(from, place, named)
		default:
			// A whole record no head names sits right before it. Honest
			// retention cuts the oldest records first, so such a record
			// may have been written in place of the real ones, with this
			// stub to rejoin the chain. A head that names the stub itself
			// does not help: its writer chose that hash. Nor does a pin.
			p.group(stubKey{after: true}).add(st)
			p.addRange(from, place, nil)
		}
	}
	if p.headerNamed && frame != nil {
		// The record after a header is the handoff of the frame the header
		// opened, the innermost one now. A header that does not parse
		// opens none, and fails the check (importChecker.add).
		frame.afterNamed, frame.namedAt = true, p.headerAt
	}
	p.headerNamed = ev.Kind == KindAuditImport && p.witnessed && p.prev.ok && p.prev.whole && p.named[p.prev.hash]
	p.headerAt = p.namedAt[p.prev.hash]
	p.prev = lastRecord{ok: true, whole: ev.Kind != KindRetentionRedacted, hash: ev.EventHash}
	if headed {
		// A head names this record: every record after it was written
		// after the witness first stored that head.
		p.lateBefore = p.lateBefore || p.late(p.namedAt[ev.EventHash])
		p.anchorBefore = p.anchorBefore || ev.EventHash == p.anchorHash
	}
	// A stub keeps its record's hash, so a prover can name a stub too.
	if p.provers[ev.EventHash] {
		if w := p.waiting; w != nil && w.pin != nil {
			// Its hash is proven, but the record before it counts only
			// with the move's pin.
			p.group(stubKey{proof: w.pin, pin: w.pin, after: true}).add(w.st)
		}
		p.waiting = nil
	}
}

// addRange keeps the places from through place-1 for Unchecked; pin is the
// move whose pin vouches for them when it proves the move, or nil.
func (p *stubProof) addRange(from, place int64, pin *ImportReport) {
	n := len(p.ranges)
	if n >= maxUncheckedRanges && n > 0 {
		// Widened, the range is no longer one move's: no pin vouches for
		// it.
		p.ranges[n-1].through = place - 1
		delete(p.rangePin, n-1)
		return
	}
	if pin != nil {
		if p.rangePin == nil {
			p.rangePin = map[int]*ImportReport{}
		}
		p.rangePin[n] = pin
	}
	p.ranges = append(p.ranges, placeRange{from: from, through: place - 1})
}

// settle ends the wait of the last stub: nothing can prove it from here,
// because the next record is a stub, in frame next, or the walk resumed
// past a gap or ended (next nil). It is filed under the innermost frame
// that holds both stubs: only a pin of such a frame can excuse it.
func (p *stubProof) settle(next *ImportReport) {
	w := p.waiting
	if w == nil {
		return
	}
	p.waiting = nil
	p.group(stubKey{proof: commonFrame(w.frame, next), pin: w.pin, after: w.pin != nil}).add(w.st)
}

// gap ends the wait, and the walk resumes with no record before the next.
func (p *stubProof) gap() {
	p.settle(nil)
	p.prev = lastRecord{}
	p.headerNamed = false
}

func (p *stubProof) group(k stubKey) *stubGroup {
	g := p.unproven[k]
	if g == nil {
		g = &stubGroup{}
		p.unproven[k] = g
	}
	return g
}

func (g *stubGroup) add(st RetentionStub) {
	g.n++
	if len(g.first) < maxProblems {
		g.first = append(g.first, st)
	}
}

// pruneCadence is how far a node's last prune may lag the cutoff of the
// retention it prunes with: it prunes at boot and every 24 hours
// (internal/service), plus RetentionAnchorMargin for its clock.
const pruneCadence = 24*time.Hour + RetentionAnchorMargin

// refutedLateBefore is why a stub is refuted, in RefutedStubList.
const refutedLateBefore = "a head on a record before it was stored after the cutoff"

// late reports whether a head first stored at at came after the cutoff,
// by more than pendingSkew: a record written after it, by a node clock
// that far behind the witness, may still be dated before the cutoff.
func (p *stubProof) late(at time.Time) bool {
	return !p.cutoff.IsZero() && at.After(p.cutoff.Add(pendingSkew))
}

// judgeStub refutes a stub outside a move's frame when the walk passed a
// record a head first stored after the cutoff names, and files one after
// the anchor's record, which an older release may have cut.
func (p *stubProof) judgeStub(st RetentionStub) {
	switch {
	case p.cutoff.IsZero():
	case p.lateBefore:
		p.refute(st, refutedLateBefore)
	case p.anchorBefore:
		p.afterAnchor.add(st)
	}
}

// refute adds st to the refuted stubs, why.
func (p *stubProof) refute(st RetentionStub, why string) {
	st.Refuted = why
	p.refuted.add(st)
}

// commonFrame is the innermost frame both a and b sit in, or nil. Frames
// nest, and a frame is one batch, so a frame that holds both holds every
// record between them too.
func commonFrame(a, b *ImportReport) *ImportReport {
	for a != b {
		if a == nil || b == nil {
			return nil
		}
		if a.Depth >= b.Depth {
			a = a.parent
		} else {
			b = b.parent
		}
	}
	return a
}

// namedFrame is the innermost of frame and the frames it sits in whose
// header follows a whole record a witnessed head names, or nil.
func namedFrame(frame *ImportReport) *ImportReport {
	for ; frame != nil; frame = frame.parent {
		if frame.afterNamed {
			return frame
		}
	}
	return nil
}

// pinnedHeaderWindow is how long after a move's pin the witness may first
// store a head that names the record right before the move's header. The
// new node ships that head as it writes the move (internal/service
// importMoveAudit), within the move's own time of the old node's pin; on
// an idle node a head named it before the move. A day is also how far the
// pin lookup reaches: the handoff's day and the days either side.
const pinnedHeaderWindow = 24 * time.Hour

// pinVouches reports whether the pin of named, a move whose header follows
// a record a head names (namedFrame), vouches for the records the move
// carries: it proves the move's stubs, and that head was first stored no
// later than pinnedHeaderWindow after the pin.
func pinVouches(named *ImportReport) bool {
	return named != nil && named.PinnedAt != nil && !named.namedAt.After(named.PinnedAt.Add(pinnedHeaderWindow)) && provedByPin(named)
}

// provedByPin reports whether frame, or a frame it sits in, has a pin that
// proves its stubs: the outer list holds the inner frame's records too.
func provedByPin(frame *ImportReport) bool {
	for ; frame != nil; frame = frame.parent {
		if frame.ProvesStubs {
			return true
		}
	}
	return false
}

// finish counts what no prover and no pin proves. It runs after the
// import frames' pins are looked up.
func (p *stubProof) finish(rep *NodeReport) {
	p.settle(nil)
	var listed, after []RetentionStub
	for k, g := range p.unproven {
		// pin may sit inside proof or around it: each must be proven.
		unnamed := k.after && !pinVouches(k.pin)
		if provedByPin(k.proof) && !unnamed {
			continue
		}
		rep.UnprovenStubs += g.n
		listed = append(listed, g.first...)
		if unnamed {
			rep.StubsAfterUnnamed += g.n
			after = append(after, g.first...)
		}
	}
	byPlace := func(sts []RetentionStub) []RetentionStub {
		sort.Slice(sts, func(i, j int) bool { return sts[i].Place < sts[j].Place })
		return sts[:min(len(sts), maxProblems)]
	}
	rep.UnprovenStubList = byPlace(listed)
	rep.RefutedStubs, rep.RefutedStubList = p.refuted.n, byPlace(slices.Clone(p.refuted.first))
	rep.StubsAfterAnchor, rep.StubsAfterAnchorList = p.afterAnchor.n, byPlace(slices.Clone(p.afterAnchor.first))
	rep.stubsAfterUnnamed = byPlace(after)
	// In walk order, so Unchecked can search by place. A range a pin
	// vouches for is dropped in place.
	kept := p.ranges[:0]
	for i, r := range p.ranges {
		if pin := p.rangePin[i]; pin != nil && pinVouches(pin) {
			continue
		}
		kept = append(kept, r)
	}
	rep.unchecked = kept
}

// stubNames is the first few stubs of sts, for a message.
func stubNames(sts []RetentionStub) string {
	const show = 5
	var names []string
	for _, st := range sts[:min(len(sts), show)] {
		names = append(names, fmt.Sprintf("%s at place %d", st.EventID, st.Place))
	}
	if len(sts) > show {
		names = append(names, "...")
	}
	return strings.Join(names, ", ")
}

// Witnessed reports whether a witnessed head vouches for the record the
// walk checked at place (1 for the first, as SearchNodeAt numbers them): a
// head names it or a record after it, with no gap in the export and no
// retention stub between.
// Never with NoWitness, which checks no head.
func (r NodeReport) Witnessed(place int64) bool {
	for _, pr := range r.vouched {
		if place >= pr.from && place <= pr.through {
			return true
		}
	}
	return false
}

// Unchecked reports whether the record the walk checked at place sits
// before a retention stub that follows a record no witnessed head names,
// with no head vouching for it: it may have been written in place of the
// real records, and that stub rejoined it to the chain.
func (r NodeReport) Unchecked(place int64) bool {
	i := sort.Search(len(r.unchecked), func(i int) bool { return r.unchecked[i].through >= place })
	for ; i < len(r.unchecked) && r.unchecked[i].from <= place; i++ {
		if place <= r.unchecked[i].through && !r.Witnessed(place) {
			return true
		}
	}
	return false
}

// AfterNewestHead reports whether the record at place comes after the last
// record a witnessed head names: one of the RecordsAfterNewestHead. A
// record no head vouches for that is not one of them sits before a gap in
// the export or a retention stub.
func (r NodeReport) AfterNewestHead(place int64) bool {
	return place > r.newestVouched()
}

func (r NodeReport) newestVouched() int64 {
	if len(r.vouched) == 0 {
		return 0
	}
	return r.vouched[len(r.vouched)-1].through
}

// vouch notes that a witnessed head names the record at place, in the
// stretch that starts at from.
func (r *NodeReport) vouch(from, place int64) {
	if n := len(r.vouched); n > 0 && r.vouched[n-1].from == from {
		r.vouched[n-1].through = place
		return
	}
	r.vouched = append(r.vouched, placeRange{from: from, through: place})
}

// VerifyNode checks one node. An error means the inputs could not be read;
// a contradiction in what was read is a FAIL in the report instead.
func VerifyNode(ctx context.Context, in NodeInput) (NodeReport, error) {
	return walkNode(ctx, in, nil)
}

// walkNode is VerifyNode with a hook: onRecord sees every record the walk
// proved links into the chain, in chain order, exactly once, with its
// place in the walk (1 for the first).
func walkNode(ctx context.Context, in NodeInput, onRecord func(Event, int64)) (NodeReport, error) {
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	v := newNodeVerifier(in)
	v.onRecord = onRecord
	if in.Export != nil {
		if err := v.walkExport(ctx); err != nil {
			return v.rep, err
		}
	}
	if in.Local != nil {
		if err := v.walkLocal(in.Local); err != nil {
			return v.rep, err
		}
	}
	if err := v.imports.finish(ctx, v); err != nil {
		return v.rep, err
	}
	if err := v.expected.finish(ctx, v); err != nil {
		return v.rep, err
	}
	v.finish()
	return v.rep, nil
}

type nodeVerifier struct {
	in  NodeInput
	rep NodeReport

	// heads is the in-window list that needs chain evidence: each head that
	// differs from the one witnessed before it. A head equal to its
	// predecessor is linked by definition (a zero-length segment): daily
	// re-ships of an unchanged head (D20) and repairs need no records.
	heads     []WitnessedHead
	positions map[string][]int
	reached   []bool
	cursor    int
	// passed holds the hashes of reached heads, so a head witnessed again
	// after later heads is reported as a rollback rather than as missing.
	passed map[string]bool

	started     bool
	chain       ChainVerifier
	tip         string
	tipTime     time.Time
	gapPending  bool
	lastReached int
	evidenceEnd time.Time

	// peakIndexed is the most batches held in one day's index: the memory
	// bound the tests pin.
	peakIndexed int

	// onRecord, when set (SearchNode), sees each record that linked.
	onRecord func(Event, int64)

	// headHashes holds every witnessed head the input names, in or before
	// the window and the prior one: a record whose hash is one of them is
	// vouched for, with every record before it back to the last gap or
	// retention stub. newestHeadAt is the
	// witness's time for the newest of them.
	headHashes   map[string]bool
	newestHeadAt time.Time
	// headFirstAt is the witness's first time for each head hash: when it
	// first stored it, so its record was written before then.
	headFirstAt map[string]time.Time
	// stubs sorts the retention stubs met into in and out of the window.
	stubs stubWindow
	// proof checks that retention cut each stub met (#2666).
	proof stubProof
	// checkpointID names the retention checkpoint whose time is
	// CheckpointCutoff.
	checkpointID string
	// stretchFrom is the place of the first record since the walk last
	// resumed after a gap or passed a retention stub.
	stretchFrom int64

	// imports checks what moves carried onto the node.
	imports importChecker
	// expected checks the handoffs other nodes say went to this node.
	expected *expectedChecker
}

func newNodeVerifier(in NodeInput) *nodeVerifier {
	v := &nodeVerifier{
		in:          in,
		positions:   map[string][]int{},
		passed:      map[string]bool{},
		lastReached: -1,
		stretchFrom: 1,
		rep:         NodeReport{NodeID: in.NodeID, WindowStart: in.Since.UTC()},
	}
	v.headHashes, v.headFirstAt = map[string]bool{}, map[string]time.Time{}
	v.proof = stubProof{provers: map[string]bool{}, unproven: map[stubKey]*stubGroup{}}
	if in.Prior != nil {
		v.noteHead(*in.Prior)
	}
	for _, h := range in.Heads {
		v.noteHead(h)
	}
	v.noteProvers()
	v.expected = newExpectedChecker(in.Expected, in.Since, in.Now, in.Retention)
	prev := ""
	if in.Prior != nil {
		prev = in.Prior.HeadHex
	}
	for _, h := range in.Heads {
		inWindow := !h.At.Before(in.Since)
		if !inWindow {
			v.rep.HeadsBeforeWindow++
		} else {
			v.rep.HeadsInWindow++
			if h.HeadHex == prev {
				v.rep.HeadsLinked++
			} else {
				v.positions[h.HeadHex] = append(v.positions[h.HeadHex], len(v.heads))
				v.heads = append(v.heads, h)
			}
		}
		prev = h.HeadHex
	}
	v.reached = make([]bool, len(v.heads))
	for _, k := range in.HiddenKeys {
		v.fail("%s carries a delete marker: the daemon never deletes, so someone tried to hide a witnessed head", k)
	}
	for _, k := range in.BadDayKeys {
		v.warn("%s is not a day=YYYY-MM-DD folder: it was skipped when finding the newest day, the prior head and the retention anchor. The daemon never writes one; find out who did", k)
	}
	for _, k := range in.FutureDayKeys {
		v.warn("%s names a day after tomorrow: it was skipped when finding the newest day, the prior head and the retention anchor. A node writes only the folder of its own today, so its clock ran far ahead or someone else wrote it; find out who", k)
	}
	if in.NoWitness {
		v.warn("no witness given: every record was checked to link to the one before it, but no witnessed head was checked, so a node that rewrote its whole history would pass")
		return v
	}
	if day := in.NewestWitnessDay; day == "" || day < in.Now.UTC().AddDate(0, 0, -1).Format("2006-01-02") {
		// A running node writes at least one head a day (D20), so a node
		// with none since yesterday stopped shipping: retired, down, or
		// switched to another id to dodge the erasure check (D5).
		v.rep.Silent = true
		v.warn("no head witnessed since %s: the node is silent; reconcile it with the node inventory", orNone(day))
	}
	return v
}

// noteHead adds one witnessed head to what vouches for records.
func (v *nodeVerifier) noteHead(h WitnessedHead) {
	v.headHashes[h.HeadHex] = true
	if at, ok := v.headFirstAt[h.HeadHex]; !ok || h.At.Before(at) {
		v.headFirstAt[h.HeadHex] = h.At
	}
	if h.At.After(v.newestHeadAt) {
		v.newestHeadAt = h.At
	}
}

// noteProvers names the heads that prove the stubs before them (stubProof):
// the heads the witness stored before the retention cutoff, and the anchor
// when the witness stored it within its day. With no witness or no
// retention, nothing proves a stub.
func (v *nodeVerifier) noteProvers() {
	if v.in.NoWitness {
		return
	}
	v.proof.witnessed = true
	v.proof.named, v.proof.namedAt = maps.Clone(v.headHashes), maps.Clone(v.headFirstAt)
	if a := v.in.Anchor; a != nil && a.StoredInItsDay() {
		v.proof.named[a.Head.HeadHex] = true
		if at, ok := v.proof.namedAt[a.Head.HeadHex]; !ok || a.Head.At.Before(at) {
			v.proof.namedAt[a.Head.HeadHex] = a.Head.At
		}
	}
	if v.in.Retention <= 0 {
		return
	}
	cutoff := v.in.Now.Add(-v.in.Retention)
	c := cutoff.UTC()
	v.rep.RetentionCutoff = &c
	v.proof.cutoff = cutoff
	heads := slices.Clone(v.in.Heads)
	if v.in.Prior != nil {
		heads = append(heads, *v.in.Prior)
	}
	for _, h := range heads {
		if h.At.Before(cutoff) {
			v.proof.provers[h.HeadHex] = true
		}
	}
	switch a := v.in.Anchor; {
	case a == nil:
	case !a.StoredInItsDay():
		v.rep.AnchorRewritten = true
		why := "after that day ended, so the key was written again later"
		if a.Head.At.Before(a.Day) {
			why = "before that day began, so a clock ran ahead or someone wrote the key early"
		}
		v.warn("the retention anchor, the head under the key of %s, was stored at %s, outside its day: %s. A version stored outside its day is never trusted as old. Find out who wrote it",
			a.Day.Format("2006-01-02"), a.Head.At.UTC().Format(time.RFC3339), why)
	case a.Head.At.Before(cutoff):
		v.proof.provers[a.Head.HeadHex] = true
		v.proof.anchorHash = a.Head.HeadHex
	}
}

func orNone(s string) string {
	if s == "" {
		return "ever"
	}
	return s
}

func (v *nodeVerifier) fail(format string, args ...any) {
	v.rep.problems++
	if len(v.rep.Problems) < maxProblems {
		v.rep.Problems = append(v.rep.Problems, fmt.Sprintf(format, args...))
	}
}

func (v *nodeVerifier) warn(format string, args ...any) {
	if len(v.rep.Warnings) < maxProblems {
		v.rep.Warnings = append(v.rep.Warnings, fmt.Sprintf(format, args...))
	}
}

func headLabel(h WitnessedHead) string {
	s := short(h.HeadHex) + " (witnessed " + h.At.UTC().Format(time.RFC3339)
	if h.Ref != "" {
		s += ", " + h.Ref
	}
	return s + ")"
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

// feed checks one record in walk order and advances the chain. It returns
// false when the record does not link, which ends the batch it came from.
func (v *nodeVerifier) feed(ev Event, where string) bool {
	if ev.Kind == KindRetentionCheckpoint {
		// A checkpoint is the node's own note about a prune; its prev_hash
		// names a dropped record, which the next real record names too. It
		// is not a link in the chain, and its claims are exactly what this
		// verifier must not trust (D5): check its own hash and step over it.
		if ev.EventHash != HashEvent(strings.TrimSpace(ev.PrevHash), ev) {
			v.fail("%s: retention checkpoint %s has a wrong event_hash", where, ev.EventID)
			return true
		}
		// Its time is the cutoff the node pruned with. Only a check that
		// can make the verdict stricter reads it (finish).
		if cp := v.rep.CheckpointCutoff; cp == nil || ev.Time.After(*cp) {
			t := ev.Time.UTC()
			v.rep.CheckpointCutoff, v.checkpointID = &t, ev.EventID
		}
		return true
	}
	if !v.started {
		v.chain = ResumeChainVerifier(strings.TrimSpace(ev.PrevHash), false)
		v.started = true
		t := ev.Time.UTC()
		v.rep.EvidenceFrom = &t
	}
	if err := v.chain.Add(ev); err != nil {
		v.fail("%s: record %s does not link: %v", where, ev.EventID, err)
		return false
	}
	v.tip = ev.EventHash
	if ev.Time.After(v.tipTime) {
		v.tipTime = ev.Time
	}
	if ev.Time.After(v.evidenceEnd) {
		v.evidenceEnd = ev.Time
		t := ev.Time.UTC()
		v.rep.EvidenceTo = &t
	}
	v.rep.RecordsChecked++
	if ev.Kind == KindRetentionRedacted {
		v.rep.stubsMet++
	}
	from := v.stretchFrom
	switch {
	case ev.Kind == KindRetentionRedacted:
		// A stub's event_hash cannot be recomputed: whoever wrote the stub
		// chose it, so it can rejoin any records before it to the real
		// chain after it. Like a gap, it ends the stretch: a head after it
		// vouches for nothing before it, and a head that names it vouches
		// for nothing at all (#2649 review, probes D and D2).
		v.stretchFrom = v.rep.RecordsChecked + 1
	case v.headHashes[ev.EventHash]:
		v.rep.vouch(v.stretchFrom, v.rep.RecordsChecked)
	}
	headAt, isHead := v.headFirstAt[ev.EventHash]
	v.stubs.see(&v.rep, v.in.Since, ev, v.rep.RecordsChecked, headAt, isHead)
	v.match(ev.EventHash)
	v.proof.see(ev, v.rep.RecordsChecked, from, v.imports.innermost())
	v.imports.add(v, ev, where)
	v.expected.see(ev)
	if v.onRecord != nil {
		v.onRecord(ev, v.rep.RecordsChecked)
	}
	return true
}

// match marks the witnessed head that hash completes, if any. Heads must be
// reached in witness order: one skipped over was never on the chain between
// its neighbours (a rollback, a forged head, or missing evidence).
func (v *nodeVerifier) match(hash string) {
	ps := v.positions[hash]
	i := sort.SearchInts(ps, v.cursor)
	if i == len(ps) {
		return
	}
	p := ps[i]
	for k := v.cursor; k < p; k++ {
		switch {
		case v.reached[k]:
		case v.passed[v.heads[k].HeadHex]:
			v.fail("witnessed head %s was already passed on the chain and was witnessed again before head %s: a rollback, or a node re-shipping its own head over a foreign one", headLabel(v.heads[k]), headLabel(v.heads[p]))
		default:
			v.fail("witnessed head %s is not on the chain before head %s: a forged head, or missing evidence", headLabel(v.heads[k]), headLabel(v.heads[p]))
		}
	}
	if v.gapPending && v.lastReached >= 0 {
		v.fail("no records link witnessed head %s to %s: the export is missing the records between them", headLabel(v.heads[v.lastReached]), headLabel(v.heads[p]))
	}
	v.gapPending = false
	v.reach(p)
	for v.cursor < len(v.heads) && v.heads[v.cursor].HeadHex == hash {
		v.reach(v.cursor)
	}
}

func (v *nodeVerifier) reach(p int) {
	v.reached[p] = true
	v.passed[v.heads[p].HeadHex] = true
	v.lastReached = p
	v.cursor = p + 1
	v.rep.HeadsLinked++
}

// batchInfo is what a day's index keeps per batch: its two ends, never its
// records.
type batchInfo struct {
	name                 string
	firstPrev, firstHash string
	lastHash             string
	firstTime            time.Time
	count                int
	startsWithCheckpoint bool
	consumed             bool
}

func (v *nodeVerifier) walkExport(ctx context.Context) error {
	src := v.in.Export
	// The day before the window holds the records behind its first heads.
	from := v.in.Since.UTC().AddDate(0, 0, -1).Format("2006-01-02")
	days, err := src.Days(ctx, v.in.NodeID, from)
	if err != nil {
		return fmt.Errorf("list export days for node %s: %w", v.in.NodeID, err)
	}
	for _, day := range days {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := v.walkDay(ctx, day); err != nil {
			return err
		}
	}
	return nil
}

func (v *nodeVerifier) walkDay(ctx context.Context, day string) error {
	names, err := v.in.Export.Batches(ctx, v.in.NodeID, day)
	if err != nil {
		return fmt.Errorf("list export batches for node %s on %s: %w", v.in.NodeID, day, err)
	}
	var infos []*batchInfo
	byPrev := map[string][]*batchInfo{}
	for _, name := range names {
		b, err := v.indexBatch(ctx, day, name)
		if err != nil {
			return err
		}
		if b == nil {
			continue
		}
		infos = append(infos, b)
		byPrev[b.firstPrev] = append(byPrev[b.firstPrev], b)
	}
	v.rep.ExportBatches += len(infos)
	if len(infos) > v.peakIndexed {
		v.peakIndexed = len(infos)
	}
	// Earliest first, so every choice below is deterministic.
	sort.SliceStable(infos, func(i, j int) bool {
		if !infos[i].firstTime.Equal(infos[j].firstTime) {
			return infos[i].firstTime.Before(infos[j].firstTime)
		}
		return infos[i].name < infos[j].name
	})
	for {
		var next *batchInfo
		from := 0
		switch {
		case !v.started:
			r, err := v.firstRoot(ctx, day, infos)
			if err != nil {
				return err
			}
			next = r
		default:
			if cands := unconsumed(byPrev[v.tip]); len(cands) > 0 {
				next = v.pick(cands, day, v.tip)
				break
			}
			b, at, err := v.findContaining(ctx, day, infos)
			if err != nil {
				return err
			}
			if b != nil {
				next, from = b, at
				break
			}
			// Records newer than the tip that do not link to it: the export
			// is missing what joins them. Resume there so later heads are
			// still checked, and remember the gap.
			r, err := v.firstNewer(ctx, day, infos)
			if err != nil {
				return err
			}
			if r != nil {
				if !v.tipTime.Before(v.in.Since) {
					v.warn("export for node %s has a gap on %s: nothing links record %s (%s) to the batches after it", v.in.NodeID, day, short(v.tip), v.tipTime.UTC().Format(time.RFC3339))
					v.gapPending = true
				}
				v.imports.reset(v, "the export has a gap there")
				v.proof.gap()
				v.chain = ResumeChainVerifier(r.firstPrev, false)
				v.stretchFrom = v.rep.RecordsChecked + 1
				next = r
			}
		}
		if next == nil {
			break
		}
		if err := v.consume(ctx, day, next, from); err != nil {
			return err
		}
	}
	for _, b := range infos {
		if !b.consumed {
			v.rep.UnreachedBatches++
		}
	}
	return nil
}

func unconsumed(bs []*batchInfo) []*batchInfo {
	var out []*batchInfo
	for _, b := range bs {
		if !b.consumed {
			out = append(out, b)
		}
	}
	return out
}

// firstRoot is where evidence starts: the batch of the day that holds the
// earliest records (see chainStart).
func (v *nodeVerifier) firstRoot(ctx context.Context, day string, infos []*batchInfo) (*batchInfo, error) {
	var all, pool []*batchInfo
	for _, b := range infos {
		if b.consumed {
			continue
		}
		all = append(all, b)
		if !b.startsWithCheckpoint {
			pool = append(pool, b)
		}
	}
	if b, err := v.chainStart(ctx, day, pool, all); b != nil || err != nil {
		return b, err
	}
	// Evidence that starts with a checkpoint (a generation re-exported from
	// its first byte) still starts somewhere: feed steps over the
	// checkpoint and the chain begins at the record after it.
	if len(all) > 0 {
		return all[0], nil
	}
	return nil, nil
}

// firstNewer is where the walk resumes after a gap: the batch holding the
// earliest of the records that start after the tip (see chainStart). Older
// batches are re-sends of records already checked, not new evidence.
func (v *nodeVerifier) firstNewer(ctx context.Context, day string, infos []*batchInfo) (*batchInfo, error) {
	var pool []*batchInfo
	for _, b := range infos {
		if !b.consumed && !b.startsWithCheckpoint && b.firstTime.After(v.tipTime) {
			pool = append(pool, b)
		}
	}
	b, err := v.chainStart(ctx, day, pool, pool)
	if b == nil && err == nil && len(pool) > 0 {
		b = pool[0]
	}
	return b, err
}

// chainStart returns the batch of pool (sorted earliest first) where the
// records begin: the earliest that neither continues a batch of all from
// that batch's last record nor starts inside one. Time alone cannot tell:
// a re-send that starts one record into a batch can share that batch's
// first second, or precede it when the node's clock stepped back, and a
// walk started there skips the record before it, counts the batch holding
// it as an already-checked re-send, and passes. Only a witnessed head on
// that record caught it.
//
// The day's index knows every batch's ends, so continuations cost nothing.
// Telling a batch that starts inside another from one that follows a gap
// needs the records: they are read again only when more than one batch
// could start the evidence from different records (an overlapping re-send
// or a gap; an honest day has one start), and only to collect the hashes
// those starts follow. Batches that start from the same record go through
// pick when their first records differ, so a fork at the start of the
// evidence fails as it does anywhere else on the walk.
func (v *nodeVerifier) chainStart(ctx context.Context, day string, pool, all []*batchInfo) (*batchInfo, error) {
	ends := make(map[string]bool, len(all))
	for _, b := range all {
		ends[b.lastHash] = true
	}
	var starts []*batchInfo
	follows := map[string]bool{}
	for _, b := range pool {
		if !ends[b.firstPrev] {
			starts = append(starts, b)
			follows[b.firstPrev] = true
		}
	}
	if len(starts) == 0 {
		return nil, nil
	}
	if len(follows) > 1 {
		inside, err := v.heldIn(ctx, day, all, follows)
		if err != nil {
			return nil, err
		}
		var outside []*batchInfo
		for _, b := range starts {
			if !inside[b.firstPrev] {
				outside = append(outside, b)
			}
		}
		if len(outside) > 0 {
			starts = outside
		}
	}
	first := starts[0]
	same := []*batchInfo{first}
	forked := false
	for _, b := range starts[1:] {
		if b.firstPrev == first.firstPrev {
			same = append(same, b)
			forked = forked || b.firstHash != first.firstHash
		}
	}
	if forked {
		return v.pick(same, day, first.firstPrev), nil
	}
	return first, nil
}

// heldIn reports which of the hashes in want are records some batch of
// bs holds.
func (v *nodeVerifier) heldIn(ctx context.Context, day string, bs []*batchInfo, want map[string]bool) (map[string]bool, error) {
	found := map[string]bool{}
	for _, b := range bs {
		err := v.readBatch(ctx, day, b.name, func(_ int, ev Event) bool {
			if ev.Kind != KindRetentionCheckpoint && want[ev.EventHash] {
				found[ev.EventHash] = true
			}
			return true
		})
		if err != nil {
			return nil, err
		}
	}
	return found, nil
}

// pick chooses among batches that all continue from the record after, the
// tip (or, at the start of the evidence, the record before it). Honest
// batches that share a predecessor carry the same records (a re-send, or a
// re-export cut at other offsets), so the longest covers the rest. Two that
// start with different records are a fork: someone exported a second
// history.
//
// A batch that starts with a retention checkpoint names the tip only
// because the checkpoint and the first kept record share a predecessor. It
// is used when nothing else continues the chain (a generation re-exported
// from its first byte), and is otherwise left for findContaining, since it
// may hold records the chosen batch does not.
func (v *nodeVerifier) pick(cands []*batchInfo, day, after string) *batchInfo {
	var best, fallback *batchInfo
	for _, b := range cands {
		switch {
		case b.startsWithCheckpoint:
			if fallback == nil || b.count > fallback.count {
				fallback = b
			}
		case best == nil || b.count > best.count:
			best = b
		}
	}
	if best == nil {
		return fallback
	}
	for _, b := range cands {
		switch {
		case b == best, b.startsWithCheckpoint:
		case b.firstHash == best.firstHash:
			b.consumed = true
		default:
			v.fail("export for node %s forks on %s: batches %s and %s both follow record %s with different records", v.in.NodeID, day, best.name, b.name, short(after))
		}
	}
	return best
}

// findContaining looks for the tip's successor inside a batch that starts
// earlier: a re-export after a cursor reset cuts batches at new offsets, so
// the record after the tip can sit mid-batch. Only reached when no batch
// starts at the tip, which is rare, so re-reading is fine.
func (v *nodeVerifier) findContaining(ctx context.Context, day string, infos []*batchInfo) (*batchInfo, int, error) {
	for _, b := range infos {
		if b.consumed {
			continue
		}
		at := -1
		err := v.readBatch(ctx, day, b.name, func(i int, ev Event) bool {
			if ev.Kind != KindRetentionCheckpoint && strings.TrimSpace(ev.PrevHash) == v.tip {
				at = i
				return false
			}
			return true
		})
		if err != nil {
			return nil, 0, err
		}
		if at >= 0 {
			return b, at, nil
		}
	}
	return nil, 0, nil
}

func (v *nodeVerifier) consume(ctx context.Context, day string, b *batchInfo, from int) error {
	b.consumed = true
	where := "export " + day + "/" + b.name
	return v.readBatch(ctx, day, b.name, func(i int, ev Event) bool {
		if i < from {
			return true
		}
		return v.feed(ev, where)
	})
}

// indexBatch reads a batch once for its ends. A batch that cannot be parsed
// is a FAIL, not an error: the export store is evidence, and a corrupt or
// overwritten batch is exactly what an attacker with export write access
// would leave.
func (v *nodeVerifier) indexBatch(ctx context.Context, day, name string) (*batchInfo, error) {
	b := &batchInfo{name: name}
	bad := false
	err := v.readBatch(ctx, day, name, func(i int, ev Event) bool {
		if i == 0 {
			b.firstPrev = strings.TrimSpace(ev.PrevHash)
			b.firstHash = ev.EventHash
			b.firstTime = ev.Time
			b.startsWithCheckpoint = ev.Kind == KindRetentionCheckpoint
		}
		b.lastHash = ev.EventHash
		b.count++
		return true
	})
	var pe *batchParseError
	if errors.As(err, &pe) {
		v.fail("export %s/%s: %v", day, name, pe)
		bad = true
		err = nil
	}
	if err != nil || bad || b.count == 0 {
		return nil, err
	}
	return b, nil
}

type batchParseError struct{ msg string }

func (e *batchParseError) Error() string { return e.msg }

// readBatch streams a batch's events to fn until fn returns false.
func (v *nodeVerifier) readBatch(ctx context.Context, day, name string, fn func(int, Event) bool) error {
	rc, err := v.in.Export.Open(ctx, v.in.NodeID, day, name)
	if err != nil {
		return fmt.Errorf("read export batch %s/%s for node %s: %w", day, name, v.in.NodeID, err)
	}
	defer rc.Close()
	br := bufio.NewReaderSize(rc, 64*1024)
	i := 0
	for line := 1; ; line++ {
		raw, consumed, _, tooLong, err := ReadLine(br, MaxLineBytes)
		if err != nil {
			return fmt.Errorf("read export batch %s/%s for node %s: %w", day, name, v.in.NodeID, err)
		}
		if consumed == 0 {
			return nil
		}
		if tooLong {
			return &batchParseError{fmt.Sprintf("line %d is longer than %d bytes", line, MaxLineBytes)}
		}
		text := bytes.TrimSpace(raw)
		if len(text) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(text, &ev); err != nil {
			return &batchParseError{fmt.Sprintf("line %d is not a JSON event: %v", line, err)}
		}
		if !fn(i, ev) {
			return nil
		}
		i++
	}
}

// walkLocal continues the walk through a copy of the node's local log: the
// records not exported yet. Records it shares with the export are skipped;
// the export is the copy the node could not rewrite. With no export at all
// the local log is the whole of the evidence.
func (v *nodeVerifier) walkLocal(r io.Reader) error {
	br := bufio.NewReaderSize(r, 64*1024)
	continuing := !v.started
	var lastTime time.Time
	for line := 1; ; line++ {
		raw, consumed, terminated, tooLong, err := ReadLine(br, MaxLineBytes)
		if err != nil {
			return fmt.Errorf("read the local log: %w", err)
		}
		if consumed == 0 {
			break
		}
		if tooLong {
			v.fail("local log: line %d is longer than %d bytes", line, MaxLineBytes)
			break
		}
		text := bytes.TrimSpace(raw)
		if len(text) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(text, &ev); err != nil {
			if !terminated {
				// A copy taken while the daemon was appending can end in half
				// a line. No witnessed head can name it, so it proves nothing
				// either way.
				v.warn("local log ends in an unterminated, unparseable line (a copy taken mid-write); it was ignored")
				break
			}
			v.fail("local log: line %d is not a JSON event: %v", line, err)
			break
		}
		if ev.Time.After(lastTime) {
			lastTime = ev.Time
		}
		if ev.Kind == KindRetentionCheckpoint {
			// Checked wherever it sits, even where the walk skips over the
			// overlap with the export: a checkpoint with a wrong hash is a
			// tampered local log.
			v.feed(ev, "local log")
			continue
		}
		if !continuing {
			switch {
			case strings.TrimSpace(ev.PrevHash) == v.tip:
				continuing = true
			case ev.EventHash == v.tip:
				continuing = true
				continue
			default:
				continue
			}
		}
		if !v.feed(ev, "local log") {
			break
		}
	}
	if v.started && !continuing && lastTime.After(v.tipTime) {
		v.fail("the local log does not continue the exported chain from record %s (%s): it holds records after that point that link to something else", short(v.tip), v.tipTime.UTC().Format(time.RFC3339))
	}
	return nil
}

// finish classifies every head the walk did not reach and sets the verdict.
func (v *nodeVerifier) finish() {
	for k := v.cursor; k < len(v.heads); k++ {
		h := v.heads[k]
		switch {
		case v.reached[k]:
		case v.passed[h.HeadHex]:
			v.fail("witnessed head %s was already passed on the chain and was witnessed again after later heads: a rollback, or a node re-shipping its own head over a foreign one", headLabel(h))
		case v.evidenceEnd.IsZero() || h.At.After(v.evidenceEnd.Add(-pendingSkew)):
			p := PendingHead{HeadHex: h.HeadHex, At: h.At.UTC(), Ref: h.Ref, Stale: v.in.Now.Sub(h.At) > v.in.MaxLag}
			v.rep.Pending = append(v.rep.Pending, p)
		default:
			v.fail("witnessed head %s is not in the evidence, which runs to %s: a forged head, or records missing from the export and the local log", headLabel(h), v.evidenceEnd.UTC().Format(time.RFC3339))
		}
	}
	if !v.in.NoWitness {
		v.rep.RecordsAfterNewestHead = v.rep.RecordsChecked - v.rep.newestVouched()
		// A running node ships a new head within one witness interval of
		// a record, so records after its newest head soon have one. A node
		// with no new head for MaxLag stopped: records after its last head
		// link to it, but anyone who can write the export could have added
		// them.
		if v.rep.RecordsAfterNewestHead > 0 && (v.newestHeadAt.IsZero() || v.in.Now.Sub(v.newestHeadAt) > v.in.MaxLag) {
			v.rep.AfterNewestHeadStale = true
		}
		// No head comes after the stubs still waiting, so nothing puts
		// them before the window.
		v.stubs.decide(&v.rep, true)
	}
	if n := v.rep.StubsInWindow; n > 0 {
		st := v.rep.Stubs[0]
		v.warn("%d record(s) in the window were cut to retention stubs (the first is %s at place %d): what they said is gone, and a search cannot show it", n, st.EventID, st.Place)
	}
	v.proof.finish(&v.rep)
	if n := v.rep.UnprovenStubs; n > 0 {
		names := stubNames(v.rep.UnprovenStubList)
		switch {
		case v.in.NoWitness:
			v.warn("%d retention stub(s) not checked (no witness): %s. Nothing but a witnessed head proves retention cut a stub", n, names)
		case v.in.Retention <= 0:
			v.warn("%d retention stub(s) not checked (no retention given): %s. Give --retention, the servers' SB_SECRET_AUDIT_RETENTION_DAYS", n, names)
		default:
			v.warn("%d retention stub(s) are not proven to be retention's: %s. A stub needs a head the witness stored before %s (the cutoff for a retention of %s) on it or on a record after it with only whole records between, or a later stub of the same pinned move. And a witnessed head must name the whole record right before it: for a record inside a move whose pin proves it, the one right before that move's header, named within a day of the pin. Without that, each may stand for a record that was never written or hide one that was. Check them against your own copy of the log",
				n, names, v.in.Now.Add(-v.in.Retention).UTC().Format(time.RFC3339), formatDays(v.in.Retention))
		}
		if m := v.rep.StubsAfterUnnamed; m > 0 {
			v.warn("%d of these stub(s) follow a whole record no witnessed head names: %s. The records before each, back to the last one a head vouches for, may have been written in place of the real ones (audit search marks them)",
				m, stubNames(v.rep.stubsAfterUnnamed))
		}
	}
	v.judgeStubs()
	switch {
	case v.rep.problems > 0:
		v.rep.Result = ResultFail
		if extra := v.rep.problems - len(v.rep.Problems); extra > 0 {
			v.rep.Problems = append(v.rep.Problems, fmt.Sprintf("... and %d more problems", extra))
		}
	case hasStale(v.rep.Pending), v.rep.AfterNewestHeadStale, v.rep.UnprovenStubs > 0, v.rep.StubsAfterAnchor > 0, v.rep.AnchorRewritten, v.rep.CheckpointEarlier:
		v.rep.Result = ResultIncomplete
	default:
		v.rep.Result = ResultPass
	}
}

// judgeStubs reports the stubs the witness refutes, a FAIL, and checks
// the cutoff against the node's own retention checkpoint. The checkpoint
// is its writer's word, so it only ever makes the verdict stricter: a
// checkpoint stated later than the cutoff loosens nothing (a forged one
// may say now), and one far earlier says the node keeps records longer
// than --retention, so the stubs were judged against too late a cutoff.
func (v *nodeVerifier) judgeStubs() {
	cut, cp := v.rep.RetentionCutoff, v.rep.CheckpointCutoff
	if cut == nil {
		return
	}
	retention := formatDays(v.in.Retention)
	if n := v.rep.RefutedStubs; n > 0 {
		hint := ""
		if cp != nil && cp.After(*cut) {
			hint = fmt.Sprintf(" The node's retention checkpoint %s says it keeps records back to %s, after this cutoff: if the servers' SB_SECRET_AUDIT_RETENTION_DAYS is shorter than %s, run again with --retention %s",
				v.checkpointID, cp.Format(time.RFC3339), retention, retentionSince(v.in.Now, *cp))
		}
		v.fail("%d retention stub(s) are refuted by the witness: %s. Retention cuts a record only once it is older than the cutoff %s (a retention of %s), and only before a head the witness stored by then. The witness shows these were not: each stands for a record that was never written, or hides one that was.%s",
			n, refutedNames(v.rep.RefutedStubList), cut.Format(time.RFC3339), retention, hint)
	}
	if n := v.rep.StubsAfterAnchor; n > 0 {
		v.warn("%d retention stub(s) come after the retention anchor's record: %s. This release never cuts a stub there, but a release before v0.8.1 did. So each is honest if an older release cut it, or forged if not: this is not a pass. Check them against your own copy of the log, and verify again after a day, when the anchor comes after them",
			n, stubNames(v.rep.StubsAfterAnchorList))
	}
	if cp != nil && v.rep.stubsMet > 0 && cp.Before(cut.Add(-pruneCadence)) {
		v.rep.CheckpointEarlier = true
		v.warn("the node's retention checkpoint %s says its last prune kept records back to %s, more than a day before the cutoff %s of a retention of %s. So the node keeps records longer than that, or stopped pruning then, and its %d retention stub(s) were judged against too late a cutoff: this is not a pass. Run again with --retention %s",
			v.checkpointID, cp.Format(time.RFC3339), cut.Format(time.RFC3339), retention, v.rep.stubsMet, retentionSince(v.in.Now, *cp))
	}
}

// retentionSince is the --retention, in whole days, whose cutoff at now is
// no earlier than cp.
func retentionSince(now, cp time.Time) string {
	return fmt.Sprintf("%dd", max(1, int(now.Sub(cp)/(24*time.Hour))))
}

// refutedNames is the first few refuted stubs, each with why.
func refutedNames(sts []RetentionStub) string {
	const show = 5
	var names []string
	for _, st := range sts[:min(len(sts), show)] {
		names = append(names, fmt.Sprintf("%s at place %d (%s)", st.EventID, st.Place, st.Refuted))
	}
	if len(sts) > show {
		names = append(names, "...")
	}
	return strings.Join(names, "; ")
}

func hasStale(ps []PendingHead) bool {
	for _, p := range ps {
		if p.Stale {
			return true
		}
	}
	return false
}
