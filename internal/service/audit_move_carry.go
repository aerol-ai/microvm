package service

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A snapshot move carries the sandbox's evidence records to its target
// (pkg/auditlog handoff.go has the format and the rules). Each worker keeps
// its own audit records, so without this a confidential sandbox's
// attestation and token-release records from before a move stayed on its
// old worker, and went with it when the cluster deleted that worker and no
// audit export had shipped them.
//
// The source, in ExportMove (once per release, after the stop):
//
//  1. syncs its audit log, so records still queued or spilled are on disk;
//  2. collects the sandbox's records of this lifetime of the carried kinds,
//     in chain order, each checked against its own hash;
//  3. writes one audit_handoff record listing them by content hash, and
//     ships that record's own hash to the witness as a head (pinned), with
//     the ship lock held across both;
//  4. sends the handoff and the records in the sealed bundle, after the row.
//
// The target, in ImportMove, once the whole bundle has checked out, checks
// the records against the handoff and appends an audit_import header, the
// handoff, then the records, each unchanged but for its links, in one
// fsynced batch, before it answers: the leader swaps only after that. A
// write that fails fails the import, and the move is retried.
//
// A verifier can then prove, once the source is gone, that the target holds
// exactly what the source listed, and that the source wrote the list by the
// time its witness locked the handoff's hash.

var (
	auditMoveHandoffsTotal = expvar.NewInt("aerolvm_audit_move_handoffs_total")
	// auditMoveHandoffUnpinnedTotal counts handoffs whose hash this node
	// could not ship to its witness. The move goes on: the records still
	// travel and the target's chain holds them, but a verifier cannot tie
	// them to this node once it is gone.
	auditMoveHandoffUnpinnedTotal = expvar.NewInt("aerolvm_audit_move_handoff_unpinned_total")
	// auditMoveHandoffUnnotedTotal counts pinned handoffs whose witness kept
	// no note of their target (controlplane.WitnessReceipt.HandoffNoted).
	auditMoveHandoffUnnotedTotal = expvar.NewInt("aerolvm_audit_move_handoff_unnoted_total")
	auditMoveRecordsCarriedTotal = expvar.NewInt("aerolvm_audit_move_records_carried_total")
	// auditMoveRecordsLeftTotal counts records of carried kinds the backstop
	// (auditlog.MaxCarriedRecords, MaxCarriedBytes) left on the source.
	auditMoveRecordsLeftTotal   = expvar.NewInt("aerolvm_audit_move_records_left_total")
	auditMoveImportsTotal       = expvar.NewInt("aerolvm_audit_move_imports_total")
	auditMoveImportRefusedTotal = expvar.NewInt("aerolvm_audit_move_import_refused_total")
	// auditMoveImportUnwitnessedTotal counts imports written without a
	// head on the record right before their header: the witness failed, was
	// slow, or other heads held its lock. The move goes on, but a verifier
	// may report the move's oldest records, once retention cuts them, as
	// not proven.
	auditMoveImportUnwitnessedTotal = expvar.NewInt("aerolvm_audit_move_import_unwitnessed_total")
)

// maxMoveAudit bounds the audit section of a bundle: the carried records'
// bytes plus the JSON around them.
const maxMoveAudit = auditlog.MaxCarriedBytes + 4<<20

// moveAudit is a bundle's audit section. Both empty: nothing carried (the
// sandbox does not carry its records, or the source has no audit log).
type moveAudit struct {
	// Handoff keeps its source links: the target hashes it with them to get
	// the head the source pinned.
	Handoff *SecretAuditEvent  `json:"handoff,omitempty"`
	Records []SecretAuditEvent `json:"records,omitempty"`
}

// moveCarriesAudit reports whether sb's move carries its records: always
// for a confidential sandbox, whose attestation is the evidence a tenant
// needs, and for the rest where SB_MOVE_CARRIES_AUDIT_RECORDS is on.
func (s *Service) moveCarriesAudit(sb *models.Sandbox) bool {
	return s.isConfidentialSandbox(sb) || s.cfg.MoveCarriesAuditRecords
}

func writeMoveAudit(w io.Writer, a moveAudit) error {
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	if len(raw) > maxMoveAudit {
		return fmt.Errorf("the audit section is %d bytes, above %d", len(raw), maxMoveAudit)
	}
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(raw)))
	if _, err := w.Write(n[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func readMoveAudit(r io.Reader) (moveAudit, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return moveAudit{}, err
	}
	size := binary.BigEndian.Uint32(n[:])
	if size == 0 || size > maxMoveAudit {
		return moveAudit{}, errors.New("bad audit section length")
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(r, raw); err != nil {
		return moveAudit{}, err
	}
	var a moveAudit
	if err := json.Unmarshal(raw, &a); err != nil {
		return moveAudit{}, err
	}
	return a, nil
}

// handOffAudit is the source's half (steps 1–3). An empty answer with no
// error carries nothing: this node keeps no audit log, or its chain no
// longer verifies and so vouches for nothing. A write that fails is an
// error: the export fails and the leader tries the move again.
func (s *Service) handOffAudit(ctx context.Context, sb *models.Sandbox, incarnationID, target string) (moveAudit, error) {
	self := s.auditActor()
	if !auditlog.ValidRefToken(self) || !auditlog.ValidRefToken(target) {
		return moveAudit{}, fmt.Errorf("node ids %q and %q cannot be named in a handoff", self, target)
	}
	// This export answers for its release from here on: nothing, until the
	// handoff below is written. Every early return then says "nothing" for
	// this release, never what an earlier export handed off.
	s.moveAudits.handed(sb.ID, moveAuditEntry{peer: target, incarnation: incarnationID})
	s.ensureSecretAuditSink()
	sink := s.secretAuditFile
	if sink == nil {
		return moveAudit{}, nil
	}
	if s.secretAuditChainBroken.Load() || (s.secretAuditIndex != nil && s.secretAuditIndex.broken.Load()) {
		if s.logger != nil {
			s.logger.Error("cluster: a moving sandbox's audit records stay here: this node's audit chain failed verification",
				"sandbox_id", sb.ID, "target", target)
		}
		return moveAudit{}, nil
	}
	if err := sink.Sync(); err != nil {
		return moveAudit{}, fmt.Errorf("sync the audit log: %w", err)
	}
	carried, left, gaps, err := s.collectCarriedAudit(ctx, sb.ID, incarnationID)
	if err != nil {
		return moveAudit{}, err
	}
	h := auditlog.Handoff{Target: target, Records: len(carried), Digest: auditlog.CarryDigest(auditlog.CarriedHashes(carried)),
		Gaps: gaps, Truncated: left, RetentionDays: s.auditRetentionDays()}
	ev := SecretAuditEvent{
		Time:          time.Now().UTC(),
		Actor:         self,
		NodeID:        self,
		SandboxID:     sb.ID,
		IncarnationID: incarnationID,
		OwnerRef:      strings.TrimSpace(sb.OwnerRef),
		Result:        secretAuditResultSuccess,
		Reason:        auditlog.ReasonMove,
		Kind:          auditlog.KindAuditHandoff,
		Ref:           h.Ref(),
		Caller:        s.auditCaller(controlplane.ContextWithSystemCaller(context.Background(), auditSubsystemMove)),
	}
	ensureSecretAuditEventID(&ev)
	// The note lets a verifier fail a target that does not keep what it
	// got (pkg/auditlog ExpectedImport): where the records went, how many,
	// and the sandbox by a hash of its id and lifetime, never the id.
	note := &controlplane.AuditHandoffNote{Target: target, Records: len(carried), Sandbox: auditlog.HandoffSandboxKey(sb.ID, incarnationID),
		RetentionDays: h.RetentionDays}
	pin, err := s.appendPinnedSecretAuditRecord(ctx, ev, note, s.moveAuditPinLockWaitFor(sb))
	linked := pin.linked
	if err != nil {
		return moveAudit{}, fmt.Errorf("write the handoff: %w", err)
	}
	auditMoveHandoffsTotal.Add(1)
	auditMoveRecordsCarriedTotal.Add(int64(len(carried)))
	auditMoveRecordsLeftTotal.Add(int64(left))
	switch {
	case !pin.pinned && pin.shipErr != nil:
		auditMoveHandoffUnpinnedTotal.Add(1)
		if s.logger != nil {
			s.logger.Warn("cluster: a moving sandbox's audit handoff was not pinned in the witness; the move goes on, and a verifier cannot tie the carried records to this node once it is gone",
				"sandbox_id", sb.ID, "target", target, "handoff", linked.EventID, "err", pin.shipErr)
		}
	case pin.pinned && !pin.noted:
		// Pinned, but the witness kept no note of where the records went:
		// a verifier can still prove them, but not that the target kept them.
		auditMoveHandoffUnnotedTotal.Add(1)
		if s.logger != nil {
			s.logger.Warn("cluster: a moving sandbox's audit handoff is pinned, but its witness kept no note of the target; a verifier cannot check that the target keeps the records",
				"sandbox_id", sb.ID, "target", target, "handoff", linked.EventID)
		}
	}
	if left > 0 && s.logger != nil {
		s.logger.Warn("cluster: a moving sandbox has more audit records than a move carries; the oldest stay here",
			"sandbox_id", sb.ID, "carried", len(carried), "left", left)
	}
	s.moveAudits.handed(sb.ID, moveAuditEntry{peer: target, incarnation: incarnationID,
		summary: &cluster.AuditHandoff{From: self, To: target, Handoff: linked.EventHash, Records: len(carried), Complete: h.Complete()}})
	return moveAudit{Handoff: &linked, Records: carried}, nil
}

// carryCollector keeps the newest records within the backstop. Dropping
// from the front never splits an earlier move's frame the wrong way: its
// header goes first, so what is left of a frame is plain records.
type carryCollector struct {
	recs  []SecretAuditEvent
	sizes []int64
	bytes int64
	left  int
}

func (c *carryCollector) keep(ev SecretAuditEvent, size int64) {
	c.recs = append(c.recs, ev)
	c.sizes = append(c.sizes, size)
	c.bytes += size
	for len(c.recs) > auditlog.MaxCarriedRecords || c.bytes > auditlog.MaxCarriedBytes {
		c.bytes -= c.sizes[0]
		c.recs, c.sizes = c.recs[1:], c.sizes[1:]
		c.left++
	}
}

// collectCarriedAudit is step 2: the sandbox's records of incarnationID of
// the carried kinds, in chain order, and how many node-wide gap markers
// this node wrote after its first record of the sandbox.
func (s *Service) collectCarriedAudit(ctx context.Context, sandboxID, incarnationID string) (carried []SecretAuditEvent, left int, gaps int64, err error) {
	var c carryCollector
	err = s.walkSandboxAudit(ctx, sandboxID, incarnationID, nil,
		func(ev SecretAuditEvent, size int64) {
			if auditlog.IsCarriedKind(ev.Kind) {
				c.keep(ev, size)
			}
		},
		func() { gaps++ })
	return c.recs, c.left, gaps, err
}

// walkSandboxAudit calls fn, in file order, with every record of sandboxID
// of exactly incarnationID in the local log, each checked against its own
// hash, and gap (when set) for every node-wide gap marker after the first
// of them. raw (when set) skips a line on its bytes before it is parsed.
// The index serves when it is ready and describes the file; the tail it has
// not reached yet, or the whole file without it, is scanned.
func (s *Service) walkSandboxAudit(ctx context.Context, sandboxID, incarnationID string, raw func([]byte) bool, fn func(SecretAuditEvent, int64), gap func()) error {
	_, _, err := s.walkSandboxAuditFrom(ctx, sandboxID, incarnationID, auditWalkMark{}, false, raw, fn, gap)
	return err
}

// auditWalkMark is where a walk of the local log stopped: the file
// generation it read, and the size it read through.
type auditWalkMark struct {
	generation string
	through    int64
}

// walkSandboxAuditFrom is walkSandboxAudit from a mark an earlier walk
// returned: when the file is still that generation, only what was appended
// after it is read (resumed is true); otherwise the whole file is.
// otherOnly reads only lines the index classes as IndexKindOther, for a
// caller after records the index has no class of their own for
// (audit_import, audit_handoff): secret_open lines are then skipped unread.
func (s *Service) walkSandboxAuditFrom(ctx context.Context, sandboxID, incarnationID string, from auditWalkMark, otherOnly bool,
	raw func([]byte) bool, fn func(SecretAuditEvent, int64), gap func()) (mark auditWalkMark, resumed bool, err error) {
	path := s.secretAuditPath()
	if path == "" {
		return auditWalkMark{}, false, nil
	}
	for attempt := 0; ; attempt++ {
		f, snap, err := s.openSecretAuditSnapshot(path)
		if err != nil {
			if os.IsNotExist(err) {
				return auditWalkMark{}, false, nil
			}
			return auditWalkMark{}, false, err
		}
		start := int64(0)
		if from.generation != "" && from.generation == snap.generation && from.through <= snap.size {
			start = from.through
		}
		got, retry, err := s.walkSandboxAuditIndexed(ctx, f, snap, sandboxID, incarnationID, raw, attempt, start, otherOnly)
		if retry {
			_ = f.Close()
			continue
		}
		if err == nil {
			// Only an index pass that read to its end hands anything over:
			// one that stopped half way leaves the whole file to the scan.
			for _, v := range got.visits {
				fn(v.ev, v.size)
			}
			if gap != nil {
				for range got.gaps {
					gap()
				}
			}
			err = walkSandboxAuditScan(ctx, f, max(got.from, start), snap.size, sandboxID, incarnationID, got.seen, raw, fn, gap)
		}
		_ = f.Close()
		return auditWalkMark{generation: snap.generation, through: snap.size}, start > 0, err
	}
}

// indexedSandboxAudit is what the index served: the records, the gap
// markers after the sandbox's first record, and where the scan takes over
// (0: the index could not serve).
type indexedSandboxAudit struct {
	visits []sandboxAuditVisit
	gaps   int64
	from   int64
	seen   bool
}

type sandboxAuditVisit struct {
	ev   SecretAuditEvent
	size int64
}

// walkSandboxAuditIndexed reads what the index holds for the sandbox.
func (s *Service) walkSandboxAuditIndexed(ctx context.Context, f *os.File, snap secretAuditSnapshot, sandboxID, incarnationID string,
	raw func([]byte) bool, attempt int, start int64, otherOnly bool) (got indexedSandboxAudit, retry bool, err error) {
	idx := s.secretAuditIndex
	if !idx.isReady() {
		return indexedSandboxAudit{}, false, nil
	}
	meta, chunks, ok, err := idx.lookup(ctx, store.SecretAuditIndexKey{SandboxID: sandboxID, IncarnationID: incarnationID}, math.MinInt64)
	if err != nil {
		return indexedSandboxAudit{}, false, err
	}
	switch {
	case !ok:
		return indexedSandboxAudit{}, false, nil
	case meta.Generation != snap.generation && attempt == 0:
		// Retention replaced the file between the open and the read.
		return indexedSandboxAudit{}, true, nil
	case meta.Generation != snap.generation || meta.IndexedThrough > snap.size:
		return indexedSandboxAudit{}, false, nil
	}
	// The index cannot serve: the scan reads the whole file instead, and
	// the index is rebuilt.
	corrupt := func(err error) (indexedSandboxAudit, bool, error) {
		idx.reportCorrupt(err)
		return indexedSandboxAudit{}, false, nil
	}
	first := int64(math.MaxInt64)
	var own, gapEntries []auditlog.IndexEntry
	for _, chunk := range chunks {
		entries, err := chunk.Decode()
		if err != nil {
			return corrupt(err)
		}
		if chunk.SandboxID == "" {
			gapEntries = append(gapEntries, entries...)
			continue
		}
		if chunk.IncarnationID != incarnationID {
			continue
		}
		first = min(first, chunk.MinTime)
		own = append(own, entries...)
	}
	sort.Slice(own, func(i, j int) bool { return own[i].Offset < own[j].Offset })
	got.from, got.seen = meta.IndexedThrough, len(own) > 0
	var buf []byte
	for n, e := range own {
		if n%64 == 0 {
			if err := ctx.Err(); err != nil {
				return indexedSandboxAudit{}, false, err
			}
		}
		if e.Offset < start || e.Kind == auditlog.IndexKindEgress || e.Kind == auditlog.IndexKindGap || e.Kind == auditlog.IndexKindRetentionCheckpoint ||
			(otherOnly && e.Kind != auditlog.IndexKindOther) {
			continue
		}
		if e.Length <= 0 || e.Length > secretAuditMaxLineBytes {
			return corrupt(fmt.Errorf("entry at offset %d has length %d", e.Offset, e.Length))
		}
		if int64(cap(buf)) < e.Length {
			buf = make([]byte, e.Length)
		}
		buf = buf[:e.Length]
		if _, err := f.ReadAt(buf, e.Offset); err != nil {
			return corrupt(err)
		}
		line := bytes.TrimSpace(buf)
		if raw != nil && !raw(line) {
			continue
		}
		var ev SecretAuditEvent
		if err := json.Unmarshal(line, &ev); err != nil || ev.SandboxID != sandboxID {
			return corrupt(fmt.Errorf("entry at offset %d is not this sandbox's record", e.Offset))
		}
		if ev.IncarnationID != incarnationID {
			continue
		}
		if err := verifySecretAuditRecord(ev); err != nil {
			return indexedSandboxAudit{}, false, fmt.Errorf("secret audit record at offset %d failed integrity verification: %w", e.Offset, err)
		}
		got.visits = append(got.visits, sandboxAuditVisit{ev: ev, size: e.Length})
	}
	if got.seen {
		for _, e := range gapEntries {
			if e.TimeNano >= first && e.Offset >= start && e.Offset < meta.IndexedThrough {
				got.gaps++
			}
		}
	}
	return got, false, nil
}

// walkSandboxAuditScan is walkSandboxAudit over [from, to) of the file.
func walkSandboxAuditScan(ctx context.Context, f *os.File, from, to int64, sandboxID, incarnationID string, seen bool,
	raw func([]byte) bool, fn func(SecretAuditEvent, int64), gap func()) error {
	if from >= to {
		return nil
	}
	idJSON, err := json.Marshal(sandboxID)
	if err != nil {
		return err
	}
	needle := append([]byte(`"sandbox_id":`), idJSON...)
	gapResult := []byte(`"result":"gap"`)
	gapKind := []byte(`"kind":"gap"`)
	br := bufio.NewReaderSize(io.NewSectionReader(f, from, to-from), 64*1024)
	offset := from
	for n := 0; ; n++ {
		if n%256 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		line, consumed, _, tooLong, err := readSecretAuditLine(br)
		if err != nil {
			return err
		}
		if consumed == 0 {
			return nil
		}
		start := offset
		offset += consumed
		if tooLong {
			return fmt.Errorf("secret audit record at offset %d exceeds %d bytes", start, secretAuditMaxLineBytes)
		}
		text := bytes.TrimSpace(line)
		isGap := bytes.Contains(text, gapResult) || bytes.Contains(text, gapKind)
		if len(text) == 0 || (!bytes.Contains(text, needle) && !isGap) {
			continue
		}
		if raw != nil && !isGap && !raw(text) {
			continue
		}
		var ev SecretAuditEvent
		if err := json.Unmarshal(text, &ev); err != nil {
			return fmt.Errorf("secret audit record at offset %d is malformed: %w", start, err)
		}
		if ev.Result == secretAuditResultGap || ev.Kind == secretAuditKindGap {
			if seen && gap != nil && ev.SandboxID == "" {
				gap()
			}
			continue
		}
		if ev.SandboxID != sandboxID || ev.IncarnationID != incarnationID {
			continue
		}
		seen = true
		if err := verifySecretAuditRecord(ev); err != nil {
			return fmt.Errorf("secret audit record at offset %d failed integrity verification: %w", start, err)
		}
		fn(ev, consumed)
	}
}

// importMoveAudit is the target's half: the bundle's audit section, checked
// and appended as one frame. ownerRef is the sandbox's tenant from the
// placement; a record that names another tenant is refused. Every refusal
// fails the import. lockWait bounds the wait for the witness's ship lock
// (appendPinnedSecretAuditBatch; 0: moveAuditPinLockWait).
func (s *Service) importMoveAudit(ctx context.Context, id, incarnationID, ownerRef, source string, a moveAudit, lockWait time.Duration) (err error) {
	defer func() {
		if err != nil {
			auditMoveImportRefusedTotal.Add(1)
		}
	}()
	// This import answers for itself: nothing, until the frame is written.
	s.moveAudits.imported(id, moveAuditEntry{peer: source, incarnation: incarnationID})
	if a.Handoff == nil {
		if len(a.Records) > 0 {
			return errors.New("the bundle carries audit records without a handoff")
		}
		return nil
	}
	self := s.auditActor()
	handoff := *a.Handoff
	h, hashes, err := auditlog.CheckCarry(handoff, a.Records)
	switch {
	case err != nil:
		return err
	case !auditlog.ValidRefToken(source) || handoff.NodeID != source:
		return fmt.Errorf("the handoff was written by %q, not the move's source %q", handoff.NodeID, source)
	case h.Target != self:
		return fmt.Errorf("the handoff names %q as its target, not this node", h.Target)
	case handoff.SandboxID != id || handoff.IncarnationID != incarnationID:
		return fmt.Errorf("the handoff is for %s/%s, not %s/%s", handoff.SandboxID, handoff.IncarnationID, id, incarnationID)
	case !sameTenant(handoff.OwnerRef, ownerRef):
		return errors.New("the handoff names another tenant")
	}
	for _, ev := range a.Records {
		switch {
		case ev.SandboxID != id || ev.IncarnationID != incarnationID:
			return fmt.Errorf("carried record %s is for %s/%s", ev.EventID, ev.SandboxID, ev.IncarnationID)
		case !auditlog.IsCarriedKind(ev.Kind):
			return fmt.Errorf("carried record %s is a %q record, which a move does not carry", ev.EventID, ev.Kind)
		case !sameTenant(ev.OwnerRef, ownerRef):
			return fmt.Errorf("carried record %s names another tenant", ev.EventID)
		}
	}
	s.ensureSecretAuditSink()
	if s.secretAuditFile == nil {
		return errors.New("this node has no audit log to take the sandbox's records")
	}
	hdr := auditlog.ImportHeader{Source: source, HandoffID: handoff.EventID, Prev: handoff.PrevHash, Hash: handoff.EventHash,
		Records: len(a.Records), Hashes: hashes}
	header := SecretAuditEvent{
		Time:          time.Now().UTC(),
		Actor:         self,
		NodeID:        self,
		SandboxID:     id,
		IncarnationID: incarnationID,
		OwnerRef:      ownerRef,
		Result:        secretAuditResultSuccess,
		Reason:        auditlog.ReasonMove,
		Kind:          auditlog.KindAuditImport,
		Ref:           hdr.Ref(),
		Caller:        s.auditCaller(controlplane.ContextWithSystemCaller(context.Background(), auditSubsystemMove)),
	}
	ensureSecretAuditEventID(&header)
	batch := make([]SecretAuditEvent, 0, len(a.Records)+2)
	batch = append(batch, header, handoff)
	batch = append(batch, a.Records...)
	// A verifier proves the move's oldest records, once retention cuts them,
	// only when a witnessed head names the record right before the header
	// (pkg/auditlog stubProof): else forged records could sit in front of a
	// copy of the move. The last regular head is up to 30 s old, and a busy
	// node has written more since, so the write ships a head on that record
	// itself. Best effort, like the source's pin: the records are written
	// either way, and the move goes on.
	pin, err := s.appendPinnedSecretAuditBatch(ctx, batch, pinRecordBefore, nil, lockWait)
	if err != nil {
		return fmt.Errorf("write the carried audit records: %w", err)
	}
	if !pin.pinned && pin.shipErr != nil {
		auditMoveImportUnwitnessedTotal.Add(1)
		if s.logger != nil {
			s.logger.Warn("cluster: a moved sandbox's audit records were written, but no witnessed head names the record before them; the move goes on, and a verifier may report the move's oldest records as not proven once retention cuts them",
				"sandbox_id", id, "source", source, "header", pin.linked.EventID, "err", pin.shipErr)
		}
	}
	auditMoveImportsTotal.Add(1)
	s.moveAudits.imported(id, moveAuditEntry{peer: source, incarnation: incarnationID,
		summary: &cluster.AuditHandoff{From: source, To: self, Handoff: handoff.EventHash, Records: len(a.Records), Complete: h.Complete()}})
	return nil
}

// sameTenant: a record with no tenant (operator-owned, or written before
// the sandbox's row) belongs to whoever owns the sandbox. A record that
// names a tenant belongs to that tenant only, so an operator-owned sandbox
// (no owner) takes none.
func sameTenant(recordOwner, owner string) bool {
	recordOwner, owner = strings.TrimSpace(recordOwner), strings.TrimSpace(owner)
	return recordOwner == "" || recordOwner == owner
}

// AuditCarriedFrom lists the nodes whose records of sandboxID's lifetime
// this node holds because a move carried them here, with whether the
// newest carry from each was complete: nothing of the carried kinds stayed
// behind (auditlog.Handoff.Complete). A carry from an earlier move that the
// next one carried on counts too. The audit read uses it to leave a deleted
// node out of coverage.removed for a carried kind.
func (s *Service) AuditCarriedFrom(ctx context.Context, sandboxID, incarnationID string) ([]cluster.AuditCarriedSource, error) {
	if s == nil {
		return nil, nil
	}
	s.ensureSecretAuditSink()
	if s.secretAuditFile == nil {
		return nil, nil
	}
	if strings.TrimSpace(incarnationID) == "" {
		incarnationID = s.secretIncarnationForSeal(sandboxID)
	}
	if s.secretAuditChainBroken.Load() || (s.secretAuditIndex != nil && s.secretAuditIndex.broken.Load()) {
		return nil, ErrSecretAuditChainBroken
	}
	memo := s.carriedFromMemo(sandboxID, incarnationID)
	marker := []byte(`"kind":"audit_`)
	var imports []carriedImport
	handoffs := map[string]auditlog.Handoff{}
	mark, resumed, err := s.walkSandboxAuditFrom(ctx, sandboxID, incarnationID, memo.mark, true,
		func(line []byte) bool { return bytes.Contains(line, marker) },
		func(ev SecretAuditEvent, _ int64) {
			switch ev.Kind {
			case auditlog.KindAuditImport:
				if hdr, err := auditlog.ParseImportHeader(ev.Ref); err == nil {
					imports = append(imports, carriedImport{source: hdr.Source, handoff: hdr.HandoffID, hash: hdr.Hash})
				}
			case auditlog.KindAuditHandoff:
				if h, err := auditlog.ParseHandoff(ev.Ref); err == nil {
					handoffs[ev.EventID] = h
				}
			}
		}, nil)
	if err != nil {
		return nil, err
	}
	if resumed {
		imports = append(slices.Clip(memo.imports), imports...)
		for id, h := range memo.handoffs {
			if _, ok := handoffs[id]; !ok {
				handoffs[id] = h
			}
		}
	}
	s.rememberCarriedFrom(sandboxID, incarnationID, carriedFromState{mark: mark, imports: imports, handoffs: handoffs})
	// The newest carry from a source speaks for it: a later move from the
	// same node carries everything the earlier one did.
	latest := map[string]bool{}
	held := map[string][]string{}
	var order []string
	for _, c := range imports {
		h, ok := handoffs[c.handoff]
		if _, dup := latest[c.source]; !dup {
			order = append(order, c.source)
		}
		latest[c.source] = ok && h.Complete()
		held[c.source] = append(held[c.source], c.hash)
	}
	out := make([]cluster.AuditCarriedSource, 0, len(order))
	for _, src := range order {
		out = append(out, cluster.AuditCarriedSource{NodeID: src, Complete: latest[src], Handoffs: held[src]})
	}
	return out, nil
}

// carriedImport is one audit_import header AuditCarriedFrom read.
type carriedImport struct {
	source, handoff, hash string
}

// carriedFromState is what AuditCarriedFrom read of one sandbox lifetime,
// and where it stopped. The audit read asks it of every node, on every page
// while a node it needs is gone, so a node reads each record once per file
// generation: the next ask starts where the last one stopped.
type carriedFromState struct {
	mark     auditWalkMark
	imports  []carriedImport
	handoffs map[string]auditlog.Handoff
}

// maxCarriedFromMemos bounds the lifetimes remembered. Past it one is
// dropped, and its next ask reads the file again.
const maxCarriedFromMemos = 4096

func (s *Service) carriedFromMemo(sandboxID, incarnationID string) carriedFromState {
	s.carriedFromMu.Lock()
	defer s.carriedFromMu.Unlock()
	return s.carriedFrom[sandboxID+"\x00"+incarnationID]
}

func (s *Service) rememberCarriedFrom(sandboxID, incarnationID string, st carriedFromState) {
	s.carriedFromMu.Lock()
	defer s.carriedFromMu.Unlock()
	key := sandboxID + "\x00" + incarnationID
	if s.carriedFrom == nil {
		s.carriedFrom = map[string]carriedFromState{}
	}
	if _, ok := s.carriedFrom[key]; !ok && len(s.carriedFrom) >= maxCarriedFromMemos {
		for k := range s.carriedFrom {
			delete(s.carriedFrom, k)
			break
		}
	}
	s.carriedFrom[key] = st
}

// auditRetentionDays is how long this node keeps audit records before
// retention may cut them, as a handoff pins it (auditlog.Handoff): the
// setting's days, the crash buffer when it is 0, and 0 (never cut) when
// retention is off.
func (s *Service) auditRetentionDays() int {
	switch days := s.cfg.SecretAuditRetentionDays; {
	case days < 0:
		return 0
	case days == 0:
		return secretAuditCrashBufferDays
	default:
		return min(days, auditlog.MaxRetentionDays)
	}
}

// moveAuditMemo is, per sandbox, what this node handed off at its last
// export (as a move's source) and took in at its last import (as its
// target), for the leader's compare (cluster.MoveAuditReporter,
// fsm_move_audit.go). Every export and every import sets its entry, a
// carry or nothing, keyed by its release, so the leader never compares
// this release against an earlier one. In memory only, since the leader
// asks within the move; bounded, since nothing else removes an entry.
type moveAuditMemo struct {
	mu       sync.Mutex
	handOffs map[string]moveAuditEntry
	imports  map[string]moveAuditEntry
}

// moveAuditEntry is one export or import: its peer (the target, or the
// source), the lifetime, and what it carried (nil: nothing).
type moveAuditEntry struct {
	peer, incarnation string
	summary           *cluster.AuditHandoff
}

// maxMoveAuditEntries bounds each side's entries; past it an arbitrary one
// goes, and the leader then records no summary for that move.
const maxMoveAuditEntries = 4096

func (m *moveAuditMemo) set(side *map[string]moveAuditEntry, id string, e moveAuditEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if *side == nil {
		*side = map[string]moveAuditEntry{}
	}
	if _, ok := (*side)[id]; !ok && len(*side) >= maxMoveAuditEntries {
		for k := range *side {
			delete(*side, k)
			break
		}
	}
	(*side)[id] = e
}

func (m *moveAuditMemo) handed(id string, e moveAuditEntry)   { m.set(&m.handOffs, id, e) }
func (m *moveAuditMemo) imported(id string, e moveAuditEntry) { m.set(&m.imports, id, e) }

func (m *moveAuditMemo) get(handOff bool, id, peer, incarnationID string) (*cluster.AuditHandoff, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	side := m.imports
	if handOff {
		side = m.handOffs
	}
	e, ok := side[id]
	if !ok || e.peer != peer || (incarnationID != "" && e.incarnation != incarnationID) {
		return nil, false
	}
	if e.summary == nil {
		return nil, true
	}
	h := *e.summary
	return &h, true
}

// HandedOffAudit is what this node handed off at its export of id to
// target for the lifetime incarnationID (any lifetime when empty).
func (s *Service) HandedOffAudit(id, target, incarnationID string) (*cluster.AuditHandoff, bool) {
	return s.moveAudits.get(true, id, target, incarnationID)
}

// ImportedAudit is what this node took in at its last import of id from
// source.
func (s *Service) ImportedAudit(id, source string) (*cluster.AuditHandoff, bool) {
	return s.moveAudits.get(false, id, source, "")
}

var _ cluster.MoveAuditReporter = (*Service)(nil)
