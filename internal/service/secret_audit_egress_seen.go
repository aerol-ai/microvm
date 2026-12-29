package service

import (
	"expvar"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

// A WASM worker posts each egress record to the ingest with a 2 s timeout
// and spills it when the post gets no answer. A post can time out at the
// worker and still reach the ingest: the ingest was slow to write it (a
// stalled fsync, a busy writer), or the kernel kept sending a closed
// socket's data. Then sandboxd gets the record twice, once from the ingest
// and once from the drain (#2290). The worker gives both copies one event
// id (the post's X-Aerol-Audit-Event-Id header and the spill line's
// event_id), and the writer keeps the (sandbox, id) keys of the records
// that may have a copy, for a while, to skip a copy that comes later.
//
// Only those keys: a post the ingest wrote less than egressPostLate after
// the worker sent it (X-Aerol-Audit-Sent) was answered in time, so it has
// no spilled copy; and a spilled record whose post got an answer, or was
// never sent, has no posted copy (the spill line's posted mark). Every
// record is still checked against the set. So the set holds keys only
// around a slow ingest, and its count bound is not reached in normal use.
//
// A worker that stops (#2315) gives the posts it has out
// worker.StopPostWait to finish, then spills the ones still out, marked
// posted. Such a post was sent before the stop began and had no answer
// StopPostWait later, so it is written egressPostLate (half that) or more
// after its send, and keeps its key here.
//
// A post the budget refuses (429) is not written but counted in its
// sandbox's rate_limited record, and its worker neither spills nor
// retries it. It keeps its key on the same terms as a written post: a
// stopping worker may have spilled it, marked posted, before the 429 came
// back, and that copy must not be counted a second time (#2365). A posted
// spill line the drain's budget refuses keeps its key too, for its late
// post.
//
// The sandbox in the key is the one the capability names, after the ingest
// or the drain verified it, never the one a worker wrote. So a worker can
// only skip records of its own sandbox, which it could already leave
// unsent; to skip another sandbox's record it would need that sandbox's
// capability and the record's random id before the record lands.
//
// The set is in memory. A sandboxd restart between the two copies lets the
// second through, and so does a second copy that comes after the TTL. A
// skipped copy leaves no record in the chain: it is counted on
// aerolvm_audit_egress_duplicate_total.

const (
	// egressSeenTTL is how long a key is kept. It must outlast the time
	// between the two copies:
	//   - a late post: the kernel retries a closed socket's data for about
	//     100 s on Linux (tcp_orphan_retries);
	//   - a late drain: the worker writes a spilled record at once, or
	//     after its backoff (at most 30 s) when a spill write failed; a
	//     write that keeps failing drops the record (a gap), so no copy
	//     comes. sandboxd lists the worker folders every second
	//     (workerSpillScanEvery) and drains one segment per writer-loop
	//     pass, and the loop passes at least once a second. So on an idle
	//     writer a segment waits about a second for each folder ahead of
	//     it: after a stall that made 600 workers spill, the last one is
	//     drained about 10 minutes later. A retired worker's folder
	//     (gone-<label>) is drained the same way.
	// An hour covers about 3,500 folders with a segment at once. The keys
	// are few (only records that may have a copy), so a long TTL is cheap.
	egressSeenTTL = time.Hour
	// egressSeenMax bounds the keys kept; past it the oldest key goes first
	// and a copy of that record is written again, as before #2290. Each
	// worker that loses the ingest keys at most its posts in flight (8),
	// then spills for 5 s without posting, so this covers a stall across
	// about 8,000 workers.
	egressSeenMax = 1 << 16
	// egressSeenShare is the most keys one sandbox holds; past it the
	// sandbox's own oldest key goes first. The set is shared by every
	// sandbox on the node, and a worker decides which of its records keep a
	// key, so without a share one sandbox could push out the keys of all the
	// others and their late copies would be written twice. An honest
	// sandbox keeps a key for each post written egressPostLate (50 ms) or
	// more after it was sent. A worker has at most 8 posts out, so on an
	// ingest that takes 50 ms or more a post that is at most 160 keys a
	// second, and 4,096 hold its last 25 s or so; at 1 s a post, 8 a
	// second and about 8 minutes. On a healthy ingest a post takes a few
	// ms and keeps no key. The keys a copy still needs are the newest (a
	// stop's posts out), so the share drops the right ones first; a
	// dropped key costs a duplicate, never a loss.
	egressSeenShare = egressSeenMax / 16
	// egressSeenIDMax is the longest worker id that makes a key. An id
	// from auditlog.NewEventID is 35 bytes; its fallback form, which names
	// the node, is longer but well under this.
	egressSeenIDMax = 128
	// egressPostLate is how long after the worker sent a post its record
	// may have a spilled copy. The worker waits 2 s for the answer
	// (pkg/wasm/worker workerEgressHTTP), but a stopping worker waits only
	// worker.StopPostWait, then spills what is still out (#2315). Half of
	// it, not all: the answer still has to reach the worker after the
	// ingest wrote the record, and a post the worker spilled had none by
	// then. Was 1 s; at 50 ms more posts keep a key on a slow ingest (see
	// egressSeenShare), none on a healthy one.
	egressPostLate = worker.StopPostWait / 2
)

// egressPostWrittenAt is the clock the ingest reads when it has written a
// post, for egressPostMayBeSpilled. Tests stand it in: with the real one, a
// test that wants a post kept with no key needs its write done within
// egressPostLate, which a loaded machine's fsync can miss.
var egressPostWrittenAt = time.Now

// egressPostMayBeSpilled reports whether a post sent at sent and written
// at now may also have been spilled by its worker. Not known (zero), or a
// clock that went back, counts as may.
func egressPostMayBeSpilled(sent, now time.Time) bool {
	if sent.IsZero() {
		return true
	}
	d := now.Sub(sent)
	return d < 0 || d >= egressPostLate
}

// auditEgressDuplicateTotal counts egress records not written because a
// copy with the same sandbox and worker id was (#2290). A skipped copy
// leaves no trace in the chain; this counter is where it shows.
var auditEgressDuplicateTotal = expvar.NewInt("aerolvm_audit_egress_duplicate_total")

// auditEgressSeenFullTotal counts keys dropped before their hour because the
// set, or their sandbox's share of it, was full. A late copy of such a
// record is written again: a duplicate in the chain, never a loss.
var auditEgressSeenFullTotal = expvar.NewInt("aerolvm_audit_egress_seen_full_total")

// egressSeenKey is the key of a worker's egress record: the verified
// sandbox and the worker's id. "" (no key: the record is written, as from
// a worker that sends no id) when either is missing, or the id is too long
// or has a byte outside printable ASCII.
func egressSeenKey(sandboxID, id string) string {
	sandboxID, id = strings.TrimSpace(sandboxID), strings.TrimSpace(id)
	if sandboxID == "" || id == "" || len(id) > egressSeenIDMax {
		return ""
	}
	for i := 0; i < len(id); i++ {
		if id[i] <= ' ' || id[i] > '~' {
			return ""
		}
	}
	return sandboxID + "\x00" + id
}

// egressSeen is the set of keys of egress records written in the last ttl,
// at most limit of them, and at most share of one sandbox. The writer
// goroutine is its only user in sandboxd; the lock keeps a test that drains
// by hand safe too. A nil set sees nothing and keeps nothing.
type egressSeen struct {
	mu           sync.Mutex
	limit, share int
	ttl          time.Duration
	at           map[string]time.Time
	// order is every key in the order it was added, and bySandbox the
	// same for each sandbox's keys. An entry whose time no longer matches
	// at[key] is stale (the key went, or was added again) and is skipped.
	order     egressSeenQueue
	bySandbox map[string]*egressSeenQueue
}

type egressSeenEntry struct {
	key string
	at  time.Time
}

// egressSeenQueue is keys oldest first, from head on; live counts the ones
// still kept (bySandbox queues only).
type egressSeenQueue struct {
	entries []egressSeenEntry
	head    int
	live    int
}

func newEgressSeen(limit, share int, ttl time.Duration) *egressSeen {
	return &egressSeen{limit: limit, share: share, ttl: ttl, at: map[string]time.Time{}, bySandbox: map[string]*egressSeenQueue{}}
}

// egressSeenSandbox is the sandbox part of a key (egressSeenKey).
func egressSeenSandbox(key string) string {
	if i := strings.IndexByte(key, 0); i >= 0 {
		return key[:i]
	}
	return key
}

// has reports whether key was added less than ttl before now.
func (e *egressSeen) has(key string, now time.Time) bool {
	if e == nil || key == "" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	at, ok := e.at[key]
	return ok && now.Sub(at) < e.ttl
}

// add keeps key as written at now. It first drops the keys ttl has passed.
// Then, for a new key, it drops the sandbox's oldest key while the sandbox
// holds its share, and only then the set's oldest key while the set is
// still full. The share goes first so that a sandbox at its share makes
// room with its own key, even in a full set, and never pushes out another
// sandbox's: a worker decides which of its records keep a key (a posted
// mark, a missing send time), so one that keys every record must push out
// only its own. A sandbox below its share, in a full set, pushes out the
// set's oldest key, as every key did before the share.
func (e *egressSeen) add(key string, now time.Time) {
	if e == nil || key == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for {
		first, ok := e.front(&e.order)
		if !ok || now.Sub(first.at) < e.ttl {
			break
		}
		e.forget(first.key)
	}
	sandbox := egressSeenSandbox(key)
	q := e.bySandbox[sandbox]
	if _, kept := e.at[key]; !kept {
		for q != nil && q.live >= e.share {
			first, ok := e.front(q)
			if !ok {
				break
			}
			e.forget(first.key)
			auditEgressSeenFullTotal.Add(1)
			q = e.bySandbox[sandbox]
		}
		for len(e.at) >= e.limit {
			first, ok := e.front(&e.order)
			if !ok {
				break
			}
			e.forget(first.key)
			auditEgressSeenFullTotal.Add(1)
		}
		// The set's oldest key may have been the sandbox's last one.
		q = e.bySandbox[sandbox]
		if q == nil {
			q = &egressSeenQueue{}
			e.bySandbox[sandbox] = q
		}
		q.live++
	}
	e.at[key] = now
	en := egressSeenEntry{key: key, at: now}
	e.push(&e.order, en, len(e.at))
	e.push(q, en, q.live)
}

// forget drops a kept key, and its sandbox's queue with its last key. The
// key's entries go stale; front and push clear them.
func (e *egressSeen) forget(key string) {
	delete(e.at, key)
	sandbox := egressSeenSandbox(key)
	q := e.bySandbox[sandbox]
	if q == nil {
		return
	}
	if q.live--; q.live <= 0 {
		delete(e.bySandbox, sandbox)
	}
}

// front drops q's stale entries from its head and returns its oldest kept
// key, if any.
func (e *egressSeen) front(q *egressSeenQueue) (egressSeenEntry, bool) {
	for q.head < len(q.entries) {
		first := q.entries[q.head]
		if at, ok := e.at[first.key]; ok && at.Equal(first.at) {
			return first, true
		}
		q.entries[q.head] = egressSeenEntry{}
		q.head++
		// Give the dropped front back once it is half the slice.
		if q.head > len(q.entries)/2 {
			q.entries = append(q.entries[:0:0], q.entries[q.head:]...)
			q.head = 0
		}
	}
	return egressSeenEntry{}, false
}

// push appends en to q. First, when q's stale entries outnumber its live
// keys, it keeps only the live ones: a key dropped for its sandbox's share
// leaves a stale entry in the middle of order, which front reaches only
// with time, so without this order would grow with every add.
func (e *egressSeen) push(q *egressSeenQueue, en egressSeenEntry, live int) {
	if len(q.entries)-q.head > 2*live+16 {
		kept := make([]egressSeenEntry, 0, live+1)
		for _, x := range q.entries[q.head:] {
			if at, ok := e.at[x.key]; ok && at.Equal(x.at) {
				kept = append(kept, x)
			}
		}
		q.entries, q.head = kept, 0
	}
	q.entries = append(q.entries, en)
}

func (e *egressSeen) len() int {
	if e == nil {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.at)
}

// dropEgressCopies takes out of a drained batch the egress records already
// written (by the ingest, or an earlier drain), and the second copy of one
// the batch holds twice. keys is the key to keep for each record in fresh,
// for markEgressWritten once the batch is written: "" unless the record's
// line says its post got no answer (posted, aligned with batch), the one
// case a posted copy may still come. Writer goroutine.
func (s *fileAuditSink) dropEgressCopies(batch []SecretAuditEvent, posted []bool, now time.Time) (fresh []SecretAuditEvent, keys []string, copies int64) {
	var inBatch map[string]bool
	fresh = batch[:0:0]
	for i, ev := range batch {
		key := ""
		// A loss record (Dropped > 0) has no posted copy: the worker writes
		// its marker only to the spill file. So it neither keeps a key nor
		// is skipped as a copy, as unverifiedEgressMarkers leaves it out.
		if ev.Kind == secretAuditKindEgress && ev.Dropped == 0 {
			key = egressSeenKey(ev.SandboxID, ev.EventID)
		}
		if key != "" {
			if s.egressSeen.has(key, now) || inBatch[key] {
				copies++
				continue
			}
			if inBatch == nil {
				inBatch = map[string]bool{}
			}
			inBatch[key] = true
		}
		fresh = append(fresh, ev)
		if i >= len(posted) || !posted[i] {
			key = ""
		}
		keys = append(keys, key)
	}
	return fresh, keys, copies
}

// markEgressWritten keeps the keys of the records of a batch just written:
// the ones written, and the ones the budget refused, which are counted in
// their sandbox's rate_limited record. A late post of a refused record is
// a copy too, and must not be counted again (#2365).
func (s *fileAuditSink) markEgressWritten(keys []string, now time.Time) {
	for _, key := range keys {
		if key != "" {
			s.egressSeen.add(key, now)
		}
	}
}
