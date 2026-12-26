package service

import (
	"expvar"
	"strings"
	"sync"
	"time"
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
// around a stall, and its count bound is not reached in normal use.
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
	// egressSeenIDMax is the longest worker id that makes a key. An id
	// from auditlog.NewEventID is 35 bytes; its fallback form, which names
	// the node, is longer but well under this.
	egressSeenIDMax = 128
	// egressPostLate is how long after the worker sent a post its record
	// may have a spilled copy. The worker waits 2 s for the answer
	// (pkg/wasm/worker workerEgressHTTP); a post written within a second
	// is answered well before that.
	egressPostLate = time.Second
)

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
// at most limit of them. The writer goroutine is its only user in sandboxd;
// the lock keeps a test that drains by hand safe too. A nil set sees
// nothing and keeps nothing.
type egressSeen struct {
	mu    sync.Mutex
	limit int
	ttl   time.Duration
	at    map[string]time.Time
	// order is the keys in the order they were added; head is its first
	// live entry. An entry whose time no longer matches at[key] is stale
	// (the key was added again) and is skipped.
	order []egressSeenEntry
	head  int
}

type egressSeenEntry struct {
	key string
	at  time.Time
}

func newEgressSeen(limit int, ttl time.Duration) *egressSeen {
	return &egressSeen{limit: limit, ttl: ttl, at: map[string]time.Time{}}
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

// add keeps key as written at now. It first drops the keys ttl has passed,
// then the oldest ones while the set is full.
func (e *egressSeen) add(key string, now time.Time) {
	if e == nil || key == "" {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for e.head < len(e.order) && now.Sub(e.order[e.head].at) >= e.ttl {
		e.dropHead()
	}
	for len(e.at) >= e.limit && e.head < len(e.order) {
		e.dropHead()
	}
	e.at[key] = now
	e.order = append(e.order, egressSeenEntry{key: key, at: now})
}

func (e *egressSeen) dropHead() {
	first := e.order[e.head]
	e.order[e.head] = egressSeenEntry{}
	e.head++
	if at, ok := e.at[first.key]; ok && at.Equal(first.at) {
		delete(e.at, first.key)
	}
	// Give the dropped front back once it is half the slice.
	if e.head > len(e.order)/2 {
		e.order = append(e.order[:0:0], e.order[e.head:]...)
		e.head = 0
	}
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
		if ev.Kind == secretAuditKindEgress {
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

// markEgressWritten keeps the keys of the records just written: all with a
// key but those the budget refused (suppressed, as admit returns it).
func (s *fileAuditSink) markEgressWritten(keys []string, suppressed []bool, now time.Time) {
	for j, key := range keys {
		if key != "" && (suppressed == nil || !suppressed[j]) {
			s.egressSeen.add(key, now)
		}
	}
}
