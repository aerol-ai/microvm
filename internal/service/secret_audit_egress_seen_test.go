package service

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

func TestEgressSeen(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	type add struct {
		key string
		at  time.Duration
	}
	for _, tc := range []struct {
		name    string
		max     int
		share   int // 0: max
		ttl     time.Duration
		adds    []add
		checkAt time.Duration
		want    map[string]bool
		size    int
		full    int64 // keys dropped early (aerolvm_audit_egress_seen_full_total)
	}{
		{
			name: "a key it took is seen",
			max:  4, ttl: time.Minute,
			adds:    []add{{"a", 0}},
			checkAt: time.Second,
			want:    map[string]bool{"a": true, "b": false},
			size:    1,
		},
		{
			name: "past the count the oldest key goes",
			max:  2, ttl: time.Hour,
			adds:    []add{{"a", 0}, {"b", time.Second}, {"c", 2 * time.Second}},
			checkAt: 3 * time.Second,
			want:    map[string]bool{"a": false, "b": true, "c": true},
			size:    2,
			full:    1,
		},
		{
			// The front is given back once it is half the slice.
			name: "the oldest keys go one by one",
			max:  2, ttl: time.Hour,
			adds:    []add{{"a", 0}, {"b", time.Second}, {"c", 2 * time.Second}, {"d", 3 * time.Second}, {"e", 4 * time.Second}},
			checkAt: 5 * time.Second,
			want:    map[string]bool{"a": false, "b": false, "c": false, "d": true, "e": true},
			size:    2,
			full:    3,
		},
		{
			// Its first entry, past the ttl, must not take the new one.
			name: "a key added again keeps its new time",
			max:  4, ttl: time.Minute,
			adds:    []add{{"a", 0}, {"a", 50 * time.Second}, {"b", 65 * time.Second}},
			checkAt: 66 * time.Second,
			want:    map[string]bool{"a": true, "b": true},
			size:    2,
		},
		{
			name: "a key older than the ttl is not seen",
			max:  4, ttl: time.Minute,
			adds:    []add{{"a", 0}, {"b", 50 * time.Second}},
			checkAt: 61 * time.Second,
			want:    map[string]bool{"a": false, "b": true},
			size:    2,
		},
		{
			name: "a key exactly the ttl old is not seen",
			max:  4, ttl: time.Minute,
			adds:    []add{{"a", 0}},
			checkAt: time.Minute,
			want:    map[string]bool{"a": false},
			size:    1,
		},
		{
			name: "an add drops the keys the ttl passed",
			max:  4, ttl: time.Minute,
			adds:    []add{{"a", 0}, {"b", 10 * time.Second}, {"c", 65 * time.Second}},
			checkAt: 66 * time.Second,
			want:    map[string]bool{"a": false, "b": true, "c": true},
			size:    2,
		},
		{
			name: "past its share a sandbox's oldest key goes",
			max:  8, share: 2, ttl: time.Hour,
			adds:    []add{{"a\x001", 0}, {"a\x002", time.Second}, {"a\x003", 2 * time.Second}},
			checkAt: 3 * time.Second,
			want:    map[string]bool{"a\x001": false, "a\x002": true, "a\x003": true},
			size:    2,
			full:    1,
		},
		{
			// ac1591b's note on #2304: one sandbox keying every record
			// must not push out another's keys.
			name: "a sandbox at its share does not push out another's key",
			max:  4, share: 2, ttl: time.Hour,
			adds: []add{{"b\x001", 0}, {"a\x001", time.Second}, {"a\x002", 2 * time.Second}, {"a\x003", 3 * time.Second},
				{"a\x004", 4 * time.Second}, {"a\x005", 5 * time.Second}},
			checkAt: 6 * time.Second,
			want:    map[string]bool{"b\x001": true, "a\x003": false, "a\x004": true, "a\x005": true},
			size:    3,
			full:    3,
		},
		{
			// a2aa903's P2-2 on #2313: the share goes before the set's
			// bound, so b's and c's keys stay.
			name: "a sandbox at its share in a full set drops its own key",
			max:  4, share: 2, ttl: time.Hour,
			adds: []add{{"b\x001", 0}, {"c\x001", time.Second}, {"a\x001", 2 * time.Second}, {"a\x002", 3 * time.Second},
				{"a\x003", 4 * time.Second}},
			checkAt: 5 * time.Second,
			want:    map[string]bool{"b\x001": true, "c\x001": true, "a\x001": false, "a\x002": true, "a\x003": true},
			size:    4,
			full:    1,
		},
		{
			name: "a sandbox below its share in a full set drops the set's oldest key",
			max:  4, share: 2, ttl: time.Hour,
			adds: []add{{"b\x001", 0}, {"b\x002", time.Second}, {"c\x001", 2 * time.Second}, {"a\x001", 3 * time.Second},
				{"a\x002", 4 * time.Second}},
			checkAt: 5 * time.Second,
			want:    map[string]bool{"b\x001": false, "b\x002": true, "c\x001": true, "a\x001": true, "a\x002": true},
			size:    4,
			full:    1,
		},
		{
			// a1, the set's oldest key, is a's last one: a's queue goes,
			// and a2 must count in the new one, or a4 would find a under
			// its share and push out b2.
			name: "a sandbox whose last key the full set dropped counts its new keys",
			max:  3, share: 2, ttl: time.Hour,
			adds: []add{{"a\x001", 0}, {"b\x001", time.Second}, {"b\x002", 2 * time.Second}, {"a\x002", 3 * time.Second},
				{"a\x003", 4 * time.Second}, {"a\x004", 5 * time.Second}},
			checkAt: 6 * time.Second,
			want: map[string]bool{"a\x001": false, "b\x001": false, "b\x002": true, "a\x002": false, "a\x003": true,
				"a\x004": true},
			size: 3,
			full: 3,
		},
		{
			name: "a key the ttl passed frees its sandbox's share",
			max:  8, share: 2, ttl: time.Minute,
			adds:    []add{{"a\x001", 0}, {"a\x002", 10 * time.Second}, {"a\x003", 65 * time.Second}},
			checkAt: 66 * time.Second,
			want:    map[string]bool{"a\x001": false, "a\x002": true, "a\x003": true},
			size:    2,
		},
		{
			name: "a sandbox whose keys all went starts over",
			max:  8, share: 1, ttl: time.Minute,
			adds:    []add{{"a\x001", 0}, {"a\x002", 2 * time.Minute}, {"a\x003", 2*time.Minute + time.Second}},
			checkAt: 2*time.Minute + 2*time.Second,
			want:    map[string]bool{"a\x001": false, "a\x002": false, "a\x003": true},
			size:    1,
			full:    1,
		},
		{
			// a1's first entry is stale in a's queue: the oldest kept key
			// is a2.
			name: "a key added again takes no more of the share",
			max:  8, share: 2, ttl: time.Hour,
			adds:    []add{{"a\x001", 0}, {"a\x002", time.Second}, {"a\x001", 2 * time.Second}, {"a\x003", 3 * time.Second}},
			checkAt: 4 * time.Second,
			want:    map[string]bool{"a\x001": true, "a\x002": false, "a\x003": true},
			size:    2,
			full:    1,
		},
		{
			name: "an empty key is never kept",
			max:  4, ttl: time.Minute,
			adds:    []add{{"", 0}},
			checkAt: time.Second,
			want:    map[string]bool{"": false},
			size:    0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			share := tc.share
			if share == 0 {
				share = tc.max
			}
			full := auditEgressSeenFullTotal.Value()
			seen := newEgressSeen(tc.max, share, tc.ttl)
			for _, a := range tc.adds {
				seen.add(a.key, t0.Add(a.at))
			}
			for key, want := range tc.want {
				if got := seen.has(key, t0.Add(tc.checkAt)); got != want {
					t.Errorf("has(%q) = %v, want %v", key, got, want)
				}
			}
			if got := seen.len(); got != tc.size {
				t.Errorf("len = %d, want %d", got, tc.size)
			}
			if d := auditEgressSeenFullTotal.Value() - full; d != tc.full {
				t.Errorf("aerolvm_audit_egress_seen_full_total +%d, want +%d", d, tc.full)
			}
		})
	}
	var none *egressSeen
	if none.has("a", t0) || none.len() != 0 {
		t.Fatal("a nil set must see nothing")
	}
}

// A sandbox past its share leaves a stale entry in the middle of order for
// every key it adds. The set's memory must follow its kept keys, not its
// adds.
func TestEgressSeenStaysSmall(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	full := auditEgressSeenFullTotal.Value()
	seen := newEgressSeen(1<<16, 4, time.Hour)
	seen.add("b\x00first", t0)
	for i := range 10000 {
		seen.add(fmt.Sprintf("a\x00%d", i), t0.Add(time.Duration(i+1)*time.Millisecond))
	}
	if got := seen.len(); got != 5 {
		t.Fatalf("len = %d, want b's key and a's 4", got)
	}
	if d := auditEgressSeenFullTotal.Value() - full; d != 10000-4 {
		t.Fatalf("aerolvm_audit_egress_seen_full_total +%d, want +%d", d, 10000-4)
	}
	bound := 2*seen.len() + 17
	if n := len(seen.order.entries) - seen.order.head; n > bound {
		t.Fatalf("order holds %d entries for %d keys, want at most %d", n, seen.len(), bound)
	}
	q := seen.bySandbox["a"]
	if q == nil || q.live != 4 || len(q.entries)-q.head > 2*4+17 {
		t.Fatalf("a's queue = %+v", q)
	}
	if len(seen.bySandbox) != 2 || !seen.has("b\x00first", t0.Add(time.Minute)) {
		t.Fatalf("b's key or queue went: %d queues", len(seen.bySandbox))
	}
	// An hour on, every key has gone, and so have their sandboxes' queues.
	seen.add("c\x00later", t0.Add(2*time.Hour))
	if _, ok := seen.bySandbox["c"]; seen.len() != 1 || len(seen.bySandbox) != 1 || !ok {
		t.Fatalf("after the hour: %d keys, %d queues", seen.len(), len(seen.bySandbox))
	}
}

// Keys that go with their hour leave dead entries at the front of order.
// push compacts only the entries past the head, so front must give the dead
// front back, or the slice would grow with every add under steady churn
// (a2aa903's plant X14 on #2313).
func TestEgressSeenStaysSmallUnderTTLChurn(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	seen := newEgressSeen(1<<16, 1<<12, time.Minute)
	for i := range 20000 {
		seen.add(fmt.Sprintf("%c\x00%d", 'a'+i%3, i), t0.Add(time.Duration(i)*time.Second))
		if i%1000 != 999 {
			continue
		}
		n := seen.len()
		if n != 60 {
			t.Fatalf("after %d adds: %d keys, want the last minute's 60", i+1, n)
		}
		o := &seen.order
		if o.head > len(o.entries)/2 || cap(o.entries) > 8*(n+17) {
			t.Fatalf("after %d adds: order has head %d, length %d, capacity %d for %d keys", i+1, o.head, len(o.entries), cap(o.entries), n)
		}
		for sb, q := range seen.bySandbox {
			if cap(q.entries) > 8*(q.live+17) {
				t.Fatalf("after %d adds: %s's queue has capacity %d for %d keys", i+1, sb, cap(q.entries), q.live)
			}
		}
	}
}

// A loss record has no posted copy, so it is never taken for one and keeps
// no key, whatever its id and its posted mark (a2aa903's P3 on #2313).
func TestDropEgressCopiesLeavesLossRecordsOut(t *testing.T) {
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	egress := func(id string, dropped int64) SecretAuditEvent {
		return SecretAuditEvent{Kind: secretAuditKindEgress, SandboxID: "sb-a", EventID: id, Dropped: dropped}
	}
	for _, tc := range []struct {
		name       string
		written    []string // ids of sb-a already written
		batch      []SecretAuditEvent
		posted     []bool
		wantFresh  int
		wantKeys   []string
		wantCopies int64
	}{
		{
			name:    "a record already written is a copy",
			written: []string{"ae-1"}, batch: []SecretAuditEvent{egress("ae-1", 0)}, posted: []bool{false},
			wantCopies: 1,
		},
		{
			name:    "a loss record with a written record's id is kept",
			written: []string{"ae-1"}, batch: []SecretAuditEvent{egress("ae-1", 3)}, posted: []bool{false},
			wantFresh: 1, wantKeys: []string{""},
		},
		{
			name:  "two loss records with one id are both kept",
			batch: []SecretAuditEvent{egress("ae-2", 1), egress("ae-2", 2)}, posted: []bool{true, true},
			wantFresh: 2, wantKeys: []string{"", ""},
		},
		{
			name:  "a record whose post got no answer keeps its key",
			batch: []SecretAuditEvent{egress("ae-3", 0)}, posted: []bool{true},
			wantFresh: 1, wantKeys: []string{egressSeenKey("sb-a", "ae-3")},
		},
		{
			name:  "a loss record marked posted keeps no key",
			batch: []SecretAuditEvent{egress("ae-4", 5)}, posted: []bool{true},
			wantFresh: 1, wantKeys: []string{""},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &fileAuditSink{egressSeen: newEgressSeen(16, 16, time.Hour)}
			for _, id := range tc.written {
				s.egressSeen.add(egressSeenKey("sb-a", id), now)
			}
			fresh, keys, copies := s.dropEgressCopies(tc.batch, tc.posted, now)
			if len(fresh) != tc.wantFresh || !slices.Equal(keys, tc.wantKeys) || copies != tc.wantCopies {
				t.Fatalf("fresh %d, keys %q, copies %d; want %d, %q, %d", len(fresh), keys, copies, tc.wantFresh, tc.wantKeys, tc.wantCopies)
			}
		})
	}
}

// The bounds: longer than Linux keeps retrying a closed socket's data
// (about 100 s) and than a drain can lag on an idle writer after a stall
// (a second per spilled folder ahead: 600 folders is 10 minutes), and a
// count that bounds memory.
func TestEgressSeenBounds(t *testing.T) {
	if egressSeenTTL < time.Hour {
		t.Fatalf("egressSeenTTL = %s: a drain can come 10 minutes or more after the post", egressSeenTTL)
	}
	if egressSeenMax < 1<<12 || egressSeenMax > 1<<17 {
		t.Fatalf("egressSeenMax = %d, want between 4096 and 131072", egressSeenMax)
	}
	if egressSeenShare < 1<<10 || egressSeenShare > egressSeenMax/8 {
		t.Fatalf("egressSeenShare = %d, want between 1024 and an eighth of the set", egressSeenShare)
	}
}

func TestEgressSeenKey(t *testing.T) {
	id := auditlog.NewEventID("node-1")
	long := "ae-" + strings.Repeat("a", 125)
	for _, tc := range []struct {
		name, sandbox, id string
		ok                bool
	}{
		{"an id from NewEventID", "sb-a", id, true},
		{"the fallback id form", "sb-a", "ae-fallback-node-1.example_x-1767000000-42-7", true},
		{"no sandbox", "", id, false},
		{"no id", "sb-a", "", false},
		{"only spaces", "sb-a", "   ", false},
		{"a space inside", "sb-a", "ae-1 2", false},
		{"a NUL", "sb-a", "ae-1\x002", false},
		{"a newline", "sb-a", "ae-1\n2", false},
		{"too long", "sb-a", long + "a", false},
		{"just long enough", "sb-a", long, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := egressSeenKey(tc.sandbox, tc.id)
			if (key != "") != tc.ok {
				t.Fatalf("egressSeenKey(%q, %q) = %q, want a key: %v", tc.sandbox, tc.id, key, tc.ok)
			}
		})
	}
	if egressSeenKey("sb-a", id) == egressSeenKey("sb-b", id) {
		t.Fatal("one id in two sandboxes must give two keys")
	}
	if egressSeenKey("sb-a", " "+id+" ") != egressSeenKey("sb-a", id) {
		t.Fatal("spaces around an id must not change its key")
	}
}

// egressDupStep is one copy of a record reaching sandboxd: a post to the
// ingest, or a spill line the drain takes.
type egressDupStep struct {
	how     string // "post", "post-no-id", "spill", "spill-twice" or "spill-many"
	sandbox string // whose capability it carries
	id      string
	code    int // for a post; 0 is 202
	// sent is a post's X-Aerol-Audit-Sent: "" none (kept, as late),
	// "now" (in time: not kept), "late" (3 s ago), "stop" (a stopping
	// worker's wait for its posts out, worker.StopPostWait, ago) or
	// "junk".
	sent string
	// answered: a spill line whose post got an answer (not posted).
	answered bool
	// claim is the sandbox a spill line names (the worker's word).
	claim string
}

// TestIngestAndDrainKeepOneEgressRecord is #2290: a worker's post times out,
// so it spills the record, but the post still reaches the ingest. Whichever
// copy comes second is not written again. The key is the sandbox from the
// capability and the worker's id, so one sandbox cannot hide another's
// record, and a worker that sends no id is handled as before.
func TestIngestAndDrainKeepOneEgressRecord(t *testing.T) {
	const x = "ae-0123456789abcdef0123456789abcdef"
	// The ingest's write clock is pinned, and every send time is set from
	// it, so whether a post keeps a key does not hang on how fast this
	// machine writes it.
	written := time.Now()
	prevWritten := egressPostWrittenAt
	egressPostWrittenAt = func() time.Time { return written }
	t.Cleanup(func() { egressPostWrittenAt = prevWritten })
	for _, tc := range []struct {
		name         string
		rate         float64
		burst        int
		steps        []egressDupStep
		want         map[string]int // egress records per sandbox
		dups         int64
		markers      int    // egress_unverified records
		keptID       string // the event id the one record of sb-a has; "" skips
		keptNotID    string // an event id it must not have
		keptDialTime bool   // the kept sb-a record has the dial time
		// limited: records counted in rate_limited entries, all sandboxes.
		// A refused record's copy is not counted again (#2365).
		limited int64
	}{
		{
			name:  "the drain takes it, then the late post comes",
			steps: []egressDupStep{{how: "spill", sandbox: "sb-a", id: x}, {how: "post", sandbox: "sb-a", id: x}},
			want:  map[string]int{"sb-a": 1}, dups: 1, markers: 1, keptID: x, keptDialTime: true,
		},
		{
			name:  "the post lands, then the drain takes the spilled copy",
			steps: []egressDupStep{{how: "post", sandbox: "sb-a", id: x}, {how: "spill", sandbox: "sb-a", id: x}},
			// The ingest keeps its own event id: the header is only the key.
			want: map[string]int{"sb-a": 1}, dups: 1, markers: 0, keptNotID: x,
		},
		{
			name:  "a post sent twice",
			steps: []egressDupStep{{how: "post", sandbox: "sb-a", id: x}, {how: "post", sandbox: "sb-a", id: x}},
			want:  map[string]int{"sb-a": 1}, dups: 1,
		},
		{
			name:  "a spill line written twice",
			steps: []egressDupStep{{how: "spill-twice", sandbox: "sb-a", id: x}},
			want:  map[string]int{"sb-a": 1}, dups: 1, markers: 1,
		},
		{
			name:  "one id in two sandboxes",
			steps: []egressDupStep{{how: "post", sandbox: "sb-a", id: x}, {how: "spill", sandbox: "sb-b", id: x}},
			want:  map[string]int{"sb-a": 1, "sb-b": 1}, markers: 1,
		},
		{
			name:  "a worker from before the id sends none",
			steps: []egressDupStep{{how: "post-no-id", sandbox: "sb-a"}, {how: "spill", sandbox: "sb-a"}},
			want:  map[string]int{"sb-a": 2}, markers: 1,
		},
		{
			name:  "an id that is not one is no key",
			steps: []egressDupStep{{how: "post", sandbox: "sb-a", id: "ae 1"}, {how: "spill", sandbox: "sb-a", id: "ae 1"}},
			want:  map[string]int{"sb-a": 2}, markers: 1,
		},
		{
			name:  "a posted line after a full drained batch",
			steps: []egressDupStep{{how: "spill-many", sandbox: "sb-a", id: x}, {how: "post", sandbox: "sb-a", id: x}},
			want:  map[string]int{"sb-a": 257}, dups: 1, markers: 2, keptID: "",
		},
		{
			// Answered well before the worker gave up: no spilled copy can
			// come, so its id is not kept.
			name:  "a post written in time keeps no key",
			steps: []egressDupStep{{how: "post", sandbox: "sb-a", id: x, sent: "now"}, {how: "post", sandbox: "sb-a", id: x, sent: "now"}},
			want:  map[string]int{"sb-a": 2},
		},
		{
			name:  "a late post keeps its key",
			steps: []egressDupStep{{how: "post", sandbox: "sb-a", id: x, sent: "late"}, {how: "spill", sandbox: "sb-a", id: x}},
			want:  map[string]int{"sb-a": 1}, dups: 1,
		},
		{
			// #2315 review: a stopping worker spills, marked posted, a post
			// still out worker.StopPostWait after the stop began. The ingest
			// wrote it that late or later, so it keeps the key, and the
			// spilled copy is not written again. At egressPostLate's old 1 s
			// both copies were written.
			name:  "a post out through a stop's wait keeps its key",
			steps: []egressDupStep{{how: "post", sandbox: "sb-a", id: x, sent: "stop"}, {how: "spill", sandbox: "sb-a", id: x}},
			want:  map[string]int{"sb-a": 1}, dups: 1,
		},
		{
			name:  "a send time that is not a number counts as late",
			steps: []egressDupStep{{how: "post", sandbox: "sb-a", id: x, sent: "junk"}, {how: "spill", sandbox: "sb-a", id: x}},
			want:  map[string]int{"sb-a": 1}, dups: 1,
		},
		{
			// Its post got an answer (a 5xx), or was never sent: no posted
			// copy can come, so its id is not kept.
			name:  "a spill line whose post got an answer keeps no key",
			steps: []egressDupStep{{how: "spill", sandbox: "sb-a", id: x, answered: true}, {how: "post", sandbox: "sb-a", id: x}},
			want:  map[string]int{"sb-a": 2}, markers: 1,
		},
		{
			// A sibling that learned sb-a's id sends it first under its
			// own capability: the key is sb-b's, and sb-a's record stays.
			name:  "another sandbox's worker sends its id first",
			steps: []egressDupStep{{how: "post", sandbox: "sb-b", id: x}, {how: "spill", sandbox: "sb-a", id: x}},
			want:  map[string]int{"sb-a": 1, "sb-b": 1}, markers: 1, keptID: x,
		},
		{
			// The line names sb-a, but its capability is sb-b's: the drain
			// files it under sb-b, so sb-a's own post is still written.
			name:  "a spill line that names another sandbox",
			steps: []egressDupStep{{how: "spill", sandbox: "sb-b", claim: "sb-a", id: x}, {how: "post", sandbox: "sb-a", id: x}},
			want:  map[string]int{"sb-a": 1, "sb-b": 1}, markers: 1, keptNotID: x,
		},
		{
			// Burst 2: the drained copy takes one token, the late post
			// none, so the next record still gets the second.
			name: "a duplicate spends no budget", rate: 0.001, burst: 2,
			steps: []egressDupStep{
				{how: "spill", sandbox: "sb-a", id: x},
				{how: "post", sandbox: "sb-a", id: x},
				{how: "post", sandbox: "sb-a", id: "ae-11111111111111111111111111111111"},
				{how: "post", sandbox: "sb-a", id: "ae-22222222222222222222222222222222", sent: "now", code: http.StatusTooManyRequests},
				// A post refused in time is not kept: its worker got the
				// 429 and spilled nothing, so sent again it is refused
				// again, not taken for a copy.
				{how: "post", sandbox: "sb-a", id: "ae-22222222222222222222222222222222", sent: "now", code: http.StatusTooManyRequests},
			},
			want: map[string]int{"sb-a": 2}, dups: 1, markers: 1, limited: 2,
		},
		{
			// #2365: a stopping worker spills, marked posted, a post still
			// out worker.StopPostWait after the stop began. The budget
			// refused it, so it is counted in rate_limited already, and the
			// spilled copy is not counted again. Before, the post kept no
			// key and the copy was refused (or written) a second time.
			name: "a post refused through a stop's wait keeps its key", rate: 0.001, burst: 1,
			steps: []egressDupStep{
				{how: "post", sandbox: "sb-a", id: "ae-11111111111111111111111111111111", sent: "now"},
				{how: "post", sandbox: "sb-a", id: x, sent: "stop", code: http.StatusTooManyRequests},
				{how: "spill", sandbox: "sb-a", id: x},
			},
			want: map[string]int{"sb-a": 1}, dups: 1, limited: 1,
		},
		{
			// No send time counts as late, as for a written post.
			name: "a refused post with no send time keeps its key", rate: 0.001, burst: 1,
			steps: []egressDupStep{
				{how: "post", sandbox: "sb-a", id: "ae-11111111111111111111111111111111", sent: "now"},
				{how: "post", sandbox: "sb-a", id: x, code: http.StatusTooManyRequests},
				{how: "spill", sandbox: "sb-a", id: x},
			},
			want: map[string]int{"sb-a": 1}, dups: 1, limited: 1,
		},
		{
			// Burst 1: the first drained record takes the token, and the
			// budget refuses the second, a posted line: it is counted in
			// rate_limited. Its late post is a copy, answered as one and
			// not counted again (#2365). Before, the line kept no key and
			// the post was refused a second time.
			name: "a record the drain's budget refused keeps its key", rate: 0.001, burst: 1,
			steps: []egressDupStep{
				{how: "spill", sandbox: "sb-a", id: "ae-11111111111111111111111111111111"},
				{how: "spill", sandbox: "sb-a", id: x},
				{how: "post", sandbox: "sb-a", id: x},
			},
			want: map[string]int{"sb-a": 1}, dups: 1, markers: 1, limited: 1,
		},
		{
			// Its post got an answer: no posted copy can come, so a refused
			// line keeps no key either, and a post of its id is refused.
			name: "a refused spill line whose post got an answer keeps no key", rate: 0.001, burst: 1,
			steps: []egressDupStep{
				{how: "spill", sandbox: "sb-a", id: "ae-11111111111111111111111111111111"},
				{how: "spill", sandbox: "sb-a", id: x, answered: true},
				{how: "post", sandbox: "sb-a", id: x, sent: "now", code: http.StatusTooManyRequests},
			},
			want: map[string]int{"sb-a": 1}, markers: 1, limited: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dbPath := filepath.Join(t.TempDir(), "state.db")
			st, err := store.Open(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			for _, id := range []string{"sb-a", "sb-b"} {
				if err := st.Create(t.Context(), &models.Sandbox{ID: id, Image: "wasm", Status: models.SandboxStatusStarted, AuditIncarnationID: "inc-" + id}); err != nil {
					t.Fatal(err)
				}
			}
			svc := &Service{cfg: config.Config{
				DBPath: dbPath, EnterpriseMode: true, AuditIngestToken: "master-key",
				AuditEgressSandboxRate: tc.rate, AuditEgressSandboxBurst: tc.burst,
			}, store: st}
			t.Cleanup(svc.CloseSecretAuditSink)
			sink, ok := svc.secretAuditSink().(*fileAuditSink)
			if !ok {
				t.Fatalf("sink is %T", svc.secretAuditSink())
			}
			ing := &auditIngestServer{svc: svc, token: "master-key"}
			spill := auditlog.SpillFileIn(filepath.Dir(sink.path))
			dial := time.Now().UTC().Add(-3 * time.Second).Truncate(time.Millisecond)
			dupsBefore := auditEgressDuplicateTotal.Value()

			for i, step := range tc.steps {
				capability := scopedAuditCapability(t, "master-key", step.sandbox, "inc-"+step.sandbox)
				switch step.how {
				case "post", "post-no-id":
					req := httptest.NewRequest(http.MethodPost, auditIngestPath, strings.NewReader(`{"destination":"1.1.1.1:443","network":"tcp"}`))
					req.RemoteAddr = "127.0.0.1:1234"
					req.Header.Set(auditIngestHeaderCap, capability)
					if step.how == "post" {
						req.Header.Set(auditIngestHeaderEventID, step.id)
						switch step.sent {
						case "now":
							req.Header.Set(auditIngestHeaderSent, strconv.FormatInt(written.UnixMicro(), 10))
						case "late":
							req.Header.Set(auditIngestHeaderSent, strconv.FormatInt(written.Add(-3*time.Second).UnixMicro(), 10))
						case "stop":
							req.Header.Set(auditIngestHeaderSent, strconv.FormatInt(written.Add(-worker.StopPostWait).UnixMicro(), 10))
						case "junk":
							req.Header.Set(auditIngestHeaderSent, "junk")
						}
					}
					rec := httptest.NewRecorder()
					ing.handleEgress(rec, req)
					want := step.code
					if want == 0 {
						want = http.StatusAccepted
					}
					if rec.Code != want {
						t.Fatalf("step %d: post = %d (%s), want %d", i, rec.Code, rec.Body.String(), want)
					}
				case "spill", "spill-twice", "spill-many":
					// spill-twice puts both copies in one segment, so one
					// drained batch holds both.
					copies := 1
					if step.how == "spill-twice" {
						copies = 2
					}
					var recs []auditlog.SpillRecord
					if step.how == "spill-many" {
						// A full drained batch of lines whose posts got an
						// answer first: the step's line lands in the next
						// batch, and its posted mark must still be its own.
						for n := range 256 {
							recs = append(recs, auditlog.SpillRecord{
								Event: SecretAuditEvent{
									Time: dial, EventID: fmt.Sprintf("ae-%032x", n+1), Kind: secretAuditKindEgress,
									Destination: "9.9.9.9:443", Network: "tcp",
								},
								Capability: capability,
							})
						}
					}
					for range copies {
						recs = append(recs, auditlog.SpillRecord{
							Event: SecretAuditEvent{
								Time: dial, EventID: step.id, Kind: secretAuditKindEgress,
								Destination: "1.1.1.1:443", Network: "tcp", SandboxID: step.claim,
							},
							Capability: capability,
							Posted:     !step.answered,
						})
					}
					if err := spill.AppendRecords(recs); err != nil {
						t.Fatal(err)
					}
					if err := sink.Sync(); err != nil {
						t.Fatalf("step %d: sync: %v", i, err)
					}
				default:
					t.Fatalf("step %d: unknown step %q", i, step.how)
				}
			}
			svc.CloseSecretAuditSink()

			raw, err := os.ReadFile(sink.path)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]int{}
			markers := 0
			var limited int64
			var kept []SecretAuditEvent
			for _, line := range nonEmptyLines(string(raw)) {
				var ev SecretAuditEvent
				if err := json.Unmarshal([]byte(line), &ev); err != nil {
					t.Fatal(err)
				}
				switch {
				case ev.Kind == secretAuditKindEgress && ev.Reason == secretAuditReasonRateLimited:
					limited += ev.Dropped
				case ev.Kind == secretAuditKindEgress:
					got[ev.SandboxID]++
					if ev.SandboxID == "sb-a" {
						kept = append(kept, ev)
					}
				case ev.Kind == secretAuditKindEgressUnverified:
					markers++
				}
			}
			if len(got) != len(tc.want) {
				t.Fatalf("egress records %v, want %v:\n%s", got, tc.want, raw)
			}
			for sb, n := range tc.want {
				if got[sb] != n {
					t.Fatalf("egress records %v, want %v:\n%s", got, tc.want, raw)
				}
			}
			if markers != tc.markers {
				t.Fatalf("egress_unverified records = %d, want %d:\n%s", markers, tc.markers, raw)
			}
			if d := auditEgressDuplicateTotal.Value() - dupsBefore; d != tc.dups || limited != tc.limited {
				t.Fatalf("aerolvm_audit_egress_duplicate_total +%d and rate_limited entries counting %d records, want +%d and %d:\n%s",
					d, limited, tc.dups, tc.limited, raw)
			}
			if tc.keptID != "" && (len(kept) != 1 || kept[0].EventID != tc.keptID) {
				t.Fatalf("kept %+v, want the one record with id %s", kept, tc.keptID)
			}
			if tc.keptNotID != "" && (len(kept) != 1 || kept[0].EventID == tc.keptNotID) {
				t.Fatalf("kept %+v: the ingest took the worker's id as the record's id", kept)
			}
			if tc.keptDialTime && (len(kept) != 1 || !kept[0].Time.Equal(dial)) {
				t.Fatalf("kept %+v, want the drained copy, stamped %s", kept, dial)
			}
			if _, err := scanSecretAuditChain(sink.path); err != nil {
				t.Fatalf("the chain does not verify: %v", err)
			}
		})
	}
}

// An id is kept only once its record is written. A drain whose write failed
// reads the segment again later, and the record must then be written, not
// taken for a copy of itself.
func TestDrainMarksAnIdOnlyAfterItsWrite(t *testing.T) {
	sink := newDrainTestSink(t)
	const x = "ae-0123456789abcdef0123456789abcdef"
	capability := mintDrainTestCapability(t, "sb-a", "inc-a", time.Now().Add(time.Hour))
	if err := os.WriteFile(sink.spillPath, spillLines(t, auditlog.SpillRecord{
		Event:      SecretAuditEvent{EventID: x, Kind: secretAuditKindEgress, Destination: "1.1.1.1:443", Network: "tcp"},
		Capability: capability,
		Posted:     true,
	}), 0o600); err != nil {
		t.Fatal(err)
	}
	good := sink.file
	sink.file = closedAuditFile(t, sink.path)
	if sink.drainSpill() {
		t.Fatal("a drain whose write failed reported success")
	}
	if sink.egressSeen.has(egressSeenKey("sb-a", x), time.Now()) {
		t.Fatal("an id was kept for a record that was not written")
	}
	sink.file = good
	requireSpillDrained(t, sink, "the drain did not take the segment again")
	raw, err := os.ReadFile(sink.path)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range nonEmptyLines(string(raw)) {
		var ev SecretAuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Kind == secretAuditKindEgress && ev.SandboxID == "sb-a" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("egress records after the retry = %d, want 1:\n%s", n, raw)
	}
	if !sink.egressSeen.has(egressSeenKey("sb-a", x), time.Now()) {
		t.Fatal("the written record's id was not kept")
	}
}

// The same rule on the ingest's path: a post whose write failed answers an
// error (the worker spills it), and the spilled copy is then written.
func TestEmitDurableOnceMarksAnIdOnlyAfterItsWrite(t *testing.T) {
	dir := t.TempDir()
	sink, err := newFileAuditSinkFrom(dir, fileAuditSinkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sink.Close)
	const x = "ae-0123456789abcdef0123456789abcdef"
	good, broken := sink.file, closedAuditFile(t, sink.path)
	var fail atomic.Bool
	fail.Store(true)
	// writeHook runs on the writer goroutine, just before the write, so
	// the swap does not race the writer.
	sink.writeHook = func() {
		if fail.Load() {
			sink.file = broken
		} else {
			sink.file = good
		}
	}
	ev := SecretAuditEvent{
		Actor: "node-self", NodeID: "node-self", SandboxID: "sb-a", IncarnationID: "inc-a",
		Kind: secretAuditKindEgress, Result: secretAuditResultSuccess, Reason: secretAuditReasonOK,
		Destination: "1.1.1.1:443", Network: "tcp",
	}
	if err := sink.EmitDurableOnce(ev, x, time.Time{}); err == nil {
		t.Fatal("a failed write answered success")
	}
	// The writes go through again: the record is written, once.
	fail.Store(false)
	for i := range 2 {
		if err := sink.EmitDurableOnce(ev, x, time.Time{}); err != nil {
			t.Fatalf("emit %d: %v", i, err)
		}
	}
	sink.Close()
	raw, err := os.ReadFile(sink.path)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range nonEmptyLines(string(raw)) {
		if strings.Contains(line, `"kind":"egress"`) && strings.Contains(line, `"sandbox_id":"sb-a"`) {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("egress records = %d, want 1:\n%s", n, raw)
	}
}

// closedAuditFile is a closed handle on path. The writer's first step,
// Stat, fails on it, before anything is written, so the failed write leaves
// nothing to roll back and does not poison the writer.
func closedAuditFile(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return f
}

// Copies that wait in the writer's queue together are one batch: the first
// is written, the rest are not. When that batch's write fails, every copy
// gets the error (its worker spills it), none counts as a copy, and the
// record is written once the write works.
func TestEmitDurableOnceInOneBatch(t *testing.T) {
	const id = "ae-0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name string
		fail bool
	}{
		{name: "the first copy is written"},
		{name: "the batch's write fails", fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink, err := newFileAuditSinkFrom(t.TempDir(), fileAuditSinkOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(sink.Close)
			good, broken := sink.file, closedAuditFile(t, sink.path)
			block, started := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			// writeHook runs on the writer goroutine, just before a write:
			// the first holds the writer, the second is the copies' batch.
			sink.writeHook = func() {
				switch calls.Add(1) {
				case 1:
					close(started)
					<-block
				case 2:
					if tc.fail {
						sink.file = broken
					}
				default:
					sink.file = good
				}
			}
			ev := func(dest string) SecretAuditEvent {
				return SecretAuditEvent{
					Actor: "node-self", NodeID: "node-self", SandboxID: "sb-a", IncarnationID: "inc-a",
					Kind: secretAuditKindEgress, Result: secretAuditResultSuccess, Reason: secretAuditReasonOK,
					Destination: dest, Network: "tcp",
				}
			}
			first := make(chan error, 1)
			go func() {
				first <- sink.EmitDurableOnce(ev("first.example:443"), "ae-ffffffffffffffffffffffffffffffff", time.Time{})
			}()
			<-started // the writer holds the first record; the copies queue behind it
			const copies = 4
			errs := make(chan error, copies)
			for range copies {
				go func() { errs <- sink.EmitDurableOnce(ev("1.1.1.1:443"), id, time.Time{}) }()
			}
			deadline := time.Now().Add(5 * time.Second)
			for len(sink.ch) < copies {
				if time.Now().After(deadline) {
					t.Fatalf("%d copies queued, want %d", len(sink.ch), copies)
				}
				time.Sleep(time.Millisecond)
			}
			dups := auditEgressDuplicateTotal.Value()
			close(block)
			if err := <-first; err != nil {
				t.Fatal(err)
			}
			failed := 0
			for range copies {
				if err := <-errs; err != nil {
					failed++
				}
			}
			wantDups, wantFailed := int64(copies-1), 0
			if tc.fail {
				wantDups, wantFailed = 0, copies
			}
			if failed != wantFailed {
				t.Fatalf("%d copies answered an error, want %d", failed, wantFailed)
			}
			if d := auditEgressDuplicateTotal.Value() - dups; d != wantDups {
				t.Fatalf("aerolvm_audit_egress_duplicate_total +%d, want +%d", d, wantDups)
			}
			if tc.fail {
				// The spilled copy, or a post sent again, is now written.
				if err := sink.EmitDurableOnce(ev("1.1.1.1:443"), id, time.Time{}); err != nil {
					t.Fatalf("the copy after the failed write: %v", err)
				}
			}
			sink.Close()
			raw, err := os.ReadFile(sink.path)
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(string(raw), `"destination":"1.1.1.1:443"`); n != 1 {
				t.Fatalf("copies written = %d, want 1:\n%s", n, raw)
			}
		})
	}
}

func TestEgressPostMayBeSpilled(t *testing.T) {
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		sent time.Time
		want bool
	}{
		{"not known", time.Time{}, true},
		{"just now", now.Add(-10 * time.Millisecond), false},
		{"just under the bound", now.Add(-egressPostLate + time.Millisecond), false},
		{"at the bound", now.Add(-egressPostLate), true},
		{"after the worker gave up", now.Add(-3 * time.Second), true},
		{"a clock that went back", now.Add(time.Second), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := egressPostMayBeSpilled(tc.sent, now); got != tc.want {
				t.Fatalf("egressPostMayBeSpilled(%s) = %v, want %v", tc.sent, got, tc.want)
			}
		})
	}
	// The worker waits 2 s for an answer, and a stopping worker
	// worker.StopPostWait: a post written within the bound must still be
	// answered in time, with room for the answer to reach the worker.
	if egressPostLate >= 2*time.Second || egressPostLate > worker.StopPostWait/2 {
		t.Fatalf("egressPostLate = %s: not under half a stopping worker's %s wait", egressPostLate, worker.StopPostWait)
	}
}

func TestAuditIngestSentAt(t *testing.T) {
	at := time.UnixMicro(1798275600123456)
	for _, tc := range []struct {
		name, v string
		want    time.Time
	}{
		{"none", "", time.Time{}},
		{"a time", "1798275600123456", at},
		{"spaces around it", " 1798275600123456 ", at},
		{"not a number", "junk", time.Time{}},
		{"zero", "0", time.Time{}},
		{"below zero", "-5", time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := auditIngestSentAt(tc.v); !got.Equal(tc.want) {
				t.Fatalf("auditIngestSentAt(%q) = %s, want %s", tc.v, got, tc.want)
			}
		})
	}
}
