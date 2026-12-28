package cluster

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// Scoped API tokens in the Raft FSM (plans/identity-and-access.md §5.4).
// The FSM holds every token's record (hash, never the secret) keyed by id,
// with a (team, name) index so names stay unique per team whatever order
// concurrent creates commit in: apply is serial, so the first wins and the
// second gets ErrAPITokenNameTaken on every replica alike.
//
// Next to the rows sits a node-local change ring the worker mirrors poll
// (identity.TokenMirror). Like the placement change log it is derived, never
// in the snapshot, and never influences what apply decides.
const (
	opPutAPIToken    opCode = 31 // store one new API token record
	opDeleteAPIToken opCode = 32 // remove one (revoke, or the expiry sweep)
)

var (
	// ErrAPITokenNameTaken is a create whose name another token in the same
	// team already holds (409).
	ErrAPITokenNameTaken = errors.New("cluster: API token name already used in this team")
	// ErrAPITokenIDTaken is a create whose random id collides with another
	// token's: the proposer mints a new id and retries.
	ErrAPITokenIDTaken = errors.New("cluster: API token id already exists")
)

// signedTokensFSMOpsVersion: opPutAPIToken takes a record with Signed, the
// customer's signature on a split cell (Phase 4i). No new op. An older
// build decodes the command with plain encoding/json and drops the field
// without a word, so its copy would hold the token unsigned while the
// others hold it signed. Every data node refuses an unsigned record on a
// split cell, so that copy is never a working token. But a snapshot taken
// from it would drop every signature in it.
//
// So both sides gate on the active cluster version, never on gossip alone:
//   - the apply refuses a signed record while the active version is below
//     this. The active version is FSM state, so every replica on this build
//     decides alike at the same index. A replica on an older build is never
//     in the Raft configuration once the active version reaches this
//     (active_version.go);
//   - every server checks the same before it proposes or forwards one
//     (signedTokenWriteAllowed), so a write the apply would refuse never
//     takes a log entry.
const signedTokensFSMOpsVersion = 35

// apiTokenApplyResult is the leader FSM's answer to opPutAPIToken.
type apiTokenApplyResult struct {
	Token identity.TokenRecord
	// Retry: a retried proposal of the same create, answered with the row
	// it made.
	Retry bool
	// Ended, on a revoke, is the chain of unused successors it ended with
	// the token, in order: each renews the one before, the first renews
	// the token (applyDeleteAPITokenLocked).
	Ended []string
}

// apiTokenState is the replicated token table plus its change ring. It has
// its own lock so a token check on a server node never waits behind a
// placement apply holding the FSM lock. Lock order: placementFSM.mu, then
// apiTokenState.mu; readers take only apiTokenState.mu.
type apiTokenState struct {
	mu     sync.RWMutex
	byID   map[string]*identity.TokenRecord
	byName map[string]string // TokenRecord.NameKey() -> id
	ring   *apiTokenRing
	// last is the Raft index of the newest token change, or of the
	// snapshot this state was restored from. A cursor at or past it is
	// current: the 304 answer, one compare under a read lock.
	last uint64
	// sorted is every id in order, built for the token version it names
	// and reused by each page read at that version (plans/cell-generation-
	// id.md, section 10 item 1). A page then costs a binary search and the
	// page itself, not a sort of every id after the cursor, which made a
	// 50,000-token walk sort the list 25 times. Each write drops it, so the
	// next read sorts once: one sort per write, not per read.
	sorted atomic.Pointer[sortedTokenIDs]
	// bytes is the encoded size of every token (apiTokenEncodedSize), kept
	// as tokens come and go: the leader's reset answer reads it for the
	// token walk's spread (cellGenerationTokenWalkSpread) without a pass
	// over the table.
	bytes int64
	// signed is how many stored records a gateway signed, live or expired,
	// kept as records come and go and counted again on restore. It is never
	// below the live count, so the leader's cap check scans the table only
	// when it reaches the cap (liveSignedAtCap, #2162). Derived, like
	// bytes: never in a snapshot.
	signed int
	// uncarry is the token uncarry record of the current cell generation
	// (fsm_token_uncarry.go); nil when none was written.
	uncarry *identity.TokenUncarry
}

// sortedTokenIDs is apiTokenState.sorted: read-only once stored, since
// every page read until the next write shares it.
type sortedTokenIDs struct {
	ids []string
}

func newAPITokenState() *apiTokenState {
	return &apiTokenState{byID: map[string]*identity.TokenRecord{}, byName: map[string]string{}, ring: newAPITokenRing()}
}

// apiTokens returns the FSM's token state, creating it for FSMs built as
// struct literals in tests.
func (f *placementFSM) apiTokens() *apiTokenState {
	f.apiTokenInit.Do(func() {
		if f.tokens == nil {
			f.tokens = newAPITokenState()
		}
	})
	return f.tokens
}

func (f *placementFSM) applyPutAPITokenLocked(cmd command) (any, error) {
	in := cmd.APIToken
	if in == nil {
		return nil, fmt.Errorf("placementFSM: opPutAPIToken requires a token")
	}
	if err := in.Validate(); err != nil {
		return nil, fmt.Errorf("placementFSM: opPutAPIToken: %w", err)
	}
	if len(in.Signed) > 0 && f.activeFVValue() < signedTokensFSMOpsVersion {
		return nil, fmt.Errorf("%w: a signed API token needs active cluster version %d, it is %d",
			ErrClusterVersion, signedTokensFSMOpsVersion, f.activeFVValue())
	}
	if len(in.Signed) > 0 {
		if err := CheckSignedCreatedBy(in.CreatedBy); err != nil {
			return nil, fmt.Errorf("placementFSM: opPutAPIToken: %w", err)
		}
	}
	if !in.FirstUsedAt.IsZero() {
		// Only the mark writes a first use (fsm_token_first_use.go). No
		// entry before that build carries the field, so the refusal
		// replays the same everywhere.
		return nil, fmt.Errorf("placementFSM: opPutAPIToken: %w: a new token has no first use", identity.ErrInvalidTokenRecord)
	}
	if in.RenewedFrom != "" || len(cmd.APITokenReplaceHash) > 0 {
		if active := f.activeFVValue(); active < apiTokenFirstUseFSMOpsVersion {
			return nil, fmt.Errorf("%w: a renewed API token needs active cluster version %d, it is %d",
				ErrClusterVersion, apiTokenFirstUseFSMOpsVersion, active)
		}
		if in.RenewedFrom == "" {
			return nil, fmt.Errorf("placementFSM: opPutAPIToken: %w: only a renewal's successor replaces one", identity.ErrInvalidTokenRecord)
		}
		return f.applyPutRenewedAPITokenLocked(cmd, in)
	}
	s := f.apiTokens()
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.byID[in.ID]; ok {
		// A retried proposal of the same create is answered with the row
		// it already made; a different token on the same id never
		// overwrites one. A different signature is a different write,
		// so it gets the id error, never the stored row; so does a
		// create on a renewal's successor's id.
		if old.NameKey() == in.NameKey() && bytes.Equal(old.SecretHash, in.SecretHash) && bytes.Equal(old.Signed, in.Signed) && old.RenewedFrom == "" {
			return apiTokenApplyResult{Token: old.Clone(), Retry: true}, nil
		}
		return nil, fmt.Errorf("%w: %s", ErrAPITokenIDTaken, in.ID)
	}
	return s.insertLocked(f.version, cmd.StampUnixNano, in)
}

// applyDeleteAPITokenLocked removes the token the entry names. A revoke
// (APITokenExpired unset) also ends its renewal chain still pending, and
// answers the ended successors' ids (apiTokenApplyResult.Ended); otherwise
// it answers nil. Only a successor's put makes a pending renewal, and the
// apply refuses that put below apiTokenFirstUseFSMOpsVersion. So an entry
// an older build can apply finds none, changes what it changed before, and
// answers nil as before: the answer becomes a result only past that gate,
// which is the gate the action log's replay rule asks for
// (actionLogUnchanged). A result never says "unchanged" (Retry is false),
// so its stamp writes an event exactly when nil would.
func (f *placementFSM) applyDeleteAPITokenLocked(cmd command) (any, error) {
	id := strings.TrimSpace(cmd.APITokenID)
	if id == "" {
		return nil, fmt.Errorf("placementFSM: opDeleteAPIToken requires a token id")
	}
	s := f.apiTokens()
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	if rec, ok := s.byID[id]; ok {
		s.removeLocked(rec)
		s.ring.record(f.version, id, true, cmd.StampUnixNano, f.applyOrigin)
		changed = true
	}
	var ended []string
	if !cmd.APITokenExpired {
		// Else a thief who renewed before the revoke keeps a fresh
		// credential with a full life. It runs when the token itself is
		// already gone too (the sweep took it once it expired), so its
		// revoke still ends the successor it left. It follows the chain:
		// a successor can renew before its own first use lands, and
		// ending only the first link would leave the next one working.
		// The chain stops at a used link: that use already revoked the
		// link before it, and only its own revoke ends it. The expiry
		// sweep sets APITokenExpired: a successor is meant to outlive the
		// token it renews. The walk reads only replicated rows and stops
		// at identitywire.RenewalChainMax, so replay ends the same links.
		from := id
		for len(ended) < identitywire.RenewalChainMax {
			next := s.pendingRenewalLocked(from)
			if next == nil {
				break
			}
			ended = append(ended, next.ID)
			s.removeLocked(next)
			s.ring.record(f.version, next.ID, true, cmd.StampUnixNano, f.applyOrigin)
			changed = true
			from = next.ID
		}
	}
	if !changed {
		// Revoke is idempotent: a token already gone is not a change, so
		// no mirror is woken for it.
		f.applyUnchanged = true
		return nil, nil
	}
	s.last = f.version
	s.sorted.Store(nil)
	if len(ended) == 0 {
		return nil, nil
	}
	return apiTokenApplyResult{Ended: ended}, nil
}

// pendingRenewalLocked is id's unused successor, or nil: the record under
// the id its renewal derives that still names id and was never used.
func (s *apiTokenState) pendingRenewalLocked(id string) *identity.TokenRecord {
	nextID, ok := identitywire.RenewalTokenID(id)
	if !ok {
		return nil
	}
	next, ok := s.byID[nextID]
	if !ok || next.RenewedFrom != id || !next.FirstUsedAt.IsZero() {
		return nil
	}
	return next
}

// lookup answers the request path on a server node: a map read under the
// token lock only.
func (s *apiTokenState) lookup(id string) (identity.TokenRecord, bool) {
	s.mu.RLock()
	rec, ok := s.byID[id]
	s.mu.RUnlock()
	if !ok {
		return identity.TokenRecord{}, false
	}
	return *rec, true
}

// all returns every record, sorted for listing.
func (s *apiTokenState) all() []identity.TokenRecord {
	s.mu.RLock()
	out := make([]identity.TokenRecord, 0, len(s.byID))
	for _, rec := range s.byID {
		out = append(out, rec.Clone())
	}
	s.mu.RUnlock()
	identity.SortTokenRecords(out)
	return out
}

// countLive counts the unexpired tokens by role, without copying records.
func (s *apiTokenState) countLive(now time.Time) map[controlplane.Role]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[controlplane.Role]int, 4)
	for _, rec := range s.byID {
		if !rec.Expired(now) {
			out[rec.Role]++
		}
	}
	return out
}

// liveSignedAtCap reports whether the unexpired records a gateway signed
// number max or more, and how many there are: the leader's cap on a new
// one (checkSignedTokenCap). Below max stored signed records it reads the
// running count and nothing else. Only at the cap does it count the live
// ones, since some may have expired and not been swept yet. Before #2162
// every signed create walked every record, under the lock token applies
// wait for.
func (s *apiTokenState) liveSignedAtCap(now time.Time, max int) (int, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.signed < max {
		return s.signed, false
	}
	n := 0
	for _, rec := range s.byID {
		if len(rec.Signed) > 0 && !rec.Expired(now) {
			n++
		}
	}
	return n, n >= max
}

// signedCount is 1 for a record a gateway signed: what it adds to
// apiTokenState.signed.
func signedCount(rec *identity.TokenRecord) int {
	if len(rec.Signed) > 0 {
		return 1
	}
	return 0
}

// expiredBefore returns the ids of tokens that expired before cutoff.
func (s *apiTokenState) expiredBefore(cutoff time.Time) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var ids []string
	for id, rec := range s.byID {
		if rec.ExpiresAt.Before(cutoff) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// apiTokenPageByteBudget keeps a page well under the mirror's 12 MiB cap
// (identity.MaxMirrorPageBytes) with room for JSON overhead. A var so tests
// can shrink it.
var apiTokenPageByteBudget = 8 << 20

// apiTokenEncodedSize approximates one record's JSON size for the budget:
// the fixed fields plus the variable strings, rounded up generously. A
// signature (Phase 4i) is base64 in the JSON, and up to 4 KiB of it per
// record would otherwise push a full page past the mirror's cap.
func apiTokenEncodedSize(rec *identity.TokenRecord) int {
	const fixed = 320 // keys, two timestamps, the base64 hash, the version
	size := fixed + len(rec.ID) + len(rec.Name) + len(rec.OwnerRef) + len(rec.CreatedBy) + len(rec.Role)
	if len(rec.Signed) > 0 {
		size += len(`,"signed":""`) + base64.StdEncoding.EncodedLen(len(rec.Signed))
	}
	if !rec.FirstUsedAt.IsZero() {
		// RFC 3339 with nanoseconds, the longest a time encodes to.
		size += len(`,"first_used_at":""`) + len(time.RFC3339Nano)
	}
	if rec.RenewedFrom != "" {
		size += len(`,"renewed_from":""`) + len(rec.RenewedFrom)
	}
	return size
}

// apiTokenOriginEncodedSize is what a delete's proposer and call id add to
// its JSON: both keys and both values. Neither needs escaping: the node id
// in a proposer keeps to models.ValidClusterNodeID (tokenDeleteProposer,
// proposerFor's certificate names), and the call id is ours.
func apiTokenOriginEncodedSize(o *changeOrigin) int {
	return len(`,"proposer":""`) + len(o.proposer) + len(`,"call_id":""`) + len(o.callID)
}

// page returns up to limit records with id > after, in id order, within the
// byte budget, plus this server's token version at the time of the read.
func (s *apiTokenState) page(after string, limit int) identity.TokenPage {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.sortedIDsLocked()
	start, found := slices.BinarySearch(ids, after)
	if found {
		start++
	}
	out := identity.TokenPage{Tokens: []identity.TokenRecord{}, Version: s.last}
	if after == "" {
		// Every walk starts here: the uncarry rides its first page.
		out.Uncarry = s.uncarry.Clone()
	}
	budget := apiTokenPageByteBudget
	for i := start; i < len(ids); i++ {
		rec := s.byID[ids[i]]
		size := apiTokenEncodedSize(rec)
		if (limit > 0 && len(out.Tokens) >= limit) || (size > budget && len(out.Tokens) > 0) {
			out.Next = ids[i-1]
			return out
		}
		budget -= size
		out.Tokens = append(out.Tokens, rec.Clone())
	}
	return out
}

// encodedBytes is the encoded size of every token, for the spread.
func (s *apiTokenState) encodedBytes() int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bytes
}

// sortedIDsLocked returns every id in order, sorting only when no read
// has since the last write. The caller holds mu (a read lock is enough:
// two readers that both miss sort the same ids, and either result is
// right). Every write that changes the ids drops the list under the write
// lock, so no reader can store a list from before it; an uncarry moves the
// version but not the ids, and keeps the list.
func (s *apiTokenState) sortedIDsLocked() []string {
	if c := s.sorted.Load(); c != nil {
		return c.ids
	}
	ids := make([]string, 0, len(s.byID))
	for id := range s.byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	s.sorted.Store(&sortedTokenIDs{ids: ids})
	return ids
}

// changesSince serves the ring: unchanged (the caller answers 304), a delta
// of each changed id's latest state, or a resnapshot when since is older
// than the ring covers. Values are read at serve time, so a token created
// and revoked inside the window is sent once, as deleted.
func (s *apiTokenState) changesSince(since uint64) (identity.TokenChanges, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if since >= s.last {
		return identity.TokenChanges{Changes: []identity.TokenChange{}, Next: since, Floor: s.ring.floor}, false
	}
	resp := identity.TokenChanges{Changes: []identity.TokenChange{}, Floor: s.ring.floor, Uncarry: s.uncarrySinceLocked(since)}
	if since < s.ring.floor {
		resp.Resnapshot = true
		resp.Next = s.last
		return resp, true
	}
	budget := apiTokenPageByteBudget
	pos := map[string]int{}
	next := since
	for i := s.ring.first(since); i < s.ring.len(); i++ {
		e := s.ring.at(i)
		ch := identity.TokenChange{Index: e.index, ID: e.id}
		size := 64 + len(e.id)
		if rec, ok := s.byID[e.id]; ok && !e.deleted {
			cp := rec.Clone()
			ch.Token = &cp
			size = apiTokenEncodedSize(rec)
		} else {
			ch.Deleted = true
			if e.origin != nil {
				ch.Proposer, ch.CallID = e.origin.proposer, e.origin.callID
				// Both values and their keys: 65,536 deletes named by a
				// long node id would pass the mirror's page cap
				// (identity.MaxMirrorPageBytes) counted at 64 bytes each.
				size += apiTokenOriginEncodedSize(e.origin)
			}
		}
		// Never between two changes of one index (a successor's first use
		// and the delete of its old token share an apply): the next poll
		// starts after that index, so the second would be lost. The page
		// may pass the budget by that one record.
		if size > budget && len(resp.Changes) > 0 && e.index != next {
			resp.More = true
			break
		}
		budget -= size
		if k, seen := pos[e.id]; seen {
			resp.Changes[k] = ch
		} else {
			pos[e.id] = len(resp.Changes)
			resp.Changes = append(resp.Changes, ch)
		}
		next = e.index
	}
	if !resp.More {
		next = s.last
	}
	resp.Next = next
	return resp, true
}

func (s *apiTokenState) snapshot() []identity.TokenRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]identity.TokenRecord, 0, len(s.byID))
	for _, rec := range s.byID {
		out = append(out, rec.Clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// restore replaces the table from a snapshot taken at version. The ring is
// node-local, so it restarts empty with its floor at version: any older
// cursor resnapshots instead of silently missing a change.
func (s *apiTokenState) restore(records []identity.TokenRecord, version uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID = make(map[string]*identity.TokenRecord, len(records))
	s.byName = make(map[string]string, len(records))
	for _, r := range records {
		if r.ID == "" {
			continue
		}
		rec := r.Clone()
		s.byID[rec.ID] = &rec
		s.byName[rec.NameKey()] = rec.ID
	}
	s.bytes, s.signed = 0, 0
	for _, rec := range s.byID {
		s.bytes += int64(apiTokenEncodedSize(rec))
		s.signed += signedCount(rec)
	}
	s.ring.reset(version)
	s.last = version
	// A restore can land at the version the list was sorted for, with
	// other tokens: never reuse it.
	s.sorted.Store(nil)
}

// The change ring (finding 7.3). It keeps the last ten minutes of token
// changes, at least apiTokenRingMin entries and at most apiTokenRingMax. A
// fixed-size ring overflowed by a burst of creates (5,000 CI tokens) would
// push all 2,000 mirrors into a page walk at once; the time window keeps a
// burst inside the ring, and the cap bounds it at ~3 MB on a server.
// Deletes are entries too: versioned tombstones, so a mirror catching up
// past a revoke always sees it (finding 4.4).
const (
	apiTokenRingWindow = 10 * time.Minute
	apiTokenRingMin    = 1024
	apiTokenRingMax    = 65536
)

type apiTokenRingEntry struct {
	index   uint64
	id      string
	deleted bool
	stamp   int64 // proposer's clock (command.StampUnixNano), 0 if unknown
	// origin is who proposed a delete (action_log_proposer.go), nil
	// otherwise.
	origin *changeOrigin
}

// apiTokenRing is a deque of changes in index order. floor: every change
// at index <= floor may be missing, so a cursor below it cannot be served.
type apiTokenRing struct {
	entries []apiTokenRingEntry
	head    int
	floor   uint64
	last    uint64
	window  time.Duration
	min     int
	max     int
}

func newAPITokenRing() *apiTokenRing {
	return &apiTokenRing{window: apiTokenRingWindow, min: apiTokenRingMin, max: apiTokenRingMax}
}

func (r *apiTokenRing) len() int                   { return len(r.entries) - r.head }
func (r *apiTokenRing) at(i int) apiTokenRingEntry { return r.entries[r.head+i] }

// first is the position of the first entry newer than since.
func (r *apiTokenRing) first(since uint64) int {
	return sort.Search(r.len(), func(i int) bool { return r.at(i).index > since })
}

func (r *apiTokenRing) reset(floor uint64) {
	r.entries, r.head = nil, 0
	r.floor, r.last = floor, floor
}

// record appends one change. An index that goes backwards (a test applying
// raft.Log{Index: 0}, or a restarted log) cannot be ordered against what is
// kept, so the ring resets and older cursors resnapshot.
func (r *apiTokenRing) record(index uint64, id string, deleted bool, stamp int64, origin *changeOrigin) {
	if index < r.last {
		var floor uint64
		if index > 0 {
			floor = index - 1
		}
		r.reset(floor)
	}
	r.entries = append(r.entries, apiTokenRingEntry{index: index, id: id, deleted: deleted, stamp: stamp, origin: origin})
	r.last = index
	for r.len() > r.max {
		r.evict()
	}
	if stamp > 0 {
		cutoff := stamp - int64(r.window)
		for r.len() > r.min {
			oldest := r.at(0)
			if oldest.stamp <= 0 || oldest.stamp >= cutoff {
				break
			}
			r.evict()
		}
	}
	// Compact once the evicted prefix is both large and most of the slice,
	// so the backing array stays proportional to what is kept.
	if r.head > r.min && r.head*2 > len(r.entries) {
		r.entries = append([]apiTokenRingEntry(nil), r.entries[r.head:]...)
		r.head = 0
	}
}

func (r *apiTokenRing) evict() {
	oldest := r.entries[r.head]
	r.entries[r.head] = apiTokenRingEntry{}
	r.head++
	if oldest.index > r.floor {
		r.floor = oldest.index
	}
}
