package cluster

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The node side of the cell generation id (design note 2.3). A node keeps
// the id it last confirmed in its database, sends it with every call to a
// server (Seen), and takes an answer only when it carries that id. A
// stamped 503 with another id ran no handler; the node then asks the
// leader's probe once, adopts or resets, and retries the call once after an
// adopt. Until the probe confirms, the node-wide hold is armed
// (CellGenerationUnconfirmed), so no destroy path acts on a view the cell
// may no longer share.

// ErrCellGenerationUnconfirmed is a call refused because this node has not
// confirmed the cell's generation id. Nothing ran on the server. It is
// ErrNotLeader to callers: a 503, asked again with backoff, never fatal.
var ErrCellGenerationUnconfirmed = fmt.Errorf("%w: this node has not confirmed the cell's generation id", ErrNotLeader)

// errCellGenerationAnswerNotTaken is an answer the node does not take,
// from a server outside the cell's current history: a 2xx with no header
// while the node holds an id (an obsolete server, out of Raft since the
// cell took its first id), a 2xx with an id the node held before (P3-10),
// or a refusal other than a 503 with no header while the node holds an id
// (review P3-2 on #2079). Nothing such a server runs commits in this
// cell, so the call moves to the next server, as on a 503 (design note
// 2.3).
var errCellGenerationAnswerNotTaken = fmt.Errorf("%w: answer not taken: it carries no or an old cell generation id", ErrNotLeader)

// errCellGenerationAnswerRefused is a 2xx with an id the node has never
// held. This build's servers never send one (a mismatch is a 503 that ran
// nothing), so its handler may have run in a history the node has not
// confirmed: the call is not sent again anywhere. It is ErrPeerReplyLost
// to callers, a 502 ("it may have run"), never a 503: a 503 tells a
// client nothing ran, and the SDKs send even a non-idempotent call (exec)
// again after one.
var errCellGenerationAnswerRefused = fmt.Errorf("%w: answer refused: it carries another cell generation id", ErrPeerReplyLost)

// cellGenerationMismatchError is a stamped 503 with another id: the server
// ran no handler.
type cellGenerationMismatchError struct{ got string }

func (e *cellGenerationMismatchError) Error() string {
	return "cluster: cell generation mismatch (server holds " + e.got + ")"
}

// Is makes the mismatch a 503 to the member loop.
func (e *cellGenerationMismatchError) Is(target error) bool { return target == ErrNotLeader }

// CellGenerationRecord is a node's confirmed id as its database keeps it.
type CellGenerationRecord struct {
	ID string
	// Recent are the ids confirmed before ID, newest first.
	Recent []string
	// RootCut is ID's root cut in the wire form.
	RootCut string
}

// historyCut reports whether a bare position (an index with no id, as
// builds before #2229 wrote every resourceVersion) may name a history
// that is gone, under the id r holds (#2232). It does when a restore or a
// recover-quorum lies on the id's walk to the cell's first id: every root
// cut but "none" ("unknown", or one stored with none, may cross one). It
// does too when this node held another id before (Recent), as after the
// whole cell went back to an older id. A node with no id has no history
// to tell apart. It is read from the node's database, so it holds after a
// restart.
func (r CellGenerationRecord) historyCut() bool {
	return r.ID != "" && (r.RootCut != "none" || len(r.Recent) > 0)
}

// CellGenerationStore keeps the confirmed id in the node's database
// (internal/store cell_generation), so a backup and restore keeps it with
// the rows it describes.
type CellGenerationStore interface {
	CellGeneration(ctx context.Context) (CellGenerationRecord, bool, error)
	ConfirmCellGeneration(ctx context.Context, id, rootCut string, now time.Time) (CellGenerationRecord, error)
}

// Option configures New and NewAgent.
type Option func(*options)

type options struct {
	genStore CellGenerationStore
	// linkWitness is the orchestrator link's witness; nil builds a fresh
	// one. Tests only (withLinkWitness).
	linkWitness *linkWitness
	// caKeyFetchAfter paces the CA key fetch; nil is time.After. Tests
	// only (withCAKeyFetchAfter).
	caKeyFetchAfter func(time.Duration) <-chan time.Time
}

// WithCellGenerationStore gives the node its database's confirmed id. A
// node without one keeps the id in memory only and starts as "none".
func WithCellGenerationStore(s CellGenerationStore) Option {
	return func(o *options) { o.genStore = s }
}

// withLinkWitness has New build the orchestrator link (a config with
// ClusterLinkListenAddr) around w, so a test owns the witness's clock.
// The test sets w's fields before New: once New starts its loops they
// read the witness, and its clock, with no lock. Unexported, so only this
// package's tests can pass it; production never does.
func withLinkWitness(w *linkWitness) Option {
	return func(o *options) { o.linkWitness = w }
}

// withCAKeyFetchAfter has a server with no CA key wait through after
// between fetch tries (ca_key_fetch.go), so a test owns the clock. A
// channel that never fires turns the fetch off. Unexported: production
// never passes it.
func withCAKeyFetchAfter(after func(time.Duration) <-chan time.Time) Option {
	return func(o *options) { o.caKeyFetchAfter = after }
}

func buildOptions(opts []Option) options {
	var o options
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}
	return o
}

// CellGenerationEvent is a confirmed id change, for the followers that must
// reset (PR B: tokens, deny set, placements).
type CellGenerationEvent struct {
	// ID is the newly confirmed id; Previous the one before ("" for none).
	ID, Previous string
	// Reset is true when a restore lies between them; Cut is then its
	// cut ("unknown" or an index) and the followers reload.
	Reset bool
	Cut   string
	// Overflow is set when events were dropped for a slow subscriber since
	// its last one: it must treat this as a reset with an unknown cut.
	Overflow bool
	// Spread is the leader's window for the token walks of a reset (0
	// when it sent none: the follower uses its floor).
	Spread time.Duration
}

var (
	// cellGenerationNodeConfirms counts confirmed id changes by key: adopt,
	// reset, match (a mismatch the probe found already resolved).
	cellGenerationNodeConfirms = expvar.NewMap("aerolvm_cluster_generation_confirms_total")
	// cellGenerationNodeRefused counts answers the node refused by key:
	// mismatch (a stamped 503), no_header, stale_server (an answer from a
	// server still on an id this node left), changed (a 2xx with another
	// id), probe_failed, and old_id: the cell itself answers with an id
	// this node held before (SandboxdCellGenerationWentBack).
	cellGenerationNodeRefused      = expvar.NewMap("aerolvm_cluster_generation_refused_total")
	cellGenerationUnconfirmedGauge = expvar.NewInt("aerolvm_cluster_generation_unconfirmed")
)

// nodeCellGeneration is a node's confirmed id and its hold.
type nodeCellGeneration struct {
	store CellGenerationStore
	mu    sync.Mutex
	rec   CellGenerationRecord
	// unconfirmed is the node-wide hold: a mismatch was seen and no probe
	// has confirmed an id since.
	unconfirmed atomic.Bool
	// probeMu makes the probe single-flight; lastKind, under it, is how
	// the last probe confirmed the id, for a caller that waited behind it.
	probeMu  sync.Mutex
	lastKind generationVerdictKind
	// kicking keeps the background probe (kick) to one at a time.
	kicking atomic.Bool
	// staleProbeAt is when kickStale last started a probe (unix nanos).
	staleProbeAt atomic.Int64
	subMu        sync.Mutex
	subs         []*cellGenerationSub
	// tokenCopy is the token mirror's copy, for the carry base a reset
	// stores (SetCellGenerationTokenCopy); nil on a node without a mirror.
	tokenCopy atomic.Pointer[func() (CellGenerationTokenCopy, bool)]
}

type cellGenerationSub struct {
	ch       chan CellGenerationEvent
	overflow bool
}

// loadNodeCellGeneration reads the confirmed id at start. An unreadable
// database is an error: a node must not start as "none" over a database
// that holds an id.
func loadNodeCellGeneration(ctx context.Context, s CellGenerationStore) (*nodeCellGeneration, error) {
	g := &nodeCellGeneration{store: s}
	if s == nil {
		return g, nil
	}
	rec, ok, err := s.CellGeneration(ctx)
	if err != nil {
		return nil, fmt.Errorf("cell generation: %w", err)
	}
	if ok {
		g.rec = rec
	}
	return g, nil
}

// seen is the Seen header value.
func (g *nodeCellGeneration) seen() string {
	return cellGenerationSeenValue(g.current().ID)
}

// cellGenerationSeenValue is the Seen header value for a confirmed id.
func cellGenerationSeenValue(id string) string {
	if id != "" {
		return id
	}
	return CellGenerationSeenNone
}

func (g *nodeCellGeneration) current() CellGenerationRecord {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.rec
}

func (g *nodeCellGeneration) arm() {
	if !g.unconfirmed.Swap(true) {
		cellGenerationUnconfirmedGauge.Set(1)
	}
}

func (g *nodeCellGeneration) disarm() {
	if g.unconfirmed.Swap(false) {
		cellGenerationUnconfirmedGauge.Set(0)
	}
}

// checkAnswer applies the node rule to an answer's status and stamp. sent
// is the id the request carried ("" for none). The answer is judged
// against it, not against the id the node holds now: another call's probe
// can confirm a new id while this one is in flight, and judged against
// that, a 503 that ran nothing would pass as a plain refusal (the call
// never goes again), and a 2xx that ran would be sent to the next server
// and run twice. A nil error takes the answer. stale reports an answer
// from a server on an id this node held before: a follower that lags, or
// the whole cell gone back (P2-2), which only the probe can tell apart
// (kickStale).
func (g *nodeCellGeneration) checkAnswer(status int, sent, got string) (stale bool, err error) {
	rec := g.current()
	ok2xx := status >= 200 && status < 300
	if got == sent {
		// Answered under the id the request named (none included: a cell
		// with no id answers unstamped). Whatever ran, ran in the history
		// this call was made in, even if another call's probe has moved
		// the node on since.
		return false, nil
	}
	if slices.Contains(rec.Recent, got) && got != "" {
		// Never taken. A 503 from it ran nothing and the next server is
		// asked.
		cellGenerationNodeRefused.Add("stale_server", 1)
		if ok2xx {
			return true, errCellGenerationAnswerNotTaken
		}
		return true, nil
	}
	if !ok2xx {
		if status == http.StatusServiceUnavailable && got != "" {
			cellGenerationNodeRefused.Add("mismatch", 1)
			g.arm()
			return false, &cellGenerationMismatchError{got: got}
		}
		if got == "" && status != http.StatusServiceUnavailable {
			// No header to a node that holds an id (a node with none sent
			// "" and returned at got == sent above): an obsolete or
			// split-off server. A 304 ("unchanged") or a 404 ("gone") from
			// its frozen copy is no answer about this cell. An unstamped
			// 503 (rule 0, rule 2) already sends the call on.
			cellGenerationNodeRefused.Add("no_header", 1)
			return false, errCellGenerationAnswerNotTaken
		}
		// Any other refusal keeps its own meaning.
		return false, nil
	}
	if got == rec.ID {
		// Another call confirmed this id while this one was in flight.
		// This build's servers run no handler under an id the request
		// did not name; the answer matches what the node holds now.
		return false, nil
	}
	if got == "" {
		// An answer with no header while this node holds an id: an
		// obsolete server, which the member list does not filter.
		cellGenerationNodeRefused.Add("no_header", 1)
		return false, errCellGenerationAnswerNotTaken
	}
	cellGenerationNodeRefused.Add("changed", 1)
	g.arm()
	return false, errCellGenerationAnswerRefused
}

// confirm records id as confirmed and tells the subscribers.
func (g *nodeCellGeneration) confirm(ctx context.Context, id, rootCut string, reset bool, cut string) error {
	return g.confirmWith(ctx, id, rootCut, reset, cut, 0)
}

// confirmWith is confirm with the leader's spread for the followers. On a
// reset it also stores the carry base, in the same transaction, when the
// node holds a token copy and its store keeps bases (section 2.4, P3-4).
func (g *nodeCellGeneration) confirmWith(ctx context.Context, id, rootCut string, reset bool, cut string, spread time.Duration) error {
	g.mu.Lock()
	prev := g.rec
	if prev.ID == id {
		g.mu.Unlock()
		return nil
	}
	next := CellGenerationRecord{ID: id, RootCut: rootCut}
	if rs, ok := g.store.(CellGenerationResetStore); ok && reset {
		// A reset holds every live local row with the id (section 11.1),
		// and stores the carry base in the same transaction.
		w := CellGenerationResetWrite{Hold: true}
		if base, ok := g.carryBase(reset, cut, prev.RootCut, rootCut); ok {
			b := base.base
			w.CarryBase = &b
		}
		rec, err := rs.ConfirmCellGenerationReset(ctx, id, rootCut, time.Now(), w)
		if err != nil {
			g.mu.Unlock()
			return err
		}
		next = rec
	} else if base, ok := g.carryBase(reset, cut, prev.RootCut, rootCut); ok {
		rec, err := base.store.ConfirmCellGenerationWithCarryBase(ctx, id, rootCut, time.Now(), base.base)
		if err != nil {
			g.mu.Unlock()
			return err
		}
		next = rec
	} else if g.store != nil {
		rec, err := g.store.ConfirmCellGeneration(ctx, id, rootCut, time.Now())
		if err != nil {
			g.mu.Unlock()
			return err
		}
		next = rec
	} else {
		if prev.ID != "" {
			next.Recent = append(next.Recent, prev.ID)
		}
		for _, r := range prev.Recent {
			if r != id && len(next.Recent) < 4 {
				next.Recent = append(next.Recent, r)
			}
		}
	}
	g.rec = next
	g.mu.Unlock()
	g.publish(CellGenerationEvent{ID: id, Previous: prev.ID, Reset: reset, Cut: cut, Spread: spread})
	return nil
}

type carryBaseWrite struct {
	store CellGenerationCarryBaseStore
	base  CellGenerationCarryBase
}

// carryBase is the base a reset stores: the token copy, with the carry
// cut. None for an adopt or a store that keeps no bases. A node without a
// copy (it restarted before a reset's walk landed) stores the cut alone,
// which moves a base already stored to the new id: the walk reads only
// its own generation's base. Called under g.mu.
func (g *nodeCellGeneration) carryBase(reset bool, cut, prevRootCut, rootCut string) (carryBaseWrite, bool) {
	if !reset || g.store == nil {
		return carryBaseWrite{}, false
	}
	bs, ok := g.store.(CellGenerationCarryBaseStore)
	if !ok {
		return carryBaseWrite{}, false
	}
	base := CellGenerationCarryBase{Cut: carryCut(cut, prevRootCut, rootCut), CutOnly: true}
	if src := g.tokenCopy.Load(); src != nil {
		if cp, ok := (*src)(); ok {
			base.CellGenerationTokenCopy, base.CutOnly = cp, false
		}
	}
	return carryBaseWrite{store: bs, base: base}, true
}

func (g *nodeCellGeneration) publish(ev CellGenerationEvent) {
	g.subMu.Lock()
	defer g.subMu.Unlock()
	for _, s := range g.subs {
		e := ev
		e.Overflow = s.overflow
		select {
		case s.ch <- e:
			s.overflow = false
		default:
			s.overflow = true
		}
	}
}

// subscribe returns the confirmed id changes from now on.
func (g *nodeCellGeneration) subscribe() (<-chan CellGenerationEvent, func()) {
	s := &cellGenerationSub{ch: make(chan CellGenerationEvent, 16)}
	g.subMu.Lock()
	g.subs = append(g.subs, s)
	g.subMu.Unlock()
	var once sync.Once
	return s.ch, func() {
		once.Do(func() {
			g.subMu.Lock()
			defer g.subMu.Unlock()
			g.subs = slices.DeleteFunc(g.subs, func(x *cellGenerationSub) bool { return x == s })
		})
	}
}

// probeVerdict is a parsed probe answer.
type probeVerdict struct {
	id      string
	kind    generationVerdictKind
	cut     string
	rootCut string
	// spread is a reset answer's token walk window (0 for none).
	spread time.Duration
}

// parseProbeAnswer reads the probe's headers.
func parseProbeAnswer(h http.Header) (probeVerdict, error) {
	v := probeVerdict{id: h.Get(HeaderCellGeneration), rootCut: h.Get(HeaderCellGenerationRootCut)}
	if !validCellGenerationID(v.id) || !validWireCut(v.rootCut, true) {
		return v, errors.New("cluster: malformed generation probe answer")
	}
	switch {
	case h.Get(HeaderCellGenerationAdopt) == "1":
		v.kind = verdictAdopt
	case h.Get(HeaderCellGenerationCut) != "":
		v.kind, v.cut, v.spread = verdictReset, h.Get(HeaderCellGenerationCut), parseCellGenerationSpread(h)
		if !validWireCut(v.cut, false) {
			return v, errors.New("cluster: malformed generation probe cut")
		}
	default:
		v.kind = verdictMatch
	}
	return v, nil
}

// validWireCut reports whether s is a cut as the wire spells it: an index,
// "unknown", or (for a root cut) "none".
func validWireCut(s string, root bool) bool {
	if s == "unknown" || (root && s == "none") {
		return true
	}
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}

// resolve runs the probe through ask, single-flight: a caller that waited
// behind another's probe finds the id already confirmed and reuses it.
// seenGot is the id the mismatch named.
func (g *nodeCellGeneration) resolve(ctx context.Context, seenGot string, ask func(ctx context.Context, seen string) (probeVerdict, error)) (generationVerdictKind, error) {
	g.probeMu.Lock()
	defer g.probeMu.Unlock()
	if cur := g.current(); seenGot != "" && cur.ID == seenGot {
		// Confirmed by the probe this caller waited behind: after a reset
		// its call must not go again before the node reloads, either.
		g.disarm()
		return g.lastKind, nil
	}
	v, err := ask(ctx, g.seen())
	if err != nil {
		cellGenerationNodeRefused.Add("probe_failed", 1)
		return verdictReset, err
	}
	if err := g.refuseWentBack(v.id); err != nil {
		return verdictReset, err
	}
	switch v.kind {
	case verdictMatch:
		if v.id != g.current().ID {
			return verdictReset, errors.New("cluster: generation probe matched another id")
		}
		cellGenerationNodeConfirms.Add("match", 1)
	case verdictAdopt:
		if g.current().ID != "" {
			// Adopt is only for a node with none; a leader of this build
			// never says it to an id.
			return verdictReset, errors.New("cluster: generation probe said adopt to a node that holds an id")
		}
		if err := g.confirm(ctx, v.id, v.rootCut, false, ""); err != nil {
			return verdictReset, err
		}
		cellGenerationNodeConfirms.Add("adopt", 1)
		g.lastKind = v.kind
	default:
		if err := g.confirmWith(ctx, v.id, v.rootCut, true, v.cut, v.spread); err != nil {
			return verdictReset, err
		}
		cellGenerationNodeConfirms.Add("reset", 1)
		g.lastKind = v.kind
	}
	// lastKind is set only when the id changed (review P3-3 on #2079): a
	// later probe that only matches (kickStale, another caller) must not
	// turn the reset into a match for a call sent under the old id, which
	// would then go again before the node reloads.
	g.disarm()
	return v.kind, nil
}

// errCellGenerationWentBack is a cell answering with an id this node held
// before. Ids are never reused and history only moves forward (P2-2), so
// the cell this node now reaches is not the one it confirmed with: split
// brain, or a restore of the servers that skipped the marker (P3-11).
var errCellGenerationWentBack = errors.New("cluster: the cell answers with an id this node held before; split brain or an unmarked restore")

// refuseWentBack keeps the confirmed id and the hold (fail closed) when id
// is one of the ids this node held before.
func (g *nodeCellGeneration) refuseWentBack(id string) error {
	if id == "" || !slices.Contains(g.current().Recent, id) {
		return nil
	}
	cellGenerationNodeRefused.Add("old_id", 1)
	g.arm()
	return errCellGenerationWentBack
}

// kick runs resolve in the background, at most one at a time, for a call
// that saw the hold armed but asks no probe itself (the capacity push, the
// signing keys): an idle node still confirms the id without waiting for
// its next control-plane call.
func (g *nodeCellGeneration) kick(seenGot string, ask func(ctx context.Context, seen string) (probeVerdict, error)) {
	if g.unconfirmed.Load() {
		g.startProbe(seenGot, ask)
	}
}

// cellGenerationStaleProbeEvery spaces the probes stale answers start.
var cellGenerationStaleProbeEvery = 5 * time.Second

// kickStale asks the probe, at most once per cellGenerationStaleProbeEvery,
// after an answer from a server on an id this node held before. A lagging
// follower is normal, so the hold is not armed; but when the cell itself
// went back, every server answers so, no call ever sees a mismatch, and
// only the probe finds it (refuseWentBack, the WentBack alert).
func (g *nodeCellGeneration) kickStale(ask func(ctx context.Context, seen string) (probeVerdict, error)) {
	now := time.Now().UnixNano()
	last := g.staleProbeAt.Load()
	if now-last < int64(cellGenerationStaleProbeEvery) || !g.staleProbeAt.CompareAndSwap(last, now) {
		return
	}
	g.startProbe("", ask)
}

func (g *nodeCellGeneration) startProbe(seenGot string, ask func(ctx context.Context, seen string) (probeVerdict, error)) {
	if !g.kicking.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer g.kicking.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 2*controlPlaneRequestTimeout)
		defer cancel()
		_, _ = g.resolve(ctx, seenGot, ask)
	}()
}

// askCellGenerationProbe asks the leader first, then each other server,
// for the verdict on seen. A follower answers 503 and the next is asked.
func (a *Agent) askCellGenerationProbe(ctx context.Context, seen string) (probeVerdict, error) {
	members := a.leaderFirst(a.controlPlaneMembers())
	var firstErr error
	for _, m := range members {
		v, err := a.probeMember(ctx, m, seen)
		if err == nil {
			a.leaderHint.Store(m.NodeID)
			return v, nil
		}
		if errors.Is(err, errCellGenerationLeaderRefused) {
			// The leader answered: no other server has a verdict, as the
			// probe is a leader call. At 2,000 nodes this keeps a round to
			// one request while a cell has no id yet (a long rollout).
			a.leaderHint.Store(m.NodeID)
			return probeVerdict{}, err
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = errors.New("cluster agent: no server to ask for the cell generation")
	}
	return probeVerdict{}, firstErr
}

func (a *Agent) probeMember(ctx context.Context, m Member, seen string) (probeVerdict, error) {
	if a.internalClient == nil || strings.TrimSpace(m.InternalURL) == "" {
		return probeVerdict{}, ErrPeerInternalURLRequired
	}
	ctx, cancel := context.WithTimeout(ctx, controlPlaneRequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(m.InternalURL, "/")+InternalCellGenerationPath, nil)
	if err != nil {
		return probeVerdict{}, err
	}
	SetPeerNodeIDHeader(req, a.nodeID)
	if a.patToken != "" {
		setPeerPAT(req, a.patToken)
	}
	req.Header.Set(HeaderCellGenerationSeen, seen)
	resp, err := DoPeer(a.ClientForPeer(m.NodeID), req)
	if err != nil {
		return probeVerdict{}, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		err := error(statusError{status: resp.StatusCode, message: "generation probe"})
		if leaderRefusal(resp.Header.Get(HeaderCellGenerationRefused)) {
			err = fmt.Errorf("%w: %w", errCellGenerationLeaderRefused, err)
		}
		return probeVerdict{}, err
	}
	return parseProbeAnswer(resp.Header)
}

// errCellGenerationLeaderRefused wraps a probe refusal only the leader
// gives: it holds no id yet, or has not passed its barrier.
var errCellGenerationLeaderRefused = errors.New("cluster agent: the leader refused the generation probe")

// leaderRefusal reports a probe refusal key that only a leader sends
// (answerCellGenerationProbe, after cellGenerationLeaderHistory). A
// follower's (follower_503) or a server not ready (not_ready) is not one:
// the leader may still be later in the list.
func leaderRefusal(key string) bool {
	return key == "no_server_id" || key == "barrier_failed"
}

// CellGenerationUnconfirmed reports the node-wide hold: this node saw a
// cell generation it has not confirmed. Every destroy path that acts on
// the cell's view holds while it is true (the cut-off lane's cellHeld).
func (a *Agent) CellGenerationUnconfirmed() bool {
	return a != nil && a.cellGen != nil && a.cellGen.unconfirmed.Load()
}

// CellGeneration is the id this node confirmed; "" for none.
func (a *Agent) CellGeneration() string {
	if a == nil || a.cellGen == nil {
		return ""
	}
	return a.cellGen.current().ID
}

// cellGenerationRecord is this node's confirmed record, the zero record
// with none.
func (a *Agent) cellGenerationRecord() CellGenerationRecord {
	if a == nil || a.cellGen == nil {
		return CellGenerationRecord{}
	}
	return a.cellGen.current()
}

// SubscribeCellGeneration returns this node's confirmed id changes.
func (a *Agent) SubscribeCellGeneration() (<-chan CellGenerationEvent, func()) {
	return a.cellGen.subscribe()
}

// cellGenerationStartBackoff bounds the start probe's waits.
var cellGenerationStartBackoff = [2]time.Duration{250 * time.Millisecond, 30 * time.Second}

// startCellGenerationProbe asks the probe at start for a node with none,
// before its loops' first calls need it, and asks again with backoff until
// a server answers (P3-4): right after start gossip may list no server
// yet, and a cell with no id yet answers 503. Never fatal: a node's calls
// run as before meanwhile, and the first stamped 503 asks too. It stops
// once the node holds an id, or at Close.
func (a *Agent) startCellGenerationProbe() {
	if a.cellGen.current().ID != "" {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.cellGenStop = cancel
	// Read once, here: the goroutine outlives the stop (the stop cancels,
	// it does not wait), so it must not read the package value a test
	// puts back when it ends (review P2-1 on #2094).
	backoff := cellGenerationStartBackoff
	go func() {
		defer cancel()
		for round := 0; a.cellGen.current().ID == ""; round++ {
			pctx, pcancel := context.WithTimeout(ctx, 2*controlPlaneRequestTimeout)
			_, err := a.cellGen.resolve(pctx, "", a.askCellGenerationProbe)
			pcancel()
			if err == nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(cellGenerationStartWait(backoff, round, rand.Int64N)):
			}
		}
	}()
}

// cellGenerationStartWait is the wait after start probe round n (0-based):
// the backoff's first value doubling to its cap, spread over 80 to 120 %.
// The spread keeps 2,000 nodes that started together from asking in step.
// jitter(n) returns a value in [0, n).
func cellGenerationStartWait(backoff [2]time.Duration, round int, jitter func(int64) int64) time.Duration {
	base := backoff[1]
	if round < 30 { // the cap is reached long before; this keeps the shift in range
		base = min(backoff[0]<<round, base)
	}
	spread := int64(base) * 2 / 5
	if spread <= 0 {
		return base
	}
	return base - time.Duration(spread/2) + time.Duration(jitter(spread+1))
}

// cellGenerationHolds is the hold every client reports; the cut-off lane's
// cellHeld type-asserts it.
type cellGenerationHolds interface {
	CellGenerationUnconfirmed() bool
}

var (
	_ cellGenerationHolds = (*Agent)(nil)
	_ cellGenerationHolds = (*Cluster)(nil)
	_ cellGenerationHolds = (*Noop)(nil)
)

// CellGenerationUnconfirmed is false on a node with no cluster.
func (n *Noop) CellGenerationUnconfirmed() bool { return false }

// CellGeneration is "" on a node with no cluster: it has no cell.
func (n *Noop) CellGeneration() string { return "" }

// SubscribeCellGeneration on a node with no cluster never sends.
func (n *Noop) SubscribeCellGeneration() (<-chan CellGenerationEvent, func()) {
	return make(chan CellGenerationEvent), func() {}
}
