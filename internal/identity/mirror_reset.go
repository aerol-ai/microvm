package identity

import (
	"context"
	"errors"
	"expvar"
	"slices"
	"strconv"
	"time"
)

// The token mirror's reset after a cell generation change
// (plans/cell-generation-id.md, section 2.4). When the node confirms that
// the cell was restored to an earlier point, its copy belongs to a history
// the cell no longer has. The mirror then:
//   - drops its cursor and stops answering from the copy (not fresh: API
//     calls get the existing 503 "stale", never the old copy);
//   - waits its window (a spread, so that every node does not walk at once:
//     section 10), and walks the whole list again;
//   - keeps refusing what it saw revoked after the backup (the carry): the
//     restored list holds those tokens again.
//
// The carry is computed by index, never by clock. Let H be the old copy's
// cursor and cut the restore's cut. A token in the new list, absent from
// the old copy, with Version <= min(H, cut), was deleted by H, and its
// delete came after the cut: it was revoked after the backup. A token made
// in the new history has Version > cut and is never refused.

// CarryBase is what the carry is computed from: the old copy, kept in the
// node's database by the confirm that saw the reset (cluster
// CellGenerationCarryBase, store migration 23).
type CarryBase struct {
	// GenerationID is the id the base was confirmed with; the carry is
	// committed under it.
	GenerationID string
	Cursor       uint64
	// Cut is a Raft index, or anything else for "unknown".
	Cut      string
	TokenIDs []string
}

// CarryStore keeps the carry in the node's database, so a node that
// restarts in the reset window still refuses the carried tokens.
//
// The base is keyed by the cell generation it was confirmed with, and a
// walk reads, commits and drops only the base of the generation it started
// under. A newer reset's confirm moves the stored base to its own id in
// the confirm's transaction, so a walk that a second reset overtook finds
// no base of its generation, commits nothing and stops: it can never use
// or drop the newer reset's base (review P2-A on #2117).
type CarryStore interface {
	// CarryBase returns the base the reset to generationID left; ok false
	// with none.
	CarryBase(ctx context.Context, generationID string) (CarryBase, bool, error)
	// CommitCarry adds ids to the carry while the base of generationID is
	// still stored, in one transaction, and keeps the base; skipped counts
	// the ids past the carry's bound. In the same transaction, before it
	// adds, it drops each carried id held reports false for: the walk's
	// list no longer holds it, so the list refuses it anyway, and its room
	// under the bound goes to the new ids (#2122). ErrCarryBaseGone: a
	// newer reset moved the base, and nothing was committed or dropped.
	CommitCarry(ctx context.Context, generationID string, ids []string, held func(id string) bool) (skipped int, err error)
	// DropCarryBase drops the base of generationID once its walk landed;
	// a base of another id is kept.
	DropCarryBase(ctx context.Context, generationID string) error
	// Carried returns every carried id.
	Carried(ctx context.Context) ([]string, error)
	// ReleaseCarry drops ids from the carry, or every id with all.
	ReleaseCarry(ctx context.Context, ids []string, all bool) error
}

// ErrCarryBaseGone is a CommitCarry for a generation whose base a newer
// reset moved: the walk read a history the cell may no longer have.
var ErrCarryBaseGone = errors.New("identity: the carry base of this cell generation is gone")

var (
	// carryoverSkipped counts resets whose carry could not be computed (the
	// cut is unknown): the node carries nothing for them, and the restore
	// runbook's re-apply step covers it.
	carryoverSkipped = expvar.NewInt("aerolvm_cluster_generation_carryover_skipped_total")
	// carryOverflow counts carried ids dropped past the carry's bound
	// (100,000): the SandboxdCellGenerationTokenCarryIncomplete alert reads
	// it.
	carryOverflow = expvar.NewInt("aerolvm_cluster_generation_carry_overflow_total")
	// errResetDuringWalk drops a walk the mirror was reset under: it read a
	// history the cell may no longer have. The loop waits its window and
	// walks again.
	errResetDuringWalk = errors.New("identity: the token mirror was reset while it walked")
)

func init() {
	// aerolvm_cluster_generation_carried_tokens: the tokens this node keeps
	// refusing after a restore. 0 on a node with no mirror.
	expvar.Publish("aerolvm_cluster_generation_carried_tokens", expvar.Func(func() any {
		if m := activeMirror.Load(); m != nil {
			return m.CarriedLen()
		}
		return 0
	}))
}

// CarriedTokens is the carry rule: the ids in rows that are absent from the
// old copy (oldIDs) and have Version <= min(h, cut), in order.
func CarriedTokens(rows map[string]TokenRecord, oldIDs []string, h, cut uint64) []string {
	limit := min(h, cut)
	old := make(map[string]struct{}, len(oldIDs))
	for _, id := range oldIDs {
		old[id] = struct{}{}
	}
	var out []string
	for id, rec := range rows {
		if _, seen := old[id]; !seen && rec.Version <= limit {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// ResetForCellGeneration starts the reset: the copy is not fresh from now
// on, and the loop walks the whole list after a random wait in [0, window).
// A mirror that never held a copy (a new pod) walks at once: its walk is
// its first load, and the spread is for nodes that hold one. A reset
// during a walk drops that walk. Safe to call again before the walk lands.
func (m *TokenMirror) ResetForCellGeneration(window time.Duration) {
	m.mu.Lock()
	m.resetEpoch++
	hadCopy := m.everSynced
	m.synced = false
	m.cursor = 0
	m.mu.Unlock()
	if !hadCopy {
		window = 0
	}
	m.resetWindow.Store(int64(max(window, 0)))
	if !m.resetting.Swap(true) {
		m.publishResetting()
	}
	m.needResync.Store(true)
	m.forced.Store(true)
	m.logInfo("identity: the cell was restored to an earlier point; token mirror walks the list again",
		"window", window, "had_copy", hadCopy)
}

// Resetting reports whether a reset waits for its walk.
func (m *TokenMirror) Resetting() bool { return m.resetting.Load() }

// TokenCopy is the copy a reset's confirm stores as the carry base.
type TokenCopy struct {
	// Cursor is H, the index the ids are current to.
	Cursor   uint64
	TokenIDs []string
	// Generation is the cell generation the walk that made the copy
	// started under.
	Generation string
}

// CellGenerationCopy is the copy a reset's confirm stores as the carry
// base, read under one lock with the generation of the walk that made it.
// ok is false for a mirror that never held a copy.
func (m *TokenMirror) CellGenerationCopy() (TokenCopy, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.everSynced {
		return TokenCopy{}, false
	}
	ids := make([]string, 0, len(m.rows))
	for id := range m.rows {
		ids = append(ids, id)
	}
	return TokenCopy{Cursor: m.copyCursor, TokenIDs: ids, Generation: m.copyGeneration}, true
}

// CarriedLen is the number of carried tokens.
func (m *TokenMirror) CarriedLen() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.carried)
}

// isCarriedLocked reports whether id is carried. The caller holds mu.
func (m *TokenMirror) isCarriedLocked(id string) bool {
	_, ok := m.carried[id]
	return ok
}

// loadCarry reads the carried ids at start. A base left by a reset whose
// walk had not landed (the node restarted in the window) shows as a reset
// in progress until the first walk lands and commits it.
func (m *TokenMirror) loadCarry(ctx context.Context) error {
	if m.cfg.Carry == nil {
		return nil
	}
	ids, err := m.cfg.Carry.Carried(ctx)
	if err != nil {
		return err
	}
	_, pending, err := m.cfg.Carry.CarryBase(ctx, m.cellGeneration())
	if err != nil {
		return err
	}
	m.mu.Lock()
	for _, id := range ids {
		m.carried[id] = struct{}{}
	}
	m.mu.Unlock()
	if pending {
		m.resetting.Store(true)
		m.publishResetting()
	}
	return nil
}

// walkDelay is how long the loop waits before a walk it was asked for: the
// reset's window when a reset asked, the resnapshot spread otherwise.
func (m *TokenMirror) walkDelay() time.Duration {
	if w := m.resetWindow.Swap(-1); w >= 0 {
		return time.Duration(m.cfg.Rand() * float64(w))
	}
	return m.ResnapshotDelay()
}

// cellGeneration is the cell generation id the node confirmed; "" with
// none, or with no cluster client that keeps one.
func (m *TokenMirror) cellGeneration() string {
	if m.cfg.CellGeneration == nil {
		return ""
	}
	return m.cfg.CellGeneration()
}

// carryAfterWalk computes and commits the carry of a pending reset from
// the walk's rows: the base the reset to gen (the walk's generation)
// stored, read now. Nothing to do without a store or a base. An unknown
// cut carries nothing and is counted. The base stays until the walk lands
// (dropCarryBase), so a crash or a refused swap recomputes the same carry.
//
// A walk that a newer reset overtook is dropped: the newer confirm moved
// the base to its own id (no base of gen), or the node's id is no longer
// gen. Either way the walk read a history the cell may no longer have.
func (m *TokenMirror) carryAfterWalk(ctx context.Context, gen string, rows map[string]TokenRecord) ([]string, bool, error) {
	if m.cfg.Carry == nil {
		return nil, false, nil
	}
	base, ok, err := m.cfg.Carry.CarryBase(ctx, gen)
	if err != nil {
		return nil, false, err
	}
	if !ok {
		if m.cellGeneration() != gen {
			return nil, false, errResetDuringWalk
		}
		return nil, false, nil
	}
	var ids []string
	if cut, err := strconv.ParseUint(base.Cut, 10, 64); err != nil {
		carryoverSkipped.Add(1)
		m.logWarn("identity: the restore's cut is unknown; no revoked token is carried over. Re-apply the revokes made after the backup",
			"generation", base.GenerationID)
	} else {
		ids = CarriedTokens(rows, base.TokenIDs, base.Cursor, cut)
	}
	// The commit's base check proves rows are of the base's history, so
	// they can also say which carried ids are gone. Before #2122 those ids
	// left only after the walk landed (pruneCarried), so they still took
	// room under the bound while the new ids went in, and a carry near the
	// bound skipped new ids it had room for.
	held := func(id string) bool {
		_, ok := rows[id]
		return ok
	}
	skipped, err := m.cfg.Carry.CommitCarry(ctx, gen, ids, held)
	if errors.Is(err, ErrCarryBaseGone) {
		return nil, false, errResetDuringWalk
	}
	if err != nil {
		return nil, false, err
	}
	if skipped > 0 {
		carryOverflow.Add(int64(skipped))
		m.logWarn("identity: the token carry is full; some revoked tokens are not carried over. Re-apply the revokes made after the backup",
			"skipped", skipped)
	}
	// The store decides which ids it kept (the bound, ids already
	// carried): read the whole set back rather than guess.
	all, err := m.cfg.Carry.Carried(ctx)
	if err != nil {
		return nil, false, err
	}
	m.logInfo("identity: token carry computed after a restore", "found", len(ids), "carried", len(all), "cut", base.Cut, "cursor", base.Cursor)
	return all, true, nil
}

// dropCarryBase drops the base of gen once its walk landed. It is cleanup
// only. A failure keeps the base: the next start walks and commits the
// same carry again, which changes nothing, and a reset before that gets a
// copy made under gen, so its confirm replaces the base rather than keep
// the older copy (review P2-C on #2117).
func (m *TokenMirror) dropCarryBase(ctx context.Context, gen string) {
	if err := m.cfg.Carry.DropCarryBase(ctx, gen); err != nil {
		m.logWarn("identity: could not drop the token carry base; the next start computes the same carry again", "generation", gen, "err", err)
	}
}

// pruneCarried drops carried ids the new list no longer holds: their
// revoke was applied again, and the list refuses them anyway. Best
// effort: an id left in the store is only refused twice. A reset's walk
// drops them in its commit already (carryAfterWalk); this covers every
// other walk.
func (m *TokenMirror) pruneCarried(ctx context.Context, gone []string) {
	if m.cfg.Carry == nil || len(gone) == 0 {
		return
	}
	if err := m.cfg.Carry.ReleaseCarry(ctx, gone, false); err != nil {
		m.logWarn("identity: could not drop re-revoked tokens from the carry; they stay refused", "err", err)
	}
}

// publishResetting tells the caller's gauge (cluster resetting{key=tokens})
// the current state, read under resettingMu. Every change of resetting is
// followed by a call, so the last call reads the last change: a walk that
// ends one reset as the next begins can never leave the gauge at 0 while
// that reset waits (review P3 on #2117, round 2).
func (m *TokenMirror) publishResetting() {
	if m.cfg.OnResetting == nil {
		return
	}
	m.resettingMu.Lock()
	defer m.resettingMu.Unlock()
	m.cfg.OnResetting(m.resetting.Load())
}
