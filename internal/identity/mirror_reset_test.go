package identity

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// memCarry is the node's database half of the carry (store migration 23):
// one base, the carried set, and the bound.
type memCarry struct {
	mu         sync.Mutex
	base       *CarryBase
	carried    []string
	released   [][]string
	max        int
	baseErr    error
	commitErr  error
	readErr    error
	releaseErr error
	dropErr    error
	commits    int
	// releaseCalls counts ReleaseCarry calls, failed ones too.
	releaseCalls int
	// gen is the node's confirmed cell generation id (the mirror's
	// CellGeneration): confirmBase sets it with the base, as the confirm
	// does.
	gen string
	// onBase runs before each base read, and onCarried before each read of
	// the carried set (the walk reads it back after its commit): pause
	// points in the walk's landing.
	onBase, onCarried func()
}

// generation is the mirror's CellGeneration.
func (c *memCarry) generation() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen
}

func (c *memCarry) CarryBase(_ context.Context, gen string) (CarryBase, bool, error) {
	if c.onBase != nil {
		c.onBase()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.baseErr != nil {
		return CarryBase{}, false, c.baseErr
	}
	if c.base == nil || c.base.GenerationID != gen {
		return CarryBase{}, false, nil
	}
	return *c.base, true, nil
}

func (c *memCarry) CommitCarry(_ context.Context, gen string, ids []string, held func(string) bool) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.commitErr != nil {
		return 0, c.commitErr
	}
	if c.base == nil || c.base.GenerationID != gen {
		return 0, ErrCarryBaseGone
	}
	c.commits++
	if held != nil {
		c.carried = slices.DeleteFunc(c.carried, func(id string) bool { return !held(id) })
	}
	skipped := 0
	for _, id := range ids {
		if slices.Contains(c.carried, id) {
			continue
		}
		if c.max > 0 && len(c.carried) >= c.max {
			skipped++
			continue
		}
		c.carried = append(c.carried, id)
	}
	slices.Sort(c.carried)
	return skipped, nil
}

func (c *memCarry) DropCarryBase(_ context.Context, gen string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dropErr != nil {
		return c.dropErr
	}
	if c.base != nil && c.base.GenerationID == gen {
		c.base = nil
	}
	return nil
}

func (c *memCarry) Carried(context.Context) ([]string, error) {
	if c.onCarried != nil {
		c.onCarried()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.readErr != nil {
		return nil, c.readErr
	}
	return slices.Clone(c.carried), nil
}

func (c *memCarry) ReleaseCarry(_ context.Context, ids []string, all bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.releaseCalls++
	if c.releaseErr != nil {
		return c.releaseErr
	}
	c.released = append(c.released, ids)
	if all {
		c.carried = nil
		return nil
	}
	c.carried = slices.DeleteFunc(c.carried, func(id string) bool { return slices.Contains(ids, id) })
	return nil
}

// confirmBase plays the cluster's confirm of a reset: it stores the
// mirror's copy as the base, with the carry cut, as
// ConfirmCellGenerationWithCarryBase does (keeping an older base's copy
// and the smaller cut, unknown winning, unless the copy was made under the
// stored base's id: that base's walk landed, and it is replaced).
func (c *memCarry) confirmBase(t *testing.T, m *TokenMirror, gen, cut string) {
	t.Helper()
	cp, ok := m.CellGenerationCopy()
	if !ok {
		t.Fatal("the mirror holds no copy to store")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen = gen
	if c.base != nil && (cp.Generation == "" || cp.Generation != c.base.GenerationID) {
		old, errOld := strconv.ParseUint(c.base.Cut, 10, 64)
		next, errNext := strconv.ParseUint(cut, 10, 64)
		switch {
		case errOld != nil || errNext != nil:
			cut = "unknown"
		case old < next:
			cut = c.base.Cut
		}
		c.base.GenerationID, c.base.Cut = gen, cut
		return
	}
	c.base = &CarryBase{GenerationID: gen, Cursor: cp.Cursor, Cut: cut, TokenIDs: cp.TokenIDs}
}

// TestCarriedTokens (plans/cell-generation-id.md, section 2.4, P2-1): a
// token in the new list, absent from the old copy, with Version at or
// below both H and the cut, was revoked after the backup.
func TestCarriedTokens(t *testing.T) {
	rows := map[string]TokenRecord{
		"tok_kept":   {ID: "tok_kept", Version: 10},   // in the old copy
		"tok_revoke": {ID: "tok_revoke", Version: 30}, // gone from the copy at H: revoked after the cut
		"tok_new":    {ID: "tok_new", Version: 60},    // made in the new history (above the cut)
		"tok_late":   {ID: "tok_late", Version: 95},   // above H too
		"tok_b":      {ID: "tok_b", Version: 50},      // at the cut: carried
	}
	got := CarriedTokens(rows, []string{"tok_kept", "tok_gone"}, 90, 50)
	if !slices.Equal(got, []string{"tok_b", "tok_revoke"}) {
		t.Fatalf("carried %v", got)
	}
	// H below the cut bounds it: the copy cannot say what came after H.
	if got := CarriedTokens(rows, nil, 20, 50); !slices.Equal(got, []string{"tok_kept"}) {
		t.Fatalf("H below the cut: %v", got)
	}
	if got := CarriedTokens(nil, []string{"x"}, 90, 50); len(got) != 0 {
		t.Fatalf("no rows: %v", got)
	}
}

// restoreHarness: a cell whose history A ran to index 5, with a backup at
// index 3; tok_rev was made at 3 and revoked at 5, after the backup. The
// restored history B holds the backup and makes tok_new at 4.
type restoreHarness struct {
	a, b                      *fakeFeed
	t1, t2, rev, after, fresh TokenRecord
}

func newRestoreHarness(t *testing.T) *restoreHarness {
	h := &restoreHarness{a: newFakeFeed(), b: newFakeFeed()}
	_, t1 := mint(t, "one", "payments", controlplane.RoleRunner)
	_, t2 := mint(t, "two", "payments", controlplane.RoleRunner)
	_, rev := mint(t, "rev", "payments", controlplane.RoleRunner)
	_, after := mint(t, "after", "payments", controlplane.RoleRunner)
	_, fresh := mint(t, "fresh", "payments", controlplane.RoleRunner)
	h.t1, h.t2, h.rev = h.a.put(t1), h.a.put(t2), h.a.put(rev) // 1, 2, 3: the backup
	h.after = h.a.put(after)                                   // 4
	h.a.del(rev.ID)                                            // 5: revoked after the backup
	h.b.put(t1)
	h.b.put(t2)
	h.b.put(rev)
	h.fresh = h.b.put(fresh) // 4 in the new history
	return h
}

// TestTokenMirrorResetCarriesRevokedTokens (section 2.4): after a reset
// the copy is not fresh until the walk lands; the walk takes the restored
// list but keeps refusing the token revoked after the backup, and takes a
// token made in the new history; the carry is in the store and the base
// gone; the resetting gauge goes 1 then 0; a restarted mirror still
// refuses the carried token.
func TestTokenMirrorResetCarriesRevokedTokens(t *testing.T) {
	h := newRestoreHarness(t)
	carry := &memCarry{}
	var gauge []bool
	m := NewTokenMirror(h.a, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: carry.generation,
		OnResetting: func(on bool) { gauge = append(gauge, on) }})
	mustSync(t, m)
	if found, fresh := lookupState(m, h.rev.ID); found || !fresh {
		t.Fatalf("before the restore: revoked token found %v fresh %v", found, fresh)
	}

	carry.confirmBase(t, m, "gen-b", "3")
	m.feed = h.b
	m.ResetForCellGeneration(time.Minute)
	if found, fresh := lookupState(m, h.t1.ID); !found || fresh {
		t.Fatalf("during the reset: found %v fresh %v, want the old copy not fresh", found, fresh)
	}
	if !m.Resetting() || m.Cursor() != 0 {
		t.Fatalf("resetting %v, cursor %d", m.Resetting(), m.Cursor())
	}
	if cp, ok := m.CellGenerationCopy(); !ok || cp.Cursor != 5 {
		t.Fatalf("the copy for a second reset: cursor %d, %v", cp.Cursor, ok)
	}
	mustSync(t, m)
	for _, tc := range []struct {
		name  string
		id    string
		found bool
	}{
		{"kept", h.t1.ID, true},
		{"revoked after the backup", h.rev.ID, false},
		{"made in the new history", h.fresh.ID, true},
		{"made after the backup, gone with it", h.after.ID, false},
	} {
		if found, fresh := lookupState(m, tc.id); found != tc.found || !fresh {
			t.Errorf("%s: found %v fresh %v, want found %v", tc.name, found, fresh, tc.found)
		}
	}
	if m.Resetting() || !slices.Equal(gauge, []bool{true, false}) || m.CarriedLen() != 1 {
		t.Fatalf("resetting %v, gauge %v, carried %d", m.Resetting(), gauge, m.CarriedLen())
	}
	if carry.base != nil || !slices.Equal(carry.carried, []string{h.rev.ID}) {
		t.Fatalf("store: base %+v, carried %v", carry.base, carry.carried)
	}

	// A restart: the carry loads before the first sync.
	m2 := NewTokenMirror(h.b, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: carry.generation})
	if err := m2.loadCarry(t.Context()); err != nil {
		t.Fatal(err)
	}
	mustSync(t, m2)
	if found, fresh := lookupState(m2, h.rev.ID); found || !fresh {
		t.Fatalf("after a restart: carried token found %v", found)
	}

	// The admin revokes it again: it leaves the list, and the next walk
	// drops it from the carry, where the list refuses it anyway.
	h.b.del(h.rev.ID)
	m.needResync.Store(true)
	mustSync(t, m)
	if m.CarriedLen() != 0 || len(carry.carried) != 0 {
		t.Fatalf("a re-revoked token stayed carried: %d, store %v", m.CarriedLen(), carry.carried)
	}
}

// TestTokenMirrorResetEdges: a reset during a walk drops the walk; a
// mirror that never held a copy walks at once and stores no base; an
// unknown cut carries nothing and is counted; a full carry is counted; the
// walk's wait is the reset's window once, then the resnapshot spread.
func TestTokenMirrorResetEdges(t *testing.T) {
	t.Run("a reset during the walk drops it", func(t *testing.T) {
		h := newRestoreHarness(t)
		carry := &memCarry{}
		m := NewTokenMirror(h.a, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: carry.generation})
		mustSync(t, m)
		carry.confirmBase(t, m, "gen-b", "3")
		h.b.pageLimit = 1
		h.b.beforePage = func(n int) {
			if n == 1 {
				m.ResetForCellGeneration(time.Second)
			}
		}
		m.feed = h.b
		m.ResetForCellGeneration(time.Second)
		if err := m.Sync(t.Context()); !errors.Is(err, errResetDuringWalk) {
			t.Fatalf("walk under a reset = %v", err)
		}
		if found, fresh := lookupState(m, h.fresh.ID); found || fresh {
			t.Fatal("the dropped walk landed")
		}
		// The dropped walk read a history a later reset replaced: it must
		// not commit a carry from it, nor drop the base the next walk needs.
		carry.mu.Lock()
		commits, based := carry.commits, carry.base != nil
		carry.mu.Unlock()
		if commits != 0 || !based {
			t.Fatalf("the dropped walk: %d carry commits, base kept %v", commits, based)
		}
		h.b.beforePage = nil
		mustSync(t, m)
		if found, fresh := lookupState(m, h.fresh.ID); !found || !fresh {
			t.Fatal("the next walk did not land")
		}
		if found, fresh := lookupState(m, h.rev.ID); found || !fresh || carry.commits != 1 {
			t.Fatalf("the next walk: revoked token found %v fresh %v, %d commits", found, fresh, carry.commits)
		}
	})

	t.Run("no copy: walk at once, no base", func(t *testing.T) {
		m, _ := newTestMirror(newFakeFeed())
		if _, ok := m.CellGenerationCopy(); ok {
			t.Fatal("a mirror that never synced has a copy")
		}
		m.ResetForCellGeneration(time.Minute)
		if d := m.walkDelay(); d != 0 {
			t.Fatalf("a new pod waits %v", d)
		}
	})

	t.Run("the window, once", func(t *testing.T) {
		h := newRestoreHarness(t)
		m := NewTokenMirror(h.a, MirrorConfig{Now: func() time.Time { return testNow }, Rand: func() float64 { return 0.5 }})
		mustSync(t, m)
		m.ResetForCellGeneration(10 * time.Second)
		if d := m.walkDelay(); d != 5*time.Second {
			t.Fatalf("first wait %v, want half the window", d)
		}
		if d := m.walkDelay(); d != DefaultResnapshotSpread/2 {
			t.Fatalf("second wait %v, want the resnapshot spread", d)
		}
	})

	t.Run("unknown cut carries nothing", func(t *testing.T) {
		h := newRestoreHarness(t)
		carry := &memCarry{}
		m := NewTokenMirror(h.a, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: carry.generation})
		mustSync(t, m)
		carry.confirmBase(t, m, "gen-b", "unknown")
		skipped := carryoverSkipped.Value()
		m.feed = h.b
		m.ResetForCellGeneration(0)
		mustSync(t, m)
		if carryoverSkipped.Value()-skipped != 1 || carry.base != nil || len(carry.carried) != 0 {
			t.Fatalf("skipped +%d, base %+v, carried %v", carryoverSkipped.Value()-skipped, carry.base, carry.carried)
		}
		if found, _ := lookupState(m, h.rev.ID); !found {
			t.Fatal("an unknown cut refused a token")
		}
	})

	t.Run("a reset at the landing drops the walk, and keeps the carry", func(t *testing.T) {
		h := newRestoreHarness(t)
		carry := &memCarry{}
		m := NewTokenMirror(h.a, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: carry.generation})
		mustSync(t, m)
		carry.confirmBase(t, m, "gen-b", "3")
		m.feed = h.b
		m.ResetForCellGeneration(0)
		carry.onBase = func() { m.ResetForCellGeneration(0) }
		if err := m.Sync(t.Context()); !errors.Is(err, errResetDuringWalk) {
			t.Fatalf("walk reset at its landing = %v", err)
		}
		if _, fresh := lookupState(m, h.t1.ID); fresh || m.CarriedLen() != 1 {
			t.Fatalf("the walk landed (fresh %v) or the committed carry was not held (%d)", fresh, m.CarriedLen())
		}
	})

	t.Run("a failed prune keeps the id refused", func(t *testing.T) {
		h := newRestoreHarness(t)
		carry := &memCarry{carried: []string{"tok_gone"}, releaseErr: errors.New("disk")}
		m := NewTokenMirror(h.b, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: carry.generation})
		if err := m.loadCarry(t.Context()); err != nil {
			t.Fatal(err)
		}
		mustSync(t, m)
		if m.CarriedLen() != 0 || !slices.Equal(carry.carried, []string{"tok_gone"}) {
			t.Fatalf("memory %d, store %v", m.CarriedLen(), carry.carried)
		}
	})

	t.Run("the carried gauge", func(t *testing.T) {
		gauge := expvar.Get("aerolvm_cluster_generation_carried_tokens").(expvar.Func)
		prev := activeMirror.Swap(nil)
		t.Cleanup(func() { activeMirror.Store(prev) })
		if v := gauge(); v != 0 {
			t.Fatalf("no mirror: %v", v)
		}
		m, _ := newTestMirror(newFakeFeed())
		m.carried["tok_a"] = struct{}{}
		activeMirror.Store(m)
		if v := gauge(); v != 1 {
			t.Fatalf("one carried: %v", v)
		}
	})

	t.Run("a full carry is counted", func(t *testing.T) {
		h := newRestoreHarness(t)
		// A carried id the restored list still holds keeps its room.
		carry := &memCarry{max: 1, carried: []string{h.t1.ID}}
		m := NewTokenMirror(h.a, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: carry.generation})
		mustSync(t, m)
		carry.confirmBase(t, m, "gen-b", "3")
		over := carryOverflow.Value()
		m.feed = h.b
		m.ResetForCellGeneration(0)
		mustSync(t, m)
		if carryOverflow.Value()-over != 1 {
			t.Fatalf("overflow +%d", carryOverflow.Value()-over)
		}
	})

	// #2122: carried ids the restored list no longer holds leave in the
	// walk's commit, before its ids go in, so a carry at its bound has
	// room for the token revoked after the backup. Before, they left only
	// once the walk landed, and the new id was skipped and counted.
	t.Run("ids the list dropped free their room in the commit", func(t *testing.T) {
		h := newRestoreHarness(t)
		carry := &memCarry{max: 1, carried: []string{"tok_old"}}
		m := NewTokenMirror(h.a, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: carry.generation})
		mustSync(t, m)
		carry.confirmBase(t, m, "gen-b", "3")
		over := carryOverflow.Value()
		m.feed = h.b
		m.ResetForCellGeneration(0)
		mustSync(t, m)
		if carryOverflow.Value() != over || !slices.Equal(carry.carried, []string{h.rev.ID}) || m.CarriedLen() != 1 {
			t.Fatalf("overflow +%d, store %v, carried %d; want the revoked token carried", carryOverflow.Value()-over, carry.carried, m.CarriedLen())
		}
		if found, fresh := lookupState(m, h.rev.ID); found || !fresh {
			t.Fatalf("the revoked token: found %v fresh %v", found, fresh)
		}
	})
}

// TestTokenMirrorCarryStoreErrors: a store that cannot read or commit the
// carry fails the walk, and the copy stays not fresh: nothing is taken
// because the carry could not be checked. A restart with a base pending
// shows the reset, and Run waits for the carry to load.
func TestTokenMirrorCarryStoreErrors(t *testing.T) {
	h := newRestoreHarness(t)
	carry := &memCarry{}
	m := NewTokenMirror(h.a, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: carry.generation})
	mustSync(t, m)
	carry.confirmBase(t, m, "gen-b", "3")
	m.feed = h.b
	m.ResetForCellGeneration(0)
	carry.baseErr = errors.New("disk")
	if err := m.Sync(t.Context()); err == nil {
		t.Fatal("a base read failure landed the walk")
	}
	carry.baseErr, carry.commitErr = nil, errors.New("disk")
	if err := m.Sync(t.Context()); err == nil {
		t.Fatal("a commit failure landed the walk")
	}
	carry.commitErr, carry.readErr = nil, errors.New("disk")
	if err := m.Sync(t.Context()); err == nil {
		t.Fatal("a carry read failure landed the walk")
	}
	if _, fresh := lookupState(m, h.t1.ID); fresh {
		t.Fatal("the copy is fresh after failed walks")
	}

	// A restart with the base pending: resetting until the walk lands.
	carry.readErr = nil
	carry.base = &CarryBase{GenerationID: "gen-c", Cursor: 5, Cut: "3"}
	carry.gen = "gen-c"
	var gauge []bool
	m2 := NewTokenMirror(h.b, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: carry.generation, OnResetting: func(on bool) { gauge = append(gauge, on) }})
	if err := m2.loadCarry(t.Context()); err != nil || !m2.Resetting() || !slices.Equal(gauge, []bool{true}) {
		t.Fatalf("load: %v, resetting %v, gauge %v", err, m2.Resetting(), gauge)
	}
	carry.baseErr = errors.New("disk")
	if err := m2.loadCarry(t.Context()); err == nil {
		t.Fatal("a base read failure at start was ignored")
	}

	// Run keeps the copy not fresh and retries while the carry cannot load.
	carry.baseErr, carry.readErr = nil, errors.New("disk")
	var waits []time.Duration
	m3 := NewTokenMirror(h.b, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: carry.generation,
		Sleep: func(_ context.Context, d time.Duration) bool { waits = append(waits, d); return len(waits) < 3 }})
	m3.Run(t.Context())
	if len(waits) != 3 || waits[1] != 2*waits[0] {
		t.Fatalf("waits %v, want a doubling backoff", waits)
	}
	if _, fresh := lookupState(m3, h.t1.ID); fresh {
		t.Fatal("a mirror whose carry never loaded answered fresh")
	}
}

// TestNewerUncarry: a walk or a poll that sees more than one record keeps
// the one with the higher index, whichever came first.
func TestNewerUncarry(t *testing.T) {
	older := &TokenUncarry{GenerationID: "gen-b", IDs: []string{"tok_aaaaaaaaaaaa"}, Index: 5}
	newer := &TokenUncarry{GenerationID: "gen-b", All: true, Index: 7}
	for _, tc := range []struct {
		name      string
		cur, next *TokenUncarry
		want      *TokenUncarry
	}{
		{"none yet", nil, older, older},
		{"none on this answer", older, nil, older},
		{"a later one", older, newer, newer},
		{"an earlier one", newer, older, newer},
		{"the same one again", older, older, older},
	} {
		if got := newerUncarry(tc.cur, tc.next); got != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// TestTokenUncarryValidate: the ids are trimmed, sorted and kept once; a
// record with no generation, no ids and not all, or past the bound is
// refused.
func TestTokenUncarryValidate(t *testing.T) {
	u := &TokenUncarry{GenerationID: "gen-b", IDs: []string{" tok_b", "tok_a", "tok_b", ""}}
	if err := u.Validate(); err != nil || !slices.Equal(u.IDs, []string{"tok_a", "tok_b"}) {
		t.Fatalf("ids %v, %v", u.IDs, err)
	}
	if err := (&TokenUncarry{GenerationID: "gen-b", All: true}).Validate(); err != nil {
		t.Fatalf("all: %v", err)
	}
	many := make([]string, MaxTokenUncarryIDs+1)
	for i := range many {
		many[i] = fmt.Sprintf("tok_%05d", i)
	}
	for name, bad := range map[string]*TokenUncarry{
		"no generation":  {All: true},
		"nothing named":  {GenerationID: "gen-b", IDs: []string{" "}},
		"past the bound": {GenerationID: "gen-b", IDs: many},
	} {
		if err := bad.Validate(); !errors.Is(err, ErrTokenUncarryInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if (*TokenUncarry)(nil).Clone() != nil {
		t.Fatal("a nil record cloned to one")
	}
}

// TestTokenMirrorAppliesUncarry (section 2.4): an uncarry of this node's
// generation lifts the carried ids, in the store first; one of another
// generation is not this node's carry; each index is applied once; all
// lifts every id; a store that cannot release keeps the ids refused and
// walks again; a walk's first page carries the record, applied after the
// walk's own carry.
func TestTokenMirrorAppliesUncarry(t *testing.T) {
	gen := "gen-b"
	newCarried := func(t *testing.T) (*restoreHarness, *memCarry, *TokenMirror) {
		h := newRestoreHarness(t)
		carry := &memCarry{}
		m := NewTokenMirror(h.a, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry,
			CellGeneration: func() string { return gen }})
		mustSync(t, m)
		carry.confirmBase(t, m, gen, "3")
		m.feed = h.b
		m.ResetForCellGeneration(0)
		mustSync(t, m)
		if m.CarriedLen() != 1 {
			t.Fatalf("carried %d", m.CarriedLen())
		}
		return h, carry, m
	}

	t.Run("on a poll", func(t *testing.T) {
		h, carry, m := newCarried(t)
		released := tokensUncarried.Value()
		h.b.uncarry = &TokenUncarry{GenerationID: "gen-a", IDs: []string{h.rev.ID}, Index: 50}
		h.b.put(h.after) // a change, so the poll is answered
		mustSync(t, m)
		if m.CarriedLen() != 1 {
			t.Fatal("an uncarry of another generation lifted the carry")
		}
		h.b.uncarry = &TokenUncarry{GenerationID: gen, IDs: []string{h.rev.ID}, Index: 60}
		h.b.del(h.after.ID)
		mustSync(t, m)
		if found, fresh := lookupState(m, h.rev.ID); !found || !fresh || m.CarriedLen() != 0 || len(carry.carried) != 0 {
			t.Fatalf("after the uncarry: found %v, carried %d, store %v", found, m.CarriedLen(), carry.carried)
		}
		if tokensUncarried.Value()-released != 1 {
			t.Fatalf("uncarried +%d", tokensUncarried.Value()-released)
		}
		// The same index again (a restart, a walk) changes nothing.
		calls := len(carry.released)
		if err := m.applyUncarry(t.Context(), h.b.uncarry); err != nil || len(carry.released) != calls {
			t.Fatalf("index applied twice: %v, releases %d", err, len(carry.released)-calls)
		}
	})

	t.Run("all, from the walk", func(t *testing.T) {
		h, carry, m := newCarried(t)
		h.b.uncarry = &TokenUncarry{GenerationID: gen, All: true, Index: 70}
		m.needResync.Store(true)
		mustSync(t, m)
		if m.CarriedLen() != 0 || len(carry.carried) != 0 {
			t.Fatalf("all: carried %d, store %v", m.CarriedLen(), carry.carried)
		}
	})

	// #2122: a release the store refuses is kept and tried again alone,
	// on the sync backoff. The copy is good, so no sync walks the list:
	// before, each failure forced a page walk every sync interval for as
	// long as the store failed. The ids stay refused until it lands.
	t.Run("a store that cannot release", func(t *testing.T) {
		h, carry, m := newCarried(t)
		now := testNow
		m.cfg.Now = func() time.Time { return now }
		step := m.cfg.SyncInterval
		pages := func() int {
			h.b.mu.Lock()
			defer h.b.mu.Unlock()
			return h.b.pagesServed
		}
		walked := pages()
		carry.releaseErr = errors.New("disk")
		h.b.uncarry = &TokenUncarry{GenerationID: gen, IDs: []string{h.rev.ID}, Index: 80}
		h.b.put(h.after)
		t0 := now
		for _, tc := range []struct {
			name     string
			advance  time.Duration
			heal     bool
			tries    int           // release calls so far
			released bool          // the carry is lifted
			retryAt  time.Duration // the kept record's next try, after t0; 0 when none is kept
		}{
			{name: "the poll's release fails", tries: 1, retryAt: step},
			{name: "not due: no try", advance: step / 2, tries: 1, retryAt: step},
			{name: "due: tried, fails, the wait doubles", advance: step / 2, tries: 2, retryAt: 3 * step},
			{name: "not due after the double", advance: step, tries: 2, retryAt: 3 * step},
			{name: "due, the store works: released", advance: step, heal: true, tries: 3, released: true},
			{name: "nothing kept: no more tries", advance: time.Hour, tries: 3, released: true},
		} {
			now = now.Add(tc.advance)
			if tc.heal {
				carry.releaseErr = nil
			}
			if err := m.Sync(t.Context()); err != nil {
				t.Fatalf("%s: sync = %v", tc.name, err)
			}
			found, fresh := lookupState(m, h.rev.ID)
			if found != tc.released || !fresh || carry.releaseCalls != tc.tries || m.needResync.Load() || pages() != walked {
				t.Fatalf("%s: found %v fresh %v, release calls %d (want %d), resync %v, pages walked %d",
					tc.name, found, fresh, carry.releaseCalls, tc.tries, m.needResync.Load(), pages()-walked)
			}
			kept := m.uncarryRetry != nil
			if kept != (tc.retryAt != 0) || kept && !m.uncarryRetryAt.Equal(t0.Add(tc.retryAt)) {
				t.Fatalf("%s: kept %v, next try at t0+%v; want t0+%v", tc.name, kept, m.uncarryRetryAt.Sub(t0), tc.retryAt)
			}
		}
		if len(carry.carried) != 0 {
			t.Fatalf("store still carries %v", carry.carried)
		}
	})

	t.Run("a walk's failed release is kept too", func(t *testing.T) {
		h, carry, m := newCarried(t)
		carry.releaseErr = errors.New("disk")
		h.b.uncarry = &TokenUncarry{GenerationID: gen, All: true, Index: 90}
		m.needResync.Store(true)
		mustSync(t, m)
		if found, fresh := lookupState(m, h.rev.ID); found || !fresh || m.needResync.Load() || m.uncarryRetry == nil {
			t.Fatalf("found %v fresh %v, resync %v, kept %v", found, fresh, m.needResync.Load(), m.uncarryRetry != nil)
		}
	})

	t.Run("a newer record is tried at once", func(t *testing.T) {
		h, carry, m := newCarried(t)
		carry.releaseErr = errors.New("disk")
		h.b.uncarry = &TokenUncarry{GenerationID: gen, IDs: []string{"tok_other"}, Index: 100}
		h.b.put(h.after)
		mustSync(t, m)
		carry.releaseErr = nil
		// The admin lifts the revoked token too: the newer record holds
		// both ids, and it goes in before the kept one is due.
		h.b.uncarry = &TokenUncarry{GenerationID: gen, IDs: []string{"tok_other", h.rev.ID}, Index: 110}
		h.b.del(h.after.ID)
		mustSync(t, m)
		if found, _ := lookupState(m, h.rev.ID); !found || m.uncarryRetry != nil {
			t.Fatalf("found %v, kept %v", found, m.uncarryRetry != nil)
		}
	})

	t.Run("no generation hook", func(t *testing.T) {
		m, _ := newTestMirror(newFakeFeed())
		m.carried["tok_a"] = struct{}{}
		if err := m.applyUncarry(t.Context(), &TokenUncarry{GenerationID: gen, All: true, Index: 1}); err != nil || m.CarriedLen() != 1 {
			t.Fatalf("a mirror with no generation applied an uncarry: %v", err)
		}
	})
}

// TestTokenMirrorWalkOvertakenByASecondReset (review P2-A on #2117): a
// second reset is confirmed while the first reset's walk lands. The
// confirm moves the stored base to its own id before its event moves the
// epoch, so the epoch alone does not stop the older walk. The base is
// keyed by generation: the older walk never reads, commits under or drops
// the newer base, and the newer walk computes its carry from it.
func TestTokenMirrorWalkOvertakenByASecondReset(t *testing.T) {
	t.Run("confirmed before the base read", func(t *testing.T) {
		h := newRestoreHarness(t)
		carry := &memCarry{}
		gen := "gen-b"
		m := NewTokenMirror(h.a, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry,
			CellGeneration: func() string { return gen }})
		mustSync(t, m)
		carry.confirmBase(t, m, "gen-b", "3")
		m.feed = h.b
		m.ResetForCellGeneration(0)
		fired := false
		carry.onBase = func() {
			if fired {
				return
			}
			fired = true
			// The confirm of gen-c: keeps the older copy, takes the smaller cut.
			carry.mu.Lock()
			carry.base.GenerationID, carry.base.Cut = "gen-c", "2"
			carry.mu.Unlock()
			gen = "gen-c"
		}
		if err := m.Sync(t.Context()); !errors.Is(err, errResetDuringWalk) {
			t.Fatalf("the overtaken walk = %v, want it dropped", err)
		}
		carry.onBase = nil
		// The event for gen-c arrives now.
		m.ResetForCellGeneration(0)
		carry.mu.Lock()
		base, commits := carry.base, carry.commits
		carry.mu.Unlock()
		if base == nil || base.GenerationID != "gen-c" || commits != 0 {
			t.Fatalf("the walk of gen-b used gen-c's base: base %+v, commits %d", base, commits)
		}
		if _, fresh := lookupState(m, h.t1.ID); fresh {
			t.Fatal("the overtaken walk landed")
		}
		// gen-c's own walk computes its carry (cut 2: tok_rev, made at 3, is
		// after it) and drops its base.
		mustSync(t, m)
		if _, fresh := lookupState(m, h.t1.ID); !fresh || carry.base != nil || carry.commits != 1 {
			t.Fatalf("gen-c's walk: fresh %v, base %+v, commits %d", fresh, carry.base, carry.commits)
		}
	})

	t.Run("confirmed after the commit", func(t *testing.T) {
		h := newRestoreHarness(t)
		carry := &memCarry{}
		m := NewTokenMirror(h.a, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: carry.generation})
		mustSync(t, m)
		carry.confirmBase(t, m, "gen-b", "3")
		m.feed = h.b
		m.ResetForCellGeneration(0)
		carry.onCarried = func() {
			carry.onCarried = nil
			// gen-c's confirm finds gen-b's base still stored (it goes only
			// once a walk lands), so it keeps the older copy, and the
			// smaller cut covers both resets; then its event moves the
			// epoch. Had gen-b's commit dropped its base, gen-c's base
			// would take cut 4 alone, and its walk would carry tok_fresh
			// (made at 4 after gen-b's cut): a valid token refused.
			carry.confirmBase(t, m, "gen-c", "4")
			m.ResetForCellGeneration(0)
		}
		if err := m.Sync(t.Context()); !errors.Is(err, errResetDuringWalk) {
			t.Fatalf("the overtaken walk = %v, want it dropped", err)
		}
		carry.mu.Lock()
		base := carry.base
		carry.mu.Unlock()
		if base == nil || base.GenerationID != "gen-c" || base.Cut != "3" {
			t.Fatalf("gen-b's walk dropped gen-c's base, or its cut: %+v", base)
		}
		mustSync(t, m)
		if found, fresh := lookupState(m, h.rev.ID); found || !fresh || carry.base != nil || carry.commits != 2 {
			t.Fatalf("gen-c's walk: revoked token found %v fresh %v, base %+v, commits %d", found, fresh, carry.base, carry.commits)
		}
		if found, _ := lookupState(m, h.fresh.ID); !found {
			t.Fatal("gen-c's walk carried a token made after gen-b's cut")
		}
	})

	t.Run("a base the walk cannot drop stays for the next start", func(t *testing.T) {
		h := newRestoreHarness(t)
		carry := &memCarry{dropErr: errors.New("disk")}
		m := NewTokenMirror(h.a, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: carry.generation})
		mustSync(t, m)
		carry.confirmBase(t, m, "gen-b", "3")
		m.feed = h.b
		m.ResetForCellGeneration(0)
		mustSync(t, m)
		if found, fresh := lookupState(m, h.rev.ID); found || !fresh || carry.base == nil || m.Resetting() {
			t.Fatalf("revoked token found %v fresh %v, base %+v, resetting %v", found, fresh, carry.base, m.Resetting())
		}
		m2 := NewTokenMirror(h.b, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: carry.generation})
		if err := m2.loadCarry(t.Context()); err != nil || !m2.Resetting() || m2.CarriedLen() != 1 {
			t.Fatalf("restart: %v, resetting %v, carried %d", err, m2.Resetting(), m2.CarriedLen())
		}
	})
}

// TestTokenMirrorUncarryIndexPerGeneration (review P2-B on #2117): the
// uncarry index is per generation. After a second restore the new
// history's Raft indexes can be below the index of an uncarry the node
// applied for the generation before.
func TestTokenMirrorUncarryIndexPerGeneration(t *testing.T) {
	gen := "gen-b"
	carry := &memCarry{carried: []string{"tok_aaaaaaaaaaaa", "tok_bbbbbbbbbbbb", "tok_cccccccccccc"}}
	m := NewTokenMirror(newFakeFeed(), MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry,
		CellGeneration: func() string { return gen }})
	if err := m.loadCarry(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := m.applyUncarry(t.Context(), &TokenUncarry{GenerationID: "gen-b", IDs: []string{"tok_aaaaaaaaaaaa"}, Index: 5000}); err != nil {
		t.Fatal(err)
	}
	// A second restore, to an older backup: gen-c's history is at ~900.
	gen = "gen-c"
	if err := m.applyUncarry(t.Context(), &TokenUncarry{GenerationID: "gen-c", IDs: []string{"tok_bbbbbbbbbbbb"}, Index: 1200}); err != nil {
		t.Fatal(err)
	}
	if m.CarriedLen() != 1 || slices.Contains(carry.carried, "tok_bbbbbbbbbbbb") {
		t.Fatalf("gen-c's uncarry at index 1200 was skipped after gen-b's at 5000: carried %d, store %v", m.CarriedLen(), carry.carried)
	}
	// Within gen-c the index applies each record once, counted from
	// gen-c's own records: an older one is skipped, a newer one applied.
	calls := len(carry.released)
	if err := m.applyUncarry(t.Context(), &TokenUncarry{GenerationID: "gen-c", All: true, Index: 1100}); err != nil || len(carry.released) != calls {
		t.Fatalf("an older gen-c record was applied: %v, releases %d", err, len(carry.released)-calls)
	}
	if err := m.applyUncarry(t.Context(), &TokenUncarry{GenerationID: "gen-c", IDs: []string{"tok_cccccccccccc"}, Index: 1300}); err != nil || m.CarriedLen() != 0 {
		t.Fatalf("a newer gen-c record was skipped: %v, carried %d", err, m.CarriedLen())
	}
}

// TestTokenMirrorLandedBaseIsReplacedAfterAFailedDrop (review P2-C on
// #2117, round 2): the walk of gen-b lands but cannot drop its base. The
// node runs on, t2 is revoked in gen-b's life, and the cell is restored
// again (gen-c) to a backup from before that revoke. The copy gen-c's
// confirm gets was made under gen-b, so the store replaces gen-b's base
// with it: t2 is carried. Keeping the stored base would carry from the
// copy from before gen-b, where t2 still lives, and t2 would work again.
func TestTokenMirrorLandedBaseIsReplacedAfterAFailedDrop(t *testing.T) {
	h := newRestoreHarness(t)
	carry := &memCarry{}
	m := NewTokenMirror(h.a, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: carry.generation})
	mustSync(t, m)
	carry.confirmBase(t, m, "gen-b", "3")
	m.feed = h.b
	m.ResetForCellGeneration(0)
	carry.dropErr = errors.New("disk")
	mustSync(t, m)
	if carry.base == nil {
		t.Fatal("setup: the failed drop should leave gen-b's base")
	}
	carry.dropErr = nil
	if cp, _ := m.CellGenerationCopy(); cp.Generation != "gen-b" {
		t.Fatalf("the landed walk's copy names %q, want gen-b", cp.Generation)
	}

	// gen-b's life: t2 is revoked, and the mirror's poll applies it.
	h.b.del(h.t2.ID)
	mustSync(t, m)
	if found, fresh := lookupState(m, h.t2.ID); found || !fresh {
		t.Fatalf("setup: t2 after its revoke: found %v fresh %v", found, fresh)
	}

	// gen-c: restored to a backup of gen-b's history from before t2's
	// revoke (cut 4), so t2 is in the restored list again.
	c := newFakeFeed()
	c.put(h.t1)
	c.put(h.t2)
	c.put(h.rev)
	c.put(h.fresh)
	carry.confirmBase(t, m, "gen-c", "4")
	if carry.base.Cut != "4" {
		t.Fatalf("the landed base's smaller cut was kept: %+v", carry.base)
	}
	m.feed = c
	m.ResetForCellGeneration(0)
	mustSync(t, m)
	if found, _ := lookupState(m, h.t2.ID); found {
		t.Fatalf("t2, revoked in gen-b's life, works again after gen-c (base %+v)", carry.base)
	}
	if found, _ := lookupState(m, h.t1.ID); !found {
		t.Fatal("t1, never revoked, is refused after gen-c")
	}
}

// commitHookCarry is memCarry with a pause point right before the commit.
type commitHookCarry struct {
	*memCarry
	before func()
}

func (c commitHookCarry) CommitCarry(ctx context.Context, gen string, ids []string, held func(string) bool) (int, error) {
	if c.before != nil {
		c.before()
	}
	return c.memCarry.CommitCarry(ctx, gen, ids, held)
}

// TestTokenMirrorConfirmBetweenBaseReadAndCommit (review P2-D on #2117,
// round 2, by the reviewer): gen-c is confirmed after the walk of gen-b
// read its base and before the commit. The commit refuses (the base
// moved), and the walk does not land.
func TestTokenMirrorConfirmBetweenBaseReadAndCommit(t *testing.T) {
	h := newRestoreHarness(t)
	mc := &memCarry{}
	fired := false
	var m *TokenMirror
	carry := commitHookCarry{memCarry: mc, before: func() {
		if fired {
			return
		}
		fired = true
		mc.confirmBase(t, m, "gen-c", "2")
	}}
	m = NewTokenMirror(h.a, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: mc.generation})
	mustSync(t, m)
	fired = true // the first sync has no base, so no commit; arm it now
	mc.confirmBase(t, m, "gen-b", "3")
	m.feed = h.b
	m.ResetForCellGeneration(0)
	fired = false
	if err := m.Sync(t.Context()); !errors.Is(err, errResetDuringWalk) {
		t.Fatalf("the walk whose base moved before its commit = %v, want it dropped", err)
	}
	if _, fresh := lookupState(m, h.t1.ID); fresh {
		t.Fatal("the walk whose base moved before its commit landed")
	}
	mc.mu.Lock()
	base, commits := mc.base, mc.commits
	mc.mu.Unlock()
	if base == nil || base.GenerationID != "gen-c" || commits != 0 {
		t.Fatalf("base %+v, commits %d", base, commits)
	}
}

// TestTokenMirrorConfirmDuringThePageWalk (review P2-D on #2117, round 2,
// by the reviewer): gen-c is confirmed while the walk of gen-b reads its
// pages, and its event has not moved the epoch when the walk lands. The
// walk stops on its own generation id (taken at its start), and leaves
// gen-c's base for gen-c's walk.
func TestTokenMirrorConfirmDuringThePageWalk(t *testing.T) {
	h := newRestoreHarness(t)
	carry := &memCarry{}
	m := NewTokenMirror(h.a, MirrorConfig{Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: carry.generation})
	mustSync(t, m)
	carry.confirmBase(t, m, "gen-b", "3")
	m.feed = h.b
	m.ResetForCellGeneration(0)
	h.b.beforePage = func(n int) {
		if n == 0 {
			carry.confirmBase(t, m, "gen-c", "2")
		}
	}
	err := m.Sync(t.Context())
	h.b.beforePage = nil
	if !errors.Is(err, errResetDuringWalk) {
		t.Fatalf("the walk of gen-b after gen-c's confirm = %v, want it dropped", err)
	}
	carry.mu.Lock()
	base, commits := carry.base, carry.commits
	carry.mu.Unlock()
	if base == nil || base.GenerationID != "gen-c" || commits != 0 {
		t.Fatalf("the walk of gen-b used or dropped gen-c's base: base %+v, commits %d", base, commits)
	}
}

// dropHookCarry is memCarry with a pause point at the walk's drop: after
// the walk swapped its copy in, before it tells the gauge its reset ended.
type dropHookCarry struct {
	*memCarry
	before func()
}

func (c dropHookCarry) DropCarryBase(ctx context.Context, gen string) error {
	if c.before != nil {
		c.before()
	}
	return c.memCarry.DropCarryBase(ctx, gen)
}

// TestTokenMirrorResettingGaugeStaysOnWhileAResetWaits (review P3 on
// #2117, round 2): a reset that begins as a walk ends the one before it
// keeps the gauge at 1, so SandboxdCellGenerationResetStuck can still fire
// for it; the walk that ends it brings the gauge to 0.
func TestTokenMirrorResettingGaugeStaysOnWhileAResetWaits(t *testing.T) {
	h := newRestoreHarness(t)
	mc := &memCarry{}
	var mu sync.Mutex
	var gauge []bool
	last := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(gauge) > 0 && gauge[len(gauge)-1]
	}
	var m *TokenMirror
	fire := false
	carry := dropHookCarry{memCarry: mc, before: func() {
		if fire {
			fire = false
			m.ResetForCellGeneration(time.Hour)
		}
	}}
	m = NewTokenMirror(h.a, MirrorConfig{
		Now: func() time.Time { return testNow }, Carry: carry, CellGeneration: mc.generation,
		OnResetting: func(on bool) {
			mu.Lock()
			defer mu.Unlock()
			gauge = append(gauge, on)
		},
	})
	mustSync(t, m)
	mc.confirmBase(t, m, "gen-b", "3")
	m.feed = h.b
	m.ResetForCellGeneration(0)
	if !last() {
		t.Fatal("the gauge is 0 after a reset")
	}
	fire = true
	mustSync(t, m)
	if fire {
		t.Fatal("setup: the walk did not reach its drop")
	}
	if !m.Resetting() || !last() {
		t.Fatalf("a reset waits (%v) but the gauge ends at %v: %v", m.Resetting(), last(), gauge)
	}
	mustSync(t, m)
	if m.Resetting() || last() {
		t.Fatalf("the walk that ends the reset left the gauge at %v: %v", last(), gauge)
	}
}
