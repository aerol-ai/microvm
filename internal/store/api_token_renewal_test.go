package store

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// storeSuccessor is old's successor with a fresh secret hash and time.
func storeSuccessor(t *testing.T, old identity.TokenRecord, created time.Time) identity.TokenRecord {
	t.Helper()
	next := storeTokenRecord(t, "x", controlplane.FleetTeam, old.Role, created.Add(24*time.Hour))
	id, _ := identitywire.RenewalTokenID(old.ID)
	next.ID, next.Name, next.OwnerRef, next.CreatedBy, next.RenewedFrom = id, identitywire.RenewalTokenName(old.Name, id), old.OwnerRef, old.ID, old.ID
	next.CreatedAt = created
	return next
}

// TestAPITokenFirstUseStore (#2309): the first mark writes the time, a
// later mark keeps it, the list reads it back, and a mark of no token
// writes nothing. A new token never arrives used or renewing.
func TestAPITokenFirstUseStore(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	soon := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	rec := storeTokenRecord(t, "ci", "payments", controlplane.RoleRunner, soon)
	if err := st.InsertAPIToken(ctx, rec); err != nil {
		t.Fatal(err)
	}
	first := time.Date(2026, 10, 20, 1, 2, 3, 4, time.UTC)
	// A call that presented another secret (one a replace took away) is
	// not this token's first use.
	if _, _, changed, err := st.MarkAPITokenFirstUse(ctx, rec.ID, bytes.Repeat([]byte{7}, 32), first); err != nil || changed {
		t.Fatalf("a mark from another secret: %v %v", changed, err)
	}
	got, revoked, changed, err := st.MarkAPITokenFirstUse(ctx, rec.ID, rec.SecretHash, first)
	if err != nil || !changed || revoked != "" || !got.FirstUsedAt.Equal(first) || got.ID != rec.ID {
		t.Fatalf("first mark = %+v %q %v %v", got, revoked, changed, err)
	}
	if _, _, changed, err := st.MarkAPITokenFirstUse(ctx, rec.ID, rec.SecretHash, first.Add(time.Hour)); err != nil || changed {
		t.Fatalf("a second mark must change nothing: %v %v", changed, err)
	}
	if _, _, changed, err := st.MarkAPITokenFirstUse(ctx, "tok_abcdefghijkl", rec.SecretHash, first); err != nil || changed {
		t.Fatalf("a mark of no token: %v %v", changed, err)
	}
	if _, _, _, err := st.MarkAPITokenFirstUse(ctx, rec.ID, rec.SecretHash, time.Time{}); err == nil {
		t.Fatal("a mark with no time must fail")
	}
	if _, _, _, err := st.MarkAPITokenFirstUse(ctx, rec.ID, nil, first); err == nil {
		t.Fatal("a mark with no secret hash must fail")
	}
	list, err := st.ListAPITokens(ctx)
	if err != nil || len(list) != 1 || !list[0].FirstUsedAt.Equal(first) || list[0].RenewedFrom != "" {
		t.Fatalf("list = %+v %v", list, err)
	}
	for name, mutate := range map[string]func(*identity.TokenRecord){
		"used":     func(r *identity.TokenRecord) { r.FirstUsedAt = first },
		"renewing": func(r *identity.TokenRecord) { r.RenewedFrom = rec.ID },
	} {
		next := storeTokenRecord(t, "n-"+name, "payments", controlplane.RoleRunner, soon)
		mutate(&next)
		if err := st.InsertAPIToken(ctx, next); !errors.Is(err, identity.ErrInvalidTokenRecord) {
			t.Errorf("insert of a %s token: %v", name, err)
		}
	}
}

// TestPutRenewedAPIToken (#2300): one successor per token. A retry or a
// renewal at the same time gets the stored one; a replace takes only an
// unused one whose hash the caller names; the successor's first use
// revokes the old token in the same transaction, and after that the old
// token renews nothing.
func TestPutRenewedAPIToken(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 10, 17, 9, 0, 0, 0, time.UTC)
	old := storeTokenRecord(t, "cell-a-enrollment", controlplane.FleetTeam, controlplane.RoleEnrollment, now.Add(90*24*time.Hour))
	if err := st.InsertAPIToken(ctx, old); err != nil {
		t.Fatal(err)
	}
	next := storeSuccessor(t, old, now)
	stored, err := st.PutRenewedAPIToken(ctx, next, nil)
	if err != nil || !bytes.Equal(stored.SecretHash, next.SecretHash) {
		t.Fatalf("first put = %+v %v", stored, err)
	}
	// A retry with another hash and time: the stored one comes back.
	retry := storeSuccessor(t, old, now.Add(time.Minute))
	if got, err := st.PutRenewedAPIToken(ctx, retry, nil); err != nil || !bytes.Equal(got.SecretHash, next.SecretHash) || !got.CreatedAt.Equal(next.CreatedAt) {
		t.Fatalf("retry = %+v %v; want the stored successor", got, err)
	}
	// A replace naming another hash takes nothing.
	if got, err := st.PutRenewedAPIToken(ctx, retry, []byte("not the hash")); err != nil || !bytes.Equal(got.SecretHash, next.SecretHash) {
		t.Fatalf("replace with the wrong hash = %+v %v", got, err)
	}
	// The key-ring gap: the caller names the stored hash, and the unused
	// successor is replaced under the same id.
	got, err := st.PutRenewedAPIToken(ctx, retry, next.SecretHash)
	if err != nil || !bytes.Equal(got.SecretHash, retry.SecretHash) || got.ID != next.ID {
		t.Fatalf("replace = %+v %v", got, err)
	}
	if list, _ := st.ListAPITokens(ctx); len(list) != 2 {
		t.Fatalf("after the replace: %d tokens, want the old one and one successor", len(list))
	}
	// A call made with the replaced secret is not the replacement's first
	// use: nothing is marked, and the old token stays.
	if _, _, changed, err := st.MarkAPITokenFirstUse(ctx, next.ID, next.SecretHash, now.Add(time.Hour)); err != nil || changed {
		t.Fatalf("a mark from the replaced secret: %v %v", changed, err)
	}
	if list, _ := st.ListAPITokens(ctx); len(list) != 2 {
		t.Fatal("a mark from the replaced secret revoked the old token")
	}
	// The first use revokes the old token.
	marked, revoked, changed, err := st.MarkAPITokenFirstUse(ctx, next.ID, retry.SecretHash, now.Add(time.Hour))
	if err != nil || !changed || revoked != old.ID || marked.RenewedFrom != old.ID {
		t.Fatalf("mark = %+v %q %v %v", marked, revoked, changed, err)
	}
	if list, _ := st.ListAPITokens(ctx); len(list) != 1 || list[0].ID != next.ID {
		t.Fatalf("after the first use: %+v", list)
	}
	// A used successor is never replaced: its old token is gone, so the
	// renewal is refused before any replace.
	if _, err := st.PutRenewedAPIToken(ctx, storeSuccessor(t, old, now), retry.SecretHash); !errors.Is(err, identity.ErrRenewedTokenGone) {
		t.Fatalf("renewal of a revoked token: %v", err)
	}
}

// TestPutRenewedAPITokenRefuses: a successor of the wrong scope, an id held
// by a token that is not the successor, a taken name and a bad record are
// refused, and nothing is written.
func TestPutRenewedAPITokenRefuses(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 10, 17, 9, 0, 0, 0, time.UTC)
	old := storeTokenRecord(t, "cell-a-enrollment", controlplane.FleetTeam, controlplane.RoleEnrollment, now.Add(24*time.Hour))
	runner := storeTokenRecord(t, "ci", "payments", controlplane.RoleRunner, now.Add(24*time.Hour))
	for _, rec := range []identity.TokenRecord{old, runner} {
		if err := st.InsertAPIToken(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	wide := storeSuccessor(t, old, now)
	wide.Role = controlplane.RoleAdmin
	if _, err := st.PutRenewedAPIToken(ctx, wide, nil); !errors.Is(err, identity.ErrTokenRenewal) {
		t.Fatalf("a wider successor: %v", err)
	}
	if _, err := st.PutRenewedAPIToken(ctx, storeSuccessor(t, runner, now), nil); !errors.Is(err, identity.ErrTokenRenewal) {
		t.Fatalf("a runner token's successor: %v", err)
	}
	bad := storeSuccessor(t, old, now)
	bad.Name = "bad name"
	if _, err := st.PutRenewedAPIToken(ctx, bad, nil); !errors.Is(err, identity.ErrInvalidTokenRecord) {
		t.Fatalf("an invalid successor: %v", err)
	}
	// A name another token holds.
	next := storeSuccessor(t, old, now)
	squat := storeTokenRecord(t, next.Name, controlplane.FleetTeam, controlplane.RoleViewer, now.Add(time.Hour))
	if err := st.InsertAPIToken(ctx, squat); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutRenewedAPIToken(ctx, next, nil); !errors.Is(err, ErrAPITokenNameTaken) {
		t.Fatalf("a taken name: %v", err)
	}
	if _, _, err := st.DeleteAPIToken(ctx, squat.ID); err != nil {
		t.Fatal(err)
	}
	// The successor's id held by a token that renews nothing.
	holder := storeTokenRecord(t, "holder", controlplane.FleetTeam, controlplane.RoleViewer, now.Add(time.Hour))
	holder.ID = next.ID
	if err := st.InsertAPIToken(ctx, holder); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutRenewedAPIToken(ctx, next, holder.SecretHash); !errors.Is(err, ErrAPITokenIDTaken) {
		t.Fatalf("an id held by another token: %v", err)
	}
	if list, _ := st.ListAPITokens(ctx); len(list) != 3 {
		t.Fatalf("a refused renewal wrote: %d tokens", len(list))
	}
}

// TestPutRenewedAPITokenAtOnce: renewals at the same time, each with its
// own hash, all get the one successor that was stored first.
func TestPutRenewedAPITokenAtOnce(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 10, 17, 9, 0, 0, 0, time.UTC)
	old := storeTokenRecord(t, "cell-a-enrollment", controlplane.FleetTeam, controlplane.RoleEnrollment, now.Add(24*time.Hour))
	if err := st.InsertAPIToken(ctx, old); err != nil {
		t.Fatal(err)
	}
	const n = 8
	got := make([][]byte, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			rec, err := st.PutRenewedAPIToken(ctx, storeSuccessor(t, old, now.Add(time.Duration(i)*time.Second)), nil)
			if err != nil {
				t.Error(err)
			}
			got[i] = rec.SecretHash
		})
	}
	wg.Wait()
	for i := 1; i < n; i++ {
		if !bytes.Equal(got[i], got[0]) {
			t.Fatalf("renewal %d got another successor", i)
		}
	}
	if list, _ := st.ListAPITokens(ctx); len(list) != 2 {
		t.Fatalf("%d tokens, want the old one and one successor", len(list))
	}
}

// The new calls on a closed store fail.
func TestAPITokenRenewalStoreClosed(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	ctx := context.Background()
	now := time.Date(2026, 10, 17, 9, 0, 0, 0, time.UTC)
	old := storeTokenRecord(t, "e", controlplane.FleetTeam, controlplane.RoleEnrollment, now.Add(time.Hour))
	if _, _, _, err := st.MarkAPITokenFirstUse(ctx, old.ID, old.SecretHash, now); err == nil {
		t.Fatal("mark on a closed store")
	}
	if _, err := st.PutRenewedAPIToken(ctx, storeSuccessor(t, old, now), nil); err == nil {
		t.Fatal("renewal on a closed store")
	}
}

// The new writes fail whole: a row that does not read back, a revoke the
// database refuses, and a replace the database refuses or whose name
// another token holds each return an error and leave the rows as they were.
func TestAPITokenRenewalStoreFaults(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 10, 17, 9, 0, 0, 0, time.UTC)
	exec := func(t *testing.T, st *Store, q string, args ...any) {
		t.Helper()
		if _, err := st.db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// setup is a store holding an enrollment token and, if succ, its
	// unused successor.
	setup := func(t *testing.T, succ bool) (*Store, identity.TokenRecord, identity.TokenRecord) {
		t.Helper()
		st := newTestStore(t)
		old := storeTokenRecord(t, "cell-a-enrollment", controlplane.FleetTeam, controlplane.RoleEnrollment, now.Add(90*24*time.Hour))
		if err := st.InsertAPIToken(ctx, old); err != nil {
			t.Fatal(err)
		}
		next := storeSuccessor(t, old, now)
		if succ {
			if _, err := st.PutRenewedAPIToken(ctx, next, nil); err != nil {
				t.Fatal(err)
			}
		}
		return st, old, next
	}
	byID := func(t *testing.T, st *Store, id string) (identity.TokenRecord, bool) {
		t.Helper()
		list, err := st.ListAPITokens(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range list {
			if r.ID == id {
				return r, true
			}
		}
		return identity.TokenRecord{}, false
	}
	count := func(t *testing.T, st *Store) int {
		t.Helper()
		list, err := st.ListAPITokens(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}

	t.Run("a mark whose row does not read back", func(t *testing.T) {
		st, _, next := setup(t, true)
		exec(t, st, `UPDATE api_tokens SET created_at = 'not a time' WHERE id = ?`, next.ID)
		if _, _, _, err := st.MarkAPITokenFirstUse(ctx, next.ID, next.SecretHash, now); err == nil {
			t.Fatal("a mark of a row that does not read back")
		}
		var first int64
		if err := st.db.QueryRowContext(ctx, `SELECT first_used_at FROM api_tokens WHERE id = ?`, next.ID).Scan(&first); err != nil || first != 0 {
			t.Fatalf("the failed mark was kept: %d %v", first, err)
		}
	})
	t.Run("a mark whose revoke is refused", func(t *testing.T) {
		st, old, next := setup(t, true)
		exec(t, st, `CREATE TRIGGER no_delete BEFORE DELETE ON api_tokens BEGIN SELECT RAISE(ABORT, 'no delete'); END`)
		if _, _, _, err := st.MarkAPITokenFirstUse(ctx, next.ID, next.SecretHash, now); err == nil {
			t.Fatal("a mark whose revoke failed")
		}
		if rec, found := byID(t, st, next.ID); !found || !rec.FirstUsedAt.IsZero() {
			t.Fatalf("the successor after a failed mark: %+v %v", rec, found)
		}
		if _, found := byID(t, st, old.ID); !found {
			t.Fatal("the old token went with a failed mark")
		}
	})
	t.Run("a renewal of a token that does not read back", func(t *testing.T) {
		st, old, next := setup(t, false)
		exec(t, st, `UPDATE api_tokens SET created_at = 'not a time' WHERE id = ?`, old.ID)
		if _, err := st.PutRenewedAPIToken(ctx, next, nil); err == nil || errors.Is(err, identity.ErrRenewedTokenGone) {
			t.Fatalf("a renewal of an unreadable token: %v", err)
		}
	})
	t.Run("a stored successor that does not read back", func(t *testing.T) {
		st, _, next := setup(t, true)
		exec(t, st, `UPDATE api_tokens SET expires_at = 'never' WHERE id = ?`, next.ID)
		if _, err := st.PutRenewedAPIToken(ctx, next, nil); err == nil {
			t.Fatal("a retry over an unreadable successor")
		}
	})
	t.Run("a replace the database refuses", func(t *testing.T) {
		st, old, next := setup(t, true)
		exec(t, st, `CREATE TRIGGER no_update BEFORE UPDATE ON api_tokens BEGIN SELECT RAISE(ABORT, 'no update'); END`)
		again := storeSuccessor(t, old, now.Add(time.Minute))
		if _, err := st.PutRenewedAPIToken(ctx, again, next.SecretHash); err == nil || errors.Is(err, ErrAPITokenNameTaken) {
			t.Fatalf("a refused replace: %v", err)
		}
		if rec, _ := byID(t, st, next.ID); !bytes.Equal(rec.SecretHash, next.SecretHash) || count(t, st) != 2 {
			t.Fatalf("a refused replace changed the successor: %+v", rec)
		}
	})
	t.Run("a revoke whose renewal's end is refused", func(t *testing.T) {
		st, old, _ := setup(t, true)
		exec(t, st, `CREATE TRIGGER keep_successor BEFORE DELETE ON api_tokens WHEN OLD.renewed_from != '' BEGIN SELECT RAISE(ABORT, 'no delete'); END`)
		if _, _, err := st.DeleteAPIToken(ctx, old.ID); err == nil {
			t.Fatal("a revoke whose renewal's end failed")
		}
		if count(t, st) != 2 {
			t.Fatal("a failed revoke removed the token without its renewal")
		}
	})
	t.Run("a revoke the database refuses", func(t *testing.T) {
		st, old, _ := setup(t, true)
		exec(t, st, `CREATE TRIGGER no_delete BEFORE DELETE ON api_tokens BEGIN SELECT RAISE(ABORT, 'no delete'); END`)
		if _, _, err := st.DeleteAPIToken(ctx, old.ID); err == nil {
			t.Fatal("a refused revoke")
		}
		if count(t, st) != 2 {
			t.Fatal("a refused revoke changed the rows")
		}
	})
	t.Run("a used successor is never replaced", func(t *testing.T) {
		// A state the store never makes (the first use revokes the old
		// token in the same transaction), as a restored backup could hold
		// it: the old token stored and its successor used.
		st, old, next := setup(t, true)
		exec(t, st, `UPDATE api_tokens SET first_used_at = 1 WHERE id = ?`, next.ID)
		again := storeSuccessor(t, old, now.Add(time.Minute))
		got, err := st.PutRenewedAPIToken(ctx, again, next.SecretHash)
		if err != nil || !bytes.Equal(got.SecretHash, next.SecretHash) {
			t.Fatalf("a replace of a used successor = %+v, %v; want it as stored", got, err)
		}
	})
	t.Run("a replace onto a name another token holds", func(t *testing.T) {
		st, old, next := setup(t, true)
		other := storeTokenRecord(t, "taken", controlplane.FleetTeam, controlplane.RoleEnrollment, now.Add(time.Hour))
		if err := st.InsertAPIToken(ctx, other); err != nil {
			t.Fatal(err)
		}
		again := storeSuccessor(t, old, now.Add(time.Minute))
		again.Name = other.Name
		if _, err := st.PutRenewedAPIToken(ctx, again, next.SecretHash); !errors.Is(err, ErrAPITokenNameTaken) {
			t.Fatalf("a replace onto a taken name: %v", err)
		}
		if count(t, st) != 3 {
			t.Fatal("a refused replace changed the rows")
		}
	})
}

// TestDeleteAPITokenEndsPendingRenewal (the #2318 review's P2): a revoke
// ends the token's unused successor in the same transaction, even once the
// token is gone; a used successor, a record under the derived id that
// renews nothing, and the expiry sweep's delete leave it.
func TestDeleteAPITokenEndsPendingRenewal(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 10, 17, 9, 0, 0, 0, time.UTC)
	renewed := func(t *testing.T, st *Store, name string) (identity.TokenRecord, identity.TokenRecord) {
		t.Helper()
		old := storeTokenRecord(t, name, controlplane.FleetTeam, controlplane.RoleEnrollment, now.Add(24*time.Hour))
		if err := st.InsertAPIToken(ctx, old); err != nil {
			t.Fatal(err)
		}
		next := storeSuccessor(t, old, now)
		if _, err := st.PutRenewedAPIToken(ctx, next, nil); err != nil {
			t.Fatal(err)
		}
		return old, next
	}
	has := func(t *testing.T, st *Store, id string) bool {
		t.Helper()
		list, err := st.ListAPITokens(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range list {
			if r.ID == id {
				return true
			}
		}
		return false
	}
	st := newTestStore(t)

	old, next := renewed(t, st, "cell-a-enrollment")
	if removed, ended, err := st.DeleteAPIToken(ctx, old.ID); err != nil || !removed || !slices.Equal(ended, []string{next.ID}) || has(t, st, next.ID) {
		t.Fatalf("a revoke = %v %v %v; the successor must end with it", removed, ended, err)
	}

	old, next = renewed(t, st, "cell-b-enrollment")
	if _, _, _, err := st.MarkAPITokenFirstUse(ctx, next.ID, next.SecretHash, now); err != nil {
		t.Fatal(err)
	}
	if removed, ended, err := st.DeleteAPIToken(ctx, old.ID); err != nil || removed || ended != nil || !has(t, st, next.ID) {
		t.Fatalf("a revoke after the successor's use = %v %v %v; the used successor stays", removed, ended, err)
	}

	// The sweep takes the expired token and leaves its successor; a revoke
	// of the swept id then ends it.
	old, next = renewed(t, st, "cell-c-enrollment")
	if _, err := st.db.ExecContext(ctx, `UPDATE api_tokens SET expires_at = ? WHERE id = ?`, now.Add(-time.Hour).UnixNano(), old.ID); err != nil {
		t.Fatal(err)
	}
	if ids, err := st.DeleteAPITokensExpiredBefore(ctx, now); err != nil || len(ids) != 1 || ids[0] != old.ID || !has(t, st, next.ID) {
		t.Fatalf("the sweep = %v %v; the successor must stay", ids, err)
	}
	if removed, ended, err := st.DeleteAPIToken(ctx, old.ID); err != nil || removed || !slices.Equal(ended, []string{next.ID}) || has(t, st, next.ID) {
		t.Fatalf("a revoke of the swept token = %v %v %v; its unused successor must end", removed, ended, err)
	}

	// A record under the derived id that renews nothing stays.
	plain := storeTokenRecord(t, "cell-d-enrollment", controlplane.FleetTeam, controlplane.RoleEnrollment, now.Add(24*time.Hour))
	holder := storeTokenRecord(t, "holder", controlplane.FleetTeam, controlplane.RoleViewer, now.Add(24*time.Hour))
	holder.ID, _ = identitywire.RenewalTokenID(plain.ID)
	for _, rec := range []identity.TokenRecord{plain, holder} {
		if err := st.InsertAPIToken(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}
	if removed, ended, err := st.DeleteAPIToken(ctx, plain.ID); err != nil || !removed || ended != nil || !has(t, st, holder.ID) {
		t.Fatalf("a revoke beside a record that renews nothing = %v %v %v", removed, ended, err)
	}
	// An id that is no token id has no successor.
	if removed, ended, err := st.DeleteAPIToken(ctx, "nope"); err != nil || removed || ended != nil {
		t.Fatalf("a revoke of a bad id = %v %v %v", removed, ended, err)
	}
}

// A successor can renew before its own first use lands (the #2318
// review's P2-2), so a revoke ends the whole chain of unused successors,
// in one transaction, and stops at a used link, as the Raft FSM's revoke
// does. In each row the tokens are numbered: 0 is the old token, 1 its
// successor, 2 the successor's, and so on.
func TestDeleteAPITokenEndsTheRenewalChain(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	chain := func(t *testing.T, st *Store, n int) []identity.TokenRecord {
		t.Helper()
		old := storeTokenRecord(t, "cell-a-enrollment", controlplane.FleetTeam, controlplane.RoleEnrollment, now.Add(24*time.Hour))
		if err := st.InsertAPIToken(ctx, old); err != nil {
			t.Fatal(err)
		}
		all := []identity.TokenRecord{old}
		for range n {
			next := storeSuccessor(t, all[len(all)-1], now)
			if _, err := st.PutRenewedAPIToken(ctx, next, nil); err != nil {
				t.Fatal(err)
			}
			all = append(all, next)
		}
		return all
	}
	stored := func(t *testing.T, st *Store) []string {
		t.Helper()
		list, err := st.ListAPITokens(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, r := range list {
			ids = append(ids, r.ID)
		}
		slices.Sort(ids)
		return ids
	}
	expire := func(t *testing.T, st *Store, id string) {
		t.Helper()
		if _, err := st.db.ExecContext(ctx, `UPDATE api_tokens SET expires_at = ? WHERE id = ?`, now.Add(-time.Hour).UnixNano(), id); err != nil {
			t.Fatal(err)
		}
		if _, err := st.DeleteAPITokensExpiredBefore(ctx, now); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name  string
		links int
		// act runs after the chain is stored; revoke is the token the
		// checked revoke names, -1 for none.
		act    func(t *testing.T, st *Store, all []identity.TokenRecord)
		revoke int
		ended  []int
		left   []int
	}{
		{name: "a chain of 2", links: 2, revoke: 0, ended: []int{1, 2}},
		{name: "a chain of 3", links: 3, revoke: 0, ended: []int{1, 2, 3}},
		{name: "a revoke of a link ends the links after it", links: 3, revoke: 1, ended: []int{2, 3}, left: []int{0}},
		{name: "a used link stops it", links: 3, revoke: 0, ended: []int{1}, left: []int{2, 3},
			act: func(t *testing.T, st *Store, all []identity.TokenRecord) {
				// 2's first use revokes 1; 0 then renews again, and 1 is
				// made again, unused, under its id.
				if _, _, _, err := st.MarkAPITokenFirstUse(ctx, all[2].ID, all[2].SecretHash, now); err != nil {
					t.Fatal(err)
				}
				if _, err := st.PutRenewedAPIToken(ctx, storeSuccessor(t, all[0], now.Add(time.Minute)), nil); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "a used first link ends nothing", links: 2, revoke: 0, left: []int{1, 2},
			act: func(t *testing.T, st *Store, all []identity.TokenRecord) {
				if _, _, _, err := st.MarkAPITokenFirstUse(ctx, all[1].ID, all[1].SecretHash, now); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "the sweep of the token ends no link", links: 2, revoke: -1, left: []int{1, 2},
			act: func(t *testing.T, st *Store, all []identity.TokenRecord) { expire(t, st, all[0].ID) }},
		{name: "the sweep of a link ends no link after it", links: 3, revoke: -1, left: []int{0, 2, 3},
			act: func(t *testing.T, st *Store, all []identity.TokenRecord) { expire(t, st, all[1].ID) }},
		{name: "a revoke after the sweep ends the chain", links: 2, revoke: 0, ended: []int{1, 2},
			act: func(t *testing.T, st *Store, all []identity.TokenRecord) { expire(t, st, all[0].ID) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newTestStore(t)
			all := chain(t, st, tc.links)
			if tc.act != nil {
				tc.act(t, st, all)
			}
			var want, left []string
			for _, i := range tc.ended {
				want = append(want, all[i].ID)
			}
			for _, i := range tc.left {
				left = append(left, all[i].ID)
			}
			slices.Sort(left)
			if tc.revoke >= 0 {
				if _, ended, err := st.DeleteAPIToken(ctx, all[tc.revoke].ID); err != nil || !slices.Equal(ended, want) {
					t.Fatalf("revoke = %v, %v; want ended %v", ended, err, want)
				}
			}
			if ids := stored(t, st); !slices.Equal(ids, left) {
				t.Fatalf("stored %v, want %v", ids, left)
			}
		})
	}

	// One revoke ends at most identitywire.RenewalChainMax links; a revoke
	// of the last one it ended, gone already, ends the rest.
	t.Run("the bound", func(t *testing.T) {
		st := newTestStore(t)
		all := chain(t, st, identitywire.RenewalChainMax+2)
		_, ended, err := st.DeleteAPIToken(ctx, all[0].ID)
		if err != nil || len(ended) != identitywire.RenewalChainMax || ended[len(ended)-1] != all[identitywire.RenewalChainMax].ID {
			t.Fatalf("the first revoke = %d links, %v", len(ended), err)
		}
		rest := []string{all[identitywire.RenewalChainMax+1].ID, all[identitywire.RenewalChainMax+2].ID}
		slices.Sort(rest)
		if ids := stored(t, st); !slices.Equal(ids, rest) {
			t.Fatalf("after the first revoke: %v, want %v", ids, rest)
		}
		if _, ended, err := st.DeleteAPIToken(ctx, ended[len(ended)-1]); err != nil || len(ended) != 2 || len(stored(t, st)) != 0 {
			t.Fatalf("the revoke of the last ended link = %v, %v", ended, err)
		}
	})
}
