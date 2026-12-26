package store

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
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
	got, revoked, changed, err := st.MarkAPITokenFirstUse(ctx, rec.ID, first)
	if err != nil || !changed || revoked != "" || !got.FirstUsedAt.Equal(first) || got.ID != rec.ID {
		t.Fatalf("first mark = %+v %q %v %v", got, revoked, changed, err)
	}
	if _, _, changed, err := st.MarkAPITokenFirstUse(ctx, rec.ID, first.Add(time.Hour)); err != nil || changed {
		t.Fatalf("a second mark must change nothing: %v %v", changed, err)
	}
	if _, _, changed, err := st.MarkAPITokenFirstUse(ctx, "tok_abcdefghijkl", first); err != nil || changed {
		t.Fatalf("a mark of no token: %v %v", changed, err)
	}
	if _, _, _, err := st.MarkAPITokenFirstUse(ctx, rec.ID, time.Time{}); err == nil {
		t.Fatal("a mark with no time must fail")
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
	// The first use revokes the old token.
	marked, revoked, changed, err := st.MarkAPITokenFirstUse(ctx, next.ID, now.Add(time.Hour))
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
	if _, err := st.DeleteAPIToken(ctx, squat.ID); err != nil {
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
	if _, _, _, err := st.MarkAPITokenFirstUse(ctx, old.ID, now); err == nil {
		t.Fatal("mark on a closed store")
	}
	if _, err := st.PutRenewedAPIToken(ctx, storeSuccessor(t, old, now), nil); err == nil {
		t.Fatal("renewal on a closed store")
	}
}
