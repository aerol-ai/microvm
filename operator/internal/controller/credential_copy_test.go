package controller

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/log"
	crzap "sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
)

// renewOnce runs the rig to its first renewal and the successor's first
// use: the copy and the person's Secret hold the successor, and the cell
// no longer takes the first credential. It drains the events.
func (g *credRig) renewOnce(ctx context.Context) (string, *cellToken) {
	g.t.Helper()
	first, _ := identitywire.ParseAPIToken(g.first)
	g.now = g.cell.tokens[g.first].created.Add(61 * 24 * time.Hour)
	g.pass(ctx, false)
	next, rec := g.cell.successor(first.ID)
	if rec == nil {
		g.t.Fatal("no renewal")
	}
	g.now = g.now.Add(30 * time.Second)
	g.pass(ctx, false)
	if g.cell.takes(g.first) {
		g.t.Fatal("the successor's first use did not revoke the first credential")
	}
	g.events()
	return next, rec
}

// noTokens fails if any of toks is in the events.
func noTokens(t *testing.T, events []string, toks ...string) {
	t.Helper()
	for _, e := range events {
		for _, tok := range toks {
			if strings.Contains(e, tok) {
				t.Fatalf("a credential is in event %q", e)
			}
		}
	}
}

// The P2 of #2366's review: a GitOps tool (Argo CD self-heal, Flux, an
// ExternalSecret refresh) puts back the credential git holds after each
// renewal. The successor is in the operator's copy first, so the cell
// keeps working on it; the person's Secret is left as the tool keeps it,
// told once. Two renewals on, the tool's credential is two renewals back
// and still known as an old one.
func TestCredentialCopyKeepsTheCellThroughAGitOpsRevert(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	first, _ := identitywire.ParseAPIToken(g.first)

	g.now = created.Add(61 * 24 * time.Hour)
	g.pass(ctx, false)
	next, rec := g.cell.successor(first.ID)
	if g.copied() != next || g.secret() != next {
		t.Fatalf("after the renewal the copy holds the successor: %v, the person's Secret: %v", g.copied() == next, g.secret() == next)
	}
	var s corev1.Secret
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: CredentialCopySecret("prod")}, &s); err != nil {
		t.Fatal(err)
	}
	if !metav1.IsControlledBy(&s, g.c) || s.Labels[LabelCluster] != "prod" {
		t.Fatalf("the copy is not the cluster's: owners %+v, labels %v", s.OwnerReferences, s.Labels)
	}
	g.now = g.now.Add(30 * time.Second)
	g.pass(ctx, false)
	g.events()

	// The tool syncs: the first credential, revoked, is back.
	g.put("enroll", g.first)
	used := g.clientsWith(g.first)
	for range 3 {
		g.now = g.now.Add(credentialCheckEvery)
		g.pass(ctx, false)
	}
	if g.clientsWith(g.first) != used || g.clientsWith(next) < 4 {
		t.Fatalf("after the revert: clients with the first credential %d (was %d), with the successor %d", g.clientsWith(g.first), used, g.clientsWith(next))
	}
	if c := g.cond(); c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, rec.tok.ID) {
		t.Fatalf("condition after the revert %+v", c)
	}
	if g.secret() != g.first || g.copied() != next {
		t.Fatal("the operator wrote over the tool's Secret, or lost its copy")
	}
	ev := g.events()
	if len(ev) != 1 || !strings.Contains(ev[0], "Normal "+eventCredentialSecretBehind) || !strings.Contains(ev[0], first.ID) ||
		!strings.Contains(ev[0], rec.tok.ID) || !strings.Contains(ev[0], "Argo CD") {
		t.Fatalf("events %q; want one notice naming both ids and the GitOps tools", ev)
	}
	noTokens(t, ev, g.first, next)

	// The next renewal: the copy first, then the person's Secret, over
	// the credential two renewals back. The tool puts it back again.
	g.now = rec.created.Add(61 * 24 * time.Hour)
	g.pass(ctx, false)
	third, rec3 := g.cell.successor(rec.tok.ID)
	if g.copied() != third || g.secret() != third {
		t.Fatalf("the second renewal: the copy holds it: %v, the person's Secret: %v", g.copied() == third, g.secret() == third)
	}
	g.now = g.now.Add(30 * time.Second)
	g.pass(ctx, false)
	g.events()
	g.put("enroll", g.first)
	g.now = g.now.Add(credentialCheckEvery)
	g.pass(ctx, false)
	if c := g.cond(); c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, rec3.tok.ID) {
		t.Fatalf("condition after the second revert %+v", c)
	}
	if g.clientsWith(g.first) != used {
		t.Fatal("the credential two renewals back was used")
	}
	if ev := g.events(); len(ev) != 1 || !strings.Contains(ev[0], eventCredentialSecretBehind) || !strings.Contains(ev[0], rec3.tok.ID) {
		t.Fatalf("events %q; want one notice for the second revert", ev)
	}
}

// A credential a person puts in their Secret that is neither the copy's
// nor one it was renewed from: the cell is asked about it with one whoami,
// and it takes it, so a person put it there on purpose. The copy takes it,
// the next pass uses it, and that is told once.
func TestCredentialCopyAdoptsAPersonsCredential(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	next, rec := g.renewOnce(ctx)

	fresh := g.cell.add("enrollment", g.now)
	g.put("enroll", fresh)
	g.now = g.now.Add(time.Minute)
	g.pass(ctx, false)
	if g.copied() != fresh || g.clientsWith(fresh) != 1 || !slices.Equal(g.cell.callsNaming(idOf(fresh)), []string{"whoami " + idOf(fresh)}) {
		t.Fatalf("the person's credential: in the copy %v, clients %d, calls %q; want the copy to hold it after one whoami", g.copied() == fresh, g.clientsWith(fresh), g.cell.callsNaming(idOf(fresh)))
	}
	if c := g.cond(); c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, rec.tok.ID) {
		t.Fatalf("condition in the pass that asked %+v; want the copy's credential still", c)
	}
	g.now = g.now.Add(time.Minute)
	g.pass(ctx, false)
	if c := g.cond(); c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, idOf(fresh)) || g.clientsWith(fresh) < 2 {
		t.Fatalf("the next pass: condition %+v, clients with the person's %d", c, g.clientsWith(fresh))
	}
	ev := g.events()
	if len(ev) != 1 || !strings.Contains(ev[0], "Normal "+eventCredentialAdopted) || !strings.Contains(ev[0], idOf(fresh)) {
		t.Fatalf("events %q; want one adoption", ev)
	}
	noTokens(t, ev, fresh, next)
	g.now = g.now.Add(credentialCheckEvery)
	g.pass(ctx, false)
	if ev := g.events(); len(ev) != 0 {
		t.Fatalf("events once adopted %q; want none", ev)
	}

	t.Run("the copy changed meanwhile", func(t *testing.T) {
		if err := g.r.adoptCredential(ctx, g.c, "not-this", sha256.Sum256([]byte("another"))); !errors.Is(err, errCredentialMoved) {
			t.Fatalf("err %v; want errCredentialMoved", err)
		}
		if g.copied() != fresh {
			t.Fatal("the copy took a credential over one the pass did not read")
		}
	})

	t.Run("no copy to write", func(t *testing.T) {
		var logs syncLog
		lctx := log.IntoContext(ctx, crzap.New(crzap.WriteTo(&logs)))
		if err := g.cl.Delete(lctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: CredentialCopySecret("prod"), Namespace: testNS}}); err != nil {
			t.Fatal(err)
		}
		cred := Credentials{Token: next}
		src := credSource{copied: true, candidate: true, userID: idOf(fresh), userHash: sha256.Sum256([]byte(fresh)), copyHash: sha256.Sum256([]byte(next))}
		m := &credMemory{}
		tok, _ := identitywire.ParseAPIToken(next)
		g.r.reconcileCredentialSecrets(lctx, g.c, cred, src, tok, m, g.now)
		if !strings.Contains(logs.String(), "could not take the person's enrollment credential") || m.secretEvent != "" {
			t.Fatalf("log %q, event key %q", logs.String(), m.secretEvent)
		}
		noTokens(t, []string{logs.String()}, fresh)
	})
}

// The copy deleted by hand: the operator goes on from the person's
// Secret, and the next renewal writes a new copy. Where a tool had put the
// old credential back, that is the old one, refused: the docs say to keep
// the copy.
func TestCredentialCopyDeletedFallsBackToThePersonsSecret(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	next, rec := g.renewOnce(ctx)
	deleteCopy := func() {
		t.Helper()
		if err := g.cl.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: CredentialCopySecret("prod"), Namespace: testNS}}); err != nil {
			t.Fatal(err)
		}
	}
	deleteCopy()
	g.now = g.now.Add(credentialCheckEvery)
	before := g.clientsWith(next)
	g.pass(ctx, false)
	if c := g.cond(); c.Status != metav1.ConditionTrue || g.clientsWith(next) != before+1 {
		t.Fatalf("without the copy: condition %+v, clients with the successor %d (was %d)", c, g.clientsWith(next), before)
	}
	g.now = rec.created.Add(61 * 24 * time.Hour)
	g.pass(ctx, false)
	third, _ := g.cell.successor(rec.tok.ID)
	if g.copied() != third || g.secret() != third {
		t.Fatalf("the renewal after: the copy holds it %v, the person's Secret %v", g.copied() == third, g.secret() == third)
	}

	// The tool's old credential and no copy: refused.
	g.now = g.now.Add(30 * time.Second)
	g.pass(ctx, false)
	g.put("enroll", g.first)
	deleteCopy()
	g.now = g.now.Add(credentialCheckEvery)
	g.pass(ctx, false)
	if c := g.cond(); c.Reason != "Refused" {
		t.Fatalf("the old credential and no copy: %+v", c)
	}
}

// The successor is in the copy, but the person's Secret does not take it:
// the operator goes on from the copy and warns once, with ids only.
func TestCredentialMirrorFails(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)

	t.Run("the person's Secret refuses the write", func(t *testing.T) {
		g := newCredRig(t, created, interceptor.Funcs{Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if s, ok := obj.(*corev1.Secret); ok && s.Name == "enroll" {
				return errors.New("admission webhook said no")
			}
			return cl.Update(ctx, obj, opts...)
		}})
		t.Cleanup(func() { g.r.forgetCredential(prodName) })
		first, _ := identitywire.ParseAPIToken(g.first)
		g.now = created.Add(61 * 24 * time.Hour)
		g.pass(ctx, false)
		next, rec := g.cell.successor(first.ID)
		if g.copied() != next || g.secret() != g.first {
			t.Fatalf("the copy holds the successor: %v; the person's Secret unchanged: %v", g.copied() == next, g.secret() == g.first)
		}
		ev := g.events()
		if len(ev) != 2 || !strings.Contains(ev[0], "Normal "+eventCredentialRenewed) || !strings.Contains(ev[1], "Warning "+eventCredentialMirrorFailed) ||
			!strings.Contains(ev[1], "admission webhook said no") || !strings.Contains(ev[1], rec.tok.ID) || !strings.Contains(ev[1], CredentialCopySecret("prod")) {
			t.Fatalf("events %q; want the renewal, then one warning", ev)
		}
		noTokens(t, ev, g.first, next)
		// The next passes use the copy; the person's Secret is behind, which
		// the warning told already.
		for range 3 {
			g.now = g.now.Add(credentialCheckEvery)
			g.pass(ctx, false)
		}
		if c := g.cond(); c.Status != metav1.ConditionTrue || g.cell.takes(g.first) {
			t.Fatalf("condition %+v; the first credential still taken: %v", c, g.cell.takes(g.first))
		}
		if ev := g.events(); len(ev) != 0 {
			t.Fatalf("events %q; want none more", ev)
		}
	})

	t.Run("the person's Secret is gone", func(t *testing.T) {
		g := newCredRig(t, created, interceptor.Funcs{})
		t.Cleanup(func() { g.r.forgetCredential(prodName) })
		_, rec := g.renewOnce(ctx)
		if err := g.cl.Delete(ctx, enrollSecret("")); err != nil {
			t.Fatal(err)
		}
		g.now = rec.created.Add(61 * 24 * time.Hour)
		g.pass(ctx, false)
		third, _ := g.cell.successor(rec.tok.ID)
		if g.copied() != third {
			t.Fatal("the renewal did not reach the copy")
		}
		ev := g.events()
		if len(ev) != 2 || !strings.Contains(ev[1], eventCredentialMirrorFailed) || !strings.Contains(ev[1], errNoUserSecret.Error()) {
			t.Fatalf("events %q", ev)
		}
	})
}

// A Secret by the copy's name that the cluster does not control is a
// person's: the read passes it by and the renewal does not write it. It
// holds a token one renewal on from the person's, which the read would
// take over the person's if it counted as the copy.
func TestCredentialCopyNameTaken(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	id, _ := identitywire.RenewalTokenID(idOf(g.first))
	on, err := identitywire.RenewedAPIToken(id, []byte("a mac of 32 bytes for the test.."))
	if err != nil {
		t.Fatal(err)
	}
	stray := on.Plaintext()
	theirs := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: CredentialCopySecret("prod"), Namespace: testNS},
		Data: map[string][]byte{EnrollmentTokenKey: []byte(stray)}}
	if err := g.cl.Create(ctx, theirs); err != nil {
		t.Fatal(err)
	}
	g.now = created.Add(61 * 24 * time.Hour)
	g.pass(ctx, false)
	if g.clientsWith(g.first) == 0 || g.clientsWith(stray) != 0 {
		t.Fatal("the read took a Secret the cluster does not control as its copy")
	}
	if g.copied() != stray || g.secret() != g.first {
		t.Fatal("the renewal wrote a Secret that is not the operator's")
	}
	if c := g.cond(); c.Reason != "RenewalFailing" || !strings.Contains(c.Message, "is not the operator's") {
		t.Fatalf("condition %+v", c)
	}
}

// One writer, whatever the processes: a stale operator (an old leader, or
// one reading a cache behind) that renews again gets the same successor
// and writes nothing new; a write that loses a race fails, and the next
// pass gets the same successor; and a new leader, no memory, reads the
// copy.
func TestCredentialRenewalOneWriter(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)

	t.Run("two operator processes", func(t *testing.T) {
		g := newCredRig(t, created, interceptor.Funcs{})
		t.Cleanup(func() { g.r.forgetCredential(prodName) })
		stale := g.reconciler()
		first, _ := identitywire.ParseAPIToken(g.first)
		g.now = created.Add(61 * 24 * time.Hour)
		g.pass(ctx, false)
		next, _ := g.cell.successor(first.ID)
		cred := Credentials{Token: g.first} // what the old leader read before
		stale.reconcileCredentialRenewal(ctx, g.c, stale.API("https://api.cell-1.example/", cred), cred, credSource{}, false)
		if g.cell.made != 1 || g.copied() != next || g.secret() != next {
			t.Fatalf("made %d; the copy holds the successor: %v, the person's Secret: %v", g.cell.made, g.copied() == next, g.secret() == next)
		}
		// A new leader: no memory, reads the copy.
		g.r = g.reconciler()
		g.now = g.now.Add(time.Minute)
		g.pass(ctx, false)
		if g.clientsWith(next) == 0 || g.cell.takes(g.first) {
			t.Fatal("the new leader did not go on with the successor")
		}
	})

	t.Run("the copy's first write loses a race", func(t *testing.T) {
		raced := false
		g := newCredRig(t, created, interceptor.Funcs{Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if s, ok := obj.(*corev1.Secret); ok && s.Name == CredentialCopySecret("prod") && !raced {
				// Another process wrote it first, with the same successor.
				raced = true
				if err := cl.Create(ctx, obj.DeepCopyObject().(client.Object), opts...); err != nil {
					return err
				}
				return apierrors.NewAlreadyExists(schema.GroupResource{Resource: "secrets"}, s.Name)
			}
			return cl.Create(ctx, obj, opts...)
		}})
		t.Cleanup(func() { g.r.forgetCredential(prodName) })
		first, _ := identitywire.ParseAPIToken(g.first)
		g.now = created.Add(61 * 24 * time.Hour)
		g.pass(ctx, false)
		if c := g.cond(); c.Reason != "RenewalFailing" || !strings.Contains(c.Message, "writing the operator's copy") {
			t.Fatalf("condition %+v", c)
		}
		next, _ := g.cell.successor(first.ID)
		if g.secret() != g.first || g.clientsWith(next) != 0 {
			t.Fatal("the successor went on after a failed write")
		}
		g.now = g.now.Add(credentialRetryMin)
		g.pass(ctx, false)
		if g.cell.made != 1 || g.clientsWith(next) != 1 {
			t.Fatalf("made %d, clients with the successor %d", g.cell.made, g.clientsWith(next))
		}
	})

	t.Run("the copy's update conflicts", func(t *testing.T) {
		conflict := false
		g := newCredRig(t, created, interceptor.Funcs{Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if s, ok := obj.(*corev1.Secret); ok && s.Name == CredentialCopySecret("prod") && conflict {
				conflict = false
				return apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, s.Name, errors.New("the object has been modified"))
			}
			return cl.Update(ctx, obj, opts...)
		}})
		t.Cleanup(func() { g.r.forgetCredential(prodName) })
		_, rec := g.renewOnce(ctx)
		conflict = true
		g.now = rec.created.Add(61 * 24 * time.Hour)
		g.pass(ctx, false)
		if c := g.cond(); c.Reason != "RenewalFailing" || !strings.Contains(c.Message, "the object has been modified") {
			t.Fatalf("condition %+v", c)
		}
		g.now = g.now.Add(credentialRetryMin)
		g.pass(ctx, false)
		third, _ := g.cell.successor(rec.tok.ID)
		if g.cell.made != 2 || g.copied() != third || g.secret() != third {
			t.Fatalf("made %d; the Secrets hold the second successor: %v, %v", g.cell.made, g.copied() == third, g.secret() == third)
		}
	})
}

// P3-3: after a 401 the credential is read again in a minute, doubling to
// the usual ten; once the cell takes it again, back to every ten minutes.
func TestCredentialRecheckAfterARefusal(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	tok, _ := identitywire.ParseAPIToken(g.first)
	g.pass(ctx, false)
	g.cell.hidden[tok.ID] = true
	start := g.now.Add(credentialCheckEvery)
	reads := func(until time.Duration) []time.Duration {
		var at []time.Duration
		for d := time.Duration(0); d <= until; d += 30 * time.Second {
			g.now = start.Add(d)
			before := len(g.cell.callsNaming(tok.ID))
			g.pass(ctx, false)
			if len(g.cell.callsNaming(tok.ID)) != before {
				at = append(at, d)
			}
		}
		return at
	}
	got := reads(36 * time.Minute)
	want := []time.Duration{0, time.Minute, 3 * time.Minute, 7 * time.Minute, 15 * time.Minute, 25 * time.Minute, 35 * time.Minute}
	if len(got) != len(want) {
		t.Fatalf("reads at %v; want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("reads at %v; want %v", got, want)
		}
	}
	if c := g.cond(); c.Reason != "Refused" {
		t.Fatalf("condition %+v", c)
	}
	// The cell takes it again: Valid at the next read, then every ten.
	delete(g.cell.hidden, tok.ID)
	start = start.Add(36*time.Minute + 30*time.Second)
	got = reads(30 * time.Minute)
	if len(got) != 3 || got[0] != 8*time.Minute+30*time.Second || got[1] != got[0]+credentialCheckEvery || got[2] != got[1]+credentialCheckEvery {
		t.Fatalf("reads once taken again at %v", got)
	}
	if c := g.cond(); c.Status != metav1.ConditionTrue {
		t.Fatalf("condition once taken again %+v", c)
	}
}

// P3-4 (R17): the credential is read again every ten minutes, not later.
func TestCredentialReadEveryTenMinutes(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	tok, _ := identitywire.ParseAPIToken(g.first)
	start := g.now
	g.pass(ctx, false)
	g.now = start.Add(10*time.Minute - time.Second)
	g.pass(ctx, false)
	if n := len(g.cell.callsNaming(tok.ID)); n != 1 {
		t.Fatalf("%d reads before ten minutes; want 1", n)
	}
	g.now = start.Add(10 * time.Minute)
	g.pass(ctx, false)
	if n := len(g.cell.callsNaming(tok.ID)); n != 2 {
		t.Fatalf("%d reads at ten minutes; want 2", n)
	}
}

// P3-4 (R13): a whoami that names another principal is not this
// credential: the operator renews nothing and says nothing.
func TestCredentialWhoamiOfAnotherPrincipal(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	g.now = created.Add(61 * 24 * time.Hour)
	cred := Credentials{Token: g.first}
	api := badSelf{AerolAPI: g.r.API("https://api.cell-1.example/", cred), change: func(w *models.WhoAmI) { w.Principal.ID = "tok_another00000" }}
	g.r.reconcileCredentialRenewal(ctx, g.c, api, cred, credSource{}, false)
	if g.renewCalls() != 0 || meta.FindStatusCondition(g.c.Status.Conditions, CondEnrollmentCredential) != nil {
		t.Fatalf("renewals %d, conditions %+v; want nothing", g.renewCalls(), g.c.Status.Conditions)
	}
	noCredGauges(t)
}

// badSelf changes the cell's whoami answer.
type badSelf struct {
	AerolAPI
	change func(*models.WhoAmI)
}

func (b badSelf) Self(ctx context.Context) (models.WhoAmI, error) {
	w, err := b.AerolAPI.Self(ctx)
	if err == nil {
		b.change(&w)
	}
	return w, err
}

// P3-4 (R18): a pass that reads the old credential from a cache behind
// the renewal's write gets the same successor: told once, not twice.
func TestCredentialCacheBehindTellsTheRenewalOnce(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	g.now = created.Add(61 * 24 * time.Hour)
	g.pass(ctx, false)
	g.now = g.now.Add(time.Minute)
	cred := Credentials{Token: g.first} // the cache is behind
	g.r.reconcileCredentialRenewal(ctx, g.c, g.r.API("https://api.cell-1.example/", cred), cred, credSource{}, false)
	if g.cell.made != 1 {
		t.Fatalf("made %d", g.cell.made)
	}
	if ev := g.events(); len(ev) != 1 || !strings.Contains(ev[0], eventCredentialRenewed) {
		t.Fatalf("events %q; want one renewal", ev)
	}
}

// The writes' other paths: a copy the operator cannot make or read, a
// copy another process changed, a person's Secret it cannot read, and the
// trade's Secret of a cell that traded an enrollment token.
func TestCredentialWritePaths(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)

	t.Run("a copy it cannot make", func(t *testing.T) {
		g := newCredRig(t, created, interceptor.Funcs{})
		t.Cleanup(func() { g.r.forgetCredential(prodName) })
		g.r.Scheme = runtime.NewScheme() // no AerolCluster: no owner reference
		g.now = created.Add(61 * 24 * time.Hour)
		g.pass(ctx, false)
		if c := g.cond(); c.Reason != "RenewalFailing" || g.copied() != "" || g.secret() != g.first {
			t.Fatalf("condition %+v", c)
		}
	})

	t.Run("a copy it cannot read", func(t *testing.T) {
		g := newCredRig(t, created, interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if key.Name == CredentialCopySecret("prod") {
				return errors.New("the API server is away")
			}
			return cl.Get(ctx, key, obj, opts...)
		}})
		t.Cleanup(func() { g.r.forgetCredential(prodName) })
		g.now = created.Add(61 * 24 * time.Hour)
		g.pass(ctx, false)
		if c := g.cond(); c.Reason != "RenewalFailing" || !strings.Contains(c.Message, "reading the operator's copy") || g.secret() != g.first {
			t.Fatalf("condition %+v", c)
		}
	})

	t.Run("a copy another process changed", func(t *testing.T) {
		g := newCredRig(t, created, interceptor.Funcs{})
		t.Cleanup(func() { g.r.forgetCredential(prodName) })
		next, rec := g.renewOnce(ctx)
		fresh := g.cell.add("enrollment", g.now)
		g.put(CredentialCopySecret("prod"), fresh)
		g.now = rec.created.Add(61 * 24 * time.Hour)
		cred := Credentials{Token: next} // what this pass read before the change
		g.r.reconcileCredentialRenewal(ctx, g.c, g.r.API("https://api.cell-1.example/", cred), cred, credSource{copied: true}, false)
		if c := g.cond(); c.Reason != "RenewalFailing" || !strings.Contains(c.Message, errCredentialMoved.Error()) {
			t.Fatalf("condition %+v", c)
		}
		if g.copied() != fresh || g.secret() != next {
			t.Fatal("the renewal wrote over a copy it did not start from")
		}
	})

	t.Run("a person's Secret it cannot read", func(t *testing.T) {
		var failRead bool
		g := newCredRig(t, created, interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if key.Name == "enroll" && failRead {
				return errors.New("the API server is away")
			}
			return cl.Get(ctx, key, obj, opts...)
		}})
		t.Cleanup(func() { g.r.forgetCredential(prodName) })
		next, rec := g.renewOnce(ctx)
		failRead = true
		g.now = rec.created.Add(61 * 24 * time.Hour)
		cred := Credentials{Token: next}
		g.r.reconcileCredentialRenewal(ctx, g.c, g.r.API("https://api.cell-1.example/", cred), cred, credSource{copied: true}, false)
		failRead = false
		third, _ := g.cell.successor(rec.tok.ID)
		if g.copied() != third || g.secret() != next {
			t.Fatal("the copy lacks the successor, or the person's Secret changed")
		}
		if ev := g.events(); len(ev) != 2 || !strings.Contains(ev[1], eventCredentialMirrorFailed) || !strings.Contains(ev[1], "the API server is away") {
			t.Fatalf("events %q", ev)
		}
	})

	t.Run("the mirror leaves a person's credential", func(t *testing.T) {
		g := newCredRig(t, created, interceptor.Funcs{})
		fresh := g.cell.add("enrollment", created)
		g.put("enroll", fresh)
		c := renewalChain(t, 1)
		if err := g.r.mirrorCredential(ctx, g.c, c[1]); err != nil || g.secret() != fresh {
			t.Fatalf("the mirror wrote over a person's credential: %v", err)
		}
	})

	t.Run("the trade's Secret", func(t *testing.T) {
		failUpdate := false
		g := newCredRig(t, created, interceptor.Funcs{Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if failUpdate {
				return errors.New("etcd is away")
			}
			return cl.Update(ctx, obj, opts...)
		}})
		g.c.Spec.Orchestrator.Remote.EnrollmentTokenSecret = &corev1.LocalObjectReference{Name: "enroll-token"}
		c := renewalChain(t, 1)
		other := renewalChain(t, 0)[0]
		if _, err := g.r.writeCredential(ctx, g.c, c[0], c[1]); err == nil || !strings.Contains(err.Error(), "reading the credential Secret") {
			t.Fatalf("no trade's Secret: %v", err)
		}
		linked := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: EnrollmentCredentialSecret("prod"), Namespace: testNS},
			Data: map[string][]byte{EnrollmentTokenKey: []byte(c[1])}}
		if err := g.cl.Create(ctx, linked); err != nil {
			t.Fatal(err)
		}
		if mirrorErr, err := g.r.writeCredential(ctx, g.c, c[0], c[1]); mirrorErr != nil || err != nil {
			t.Fatalf("the successor there already: %v %v", mirrorErr, err)
		}
		g.put(EnrollmentCredentialSecret("prod"), other)
		if _, err := g.r.writeCredential(ctx, g.c, c[0], c[1]); !errors.Is(err, errCredentialMoved) {
			t.Fatalf("another credential there: %v", err)
		}
		g.put(EnrollmentCredentialSecret("prod"), c[0])
		failUpdate = true
		if _, err := g.r.writeCredential(ctx, g.c, c[0], c[1]); err == nil || !strings.Contains(err.Error(), "writing the credential Secret") {
			t.Fatalf("a failed write: %v", err)
		}
		if g.copied() != "" {
			t.Fatal("a cell that traded an enrollment token got a copy")
		}
	})
}

// P3-1: a cell that is no longer remote (its spec changed) has no
// credential to renew: the reconcile drops its gauges and memory, so no
// page fires for it.
func TestCredentialForgottenWhenNoLongerRemote(t *testing.T) {
	c := testCluster()
	r, _, _ := clusterRig(t, c)
	t.Cleanup(func() { r.forgetCredential(prodName) })
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	r.setCredentialGauges(c, created, created.Add(credLife))
	r.credMu.Lock()
	r.credMemoryLocked(c)
	r.credMu.Unlock()
	reconcileCluster(t, r)
	noCredGauges(t)
	r.credMu.Lock()
	defer r.credMu.Unlock()
	if len(r.credMem) != 0 {
		t.Fatalf("memory left: %v", r.credMem)
	}
}

// renewalChain is a credential and its successors' tokens, n of them.
func renewalChain(t *testing.T, n int) []string {
	t.Helper()
	cell := newFakeCell(time.Now, credLife)
	out := []string{cell.add("enrollment", time.Now())}
	for range n {
		id, ok := identitywire.RenewalTokenID(idOf(out[len(out)-1]))
		if !ok {
			t.Fatal("no successor id")
		}
		tok, err := identitywire.RenewedAPIToken(id, []byte("a mac of 32 bytes for the test.."))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, tok.Plaintext())
	}
	return out
}

func TestRenewedFrom(t *testing.T) {
	c := renewalChain(t, identitywire.RenewalChainMax+1)
	other := renewalChain(t, 0)[0]
	for name, tc := range map[string]struct {
		old, cur string
		want     bool
	}{
		"its successor":                 {c[0], c[1], true},
		"two renewals on":               {c[0], c[2], true},
		"the last renewal it looks at":  {c[0], c[identitywire.RenewalChainMax], true},
		"past the renewals it looks at": {c[0], c[identitywire.RenewalChainMax+1], false},
		"the wrong way":                 {c[1], c[0], false},
		"itself":                        {c[0], c[0], false},
		"another credential":            {other, c[1], false},
		"not a token":                   {"admin-token", c[1], false},
		"to not a token":                {c[0], "admin-token", false},
	} {
		if got := renewedFrom(tc.old, tc.cur); got != tc.want {
			t.Errorf("%s: renewedFrom = %v; want %v", name, got, tc.want)
		}
	}
	if tokenID("admin-token") != "" || tokenID(c[0]) != idOf(c[0]) {
		t.Fatal("tokenID")
	}
}

func TestChooseCredential(t *testing.T) {
	c := renewalChain(t, identitywire.RenewalChainMax+1)
	other := renewalChain(t, 0)[0]
	for name, tc := range map[string]struct {
		user, own, want string
		src             credSource
	}{
		"the same":                   {c[1], c[1], c[1], credSource{copied: true}},
		"none":                       {"", c[1], c[1], credSource{copied: true}},
		"one back":                   {c[1], c[2], c[2], credSource{copied: true, behind: true, userID: idOf(c[1])}},
		"two back":                   {c[0], c[2], c[2], credSource{copied: true, behind: true, userID: idOf(c[0])}},
		"a person's":                 {other, c[2], c[2], credSource{copied: true, candidate: true, userID: idOf(other), userHash: sha256.Sum256([]byte(other))}},
		"one on":                     {c[2], c[1], c[1], credSource{copied: true, candidate: true, userID: idOf(c[2]), userHash: sha256.Sum256([]byte(c[2]))}},
		"not a token":                {"admin-token", c[1], c[1], credSource{copied: true, candidate: true, userHash: sha256.Sum256([]byte("admin-token"))}},
		"the last renewal it knows":  {c[0], c[identitywire.RenewalChainMax], c[identitywire.RenewalChainMax], credSource{copied: true, behind: true, userID: idOf(c[0])}},
		"past the renewals it knows": {c[0], c[identitywire.RenewalChainMax+1], c[identitywire.RenewalChainMax+1], credSource{copied: true, candidate: true, userID: idOf(c[0]), userHash: sha256.Sum256([]byte(c[0]))}},
	} {
		tok, src := chooseCredential(tc.user, tc.own)
		tc.src.copyHash = sha256.Sum256([]byte(tc.own))
		if tok != tc.want || src != tc.src {
			t.Errorf("%s: %q %+v; want %q %+v", name, idOf(tok), src, idOf(tc.want), tc.src)
		}
	}
}

// The read: a copy stands in for a person's Secret that is gone; a cell
// that traded an enrollment token reads its trade's Secret, never a copy.
func TestRemoteCredentialReadsTheCopy(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	next, _ := g.renewOnce(ctx)
	if err := g.cl.Delete(ctx, enrollSecret("")); err != nil {
		t.Fatal(err)
	}
	cred, src, err := remoteCredential(ctx, g.cl, g.c)
	if err != nil || cred.Token != next || !src.copied {
		t.Fatalf("no person's Secret: the copy's %v, %+v, %v", cred.Token == next, src, err)
	}
	g.put(CredentialCopySecret("prod"), " ")
	if _, _, err := remoteCredential(ctx, g.cl, g.c); err == nil {
		t.Fatal("an empty copy and no person's Secret read as a credential")
	}

	g.c.Spec.Orchestrator.Remote.EnrollmentTokenSecret = &corev1.LocalObjectReference{Name: "enroll-token"}
	g.put(CredentialCopySecret("prod"), next)
	linked := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: EnrollmentCredentialSecret("prod"), Namespace: testNS},
		Data: map[string][]byte{EnrollmentTokenKey: []byte(g.first)}}
	if err := g.cl.Create(ctx, linked); err != nil {
		t.Fatal(err)
	}
	cred, src, err = remoteCredential(ctx, g.cl, g.c)
	if err != nil || cred.Token != g.first || src != (credSource{}) {
		t.Fatalf("enrollment mode read the copy: %v, %+v, %v", cred.Token == next, src, err)
	}
}
