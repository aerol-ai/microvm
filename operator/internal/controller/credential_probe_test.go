package controller

import (
	"context"
	"crypto/sha256"
	"net/http"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The operator takes a credential the copy does not know only once the
// cell takes it (tryCredential): never by where it sits in the renewal
// chain, which the ids follow only RenewalChainMax renewals back.

// renewChain renews the copy's credential n times from the rig's first
// one, each successor taking over (its first call revokes the one before).
// With sync, a GitOps tool puts the first credential back in the person's
// Secret after each renewal, as Argo CD's self-heal does. It answers the
// last successor and its record.
func (g *credRig) renewChain(ctx context.Context, n int, sync bool) (string, *cellToken) {
	g.t.Helper()
	cur, rec := g.first, g.cell.tokens[g.first]
	for k := 1; k <= n; k++ {
		g.now = rec.created.Add(61 * 24 * time.Hour)
		g.pass(ctx, false)
		next, nrec := g.cell.successor(rec.tok.ID)
		if nrec == nil || g.copied() != next {
			g.t.Fatalf("renewal %d: made %v, in the copy %v", k, nrec != nil, g.copied() == next)
		}
		g.now = g.now.Add(30 * time.Second)
		g.pass(ctx, false)
		if g.cell.takes(cur) || !g.cell.takes(next) {
			g.t.Fatalf("renewal %d: the old credential works %v, the successor %v", k, g.cell.takes(cur), g.cell.takes(next))
		}
		cur, rec = next, nrec
		if sync {
			g.put("enroll", g.first)
			g.now = g.now.Add(30 * time.Second)
			g.pass(ctx, false)
		}
	}
	return cur, rec
}

// whoamisAt runs a pass every 30 seconds for d and answers when, from
// the start, the cell was asked about the credential with id id.
func (g *credRig) whoamisAt(ctx context.Context, id string, d time.Duration) []time.Duration {
	g.t.Helper()
	var at []time.Duration
	start, n := g.now, len(g.cell.callsNaming(id))
	for g.now.Sub(start) <= d {
		g.pass(ctx, false)
		if calls := g.cell.callsNaming(id); len(calls) > n {
			for _, c := range calls[n:] {
				if c != "whoami "+id {
					g.t.Fatalf("a %q call with the person's credential", c)
				}
				at = append(at, g.now.Sub(start))
			}
			n = len(calls)
		}
		g.now = g.now.Add(30 * time.Second)
	}
	return at
}

// eventsWith are the events that hold s.
func eventsWith(events []string, s string) []string {
	var out []string
	for _, e := range events {
		if strings.Contains(e, s) {
			out = append(out, e)
		}
	}
	return out
}

// a56fb80's read of #2366: a GitOps tool that keeps the first credential
// in the person's Secret. Past RenewalChainMax renewals the ids no longer
// tie it to the copy's, so it looks like a person's new credential. The
// cell refuses it (it was revoked at the first renewal's first call), so
// the copy keeps the current one, the cell keeps its link, and the next
// renewal still goes through.
func TestCredentialGitOpsRevertPastTheRenewalsTheIDsFollow(t *testing.T) {
	ctx := context.Background()
	m := time.Minute
	wantAsks := map[bool][]time.Duration{
		false: {0, m, 3 * m, 7 * m, 15 * m, 31 * m, 63 * m, 123 * m},
		// Asked at renewal 33's sync and at renewal 34, 1 and then 2
		// minutes apart: the next waits are 4, 8, 16, 32 and 60 minutes.
		true: {m, 5 * m, 13 * m, 29 * m, 61 * m, 121 * m},
	}
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	for name, sync := range map[string]bool{"the tool at each sync": true, "the tool once, after the renewals": false} {
		t.Run(name, func(t *testing.T) {
			g := newCredRig(t, created, interceptor.Funcs{})
			t.Cleanup(func() { g.r.forgetCredential(prodName) })
			first, _ := identitywire.ParseAPIToken(g.first)
			n := identitywire.RenewalChainMax + 2
			cur, rec := g.renewChain(ctx, n, sync)
			if renewedFrom(g.first, cur) {
				t.Fatalf("after %d renewals the ids still tie the first credential to the copy's", n)
			}
			g.put("enroll", g.first)

			// Three hours of passes: the cell is asked about the first
			// credential at once, then 1, 2, 4, 8, 16 and 32 minutes after
			// the last ask, then hourly. A tool at each sync has had it
			// asked about since renewal 33, and the copy's credential has
			// changed since: the wait goes on from where it was.
			at := g.whoamisAt(ctx, first.ID, 3*time.Hour)
			if want := wantAsks[sync]; !equalDurations(at, want) {
				t.Fatalf("the cell was asked about the first credential at %v; want %v", at, want)
			}
			if g.copied() != cur || g.secret() != g.first {
				t.Fatalf("the copy holds the current credential %v; the person's Secret the tool's %v", g.copied() == cur, g.secret() == g.first)
			}
			if c := g.cond(); c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, rec.tok.ID) {
				t.Fatalf("condition %+v", c)
			}

			// The link holds: the next renewal goes through, from the copy.
			g.now = rec.created.Add(61 * 24 * time.Hour)
			g.pass(ctx, false)
			last, lrec := g.cell.successor(rec.tok.ID)
			if lrec == nil || g.copied() != last || g.secret() != g.first {
				t.Fatalf("the renewal after the revert: made %v, in the copy %v, the tool's Secret left %v", lrec != nil, g.copied() == last, g.secret() == g.first)
			}

			ev := g.events()
			if a := eventsWith(ev, eventCredentialAdopted); len(a) != 0 {
				t.Fatalf("the first credential was taken: %q", a)
			}
			if r := eventsWith(ev, "which the cell refuses"); len(r) != 1 || !strings.Contains(r[0], "Normal "+eventCredentialSecretBehind) || !strings.Contains(r[0], first.ID) || !strings.Contains(r[0], "Argo CD") {
				t.Fatalf("refusal notices %q; want one, naming the first credential and the GitOps tools", r)
			}
			noTokens(t, ev, g.first, cur, last)
		})
	}
}

func equalDurations(a, b []time.Duration) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A person's new credential the cell refuses at first (its servers do not
// have it yet): told once, asked about again after 1, 2, 4 and 8 minutes,
// and taken once the cell takes it.
func TestCredentialAskedAgainUntilTheCellTakesIt(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	next, _ := g.renewOnce(ctx)
	fresh := g.cell.add("enrollment", g.now)
	id := idOf(fresh)
	g.cell.mu.Lock()
	g.cell.hidden[id] = true
	g.cell.mu.Unlock()
	g.put("enroll", fresh)

	at := g.whoamisAt(ctx, id, 20*time.Minute)
	if !equalDurations(at, []time.Duration{0, time.Minute, 3 * time.Minute, 7 * time.Minute, 15 * time.Minute}) {
		t.Fatalf("asked at %v", at)
	}
	if g.copied() != next {
		t.Fatal("the copy took a credential the cell refused")
	}
	ev := g.events()
	if len(ev) != 1 || !strings.Contains(ev[0], "which the cell refuses") || !strings.Contains(ev[0], id) {
		t.Fatalf("events %q; want one refusal notice", ev)
	}

	g.cell.mu.Lock()
	delete(g.cell.hidden, id)
	g.cell.mu.Unlock()
	if at := g.whoamisAt(ctx, id, 11*time.Minute); len(at) == 0 || at[0] != 10*time.Minute+30*time.Second || g.copied() != fresh {
		t.Fatalf("once the cell takes it: asked at %v, in the copy %v", at, g.copied() == fresh)
	}
	if ev := g.events(); len(ev) != 1 || !strings.Contains(ev[0], "Normal "+eventCredentialAdopted) {
		t.Fatalf("events %q; want one adoption", ev)
	}
	noTokens(t, ev, fresh, next)
}

// failSelf answers every whoami with err.
type failSelf struct {
	AerolAPI
	err error
}

func (f failSelf) Self(context.Context) (models.WhoAmI, error) { return models.WhoAmI{}, f.err }

// clientAsksAt runs a pass every 30 seconds for d and answers when, from
// the start, a client was made with tok: each is one ask, while the copy
// does not hold tok.
func (g *credRig) clientAsksAt(ctx context.Context, tok string, d time.Duration) []time.Duration {
	g.t.Helper()
	var at []time.Duration
	start, n := g.now, g.clientsWith(tok)
	for g.now.Sub(start) <= d {
		g.pass(ctx, false)
		for ; n < g.clientsWith(tok); n++ {
			at = append(at, g.now.Sub(start))
		}
		g.now = g.now.Add(30 * time.Second)
	}
	return at
}

// P3-B of a56fb80's review: a whoami that fails but for a 401 (the cell
// down, a timeout) says nothing of the credential. Nothing is told or
// written, and the cell is asked again after the same wait as for a
// refusal, not at every pass.
func TestCredentialAskFailsWaitsToo(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	next, _ := g.renewOnce(ctx)
	fresh := g.cell.add("enrollment", g.now)
	g.put("enroll", fresh)
	down := true
	g.r.API = func(base string, cred Credentials) AerolAPI {
		a := g.api.factory(base, cred)
		if down && cred.Token == fresh {
			return failSelf{AerolAPI: a, err: &aerolapi.Error{Status: http.StatusServiceUnavailable, Reason: "unavailable"}}
		}
		return a
	}
	m := time.Minute
	if at := g.clientAsksAt(ctx, fresh, 4*m); !equalDurations(at, []time.Duration{0, m, 3 * m}) || g.copied() != next {
		t.Fatalf("with the cell down: asked at %v; the copy took it %v", at, g.copied() == fresh)
	}
	if ev := g.events(); len(ev) != 0 {
		t.Fatalf("events %q; want none", ev)
	}
	down = false
	if at := g.clientAsksAt(ctx, fresh, 3*m); len(at) == 0 || at[0] != 2*m+30*time.Second || g.copied() != fresh {
		t.Fatalf("once the cell answers: asked at %v; the copy took it %v", at, g.copied() == fresh)
	}
}

// P3-A of a56fb80's review: a credential the cell takes, but not as an
// enrollment API token that ends (an admin or read-only token pasted in
// git, a token of no end, a whoami of another principal, another kind of
// principal), is not what the operator renews. The copy keeps the
// enrollment credential; one Warning names the kind and the role, never
// the token; and the cell is asked again only after the wait.
func TestCredentialAnotherKindNotTaken(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		role   string
		change func(*models.WhoAmI)
		want   []string
	}{
		"an admin token":     {role: "admin", want: []string{"kind token", "role admin", "and it ends"}},
		"a read-only token":  {role: "viewer", want: []string{"kind token", "role viewer"}},
		"a token of no end":  {role: "enrollment", change: func(w *models.WhoAmI) { w.ExpiresAt = nil }, want: []string{"role enrollment", "it never ends"}},
		"another principal":  {role: "enrollment", change: func(w *models.WhoAmI) { w.Principal.ID = "tok_another00000" }, want: []string{"principal tok_another00000"}},
		"the server's token": {role: "admin", change: func(w *models.WhoAmI) { w.Principal.Kind, w.Principal.ID = "operator", "operator" }, want: []string{"kind operator"}},
		"a person's sign-in": {role: "enrollment", change: func(w *models.WhoAmI) { w.Principal.Kind = "oidc" }, want: []string{"kind oidc"}},
	} {
		t.Run(name, func(t *testing.T) {
			g := newCredRig(t, created, interceptor.Funcs{})
			t.Cleanup(func() { g.r.forgetCredential(prodName) })
			next, rec := g.renewOnce(ctx)
			other := g.cell.add(tc.role, g.now)
			if tc.change != nil {
				g.r.API = func(base string, cred Credentials) AerolAPI {
					a := g.api.factory(base, cred)
					if cred.Token == other {
						return badSelf{AerolAPI: a, change: tc.change}
					}
					return a
				}
			}
			g.put("enroll", other)
			m := time.Minute
			if at := g.clientAsksAt(ctx, other, 4*m); !equalDurations(at, []time.Duration{0, m, 3 * m}) {
				t.Fatalf("asked at %v", at)
			}
			if g.copied() != next || g.secret() != other {
				t.Fatalf("the copy took it %v; the person's Secret left %v", g.copied() == other, g.secret() == other)
			}
			if c := g.cond(); c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, rec.tok.ID) {
				t.Fatalf("condition %+v", c)
			}
			ev := g.events()
			if len(ev) != 1 || !strings.Contains(ev[0], "Warning "+eventCredentialRejected) || !strings.Contains(ev[0], idOf(other)) {
				t.Fatalf("events %q; want one %s", ev, eventCredentialRejected)
			}
			for _, w := range tc.want {
				if !strings.Contains(ev[0], w) {
					t.Fatalf("event %q; want %q in it", ev[0], w)
				}
			}
			noTokens(t, ev, other, next)
		})
	}
}

// The runbook's fix for a refused credential: the cell revoked the copy's,
// and a person puts a new one in their Secret. The pass that reads it got
// a 401 with the copy's, and asks about the person's all the same.
func TestCredentialCopyRefusedAPersonsNewOneTaken(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	next, _ := g.renewOnce(ctx)
	g.cell.mu.Lock()
	delete(g.cell.tokens, next)
	g.cell.mu.Unlock()
	g.now = g.now.Add(credentialCheckEvery)
	g.pass(ctx, true)
	if c := g.cond(); c.Reason != "Refused" {
		t.Fatalf("condition with the copy's revoked %+v", c)
	}

	fresh := g.cell.add("enrollment", g.now)
	g.put("enroll", fresh)
	g.now = g.now.Add(time.Minute)
	g.pass(ctx, true)
	if g.copied() != fresh {
		t.Fatal("the person's new credential was not taken while the copy's is refused")
	}
	g.now = g.now.Add(time.Minute)
	g.pass(ctx, false)
	if c := g.cond(); c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, idOf(fresh)) {
		t.Fatalf("condition with the new credential %+v", c)
	}
}

// The lab's case: a copy that holds an admin token, not an API token, has
// nothing to renew, and still takes a credential a person puts in their
// Secret.
func TestCredentialCopyOfAnAdminTokenTakesAPersonsCredential(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	g.renewOnce(ctx)
	g.put(CredentialCopySecret("prod"), "admin-token")
	fresh := g.cell.add("enrollment", g.now)
	g.put("enroll", fresh)
	g.now = g.now.Add(time.Minute)
	g.pass(ctx, false)
	if g.copied() != fresh {
		t.Fatal("a copy of an admin token never takes a person's credential")
	}
	noCredGauges(t)
}

// A person's Secret that changed since the pass read it: the cell is asked
// about nothing; the next pass reads it again.
func TestCredentialAskReadsThePersonsSecretAgain(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	next, _ := g.renewOnce(ctx)
	clients := len(g.api.clients)
	src := credSource{copied: true, candidate: true, userID: "tok_other0000000", userHash: sha256.Sum256([]byte("what the pass read")), copyHash: sha256.Sum256([]byte(next))}
	g.r.tryCredential(ctx, g.c, Credentials{Token: next}, src, &credMemory{}, g.now)
	if err := g.cl.Delete(ctx, enrollSecret("")); err != nil {
		t.Fatal(err)
	}
	g.r.tryCredential(ctx, g.c, Credentials{Token: next}, src, &credMemory{}, g.now)
	if len(g.api.clients) != clients || g.copied() != next {
		t.Fatalf("asked the cell %d times about a credential no longer in the Secret", len(g.api.clients)-clients)
	}
}

// Not an API token in the person's Secret (a lab's admin token the cell
// does not have): it has no id, so the notice names none, and never the
// token.
func TestCredentialRefusedNotAToken(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	next, _ := g.renewOnce(ctx)
	g.put("enroll", "an-old-admin-token")
	g.now = g.now.Add(time.Minute)
	g.pass(ctx, false)
	ev := g.events()
	if g.copied() != next || len(ev) != 1 || !strings.Contains(ev[0], "(not an API token), which the cell refuses") {
		t.Fatalf("the copy kept %v; events %q", g.copied() == next, ev)
	}
	noTokens(t, ev, "an-old-admin-token", next)
}

// Two operator processes (a leader change) that read the same person's
// credential: both ask, one writes the copy, and only that one tells it.
func TestCredentialAdoptedByOneWriter(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	updates := 0
	g := newCredRig(t, created, interceptor.Funcs{Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
		if obj.GetName() == CredentialCopySecret("prod") {
			updates++
		}
		return cl.Update(ctx, obj, opts...)
	}})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	g.renewOnce(ctx)
	fresh := g.cell.add("enrollment", g.now)
	g.put("enroll", fresh)
	g.now = g.now.Add(time.Minute)
	cred, src, err := remoteCredential(ctx, g.r.apiReader(), g.c)
	if err != nil || !src.candidate {
		t.Fatalf("read %+v, %v", src, err)
	}
	other := g.reconciler()
	was := updates
	for _, r := range []*ClusterReconciler{g.r, other} {
		r.reconcileCredentialRenewal(ctx, g.c, r.API("https://api.cell-1.example/", cred), cred, src, false)
	}
	if g.copied() != fresh || updates-was != 1 {
		t.Fatalf("the copy holds it %v after %d writes; want 1", g.copied() == fresh, updates-was)
	}
	if a := eventsWith(g.events(), eventCredentialAdopted); len(a) != 1 {
		t.Fatalf("adoption events %q; want one", a)
	}
}

// The wait is the credential's: another credential in the person's
// Secret is asked about at once, and its wait starts again at a minute.
func TestCredentialAskWaitIsPerCredential(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	g.renewOnce(ctx)
	m := time.Minute
	for i := range 2 {
		stray := renewalChain(t, 0)[0] // another cell's: this one refuses it
		g.put("enroll", stray)
		if at := g.whoamisAt(ctx, idOf(stray), 4*m); !equalDurations(at, []time.Duration{0, m, 3 * m}) {
			t.Fatalf("credential %d asked about at %v", i+1, at)
		}
	}
}

// A pass that reads the copy's old credential from a cache behind a
// renewal starts the copy's memory again, but not the wait on the
// person's: the cell is not asked about it again before its time.
func TestCredentialAskWaitOutlastsACacheBehind(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	g.renewOnce(ctx)
	stray := renewalChain(t, 0)[0]
	g.put("enroll", stray)
	g.now = g.now.Add(time.Minute)
	cred, src, err := remoteCredential(ctx, g.r.apiReader(), g.c)
	if err != nil || !src.candidate {
		t.Fatalf("read %+v, %v", src, err)
	}
	g.pass(ctx, false)
	behind := Credentials{Token: g.first}
	for _, c := range []Credentials{behind, cred, behind} {
		g.now = g.now.Add(15 * time.Second)
		g.r.reconcileCredentialRenewal(ctx, g.c, g.r.API("https://api.cell-1.example/", c), c, src, false)
	}
	if n := g.clientsWith(stray); n != 1 {
		t.Fatalf("the cell was asked about the person's credential %d times in 45 seconds; want once", n)
	}
}
