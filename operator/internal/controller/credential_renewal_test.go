package controller

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/log"
	crzap "sigs.k8s.io/controller-runtime/pkg/log/zap"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
)

// credLife is the enrollment credential's life in these tests: 2/3 of it
// is 60 days.
const credLife = 90 * 24 * time.Hour

// credRig is one remote cell's operator and the control cell it calls,
// for the renewal step alone: pass is what a reconcile does for it.
type credRig struct {
	t    *testing.T
	r    *ClusterReconciler
	api  *fakeAPI
	cl   client.Client
	cell *fakeCell
	c    *v1.AerolCluster
	rec  *record.FakeRecorder
	now  time.Time
	// first is the credential the Secret started with.
	first string
}

// newCredRig: a remote cell whose Secret holds a fresh enrollment
// credential made at created; the clock starts an hour later. funcs
// intercept the operator's client calls.
func newCredRig(t *testing.T, created time.Time, funcs interceptor.Funcs) *credRig {
	t.Helper()
	g := &credRig{t: t, now: created.Add(time.Hour)}
	g.cell = newFakeCell(func() time.Time { return g.now }, credLife)
	g.first = g.cell.add("enrollment", created)
	g.c = remoteCluster()
	g.cl = newFakeClientWith(t, funcs, g.c, enrollSecret(g.first))
	g.api = newFakeAPI()
	g.api.cell = g.cell
	// Room for an event on every pass of the longest test (240 passes): a
	// full FakeRecorder blocks the reconcile, so an event sent each pass
	// would hang the test instead of failing its event count.
	g.rec = record.NewFakeRecorder(10000)
	g.r = g.reconciler()
	return g
}

// reconciler is a new operator process on the rig's client: no memory.
func (g *credRig) reconciler() *ClusterReconciler {
	return &ClusterReconciler{Client: g.cl, Scheme: g.cl.Scheme(), Recorder: g.rec, API: g.api.factory,
		Now: func() time.Time { return g.now }}
}

// secret is the credential in the person's Secret now.
func (g *credRig) secret() string {
	g.t.Helper()
	return g.secretNamed("enroll")
}

// copied is the credential in the operator's copy now, "" without one.
func (g *credRig) copied() string {
	g.t.Helper()
	var s corev1.Secret
	err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: CredentialCopySecret("prod")}, &s)
	if apierrors.IsNotFound(err) {
		return ""
	}
	if err != nil {
		g.t.Fatal(err)
	}
	return string(s.Data[EnrollmentTokenKey])
}

func (g *credRig) secretNamed(name string) string {
	g.t.Helper()
	var s corev1.Secret
	if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: name}, &s); err != nil {
		g.t.Fatal(err)
	}
	return string(s.Data[EnrollmentTokenKey])
}

// put writes tok in Secret name, as a person or a GitOps tool does.
func (g *credRig) put(name, tok string) {
	g.t.Helper()
	ctx := context.Background()
	var s corev1.Secret
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: name}, &s); err != nil {
		g.t.Fatal(err)
	}
	s.Data[EnrollmentTokenKey] = []byte(tok)
	if err := g.cl.Update(ctx, &s); err != nil {
		g.t.Fatal(err)
	}
}

// pass runs the renewal step as a reconcile does: the credential read as
// the reconcile reads it (the operator's copy or the person's Secret), a
// client bound to it.
func (g *credRig) pass(ctx context.Context, unauthorized bool) {
	g.t.Helper()
	cred, src, err := remoteCredential(ctx, g.r.apiReader(), g.c)
	if err != nil {
		g.t.Fatal(err)
	}
	g.r.reconcileCredentialRenewal(ctx, g.c, g.r.API("https://api.cell-1.example/", cred), cred, src, unauthorized)
}

// cond is the cluster's credential condition, which must be there.
func (g *credRig) cond() metav1.Condition {
	g.t.Helper()
	c := meta.FindStatusCondition(g.c.Status.Conditions, CondEnrollmentCredential)
	if c == nil {
		g.t.Fatalf("no %s condition: %+v", CondEnrollmentCredential, g.c.Status.Conditions)
	}
	return *c
}

// events drains the events sent so far.
func (g *credRig) events() []string {
	var out []string
	for {
		select {
		case e := <-g.rec.Events:
			out = append(out, e)
		default:
			return out
		}
	}
}

// renewCalls counts the cell's renewal calls.
func (g *credRig) renewCalls() int {
	g.cell.mu.Lock()
	defer g.cell.mu.Unlock()
	n := 0
	for _, c := range g.cell.calls {
		if strings.HasPrefix(c, "renew ") {
			n++
		}
	}
	return n
}

// clientsWith counts the clients the operator made with token.
func (g *credRig) clientsWith(token string) int {
	g.api.mu.Lock()
	defer g.api.mu.Unlock()
	n := 0
	for _, c := range g.api.clients {
		if c.cred.Token == token {
			n++
		}
	}
	return n
}

// credGauge is vec's value for the test cluster, if it is there.
func credGauge(t *testing.T, vec *prometheus.GaugeVec) (float64, bool) {
	t.Helper()
	ch := make(chan prometheus.Metric, 100)
	vec.Collect(ch)
	close(ch)
	for m := range ch {
		var d dto.Metric
		if err := m.Write(&d); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, l := range d.GetLabel() {
			got[l.GetName()] = l.GetValue()
		}
		if got["aerolcluster_namespace"] == testNS && got["aerolcluster"] == "prod" {
			return d.GetGauge().GetValue(), true
		}
	}
	return 0, false
}

// noCredGauges: neither credential gauge is there for the test cluster.
func noCredGauges(t *testing.T) {
	t.Helper()
	if _, ok := credGauge(t, credentialExpires); ok {
		t.Fatal("an expires gauge for a credential the operator does not renew")
	}
	if _, ok := credGauge(t, credentialCreated); ok {
		t.Fatal("a created gauge for a credential the operator does not renew")
	}
}

func wantGauge(t *testing.T, vec *prometheus.GaugeVec, name string, at time.Time) {
	t.Helper()
	if v, ok := credGauge(t, vec); !ok || v != float64(at.Unix()) {
		t.Fatalf("%s = %v (there: %v); want %s", name, time.Unix(int64(v), 0).UTC(), ok, at.UTC())
	}
}

// The renewal of #2300: nothing before 2/3 of the life the cell gave; at
// 2/3 one renewal, its successor written in the Secret and used by no call
// in that pass; the next pass's call with it is its first use, which
// revokes the old credential and reads the successor's times from the
// cell (here a life the cell made shorter since), and the next renewal
// follows those times, not a guess.
func TestCredentialRenewsAtTwoThirds(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	tok, _ := identitywire.ParseAPIToken(g.first)

	g.pass(ctx, false)
	if c := g.cond(); c.Status != metav1.ConditionTrue || c.Reason != "Valid" || !strings.Contains(c.Message, tok.ID) ||
		!strings.Contains(c.Message, created.Add(credLife).Format(time.RFC3339)) || !strings.Contains(c.Message, created.Add(60*24*time.Hour).Format(time.RFC3339)) {
		t.Fatalf("condition %+v", c)
	}
	wantGauge(t, credentialExpires, "expires", created.Add(credLife))
	wantGauge(t, credentialCreated, "created", created)

	// A second before 2/3: still nothing, though read again (10 minutes on).
	g.now = created.Add(60*24*time.Hour - time.Second)
	g.pass(ctx, false)
	if g.renewCalls() != 0 || len(g.cell.callsNaming(tok.ID)) != 2 {
		t.Fatalf("calls before 2/3: %v", g.cell.calls)
	}

	// At 2/3: renewed, written, unused.
	g.now = created.Add(60 * 24 * time.Hour)
	g.cell.life = 30 * 24 * time.Hour
	g.pass(ctx, false)
	next, rec := g.cell.successor(tok.ID)
	if rec == nil || g.cell.made != 1 || g.secret() != next {
		t.Fatalf("after the renewal: made %d, the Secret holds the successor: %v", g.cell.made, g.secret() == next)
	}
	if g.clientsWith(next) != 0 || !g.cell.takes(g.first) {
		t.Fatal("the successor was used in the pass that wrote it, or the old credential stopped working before its first use")
	}
	if ev := g.events(); len(ev) != 1 || !strings.Contains(ev[0], "Normal "+eventCredentialRenewed) || !strings.Contains(ev[0], rec.tok.ID) {
		t.Fatalf("events %q", ev)
	}

	// The cell shortens the successor's life before its first use: the
	// operator goes by what the cell says, not by the answer it had.
	g.cell.mu.Lock()
	rec.expires = rec.created.Add(21 * 24 * time.Hour)
	g.cell.mu.Unlock()
	g.now = g.now.Add(30 * time.Second)
	g.pass(ctx, false)
	if g.cell.takes(g.first) || g.clientsWith(next) != 1 {
		t.Fatal("the successor's first use did not revoke the old credential, or the next pass did not use it")
	}
	wantGauge(t, credentialExpires, "the successor's expires", rec.created.Add(21*24*time.Hour))
	wantGauge(t, credentialCreated, "the successor's created", rec.created)
	if c := g.cond(); c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, rec.tok.ID) {
		t.Fatalf("condition after the renewal %+v", c)
	}

	// Its 2/3 is 14 days on: not before, then once.
	g.now = rec.created.Add(14*24*time.Hour - time.Minute)
	g.pass(ctx, false)
	if g.cell.made != 1 {
		t.Fatal("renewed before the successor's 2/3")
	}
	g.now = rec.created.Add(14 * 24 * time.Hour)
	g.pass(ctx, false)
	if g.cell.made != 2 {
		t.Fatalf("the successor not renewed at its 2/3: made %d", g.cell.made)
	}
	third, _ := g.cell.successor(rec.tok.ID)
	if third == "" || g.secret() != third {
		t.Fatal("the second successor is not in the Secret")
	}
}

// A crash between the cell's answer and the Secret write (here the write
// fails, then the operator starts again with no memory) is safe: the old
// credential still works, the retry gets the same successor, and the cell
// holds one.
func TestCredentialRenewalCrashBeforeTheWrite(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	failWrites := true
	failing := func(obj client.Object) bool {
		mu.Lock()
		defer mu.Unlock()
		_, ok := obj.(*corev1.Secret)
		return ok && failWrites
	}
	g := newCredRig(t, created, interceptor.Funcs{
		Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if failing(obj) {
				return errors.New("etcd is away")
			}
			return cl.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if failing(obj) {
				return errors.New("etcd is away")
			}
			return cl.Update(ctx, obj, opts...)
		}})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	tok, _ := identitywire.ParseAPIToken(g.first)

	g.now = created.Add(61 * 24 * time.Hour)
	g.pass(ctx, false)
	answered, _ := g.cell.successor(tok.ID)
	if answered == "" || g.secret() != g.first || g.copied() != "" {
		t.Fatal("the cell made no successor, or the failed write changed a Secret")
	}
	if c := g.cond(); c.Status != metav1.ConditionFalse || c.Reason != "RenewalFailing" || !strings.Contains(c.Message, "etcd is away") {
		t.Fatalf("condition %+v", c)
	}

	// The operator starts again with no memory; the Secret takes writes.
	mu.Lock()
	failWrites = false
	mu.Unlock()
	g.r = g.reconciler()
	g.now = g.now.Add(2 * time.Minute)
	g.pass(ctx, false)
	if g.secret() != answered || g.copied() != answered || g.cell.made != 1 {
		t.Fatalf("after the retry: the Secrets hold the first answer: %v, %v; the cell made %d", g.secret() == answered, g.copied() == answered, g.cell.made)
	}
	if g.clientsWith(answered) != 0 || !g.cell.takes(g.first) {
		t.Fatal("the successor was used before the pass after its write")
	}
}

// A renewal the control plane refuses (the seam's codes) sets the
// condition with the code and backs off: 1 minute, doubling to an hour,
// never a try a pass; one event for the refusal. Once allowed, it renews.
func TestCredentialRenewalRefusedBacksOff(t *testing.T) {
	for _, code := range refusedRenewal {
		t.Run(code, func(t *testing.T) {
			ctx := context.Background()
			created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
			g := newCredRig(t, created, interceptor.Funcs{})
			t.Cleanup(func() { g.r.forgetCredential(prodName) })
			g.cell.renewErr = &aerolapi.Error{Status: http.StatusForbidden, Code: code, Reason: "refused for the test"}
			start := created.Add(61 * 24 * time.Hour)
			g.now = start
			var at []time.Duration
			for i := 0; i < 2*60*2; i++ { // two hours of 30-second passes
				before := g.renewCalls()
				g.pass(ctx, false)
				if g.renewCalls() != before {
					at = append(at, g.now.Sub(start))
				}
				g.now = g.now.Add(30 * time.Second)
			}
			// Waits of 1, 2, 4, 8, 16 and 32 minutes; the next is the hour
			// (capped), past the two hours.
			want := []time.Duration{0, time.Minute, 3 * time.Minute, 7 * time.Minute, 15 * time.Minute, 31 * time.Minute, 63 * time.Minute}
			if len(at) != len(want) {
				t.Fatalf("renewal calls at %v; want %v", at, want)
			}
			for i := range want {
				if at[i] != want[i] {
					t.Fatalf("renewal calls at %v; want %v", at, want)
				}
			}
			c := g.cond()
			if c.Status != metav1.ConditionFalse || c.Reason != "RenewalRefused" || !strings.Contains(c.Message, code) {
				t.Fatalf("condition %+v", c)
			}
			if ev := g.events(); len(ev) != 1 || !strings.Contains(ev[0], "Warning "+eventCredentialRenewalRefused) || !strings.Contains(ev[0], code) {
				t.Fatalf("events %q; want one refusal", ev)
			}
			// Allowed again: the next try, an hour on, renews.
			g.cell.renewErr = nil
			g.now = start.Add(63*time.Minute + time.Hour)
			g.pass(ctx, false)
			if g.cell.made != 1 {
				t.Fatalf("not renewed once allowed: made %d", g.cell.made)
			}
			g.now = g.now.Add(time.Minute)
			g.pass(ctx, false)
			if c := g.cond(); c.Status != metav1.ConditionTrue {
				t.Fatalf("condition once renewed %+v", c)
			}
		})
	}
}

// A credential the cell refuses (401) is False "Refused", names where a
// new one goes, sets the end gauge to the refusal so the page fires, and
// tells it once; a new credential a person puts in the Secret starts
// again.
func TestCredentialRefusedByTheCell(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	tok, _ := identitywire.ParseAPIToken(g.first)
	g.pass(ctx, false)
	g.cell.hidden[tok.ID] = true
	g.now = g.now.Add(time.Minute)
	refused := g.now
	g.pass(ctx, true)
	g.now = g.now.Add(time.Minute)
	g.pass(ctx, true)
	c := g.cond()
	if c.Status != metav1.ConditionFalse || c.Reason != "Refused" || !strings.Contains(c.Message, tok.ID) || !strings.Contains(c.Message, `Secret enroll under key "token"`) {
		t.Fatalf("condition %+v", c)
	}
	wantGauge(t, credentialExpires, "expires after a refusal", refused)
	if ev := g.events(); len(ev) != 1 || !strings.Contains(ev[0], "Warning "+eventCredentialRefused) {
		t.Fatalf("events %q; want one", ev)
	}
	if g.renewCalls() != 0 {
		t.Fatal("renewed a refused credential")
	}

	// A person puts a new one in.
	fresh := g.cell.add("enrollment", g.now)
	var s corev1.Secret
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "enroll"}, &s); err != nil {
		t.Fatal(err)
	}
	s.Data[EnrollmentTokenKey] = []byte(fresh)
	if err := g.cl.Update(ctx, &s); err != nil {
		t.Fatal(err)
	}
	g.now = g.now.Add(time.Minute)
	g.pass(ctx, false)
	if c := g.cond(); c.Status != metav1.ConditionTrue {
		t.Fatalf("condition with the new credential %+v", c)
	}
	wantGauge(t, credentialExpires, "the new credential's expires", g.now.Add(-time.Minute).Add(credLife))
}

// Just after a renewal a 401 for the successor is a server not caught up
// (2 minutes); after that it is a refusal.
func TestCredentialSettles(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	tok, _ := identitywire.ParseAPIToken(g.first)
	g.now = created.Add(61 * 24 * time.Hour)
	g.pass(ctx, false)
	_, rec := g.cell.successor(tok.ID)
	g.cell.hidden[rec.tok.ID] = true
	for _, d := range []time.Duration{30 * time.Second, 90 * time.Second} {
		g.now = created.Add(61*24*time.Hour + d)
		g.pass(ctx, true)
		if c := g.cond(); c.Status != metav1.ConditionTrue {
			t.Fatalf("%v after the renewal: %+v; want it still settling", d, c)
		}
	}
	g.now = created.Add(61*24*time.Hour + 2*time.Minute)
	g.pass(ctx, true)
	if c := g.cond(); c.Reason != "Refused" || !strings.Contains(c.Message, rec.tok.ID) {
		t.Fatalf("2 minutes after the renewal: %+v; want Refused", c)
	}
}

// A cell older than created_at: the operator cannot know 2/3 of the life,
// so it never renews, says so (Unknown, CannotRenew), and still exports
// the end.
func TestCredentialCannotRenewWithoutItsBirth(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	t.Cleanup(func() { g.r.forgetCredential(prodName) })
	g.cell.noCreated = true
	g.now = created.Add(80 * 24 * time.Hour)
	g.pass(ctx, false)
	if c := g.cond(); c.Status != metav1.ConditionUnknown || c.Reason != "CannotRenew" {
		t.Fatalf("condition %+v", c)
	}
	wantGauge(t, credentialExpires, "expires", created.Add(credLife))
	if _, ok := credGauge(t, credentialCreated); ok || g.renewCalls() != 0 {
		t.Fatal("a created gauge without a creation time, or a renewal")
	}
}

// A cell from before the renewal routes (404 on whoami): the operator
// tries again next pass and touches nothing.
func TestCredentialCellWithoutTheRoutes(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	g.api.cell = nil
	var buf syncLog
	ctx = log.IntoContext(ctx, crzap.New(crzap.WriteTo(&buf)))
	g.pass(ctx, false)
	g.pass(ctx, false)
	if meta.FindStatusCondition(g.c.Status.Conditions, CondEnrollmentCredential) != nil || strings.Count(buf.String(), "reading the enrollment credential from the cell failed") != 2 {
		t.Fatalf("conditions %+v; log:\n%s", g.c.Status.Conditions, buf.String())
	}
}

// What the renewal leaves alone: a Secret a person changed meanwhile, an
// answer that is not the successor, a credential that is not an
// enrollment API token, and a cell that is not remote.
func TestCredentialRenewalLeavesAlone(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)

	t.Run("a Secret a person changed", func(t *testing.T) {
		g := newCredRig(t, created, interceptor.Funcs{})
		t.Cleanup(func() { g.r.forgetCredential(prodName) })
		theirs := g.cell.add("enrollment", created)
		var s corev1.Secret
		if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "enroll"}, &s); err != nil {
			t.Fatal(err)
		}
		s.Data[EnrollmentTokenKey] = []byte(theirs)
		if err := g.cl.Update(ctx, &s); err != nil {
			t.Fatal(err)
		}
		g.now = created.Add(61 * 24 * time.Hour)
		cred := Credentials{Token: g.first} // what this pass read, before the person
		g.r.reconcileCredentialRenewal(ctx, g.c, g.r.API("https://api.cell-1.example/", cred), cred, credSource{}, false)
		if g.secret() != theirs {
			t.Fatal("the operator wrote over a credential a person put in the Secret")
		}
		if c := g.cond(); c.Reason != "RenewalFailing" || !strings.Contains(c.Message, errCredentialMoved.Error()) {
			t.Fatalf("condition %+v", c)
		}
	})

	t.Run("answers that are not the successor", func(t *testing.T) {
		for name, bad := range map[string]func(*aerolapi.CreatedAPIToken, string){
			"another id":           func(a *aerolapi.CreatedAPIToken, _ string) { a.ID = "tok_000000000000" },
			"another token":        func(a *aerolapi.CreatedAPIToken, other string) { a.Token = other },
			"another credential":   func(a *aerolapi.CreatedAPIToken, other string) { a.Token, a.ID = other, tokenID(other) },
			"not a token":          func(a *aerolapi.CreatedAPIToken, _ string) { a.Token = "admin-token" },
			"another role":         func(a *aerolapi.CreatedAPIToken, _ string) { a.Role = "admin" },
			"an end that has gone": func(a *aerolapi.CreatedAPIToken, _ string) { a.ExpiresAt = a.CreatedAt.Add(-time.Hour) },
		} {
			t.Run(name, func(t *testing.T) {
				g := newCredRig(t, created, interceptor.Funcs{})
				t.Cleanup(func() { g.r.forgetCredential(prodName) })
				other := g.cell.add("enrollment", created)
				g.now = created.Add(61 * 24 * time.Hour)
				cred := Credentials{Token: g.first}
				api := badRenewal{AerolAPI: g.r.API("https://api.cell-1.example/", cred), change: func(a *aerolapi.CreatedAPIToken) { bad(a, other) }}
				g.r.reconcileCredentialRenewal(ctx, g.c, api, cred, credSource{}, false)
				if g.secret() != g.first || g.copied() != "" {
					t.Fatal("a wrong answer was written")
				}
				if c := g.cond(); c.Reason != "RenewalFailing" || !strings.Contains(c.Message, errSuccessor.Error()) {
					t.Fatalf("condition %+v", c)
				}
			})
		}
	})

	t.Run("not an enrollment credential", func(t *testing.T) {
		g := newCredRig(t, created, interceptor.Funcs{})
		t.Cleanup(func() { g.r.forgetCredential(prodName) })
		admin := g.cell.add("admin", created)
		g.now = created.Add(80 * 24 * time.Hour)
		cred := Credentials{Token: admin}
		for range 2 {
			g.r.setCredentialGauges(g.c, created, created.Add(credLife)) // a credential before it
			g.r.reconcileCredentialRenewal(ctx, g.c, g.r.API("https://api.cell-1.example/", cred), cred, credSource{}, false)
			noCredGauges(t)
		}
		if g.renewCalls() != 0 || len(g.cell.calls) != 1 || meta.FindStatusCondition(g.c.Status.Conditions, CondEnrollmentCredential) != nil {
			t.Fatalf("an admin token: calls %v, conditions %+v; want one whoami, then nothing", g.cell.calls, g.c.Status.Conditions)
		}
	})

	t.Run("not an API token", func(t *testing.T) {
		g := newCredRig(t, created, interceptor.Funcs{})
		cred := Credentials{Token: "enroll-tok"}
		g.r.setCredentialGauges(g.c, created, created.Add(credLife))
		g.r.reconcileCredentialRenewal(ctx, g.c, g.r.API("https://api.cell-1.example/", cred), cred, credSource{}, false)
		if len(g.cell.calls) != 0 {
			t.Fatalf("calls %v", g.cell.calls)
		}
		noCredGauges(t)
	})

	t.Run("a local cell", func(t *testing.T) {
		g := newCredRig(t, created, interceptor.Funcs{})
		g.pass(ctx, false)
		local := testCluster()
		local.UID = g.c.UID
		cred := Credentials{Token: g.first}
		g.r.reconcileCredentialRenewal(ctx, local, g.r.API("https://api.cell-1.example/", cred), cred, credSource{}, false)
		if len(g.cell.calls) != 1 {
			t.Fatalf("calls %v", g.cell.calls)
		}
		noCredGauges(t)
		g.r.credMu.Lock()
		defer g.r.credMu.Unlock()
		if len(g.r.credMem) != 0 {
			t.Fatalf("memory left for a cell that is no longer remote: %v", g.r.credMem)
		}
	})
}

// badRenewal changes the cell's renewal answer.
type badRenewal struct {
	AerolAPI
	change func(*aerolapi.CreatedAPIToken)
}

func (b badRenewal) RenewToken(ctx context.Context) (aerolapi.CreatedAPIToken, error) {
	a, err := b.AerolAPI.RenewToken(ctx)
	if err == nil {
		b.change(&a)
	}
	return a, err
}

// syncLog is a log buffer for the logger in a pass's context.
type syncLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncLog) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncLog) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// The whole reconcile of a remote cell renews its credential, and no log
// line, event or condition of any pass holds a credential, old or new, or
// its secret part: only the ids. The passes cover the renewal, the first
// use, a failed write, a refused renewal and a refused credential.
func TestRemoteCellRenewsItsCredentialAndNeverLogsIt(t *testing.T) {
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	now := created.Add(time.Hour)
	cell := newFakeCell(func() time.Time { return now }, credLife)
	first := cell.add("enrollment", created)
	failWrites := false
	cl := interceptedCellClient(t, interceptor.Funcs{Update: func(ctx context.Context, w client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
		if s, ok := obj.(*corev1.Secret); ok && s.Name == "enroll" && failWrites {
			return errors.New("etcd is away")
		}
		return w.Update(ctx, obj, opts...)
	}, Create: func(ctx context.Context, w client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		if s, ok := obj.(*corev1.Secret); ok && s.Name == CredentialCopySecret("prod") && failWrites {
			return errors.New("etcd is away")
		}
		return w.Create(ctx, obj, opts...)
	}}, labDataRing(remoteCluster()), enrollSecret(first))
	api := newFakeAPI()
	api.cell = cell
	rec := record.NewFakeRecorder(1000)
	r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: rec, API: api.factory, Now: func() time.Time { return now }, WorkerNamespace: testWorkerNS}
	t.Cleanup(func() { r.forgetCredential(prodName) })
	var logs syncLog
	ctx := log.IntoContext(context.Background(), crzap.New(crzap.WriteTo(&logs)))
	var conds []string
	reconcile := func() *v1.AerolCluster {
		t.Helper()
		if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: prodName}); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		var c v1.AerolCluster
		if err := cl.Get(ctx, prodName, &c); err != nil {
			t.Fatal(err)
		}
		for _, cond := range c.Status.Conditions {
			conds = append(conds, cond.Type+" "+cond.Reason+" "+cond.Message)
		}
		return &c
	}
	secret := func() string {
		var s corev1.Secret
		if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "enroll"}, &s); err != nil {
			t.Fatal(err)
		}
		return string(s.Data[EnrollmentTokenKey])
	}
	oldTok, _ := identitywire.ParseAPIToken(first)

	c := reconcile()
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondEnrollmentCredential); cond == nil || cond.Status != metav1.ConditionTrue {
		t.Fatalf("condition on a fresh credential: %+v", c.Status.Conditions)
	}
	// Due, and the write fails once: retried, the same successor.
	now = created.Add(61 * 24 * time.Hour)
	failWrites = true
	reconcile()
	failWrites = false
	now = now.Add(2 * time.Minute)
	reconcile()
	next, nextRec := cell.successor(oldTok.ID)
	if secret() != next || cell.made != 1 {
		t.Fatalf("the Secret holds the successor: %v; made %d", secret() == next, cell.made)
	}
	now = now.Add(time.Minute)
	reconcile()
	if cell.takes(first) {
		t.Fatal("the old credential still works after the successor's first use")
	}
	// The successor's renewal is refused, then the cell refuses the
	// successor itself.
	cell.renewErr = &aerolapi.Error{Status: http.StatusForbidden, Code: models.ErrorCodeCredentialRenewalRefused, Reason: "the account is closed"}
	now = nextRec.created.Add(61 * 24 * time.Hour)
	reconcile()
	cell.hidden[nextRec.tok.ID] = true
	now = now.Add(time.Hour)
	c = reconcile()
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondEnrollmentCredential); cond == nil || cond.Reason != "Refused" {
		t.Fatalf("condition after the refusal: %+v", c.Status.Conditions)
	}

	var events []string
	for len(rec.Events) > 0 {
		events = append(events, <-rec.Events)
	}
	all := logs.String() + "\n" + strings.Join(events, "\n") + "\n" + strings.Join(conds, "\n")
	for name, s := range map[string]string{
		"the first credential": first, "its secret": oldTok.Secret,
		"the successor": next, "the successor's secret": nextRec.tok.Secret,
	} {
		if strings.Contains(all, s) {
			t.Errorf("%s is in a log line, an event or a condition", name)
		}
	}
	// The grep looked at real text: the ids, each state's words.
	for _, want := range []string{oldTok.ID, nextRec.tok.ID, eventCredentialRenewed, "renewing the enrollment credential failed", "etcd is away",
		eventCredentialRenewalRefused, models.ErrorCodeCredentialRenewalRefused, eventCredentialRefused} {
		if !strings.Contains(all, want) {
			t.Errorf("the logs, events and conditions lack %q:\n%s", want, all)
		}
	}
}

// A deleted cluster's credential gauges and memory go, so no page fires
// for a cell that is gone.
func TestCredentialForgottenOnDelete(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	g := newCredRig(t, created, interceptor.Funcs{})
	g.pass(ctx, false)
	if _, ok := credGauge(t, credentialExpires); !ok {
		t.Fatal("no gauge to forget")
	}
	if err := g.cl.Delete(ctx, g.c); err != nil {
		t.Fatal(err)
	}
	if _, err := g.r.Reconcile(ctx, ctrl.Request{NamespacedName: prodName}); err != nil {
		t.Fatal(err)
	}
	if _, ok := credGauge(t, credentialExpires); ok {
		t.Fatal("the expires gauge outlived the cluster")
	}
	if _, ok := credGauge(t, credentialCreated); ok {
		t.Fatal("the created gauge outlived the cluster")
	}
	g.r.credMu.Lock()
	defer g.r.credMu.Unlock()
	if len(g.r.credMem) != 0 {
		t.Fatalf("memory left: %v", g.r.credMem)
	}
}

// The renewal's other paths: the renewal call itself refused (401); a
// Secret it cannot read; a Secret that already holds the successor (the
// pass read the old credential from a cache behind the write: done, the
// same successor); and an enrollment-mode cell, whose credential Secret is
// <cluster>-enrollment and keeps its other keys.
func TestCredentialRenewalPaths(t *testing.T) {
	ctx := context.Background()
	created := time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)
	due := created.Add(60 * 24 * time.Hour)

	t.Run("the renewal refused with a 401", func(t *testing.T) {
		g := newCredRig(t, created, interceptor.Funcs{})
		t.Cleanup(func() { g.r.forgetCredential(prodName) })
		tok, _ := identitywire.ParseAPIToken(g.first)
		g.now = due.Add(-5 * time.Minute)
		g.pass(ctx, false)
		g.cell.hidden[tok.ID] = true
		g.now = due
		g.pass(ctx, false)
		if g.renewCalls() != 1 || g.secret() != g.first {
			t.Fatalf("renew calls %d; the Secret changed: %v", g.renewCalls(), g.secret() != g.first)
		}
		if c := g.cond(); c.Reason != "Refused" {
			t.Fatalf("condition %+v", c)
		}
		wantGauge(t, credentialExpires, "expires after a refused renewal", due)
	})

	t.Run("a Secret it cannot read", func(t *testing.T) {
		g := newCredRig(t, created, interceptor.Funcs{})
		t.Cleanup(func() { g.r.forgetCredential(prodName) })
		if err := g.cl.Delete(ctx, enrollSecret("")); err != nil {
			t.Fatal(err)
		}
		g.now = due
		cred := Credentials{Token: g.first}
		g.r.reconcileCredentialRenewal(ctx, g.c, g.r.API("https://api.cell-1.example/", cred), cred, credSource{}, false)
		if c := g.cond(); c.Reason != "RenewalFailing" || !strings.Contains(c.Message, "reading the credential Secret") {
			t.Fatalf("condition %+v", c)
		}
	})

	t.Run("a cache behind the write", func(t *testing.T) {
		g := newCredRig(t, created, interceptor.Funcs{})
		t.Cleanup(func() { g.r.forgetCredential(prodName) })
		tok, _ := identitywire.ParseAPIToken(g.first)
		g.now = due
		g.pass(ctx, false)
		next, _ := g.cell.successor(tok.ID)
		g.r = g.reconciler()
		g.now = due.Add(time.Minute)
		cred := Credentials{Token: g.first} // the old credential, from a cache behind
		g.r.reconcileCredentialRenewal(ctx, g.c, g.r.API("https://api.cell-1.example/", cred), cred, credSource{}, false)
		if g.secret() != next || g.cell.made != 1 {
			t.Fatalf("the Secret holds the successor: %v; made %d", g.secret() == next, g.cell.made)
		}
		if c := g.cond(); c.Status != metav1.ConditionTrue {
			t.Fatalf("condition %+v", c)
		}
	})

	t.Run("an enrollment-mode cell", func(t *testing.T) {
		g := newCredRig(t, created, interceptor.Funcs{})
		t.Cleanup(func() { g.r.forgetCredential(prodName) })
		g.c.Spec.Orchestrator.Remote.EnrollmentTokenSecret = &corev1.LocalObjectReference{Name: "enroll-token"}
		linked := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: EnrollmentCredentialSecret("prod"), Namespace: testNS},
			Data: map[string][]byte{EnrollmentTokenKey: []byte(g.first), "other": []byte("kept")}}
		if err := g.cl.Create(ctx, linked); err != nil {
			t.Fatal(err)
		}
		g.now = due
		g.pass(ctx, false)
		var s corev1.Secret
		if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: EnrollmentCredentialSecret("prod")}, &s); err != nil {
			t.Fatal(err)
		}
		tok, _ := identitywire.ParseAPIToken(g.first)
		next, rec := g.cell.successor(tok.ID)
		if string(s.Data[EnrollmentTokenKey]) != next || string(s.Data["other"]) != "kept" || g.secret() != g.first {
			t.Fatalf("enrollment mode: the linked Secret holds the successor: %v, its other key: %q; the enroll Secret untouched: %v",
				string(s.Data[EnrollmentTokenKey]) == next, s.Data["other"], g.secret() == g.first)
		}
		if c := g.cond(); c.Status != metav1.ConditionTrue || !strings.Contains(c.Message, rec.tok.ID) {
			t.Fatalf("condition %+v; want the successor named", c)
		}
	})
}
