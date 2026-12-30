package controller

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/enrollwire"
)

const nextLoginName = "edge-acme-dns-login"

// The logins of one rotation: the one in use, and the new one.
var (
	oldLogin = enrollwire.ACMEDNSLogin{Username: "u-0", Password: "old-secret-0", Subdomain: "sub-0", FullDomain: "sub-0.acme.aerol.net"}
	newLogin = enrollwire.ACMEDNSLogin{Username: "u-1", Password: "new-secret-1", Subdomain: "sub-1", FullDomain: "sub-1.acme.aerol.net"}
	nlOther  = enrollwire.ACMEDNSLogin{Username: "u-2", Password: "other-secret-2", Subdomain: "sub-2", FullDomain: "sub-2.acme.aerol.net"}
)

// nextLoginRig is a remote cell's data plane on an Aerol name, with the
// login in use, the cell's API and DNS.
type nextLoginRig struct {
	t   *testing.T
	c   *v1.AerolCluster
	cl  client.Client
	r   *ClusterReconciler
	api *fakeAPI
	dns *dnsAnswers
	rec *record.FakeRecorder
	now time.Time
}

func ownedSecret(t *testing.T, c *v1.AerolCluster, name string, l enrollwire.ACMEDNSLogin, created time.Time) *corev1.Secret {
	t.Helper()
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNS, Labels: clusterLabels(c), CreationTimestamp: metav1.NewTime(created),
		OwnerReferences: []metav1.OwnerReference{{APIVersion: v1.GroupVersion.String(), Kind: "AerolCluster", Name: c.Name, UID: c.UID, Controller: ptrTo(true), BlockOwnerDeletion: ptrTo(true)}}},
		Type: corev1.SecretTypeOpaque, Data: loginData(l)}
	return s
}

// newNextLoginRig: the login Secret holds oldLogin (this cell's, as
// enrollment wrote it), and the CNAME points at it. extra are more
// objects; funcs, when set, intercept the client.
func newNextLoginRig(t *testing.T, funcs *interceptor.Funcs, ann map[string]string, extra ...client.Object) *nextLoginRig {
	t.Helper()
	c := testCluster()
	c.Spec.Edge.Domain = edgeDomain
	c.Annotations = map[string]string{AnnotationEdgeACMEDNSLogin: nextLoginName}
	for k, v := range ann {
		if v == "" {
			delete(c.Annotations, k)
		} else {
			c.Annotations[k] = v
		}
	}
	now := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	objs := append([]client.Object{c, ownedSecret(t, c, nextLoginName, oldLogin, now.Add(-30*24*time.Hour))}, extra...)
	cl := newFakeClient(t, objs...)
	if funcs != nil {
		cl = newFakeClientWith(t, *funcs, objs...)
	}
	dns := &dnsAnswers{cnames: map[string]string{"_acme-challenge." + edgeDomain: oldLogin.FullDomain}}
	rec := record.NewFakeRecorder(100)
	g := &nextLoginRig{t: t, c: c, cl: cl, api: &fakeAPI{}, dns: dns, rec: rec, now: now}
	g.r = &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: rec, Resolver: dns, Now: func() time.Time { return g.now }}
	return g
}

// pass runs one pass, then the DNS checks it asked for, then another.
func (g *nextLoginRig) pass() {
	settled(g.r, func() { g.r.reconcileNextACMEDNSLogin(context.Background(), g.c, g.api) })
}

// once runs one pass with no DNS check between.
func (g *nextLoginRig) once() { g.r.reconcileNextACMEDNSLogin(context.Background(), g.c, g.api) }

func (g *nextLoginRig) secret(name string) *enrollwire.ACMEDNSLogin {
	g.t.Helper()
	var s corev1.Secret
	err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: name}, &s)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		g.t.Fatal(err)
	}
	l := loginFromSecret(s.Data)
	return &l
}

func (g *nextLoginRig) held() *enrollwire.ACMEDNSLogin {
	return g.secret(NextACMEDNSLoginSecret("prod"))
}
func (g *nextLoginRig) inUse() *enrollwire.ACMEDNSLogin {
	return g.secret(nextLoginName)
}

// events drains the events sent so far.
func (g *nextLoginRig) events() []string {
	var out []string
	for {
		select {
		case e := <-g.rec.Events:
			if strings.Contains(e, "secret-") {
				g.t.Fatalf("an event holds a password: %s", e)
			}
			out = append(out, e)
		default:
			return out
		}
	}
}

func (g *nextLoginRig) offer(l *enrollwire.ACMEDNSLogin) {
	g.api.mu.Lock()
	defer g.api.mu.Unlock()
	if l == nil {
		g.api.next = edgedns.NextLogin{}
		return
	}
	cp := *l
	g.api.next = edgedns.NextLogin{Login: &cp}
}

func (g *nextLoginRig) acks() []string {
	g.api.mu.Lock()
	defer g.api.mu.Unlock()
	var out []string
	for _, a := range g.api.acks {
		out = append(out, a.State+" "+a.FullDomain)
	}
	return out
}

// point moves the CNAME, and the clock past the checker's retry, so the
// next pass's check sees it.
func (g *nextLoginRig) point(full string) {
	g.now = g.now.Add(time.Minute)
	g.dns.mu.Lock()
	defer g.dns.mu.Unlock()
	g.dns.cnames["_acme-challenge."+edgeDomain] = full
}

// later moves the clock to the checker's next lookup of a check that
// passed. The switch needs nextLoginConfirmations OK answers in a row,
// each from its own lookup, so a test that points the CNAME at the held
// login runs a pass after later() to see the switch.
func (g *nextLoginRig) later() { g.now = g.now.Add(edgeDNSInterval) }

func wantEvents(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("events %q, want %d: %q", got, len(want), want)
	}
	for i := range want {
		if !strings.Contains(got[i], want[i]) {
			t.Fatalf("event %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func sameStrings(a, b []string) bool { return strings.Join(a, "|") == strings.Join(b, "|") }

// A whole rotation: Aerol offers a new login; the operator holds it and
// acks stored, once; the CNAME moves; the operator switches cert-manager's
// login, deletes its copy and acks switched; then nothing more happens.
func TestNextACMEDNSLoginRotation(t *testing.T) {
	g := newNextLoginRig(t, nil, nil)
	g.pass()
	if g.held() != nil || len(g.acks()) != 0 || len(g.events()) != 0 {
		t.Fatal("a pass with nothing offered did something")
	}

	g.offer(&newLogin)
	g.pass()
	if h := g.held(); h == nil || *h != newLogin {
		t.Fatalf("held %v, want the new login", h)
	}
	if u := g.inUse(); *u != oldLogin {
		t.Fatalf("in use %v before the CNAME moved, want the old login", u)
	}
	if !sameStrings(g.acks(), []string{"stored " + newLogin.FullDomain}) {
		t.Fatalf("acks %q, want one stored", g.acks())
	}
	wantEvents(t, g.events(), "Normal ACMEDNSLoginStored holds the new acme-dns login for sub-1.acme.aerol.net in Secret prod-edge-acme-dns-next")
	// The held Secret is this cell's, so it goes with it.
	var s corev1.Secret
	if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: NextACMEDNSLoginSecret("prod")}, &s); err != nil || !metav1.IsControlledBy(&s, g.c) || s.Labels[LabelCluster] != "prod" {
		t.Fatalf("held Secret %+v, %v; want it owned by the cluster", s.ObjectMeta, err)
	}

	// The cell holds the ack now: passes send no more.
	g.pass()
	g.pass()
	if len(g.acks()) != 1 || len(g.events()) != 0 {
		t.Fatalf("steady passes: acks %q; want no more", g.acks())
	}

	// Aerol moves the CNAME.
	g.point(newLogin.FullDomain)
	g.pass()
	if u := g.inUse(); *u != oldLogin || len(g.events()) != 0 {
		t.Fatalf("in use %v after one answer, want no switch yet", u)
	}
	g.later()
	g.pass()
	if u := g.inUse(); u == nil || *u != newLogin {
		t.Fatalf("in use %v after the CNAME moved, want the new login", u)
	}
	if g.held() != nil {
		t.Fatal("the held copy stays after the switch")
	}
	if !sameStrings(g.acks(), []string{"stored " + newLogin.FullDomain, "switched " + newLogin.FullDomain}) {
		t.Fatalf("acks %q, want stored then switched", g.acks())
	}
	wantEvents(t, g.events(), "Normal ACMEDNSLoginSwitched _acme-challenge."+edgeDomain+" points at sub-1.acme.aerol.net, so cert-manager's acme-dns account now holds that login (Secret edge-acme-dns-login)")

	// And then nothing: switched, and Aerol withdraws.
	g.pass()
	g.offer(nil)
	g.pass()
	if len(g.acks()) != 2 || len(g.events()) != 0 || g.held() != nil || *g.inUse() != newLogin {
		t.Fatalf("after the rotation: acks %q", g.acks())
	}
}

// The CNAME decides the switch, not the cell: a held login the CNAME
// points at is switched to when the cell lost its offer (a leader change)
// or cannot be read, and a cell that lost the ack hears it again.
func TestNextACMEDNSLoginSwitchesOnTheCNAME(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cell  func(*nextLoginRig)
		acks  []string
		after string
	}{
		{"a cell that lost the offer", func(g *nextLoginRig) { g.offer(nil) }, []string{"stored " + newLogin.FullDomain}, ""},
		{"a cell that cannot be read", func(g *nextLoginRig) { g.api.nextErr = errors.New("connection refused") }, []string{"stored " + newLogin.FullDomain}, ""},
		{"a cell that lost the ack", func(g *nextLoginRig) { g.api.next.Ack = "" }, []string{"stored " + newLogin.FullDomain, "stored " + newLogin.FullDomain, "switched " + newLogin.FullDomain}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newNextLoginRig(t, nil, nil)
			g.offer(&newLogin)
			g.pass()
			_ = g.events()
			tc.cell(g)
			g.point(newLogin.FullDomain)
			g.pass()
			g.later()
			g.pass()
			if u := g.inUse(); *u != newLogin || g.held() != nil {
				t.Fatalf("in use %v, held %v; want the switch", u, g.held())
			}
			if !sameStrings(g.acks(), tc.acks) {
				t.Fatalf("acks %q, want %q", g.acks(), tc.acks)
			}
			wantEvents(t, g.events(), "ACMEDNSLoginSwitched")
		})
	}
}

// A held login stays while the cell stops offering it, for nextLoginKeep:
// a leader change loses the offer for a minute or so. After that, it goes
// only when the CNAME is known not to point at it.
func TestNextACMEDNSLoginWithdrawn(t *testing.T) {
	for _, tc := range []struct {
		name    string
		age     time.Duration
		dns     func(*nextLoginRig)
		readErr error
		kept    bool
	}{
		{"just written", 10 * time.Minute, nil, nil, true},
		{"past the keep, CNAME on the old login", 2 * time.Hour, nil, nil, false},
		{"past the keep, the cell unreadable", 2 * time.Hour, nil, errors.New("connection refused"), true},
		{"past the keep, an old cell (404)", 2 * time.Hour, nil, &aerolapi.Error{Status: 404}, false},
		{"past the keep, the lookup failing", 2 * time.Hour, func(g *nextLoginRig) { g.dns.err = &net.DNSError{Err: "i/o timeout", IsTimeout: true} }, nil, true},
		{"past the keep, the DNS check off", 2 * time.Hour, func(g *nextLoginRig) { g.c.Annotations[edgedns.AnnotationCheck] = "off" }, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testCluster()
			g := newNextLoginRig(t, nil, nil, ownedSecret(t, c, NextACMEDNSLoginSecret("prod"), newLogin, time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC).Add(-tc.age)))
			if tc.dns != nil {
				tc.dns(g)
			}
			g.api.nextErr = tc.readErr
			g.pass()
			if kept := g.held() != nil; kept != tc.kept {
				t.Fatalf("held %v, want kept %v", g.held(), tc.kept)
			}
			if *g.inUse() != oldLogin || len(g.acks()) != 0 {
				t.Fatalf("in use %v, acks %q; want the old login and no ack", g.inUse(), g.acks())
			}
			if !tc.kept {
				wantEvents(t, g.events(), "Normal ACMEDNSLoginWithdrawn Aerol no longer offers the acme-dns login for sub-1.acme.aerol.net")
			}
		})
	}
}

// Another login offered while one is held: kept while the CNAME may
// point at the held one, replaced once it is known not to.
func TestNextACMEDNSLoginAnotherOffered(t *testing.T) {
	c := testCluster()
	held := ownedSecret(t, c, NextACMEDNSLoginSecret("prod"), newLogin, time.Date(2027, 1, 15, 7, 0, 0, 0, time.UTC))

	// The CNAME not checked yet: the held one stays, and nothing is acked.
	g := newNextLoginRig(t, nil, nil, held.DeepCopy())
	g.offer(&nlOther)
	g.once()
	if *g.held() != newLogin || len(g.acks()) != 0 {
		t.Fatalf("held %v, acks %q; want the held one kept, no ack", g.held(), g.acks())
	}
	// Known not to point at it: replaced, and the new one acked.
	g.pass()
	if *g.held() != nlOther || !sameStrings(g.acks(), []string{"stored " + nlOther.FullDomain}) {
		t.Fatalf("held %v, acks %q; want the offered one stored", g.held(), g.acks())
	}

	// The CNAME points at the held one: it is switched to, never replaced;
	// then the offered one is the next rotation's, and is held.
	g = newNextLoginRig(t, nil, nil, held.DeepCopy())
	g.offer(&nlOther)
	g.point(newLogin.FullDomain)
	g.pass()
	g.later()
	g.pass()
	if *g.inUse() != newLogin || *g.held() != nlOther || !sameStrings(g.acks(), []string{"stored " + nlOther.FullDomain}) {
		t.Fatalf("in use %v, held %v, acks %q; want a switch to the held one, then the offered one stored", g.inUse(), g.held(), g.acks())
	}
	// The lookup failing: the held one stays.
	g = newNextLoginRig(t, nil, nil, held.DeepCopy())
	g.offer(&nlOther)
	g.dns.err = &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	g.pass()
	if *g.held() != newLogin || len(g.acks()) != 0 {
		t.Fatalf("held %v, acks %q; want the held one kept", g.held(), g.acks())
	}
}

// What the operator refuses to take, so Aerol never moves the CNAME: a
// login it could not switch to, or one it cannot keep. Each refusal is
// one Warning, however many passes; nothing is held or acked.
func TestNextACMEDNSLoginRefused(t *testing.T) {
	c := testCluster()
	notOurs := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: nextLoginName, Namespace: testNS}, Data: loginData(oldLogin)}
	nextNotOurs := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: NextACMEDNSLoginSecret("prod"), Namespace: testNS}, Data: map[string][]byte{"note": []byte("a person's")}}
	writeFails := interceptor.Funcs{Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		if obj.GetName() == NextACMEDNSLoginSecret("prod") {
			return webhookDenial(obj)
		}
		return cl.Create(ctx, obj, opts...)
	}}
	reasonFails := interceptor.Funcs{Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		if obj.GetName() == NextACMEDNSLoginSecret("prod") {
			return webhookDenialInReason(obj)
		}
		return cl.Create(ctx, obj, opts...)
	}}
	bad := newLogin
	bad.FullDomain = "sub-1.acme.localhost"
	for _, tc := range []struct {
		name  string
		ann   map[string]string
		funcs *interceptor.Funcs
		objs  []client.Object
		offer enrollwire.ACMEDNSLogin
		why   string
	}{
		{"the DNS check off", map[string]string{edgedns.AnnotationCheck: "off"}, nil, nil, newLogin, "the DNS check is off (edge.dnsCheck.enabled is false)"},
		{"DNS check settings that cannot be used", map[string]string{edgedns.AnnotationCheck: "maybe"}, nil, nil, newLogin, "the DNS check's settings are invalid"},
		{"a login Secret that is not this cell's", nil, nil, []client.Object{notOurs}, newLogin, "cannot put it in the login Secret: Secret aerolvm-system/edge-acme-dns-login is there and is not this cell's"},
		{"a held Secret that is not this cell's", nil, nil, []client.Object{nextNotOurs}, newLogin, "cannot write Secret prod-edge-acme-dns-next"},
		{"a held Secret the cluster refuses", nil, &writeFails, nil, newLogin, "cannot write Secret prod-edge-acme-dns-next, to hold the new acme-dns login for sub-1.acme.aerol.net: the write failed (reason Forbidden); the next pass tries again"},
		{"a held Secret refused with the password in the reason", nil, &reasonFails, nil, newLogin, "cannot write Secret prod-edge-acme-dns-next, to hold the new acme-dns login for sub-1.acme.aerol.net: the write failed (reason Unknown); the next pass tries again"},
		{"a login that is not one", nil, nil, nil, bad, "the remote cell offers an acme-dns login this operator refuses"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var g *nextLoginRig
			if len(tc.objs) > 0 && tc.objs[0].GetName() == nextLoginName {
				// The login Secret a person made, in place of this cell's.
				g = newNextLoginRig(t, tc.funcs, tc.ann)
				if err := g.cl.Delete(context.Background(), ownedSecret(t, c, nextLoginName, oldLogin, time.Time{})); err != nil {
					t.Fatal(err)
				}
				if err := g.cl.Create(context.Background(), tc.objs[0]); err != nil {
					t.Fatal(err)
				}
			} else {
				g = newNextLoginRig(t, tc.funcs, tc.ann, tc.objs...)
			}
			g.offer(&tc.offer)
			g.pass()
			g.pass()
			if h := g.held(); h != nil && *h == tc.offer {
				t.Fatal("the refused login is held")
			}
			if len(g.acks()) != 0 {
				t.Fatalf("acks %q, want none", g.acks())
			}
			ev := g.events()
			wantEvents(t, ev, tc.why)
			if !strings.HasPrefix(ev[0], "Warning ACMEDNSLoginRefused ") {
				t.Fatalf("event %q, want a Warning ACMEDNSLoginRefused", ev[0])
			}
			// Told once; a step that goes on, then the same refusal, tells
			// it again.
			g.r.forgetNextLogin(prodName)
			g.once()
			if ev := g.events(); len(ev) != 1 || !strings.Contains(ev[0], tc.why) {
				t.Fatalf("events %q, want one with %q", ev, tc.why)
			}
		})
	}
}

// The login Secret can change hands between the store and the switch: a
// person replaces it with one of their own. When the CNAME then moves,
// the switch checks again and refuses. The person's Secret stays as it
// is, the held copy stays, and the cell gets no "switched".
func TestNextACMEDNSLoginSecretTakenAfterTheStore(t *testing.T) {
	g := newNextLoginRig(t, nil, nil)
	g.offer(&newLogin)
	g.pass()
	if h := g.held(); h == nil || *h != newLogin {
		t.Fatalf("held %v, want the new login", h)
	}
	g.events()

	ctx := context.Background()
	if err := g.cl.Delete(ctx, ownedSecret(t, g.c, nextLoginName, oldLogin, time.Time{})); err != nil {
		t.Fatal(err)
	}
	persons := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: nextLoginName, Namespace: testNS}, Data: loginData(oldLogin)}
	if err := g.cl.Create(ctx, persons); err != nil {
		t.Fatal(err)
	}

	g.point(newLogin.FullDomain)
	g.pass()
	g.later()
	g.pass()
	if u := g.inUse(); u == nil || *u != oldLogin {
		t.Fatalf("in use %v, want the person's Secret as it was", u)
	}
	var s corev1.Secret
	if err := g.cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: nextLoginName}, &s); err != nil || len(s.OwnerReferences) != 0 {
		t.Fatalf("the person's Secret %+v, %v; want it untouched", s.ObjectMeta, err)
	}
	if h := g.held(); h == nil || *h != newLogin {
		t.Fatalf("held %v after the refused switch, want the new login kept", h)
	}
	if !sameStrings(g.acks(), []string{"stored " + newLogin.FullDomain}) {
		t.Fatalf("acks %q, want only the stored one", g.acks())
	}
	ev := g.events()
	wantEvents(t, ev, "Aerol points the name at the acme-dns login for sub-1.acme.aerol.net, but this operator cannot put it in the login Secret: Secret aerolvm-system/edge-acme-dns-login is there and is not this cell's")
	if !strings.HasPrefix(ev[0], "Warning ACMEDNSLoginRefused ") {
		t.Fatalf("event %q, want a Warning ACMEDNSLoginRefused", ev[0])
	}
}

// A step that fails is tried again next pass: an ack the cell refuses, a
// switch the cluster refuses, and a held copy that cannot be deleted.
func TestNextACMEDNSLoginRetries(t *testing.T) {
	t.Run("an ack", func(t *testing.T) {
		g := newNextLoginRig(t, nil, nil)
		g.offer(&newLogin)
		g.api.ackErr = &aerolapi.Error{Status: 503, Code: edgedns.ErrCodeNotLeader}
		g.pass()
		if *g.held() != newLogin || len(g.acks()) != 2 {
			t.Fatalf("held %v, acks %q; want the login held and the ack tried each pass", g.held(), g.acks())
		}
		g.api.ackErr = nil
		g.once()
		g.once()
		if n := len(g.acks()); n != 3 {
			t.Fatalf("%d acks, want 3: the one that worked, then none", n)
		}
	})
	t.Run("a switch", func(t *testing.T) {
		updateFails := true
		funcs := interceptor.Funcs{Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if obj.GetName() == nextLoginName && updateFails {
				return errors.New("etcd is down")
			}
			return cl.Update(ctx, obj, opts...)
		}}
		g := newNextLoginRig(t, &funcs, nil)
		g.offer(&newLogin)
		g.pass()
		g.point(newLogin.FullDomain)
		g.pass()
		g.later()
		g.pass()
		if *g.inUse() != oldLogin || *g.held() != newLogin || len(g.acks()) != 1 {
			t.Fatalf("in use %v, held %v, acks %q; want no switch yet", g.inUse(), g.held(), g.acks())
		}
		if ev := g.events(); len(ev) != 2 || !strings.Contains(ev[1], "Warning ACMEDNSLoginRefused cannot write Secret edge-acme-dns-login, to switch to the acme-dns login for sub-1.acme.aerol.net: the write failed (reason Unknown); the next pass tries again") {
			t.Fatalf("events %q", ev)
		}
		updateFails = false
		g.pass()
		if *g.inUse() != newLogin || g.held() != nil || len(g.acks()) != 2 {
			t.Fatalf("in use %v, held %v, acks %q; want the switch", g.inUse(), g.held(), g.acks())
		}
	})
	t.Run("a held copy left after the switch", func(t *testing.T) {
		c := testCluster()
		// The login in use is the new one already; the copy stayed.
		g := newNextLoginRig(t, nil, nil, ownedSecret(t, c, NextACMEDNSLoginSecret("prod"), newLogin, time.Time{}))
		if err := g.cl.Update(context.Background(), ownedSecret(t, c, nextLoginName, newLogin, time.Time{})); err != nil {
			t.Fatal(err)
		}
		g.offer(&newLogin)
		g.once()
		if g.held() != nil || !sameStrings(g.acks(), []string{"switched " + newLogin.FullDomain}) {
			t.Fatalf("held %v, acks %q; want the copy gone and switched acked", g.held(), g.acks())
		}
	})
	t.Run("a held copy that cannot be deleted", func(t *testing.T) {
		funcs := interceptor.Funcs{Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
			return errors.New("etcd is down")
		}}
		g := newNextLoginRig(t, &funcs, nil)
		g.offer(&newLogin)
		g.pass()
		g.point(newLogin.FullDomain)
		g.pass()
		g.later()
		g.pass()
		if *g.inUse() != newLogin || g.held() == nil {
			t.Fatalf("in use %v, held %v; want the switch, and the copy left", g.inUse(), g.held())
		}
	})
	t.Run("reads that fail", func(t *testing.T) {
		readFails := interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if key.Name == NextACMEDNSLoginSecret("prod") || key.Name == nextLoginName {
				return errors.New("forbidden")
			}
			return cl.Get(ctx, key, obj, opts...)
		}}
		g := newNextLoginRig(t, &readFails, nil)
		g.offer(&newLogin)
		g.pass()
		if len(g.acks()) != 0 || len(g.events()) != 0 {
			t.Fatalf("acks %q; want nothing while the Secrets cannot be read", g.acks())
		}
		only := interceptor.Funcs{Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if key.Name == nextLoginName {
				return errors.New("forbidden")
			}
			return cl.Get(ctx, key, obj, opts...)
		}}
		g = newNextLoginRig(t, &only, nil)
		g.offer(&newLogin)
		g.pass()
		if len(g.acks()) != 0 || len(g.events()) != 0 {
			t.Fatalf("acks %q; want nothing while the login in use cannot be read", g.acks())
		}
	})
}

// No Aerol name, no acme-dns login: nothing is read, held or acked, and a
// cell from before that answers 404 or a cell with no recorded domain
// offers none.
func TestNextACMEDNSLoginOff(t *testing.T) {
	for _, tc := range []struct {
		name string
		ann  map[string]string
		edit func(*nextLoginRig)
	}{
		{"no login named", map[string]string{AnnotationEdgeACMEDNSLogin: ""}, nil},
		{"no edge domain", nil, func(g *nextLoginRig) { g.c.Spec.Edge.Domain = "" }},
		{"a cell from before", nil, func(g *nextLoginRig) { g.api.nextErr = &aerolapi.Error{Status: 404} }},
		{"a cell with no recorded domain", nil, func(g *nextLoginRig) {
			g.api.nextErr = &aerolapi.Error{Status: 409, Code: edgedns.ErrCodeNoRecordedDomain}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newNextLoginRig(t, nil, tc.ann)
			if tc.edit != nil {
				tc.edit(g)
			}
			g.pass()
			if g.held() != nil || len(g.acks()) != 0 || len(g.events()) != 0 || *g.inUse() != oldLogin {
				t.Fatalf("held %v, acks %q", g.held(), g.acks())
			}
		})
	}
}

// A cell that offers the login already in use (it lost the switched ack
// after the held copy went) hears switched, and nothing is held.
func TestNextACMEDNSLoginOfferedInUse(t *testing.T) {
	g := newNextLoginRig(t, nil, nil)
	g.offer(&oldLogin)
	g.pass()
	if g.held() != nil || !sameStrings(g.acks(), []string{"switched " + oldLogin.FullDomain}) {
		t.Fatalf("held %v, acks %q", g.held(), g.acks())
	}
}

// Through a whole rotation, no log line holds a password: the operator
// logs the fulldomain only.
func TestNextACMEDNSLoginEventsHoldNoPassword(t *testing.T) {
	g := newNextLoginRig(t, nil, nil)
	g.offer(&newLogin)
	g.pass()
	g.point(newLogin.FullDomain)
	g.pass()
	for _, e := range g.events() {
		for _, p := range []string{oldLogin.Password, newLogin.Password, newLogin.Username} {
			if strings.Contains(e, p) {
				t.Fatalf("event %q holds %q", e, p)
			}
		}
	}
}

// fullPass runs syncEdgeACMEDNS before this file's step, as the cluster
// pass does, so the gauge sees the check of the login in use too.
func (g *nextLoginRig) fullPass() {
	settled(g.r, func() {
		g.r.syncEdgeACMEDNS(context.Background(), g.c)
		g.r.reconcileNextACMEDNSLogin(context.Background(), g.c, g.api)
	})
}

// challengeHeld is aerolvm_edge_acme_dns_challenge_held for the rig's
// cluster, and whether it exists.
func (g *nextLoginRig) challengeHeld() (float64, bool) {
	g.t.Helper()
	ch := make(chan prometheus.Metric, 64)
	edgeACMEDNSChallengeHeld.Collect(ch)
	close(ch)
	for m := range ch {
		var d dto.Metric
		if err := m.Write(&d); err != nil {
			g.t.Fatal(err)
		}
		got := map[string]string{}
		for _, l := range d.GetLabel() {
			got[l.GetName()] = l.GetValue()
		}
		if got["aerolcluster_namespace"] == g.c.Namespace && got["aerolcluster"] == g.c.Name {
			return d.GetGauge().GetValue(), true
		}
	}
	return 0, false
}

func (g *nextLoginRig) wantChallengeHeld(want float64, exists bool) {
	g.t.Helper()
	if v, ok := g.challengeHeld(); ok != exists || v != want {
		g.t.Fatalf("aerolvm_edge_acme_dns_challenge_held = %v (present %v), want %v (present %v)", v, ok, want, exists)
	}
}

// A leaked enrollment credential reads the new login and acks stored
// and switched before the real operator: Aerol moves the CNAME on the
// stored ack. The cell still serves the login for the grace, so the real
// operator reads it, stores it, and switches when its check sees the
// CNAME. Until it holds the login, the gauge says the CNAME leads to a
// login it does not hold.
func TestNextACMEDNSLoginAfterALeakedSwitchedAck(t *testing.T) {
	g := newNextLoginRig(t, nil, nil)
	t.Cleanup(func() { edgeACMEDNSChallengeHeld.DeleteLabelValues(g.c.Namespace, g.c.Name) })
	g.offer(&newLogin)
	g.api.next.Ack = edgedns.AckSwitched
	// The real operator cannot reach the cell yet; Aerol moved the CNAME.
	g.api.nextErr = errors.New("connection refused")
	g.point(newLogin.FullDomain)
	g.fullPass()
	if g.held() != nil || *g.inUse() != oldLogin {
		t.Fatalf("held %v, in use %v; want nothing held yet", g.held(), g.inUse())
	}
	g.wantChallengeHeld(0, true)

	// It reaches the cell: it holds the login, and acks nothing, since the
	// cell already says switched.
	g.api.nextErr = nil
	g.fullPass()
	if h := g.held(); h == nil || *h != newLogin {
		t.Fatalf("held %v, want the new login", h)
	}
	wantEvents(t, g.events(), "ACMEDNSLoginStored")

	// Its own check sees the CNAME at the held login, in two lookups in a
	// row: it switches.
	g.fullPass()
	if *g.inUse() != oldLogin {
		t.Fatal("switched on one answer")
	}
	g.wantChallengeHeld(1, true)
	g.later()
	g.fullPass()
	if u := g.inUse(); *u != newLogin || g.held() != nil {
		t.Fatalf("in use %v, held %v; want the switch", u, g.held())
	}
	wantEvents(t, g.events(), "ACMEDNSLoginSwitched")
	if len(g.acks()) != 0 {
		t.Fatalf("acks %q; the cell said switched already", g.acks())
	}
	g.wantChallengeHeld(1, true)
	g.fullPass()
	g.wantChallengeHeld(1, true)
	if len(g.acks()) != 0 || len(g.events()) != 0 {
		t.Fatalf("a steady pass: acks %q", g.acks())
	}
}

// aerolvm_edge_acme_dns_challenge_held: 1 when the CNAME leads to the
// login in use or the held one, 0 when it leads elsewhere or nowhere,
// absent while a check cannot tell or the DNS check is off.
func TestNextACMEDNSLoginChallengeHeldGauge(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ann    map[string]string
		edit   func(*nextLoginRig)
		want   float64
		exists bool
	}{
		{"the CNAME at the login in use", nil, nil, 1, true},
		{"the CNAME at the held login, one answer so far", nil, func(g *nextLoginRig) {
			g.offer(&newLogin)
			g.fullPass()
			g.point(newLogin.FullDomain)
		}, 1, true},
		{"the CNAME at the held login, switched", nil, func(g *nextLoginRig) {
			g.offer(&newLogin)
			g.fullPass()
			g.point(newLogin.FullDomain)
			g.fullPass()
			g.later()
		}, 1, true},
		{"the CNAME at the held login, the switch refused", nil, func(g *nextLoginRig) {
			g.offer(&newLogin)
			g.fullPass()
			ctx := context.Background()
			if err := g.cl.Delete(ctx, ownedSecret(g.t, g.c, nextLoginName, oldLogin, time.Time{})); err != nil {
				g.t.Fatal(err)
			}
			if err := g.cl.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: nextLoginName, Namespace: testNS}, Data: loginData(oldLogin)}); err != nil {
				g.t.Fatal(err)
			}
			g.point(newLogin.FullDomain)
			g.fullPass()
			g.later()
		}, 0, true},
		{"the CNAME at another login, none held", nil, func(g *nextLoginRig) { g.point(nlOther.FullDomain) }, 0, true},
		{"the CNAME at another login, one held", nil, func(g *nextLoginRig) {
			g.offer(&newLogin)
			g.fullPass()
			g.point(nlOther.FullDomain)
		}, 0, true},
		{"no CNAME", nil, func(g *nextLoginRig) {
			g.dns.mu.Lock()
			delete(g.dns.cnames, "_acme-challenge."+edgeDomain)
			g.dns.mu.Unlock()
		}, 0, true},
		{"a held login not checked yet", nil, func(g *nextLoginRig) {
			g.point(nlOther.FullDomain)
			g.fullPass()
			g.offer(&newLogin)
			g.once()
		}, 0, false},
		{"the lookups fail", nil, func(g *nextLoginRig) { g.dns.err = errors.New("i/o timeout") }, 0, false},
		{"the DNS check off", map[string]string{edgedns.AnnotationCheck: "off"}, nil, 0, false},
		{"the DNS check invalid", map[string]string{edgedns.AnnotationCheck: "maybe"}, nil, 0, false},
		{"no login named", map[string]string{AnnotationEdgeACMEDNSLogin: ""}, nil, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newNextLoginRig(t, nil, tc.ann)
			t.Cleanup(func() { edgeACMEDNSChallengeHeld.DeleteLabelValues(g.c.Namespace, g.c.Name) })
			// A value from before must go when the check cannot tell.
			edgeACMEDNSChallengeHeld.WithLabelValues(g.c.Namespace, g.c.Name).Set(7)
			if tc.edit != nil {
				tc.edit(g)
			}
			if tc.name != "a held login not checked yet" {
				g.fullPass()
			}
			g.wantChallengeHeld(tc.want, tc.exists)
		})
	}
}

// Forgetting the cluster drops its series.
func TestNextACMEDNSLoginGaugeForgotten(t *testing.T) {
	g := newNextLoginRig(t, nil, nil)
	g.fullPass()
	g.wantChallengeHeld(1, true)
	g.r.forgetEdge(types.NamespacedName{Namespace: g.c.Namespace, Name: g.c.Name})
	g.wantChallengeHeld(0, false)
}

// webhookDenial is an admission webhook's refusal of a Secret that quotes
// what it refused, as some webhooks do.
func webhookDenial(obj client.Object) error {
	quoted := ""
	if s, ok := obj.(*corev1.Secret); ok {
		quoted = string(s.Data["password"])
	}
	return &apierrors.StatusError{ErrStatus: metav1.Status{Status: metav1.StatusFailure, Code: 403, Reason: metav1.StatusReasonForbidden,
		Message: `admission webhook "secrets.policy.example" denied the request: data.password "` + quoted + `" is not allowed here`}}
}

// webhookDenialInReason is a webhook that quotes the Secret in its
// result.reason, which the API server copies to the error as it is.
func webhookDenialInReason(obj client.Object) error {
	quoted := ""
	if s, ok := obj.(*corev1.Secret); ok {
		quoted = string(s.Data["password"])
	}
	return &apierrors.StatusError{ErrStatus: metav1.Status{Status: metav1.StatusFailure, Code: 403,
		Reason: metav1.StatusReason("data.password " + quoted + " is not allowed"), Message: "denied"}}
}

// The one-way switch waits for nextLoginConfirmations OK answers in a
// row, each from its own lookup. Passes that read one answer again do not
// count, and an answer that is not OK starts the count again.
func TestNextACMEDNSLoginTwoAnswers(t *testing.T) {
	g := newNextLoginRig(t, nil, nil)
	g.offer(&newLogin)
	g.pass()
	_ = g.events()
	notYet := func(when string) {
		t.Helper()
		if u := g.inUse(); *u != oldLogin || g.held() == nil || len(g.events()) != 0 {
			t.Fatalf("%s: in use %v, held %v; want no switch yet", when, u, g.held())
		}
	}
	g.point(newLogin.FullDomain)
	g.pass()
	g.once()
	g.once()
	notYet("one OK answer, read three times")

	// The next lookup fails: the count starts again.
	g.dns.mu.Lock()
	g.dns.err = &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	g.dns.mu.Unlock()
	g.later()
	g.pass()
	g.dns.mu.Lock()
	g.dns.err = nil
	g.dns.mu.Unlock()
	g.later()
	g.pass()
	notYet("OK, failed, OK")

	g.later()
	g.pass()
	if u := g.inUse(); *u != newLogin || g.held() != nil {
		t.Fatalf("in use %v, held %v after two OK answers in a row; want the switch", u, g.held())
	}
	wantEvents(t, g.events(), "Normal ACMEDNSLoginSwitched")
}

// A switch refused while the CNAME leads to the held login: renewals
// fail, since cert-manager's account holds the old login. The gauge says
// 0 then, so AerolVMEdgeACMEDNSLoginNotHeld fires (review of #2695, P3-1).
func TestNextACMEDNSLoginGaugeAfterARefusedSwitch(t *testing.T) {
	g := newNextLoginRig(t, nil, nil)
	t.Cleanup(func() { edgeACMEDNSChallengeHeld.DeleteLabelValues(g.c.Namespace, g.c.Name) })
	g.offer(&newLogin)
	g.fullPass()
	ctx := context.Background()
	if err := g.cl.Delete(ctx, ownedSecret(t, g.c, nextLoginName, oldLogin, time.Time{})); err != nil {
		t.Fatal(err)
	}
	if err := g.cl.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: nextLoginName, Namespace: testNS}, Data: loginData(oldLogin)}); err != nil {
		t.Fatal(err)
	}
	g.point(newLogin.FullDomain)
	g.fullPass()
	// One answer: the held login is where the CNAME leads, so 1.
	g.wantChallengeHeld(1, true)
	for i := 0; i < 3; i++ {
		g.later()
		g.fullPass()
		if *g.inUse() != oldLogin || g.held() == nil {
			t.Fatalf("pass %d: in use %v, held %v; want the switch refused", i, g.inUse(), g.held())
		}
		g.wantChallengeHeld(0, true)
	}
	// Three refused passes, one Warning.
	wantEvents(t, g.events(), "ACMEDNSLoginStored", "Warning ACMEDNSLoginRefused Aerol points the name at the acme-dns login for sub-1.acme.aerol.net, but this operator cannot put it in the login Secret")
}

// nextLoginKeep counts from the last store, not from the Secret's
// creation: a later login is written over the same Secret (review of
// #2695, P3-2). A Secret from an operator before the annotation, or with
// one that does not parse, counts from its creation.
func TestNextACMEDNSLoginKeepCountsFromTheStore(t *testing.T) {
	c := testCluster()
	g := newNextLoginRig(t, nil, nil, ownedSecret(t, c, NextACMEDNSLoginSecret("prod"), newLogin, time.Date(2027, 1, 15, 3, 0, 0, 0, time.UTC)))
	// nlOther is offered while newLogin, written 5 h ago, is held, and the
	// CNAME is known to point at neither: nlOther is written over it.
	g.offer(&nlOther)
	g.pass()
	if h := g.held(); h == nil || *h != nlOther {
		t.Fatalf("held %v, want the offered one stored over the old copy", h)
	}
	storedAt := g.now
	var s corev1.Secret
	if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: NextACMEDNSLoginSecret("prod")}, &s); err != nil {
		t.Fatal(err)
	}
	if got := s.Annotations[AnnotationNextLoginStored]; got != storedAt.UTC().Format(time.RFC3339) {
		t.Fatalf("%s = %q, want the store time", AnnotationNextLoginStored, got)
	}
	_ = g.events()

	// A leader change: the cell offers nothing. Stored 2 minutes ago, it
	// stays.
	g.now = g.now.Add(2 * time.Minute)
	g.offer(nil)
	g.pass()
	if h := g.held(); h == nil || *h != nlOther {
		t.Fatalf("held %v two minutes after the store, want it kept", h)
	}
	// Past the keep, counted from the store, it goes.
	g.now = storedAt.Add(nextLoginKeep + time.Minute)
	g.pass()
	if g.held() != nil {
		t.Fatalf("held %v past the keep, want it dropped", g.held())
	}
	wantEvents(t, g.events(), "Normal ACMEDNSLoginWithdrawn Aerol no longer offers the acme-dns login for sub-2.acme.aerol.net")

	// An annotation that does not parse: the creation time counts.
	old := ownedSecret(t, c, NextACMEDNSLoginSecret("prod"), newLogin, time.Date(2027, 1, 15, 3, 0, 0, 0, time.UTC))
	old.Annotations = map[string]string{AnnotationNextLoginStored: "yesterday"}
	g = newNextLoginRig(t, nil, nil, old)
	g.pass()
	if g.held() != nil {
		t.Fatalf("held %v, created 5 h ago with a bad store time; want it dropped", g.held())
	}
}

// The webhook edge: an admission webhook's answer may quote the Secret it
// refused, password and all. The event names the API server's reason
// code, never the answer's text (review of #2695). events() fails the
// test on a password.
func TestNextACMEDNSLoginWriteErrorsHoldNoPassword(t *testing.T) {
	funcs := interceptor.Funcs{Update: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
		if obj.GetName() == nextLoginName {
			return webhookDenial(obj)
		}
		return cl.Update(ctx, obj, opts...)
	}}
	g := newNextLoginRig(t, &funcs, nil)
	g.offer(&newLogin)
	g.pass()
	g.point(newLogin.FullDomain)
	g.pass()
	g.later()
	g.pass()
	if *g.inUse() != oldLogin {
		t.Fatal("switched through a refused write")
	}
	ev := g.events()
	wantEvents(t, ev, "ACMEDNSLoginStored", "Warning ACMEDNSLoginRefused cannot write Secret edge-acme-dns-login, to switch to the acme-dns login for sub-1.acme.aerol.net: the write failed (reason Forbidden); the next pass tries again")
	if strings.Contains(ev[1], "admission webhook") {
		t.Fatalf("event %q holds the webhook's answer", ev[1])
	}
	if got := writeRefused(errors.New("etcd is down")); got != "the write failed (reason Unknown)" {
		t.Fatalf("writeRefused of a plain error = %q", got)
	}
}

// A Secret by the held login's name that is not a login this operator
// holds is never switched to, whatever the CNAME says: one that is not
// this cell's (a person's), or one whose login is not one (an empty
// password would leave cert-manager's account unusable). An offer then
// stores over this cell's own, and never touches a person's.
func TestNextACMEDNSLoginHeldCopyNotUsable(t *testing.T) {
	c := testCluster()
	notALogin := enrollwire.ACMEDNSLogin{Username: "u-9", Password: "", Subdomain: "sub-9", FullDomain: "sub-9.acme.aerol.net"}
	persons := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: NextACMEDNSLoginSecret("prod"), Namespace: testNS}, Data: loginData(nlOther)}
	for _, tc := range []struct {
		name   string
		secret *corev1.Secret
		points string
		stores bool
	}{
		{"not this cell's", persons, nlOther.FullDomain, false},
		{"not a login", ownedSecret(t, c, NextACMEDNSLoginSecret("prod"), notALogin, time.Date(2027, 1, 15, 7, 0, 0, 0, time.UTC)), notALogin.FullDomain, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newNextLoginRig(t, nil, nil, tc.secret.DeepCopy())
			g.point(tc.points)
			g.pass()
			g.later()
			g.pass()
			if *g.inUse() != oldLogin || len(g.acks()) != 0 || len(g.events()) != 0 {
				t.Fatalf("in use %v, acks %q; want the login in use kept and nothing done", g.inUse(), g.acks())
			}
			g.offer(&newLogin)
			g.pass()
			if stored := g.held() != nil && *g.held() == newLogin; stored != tc.stores {
				t.Fatalf("held %v; want the offer stored %v", g.held(), tc.stores)
			}
			if !tc.stores {
				var s corev1.Secret
				if err := g.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: NextACMEDNSLoginSecret("prod")}, &s); err != nil || loginFromSecret(s.Data) != nlOther || len(s.OwnerReferences) != 0 {
					t.Fatalf("the person's Secret %+v, %v; want it untouched", s.ObjectMeta, err)
				}
				wantEvents(t, g.events(), "Warning ACMEDNSLoginRefused cannot write Secret prod-edge-acme-dns-next, to hold the new acme-dns login for sub-1.acme.aerol.net: Secret aerolvm-system/prod-edge-acme-dns-next is there and is not this cell's")
			}
		})
	}
}

// A new login the cluster refuses to store pages no one: the CNAME still
// leads to the login in use, which cert-manager's account holds, so
// aerolvm_edge_acme_dns_challenge_held stays 1. Only a switch that cannot
// be made counts as refused for the gauge.
func TestNextACMEDNSLoginStoreRefusedKeepsTheGauge(t *testing.T) {
	writeFails := interceptor.Funcs{Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
		if obj.GetName() == NextACMEDNSLoginSecret("prod") {
			return webhookDenial(obj)
		}
		return cl.Create(ctx, obj, opts...)
	}}
	g := newNextLoginRig(t, &writeFails, nil)
	t.Cleanup(func() { edgeACMEDNSChallengeHeld.DeleteLabelValues(g.c.Namespace, g.c.Name) })
	g.point(oldLogin.FullDomain)
	g.offer(&newLogin)
	for range 2 {
		g.fullPass()
		if g.held() != nil {
			t.Fatal("the refused login is held")
		}
		g.wantChallengeHeld(1, true)
	}
	if ev := g.events(); !slices.ContainsFunc(ev, func(e string) bool { return strings.Contains(e, "cannot write Secret "+NextACMEDNSLoginSecret("prod")) }) {
		t.Fatalf("events %q, want the refused store", ev)
	}
}

// The delete of the held copy logs the API server's reason code, never
// the error's message: a webhook on a delete is sent the Secret, and its
// answer may quote the password. An error with no API status logs
// "Unknown", as an event says it (writeRefused).
func TestDeleteHeldNextLoginLogsNoPassword(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  func(client.Object) error
		want string
	}{
		{"a webhook's denial", webhookDenial, `"reason"="Forbidden"`},
		{"a webhook's reason that quotes it", webhookDenialInReason, `"reason"="Unknown"`},
		{"no API status", func(client.Object) error { return errors.New("connection reset: " + newLogin.Password) }, `"reason"="Unknown"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deleteFails := interceptor.Funcs{Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if obj.GetName() == NextACMEDNSLoginSecret("prod") {
					return tc.err(obj)
				}
				return cl.Delete(ctx, obj, opts...)
			}}
			held := ownedSecret(t, testCluster(), NextACMEDNSLoginSecret("prod"), newLogin, time.Time{})
			g := newNextLoginRig(t, &deleteFails, nil, held)
			var lines []string
			ctx := log.IntoContext(context.Background(), funcr.New(func(prefix, args string) { lines = append(lines, args) }, funcr.Options{}))
			g.r.deleteHeldNextLogin(ctx, g.c)
			if len(lines) != 1 || !strings.Contains(lines[0], tc.want) {
				t.Fatalf("log lines %q, want one with %s", lines, tc.want)
			}
			if strings.Contains(lines[0], newLogin.Password) {
				t.Fatalf("the log line holds the password: %s", lines[0])
			}
			if g.held() == nil {
				t.Fatal("the held copy is gone after a refused delete")
			}
		})
	}
}
