package controller

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/enrollwire"
	"github.com/aerol-ai/microvm/pkg/enrollwire/enrolltest"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// The console's tokens, at least enrollwire.MinTokenLen long as real ones are.
const (
	enrollToken  = "tok-console-1-for-tests-0123456789"
	enrollToken2 = "tok-console-2-for-tests-0123456789"
)

// tokenCluster is a remote cell that Aerol manages: a token,
// the enrollment URL, the data-plane CA's chain, and only the data-plane
// pin (the trade adds the orchestrator's).
func tokenCluster(p *enrolltest.PKI) *v1.AerolCluster {
	c := remoteCluster()
	c.UID = "token-uid"
	c.Annotations = nil
	ro := c.Spec.Orchestrator.Remote
	ro.EnrollmentSecret = corev1.LocalObjectReference{}
	ro.EnrollmentTokenSecret = &corev1.LocalObjectReference{Name: "enroll-token"}
	ro.EnrollURL = "https://enroll.aerol.example/"
	ro.DataPlaneCASecret = &corev1.LocalObjectReference{Name: "data-plane-ca"}
	c.Spec.Edge.Domain = "sbx.bank.example"
	c.Spec.Security.ExternalCA = &v1.ExternalCASpec{
		IssuerRef: v1.IssuerRef{Kind: "ClusterIssuer", Name: "bank-data-plane"},
		RolePins:  &v1.RolePinsSpec{DataPlane: []string{subcawire.KeyHash(p.DataPlane.RawSubjectPublicKeyInfo)}},
	}
	return c
}

func tokenSecrets(p *enrolltest.PKI) []client.Object {
	return []client.Object{
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "enroll-token", Namespace: testNS}, Data: map[string][]byte{EnrollmentTokenKey: []byte(enrollToken + "\n")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "data-plane-ca", Namespace: testNS}, Data: map[string][]byte{CABundleKey: []byte(enrolltest.PEM(p.DataPlane, p.Root))}},
	}
}

// enrollRig is a token cell's reconciler against a Fake service, whose
// enrollment for the token has handed out p's CSR; tick moves its clock
// past any wait the service asked for.
type enrollRig struct {
	r    *ClusterReconciler
	api  *fakeAPI
	cl   client.Client
	svc  *enrolltest.Fake
	c    *v1.AerolCluster
	p    *enrolltest.PKI
	now  time.Time
	urls []string
}

func newEnrollRig(t *testing.T, edit func(*v1.AerolCluster), objs ...client.Object) *enrollRig {
	t.Helper()
	return newEnrollRigPKI(t, enrolltest.NewPKI(t), edit, objs...)
}

// newEnrollRigPKI is newEnrollRig with the customer's PKI p.
func newEnrollRigPKI(t *testing.T, p *enrolltest.PKI, edit func(*v1.AerolCluster), objs ...client.Object) *enrollRig {
	t.Helper()
	g := &enrollRig{p: p, svc: &enrolltest.Fake{}, now: time.Now()}
	g.c = tokenCluster(g.p)
	if edit != nil {
		edit(g.c)
	}
	g.svc.Add(enrollToken, enrolltest.Enrollment{State: enrollwire.StateCSRHandedOut, CSR: g.p.CSR})
	g.r, g.api, g.cl = clusterRig(t, g.c, append(tokenSecrets(g.p), objs...)...)
	g.r.Now = func() time.Time { return g.now }
	g.r.Enroll = func(u string) (enrollwire.Service, error) {
		g.urls = append(g.urls, u)
		return g.svc, nil
	}
	return g
}

// keepSubCA puts a signed sub-CA where the trade keeps it: a test that
// starts past CSRHandedOut has its pin.
func (g *enrollRig) keepSubCA(t *testing.T) {
	t.Helper()
	if err := g.cl.Create(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: OrchestratorSubCASecret(g.c.Name), Namespace: testNS},
		Data: map[string][]byte{SubCAKeyCertificate: []byte(g.signed(t, nil))}}); err != nil {
		t.Fatal(err)
	}
}

// pass runs one enrollment pass, a minute after the last. Every pass
// checks that the status it wrote holds no token or credential.
func (g *enrollRig) pass(t *testing.T) (bool, time.Duration) {
	t.Helper()
	g.now = g.now.Add(time.Minute)
	ready, after := g.r.reconcileEnrollment(context.Background(), g.c)
	st, err := json.Marshal(g.c.Status)
	if err != nil {
		t.Fatal(err)
	}
	g.noSecretIn(t, "the status", string(st))
	return ready, after
}

// events drains the recorder, and checks that no event holds a token or
// a credential.
func (g *enrollRig) events(t *testing.T) []string {
	t.Helper()
	ev := subCAEvents(g.r)
	g.noSecretIn(t, "an event", strings.Join(ev, "\n"))
	return ev
}

// noSecretIn fails if text holds a token the cell was given (the console's,
// and whatever its token Secret holds now), or the credential or the
// acme-dns password the service has for one. Values under 6 bytes are
// left out: a test's "cred" or "p" would match ordinary words.
func (g *enrollRig) noSecretIn(t *testing.T, where, text string) {
	t.Helper()
	toks := []string{enrollToken}
	if s, err := getSecret(g.cl, "enroll-token"); err == nil {
		toks = append(toks, strings.TrimSpace(string(s.Data[EnrollmentTokenKey])))
	}
	secrets := toks
	for _, tok := range toks {
		if e, ok := g.svc.Get(tok); ok {
			secrets = append(secrets, e.Credential)
			if e.ACMEDNS != nil {
				secrets = append(secrets, e.ACMEDNS.Password)
			}
		}
	}
	for _, s := range secrets {
		if len(s) >= 6 && strings.Contains(text, s) {
			t.Fatalf("%s holds a secret (%d bytes): %s", where, len(s), text)
		}
	}
}

func (g *enrollRig) enrolled(t *testing.T) *metav1.Condition {
	t.Helper()
	cond := meta.FindStatusCondition(g.c.Status.Conditions, CondEnrolled)
	if cond == nil {
		t.Fatal("no Enrolled condition")
	}
	return cond
}

// signed is the sub-CA p's root signs for the CSR, as asked.
func (g *enrollRig) signed(t *testing.T, edit func(*x509.Certificate)) string {
	t.Helper()
	return g.p.SignBack(t, edit).Certificate
}

func secretData(t *testing.T, cl client.Client, name string) map[string][]byte {
	t.Helper()
	var s corev1.Secret
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: name}, &s); err != nil {
		t.Fatalf("Secret %s: %v", name, err)
	}
	return s.Data
}

// With no sub-CA issuer, a person signs. The whole trade, pass by pass:
// the CSR in the Secret and a Warning told once; the signed sub-CA
// checked, kept and handed back, and its key pinned; the credential kept;
// Linked; and after Linked the token's Secret may go with no word.
func TestEnrollmentByHand(t *testing.T) {
	g := newEnrollRig(t, nil)
	for range 2 {
		if ready, _ := g.pass(t); ready {
			t.Fatal("ready before the credential")
		}
	}
	if got := string(secretData(t, g.cl, SubCAEnrollmentSecret(g.c.Name))[subCAKeyCSR]); got != g.p.CSR {
		t.Fatalf("csr.pem = %q", got)
	}
	if cond := g.enrolled(t); cond.Status != metav1.ConditionFalse || cond.Reason != "CSRHandedOut" || !strings.Contains(cond.Message, "subCAIssuerRef is not set") {
		t.Fatalf("waiting for a person: %+v", cond)
	}
	if ev := g.events(t); len(ev) != 1 || !strings.Contains(ev[0], "SubCAEnrollmentNeedsSigning") || !strings.Contains(ev[0], "no name limits") {
		t.Fatalf("events = %v", ev)
	}
	if g.urls[0] != "https://enroll.aerol.example/" {
		t.Fatalf("enroll URL = %v", g.urls)
	}
	if rolePins(g.c).Orchestrator != nil {
		t.Fatalf("pinned before signing: %v", rolePins(g.c))
	}

	// The person puts the certificate there.
	sub := g.signed(t, nil)
	s := &corev1.Secret{}
	_ = g.cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: SubCAEnrollmentSecret(g.c.Name)}, s)
	s.Data[subCAKeySigned] = []byte(sub)
	if err := g.cl.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if ready, _ := g.pass(t); ready {
		t.Fatal("ready before the credential")
	}
	e, _ := g.svc.Get(enrollToken)
	if e.State != enrollwire.StateSignedSubCABack || e.Back.Certificate != sub || e.Back.Chain != enrolltest.PEM(g.p.Root) || e.Back.DataPlaneCA != enrolltest.PEM(g.p.DataPlane) {
		t.Fatalf("the service got %+v", e.Back)
	}
	pin := e.SubCA.OrchestratorPin
	if g.c.Status.Enrollment.OrchestratorPin != pin || rolePins(g.c).Orchestrator[0] != pin || string(secretData(t, g.cl, OrchestratorSubCASecret(g.c.Name))[SubCAKeyCertificate]) != sub {
		t.Fatalf("pin %q, status %+v, pins %v", pin, g.c.Status.Enrollment, rolePins(g.c))
	}
	if g.c.Spec.Security.ExternalCA.RolePins.Orchestrator != nil {
		t.Fatal("the spec's pins changed")
	}
	if cond := g.enrolled(t); cond.Reason != "SignedSubCABack" {
		t.Fatalf("after the sign-back: %+v", cond)
	}
	if ev := g.events(t); len(ev) != 1 || !strings.Contains(ev[0], "SubCAEnrollmentSigned") {
		t.Fatalf("events = %v", ev)
	}

	// The cell starts: the credential, kept.
	g.svc.Start(enrollToken, "cred-for-the-cell", "")
	if ready, after := g.pass(t); !ready || after != 5*time.Second {
		t.Fatalf("CellStarting: ready %v after %v", ready, after)
	}
	if d := secretData(t, g.cl, EnrollmentCredentialSecret(g.c.Name)); string(d[EnrollmentTokenKey]) != "cred-for-the-cell" {
		t.Fatalf("credential Secret = %v", d)
	}
	cred, err := remoteCredentials(context.Background(), g.cl, g.c)
	if err != nil || cred.Token != "cred-for-the-cell" {
		t.Fatalf("remoteCredentials = %+v, %v", cred, err)
	}
	if cond := g.enrolled(t); cond.Status != metav1.ConditionFalse || cond.Reason != "CellStarting" {
		t.Fatalf("CellStarting: %+v", cond)
	}

	// The first link: Enrolled, and the token is never read again.
	g.svc.Link(enrollToken)
	if ready, _ := g.pass(t); !ready {
		t.Fatal("not ready once Linked")
	}
	if cond := g.enrolled(t); cond.Status != metav1.ConditionTrue || cond.Reason != "Linked" {
		t.Fatalf("Linked: %+v", cond)
	}
	calls := callsOf(g.svc)
	if err := g.cl.Delete(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "enroll-token", Namespace: testNS}}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if ready, _ := g.pass(t); !ready {
			t.Fatal("not ready after the token went")
		}
	}
	if cond := g.enrolled(t); cond.Status != metav1.ConditionTrue || callsOf(g.svc) != calls {
		t.Fatalf("after the token went: %+v, calls %d → %d", cond, calls, callsOf(g.svc))
	}
	if ev := g.events(t); len(ev) != 0 {
		t.Fatalf("events after Linked = %v", ev)
	}
}

func callsOf(f *enrolltest.Fake) int {
	e, _ := f.Get(enrollToken)
	return e.Calls
}

// With a sub-CA issuer: one CertificateRequest with exactly the CSR's
// usages, a wait told once, and the issued certificate handed back.
func TestEnrollmentThroughTheIssuer(t *testing.T) {
	g := newEnrollRig(t, func(c *v1.AerolCluster) {
		c.Spec.Orchestrator.Remote.SubCAIssuerRef = &v1.IssuerRef{Kind: "ClusterIssuer", Name: "bank-root"}
	})
	for range 2 {
		g.pass(t)
	}
	crs := certificateRequests(t, g.cl)
	if len(crs) != 1 {
		t.Fatalf("%d CertificateRequests", len(crs))
	}
	cr := &crs[0]
	usages, _, _ := unstructured.NestedStringSlice(cr.Object, "spec", "usages")
	if strings.Join(usages, ",") != "digital signature,cert sign,crl sign,server auth,client auth" { // enrollwire.SubCAKeyUsage
		t.Fatalf("usages = %v", usages)
	}
	id := csrID(g.p.CSR)
	if cr.GetName() != g.c.Name+"-sub-ca-enroll-"+id[:12] || cr.GetLabels()[LabelSubCAEnrollment] != id[:32] || cr.GetAnnotations()[annotationSubCAEnrollment] != id {
		t.Fatalf("the CertificateRequest = %s %v %v", cr.GetName(), cr.GetLabels(), cr.GetAnnotations())
	}
	if cond := g.enrolled(t); cond.Reason != "CSRHandedOut" || !strings.Contains(cond.Message, "waits for CertificateRequest") {
		t.Fatalf("waiting: %+v", cond)
	}
	if ev := g.events(t); len(ev) != 1 || !strings.Contains(ev[0], "SubCAEnrollmentWaits") || !strings.Contains(ev[0], "cmctl approve") {
		t.Fatalf("waits: %v", ev)
	}
	setCR(t, g.cl, cr, []any{cond("Approved", "True", "policy")}, "")
	g.pass(t)
	if ev := g.events(t); len(ev) != 0 {
		t.Fatalf("approved, issuing: %v", ev)
	}
	sub := g.signed(t, nil)
	cr = &certificateRequests(t, g.cl)[0]
	setCR(t, g.cl, cr, []any{cond("Approved", "True", "policy"), cond("Ready", "True", "Issued")}, sub+enrolltest.PEM(g.p.Root))
	g.pass(t)
	if e, _ := g.svc.Get(enrollToken); e.State != enrollwire.StateSignedSubCABack || e.Back.Certificate != sub || e.Back.Chain != enrolltest.PEM(g.p.Root) {
		t.Fatalf("the service got %+v", e.Back)
	}
	if _, err := getSecret(g.cl, SubCAEnrollmentSecret(g.c.Name)); !apierrors.IsNotFound(err) {
		t.Fatalf("the person's Secret: %v", err)
	}
	g.svc.Start(enrollToken, "cred-from-the-issuer-run", "")
	if ready, _ := g.pass(t); !ready {
		t.Fatal("CellStarting: not ready")
	}
	g.svc.Link(enrollToken)
	if ready, _ := g.pass(t); !ready || g.enrolled(t).Reason != "Linked" {
		t.Fatalf("Linked: ready %v, %+v", ready, g.enrolled(t))
	}
	g.events(t)
}

func getSecret(cl client.Client, name string) (*corev1.Secret, error) {
	var s corev1.Secret
	err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: name}, &s)
	return &s, err
}

// A pass that stopped after it kept the signed sub-CA and before the
// service had it: the next pass hands back the one it kept, and signs
// nothing again.
func TestEnrollmentHandsBackWhatItKept(t *testing.T) {
	g := newEnrollRig(t, nil)
	sub := g.signed(t, nil)
	if err := g.cl.Create(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: OrchestratorSubCASecret(g.c.Name), Namespace: testNS},
		Data: map[string][]byte{SubCAKeyCertificate: []byte(sub)}}); err != nil {
		t.Fatal(err)
	}
	g.pass(t)
	if e, _ := g.svc.Get(enrollToken); e.State != enrollwire.StateSignedSubCABack || e.Back.Certificate != sub {
		t.Fatalf("the service got %+v", e.Back)
	}
	if _, err := getSecret(g.cl, SubCAEnrollmentSecret(g.c.Name)); !apierrors.IsNotFound(err) {
		t.Fatalf("asked a person again: %v", err)
	}
}

// What stops the trade: each one is a condition that names it, a Warning
// once where a person must act, and nothing handed to either side.
func TestEnrollmentRefusals(t *testing.T) {
	limited := func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"cell.example"} }
	for _, tc := range []struct {
		name   string
		edit   func(*v1.AerolCluster)
		setup  func(t *testing.T, g *enrollRig)
		reason string
		want   string
		event  string
	}{
		{name: "no token Secret", setup: func(t *testing.T, g *enrollRig) {
			_ = g.cl.Delete(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "enroll-token", Namespace: testNS}})
		}, reason: "NoToken", want: "Secret enroll-token, the enrollment token Aerol gave you, is missing"},
		{name: "an empty token", setup: func(t *testing.T, g *enrollRig) {
			s, _ := getSecret(g.cl, "enroll-token")
			s.Data[EnrollmentTokenKey] = []byte(" ")
			_ = g.cl.Update(context.Background(), s)
		}, reason: "NoToken", want: `has no "token"`},
		// A cut-off paste is never sent; the answer says to get a new
		// token, not that the service is unreachable. Through the HTTP
		// client, as in a cell: the client holds the floor.
		{name: "a cut-off token", setup: func(t *testing.T, g *enrollRig) {
			_, c := enrolltest.Serve(t, g.svc)
			g.r.Enroll = func(string) (enrollwire.Service, error) { return c, nil }
			s, _ := getSecret(g.cl, "enroll-token")
			s.Data[EnrollmentTokenKey] = []byte(enrollToken[:enrollwire.MinTokenLen-1])
			_ = g.cl.Update(context.Background(), s)
		}, reason: "TokenRefused", want: "the token is not 32 to 512 printable characters", event: "EnrollmentRefused"},
		{name: "a revoked token", setup: func(t *testing.T, g *enrollRig) {
			g.svc.Update(enrollToken, func(e *enrolltest.Enrollment) { e.Revoked = true })
		}, reason: "TokenRefused", want: "Get a new enrollment token", event: "EnrollmentRefused"},
		{name: "the service is down", setup: func(t *testing.T, g *enrollRig) {
			g.svc.Err = enrollwire.Errorf(enrollwire.CodeUnavailable, "maintenance")
		}, reason: "Unreachable", want: "maintenance"},
		{name: "the data-plane CA is not pinned", edit: func(c *v1.AerolCluster) {
			c.Spec.Security.ExternalCA.RolePins.DataPlane = []string{"sha256:" + strings.Repeat("e", 64)}
		}, reason: "Refused", want: "is not on security.externalCA.rolePins.dataPlane", event: "EnrollmentRefused"},
		{name: "the data-plane Secret holds one certificate", setup: func(t *testing.T, g *enrollRig) {
			s, _ := getSecret(g.cl, "data-plane-ca")
			s.Data[CABundleKey] = []byte(enrolltest.PEM(g.p.DataPlane))
			_ = g.cl.Update(context.Background(), s)
		}, reason: "Refused", want: "your data-plane CA first and your root last", event: "EnrollmentRefused"},
		{name: "a sub-CA with name limits", setup: func(t *testing.T, g *enrollRig) {
			if err := g.cl.Create(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: SubCAEnrollmentSecret(g.c.Name), Namespace: testNS},
				Data: map[string][]byte{subCAKeyCSR: []byte(g.p.CSR), subCAKeySigned: []byte(g.signed(t, limited))}}); err != nil {
				t.Fatal(err)
			}
		}, reason: "CSRHandedOut", want: "carries name limits", event: "EnrollmentRefused"},
		{name: "a wider CSR from the service", setup: func(t *testing.T, g *enrollRig) {
			lim := enrolltest.Limits()
			lim.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
			g.svc.Update(enrollToken, func(e *enrolltest.Enrollment) { e.CSR = enrolltest.CSR(t, g.p.SubKey, enrolltest.SubCAName, lim) })
		}, reason: "Refused", want: "extended key usage", event: "EnrollmentRefused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newEnrollRig(t, tc.edit)
			if tc.setup != nil {
				tc.setup(t, g)
			}
			if ready, _ := g.pass(t); ready {
				t.Fatal("ready")
			}
			cond := g.enrolled(t)
			if cond.Status != metav1.ConditionFalse || cond.Reason != tc.reason || !strings.Contains(cond.Message, tc.want) {
				t.Fatalf("condition = %+v, want %s with %q", cond, tc.reason, tc.want)
			}
			ev := g.events(t)
			if tc.event != "" && (len(ev) != 1 || !strings.Contains(ev[0], tc.event)) {
				t.Fatalf("events = %v, want one %s", ev, tc.event)
			}
			if e, _ := g.svc.Get(enrollToken); e.Back != nil {
				t.Fatal("something was handed back")
			}
			if _, err := getSecret(g.cl, EnrollmentCredentialSecret(g.c.Name)); !apierrors.IsNotFound(err) {
				t.Fatal("a credential was written")
			}
			if strings.Contains(cond.Message, enrollToken) {
				t.Fatal("the token is in the condition")
			}
		})
	}
}

// At CellStarting: the acme-dns login goes to its Secret and nowhere
// else; an answer for another edge domain is refused and nothing is kept.
func TestEnrollmentKeepsTheLoginOnly(t *testing.T) {
	login := &enrollwire.ACMEDNSLogin{Username: "u-1", Password: "pw-very-secret", Subdomain: "s-1", FullDomain: "s-1.acme.aerol.example"}
	started := func(t *testing.T, g *enrollRig, domain string) {
		t.Helper()
		g.keepSubCA(t)
		if err := g.svc.Update(enrollToken, func(e *enrolltest.Enrollment) {
			e.State, e.ACMEDNS, e.Domain, e.Credential = enrollwire.StateCellStarting, login, domain, "cred-1"
		}); !err {
			t.Fatal("no enrollment")
		}
	}
	t.Run("the login", func(t *testing.T) {
		g := newEnrollRig(t, nil)
		started(t, g, "sbx.bank.example")
		if ready, _ := g.pass(t); !ready {
			t.Fatal("not ready")
		}
		d := secretData(t, g.cl, DefaultACMEDNSLoginSecret)
		if string(d["password"]) != login.Password || string(d["fulldomain"]) != login.FullDomain || string(d["username"]) != "u-1" || string(d["subdomain"]) != "s-1" {
			t.Fatalf("login Secret = %v", d)
		}
		all := strings.Join(g.events(t), "\n") + g.c.Status.Enrollment.State + g.c.Status.Enrollment.OrchestratorPin
		for _, cd := range g.c.Status.Conditions {
			all += cd.Message + cd.Reason
		}
		if strings.Contains(all, login.Password) || strings.Contains(all, "cred-1") {
			t.Fatal("a secret is in the status or an event")
		}
	})
	t.Run("the chart's login Secret", func(t *testing.T) {
		g := newEnrollRig(t, func(c *v1.AerolCluster) { c.Annotations = map[string]string{AnnotationEdgeACMEDNSLogin: "edge-login"} })
		started(t, g, "")
		g.pass(t)
		if string(secretData(t, g.cl, "edge-login")["password"]) != login.Password {
			t.Fatal("not in the chart's login Secret")
		}
	})
	t.Run("another domain", func(t *testing.T) {
		g := newEnrollRig(t, nil)
		started(t, g, "sbx.other.example")
		if ready, _ := g.pass(t); ready {
			t.Fatal("ready")
		}
		if cond := g.enrolled(t); cond.Reason != "Refused" || !strings.Contains(cond.Message, "holds edge domain sbx.other.example") {
			t.Fatalf("condition = %+v", cond)
		}
		for _, name := range []string{EnrollmentCredentialSecret(g.c.Name), DefaultACMEDNSLoginSecret} {
			if _, err := getSecret(g.cl, name); !apierrors.IsNotFound(err) {
				t.Fatalf("%s was written", name)
			}
		}
	})
}

// The service's pace: a pass inside the wait it asked for does not call
// it again.
func TestEnrollmentKeepsThePace(t *testing.T) {
	g := newEnrollRig(t, nil)
	g.svc.Update(enrollToken, func(e *enrolltest.Enrollment) { e.State = enrollwire.StateReserved })
	if _, after := g.pass(t); after != 5*time.Second {
		t.Fatalf("after = %v", after)
	}
	calls := callsOf(g.svc)
	g.now = g.now.Add(-time.Minute + time.Second) // pass adds a minute: one second later
	if _, after := g.pass(t); after <= 0 || callsOf(g.svc) != calls {
		t.Fatalf("called again inside the wait: after %v, calls %d → %d", after, calls, callsOf(g.svc))
	}
	if cond := g.enrolled(t); cond.Reason != "Reserved" {
		t.Fatalf("condition = %+v", cond)
	}
	// A new token (a re-issue) goes at once.
	g.svc.Add(enrollToken2, enrolltest.Enrollment{State: enrollwire.StateReserved})
	s, _ := getSecret(g.cl, "enroll-token")
	s.Data[EnrollmentTokenKey] = []byte(enrollToken2)
	if err := g.cl.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	g.now = g.now.Add(-time.Minute + time.Second)
	g.pass(t)
	if e, _ := g.svc.Get(enrollToken2); e.Calls != 1 {
		t.Fatalf("the new token waited: %d calls", e.Calls)
	}
}

// A whole pass of the cell: nothing past the trade runs until the
// credential is there, and then the API client gets the traded one.
func TestEnrollmentGatesTheCell(t *testing.T) {
	ctx := context.Background()
	p := enrolltest.NewPKI(t)
	c := tokenCluster(p)
	objs := tokenSecrets(p)
	for _, s := range dataRingSecrets() {
		objs = append(objs, s)
	}
	r, api, cl := clusterRig(t, c, objs...)
	svc := &enrolltest.Fake{}
	svc.Add(enrollToken, enrolltest.Enrollment{State: enrollwire.StateReserved})
	r.Enroll = func(string) (enrollwire.Service, error) { return svc, nil }
	res, err := r.Reconcile(ctx, reconcileReq())
	if err != nil || res.RequeueAfter != 5*time.Second {
		t.Fatalf("reconcile = %+v, %v", res, err)
	}
	if len(api.clients) != 0 || len(nodesByRole(t, cl)) != 0 {
		t.Fatalf("ran past the trade: %d clients, nodes %v", len(api.clients), nodesByRole(t, cl))
	}
	var got v1.AerolCluster
	_ = cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &got)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondEnrolled); cond == nil || cond.Reason != "Reserved" || got.Status.Enrollment.State != "Reserved" {
		t.Fatalf("status = %+v", got.Status)
	}

	// The cell starts (as if the sub-CA was signed): the traded credential.
	sub := p.SignBack(t, nil).Certificate
	_ = cl.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: OrchestratorSubCASecret("prod"), Namespace: testNS}, Data: map[string][]byte{SubCAKeyCertificate: []byte(sub)}})
	svc.Update(enrollToken, func(e *enrolltest.Enrollment) {
		e.State, e.Credential, e.CABundle = enrollwire.StateCellStarting, "cred-2", enrolltest.PEM(p.Root)
	})
	r.Now = func() time.Time { return time.Now().Add(time.Hour) }
	if _, err := r.Reconcile(ctx, reconcileReq()); err != nil {
		t.Fatal(err)
	}
	if len(api.clients) == 0 || api.clients[0].cred.Token != "cred-2" || api.clients[0].cred.CABundle != enrolltest.PEM(p.Root) {
		t.Fatalf("clients = %+v", api.clients)
	}
	var cm corev1.ConfigMap
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: CAPinsConfigMap("prod")}, &cm); err != nil || !strings.Contains(cm.Data[CAPinsKey], subPin(t, sub)) {
		t.Fatalf("pins file = %v, %v", cm.Data, err)
	}
}

func subPin(t *testing.T, sub string) string {
	t.Helper()
	certs, err := subcawire.ParseChain(sub)
	if err != nil {
		t.Fatal(err)
	}
	return subcawire.KeyHash(certs[0].RawSubjectPublicKeyInfo)
}

// The settings of a token cell, as refuseOrchestrator checks them.
func TestCheckEnrollment(t *testing.T) {
	p := enrolltest.NewPKI(t)
	for _, tc := range []struct {
		name string
		edit func(c *v1.AerolCluster)
		want string
	}{
		{"good", func(*v1.AerolCluster) {}, ""},
		{"both", func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.EnrollmentSecret.Name = "enroll" }, "are both set"},
		{"neither", func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.EnrollmentTokenSecret = nil }, "needs enrollmentTokenSecret"},
		{"an empty token name", func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.EnrollmentTokenSecret.Name = "" }, "enrollmentTokenSecret.name is empty"},
		{"no data-plane chain", func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.DataPlaneCASecret = nil }, "needs dataPlaneCASecret"},
		{"no enroll URL", func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.EnrollURL = "" }, "needs enrollURL"},
		{"an http enroll URL", func(c *v1.AerolCluster) { c.Spec.Orchestrator.Remote.EnrollURL = "http://enroll.aerol.example" }, "orchestrator.remote.enrollURL"},
		{"the lab's no-pins switch", func(c *v1.AerolCluster) { c.Annotations = map[string]string{AnnotationInsecureNoRolePins: "true"} }, "cannot go with enrollmentTokenSecret"},
		{"an enroll URL with a credential", func(c *v1.AerolCluster) {
			ro := c.Spec.Orchestrator.Remote
			ro.EnrollmentTokenSecret, ro.EnrollmentSecret.Name = nil, "enroll"
		}, "are for enrollmentTokenSecret only"},
	} {
		c := tokenCluster(p)
		tc.edit(c)
		got := checkEnrollment(c, c.Spec.Orchestrator.Remote)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: checkEnrollment = %q, want %q", tc.name, got, tc.want)
		}
	}
	// refuseSpec takes a token cell with no orchestrator pin yet.
	if why := refuseSpec(tokenCluster(p)); why != "" {
		t.Fatalf("refuseSpec = %q", why)
	}
}

// A signer that sets no path length (cert-manager's CA issuer): handed
// back, with a Warning once and a note on the condition for as long as
// the cell has that sub-CA.
func TestEnrollmentWithNoPathLength(t *testing.T) {
	g := newEnrollRig(t, nil)
	if err := g.cl.Create(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: SubCAEnrollmentSecret(g.c.Name), Namespace: testNS},
		Data: map[string][]byte{subCAKeyCSR: []byte(g.p.CSR), subCAKeySigned: []byte(g.signed(t, func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = -1, false }))}}); err != nil {
		t.Fatal(err)
	}
	g.pass(t)
	if e, _ := g.svc.Get(enrollToken); e.State != enrollwire.StateSignedSubCABack {
		t.Fatalf("state = %s", e.State)
	}
	if ev := g.events(t); len(ev) != 1 || !strings.HasPrefix(ev[0], "Warning SubCAEnrollmentSigned") || !strings.Contains(ev[0], "no path length limit") {
		t.Fatalf("events = %v", ev)
	}
	g.svc.Start(enrollToken, "cred", "")
	for range 2 {
		g.pass(t)
	}
	if cond := g.enrolled(t); cond.Reason != "CellStarting" || strings.Count(cond.Message, "Note: the orchestrator sub-CA has no path length limit") != 1 {
		t.Fatalf("condition = %+v", cond)
	}
}

// The same sub-CA (no path length: cert-manager's CA issuer) under a root
// with path length 1, as the managed install makes it since #2783: the
// root keeps the sub-CA from signing any CA a verifier takes, so there is
// no Warning and no note. It is handed back and the cell starts as above.
func TestEnrollmentUnderARootWithAPathLength(t *testing.T) {
	p := enrolltest.NewPKIWithRoot(t, func(c *x509.Certificate) { c.MaxPathLen = 1 })
	if p.Root.MaxPathLen != 1 {
		t.Fatalf("root path length = %d", p.Root.MaxPathLen)
	}
	g := newEnrollRigPKI(t, p, nil)
	if err := g.cl.Create(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: SubCAEnrollmentSecret(g.c.Name), Namespace: testNS},
		Data: map[string][]byte{subCAKeyCSR: []byte(g.p.CSR), subCAKeySigned: []byte(g.signed(t, func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = -1, false }))}}); err != nil {
		t.Fatal(err)
	}
	g.pass(t)
	if e, _ := g.svc.Get(enrollToken); e.State != enrollwire.StateSignedSubCABack {
		t.Fatalf("state = %s", e.State)
	}
	if ev := g.events(t); len(ev) != 1 || !strings.HasPrefix(ev[0], "Normal SubCAEnrollmentSigned") || strings.Contains(ev[0], "path length") {
		t.Fatalf("events = %v", ev)
	}
	g.svc.Start(enrollToken, "cred", "")
	for range 2 {
		g.pass(t)
	}
	if cond := g.enrolled(t); cond.Reason != "CellStarting" || strings.Contains(cond.Message, "path length") {
		t.Fatalf("condition = %+v", cond)
	}
}

// After Linked a new token in the Secret is not traded: one Normal event,
// and the same token again says nothing.
func TestEnrollmentTokenAfterLink(t *testing.T) {
	g := newEnrollRig(t, nil)
	g.keepSubCA(t)
	g.svc.Update(enrollToken, func(e *enrolltest.Enrollment) { e.State, e.Credential = enrollwire.StateCellStarting, "cred" })
	g.pass(t)
	if d := secretData(t, g.cl, EnrollmentCredentialSecret(g.c.Name)); string(d[tradedTokenKey]) != tokenHash(enrollToken) {
		t.Fatalf("traded hash = %q", d[tradedTokenKey])
	}
	g.svc.Link(enrollToken)
	for range 2 {
		g.pass(t)
	}
	if ev := g.events(t); len(ev) != 0 {
		t.Fatalf("the traded token, after Linked: %v", ev)
	}
	s, _ := getSecret(g.cl, "enroll-token")
	s.Data[EnrollmentTokenKey] = []byte(enrollToken2)
	if err := g.cl.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	calls := callsOf(g.svc)
	for range 3 {
		if ready, _ := g.pass(t); !ready {
			t.Fatal("not ready")
		}
	}
	if ev := g.events(t); len(ev) != 1 || !strings.HasPrefix(ev[0], "Normal EnrollmentTokenIgnored") || strings.Contains(ev[0], enrollToken2) {
		t.Fatalf("events = %v", ev)
	}
	if callsOf(g.svc) != calls {
		t.Fatal("traded after Linked")
	}
	// A deleted cluster's memory goes with it.
	g.r.forgetEnrollment(types.NamespacedName{Namespace: testNS, Name: g.c.Name})
	if len(g.r.enrollMem) != 0 {
		t.Fatalf("memory = %v", g.r.enrollMem)
	}
}

// refusingSend is a service that refuses every sign-back.
type refusingSend struct{ *enrolltest.Fake }

func (refusingSend) SendSubCA(context.Context, string, enrollwire.SignBack) (enrollwire.TradeAnswer, error) {
	return enrollwire.TradeAnswer{}, &enrollwire.Error{Code: enrollwire.CodeSubCARefused, Message: "the chain does not end at the root"}
}

// A failed call: when the operator looks again, and what it says.
func TestEnrollmentCallFailures(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		after  time.Duration
		reason string
		want   string
	}{
		{"rate limited", &enrollwire.Error{Code: enrollwire.CodeRateLimited, Message: "slow down", RetryAfter: 2 * time.Minute}, 2 * time.Minute, "Unreachable", "slow down"},
		{"unavailable, no time", &enrollwire.Error{Code: enrollwire.CodeUnavailable, Message: "maintenance"}, enrollRetry, "Unreachable", "maintenance"},
		{"wrong state", &enrollwire.Error{Code: enrollwire.CodeWrongState, Message: "moved on"}, enrollRetry, "Unreachable", "moved on"},
		// A missing or changed bearer is not a dead token: asked again.
		{"bad request", &enrollwire.Error{Code: enrollwire.CodeBadRequest, Message: "no enrollment token reached the service"}, enrollRetry, "BadRequest", "such as a proxy"},
		{"a wait past the wire's bound", &enrollwire.Error{Code: enrollwire.CodeUnavailable, Message: "down", RetryAfter: 5 * time.Hour}, enrollwire.MaxRetryAfter, "Unreachable", "down"},
		{"the network", errors.New("dial tcp: connection refused"), enrollRetry, "Unreachable", "connection refused"},
		{"an expired reservation", &enrollwire.Error{Code: enrollwire.CodeReservationExpired, Message: "gone"}, enrollRefusedRetry, "TokenRefused", "Get a new enrollment token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newEnrollRig(t, nil)
			g.svc.Err = tc.err
			if _, after := g.pass(t); after != tc.after {
				t.Fatalf("after = %v, want %v", after, tc.after)
			}
			if cond := g.enrolled(t); cond.Reason != tc.reason || !strings.Contains(cond.Message, tc.want) {
				t.Fatalf("condition = %+v", cond)
			}
		})
	}
	t.Run("the sign-back refused", func(t *testing.T) {
		g := newEnrollRig(t, nil)
		g.r.Enroll = func(string) (enrollwire.Service, error) { return refusingSend{g.svc}, nil }
		_ = g.cl.Create(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: SubCAEnrollmentSecret(g.c.Name), Namespace: testNS},
			Data: map[string][]byte{subCAKeyCSR: []byte(g.p.CSR), subCAKeySigned: []byte(g.signed(t, nil))}})
		if _, after := g.pass(t); after != enrollRefusedRetry {
			t.Fatalf("after = %v", after)
		}
		if cond := g.enrolled(t); cond.Reason != "SubCARefused" || !strings.Contains(cond.Message, "does not end at the root") || !strings.Contains(cond.Message, "then delete Secret prod-orchestrator-sub-ca") {
			t.Fatalf("condition = %+v", cond)
		}
		if ev := g.events(t); len(ev) != 1 || !strings.Contains(ev[0], "EnrollmentRefused") {
			t.Fatalf("events = %v", ev)
		}
	})
	t.Run("no client for the URL", func(t *testing.T) {
		g := newEnrollRig(t, nil)
		g.r.Enroll = func(string) (enrollwire.Service, error) { return nil, errors.New("bad URL") }
		if ready, _ := g.pass(t); ready {
			t.Fatal("ready")
		}
		if cond := g.enrolled(t); cond.Reason != "Unsupported" {
			t.Fatalf("condition = %+v", cond)
		}
	})
}

// tokenCellRig is a whole token cell whose service answers CellStarting,
// with the sub-CA kept or not.
func tokenCellRig(t *testing.T, keepSubCA bool) (*ClusterReconciler, *fakeAPI, client.Client, *enrolltest.Fake) {
	t.Helper()
	p := enrolltest.NewPKI(t)
	objs := tokenSecrets(p)
	for _, s := range dataRingSecrets() {
		objs = append(objs, s)
	}
	if keepSubCA {
		objs = append(objs, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: OrchestratorSubCASecret("prod"), Namespace: testNS},
			Data: map[string][]byte{SubCAKeyCertificate: []byte(p.SignBack(t, nil).Certificate)}})
	}
	r, api, cl := clusterRig(t, tokenCluster(p), objs...)
	svc := &enrolltest.Fake{}
	svc.Add(enrollToken, enrolltest.Enrollment{State: enrollwire.StateCellStarting, Credential: "cred-1", CABundle: enrolltest.PEM(p.Root)})
	r.Enroll = func(string) (enrollwire.Service, error) { return svc, nil }
	step := time.Duration(0)
	r.Now = func() time.Time { step += time.Hour; return time.Now().Add(step) }
	return r, api, cl, svc
}

func clusterNow(t *testing.T, cl client.Client) *v1.AerolCluster {
	t.Helper()
	var c v1.AerolCluster
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	return &c
}

// After Linked the credential's Secret goes: the cell says so and how to
// get it back (the token is spent), and checks again at the usual pace,
// not every second.
func TestEnrollmentLinkedCredentialGone(t *testing.T) {
	ctx := context.Background()
	r, _, cl, svc := tokenCellRig(t, true)
	if _, err := r.Reconcile(ctx, reconcileReq()); err != nil {
		t.Fatal(err)
	}
	svc.Link(enrollToken)
	if _, err := r.Reconcile(ctx, reconcileReq()); err != nil {
		t.Fatal(err)
	}
	if got := clusterNow(t, cl).Status.Enrollment.State; got != "Linked" {
		t.Fatalf("state = %q", got)
	}
	_ = cl.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: EnrollmentCredentialSecret("prod"), Namespace: testNS}})
	calls := callsOf(svc)
	for range 2 {
		res, err := r.Reconcile(ctx, reconcileReq())
		if err != nil || res.RequeueAfter != 10*time.Second {
			t.Fatalf("reconcile = %+v, %v", res, err)
		}
	}
	c := clusterNow(t, cl)
	cond := meta.FindStatusCondition(c.Status.Conditions, CondOrchestratorReachable)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "NoEnrollmentCredential" || !strings.Contains(cond.Message, "is spent: restore Secret prod-enrollment") {
		t.Fatalf("OrchestratorReachable = %+v", cond)
	}
	if callsOf(svc) != calls {
		t.Fatal("traded after Linked")
	}
}

// The credential without the pin (the sub-CA's Secret lost): no API
// client, no node, and a condition that says what to restore.
func TestEnrollmentHoldsWithoutThePin(t *testing.T) {
	ctx := context.Background()
	r, api, cl, _ := tokenCellRig(t, false)
	res, err := r.Reconcile(ctx, reconcileReq())
	if err != nil || res.RequeueAfter != enrollRetry {
		t.Fatalf("reconcile = %+v, %v", res, err)
	}
	if len(api.clients) != 0 || len(nodesByRole(t, cl)) != 0 {
		t.Fatalf("ran without the pin: %d clients, nodes %v", len(api.clients), nodesByRole(t, cl))
	}
	c := clusterNow(t, cl)
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondEnrolled); cond == nil || cond.Reason != "NoOrchestratorPin" || !strings.Contains(cond.Message, "Secret prod-orchestrator-sub-ca") {
		t.Fatalf("Enrolled = %+v", cond)
	}
	var cm corev1.ConfigMap
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: CAPinsConfigMap("prod")}, &cm); !apierrors.IsNotFound(err) {
		t.Fatalf("pins file: %v", err)
	}
}

// A Secret of the same name that the cell did not make is never taken
// over: nothing is kept, and the condition says which and why.
func TestEnrollmentLeavesOthersSecrets(t *testing.T) {
	for _, name := range []string{DefaultACMEDNSLoginSecret, "prod-enrollment"} {
		t.Run(name, func(t *testing.T) {
			theirs := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNS}, Data: map[string][]byte{"mine": []byte("x")}}
			g := newEnrollRig(t, nil, theirs)
			g.svc.Update(enrollToken, func(e *enrolltest.Enrollment) {
				e.State, e.Credential = enrollwire.StateCellStarting, "cred"
				e.ACMEDNS = &enrollwire.ACMEDNSLogin{Username: "u", Password: "p", Subdomain: "s", FullDomain: "s.acme.example"}
			})
			if ready, _ := g.pass(t); ready {
				t.Fatal("ready")
			}
			if cond := g.enrolled(t); cond.Reason != "Refused" || !strings.Contains(cond.Message, "Secret aerolvm-system/"+name+" is there and is not this cell's") {
				t.Fatalf("condition = %+v", cond)
			}
			if d := secretData(t, g.cl, name); string(d["mine"]) != "x" || len(d) != 1 {
				t.Fatalf("their Secret changed: %v", d)
			}
			if _, err := getSecret(g.cl, "prod-enrollment"); name != "prod-enrollment" && !apierrors.IsNotFound(err) {
				t.Fatal("a credential was kept")
			}
		})
	}
}

// A re-issued token hands out a new CSR while a person signs by hand:
// the Secret starts again with the new CSR, the certificate signed for
// the old one goes, nothing is handed back, and the person is told.
func TestEnrollmentByHandNewCSR(t *testing.T) {
	g := newEnrollRig(t, nil)
	g.pass(t)
	if ev := g.events(t); len(ev) != 1 || !strings.Contains(ev[0], "SubCAEnrollmentNeedsSigning") {
		t.Fatalf("events = %v", ev)
	}
	s, _ := getSecret(g.cl, SubCAEnrollmentSecret(g.c.Name))
	s.Data[subCAKeySigned] = []byte(g.signed(t, nil))
	if err := g.cl.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	p2 := enrolltest.NewPKI(t)
	g.svc.Add(enrollToken2, enrolltest.Enrollment{State: enrollwire.StateCSRHandedOut, CSR: p2.CSR})
	tok, _ := getSecret(g.cl, "enroll-token")
	tok.Data[EnrollmentTokenKey] = []byte(enrollToken2)
	if err := g.cl.Update(context.Background(), tok); err != nil {
		t.Fatal(err)
	}
	if ready, _ := g.pass(t); ready {
		t.Fatal("ready")
	}
	d := secretData(t, g.cl, SubCAEnrollmentSecret(g.c.Name))
	if string(d[subCAKeyCSR]) != p2.CSR || len(d[subCAKeySigned]) != 0 {
		t.Fatalf("the Secret kept the old request: csr is the new one %v, signed %d bytes", string(d[subCAKeyCSR]) == p2.CSR, len(d[subCAKeySigned]))
	}
	for _, tk := range []string{enrollToken, enrollToken2} {
		if e, _ := g.svc.Get(tk); e.Back != nil {
			t.Fatalf("handed back under %s: %+v", tk, e.Back)
		}
	}
	if cond := g.enrolled(t); cond.Reason != "CSRHandedOut" || !strings.Contains(cond.Message, "signed by a person") {
		t.Fatalf("condition = %+v", cond)
	}
	if ev := g.events(t); len(ev) != 1 || !strings.Contains(ev[0], "SubCAEnrollmentNeedsSigning") {
		t.Fatalf("the new request was not told: %v", ev)
	}
}

// A kept sub-CA that no longer passes (here its end is past) is not
// handed back: the root signs again, and the new one replaces it.
func TestEnrollmentSignsAgainForABadKeptSubCA(t *testing.T) {
	g := newEnrollRig(t, nil)
	stale := g.signed(t, func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour)
	})
	if err := g.cl.Create(context.Background(), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: OrchestratorSubCASecret(g.c.Name), Namespace: testNS},
		Data: map[string][]byte{SubCAKeyCertificate: []byte(stale)}}); err != nil {
		t.Fatal(err)
	}
	g.pass(t)
	if e, _ := g.svc.Get(enrollToken); e.Back != nil {
		t.Fatalf("the stale sub-CA was handed back: %+v", e.Back)
	}
	if cond := g.enrolled(t); cond.Reason != "CSRHandedOut" || !strings.Contains(cond.Message, "signed by a person") {
		t.Fatalf("not asked to sign again: %+v", cond)
	}
	if string(secretData(t, g.cl, SubCAEnrollmentSecret(g.c.Name))[subCAKeyCSR]) != g.p.CSR {
		t.Fatal("no request for a person")
	}
	fresh := g.signed(t, nil)
	s, _ := getSecret(g.cl, SubCAEnrollmentSecret(g.c.Name))
	s.Data[subCAKeySigned] = []byte(fresh)
	if err := g.cl.Update(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	g.pass(t)
	if e, _ := g.svc.Get(enrollToken); e.State != enrollwire.StateSignedSubCABack || e.Back.Certificate != fresh {
		t.Fatalf("the service got %+v", e.Back)
	}
	if got := string(secretData(t, g.cl, OrchestratorSubCASecret(g.c.Name))[SubCAKeyCertificate]); got != fresh {
		t.Fatal("the kept sub-CA was not replaced")
	}
	g.events(t)
}
