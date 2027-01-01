package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/enrollwire"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// The enrollment token trade (plans/managed-sandbox-plane.md Phase 5 item
// 3, ER20; the wire and its checks are pkg/enrollwire). A remote cell that
// Aerol manages starts with a one-time token, not a credential:
//
//	operator ─► Trade(token)              ◄─ Reserved: wait
//	                                      ◄─ CSRHandedOut: the sub-CA's CSR
//	  your root signs it: subCAIssuerRef (one CertificateRequest), or a
//	  person (Secret <cluster>-sub-ca-enrollment); CheckSubCA; the signed
//	  sub-CA goes in <cluster>-orchestrator-sub-ca, and its key is the
//	  orchestrator's role pin from then on
//	operator ─► SendSubCA(token, signed)  ◄─ SignedSubCABack: wait
//	operator ─► Trade(token)              ◄─ CellStarting: the credential,
//	  kept in <cluster>-enrollment; from here on today's path
//	  (remoteCredentials, Ready, the joins)
//	a gateway links                       ◄─ Linked: Enrolled=True
//
// The token works until the first link, and the service answers a repeated
// call in the same state the same way, so a pass that stops anywhere is
// simply run again. A new token in the Secret before the first link is
// traded on the next pass (a re-issue; the service revokes the old one).
// Once Linked the operator never trades again: the token's Secret may go,
// and a new token there gets one Normal event and nothing else.
//
// The token, the credential and the acme-dns password are never in a
// condition, an event or a log line.

const (
	// CondEnrolled says where a remote cell's enrollment stands. True only
	// at Linked; until then its reason is the state, or what stops it.
	CondEnrolled = "Enrolled"
	// LabelSubCAEnrollment marks the CertificateRequest of the first
	// signing: the first 32 hex digits of its CSR's hash.
	LabelSubCAEnrollment = "aerolvm.io/sub-ca-enrollment"
	// annotationSubCAEnrollment is the CSR's whole hash on it.
	annotationSubCAEnrollment = "aerolvm.io/sub-ca-enrollment-csr"
	// DefaultACMEDNSLoginSecret is where an acme-dns login from the trade
	// goes when edge.acmeDNS.loginSecret names none.
	DefaultACMEDNSLoginSecret = "aerolvm-acme-dns-login"
	// SubCAKeyCertificate is the key of <cluster>-orchestrator-sub-ca: the
	// signed sub-CA, then the CAs between it and the root. No key: the
	// sub-CA's key never leaves Aerol's side.
	SubCAKeyCertificate = "tls.crt"
	// enrollRetry is how long to wait when the service names no time.
	enrollRetry = 30 * time.Second
	// enrollRefusedRetry is how long to wait after a refusal a person
	// must fix: a new token, a signed certificate, a Secret.
	enrollRefusedRetry = time.Minute
	// tradedTokenKey, in the credential Secret, is the SHA-256 of the
	// token the credential came from: a token seen after Linked is told
	// apart from that one without keeping it.
	tradedTokenKey = "traded-token-sha256"
)

// enrollMemory is one cluster's enrollment memory, for the operator's life.
type enrollMemory struct {
	// at is when the next trade of token may go: the service asks for
	// its own pace, and a pass may come every few seconds. A new token
	// (its hash) does not wait.
	at    time.Time
	token string
	// event is the last event's key: each is told once.
	event string
}

// EnrollmentCredentialSecret holds the credential the trade gave (key
// token) and the CA bundle for apiURL (key ca.crt), when one came.
func EnrollmentCredentialSecret(cluster string) string { return cluster + "-enrollment" }

// OrchestratorSubCASecret holds the sub-CA the operator had signed.
func OrchestratorSubCASecret(cluster string) string { return cluster + "-orchestrator-sub-ca" }

// SubCAEnrollmentSecret is where a person signs the first sub-CA: the CSR
// in csr.pem, the signed certificate in signed.pem.
func SubCAEnrollmentSecret(cluster string) string { return cluster + "-sub-ca-enrollment" }

// EnrollFactory makes the enrollment service client for enrollURL.
type EnrollFactory func(enrollURL string) (enrollwire.Service, error)

// DefaultEnrollFactory calls the service over HTTPS, trusting the system
// roots: the enrollment service has a public certificate, and nothing of
// the cell's CA is on this side before the trade.
func DefaultEnrollFactory(enrollURL string) (enrollwire.Service, error) {
	return enrollwire.NewClient(enrollURL, nil)
}

// enrollmentMode: a remote cell that trades a token for its credential.
func enrollmentMode(c *v1.AerolCluster) bool {
	ro := remoteOrchestrator(c)
	return ro != nil && ro.EnrollmentTokenSecret != nil
}

// enrolledPin is the orchestrator role pin the trade gave, or "".
func enrolledPin(c *v1.AerolCluster) string {
	if enrollmentMode(c) && c.Status.Enrollment != nil {
		return c.Status.Enrollment.OrchestratorPin
	}
	return ""
}

// checkEnrollment names what is wrong with a token cell's settings, or "".
func checkEnrollment(c *v1.AerolCluster, ro *v1.RemoteOrchestratorSpec) string {
	switch {
	case ro.EnrollmentSecret.Name != "" && ro.EnrollmentTokenSecret != nil:
		return "orchestrator.remote.enrollmentSecret and enrollmentTokenSecret are both set: use the enrollment token Aerol gave you, or a credential, not both"
	case ro.EnrollmentSecret.Name == "" && ro.EnrollmentTokenSecret == nil:
		return "orchestrator.remote needs enrollmentTokenSecret (the one-time enrollment token Aerol gave you) or enrollmentSecret (a credential)"
	case ro.EnrollmentTokenSecret == nil:
		if ro.EnrollURL != "" || ro.DataPlaneCASecret != nil {
			return "orchestrator.remote.enrollURL and dataPlaneCASecret are for enrollmentTokenSecret only"
		}
		return ""
	case ro.EnrollmentTokenSecret.Name == "":
		return "orchestrator.remote.enrollmentTokenSecret.name is empty"
	case ro.DataPlaneCASecret == nil || ro.DataPlaneCASecret.Name == "":
		return "orchestrator.remote.enrollmentTokenSecret needs dataPlaneCASecret: a Secret whose ca.crt is your data-plane CA, then the CAs above it, your root last. The operator sends them with the signed sub-CA"
	case insecureNoRolePins(c):
		return "the annotation " + AnnotationInsecureNoRolePins + " cannot go with enrollmentTokenSecret: the enrollment pins the orchestrator's sub-CA, and the data plane's CA must be on rolePins.dataPlane"
	}
	if why := checkEnrollURL(ro.EnrollURL); why != "" {
		return why
	}
	return ""
}

func checkEnrollURL(raw string) string {
	if raw == "" {
		return "orchestrator.remote.enrollmentTokenSecret needs enrollURL, the enrollment service the token is traded at"
	}
	if _, err := enrollwire.NewClient(raw, nil); err != nil {
		return fmt.Sprintf("orchestrator.remote.enrollURL: %v", err)
	}
	return ""
}

// enrollService is the enrollment service at url.
func (r *ClusterReconciler) enrollService(url string) (enrollwire.Service, error) {
	if r.Enroll != nil {
		return r.Enroll(url)
	}
	return DefaultEnrollFactory(url)
}

// reconcileEnrollment trades the token as far as it goes this pass. ready
// is whether the credential is there, so the rest of the pass can run;
// after is when to look again.
func (r *ClusterReconciler) reconcileEnrollment(ctx context.Context, c *v1.AerolCluster) (ready bool, after time.Duration) {
	if c.Status.Enrollment == nil {
		c.Status.Enrollment = &v1.EnrollmentStatus{}
	}
	ready, after = r.tradeEnrollment(ctx, c)
	// The pin comes from the Secret, not from a status a restore may have
	// lost: the Secret is the certificate the cell was started with. Read
	// after the trade, which may have just written it.
	issued, err := r.enrolledSubCA(ctx, c)
	if err != nil {
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, "SubCAUnreadable", err.Error())
		return false, enrollRetry
	}
	if len(issued) > 0 {
		c.Status.Enrollment.OrchestratorPin = subcawire.KeyHash(issued[0].RawSubjectPublicKeyInfo)
		// The CAs above the sub-CA: those stored with it, and the anchor the
		// data-plane chain ends in (the customer's root), which a manual
		// sign-back may not repeat.
		above := issued[1:]
		if remoteOrchestrator(c) != nil {
			if dp, why := r.dataPlaneCAs(ctx, c); why == "" && len(dp) > 0 {
				above = append(slices.Clone(above), dp[len(dp)-1])
			}
		}
		if note := pathLenNote(issued[0], above); note != "" {
			if cond := meta.FindStatusCondition(c.Status.Conditions, CondEnrolled); cond != nil && !strings.HasSuffix(cond.Message, note) {
				cond.Message += note
			}
		}
	}
	if ready && len(rolePins(c).Orchestrator) == 0 {
		// The credential without the pin: the sub-CA's Secret is gone (a
		// restore that missed it). No node starts unpinned.
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, "NoOrchestratorPin", fmt.Sprintf(
			"Secret %s, the orchestrator sub-CA your root signed, is missing, so the orchestrator has no role pin and no gateway or worker starts. Restore it from your backup, or put the sub-CA's hash in security.externalCA.rolePins.orchestrator",
			OrchestratorSubCASecret(c.Name)))
		return false, enrollRetry
	}
	return ready, after
}

// pathLenNote is said on the Enrolled condition for as long as the cell's
// sub-CA has no path length and no CA above it limits it to 0: a
// cert-manager CA issuer cannot set one, so it passes
// (enrollwire.SubCA.Warnings), but a person should know. Under the root
// a managed install makes since v0.8.3 (path length 1, #2783) there is
// nothing to say; under an older root it stays a note, never a refusal.
func pathLenNote(sub *x509.Certificate, above []*x509.Certificate) string {
	if sub.MaxPathLen >= 0 || sub.MaxPathLenZero || enrollwire.PathLimited(sub, above) {
		return ""
	}
	return ". Note: the orchestrator sub-CA has no path length limit (its issuer set none); the role pins still keep it from signing a gateway or a worker"
}

func (r *ClusterReconciler) tradeEnrollment(ctx context.Context, c *v1.AerolCluster) (ready bool, after time.Duration) {
	st := c.Status.Enrollment
	cred, err := r.hasEnrollmentCredential(ctx, c)
	if err != nil {
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, "CredentialUnreadable", err.Error())
		return false, enrollRetry
	}
	if enrollwire.State(st.State) == enrollwire.StateLinked {
		r.setCondition(c, CondEnrolled, metav1.ConditionTrue, string(enrollwire.StateLinked), "a gateway linked to the cell; the enrollment token is spent")
		r.noteTokenAfterLink(ctx, c)
		// Ready even with the credential gone: no trade can bring it
		// back, and remoteCredentials says so (NoEnrollmentCredential)
		// rather than the cell stopping with no word.
		return true, 0
	}
	tok, why := r.enrollmentToken(ctx, c)
	if why != "" {
		if cred {
			// The credential is here, and the token may go once traded.
			return true, 0
		}
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, "NoToken", why)
		return false, enrollRetry
	}
	if wait := r.enrollWait(c, tok); wait > 0 {
		return cred, wait
	}
	svc, err := r.enrollService(remoteOrchestrator(c).EnrollURL)
	if err != nil {
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, "Unsupported", err.Error())
		return cred, enrollRefusedRetry
	}
	ans, err := svc.Trade(ctx, tok)
	if err != nil {
		after := r.enrollCallFailed(c, "trading the enrollment token", err)
		r.enrollNext(c, tok, after)
		return cred, after
	}
	ok, after := r.enrollAnswer(ctx, c, svc, tok, ans)
	r.enrollNext(c, tok, after)
	return cred || ok, after
}

// enrollAnswer acts on an answer from the service.
func (r *ClusterReconciler) enrollAnswer(ctx context.Context, c *v1.AerolCluster, svc enrollwire.Service, tok string, ans enrollwire.TradeAnswer) (bool, time.Duration) {
	c.Status.Enrollment.State = string(ans.State)
	after := enrollRetry
	if ans.RetryAfterSeconds > 0 {
		after = retryAfter(time.Duration(ans.RetryAfterSeconds) * time.Second)
	}
	say := func(msg string) {
		if ans.Failure != "" {
			r.enrollEvent(c, "enroll-failure/"+string(ans.State)+"/"+ans.Failure, corev1.EventTypeWarning, "EnrollmentFailing", "the enrollment service: "+ans.Failure)
			msg += "; the enrollment service says: " + ans.Failure
		}
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, string(ans.State), msg)
	}
	switch ans.State {
	case enrollwire.StateReserved:
		say("the enrollment service holds this cell's names and has not made the orchestrator sub-CA's request yet")
	case enrollwire.StateCSRHandedOut:
		return false, r.enrollSignSubCA(ctx, c, svc, tok, ans.CSR)
	case enrollwire.StateSignedSubCABack:
		say("Aerol's side checked the signed sub-CA and is starting the cell")
	case enrollwire.StateCellStarting:
		if why := r.storeEnrollment(ctx, c, tok, ans); why != "" {
			r.enrollEvent(c, "enroll-store/"+why, corev1.EventTypeWarning, "EnrollmentRefused", why)
			r.setCondition(c, CondEnrolled, metav1.ConditionFalse, "Refused", why)
			return false, enrollRefusedRetry
		}
		say("the cell runs, this operator holds its credential, and the cell waits for a gateway to link")
		return true, after
	case enrollwire.StateLinked:
		r.setCondition(c, CondEnrolled, metav1.ConditionTrue, string(enrollwire.StateLinked), "a gateway linked to the cell; the enrollment token is spent")
		return true, 0
	}
	return false, after
}

// enrollCallFailed records a refused or failed call and says when to try
// again.
func (r *ClusterReconciler) enrollCallFailed(c *v1.AerolCluster, what string, err error) time.Duration {
	var e *enrollwire.Error
	if !errors.As(err, &e) {
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, "Unreachable", what+": "+err.Error())
		return enrollRetry
	}
	switch e.Code {
	case enrollwire.CodeTokenInvalid, enrollwire.CodeTokenRevoked, enrollwire.CodeReservationExpired:
		why := what + ": " + e.Error() + ". Get a new enrollment token from Aerol and put it in the token Secret"
		r.enrollEvent(c, "enroll-token/"+string(e.Code), corev1.EventTypeWarning, "EnrollmentRefused", why)
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, "TokenRefused", why)
		return enrollRefusedRetry
	case enrollwire.CodeSubCARefused:
		// The kept sub-CA is sent again on every pass, so the operator
		// signs nothing new until a person clears it.
		why := what + ": " + e.Error() + fmt.Sprintf(". Fix what it names in your issuer or the certificate, then delete Secret %s (and the CertificateRequest %s-sub-ca-enroll-*, or the signed.pem in Secret %s) so the operator has the sub-CA signed again",
			OrchestratorSubCASecret(c.Name), c.Name, SubCAEnrollmentSecret(c.Name))
		r.enrollEvent(c, "enroll-sub-ca/"+e.Message, corev1.EventTypeWarning, "EnrollmentRefused", why)
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, "SubCARefused", why)
		return enrollRefusedRetry
	case enrollwire.CodeBadRequest:
		// Not a dead token: the request did not arrive as sent, most
		// likely a proxy that drops the Authorization header. Asked again.
		why := what + ": " + e.Error() + ". Check that nothing between this cluster and the enrollment URL changes the request, such as a proxy; the operator asks again"
		r.enrollEvent(c, "enroll-bad-request/"+e.Message, corev1.EventTypeWarning, "EnrollmentFailing", why)
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, "BadRequest", why)
		return enrollRetry
	case enrollwire.CodeRateLimited, enrollwire.CodeUnavailable:
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, "Unreachable", what+": "+e.Error())
		if e.RetryAfter > 0 {
			return retryAfter(e.RetryAfter)
		}
		return enrollRetry
	}
	r.setCondition(c, CondEnrolled, metav1.ConditionFalse, "Unreachable", what+": "+e.Error())
	return enrollRetry
}

// retryAfter is the service's wait, at most enrollwire.MaxRetryAfter: the
// wire refuses more, and a wait past it would hold a cell for no reason.
func retryAfter(d time.Duration) time.Duration {
	return min(d, enrollwire.MaxRetryAfter)
}

// enrollWait is how long until the next trade may go; enrollNext sets it.
func (r *ClusterReconciler) enrollWait(c *v1.AerolCluster, tok string) time.Duration {
	r.enrollMu.Lock()
	defer r.enrollMu.Unlock()
	m := r.enrollMemoryLocked(c)
	if d := m.at.Sub(r.now()); d > 0 && m.token == tokenHash(tok) {
		return d
	}
	return 0
}

func (r *ClusterReconciler) enrollNext(c *v1.AerolCluster, tok string, after time.Duration) {
	r.enrollMu.Lock()
	defer r.enrollMu.Unlock()
	m := r.enrollMemoryLocked(c)
	m.at, m.token = r.now().Add(after), tokenHash(tok)
}

// enrollEvent tells an event once per key, until another key is told.
// Its own memory, not the renewal's: both run in a pass from CellStarting
// on, and sharing one would tell each again every pass.
func (r *ClusterReconciler) enrollEvent(c *v1.AerolCluster, key, typ, reason, msg string) {
	r.enrollMu.Lock()
	m := r.enrollMemoryLocked(c)
	same := m.event == key
	m.event = key
	r.enrollMu.Unlock()
	if !same {
		r.event(c, typ, reason, msg)
	}
}

func (r *ClusterReconciler) enrollMemoryLocked(c *v1.AerolCluster) *enrollMemory {
	if r.enrollMem == nil {
		r.enrollMem = map[types.NamespacedName]*enrollMemory{}
	}
	k := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
	m := r.enrollMem[k]
	if m == nil {
		m = &enrollMemory{}
		r.enrollMem[k] = m
	}
	return m
}

// forgetEnrollment drops a deleted cluster's memory.
func (r *ClusterReconciler) forgetEnrollment(name types.NamespacedName) {
	r.enrollMu.Lock()
	delete(r.enrollMem, name)
	r.enrollMu.Unlock()
}

// noteTokenAfterLink tells, once, that the token Secret holds a token
// other than the one traded: after Linked a token is never traded, so a
// re-issued one changes nothing.
func (r *ClusterReconciler) noteTokenAfterLink(ctx context.Context, c *v1.AerolCluster) {
	tok, why := r.enrollmentToken(ctx, c)
	if why != "" {
		return
	}
	var cred corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: EnrollmentCredentialSecret(c.Name)}, &cred); err != nil {
		return
	}
	if h := tokenHash(tok); h != string(cred.Data[tradedTokenKey]) {
		r.enrollEvent(c, "enroll-token-after-link/"+h, corev1.EventTypeNormal, "EnrollmentTokenIgnored",
			"Secret "+remoteOrchestrator(c).EnrollmentTokenSecret.Name+" holds a new enrollment token, but the cell has linked and the operator trades no token after that; it changes nothing, and the Secret may be deleted")
	}
}

func tokenHash(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// enrollmentToken reads the token; why says what is missing instead.
func (r *ClusterReconciler) enrollmentToken(ctx context.Context, c *v1.AerolCluster) (tok, why string) {
	name := remoteOrchestrator(c).EnrollmentTokenSecret.Name
	var s corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: name}, &s); err != nil {
		if apierrors.IsNotFound(err) {
			return "", fmt.Sprintf("Secret %s, the enrollment token Aerol gave you, is missing", name)
		}
		return "", fmt.Sprintf("cannot read Secret %s, the enrollment token: %v", name, err)
	}
	tok = strings.TrimSpace(string(s.Data[EnrollmentTokenKey]))
	if tok == "" {
		return "", fmt.Sprintf("Secret %s has no %q", name, EnrollmentTokenKey)
	}
	return tok, ""
}

func (r *ClusterReconciler) hasEnrollmentCredential(ctx context.Context, c *v1.AerolCluster) (bool, error) {
	var s corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: EnrollmentCredentialSecret(c.Name)}, &s)
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(s.Data[EnrollmentTokenKey])) != "", nil
}

// enrolledSubCA is the sub-CA the operator had signed, then the CAs above
// it, or nil before the first signing.
func (r *ClusterReconciler) enrolledSubCA(ctx context.Context, c *v1.AerolCluster) ([]*x509.Certificate, error) {
	var s corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: OrchestratorSubCASecret(c.Name)}, &s)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	certs, err := subcawire.ParseChain(string(s.Data[SubCAKeyCertificate]))
	if err != nil {
		return nil, fmt.Errorf("Secret %s, key %s: %w", OrchestratorSubCASecret(c.Name), SubCAKeyCertificate, err)
	}
	return certs, nil
}

// storeEnrollment keeps what a CellStarting answer carries, or says why it
// is refused: the credential and the CA bundle for apiURL, and the
// acme-dns login. Nothing is written when the answer names another edge
// domain.
func (r *ClusterReconciler) storeEnrollment(ctx context.Context, c *v1.AerolCluster, tok string, ans enrollwire.TradeAnswer) string {
	own := strings.ToLower(strings.TrimSuffix(c.Spec.Edge.Domain, "."))
	if ans.Domain != "" && ans.Domain != own {
		return fmt.Sprintf("the enrollment service holds edge domain %s for this data plane, but edge.domain is %q: set edge.domain to the domain Aerol gave you", ans.Domain, own)
	}
	// The login first: a refused one leaves no credential, so the next
	// pass trades again and says the same.
	if l := ans.ACMEDNS; l != nil {
		name := c.Annotations[AnnotationEdgeACMEDNSLogin]
		if name == "" {
			name = DefaultACMEDNSLoginSecret
		}
		if why := r.secretNotOurs(ctx, c, name); why != "" {
			return why + ": the acme-dns login from the enrollment goes there. Move it out of the way, or name another Secret in edge.acmeDNS.loginSecret"
		}
		login := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: c.Namespace}}
		if err := r.apply(ctx, c, login, func() {
			login.Labels = clusterLabels(c)
			login.Type = corev1.SecretTypeOpaque
			login.Data = map[string][]byte{
				"username": []byte(l.Username), "password": []byte(l.Password),
				"subdomain": []byte(l.Subdomain), "fulldomain": []byte(l.FullDomain),
			}
		}); err != nil {
			return "cannot write Secret " + name + ", the acme-dns login: " + err.Error()
		}
	}
	cred := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: EnrollmentCredentialSecret(c.Name), Namespace: c.Namespace}}
	if why := r.secretNotOurs(ctx, c, cred.Name); why != "" {
		return why + ": the credential from the enrollment goes there. Move it out of the way"
	}
	if err := r.apply(ctx, c, cred, func() {
		cred.Labels = clusterLabels(c)
		cred.Type = corev1.SecretTypeOpaque
		cred.Data = map[string][]byte{EnrollmentTokenKey: []byte(ans.Credential), tradedTokenKey: []byte(tokenHash(tok))}
		if ans.CABundle != "" {
			cred.Data[CABundleKey] = []byte(ans.CABundle)
		}
	}); err != nil {
		return "cannot write Secret " + cred.Name + ": " + err.Error()
	}
	return ""
}

// secretNotOurs says why the operator will not write Secret name: it is
// there and this cell does not control it, so a person or another
// controller made it. A write would take it over, and deleting the
// AerolCluster would then delete it. "" when the Secret is absent or ours.
func (r *ClusterReconciler) secretNotOurs(ctx context.Context, c *v1.AerolCluster, name string) string {
	var s corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: name}, &s)
	switch {
	case apierrors.IsNotFound(err):
		return ""
	case err != nil:
		return fmt.Sprintf("cannot read Secret %s: %v", name, err)
	case metav1.IsControlledBy(&s, c):
		return ""
	}
	return fmt.Sprintf("Secret %s/%s is there and is not this cell's (no owner reference to it), and the operator does not overwrite it", c.Namespace, name)
}

// enrollSignSubCA has the customer's root sign the CSR and hands the
// certificate back. It says when to look again.
func (r *ClusterReconciler) enrollSignSubCA(ctx context.Context, c *v1.AerolCluster, svc enrollwire.Service, tok, csrPEM string) time.Duration {
	csr, err := enrollwire.CheckCSR(csrPEM)
	if err != nil {
		why := "the enrollment service sent a sub-CA request this operator will not have your root sign: " + err.Error()
		r.enrollEvent(c, "enroll-csr/"+err.Error(), corev1.EventTypeWarning, "EnrollmentRefused", why)
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, "Refused", why)
		return enrollRefusedRetry
	}
	dp, why := r.dataPlaneCAs(ctx, c)
	if why != "" {
		r.enrollEvent(c, "enroll-data-plane/"+why, corev1.EventTypeWarning, "EnrollmentRefused", why)
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, "Refused", why)
		return enrollRetry
	}
	check := func(issued []*x509.Certificate) error {
		_, err := enrollwire.CheckSubCA(csrPEM, signBack(issued, dp), r.now())
		return err
	}
	issued, why, err := r.enrollIssued(ctx, c, csr, csrPEM, check)
	if err != nil {
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, string(enrollwire.StateCSRHandedOut), "the orchestrator sub-CA's first signing: "+err.Error())
		return enrollRetry
	}
	if issued == nil {
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, string(enrollwire.StateCSRHandedOut), why)
		return enrollRetry
	}
	// Kept before the post: a pass that stops after the post finds it,
	// and the role pin is the key of what the cell was started with.
	sub := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: OrchestratorSubCASecret(c.Name), Namespace: c.Namespace}}
	if err := r.apply(ctx, c, sub, func() {
		sub.Labels = clusterLabels(c)
		sub.Type = corev1.SecretTypeOpaque
		sub.Data = map[string][]byte{SubCAKeyCertificate: []byte(certsPEM(issued))}
	}); err != nil {
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, string(enrollwire.StateCSRHandedOut), "cannot write Secret "+sub.Name+": "+err.Error())
		return enrollRetry
	}
	back := signBack(issued, dp)
	checked, err := enrollwire.CheckSubCA(csrPEM, back, r.now())
	if err != nil { // enrollIssued checked it; kept for a change there
		r.setCondition(c, CondEnrolled, metav1.ConditionFalse, "Refused", err.Error())
		return enrollRefusedRetry
	}
	c.Status.Enrollment.OrchestratorPin = checked.OrchestratorPin
	ans, err := svc.SendSubCA(ctx, tok, back)
	if err != nil {
		return r.enrollCallFailed(c, "handing back the signed sub-CA", err)
	}
	msg := "your root signed the orchestrator's sub-CA (" + checked.OrchestratorPin + ") and it was handed back; the cell starts next"
	typ := corev1.EventTypeNormal
	if len(checked.Warnings) > 0 {
		msg, typ = msg+". "+strings.Join(checked.Warnings, ". "), corev1.EventTypeWarning
	}
	r.enrollEvent(c, "enroll-signed/"+checked.OrchestratorPin, typ, "SubCAEnrollmentSigned", msg)
	_, after := r.enrollAnswer(ctx, c, svc, tok, ans)
	return after
}

// enrollIssued is the signed sub-CA, then the CAs above it: one signed
// earlier and kept (a pass that stopped after the post), or the issuer's,
// or the person's. nil and why while it waits.
func (r *ClusterReconciler) enrollIssued(ctx context.Context, c *v1.AerolCluster, csr *x509.CertificateRequest, csrPEM string, check func([]*x509.Certificate) error) ([]*x509.Certificate, string, error) {
	kept, err := r.enrolledSubCA(ctx, c)
	if err != nil {
		return nil, "", err
	}
	if len(kept) > 0 && bytes.Equal(kept[0].RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) && check(kept) == nil {
		return kept, "", nil
	}
	why := "spec.orchestrator.remote.subCAIssuerRef is not set"
	if ref := remoteOrchestrator(c).SubCAIssuerRef; ref != nil && ref.Name != "" {
		asked, err := csrAsked(csr)
		if err != nil {
			return nil, "", err
		}
		pemChain, reason, err := r.subCAFromIssuer(ctx, c, *ref, enrollRequest(c, csrPEM, asked), check)
		if err != nil {
			return nil, "", err
		}
		if pemChain != "" {
			issued, err := subcawire.ParseChain(pemChain)
			return issued, "", err
		}
		if reason == "" {
			return nil, "waits for CertificateRequest " + enrollRequestName(c, csrPEM) + " from " + ref.Kind + " " + ref.Name, nil
		}
		why = reason
	}
	return r.enrollByHand(ctx, c, csrPEM, why, check)
}

// enrollByHand is the person's way: the CSR in the Secret, a Warning that
// says what to sign and where, and once the person puts the certificate
// there, the same check before it is handed back.
func (r *ClusterReconciler) enrollByHand(ctx context.Context, c *v1.AerolCluster, csrPEM, why string, check func([]*x509.Certificate) error) ([]*x509.Certificate, string, error) {
	name := SubCAEnrollmentSecret(c.Name)
	var s corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: name}, &s)
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, "", err
	}
	if apierrors.IsNotFound(err) || string(s.Data[subCAKeyCSR]) != csrPEM {
		// A new request (a re-issued token) starts the Secret again: a
		// certificate signed for the last one is no use.
		want := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: c.Namespace}}
		if err := r.apply(ctx, c, want, func() {
			want.Labels = clusterLabels(c)
			want.Type = corev1.SecretTypeOpaque
			want.Data = map[string][]byte{subCAKeyCSR: []byte(csrPEM)}
		}); err != nil {
			return nil, "", err
		}
		s.Data = want.Data
	}
	ask := fmt.Sprintf("the orchestrator's sub-CA must be signed by a person (%s). Have your root sign the CSR in Secret %s/%s, key %s, as a CA certificate for at most a year with path length 0, key usage digital signature, certificate sign and CRL sign, extended key usage server and client authentication only, and no name limits; then put the PEM certificate, followed by any CA between it and your root, in key %s of the same Secret",
		why, c.Namespace, name, subCAKeyCSR, subCAKeySigned)
	signed := s.Data[subCAKeySigned]
	if len(signed) == 0 {
		// Keyed by the CSR too: a new request (a re-issued token) during
		// the wait is told again, as the person must sign the new one.
		r.enrollEvent(c, "enroll-by-hand/"+csrID(csrPEM)+"/"+why, corev1.EventTypeWarning, "SubCAEnrollmentNeedsSigning", ask)
		return nil, ask, nil
	}
	issued, err := subcawire.ParseChain(string(signed))
	if err == nil {
		err = check(issued)
	}
	if err != nil {
		bad := fmt.Sprintf("the certificate in Secret %s/%s, key %s, is not used: %v. Put one there that passes", c.Namespace, name, subCAKeySigned, err)
		r.enrollEvent(c, "enroll-by-hand-bad/"+err.Error(), corev1.EventTypeWarning, "EnrollmentRefused", bad)
		return nil, bad, nil
	}
	return issued, "", nil
}

// enrollRequest is the first signing's CertificateRequest.
func enrollRequest(c *v1.AerolCluster, csrPEM string, asked *x509.Certificate) subCARequest {
	return subCARequest{
		id: csrID(csrPEM), csr: csrPEM, label: LabelSubCAEnrollment, annotation: annotationSubCAEnrollment,
		name: enrollRequestName(c, csrPEM), usages: subCAUsages(asked),
		what: "the orchestrator sub-CA's first signing", waits: "SubCAEnrollmentWaits",
	}
}

func enrollRequestName(c *v1.AerolCluster, csrPEM string) string {
	return c.Name + "-sub-ca-enroll-" + csrID(csrPEM)[:12]
}

// csrID names a CSR: the hash of its PEM.
func csrID(csrPEM string) string {
	sum := sha256.Sum256([]byte(csrPEM))
	return hex.EncodeToString(sum[:])
}

// dataPlaneCAs reads orchestrator.remote.dataPlaneCASecret: the data-plane
// CA first, the root last. why says what is wrong instead.
func (r *ClusterReconciler) dataPlaneCAs(ctx context.Context, c *v1.AerolCluster) ([]*x509.Certificate, string) {
	name := remoteOrchestrator(c).DataPlaneCASecret.Name
	var s corev1.Secret
	if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: name}, &s); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, fmt.Sprintf("Secret %s (orchestrator.remote.dataPlaneCASecret) is missing", name)
		}
		return nil, fmt.Sprintf("cannot read Secret %s (orchestrator.remote.dataPlaneCASecret): %v", name, err)
	}
	certs, err := subcawire.ParseChain(string(s.Data[CABundleKey]))
	if err != nil {
		return nil, fmt.Sprintf("Secret %s, key %s: %v", name, CABundleKey, err)
	}
	if len(certs) < 2 {
		return nil, fmt.Sprintf("Secret %s, key %s, holds %d certificate; it needs your data-plane CA first and your root last", name, CABundleKey, len(certs))
	}
	pins := rolePins(c)
	if pin := subcawire.KeyHash(certs[0].RawSubjectPublicKeyInfo); pins == nil || !slices.Contains(pins.DataPlane, pin) {
		return nil, fmt.Sprintf("the first certificate in Secret %s (%q, %s) is not on security.externalCA.rolePins.dataPlane: put your data-plane CA first, and its pin on that list", name, certs[0].Subject.String(), pin)
	}
	return certs, ""
}

// signBack is the sign-back for issued (the sub-CA, then any CA above it)
// with dp (the data-plane CA first, the root last): the root is the
// anchor of both chains.
func signBack(issued, dp []*x509.Certificate) enrollwire.SignBack {
	anchor := dp[len(dp)-1]
	var chain []*x509.Certificate
	for _, ca := range issued[1:] {
		if !bytes.Equal(ca.Raw, anchor.Raw) {
			chain = append(chain, ca)
		}
	}
	chain = append(chain, anchor)
	return enrollwire.SignBack{
		Certificate: certsPEM(issued[:1]),
		Chain:       certsPEM(chain),
		DataPlaneCA: certsPEM(dp[:len(dp)-1]),
	}
}

func certsPEM(certs []*x509.Certificate) string {
	var b strings.Builder
	for _, c := range certs {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return b.String()
}

// csrAsked is what a CSR asks for, as a certificate: Go keeps a CSR's
// requested extensions raw, and parses them only in a certificate. The
// CertificateRequest must name exactly the CSR's usages (subCAUsages).
func csrAsked(csr *x509.CertificateRequest) (*x509.Certificate, error) {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1, 0)}
	for _, e := range csr.Extensions {
		for _, id := range []asn1.ObjectIdentifier{{2, 5, 29, 19}, {2, 5, 29, 15}, {2, 5, 29, 37}} {
			if e.Id.Equal(id) {
				tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, e)
			}
		}
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		return nil, fmt.Errorf("the CSR's extensions: %w", err)
	}
	return x509.ParseCertificate(der)
}
