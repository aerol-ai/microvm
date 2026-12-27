package controller

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/identitywire"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The enrollment credential's renewal (#2300, the operator's half; the
// cell's half is POST /v1/tokens/renew). A remote cell's operator calls the
// control cell with its enrollment credential, an API token that ends
// (TokenMaxTTL). Once 2/3 of its life has gone, the operator asks the cell
// for the credential's successor and writes it in the credential Secret.
// It uses the successor only from the next pass, when it reads it from the
// Secret like every other caller; that first call makes the cell revoke
// the old credential.
//
//	each pass ─► the credential's times, from what the cell said of it:
//	             GET /v1/whoami (created_at, expires_at) for a credential
//	             the operator has no times for, every credentialCheckEvery,
//	             and after a 401. Never a clock guess.
//	due (2/3 gone), not backing off ─► POST /v1/tokens/renew ─► the answer
//	             must be this credential's successor (its derived id, a
//	             token that parses as itself, role enrollment, an end after
//	             now) ─► written in the Secrets, nothing else: the
//	             operator's copy first, then the person's Secret
//	             (credential_copy.go); a trade's Secret for a cell that
//	             traded an enrollment token
//	next pass  ─► the successor, read as every other caller reads the
//	             credential: whoami with it is its first use (the cell
//	             revokes the old one) and gives its times
//
// Crash-safe: until the successor's first call the old credential works,
// and the cell answers a retry with the same successor. So a crash, or a
// failed write, between the cell's answer and the Secret writes costs one
// more call and gets the same credential. The writes always come before
// any use, and one operator process writes: only the leader reconciles,
// and every write is guarded by what the Secret holds and by its
// resourceVersion, so a stale writer's write fails instead of landing.
//
// A failed renewal waits credentialRetryMin, doubling to
// credentialRetryMax, before the next: a refusal through the control
// plane's seam (credential_renewal_refused) stands until a person acts, so
// it is never asked again in a loop.
//
// The token, old or new, is never in a log line, an event or a condition:
// they name its public id (tok_…) only. Nor is it in this memory past the
// pass: the memory keeps its hash.

const (
	// CondEnrollmentCredential says whether the remote cell's enrollment
	// credential works and renews. True: it does. False: the cell refused
	// it, or its renewal is due and failing. Unknown: the cell does not
	// say when it was made, so the operator cannot renew it.
	CondEnrollmentCredential = "EnrollmentCredential"

	// credentialCheckEvery is how often the operator reads its credential
	// from the cell when nothing else asks: a credential the cell stopped
	// taking shows within this.
	credentialCheckEvery = 10 * time.Minute
	// After a refusal (a 401) the credential is read again after
	// credentialRecheckMin, doubling to credentialCheckEvery: a 401 that
	// was not meant clears within a minute, long before the page (whose
	// alert takes the largest end of the last 15 minutes).
	credentialRecheckMin = time.Minute
	// credentialProbeMax caps the wait before the cell is asked again
	// about a credential in the person's Secret that it refused
	// (credential_copy.go). It waits credentialRecheckMin first, then
	// twice as long each time: a credential just made can be refused
	// until the cell's servers have it, and one put back by a GitOps tool
	// is refused for good, so a tool that keeps it there costs the cell
	// about one refused whoami an hour.
	credentialProbeMax = time.Hour
	// credentialSettle is how long after a renewal a 401 for the successor
	// is a server not caught up yet (the cell wrote it a moment ago), not
	// a refusal.
	credentialSettle = 2 * time.Minute
	// credentialRetryMin and credentialRetryMax bound the wait after a
	// failed renewal: at most one try a pass, and a refusal that stands is
	// asked again at most hourly.
	credentialRetryMin = time.Minute
	credentialRetryMax = time.Hour

	eventCredentialRenewed        = "EnrollmentCredentialRenewed"
	eventCredentialRenewalFailed  = "EnrollmentCredentialRenewalFailed"
	eventCredentialRenewalRefused = "EnrollmentCredentialRenewalRefused"
	eventCredentialRefused        = "EnrollmentCredentialRefused"
	// The person's Secret and the operator's copy (credential_copy.go).
	eventCredentialSecretBehind = "EnrollmentCredentialSecretBehind"
	eventCredentialAdopted      = "EnrollmentCredentialAdopted"
	eventCredentialMirrorFailed = "EnrollmentCredentialMirrorFailed"
	eventCredentialRejected     = "EnrollmentCredentialRejected"
)

// refusedRenewal are the codes of a renewal the cell will not make until a
// person acts: the control plane refused it (a closed or suspended
// account), or the credential is not one that may renew.
var refusedRenewal = []string{models.ErrorCodeCredentialRenewalRefused, models.ErrorCodeEnrollmentCredentialOnly}

// credMemory is what the renewal keeps of one cluster's credential between
// passes. It holds the cluster's UID, so a cluster made again under the
// same name starts with none.
type credMemory struct {
	uid types.UID
	// hash is the SHA-256 of the credential the rest is about. Another
	// credential in the Secret (a renewal's, or one a person put there)
	// starts the rest again.
	hash [32]byte
	id   string
	// created and expires are what the cell said of the credential: its
	// whoami, or the renewal's answer until the whoami after it.
	created, expires time.Time
	// skip: the cell says the credential is not an enrollment credential
	// that ends; there is nothing to renew.
	skip bool
	// checked is the last read of the credential from the cell.
	checked time.Time
	// renewedAt is when a renewal wrote this credential in the Secret.
	renewedAt time.Time
	// refusedAt is when the cell first refused the credential (a 401),
	// and recheck how long after a refusal it is read again.
	refusedAt time.Time
	recheck   time.Duration
	// next is the earliest next renewal after a failure, wait the wait
	// before it, and failed/failReason the failure for the condition.
	next       time.Time
	wait       time.Duration
	failed     string
	failReason string
	// event names the state the last event told: a state is told once.
	// secretEvent is the same for the Secrets (credential_copy.go), kept
	// apart so the two never take turns and tell each other's again.
	event       string
	secretEvent string
	// probed is the hash of the person's credential the cell refused
	// last (credential_copy.go), probeAt when to ask about it again, and
	// probeWait the wait before that. They outlast a change of the copy's
	// credential (a renewal, or a cache behind one): the person's is
	// another credential, and a GitOps tool keeps it there through both.
	probed    [32]byte
	probeAt   time.Time
	probeWait time.Duration
}

// credMemoryLocked is c's memory, made or started again as needed;
// r.credMu is held.
func (r *ClusterReconciler) credMemoryLocked(c *v1.AerolCluster) *credMemory {
	key := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
	m := r.credMem[key]
	if m == nil || m.uid != c.UID {
		if r.credMem == nil {
			r.credMem = map[types.NamespacedName]*credMemory{}
		}
		m = &credMemory{uid: c.UID}
		r.credMem[key] = m
	}
	return m
}

// forgetCredential drops a cluster's credential gauges and memory once it
// is deleted: an end left behind would page for a cell that is gone.
func (r *ClusterReconciler) forgetCredential(name types.NamespacedName) {
	clearCredentialGauges(name)
	r.credMu.Lock()
	delete(r.credMem, name)
	r.credMu.Unlock()
}

// clearCredentialGauges drops a cluster's credential gauges: for a cell
// with no credential to renew, an end left behind would page for nothing.
func clearCredentialGauges(name types.NamespacedName) {
	credentialExpires.DeleteLabelValues(name.Namespace, name.Name)
	credentialCreated.DeleteLabelValues(name.Namespace, name.Name)
}

// reconcileCredentialRenewal runs the renewal for a remote cell: api calls
// the cell with cred, the credential the pass read (src says from where),
// and unauthorized says a call this pass got a 401. It never fails the
// pass: a step that did not happen is tried at a later one.
func (r *ClusterReconciler) reconcileCredentialRenewal(ctx context.Context, c *v1.AerolCluster, api AerolAPI, cred Credentials, src credSource, unauthorized bool) {
	name := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
	if remoteOrchestrator(c) == nil {
		r.forgetCredential(name)
		return
	}
	tok, perr := identitywire.ParseAPIToken(cred.Token)
	now := r.now()
	hash := sha256.Sum256([]byte(cred.Token))
	r.credMu.Lock()
	m := r.credMemoryLocked(c)
	r.credMu.Unlock()
	// One reconcile at a time per cluster, so m is this pass's alone. The
	// events told stay told across a change of credential: a pass that
	// reads the old credential from a cache behind the renewal's write
	// gets the same successor, which is not news again.
	if m.hash != hash {
		*m = credMemory{uid: m.uid, hash: hash, id: tok.ID, event: m.event, secretEvent: m.secretEvent,
			probed: m.probed, probeAt: m.probeAt, probeWait: m.probeWait}
	}
	// Before the check below: a copy that holds a lab's admin token still
	// takes a credential a person puts in their Secret.
	r.reconcileCredentialSecrets(ctx, c, cred, src, tok, m, now)
	if perr != nil {
		// Not an API token (a lab's admin token): nothing to renew.
		clearCredentialGauges(name)
		return
	}
	if m.skip {
		clearCredentialGauges(name)
		return
	}
	recheck := credentialCheckEvery
	if !m.refusedAt.IsZero() {
		recheck = m.recheck
	}
	unknown := m.expires.IsZero() && m.refusedAt.IsZero()
	if unknown || (unauthorized && m.refusedAt.IsZero()) || now.Sub(m.checked) >= recheck {
		r.readCredential(ctx, api, m, now)
	}
	if m.skip {
		clearCredentialGauges(name)
		return
	}
	if m.refusedAt.IsZero() && !m.expires.IsZero() && !m.created.IsZero() && m.created.Before(m.expires) &&
		!now.Before(renewFrom(m.created, m.expires)) && !now.Before(m.next) {
		r.renewCredential(ctx, c, api, cred, tok, m, now)
	}
	r.reportCredential(c, m, now)
}

// renewFrom is when a credential made at created that ends at expires is
// renewed: once 2/3 of its life has gone.
func renewFrom(created, expires time.Time) time.Time {
	return created.Add(expires.Sub(created) * 2 / 3)
}

// readCredential reads m's credential from the cell through api. Only an
// answer, or a refusal, counts as a read: anything else is tried again at
// the next pass.
func (r *ClusterReconciler) readCredential(ctx context.Context, api AerolAPI, m *credMemory, now time.Time) {
	me, err := api.Self(ctx)
	switch {
	case aerolapi.IsStatus(err, http.StatusUnauthorized):
		if !m.renewedAt.IsZero() && now.Sub(m.renewedAt) < credentialSettle {
			// The successor, written a moment ago: a server that has not
			// caught up yet.
			return
		}
		m.refused(now)
		return
	case err != nil:
		log.FromContext(ctx).Info("reading the enrollment credential from the cell failed; retrying", "token_id", m.id, "err", err.Error())
		return
	}
	m.checked = now
	m.refusedAt = time.Time{}
	if !renewableAnswer(me, m.id) {
		m.skip = true
		return
	}
	m.expires = me.ExpiresAt.UTC()
	m.created = time.Time{}
	if me.CreatedAt != nil {
		m.created = me.CreatedAt.UTC()
	}
}

// refused notes a 401 for m's credential at now: it is read again after
// credentialRecheckMin, then twice as long each time, up to
// credentialCheckEvery.
// renewableAnswer says whether the cell's whoami answer, for the
// credential with id id, is what the renewal step renews: an API token of
// role enrollment that ends. The operator's copy takes nothing else from
// a person's Secret either (tryCredential).
func renewableAnswer(me models.WhoAmI, id string) bool {
	return me.Principal.Kind == string(controlplane.PrincipalToken) && me.Principal.ID == id &&
		me.Role == string(controlplane.RoleEnrollment) && me.ExpiresAt != nil
}

func (m *credMemory) refused(now time.Time) {
	m.checked = now
	if m.refusedAt.IsZero() {
		m.refusedAt, m.recheck = now, credentialRecheckMin
		return
	}
	m.recheck = min(2*m.recheck, credentialCheckEvery)
}

// renewCredential asks the cell for the successor of tok, which cred holds,
// and writes it in the Secrets.
func (r *ClusterReconciler) renewCredential(ctx context.Context, c *v1.AerolCluster, api AerolAPI, cred Credentials, tok identitywire.APIToken, m *credMemory, now time.Time) {
	next, err := api.RenewToken(ctx)
	if err == nil {
		err = checkSuccessor(tok, next, now)
	}
	if aerolapi.IsStatus(err, http.StatusUnauthorized) {
		// The cell no longer takes it: reportCredential says so.
		m.refused(now)
		return
	}
	var mirrorErr error
	if err == nil {
		mirrorErr, err = r.writeCredential(ctx, c, cred.Token, next.Token)
	}
	if err != nil {
		m.wait = min(max(2*m.wait, credentialRetryMin), credentialRetryMax)
		m.next = now.Add(m.wait)
		m.failReason, m.failed = "RenewalFailing", err.Error()
		for _, code := range refusedRenewal {
			if aerolapi.IsCode(err, code) {
				m.failReason = "RenewalRefused"
			}
		}
		log.FromContext(ctx).Info("renewing the enrollment credential failed; retrying later", "token_id", m.id, "retry_at", m.next.UTC().Format(time.RFC3339), "err", m.failed)
		return
	}
	old := m.id
	// The rest is the successor's from now: the next pass reads it from
	// the Secret, and its whoami then is the successor's first use and
	// reads its times from the cell (checked is zero).
	*m = credMemory{uid: m.uid, hash: sha256.Sum256([]byte(next.Token)), id: next.ID,
		created: next.CreatedAt.UTC(), expires: next.ExpiresAt.UTC(), renewedAt: now, event: m.event, secretEvent: m.secretEvent,
		probed: m.probed, probeAt: m.probeAt, probeWait: m.probeWait}
	home := successorSecret(c)
	r.credEvent(c, m, "renewed:"+next.ID, corev1.EventTypeNormal, eventCredentialRenewed, fmt.Sprintf(
		"renewed enrollment credential %s: its successor %s ends %s and is in Secret %s; the cell revokes %s at the successor's first call",
		old, next.ID, day(next.ExpiresAt), home, old))
	if mirrorErr != nil {
		user := remoteOrchestrator(c).EnrollmentSecret.Name
		log.FromContext(ctx).Info("the successor is in the operator's copy, not in the person's Secret", "token_id", next.ID, "secret", user, "err", mirrorErr.Error())
		// The key the behind notice would take: this event tells it.
		eventOnce(r, c, &m.secretEvent, "behind:"+old+":"+next.ID, corev1.EventTypeWarning, eventCredentialMirrorFailed, fmt.Sprintf(
			"renewed enrollment credential %s into %s, which is in Secret %s; writing it in Secret %s too failed: %v. The operator goes on with %s from Secret %s, so do not delete that Secret: %s stops working at %s's first call",
			old, next.ID, home, user, mirrorErr, next.ID, home, old, next.ID))
	}
}

// tryCredential asks the cell about the credential a person put in their
// Secret (src.candidate), with one whoami of its own, and makes the copy
// take it if the cell takes it as an enrollment credential that ends
// (renewableAnswer). The pass goes on with the copy's credential (cred):
// the person's is used from the next pass, once the copy holds it.
// Anything else (a 401, another kind or role of credential, a failed
// call) leaves the copy as it is, and the cell is asked again after
// credentialRecheckMin, then twice as long each time, up to
// credentialProbeMax. A refusal and another kind are told once; an admin
// token pasted in git must not take the place of the enrollment
// credential.
//
// The whoami is the only use of the person's credential before the copy
// holds it. It is what a renewal's successor needs to take over, so a
// person's credential that renews the copy's revokes the copy's here;
// the copy then takes it in this pass or, if that write fails, the next.
func (r *ClusterReconciler) tryCredential(ctx context.Context, c *v1.AerolCluster, cred Credentials, src credSource, m *credMemory, now time.Time) {
	user, own := remoteOrchestrator(c).EnrollmentSecret.Name, CredentialCopySecret(c.Name)
	if m.probed == src.userHash && now.Before(m.probeAt) {
		return
	}
	theirs, ok := r.personsCredential(ctx, c, src.userHash)
	if !ok {
		return // changed since the read: the next pass decides again
	}
	name := src.userID
	if name == "" {
		name = "(not an API token)"
	}
	me, err := r.API(apiURL(c), Credentials{Token: theirs, CABundle: cred.CABundle}).Self(ctx)
	if err == nil && renewableAnswer(me, src.userID) {
		if err := r.adoptCredential(ctx, c, theirs, src.copyHash); err != nil {
			log.FromContext(ctx).Info("the operator's copy could not take the person's enrollment credential; retrying", "token_id", name, "err", err.Error())
			return
		}
		eventOnce(r, c, &m.secretEvent, "adopted:"+name, corev1.EventTypeNormal, eventCredentialAdopted, fmt.Sprintf(
			"Secret %s holds enrollment credential %s, which is neither the one in Secret %s nor one that was renewed into it, and the cell takes it: a person put it there. The operator uses %s from its next pass, and Secret %s holds it too",
			user, name, own, name, own))
		return
	}
	if m.probed != src.userHash {
		m.probed, m.probeWait = src.userHash, credentialRecheckMin
	} else {
		m.probeWait = min(2*m.probeWait, credentialProbeMax)
	}
	m.probeAt = now.Add(m.probeWait)
	switch {
	case aerolapi.IsStatus(err, http.StatusUnauthorized):
		eventOnce(r, c, &m.secretEvent, "refused:"+name, corev1.EventTypeNormal, eventCredentialSecretBehind, fmt.Sprintf(
			"Secret %s holds enrollment credential %s, which the cell refuses: an old credential, renewed since, or one that was revoked. The operator goes on with the one in Secret %s, and leaves Secret %s as it is. A GitOps tool (Argo CD, Flux, External Secrets) that manages Secret %s puts the credential git holds back at each sync: that is safe while Secret %s is there, so do not delete it",
			user, name, own, user, user, own))
		return
	case err != nil:
		log.FromContext(ctx).Info("asking the cell about the enrollment credential in the person's Secret failed; retrying after a wait", "token_id", name, "wait", m.probeWait.String(), "err", err.Error())
	default:
		end := "it ends"
		if me.ExpiresAt == nil {
			end = "it never ends"
		}
		eventOnce(r, c, &m.secretEvent, "rejected:"+name+":"+me.Principal.Kind+":"+me.Role, corev1.EventTypeWarning, eventCredentialRejected, fmt.Sprintf(
			"Secret %s holds credential %s, which the cell takes as principal %s of kind %s with role %s, and %s: not an enrollment API token that ends, so not one the operator renews. The operator goes on with the enrollment credential in Secret %s, and leaves Secret %s as it is. Put an enrollment credential there, and keep any other token out of git",
			user, name, me.Principal.ID, me.Principal.Kind, me.Role, end, own, user))
	}
}

// successorSecret is where a renewal writes the successor first: the
// trade's Secret, or the operator's copy.
func successorSecret(c *v1.AerolCluster) string {
	if enrollmentMode(c) {
		return EnrollmentCredentialSecret(c.Name)
	}
	return CredentialCopySecret(c.Name)
}

// reconcileCredentialSecrets acts on where the pass's credential came from
// (credential_copy.go): a credential the copy does not know is asked
// about with one whoami of its own, and the copy takes it once the cell
// does; a person's Secret that holds one the copy's was renewed from, or
// one the cell refuses, is told once, and left as it is.
func (r *ClusterReconciler) reconcileCredentialSecrets(ctx context.Context, c *v1.AerolCluster, cred Credentials, src credSource, tok identitywire.APIToken, m *credMemory, now time.Time) {
	user, own := remoteOrchestrator(c).EnrollmentSecret.Name, CredentialCopySecret(c.Name)
	switch {
	case src.candidate:
		r.tryCredential(ctx, c, cred, src, m, now)
	case src.behind:
		eventOnce(r, c, &m.secretEvent, "behind:"+src.userID+":"+tok.ID, corev1.EventTypeNormal, eventCredentialSecretBehind, fmt.Sprintf(
			"Secret %s holds enrollment credential %s, which the operator renewed into %s; %s is in Secret %s, and the operator uses it. %s stopped working at its successor's first call. A GitOps tool (Argo CD, Flux, External Secrets) that manages Secret %s puts the old credential back at each sync: that is safe while Secret %s is there, so do not delete it",
			user, src.userID, tok.ID, tok.ID, own, src.userID, user, own))
	}
}

// errSuccessor refuses an answer that is not the credential's successor.
var errSuccessor = errors.New("the cell's answer is not this credential's successor")

// checkSuccessor checks the cell's answer is old's successor: the id the
// cell derives from old's, a token that parses as itself, role enrollment,
// and a life that ends after now. The messages name ids only.
func checkSuccessor(old identitywire.APIToken, next aerolapi.CreatedAPIToken, now time.Time) error {
	want, _ := identitywire.RenewalTokenID(old.ID)
	got, err := identitywire.ParseAPIToken(next.Token)
	switch {
	case next.ID != want:
		return fmt.Errorf("%w: it names %q, and %s's successor is %s", errSuccessor, next.ID, old.ID, want)
	case err != nil || got.ID != next.ID:
		return fmt.Errorf("%w: its token is not one of %s", errSuccessor, want)
	case next.Role != string(controlplane.RoleEnrollment):
		return fmt.Errorf("%w: its role is %q", errSuccessor, next.Role)
	case !next.ExpiresAt.After(now) || !next.CreatedAt.Before(next.ExpiresAt):
		return fmt.Errorf("%w: it ends %s", errSuccessor, next.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return nil
}

// errCredentialMoved: the Secret holds a credential the renewal did not
// start from, so a person put it there; theirs stands.
var errCredentialMoved = errors.New("the credential Secret changed during the renewal; the operator leaves it as it is")

// writeCredential puts next in place of old: in the trade's Secret for a
// cell that traded an enrollment token; otherwise in the operator's copy,
// then in the person's Secret (credential_copy.go). A Secret that already
// holds next is done; one that holds neither is a person's, and is left
// alone. err is a write the successor is not in yet, so it is not used;
// mirrorErr is a person's Secret that does not have it, which the
// operator only tells, since its copy has it.
func (r *ClusterReconciler) writeCredential(ctx context.Context, c *v1.AerolCluster, old, next string) (mirrorErr, err error) {
	if !enrollmentMode(c) {
		if err := r.writeCopy(ctx, c, old, next); err != nil {
			return nil, err
		}
		return r.mirrorCredential(ctx, c, next), nil
	}
	var s corev1.Secret
	if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: EnrollmentCredentialSecret(c.Name)}, &s); err != nil {
		return nil, fmt.Errorf("reading the credential Secret: %w", err)
	}
	switch strings.TrimSpace(string(s.Data[EnrollmentTokenKey])) {
	case next:
		return nil, nil
	case old:
	default:
		return nil, errCredentialMoved
	}
	s.Data[EnrollmentTokenKey] = []byte(next)
	if err := r.Update(ctx, &s); err != nil {
		return nil, fmt.Errorf("writing the credential Secret: %w", err)
	}
	return nil, nil
}

// credentialSecretName is the Secret c's enrollment credential is in.
func credentialSecretName(c *v1.AerolCluster) string {
	if enrollmentMode(c) {
		return EnrollmentCredentialSecret(c.Name)
	}
	return remoteOrchestrator(c).EnrollmentSecret.Name
}

// reportCredential sets the gauges, the condition and the events from m.
func (r *ClusterReconciler) reportCredential(c *v1.AerolCluster, m *credMemory, now time.Time) {
	secret := credentialSecretName(c)
	switch {
	case !m.refusedAt.IsZero():
		// From the refusal on the credential works no more: that is its
		// end now, so the page fires.
		r.setCredentialGauges(c, m.created, m.refusedAt)
		msg := fmt.Sprintf("the cell refused enrollment credential %s (since %s): it was revoked, it ended, or another holder used its successor first. Ask Aerol for a new enrollment credential and put it in Secret %s under key %q",
			m.id, m.refusedAt.UTC().Format(time.RFC3339), secret, EnrollmentTokenKey)
		r.setCondition(c, CondEnrollmentCredential, metav1.ConditionFalse, "Refused", msg)
		r.credEvent(c, m, "refused:"+m.id, corev1.EventTypeWarning, eventCredentialRefused, msg)
	case m.expires.IsZero():
		// Never read yet: the condition stays as it was.
	case m.created.IsZero() || !m.created.Before(m.expires):
		r.setCredentialGauges(c, time.Time{}, m.expires)
		r.setCondition(c, CondEnrollmentCredential, metav1.ConditionUnknown, "CannotRenew", fmt.Sprintf(
			"the cell does not say when enrollment credential %s was made, so the operator cannot renew it (the control cell is older than this operator). It ends %s",
			m.id, m.expires.UTC().Format(time.RFC3339)))
	case m.failed != "":
		r.setCredentialGauges(c, m.created, m.expires)
		msg := fmt.Sprintf("enrollment credential %s ends %s (in %s) and its renewal failed: %s. The operator tries again from %s",
			m.id, m.expires.UTC().Format(time.RFC3339), m.expires.Sub(now).Round(time.Minute), m.failed, m.next.UTC().Format(time.RFC3339))
		r.setCondition(c, CondEnrollmentCredential, metav1.ConditionFalse, m.failReason, msg)
		typ := eventCredentialRenewalFailed
		if m.failReason == "RenewalRefused" {
			typ = eventCredentialRenewalRefused
		}
		r.credEvent(c, m, m.failReason+":"+m.id+":"+m.failed, corev1.EventTypeWarning, typ, msg)
	default:
		r.setCredentialGauges(c, m.created, m.expires)
		r.setCondition(c, CondEnrollmentCredential, metav1.ConditionTrue, "Valid", fmt.Sprintf(
			"enrollment credential %s ends %s; the operator renews it from %s",
			m.id, m.expires.UTC().Format(time.RFC3339), renewFrom(m.created, m.expires).UTC().Format(time.RFC3339)))
	}
}

func (r *ClusterReconciler) setCredentialGauges(c *v1.AerolCluster, created, expires time.Time) {
	credentialExpires.WithLabelValues(c.Namespace, c.Name).Set(float64(expires.Unix()))
	if created.IsZero() {
		credentialCreated.DeleteLabelValues(c.Namespace, c.Name)
		return
	}
	credentialCreated.WithLabelValues(c.Namespace, c.Name).Set(float64(created.Unix()))
}

// credEvent sends an event once for each state: key names the state, and
// the same key again sends nothing.
func (r *ClusterReconciler) credEvent(c *v1.AerolCluster, m *credMemory, key, typ, reason, msg string) {
	eventOnce(r, c, &m.event, key, typ, reason, msg)
}

// eventOnce sends an event unless *last is key already, and remembers key.
func eventOnce(r *ClusterReconciler, c *v1.AerolCluster, last *string, key, typ, reason, msg string) {
	if *last == key {
		return
	}
	*last = key
	r.event(c, typ, reason, msg)
}
