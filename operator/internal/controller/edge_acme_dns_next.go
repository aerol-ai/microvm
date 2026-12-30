package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/edgedns"
	"github.com/aerol-ai/microvm/pkg/enrollwire"
)

// A new acme-dns login for an Aerol name, after the data plane is linked
// (pkg/edgedns next_login.go has the flow). Aerol offers it on the remote
// cell; this operator reads it with its enrollment credential, keeps it in
// a Secret of its own, and acks "stored". Aerol then points
// _acme-challenge.<domain> at the new login's fulldomain. When this
// operator's CNAME check sees that, it writes the new login into the login
// Secret, which syncEdgeACMEDNS turns into cert-manager's account, and
// acks "switched".
//
// The CNAME decides the switch, not the cell: the cell keeps the login in
// memory and loses it on a leader change, while the CNAME is where
// cert-manager's challenges go. So the operator switches whenever the
// CNAME points at the login it holds, whatever the cell says, and it never
// drops a held login the CNAME may point at. Any holder of the enrollment
// credential may ack, so a leaked one can ack "switched" before this
// operator read the login. The cell then goes on serving it for
// edgedns.NextLoginGrace, and this operator stores it and switches as
// usual; until then aerolvm_edge_acme_dns_challenge_held is 0, since the
// CNAME leads to a login it does not hold, and an alert fires.
//
// It stores and acks nothing it could not switch to: a login Secret that
// is not this cell's (a person's, which the operator never overwrites), or
// a cell whose DNS check is off, so the operator would not see the CNAME
// move. Aerol then never moves the CNAME, and the login in use goes on
// working. The password is never in a log line, an event or a condition:
// only the fulldomain is.

// NextACMEDNSLoginSecret is the operator's own Secret for a new acme-dns
// login: the four keys of the login Secret.
func NextACMEDNSLoginSecret(cluster string) string { return cluster + "-edge-acme-dns-next" }

// dnsJobNextChallenge is the CNAME check for the held new login.
const dnsJobNextChallenge = "next-challenge"

// nextLoginKeep is how long a held new login stays after the cell stops
// offering it, while the CNAME does not point at it. The cell forgets an
// offer on a leader change, and Aerol offers it again within minutes; only
// a withdrawal (a rollback before the CNAME moved) stays away this long.
var nextLoginKeep = time.Hour

// Events of the new login. Each names the fulldomain, never the login.
const (
	EventACMEDNSLoginStored    = "ACMEDNSLoginStored"
	EventACMEDNSLoginSwitched  = "ACMEDNSLoginSwitched"
	EventACMEDNSLoginWithdrawn = "ACMEDNSLoginWithdrawn"
	EventACMEDNSLoginRefused   = "ACMEDNSLoginRefused"
)

// reconcileNextACMEDNSLogin runs this operator's half of a new acme-dns
// login, on a remote cell's data plane with an Aerol name. It never fails
// the pass: a step that did not happen is tried at the next one.
func (r *ClusterReconciler) reconcileNextACMEDNSLogin(ctx context.Context, c *v1.AerolCluster, api AerolAPI) {
	name := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
	key := dnsJobKey{name, dnsJobNextChallenge}
	loginName := c.Annotations[AnnotationEdgeACMEDNSLogin]
	domain := strings.ToLower(strings.TrimSuffix(c.Spec.Edge.Domain, "."))
	if loginName == "" || domain == "" {
		r.dns().drop(key)
		edgeACMEDNSChallengeHeld.DeleteLabelValues(c.Namespace, c.Name)
		return
	}
	logger := log.FromContext(ctx)
	offered, known := r.offeredNextLogin(ctx, api)
	own, ownAt, err := r.heldNextLogin(ctx, c)
	if err != nil {
		logger.Info("cannot read the held acme-dns login; trying again next pass", "secret", NextACMEDNSLoginSecret(c.Name), "err", err.Error())
		return
	}
	current, err := r.loginFullDomain(ctx, c, loginName)
	if err != nil {
		logger.Info("cannot read the acme-dns login in use; trying again next pass", "secret", loginName, "err", err.Error())
		return
	}

	// The CNAME check of the held login: is Aerol pointing the name at it?
	var cname edgedns.Result
	var checked bool
	var switched bool
	// Last, from what the steps below leave: own, checked and cname are
	// read when the pass ends.
	defer func() { r.setChallengeHeld(c, switched, own != nil, checked, cname) }()
	if own != nil {
		cname, checked = r.checkNextChallenge(c, key, domain, own.FullDomain)
	} else {
		r.dns().drop(key)
	}

	switch {
	case own != nil && edgedns.SameFullDomain(own.FullDomain, current):
		// Switched on a pass before, which could not delete the held copy.
		r.deleteHeldNextLogin(ctx, c)
		own = nil
	case own != nil && checked && cname.OK:
		if why := r.switchACMEDNSLogin(ctx, c, loginName, *own); why != "" {
			r.refuseNextLogin(c, why)
			return
		}
		r.nextLoginEvent(c, EventACMEDNSLoginSwitched,
			fmt.Sprintf("%s points at %s, so cert-manager's acme-dns account now holds that login (Secret %s)", edgedns.ChallengeName(domain), own.FullDomain, loginName))
		current, switched = own.FullDomain, true
		r.deleteHeldNextLogin(ctx, c)
		own = nil
		r.dns().drop(key)
	}

	if offered.Login == nil {
		// The cell holds none. Drop a held login only when the CNAME is
		// known not to point at it, and it has waited out a leader change.
		if known && own != nil && checked && cname.Known && !cname.OK && r.now().Sub(ownAt) > nextLoginKeep {
			r.deleteHeldNextLogin(ctx, c)
			r.dns().drop(key)
			r.nextLoginEvent(c, EventACMEDNSLoginWithdrawn,
				fmt.Sprintf("Aerol no longer offers the acme-dns login for %s, and %s does not point at it: the login in use stays", own.FullDomain, edgedns.ChallengeName(domain)))
			own = nil
		}
		return
	}
	l := *offered.Login
	if err := edgedns.CheckLogin(l); err != nil {
		r.refuseNextLogin(c, "the remote cell offers an acme-dns login this operator refuses: "+err.Error())
		return
	}
	var state string
	switch {
	case edgedns.SameFullDomain(l.FullDomain, current):
		state = edgedns.AckSwitched
	case own != nil && sameACMEDNSLogin(*own, l):
		state = edgedns.AckStored
	case own != nil && !(checked && cname.Known && !cname.OK):
		// Another login is held, and Aerol may point the name at it: keep
		// it until the CNAME check says it does not.
		logger.Info("holding the acme-dns login the CNAME may point at; the offered one waits", "held", own.FullDomain, "offered", l.FullDomain)
		return
	default:
		if why := r.canSwitchACMEDNSLogin(ctx, c, loginName); why != "" {
			r.refuseNextLogin(c, why)
			return
		}
		if err := r.holdNextLogin(ctx, c, l); err != nil {
			r.refuseNextLogin(c, fmt.Sprintf("cannot write Secret %s, to hold the new acme-dns login for %s: %v", NextACMEDNSLoginSecret(c.Name), l.FullDomain, err))
			return
		}
		r.dns().drop(key)
		r.nextLoginEvent(c, EventACMEDNSLoginStored,
			fmt.Sprintf("holds the new acme-dns login for %s in Secret %s; it switches when %s points at it", l.FullDomain, NextACMEDNSLoginSecret(c.Name), edgedns.ChallengeName(domain)))
		own, checked = &l, false
		state = edgedns.AckStored
	}
	if edgedns.AckRank(offered.Ack) >= edgedns.AckRank(state) {
		return
	}
	if _, err := api.AckNextACMEDNSLogin(ctx, edgedns.NextLoginAck{FullDomain: l.FullDomain, State: state}); err != nil {
		logger.Info("acking the acme-dns login failed; trying again next pass", "fulldomain", l.FullDomain, "state", state, "err", err.Error())
	}
}

// offeredNextLogin reads the cell's offer. known is false when the read
// failed: the pass then neither stores nor drops anything. A cell from
// before (404), or with no recorded domain (409), offers none.
func (r *ClusterReconciler) offeredNextLogin(ctx context.Context, api AerolAPI) (edgedns.NextLogin, bool) {
	got, err := api.NextACMEDNSLogin(ctx)
	switch {
	case err == nil:
		return got, true
	case aerolapi.IsStatus(err, 404), aerolapi.IsCode(err, edgedns.ErrCodeNoRecordedDomain):
		return edgedns.NextLogin{}, true
	}
	log.FromContext(ctx).Info("reading the new acme-dns login failed; trying again next pass", "err", err.Error())
	return edgedns.NextLogin{}, false
}

// heldNextLogin is the login this operator holds, and when it wrote the
// Secret, or nil. A Secret by that name that is not this cell's is not
// read: the operator never wrote it.
func (r *ClusterReconciler) heldNextLogin(ctx context.Context, c *v1.AerolCluster) (*enrollwire.ACMEDNSLogin, time.Time, error) {
	var s corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: NextACMEDNSLoginSecret(c.Name)}, &s)
	switch {
	case apierrors.IsNotFound(err):
		return nil, time.Time{}, nil
	case err != nil:
		return nil, time.Time{}, err
	case !metav1.IsControlledBy(&s, c):
		return nil, time.Time{}, nil
	}
	l := loginFromSecret(s.Data)
	if edgedns.CheckLogin(l) != nil {
		return nil, time.Time{}, nil
	}
	return &l, s.CreationTimestamp.Time, nil
}

// loginFullDomain is the fulldomain of the login in use, or "".
func (r *ClusterReconciler) loginFullDomain(ctx context.Context, c *v1.AerolCluster, loginName string) (string, error) {
	var s corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: loginName}, &s)
	if apierrors.IsNotFound(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(s.Data["fulldomain"])), nil
}

// checkNextChallenge asks the DNS checker whether _acme-challenge.domain
// points at full. Not checked yet: false.
func (r *ClusterReconciler) checkNextChallenge(c *v1.AerolCluster, key dnsJobKey, domain, full string) (edgedns.Result, bool) {
	settings, err := edgedns.SettingsFrom(c.Annotations)
	if err != nil || settings.Off {
		r.dns().drop(key)
		return edgedns.Result{}, false
	}
	return r.dns().want(key, domain+"|"+full+"|"+settings.Key(), settings.Nameservers,
		func(ctx context.Context, rv edgedns.Resolver) edgedns.Result {
			return edgedns.CheckChallenge(ctx, rv, domain, full)
		})
}

// canSwitchACMEDNSLogin says why this operator could not switch to a new
// login, so must not take one: "" when it can.
func (r *ClusterReconciler) canSwitchACMEDNSLogin(ctx context.Context, c *v1.AerolCluster, loginName string) string {
	settings, err := edgedns.SettingsFrom(c.Annotations)
	switch {
	case err != nil:
		return "Aerol offers a new acme-dns login, but the DNS check's settings are invalid, so this operator would not see when Aerol moves the CNAME: " + err.Error()
	case settings.Off:
		return "Aerol offers a new acme-dns login, but the DNS check is off (edge.dnsCheck.enabled is false), so this operator would not see when Aerol moves the CNAME; the login in use stays"
	}
	if why := r.secretNotOurs(ctx, c, loginName); why != "" {
		return "Aerol offers a new acme-dns login, but this operator cannot put it in the login Secret: " + why
	}
	return ""
}

// holdNextLogin keeps l in the operator's own Secret.
func (r *ClusterReconciler) holdNextLogin(ctx context.Context, c *v1.AerolCluster, l enrollwire.ACMEDNSLogin) error {
	name := NextACMEDNSLoginSecret(c.Name)
	if why := r.secretNotOurs(ctx, c, name); why != "" {
		return fmt.Errorf("%s", why)
	}
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: c.Namespace}}
	return r.apply(ctx, c, s, func() {
		s.Labels = clusterLabels(c)
		s.Type = corev1.SecretTypeOpaque
		s.Data = loginData(l)
	})
}

// switchACMEDNSLogin writes l into the login Secret, which syncEdgeACMEDNS
// turns into cert-manager's account. It says why it could not.
func (r *ClusterReconciler) switchACMEDNSLogin(ctx context.Context, c *v1.AerolCluster, loginName string, l enrollwire.ACMEDNSLogin) string {
	if why := r.secretNotOurs(ctx, c, loginName); why != "" {
		return fmt.Sprintf("Aerol points the name at the acme-dns login for %s, but this operator cannot put it in the login Secret: %s", l.FullDomain, why)
	}
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: loginName, Namespace: c.Namespace}}
	if err := r.apply(ctx, c, s, func() {
		s.Labels = clusterLabels(c)
		s.Type = corev1.SecretTypeOpaque
		s.Data = loginData(l)
	}); err != nil {
		return fmt.Sprintf("cannot write Secret %s, to switch to the acme-dns login for %s: %v; the next pass tries again", loginName, l.FullDomain, err)
	}
	return ""
}

// deleteHeldNextLogin deletes the operator's own Secret, a copy of the
// password, once it is not needed. A failure is tried again next pass.
func (r *ClusterReconciler) deleteHeldNextLogin(ctx context.Context, c *v1.AerolCluster) {
	var s corev1.Secret
	err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: NextACMEDNSLoginSecret(c.Name)}, &s)
	if err != nil || !metav1.IsControlledBy(&s, c) {
		return
	}
	if err := r.Delete(ctx, &s); err != nil && !apierrors.IsNotFound(err) {
		log.FromContext(ctx).Info("cannot delete the held acme-dns login; trying again next pass", "secret", s.Name, "err", err.Error())
	}
}

func loginData(l enrollwire.ACMEDNSLogin) map[string][]byte {
	return map[string][]byte{
		"username": []byte(l.Username), "password": []byte(l.Password),
		"subdomain": []byte(l.Subdomain), "fulldomain": []byte(l.FullDomain),
	}
}

func loginFromSecret(d map[string][]byte) enrollwire.ACMEDNSLogin {
	return enrollwire.ACMEDNSLogin{
		Username: strings.TrimSpace(string(d["username"])), Password: strings.TrimSpace(string(d["password"])),
		Subdomain: strings.TrimSpace(string(d["subdomain"])), FullDomain: strings.TrimSpace(string(d["fulldomain"])),
	}
}

// sameACMEDNSLogin: a and b are one login.
func sameACMEDNSLogin(a, b enrollwire.ACMEDNSLogin) bool {
	return edgedns.SameFullDomain(a.FullDomain, b.FullDomain) &&
		a.Username == b.Username && a.Password == b.Password && a.Subdomain == b.Subdomain
}

// refuseNextLogin warns once for each refusal: the same words again, pass
// after pass, send nothing. A step that goes on clears it.
func (r *ClusterReconciler) refuseNextLogin(c *v1.AerolCluster, why string) {
	key := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
	r.nextLoginMu.Lock()
	if r.nextLoginRefused == nil {
		r.nextLoginRefused = map[types.NamespacedName]string{}
	}
	same := r.nextLoginRefused[key] == why
	r.nextLoginRefused[key] = why
	r.nextLoginMu.Unlock()
	if !same {
		r.event(c, corev1.EventTypeWarning, EventACMEDNSLoginRefused, why)
	}
}

// nextLoginEvent sends a step's event and clears the last refusal, so the
// same refusal later is told again.
func (r *ClusterReconciler) nextLoginEvent(c *v1.AerolCluster, reason, msg string) {
	r.forgetNextLogin(types.NamespacedName{Namespace: c.Namespace, Name: c.Name})
	r.event(c, corev1.EventTypeNormal, reason, msg)
}

// forgetNextLogin drops a cluster's last refusal.
func (r *ClusterReconciler) forgetNextLogin(key types.NamespacedName) {
	r.nextLoginMu.Lock()
	delete(r.nextLoginRefused, key)
	r.nextLoginMu.Unlock()
}

// setChallengeHeld sets aerolvm_edge_acme_dns_challenge_held at the end of
// the pass, from the check of the login in use (syncEdgeACMEDNS's
// condition, set earlier in the same pass) and the check of the held new
// login. 1: the CNAME leads to a login this operator holds. 0: it is known
// to lead to neither, or nowhere; whoever holds the login it leads to can
// get a certificate for the domain, and renewals here fail. Absent while
// either check cannot tell, or with the DNS check off.
func (r *ClusterReconciler) setChallengeHeld(c *v1.AerolCluster, switched, holding, checked bool, cname edgedns.Result) {
	settings, err := edgedns.SettingsFrom(c.Annotations)
	cond := meta.FindStatusCondition(c.Status.Conditions, CondEdgeACMEDNS)
	inUseElsewhere := cond != nil && (cond.Reason == edgedns.ChallengeWrongTarget || cond.Reason == edgedns.ChallengeNoRecord)
	switch {
	case err != nil || settings.Off || cond == nil:
		edgeACMEDNSChallengeHeld.DeleteLabelValues(c.Namespace, c.Name)
	case switched || (holding && checked && cname.OK) || cond.Status == metav1.ConditionTrue:
		edgeACMEDNSChallengeHeld.WithLabelValues(c.Namespace, c.Name).Set(1)
	case inUseElsewhere && (!holding || (checked && cname.Known)):
		edgeACMEDNSChallengeHeld.WithLabelValues(c.Namespace, c.Name).Set(0)
	default:
		edgeACMEDNSChallengeHeld.DeleteLabelValues(c.Namespace, c.Name)
	}
}
