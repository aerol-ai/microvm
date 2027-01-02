package controller

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/gossipwire"
	"github.com/aerol-ai/microvm/pkg/joinproxy"
)

// The link routers send a join's PROXY header (#2785) to a control-only
// cell only while its link Service carries LabelJoinProxyHeader: the
// EndpointSlice controller copies a Service's labels to its slices, which
// the routers' link agent already lists, so the routers need no right
// beyond that list. The value is what the agent does when its list goes
// stale: "optional" stops the header (the servers then take a join
// without one), "required" keeps sending it (the servers need it).
//
// The label comes on only once every live server takes the header: each
// running server says so in gossip ("jp", pkg/joinproxy Token), so a
// server whose build cannot take it, whatever its pod's env says, keeps
// the label off while the servers run optional. It never comes off during
// a roll between optional and required, where every server takes the
// header: a server being made again counts as the spec it is made from,
// and a server's record carries its token from its first gossip.
//
// Two orders hold, each way, because a required server refuses every
// trusted join without the header. The servers run status.joinProxyTarget
// (joinProxyTarget), not the spec: a pod made again for any reason, and
// the roll's want, come from it, so no server runs a step early.
//   - Toward required: the label says required as soon as the spec asks
//     for it (every router sends the header to a required cell, while it
//     sends to an optional one only with its own switch on), and the
//     target says optional until the label has said required for
//     joinProxyLabelGrace, so the routers send the header first. A spec
//     that asks for required straight from no header goes through
//     optional on its own.
//   - The way back (the ranges removed or narrowed): required servers go
//     to optional first, the label then comes off, and the target keeps
//     the wider ranges until joinProxyLabelGrace after it, so the routers
//     stop sending the header before any server stops taking it.
//
// The roll waits a pass whenever the target changes, so the node
// controller has read it before the roll ends a pod.
//
// While any server runs required the label never comes off for a server
// that says it takes no header (CondJoinProxyHeaderTaken warns instead):
// off would make every required server refuse. While servers widen their
// ranges under optional it comes off, so no router sends the header to a
// server that does not trust it yet; under required it stays, and a router
// in the new range carries no join until its servers trust it. A label
// this operator did not put on (set by hand) is taken off in the next pass.
const LabelJoinProxyHeader = "aerolvm.io/join-proxy-header"

// joinProxyLabelGrace is how long the target waits after the label moves:
// fewer ranges only this long after it came off, required only this long
// after it said required. The link agent lists every 5 s, a list takes at
// most 15 s, and a cell last seen as optional stops getting the header
// once its list is 60 s stale: a label change reaches every router within
// about 80 s, list failures included. Twice that, rounded up. The link
// agent keeps its own worst case under half of this, and changes with it.
const joinProxyLabelGrace = 3 * time.Minute

// serverJoin is one live server's join settings.
type serverJoin struct {
	node v1.AerolNode
	// pod is nil while the server is being made (no pod, or one ending):
	// it is made from the spec, so it counts as the spec's settings.
	pod      *corev1.Pod
	trusted  []netip.Prefix
	optional bool
	// raw is the pod's SB_CLUSTER_JOIN_TRUSTED_PROXIES, as the pod lists it.
	raw   string
	token string
}

// readServerJoins reads each live server's settings from its pod, or from
// the spec for one being made.
func (r *ClusterReconciler) readServerJoins(ctx context.Context, c *v1.AerolCluster, servers []v1.AerolNode) ([]serverJoin, error) {
	spec := envMap(serverSettingsEnv(c))
	out := make([]serverJoin, 0, len(servers))
	for _, n := range servers {
		s := serverJoin{node: n}
		env := spec
		var pod corev1.Pod
		switch err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: n.Name}, &pod); {
		case apierrors.IsNotFound(err):
		case err != nil:
			return nil, err
		case pod.DeletionTimestamp == nil:
			s.pod = &pod
			env = podEnv(&pod, []string{envJoinTrustedProxies, envJoinProxyHeader})
		}
		s.raw = env[envJoinTrustedProxies]
		s.token = joinproxy.EnvToken(s.raw, env[envJoinProxyHeader])
		// Settings that do not parse run no listener that takes a header
		// (the server refuses to start): no ranges, as the token says.
		if s.token != "" {
			s.trusted, _ = joinproxy.ParseTrusted(s.raw)
			s.optional = joinproxy.TokenOptional(s.token)
		}
		out = append(out, s)
	}
	return out, nil
}

// joinProxyStatus is what every live server runs, or nil: each serves, has
// its pod, says in gossip that its listener runs its pod's settings, and
// all run the same ones with a trusted range.
func joinProxyStatus(c *v1.AerolCluster, joins []serverJoin, byID map[string]aerolapi.Node, membersRead bool) *v1.JoinProxyStatus {
	if !membersRead || len(joins) == 0 {
		return nil
	}
	first := joins[0]
	for _, s := range joins {
		m, ok := byID[s.node.Name]
		switch {
		case s.pod == nil, s.node.Status.State != v1.StateServing, !ok, !m.Alive,
			s.token == "", m.JoinProxy != s.token, s.token != first.token:
			return nil
		}
	}
	list := strings.FieldsFunc(first.raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
	mode := joinProxyHeaderRequired
	if first.optional {
		mode = joinProxyHeaderOptional
	}
	return &v1.JoinProxyStatus{TrustedProxies: list, ProxyHeader: mode, ObservedGeneration: c.Generation}
}

// specTrusted is the spec's ranges, parsed; none when unset or refused
// (refuseSpec stops a refused spec before any of this runs).
func specTrusted(c *v1.AerolCluster) []netip.Prefix {
	if !controlOnly(c) || c.Spec.Orchestrator.ControlOnly.Join == nil {
		return nil
	}
	p, _ := joinproxy.ParseTrusted(strings.Join(c.Spec.Orchestrator.ControlOnly.Join.TrustedProxies, ","))
	return p
}

// trustNarrows reports whether a server's pod trusts a range the spec no
// longer covers (the way back), and whether any server's pod that trusts
// a range runs the header required.
func trustNarrows(c *v1.AerolCluster, joins []serverJoin) (narrows, required bool) {
	spec := specTrusted(c)
	for _, s := range joins {
		if s.pod == nil || len(s.trusted) == 0 {
			continue
		}
		if !joinproxy.Covers(spec, s.trusted) {
			narrows = true
		}
		if !s.optional {
			required = true
		}
	}
	return narrows, required
}

// CondJoinProxyHeaderTaken warns that the operator cannot turn the link
// routers' header on, or must keep it on though a server cannot take it:
//   - NamesTooLong: the servers' gossip records would lose their token
//     (pkg/gossipwire Fit), so no server can say it takes the header, and
//     the label never comes on. Shorten the cell's name or namespace.
//   - ServerTakesNoHeader: a running server says it takes none (its
//     record was cut, its join listener did not start, or it runs a
//     release without the header) while servers run required. The label
//     stays on, since off would make every required server refuse the
//     routers' joins; the joins that reach that server fail until it is
//     fixed.
const CondJoinProxyHeaderTaken = "JoinProxyHeaderTaken"

// joinProxyLabel is the label the link Service should carry, given the one
// it has, and the running servers that say they take no header while
// servers run required.
func joinProxyLabel(c *v1.AerolCluster, joins []serverJoin, byID map[string]aerolapi.Node, membersRead bool, have string) (want string, untaken []string) {
	if narrows, required := trustNarrows(c, joins); narrows {
		if required {
			// The routers must keep sending the header to a server that
			// needs it: the target takes the servers to optional first.
			return have, nil
		}
		return "", nil
	}
	spec := specTrusted(c)
	if len(spec) == 0 {
		return "", nil
	}
	// on: every live server says it takes the header. covers: every
	// running server trusts the spec's ranges (not while they widen).
	// required: a running server needs the header now.
	on, covers, required := membersRead, true, false
	// required as soon as the spec asks for it, before any server runs it:
	// a router may send the header to an optional cell only while its own
	// switch is on, but always to a required one, so the routers send it
	// from here on, to servers that take it, and the target's grace counts
	// from this value (joinProxyHeaderRequiredAt).
	mode := joinProxyHeaderOptional
	if c.Spec.Orchestrator.ControlOnly.Join.ProxyHeader != joinProxyHeaderOptional {
		mode = joinProxyHeaderRequired
	}
	var none []string
	for _, s := range joins {
		m, listed := byID[s.node.Name]
		if listed && m.Alive && m.JoinProxy == "" {
			none = append(none, s.node.Name)
		}
		if !listed || m.JoinProxy == "" {
			on = false
		}
		if s.pod != nil && !joinproxy.Covers(s.trusted, spec) {
			covers = false
		}
		// required when any server needs the header: a stale list then
		// keeps the routers sending it.
		if len(s.trusted) > 0 && !s.optional {
			mode = joinProxyHeaderRequired
			required = required || s.pod != nil
		}
	}
	switch {
	case required && (len(none) > 0 || !covers):
		// Off would make every required server refuse the routers' joins:
		// the label stays. A router in a range being added carries no
		// join until its servers trust it (status.joinProxy lists it).
		if have != "" {
			return mode, none
		}
		return "", none
	case len(none) > 0 || !covers:
		// Optional servers take a join without the header: off costs
		// nothing, and no router sends it to a server that does not trust
		// it yet (a range being added).
		return "", nil
	case on:
		return mode, nil
	case have != "" && (c.Status.JoinProxyHeaderOnAt != nil || required):
		// A server not listed yet, or the members unread: a label this
		// operator put on stays, so a restart never takes it away. One it
		// did not put on (set by hand) is taken off. Its value stays too:
		// turning it required from the spec alone would start the routers
		// sending (a router sends to a required cell whatever its switch)
		// with no proof, in this pass, that every server takes the header.
		// Only a server that runs required already raises it: it needs the
		// header either way.
		if required {
			return joinProxyHeaderRequired, nil
		}
		return have, nil
	}
	return "", nil
}

// joinProxyTarget is the join settings the servers are to run now
// (status.joinProxyTarget), and why it is not the spec's yet, if it is
// not. A pod made again for any reason, and the roll's want, come from
// it (serverSettingsEnv), so two orders hold whatever makes a pod:
//   - Fewer ranges (the way back) only after the routers stop sending the
//     header: servers that run required go to optional first, with the
//     ranges they trust; then the label comes off, and the target keeps
//     those ranges until joinProxyLabelGrace after it did.
//   - required only after the routers send the header: the target says
//     optional until the label has been on for joinProxyLabelGrace. So a
//     spec that asks for required straight from no header goes through
//     optional on its own. A server that runs required already keeps it.
func joinProxyTarget(c *v1.AerolCluster, joins []serverJoin, label string, now time.Time) (*v1.JoinProxySettings, string) {
	spec := specTrusted(c)
	var running []netip.Prefix
	required := false
	for _, s := range joins {
		if s.pod == nil || len(s.trusted) == 0 {
			continue
		}
		running = append(running, s.trusted...)
		required = required || !s.optional
	}
	if !joinproxy.Covers(spec, running) {
		// The ranges the servers trust now, in text no server reads as a
		// change, so a hold restarts nothing: the last target's when it
		// still covers them, else the pods' own when they all hold one
		// list (a status wiped mid-hold: the same ranges sorted would
		// restart every server once), else all of them, sorted.
		wide := canonicalRanges(running)
		if list, ok := onePodList(joins); ok {
			wide = list
		}
		if prev := c.Status.JoinProxyTarget; prev != nil {
			if p, err := joinproxy.ParseTrusted(strings.Join(prev.TrustedProxies, ",")); err == nil && joinproxy.Covers(p, running) {
				wide = prev.TrustedProxies
			}
		}
		target := &v1.JoinProxySettings{TrustedProxies: wide, ProxyHeader: joinProxyHeaderOptional}
		off := c.Status.JoinProxyHeaderOffAt
		switch {
		case required:
			return target, "the servers go to proxyHeader optional before they trust fewer ranges: a required server refuses the routers' joins once they stop sending the header"
		case off == nil:
			return target, "the servers trust fewer ranges only once the join proxy label is off the link Service and the routers have stopped sending the header"
		case now.Before(off.Add(joinProxyLabelGrace)):
			return target, fmt.Sprintf("the servers trust fewer ranges from %s, %s after the join proxy label came off, once the link routers have stopped sending the header", off.Add(joinProxyLabelGrace).UTC().Format(time.RFC3339), joinProxyLabelGrace)
		}
	}
	if len(spec) == 0 {
		return nil, ""
	}
	j := c.Spec.Orchestrator.ControlOnly.Join
	target := &v1.JoinProxySettings{TrustedProxies: j.TrustedProxies, ProxyHeader: joinProxyHeaderOptional}
	if j.ProxyHeader == joinProxyHeaderOptional {
		return target, ""
	}
	// The grace counts from the label's value turning required, not from
	// the label coming on: a router sends the header to an optional cell
	// only while its own switch is on.
	reqAt := c.Status.JoinProxyHeaderRequiredAt
	if required || (label == joinProxyHeaderRequired && reqAt != nil && !now.Before(reqAt.Add(joinProxyLabelGrace))) {
		target.ProxyHeader = joinProxyHeaderRequired
		return target, ""
	}
	if label != joinProxyHeaderRequired || reqAt == nil {
		return target, "the servers run proxyHeader optional until every server takes the PROXY header and the join proxy label says required, then for " + joinProxyLabelGrace.String() + " more, then required"
	}
	return target, fmt.Sprintf("the servers run proxyHeader optional until %s, %s after the join proxy label said required, then required", reqAt.Add(joinProxyLabelGrace).UTC().Format(time.RFC3339), joinProxyLabelGrace)
}

// onePodList is the trusted ranges every running server's pod holds, in
// its own text, when they all hold the same text; false when they differ
// or none holds any.
func onePodList(joins []serverJoin) ([]string, bool) {
	raw := ""
	for _, s := range joins {
		switch {
		case s.pod == nil || len(s.trusted) == 0:
			continue
		case raw == "":
			raw = s.raw
		case s.raw != raw:
			return nil, false
		}
	}
	if raw == "" {
		return nil, false
	}
	return strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }), true
}

// canonicalRanges is ranges masked, sorted and without repeats.
func canonicalRanges(ranges []netip.Prefix) []string {
	out := make([]string, 0, len(ranges))
	for _, p := range ranges {
		out = append(out, p.Masked().String())
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// sameTarget reports whether two targets give the servers the same env.
func sameTarget(a, b *v1.JoinProxySettings) bool {
	switch {
	case a == nil || len(a.TrustedProxies) == 0:
		return b == nil || len(b.TrustedProxies) == 0
	case b == nil:
		return false
	}
	return slices.Equal(a.TrustedProxies, b.TrustedProxies) && a.ProxyHeader == b.ProxyHeader
}

// joinProxyNamesTooLong reports whether the cell's last server, the one
// with the longest name, would gossip a record cut below its join proxy
// token (NodeRecord's largest values, the real cut, gossipwire.Fit).
func joinProxyNamesTooLong(c *v1.AerolCluster) bool {
	last := ServerName(c.Name, max(int(c.Spec.Servers.Count)-1, 0))
	_, dropped := gossipwire.Fit(NodeRecord(c, v1.RoleServer, last, c.Namespace), gossipwire.MaxSize)
	return slices.Contains(dropped, "jp")
}

// joinProxyPass is what syncJoinProxy tells the roll.
type joinProxyPass struct {
	// hold: the roll waits (the pods or the link Service not read).
	hold string
	// why: the target is not the spec's yet; said while every server runs
	// it.
	why string
	// changed: the target changed in this pass. The roll waits a pass, so
	// the node controller, which makes a pod from the AerolCluster as it
	// reads it, makes the pod the roll ends with the new target.
	changed bool
}

// syncJoinProxy keeps status.joinProxy and, on a control-only cell, the
// link Service's label and status.joinProxyTarget. It runs before the
// roll (syncCellLimits): the label comes off before the target narrows,
// and the target says required only a grace after the label came on.
func (r *ClusterReconciler) syncJoinProxy(ctx context.Context, c *v1.AerolCluster, servers []v1.AerolNode, members []aerolapi.Node, membersRead bool) joinProxyPass {
	joins, err := r.readServerJoins(ctx, c, servers)
	if err != nil {
		c.Status.JoinProxy = nil
		return joinProxyPass{hold: "the servers' pods could not be read: " + err.Error()}
	}
	// Members that were not read say nothing: no server listed.
	byID := map[string]aerolapi.Node{}
	for _, m := range members {
		if membersRead {
			byID[m.NodeID] = m
		}
	}
	c.Status.JoinProxy = joinProxyStatus(c, joins, byID, membersRead)
	if !controlOnly(c) {
		// No link routers: the chart's pod template carries the settings,
		// and a server takes them when its pod is made again.
		c.Status.JoinProxyHeaderOffAt, c.Status.JoinProxyHeaderOnAt, c.Status.JoinProxyHeaderRequiredAt, c.Status.JoinProxyTarget = nil, nil, nil, nil
		return joinProxyPass{}
	}
	var svc corev1.Service
	found := true
	switch err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: LinkService(c.Name)}, &svc); {
	case apierrors.IsNotFound(err):
		found = false
	case err != nil:
		return joinProxyPass{hold: "the link Service could not be read: " + err.Error()}
	}
	have := svc.Labels[LabelJoinProxyHeader]
	// The grace of a narrowing starts in the pass that takes the label
	// off, or finds it off with no time recorded (a pass whose status
	// write failed): never earlier than the label really came off.
	switch narrows, required := trustNarrows(c, joins); {
	case !narrows:
		c.Status.JoinProxyHeaderOffAt = nil
	case !required && c.Status.JoinProxyHeaderOffAt == nil:
		now := metav1.NewTime(r.now())
		c.Status.JoinProxyHeaderOffAt = &now
	}
	want, untaken := joinProxyLabel(c, joins, byID, membersRead, have)
	r.joinProxyWarning(c, untaken, len(specTrusted(c)) > 0 && joinProxyNamesTooLong(c))
	if !found {
		want = "" // no Service: no router reads a label
	}
	prevOnAt, prevReqAt := c.Status.JoinProxyHeaderOnAt, c.Status.JoinProxyHeaderRequiredAt
	c.Status.JoinProxyHeaderOnAt = nextJoinOnAt(prevOnAt, have, want, r.now())
	c.Status.JoinProxyHeaderRequiredAt = nextJoinRequiredAt(prevReqAt, have, want, r.now())
	if want != have && found {
		if svc.Labels == nil {
			svc.Labels = map[string]string{}
		}
		if want == "" {
			delete(svc.Labels, LabelJoinProxyHeader)
		} else {
			svc.Labels[LabelJoinProxyHeader] = want
		}
		if err := r.Update(ctx, &svc); err != nil {
			log.FromContext(ctx).Info("setting the link Service's join proxy label failed; retrying", "err", err)
			if want == "" {
				// Not off yet: the grace starts when it is.
				c.Status.JoinProxyHeaderOffAt = nil
			}
			// The label stays as it was, and so do its times: a value that
			// could not be set to required starts no clock toward required,
			// so the target stays optional unless a server runs required
			// already (and then it stays required: demoting it would
			// restart every required server twice for a write the next
			// pass retries).
			want = have
			c.Status.JoinProxyHeaderOnAt = nextJoinOnAt(prevOnAt, have, want, r.now())
			c.Status.JoinProxyHeaderRequiredAt = nextJoinRequiredAt(prevReqAt, have, want, r.now())
		} else {
			r.event(c, corev1.EventTypeNormal, "JoinProxyHeader", joinProxyLabelWords(want))
		}
	}
	target, why := joinProxyTarget(c, joins, want, r.now())
	changed := !sameTarget(c.Status.JoinProxyTarget, target)
	c.Status.JoinProxyTarget = target
	return joinProxyPass{why: why, changed: changed}
}

// nextJoinRequiredAt is status.joinProxyHeaderRequiredAt for a label going
// from have to want: nil while the value is not required; now when it
// turns required, or is found required with no time recorded (a pass
// whose status write failed), so the grace toward required never starts
// earlier than the label really said required.
func nextJoinRequiredAt(prev *metav1.Time, have, want string, now time.Time) *metav1.Time {
	switch {
	case want != joinProxyHeaderRequired:
		return nil
	case have != joinProxyHeaderRequired || prev == nil:
		t := metav1.NewTime(now)
		return &t
	}
	return prev
}

// nextJoinOnAt is status.joinProxyHeaderOnAt for a label going from have to
// want: nil while off; now when it comes on, or is found on with no time
// recorded (a pass whose status write failed). It says since when the
// routers may send the header; the grace toward required counts from
// nextJoinRequiredAt instead.
func nextJoinOnAt(prev *metav1.Time, have, want string, now time.Time) *metav1.Time {
	switch {
	case want == "":
		return nil
	case have == "" || prev == nil:
		t := metav1.NewTime(now)
		return &t
	}
	return prev
}

// joinProxyWarning sets CondJoinProxyHeaderTaken while the names are too
// long or untaken names servers, with a Warning event when it starts or
// says something else, and takes it away otherwise.
func (r *ClusterReconciler) joinProxyWarning(c *v1.AerolCluster, untaken []string, tooLong bool) {
	var reason, msg string
	switch {
	case tooLong:
		reason, msg = "NamesTooLong", "the servers' names are too long for their gossip record to keep its join proxy token: no server can say it takes the PROXY header, so the link routers never send it. Shorten the AerolCluster's name or namespace"
	case len(untaken) > 0:
		reason, msg = "ServerTakesNoHeader", fmt.Sprintf("servers that say they take no join PROXY header while servers run proxyHeader required: %s. A server says so when its gossip record was cut to fit, its join listener did not start, or it runs a release without the header. The link routers keep sending the header (taking it away would make every required server refuse their joins), so the joins that reach these servers fail until they are fixed", strings.Join(untaken, ", "))
	default:
		meta.RemoveStatusCondition(&c.Status.Conditions, CondJoinProxyHeaderTaken)
		return
	}
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondJoinProxyHeaderTaken); cond == nil || cond.Message != msg {
		r.event(c, corev1.EventTypeWarning, "JoinProxyHeaderNotTaken", msg)
	}
	r.setCondition(c, CondJoinProxyHeaderTaken, metav1.ConditionFalse, reason, msg)
}

func joinProxyLabelWords(v string) string {
	if v == "" {
		return "the link routers stop sending the join PROXY header (" + LabelJoinProxyHeader + " taken off the link Service)"
	}
	return "every server takes the join PROXY header: the link routers send it (" + LabelJoinProxyHeader + "=" + v + " on the link Service)"
}

// CondJoinProxyTargetStored says the API server dropped a join status
// field when the operator wrote it (reason FieldDropped): the AerolCluster
// CRD is older than the operator. status.joinProxyTarget dropped: every
// server pod waits for it, so none is made. status.joinProxyHeaderRequiredAt
// dropped: the grace toward required starts again at every pass, so the
// servers never go required. The message names the field. Absent
// otherwise.
const CondJoinProxyTargetStored = "JoinProxyTargetStored"

const joinProxyTargetDroppedWords = "the API server dropped status.joinProxyTarget when the operator wrote it: the AerolCluster CRD is older than this operator. No server pod is made without it. Apply the CRDs in charts/aerolvm/crds/ (or let the chart's CRD upgrade hook run, cluster.operator.upgradeCRDs)"

const joinProxyRequiredAtDroppedWords = "the API server dropped status.joinProxyHeaderRequiredAt when the operator wrote it: the AerolCluster CRD is older than this operator. The grace toward proxyHeader required starts again at every pass, so the servers never go required. Apply the CRDs in charts/aerolvm/crds/ (or let the chart's CRD upgrade hook run, cluster.operator.upgradeCRDs)"

// writeStatusCheckingJoin is the pass's last status write, read back for
// status.joinProxyHeaderRequiredAt. A CRD from before the field (one that
// keeps joinProxyTarget) drops it, and the clock toward required then
// starts again at every pass: the target never goes required and
// CellLimitsInSync's "until" keeps moving, with no word why. So a time
// written and not read back says so (CondJoinProxyTargetStored False,
// FieldDropped, one Warning) and the pass retries each minute. The
// condition goes at the next write that keeps the field; a cell that got
// here has its target (seedJoinTarget's own check held the pass before).
func (r *ClusterReconciler) writeStatusCheckingJoin(ctx context.Context, c *v1.AerolCluster, res ctrl.Result) (ctrl.Result, error) {
	sent := c.Status.JoinProxyHeaderRequiredAt != nil
	had := meta.FindStatusCondition(c.Status.Conditions, CondJoinProxyTargetStored)
	meta.RemoveStatusCondition(&c.Status.Conditions, CondJoinProxyTargetStored)
	// status.trustAnchor (#2797, trust_anchor.go) the same way: a CRD older
	// than the operator drops it, and the record of the root's move is then
	// in its event only. Said, not silent. Only a write that sends the
	// record settles the condition: the passes after a dropped one read no
	// record back and send none, and the record is still missing then.
	// status.anchorNotAfter goes with it, under the same condition.
	recordSent, endSent := c.Status.TrustAnchor != nil, c.Status.AnchorNotAfter != nil
	anchorSent := recordSent || endSent
	anchorHad := meta.FindStatusCondition(c.Status.Conditions, CondTrustAnchorStored)
	if anchorSent {
		meta.RemoveStatusCondition(&c.Status.Conditions, CondTrustAnchorStored)
	}
	if err := r.Status().Update(ctx, c); err != nil {
		return res, err
	}
	recordDropped, endDropped := recordSent && c.Status.TrustAnchor == nil, endSent && c.Status.AnchorNotAfter == nil
	if recordDropped || endDropped {
		words := trustAnchorDroppedWords(recordDropped, endDropped)
		if anchorHad == nil {
			r.event(c, corev1.EventTypeWarning, "TrustAnchorDropped", words)
		}
		r.setCondition(c, CondTrustAnchorStored, metav1.ConditionFalse, "FieldDropped", words)
		// The pass's own resync, not a faster one: writing again soon
		// stores nothing more until the CRDs are brought up, and the
		// record is put back from the Issuer Secret at every pass.
		if !sent || c.Status.JoinProxyHeaderRequiredAt != nil {
			return res, r.Status().Update(ctx, c)
		}
	}
	if !sent || c.Status.JoinProxyHeaderRequiredAt != nil {
		return res, nil
	}
	if had == nil || had.Message != joinProxyRequiredAtDroppedWords {
		r.event(c, corev1.EventTypeWarning, "JoinProxyTargetDropped", joinProxyRequiredAtDroppedWords)
	}
	r.setCondition(c, CondJoinProxyTargetStored, metav1.ConditionFalse, "FieldDropped", joinProxyRequiredAtDroppedWords)
	return ctrl.Result{RequeueAfter: time.Minute}, r.Status().Update(ctx, c)
}

// joinTargetPending reports whether a server pod of c must wait for
// status.joinProxyTarget: the spec asks for trusted proxies and no target
// is set (a new cell, or its status wiped). A server pod made without it
// would take no PROXY header, and with others running required the
// routers' joins that reach it would fail until a roll made it again.
// With ranges in the spec, joinProxyTarget is never nil, so a pass always
// ends the wait.
func joinTargetPending(c *v1.AerolCluster) bool {
	return controlOnly(c) && len(specTrusted(c)) > 0 && c.Status.JoinProxyTarget == nil
}

// seedJoinTarget sets status.joinProxyTarget while it is pending, from
// the servers' pods and the link Service's label, with the same
// joinProxyTarget the roll keeps. It needs no members, so it runs before
// a cell has any (a new cell's first server waits for it). After a wiped
// status it reads what the servers run, so it demotes no server that runs
// required and narrows no trust: the times it needs (joinProxyHeaderOnAt,
// OffAt) are gone, so it holds each step where it is.
func (r *ClusterReconciler) seedJoinTarget(ctx context.Context, c *v1.AerolCluster, nodes []v1.AerolNode) error {
	if !joinTargetPending(c) {
		return nil
	}
	joins, err := r.readServerJoins(ctx, c, liveServers(nodes))
	if err != nil {
		return err
	}
	label := ""
	var svc corev1.Service
	switch err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: LinkService(c.Name)}, &svc); {
	case apierrors.IsNotFound(err):
	case err != nil:
		return err
	default:
		label = svc.Labels[LabelJoinProxyHeader]
	}
	c.Status.JoinProxyTarget, _ = joinProxyTarget(c, joins, label, r.now())
	return nil
}
