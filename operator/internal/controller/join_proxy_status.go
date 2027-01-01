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
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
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
// trusted join without the header:
//   - Toward required: no restart makes a server required until the label
//     has been on for joinProxyLabelGrace, so the routers send the header
//     first. A spec that asks for required straight from no header waits
//     for optional first (the label cannot come on while no server takes
//     the header). Waiting, not staging through optional on its own: a
//     pod's env stays the spec's alone, which the node controller makes
//     it from, so the roll and the pod can never disagree.
//   - The way back (the ranges removed or narrowed): the label comes off
//     first, and the restarts wait joinProxyLabelGrace, so the routers
//     stop sending the header before any server stops taking it. From
//     required, the restarts wait for the spec to say optional first.
//
// While any server runs required the label never comes off for a server
// that says it takes no header (CondJoinProxyHeaderTaken warns instead):
// off would make every required server refuse. A label this operator did
// not put on (set by hand) is taken off in the next pass.
const LabelJoinProxyHeader = "aerolvm.io/join-proxy-header"

// joinProxyLabelGrace is how long a restart that narrows the servers'
// trust waits after the label comes off the link Service. The link agent
// lists every 5 s (aws-region's interval), a list takes at most 15 s, and
// a cell last seen as optional stops getting the header once its list is
// 60 s stale: a removed label reaches every router within about 80 s,
// list failures included. Twice that, rounded up.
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

// joinProxyHoldRequired is the hold on a narrowing from required.
const joinProxyHoldRequired = "a server runs proxyHeader required and the spec narrows its trusted proxies: set proxyHeader to optional with the ranges the servers trust now, wait for CellLimitsInSync, then narrow them (a required server refuses the routers' joins once they stop sending the header)"

// joinProxyHoldToRequired is the hold on a roll to required while the
// label is off: no server needs the header before the routers send it.
const joinProxyHoldToRequired = "the servers go to proxyHeader required only once the link routers send the PROXY header, and they send it only once every server takes it: set proxyHeader to optional first, wait for status.joinProxy, then set required"

// CondJoinProxyHeaderTaken warns that a running server says it takes no
// join PROXY header while servers run proxyHeader required: its record
// was cut to fit, its join listener did not start, or it runs a release
// from before the header. The label stays on, since taking it off would
// make every required server refuse the routers' joins; the joins that
// reach that server fail until it is fixed.
const CondJoinProxyHeaderTaken = "JoinProxyHeaderTaken"

// joinProxyLabel is the label the link Service should carry, given the one
// it has, the hold on the servers' restarts of a narrowing, if any, and
// the servers that say they take no header while others need it.
func joinProxyLabel(c *v1.AerolCluster, joins []serverJoin, byID map[string]aerolapi.Node, membersRead bool, have string, now time.Time) (want, hold string, untaken []string) {
	if narrows, required := trustNarrows(c, joins); narrows {
		offAt := c.Status.JoinProxyHeaderOffAt
		switch {
		case required:
			// The label stays: the routers must keep sending the header
			// to a server that needs it.
			return have, joinProxyHoldRequired, nil
		case offAt == nil:
			return "", fmt.Sprintf("the link routers stop sending the PROXY header first: the restart waits %s after the join proxy label comes off the link Service", joinProxyLabelGrace), nil
		case now.Before(offAt.Add(joinProxyLabelGrace)):
			return "", fmt.Sprintf("the link routers stop sending the PROXY header first: the restart waits until %s, %s after the join proxy label came off the link Service", offAt.Add(joinProxyLabelGrace).UTC().Format(time.RFC3339), joinProxyLabelGrace), nil
		}
		return "", "", nil
	}
	spec := specTrusted(c)
	if len(spec) == 0 {
		return "", "", nil
	}
	// on: every live server takes the header from the spec's ranges.
	// untaken: running servers that say they take none (their build, their
	// listener, or their record cut). required: a running server needs the
	// header now.
	on, required := membersRead, false
	mode := joinProxyHeaderOptional
	for _, s := range joins {
		m, listed := byID[s.node.Name]
		if listed && m.Alive && m.JoinProxy == "" {
			untaken = append(untaken, s.node.Name)
		}
		if !listed || m.JoinProxy == "" || (s.pod != nil && !joinproxy.Covers(s.trusted, spec)) {
			on = false
		}
		// required when any server needs the header: a stale list then
		// keeps the routers sending it.
		if len(s.trusted) > 0 && !s.optional {
			mode = joinProxyHeaderRequired
			required = required || s.pod != nil
		}
	}
	switch {
	case len(untaken) > 0 && required:
		// Off would make every required server refuse the routers' joins:
		// the label stays, and the condition says which server is wrong.
		if have != "" {
			return mode, "", untaken
		}
		return "", "", untaken
	case len(untaken) > 0:
		return "", "", nil
	case on:
		return mode, "", nil
	case have != "" && (c.Status.JoinProxyHeaderOnAt != nil || required):
		// A server not listed yet, or the members unread: a label this
		// operator put on stays, so a restart never takes it away. One it
		// did not put on (set by hand) is taken off.
		return mode, "", nil
	}
	return "", "", nil
}

// joinProxyToRequired is the hold on a restart that would make a server
// run proxyHeader required before the routers send the header: the label
// must have been on for joinProxyLabelGrace. A spec that asks for
// required straight from no header (the label cannot come on while no
// server takes the header) waits for optional first. A server that runs
// required already is no such restart.
func joinProxyToRequired(c *v1.AerolCluster, joins []serverJoin, label string, onAt *metav1.Time, now time.Time) string {
	if len(specTrusted(c)) == 0 || c.Spec.Orchestrator.ControlOnly.Join.ProxyHeader == joinProxyHeaderOptional {
		return ""
	}
	if !slices.ContainsFunc(joins, func(s serverJoin) bool { return s.pod != nil && (len(s.trusted) == 0 || s.optional) }) {
		return ""
	}
	switch {
	case label == "":
		return joinProxyHoldToRequired
	case onAt == nil || now.Before(onAt.Add(joinProxyLabelGrace)):
		at := now
		if onAt != nil {
			at = onAt.Time
		}
		return fmt.Sprintf("the link routers pick up the join proxy label first: a server goes to proxyHeader required from %s, %s after the label came on", at.Add(joinProxyLabelGrace).UTC().Format(time.RFC3339), joinProxyLabelGrace)
	}
	return ""
}

// syncJoinProxy keeps status.joinProxy and, on a control-only cell, the
// link Service's label, and returns why the servers' restarts must wait,
// if they must. It runs before the roll (syncCellLimits), so a label that
// must come off is off before any server is ended, and a server goes to
// required only once the label has been on for the grace.
func (r *ClusterReconciler) syncJoinProxy(ctx context.Context, c *v1.AerolCluster, servers []v1.AerolNode, members []aerolapi.Node, membersRead bool) string {
	joins, err := r.readServerJoins(ctx, c, servers)
	if err != nil {
		c.Status.JoinProxy = nil
		return "the servers' pods could not be read: " + err.Error()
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
		c.Status.JoinProxyHeaderOffAt, c.Status.JoinProxyHeaderOnAt = nil, nil
		return ""
	}
	var svc corev1.Service
	found := true
	switch err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: LinkService(c.Name)}, &svc); {
	case apierrors.IsNotFound(err):
		found = false
	case err != nil:
		return "the link Service could not be read: " + err.Error()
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
	want, hold, untaken := joinProxyLabel(c, joins, byID, membersRead, have, r.now())
	r.joinProxyWarning(c, untaken)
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
			if want == "" {
				// Not off yet: the grace starts when it is.
				c.Status.JoinProxyHeaderOffAt = nil
				return "the join proxy label could not be taken off the link Service: " + err.Error()
			}
			log.FromContext(ctx).Info("setting the link Service's join proxy label failed; retrying", "err", err)
			want = have
		} else {
			r.event(c, corev1.EventTypeNormal, "JoinProxyHeader", joinProxyLabelWords(want))
		}
	}
	if !found {
		want = "" // no Service: no router reads a label
	}
	// The grace toward required starts in the pass that puts the label
	// on, or finds it on with no time recorded: never earlier.
	switch {
	case want == "":
		c.Status.JoinProxyHeaderOnAt = nil
	case have == "" || c.Status.JoinProxyHeaderOnAt == nil:
		now := metav1.NewTime(r.now())
		c.Status.JoinProxyHeaderOnAt = &now
	}
	if hold == "" {
		hold = joinProxyToRequired(c, joins, want, c.Status.JoinProxyHeaderOnAt, r.now())
	}
	return hold
}

// joinProxyWarning sets CondJoinProxyHeaderTaken while untaken names
// servers, with a Warning event when it starts or names others, and
// takes it away when none.
func (r *ClusterReconciler) joinProxyWarning(c *v1.AerolCluster, untaken []string) {
	if len(untaken) == 0 {
		meta.RemoveStatusCondition(&c.Status.Conditions, CondJoinProxyHeaderTaken)
		return
	}
	msg := fmt.Sprintf("servers that say they take no join PROXY header while servers run proxyHeader required: %s. A server says so when its gossip record was cut to fit, its join listener did not start, or it runs a release without the header. The link routers keep sending the header (taking it away would make every required server refuse their joins), so the joins that reach these servers fail until they are fixed", strings.Join(untaken, ", "))
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondJoinProxyHeaderTaken); cond == nil || cond.Message != msg {
		r.event(c, corev1.EventTypeWarning, "JoinProxyHeaderNotTaken", msg)
	}
	r.setCondition(c, CondJoinProxyHeaderTaken, metav1.ConditionFalse, "ServerTakesNoHeader", msg)
}

func joinProxyLabelWords(v string) string {
	if v == "" {
		return "the link routers stop sending the join PROXY header (" + LabelJoinProxyHeader + " taken off the link Service)"
	}
	return "every server takes the join PROXY header: the link routers send it (" + LabelJoinProxyHeader + "=" + v + " on the link Service)"
}
