package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// The chart's gateway settings that must reach running gateways (#2803,
// part 2; the servers' are in chart_settings.go).
//
// A gateway cannot be made again in place: a gateway whose pod is gone is
// lost and replaced by a new node (lost). So the gateways' roll replaces:
// it marks one gateway (AnnotationReplace), ensureGateways counts it as not
// live and makes a new one first, and once the new one serves the roll
// retires the marked one (markDecommission, then retireGateway), whose open
// connections get the pod's 45 s to finish.
//
// A replace has a cost outside the cluster: a gateway keeps the
// certificates it issued on demand for custom domains (EnsureOnDemandTLS)
// in its own pod storage, so a new gateway issues each one again on first
// use, and the ACME CA limits how often one name gets a certificate (five
// a week for the same names, at Let's Encrypt). So the roll replaces at
// most one gateway per spec.chartSettingsRoll.gatewayReplaceEvery (72 h by
// default), counted from the record it keeps in GatewayRollConfigMap.
//
// As for servers, drift is always reported (GatewayPodsCurrent), and the
// roll acts only when the cell asks for it (chartSettingsRoll.gateways:
// roll). The default only reports.

const (
	// CondGatewayPodsCurrent says whether every gateway runs the chart's
	// settings on gatewayChartSettings.
	CondGatewayPodsCurrent = "GatewayPodsCurrent"
	// AnnotationReplace marks a gateway the roll replaces, with the time
	// it did (RFC 3339): it serves until its replacement does.
	AnnotationReplace = "aerolvm.io/replace"
	// DefaultGatewayReplaceEvery is the least time between two gateway
	// replaces when the spec sets none; minGatewayReplaceEvery, when it
	// sets less.
	DefaultGatewayReplaceEvery = 72 * time.Hour
	minGatewayReplaceEvery     = time.Hour

	gatewayRollNode    = "node"
	gatewayRollAt      = "at"
	gatewayRollWant    = "want"
	gatewayRollServing = "serving"
	gatewayRollMarked  = "marked"

	// DefaultGatewaySettle is how long a replacement serves before the
	// gateway it replaces goes, when the spec sets none: a cloud load
	// balancer's health check (externalTrafficPolicy Local) takes 10 to
	// 30 s to send to a new node, and on a one-gateway cell the old one
	// going sooner would leave none.
	DefaultGatewaySettle = time.Minute
)

// GatewayRollConfigMap is the gateways' roll record: the last gateway it
// replaced, when, and for which settings (a digest). A ConfigMap, not the
// status: an older CRD that dropped a status field would lose the time,
// and the cap with it.
func GatewayRollConfigMap(cluster string) string { return cluster + "-gateway-roll" }

var (
	identityEnvNames      = []string{"SB_IDENTITY_ENABLED", "SB_TOKEN_MAX_TTL", "SB_IDENTITY_FILE"}
	cloudIdentityEnvNames = []string{"SB_IDENTITY_ISSUER_URL", "SB_IDENTITY_ISSUER_BUCKET", "SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN"}
	auditEnvNames         = []string{
		"SB_AUDIT_WITNESS_BACKEND", "SB_AUDIT_WITNESS_S3_BUCKET", "SB_AUDIT_WITNESS_S3_PREFIX", "SB_AUDIT_WITNESS_S3_REGION",
		"SB_AUDIT_WITNESS_S3_ENDPOINT", "SB_AUDIT_WITNESS_S3_PATH_STYLE",
		"SB_AUDIT_EXPORT_BACKEND", "SB_AUDIT_EXPORT_S3_BUCKET", "SB_AUDIT_EXPORT_S3_PREFIX", "SB_AUDIT_EXPORT_S3_REGION",
		"SB_AUDIT_EXPORT_S3_ENDPOINT", "SB_AUDIT_EXPORT_S3_PATH_STYLE", "SB_SECRET_AUDIT_EXPORT_URL", "SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN",
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_CA_BUNDLE", "SB_MOVE_CARRIES_AUDIT_RECORDS",
	}
)

// gatewayChartSettings is list G (#2803 design, 2.3 and 12). The edge on or
// off is structural: reported, never a replace's reason.
var gatewayChartSettings = []chartSetting{
	{values: "cluster.gateways.resources, edge.resources", resources: true, containers: []string{"edge"}},
	{values: "edge.enabled", env: []string{"SB_ENABLE_CADDY"}, structural: true},
	{values: "edge.domain, edge.exposeTCP, edge.existingTLSSecret", env: []string{"SB_DOMAIN", "SB_PUBLIC_HOST", "SB_INGRESS_ADVERTISE_HOST",
		"SB_EXPOSE_TCP", "SB_TCP_PUBLIC_URL"}, volumes: []string{"edge-tls", "edge-cert"}},
	{values: "worker.extraEnv", extraEnv: true},
	{values: "identity", env: identityEnvNames, volumes: []string{"identity-file"}},
	{values: "cloudIdentity", env: cloudIdentityEnvNames},
	{values: "audit", env: auditEnvNames, volumes: []string{"aws-ca"}, account: true},
	{values: "cluster.agentSandboxAPI", env: []string{"SB_AGENT_SANDBOX_API", "SB_AGENT_SANDBOX_API_NAMESPACES"}, volumes: []string{"agent-sandbox-tls"}, account: true},
	{values: "cluster.orchestrator.remote.proxy", env: []string{"HTTPS_PROXY", "NO_PROXY"}},
	{values: "cluster.orchestrator.remote.gatewayRootPin", env: []string{"SB_GATEWAY_ROOT_FILE"}, volumes: []string{"gateway-root"}},
	{values: "worker.defaultRuntime", env: []string{"SB_CONTAINER_RUNTIME"}},
}

// gatewayReplaceEvery is the cell's least time between two replaces.
func gatewayReplaceEvery(c *v1.AerolCluster) time.Duration {
	d := c.Spec.ChartSettingsRoll.GatewayReplaceEvery
	if d == nil || d.Duration <= 0 {
		return DefaultGatewayReplaceEvery
	}
	return max(d.Duration, minGatewayReplaceEvery)
}

// gatewaySettle is the cell's settle time (spec.chartSettingsRoll.gatewaySettle).
func gatewaySettle(c *v1.AerolCluster) time.Duration {
	if d := c.Spec.ChartSettingsRoll.GatewaySettle; d != nil && d.Duration >= 0 {
		return d.Duration
	}
	return DefaultGatewaySettle
}

// gatewayRollRecord is GatewayRollConfigMap's content: the last replace's
// gateway, its time (the replacement's first Serving once it finished; the
// mark's before), the settings digest, and when the replacement was first
// seen serving. rv is the ConfigMap's resourceVersion ("" when none), the
// precondition of the next write.
type gatewayRollRecord struct {
	node, want string
	at         time.Time
	serving    time.Time
	// marked is when the replaced gateway was marked: its replacement is
	// made after it, so the loop guard counts from it (at moves to the
	// replacement's first Serving, which is after the replacement's birth).
	marked time.Time
	rv     string
}

// gatewayRollRecord reads the record past the cache: a pass whose cache is
// behind must see the last replace, or it could start a second.
func (r *ClusterReconciler) gatewayRollRecord(ctx context.Context, c *v1.AerolCluster) (gatewayRollRecord, error) {
	var cm corev1.ConfigMap
	err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: GatewayRollConfigMap(c.Name)}, &cm)
	if apierrors.IsNotFound(err) {
		return gatewayRollRecord{}, nil
	}
	if err != nil {
		return gatewayRollRecord{}, err
	}
	at, _ := time.Parse(time.RFC3339, cm.Data[gatewayRollAt])
	serving, _ := time.Parse(time.RFC3339, cm.Data[gatewayRollServing])
	marked, _ := time.Parse(time.RFC3339, cm.Data[gatewayRollMarked])
	return gatewayRollRecord{node: cm.Data[gatewayRollNode], want: cm.Data[gatewayRollWant], at: at, serving: serving, marked: marked, rv: cm.ResourceVersion}, nil
}

func gatewayRollData(rec gatewayRollRecord) map[string]string {
	m := map[string]string{gatewayRollNode: rec.node, gatewayRollAt: rec.at.UTC().Format(time.RFC3339), gatewayRollWant: rec.want}
	if !rec.serving.IsZero() {
		m[gatewayRollServing] = rec.serving.UTC().Format(time.RFC3339)
	}
	if !rec.marked.IsZero() {
		m[gatewayRollMarked] = rec.marked.UTC().Format(time.RFC3339)
	}
	return m
}

// writeGatewayRollRecord writes the record whatever is there: for a
// record rebuilt from a mark, which only that mark's replace writes.
func (r *ClusterReconciler) writeGatewayRollRecord(ctx context.Context, c *v1.AerolCluster, rec gatewayRollRecord) error {
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: GatewayRollConfigMap(c.Name), Namespace: c.Namespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
		cm.Labels = clusterLabels(c)
		cm.Data = gatewayRollData(rec)
		return controllerutil.SetControllerReference(c, cm, r.Scheme)
	})
	return err
}

// putGatewayRollRecord writes rec only over the record read at rv (none:
// only if there is none yet), and returns the new resourceVersion for
// the next write. Two passes that both read the same record cannot both
// write it: the second gets a conflict, and marks nothing.
func (r *ClusterReconciler) putGatewayRollRecord(ctx context.Context, c *v1.AerolCluster, rec gatewayRollRecord, rv string) (string, error) {
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: GatewayRollConfigMap(c.Name), Namespace: c.Namespace,
		Labels: clusterLabels(c), ResourceVersion: rv}, Data: gatewayRollData(rec)}
	if err := controllerutil.SetControllerReference(c, cm, r.Scheme); err != nil {
		return "", err
	}
	var err error
	if rv == "" {
		err = r.Create(ctx, cm)
	} else {
		err = r.Update(ctx, cm)
	}
	return cm.ResourceVersion, err
}

// gatewaySeen is one gateway and how its pod differs from the chart.
type gatewaySeen struct {
	node  v1.AerolNode
	drift podDrift
	// compared: its pod was read and compared.
	compared bool
}

// syncGatewaySettings compares every gateway with the chart's list G,
// reports it, finishes a replace under way, and in roll mode starts the
// next one when every rule allows. rolloutRead: this pass read the
// leader's rollout, so c.Status.Rollout is current.
func (r *ClusterReconciler) syncGatewaySettings(ctx context.Context, c *v1.AerolCluster, nodes []v1.AerolNode, rolloutRead bool) error {
	var gws []v1.AerolNode
	for _, n := range nodes {
		if n.Spec.Role == v1.RoleGateway && !ended(n) {
			gws = append(gws, n)
		}
	}
	if len(gws) == 0 {
		meta.RemoveStatusCondition(&c.Status.Conditions, CondGatewayPodsCurrent)
		return nil
	}
	slices.SortFunc(gws, func(a, b v1.AerolNode) int { return strings.Compare(a.Name, b.Name) })
	sc := r.readRoleChart(ctx, c, TemplateGateway)
	var (
		seen      []gatewaySeen
		replacing *v1.AerolNode
		leaving   bool
		live      int
		unknown   string
	)
	for i := range gws {
		n := gws[i]
		switch {
		case n.Annotations[v1.AnnotationDecommission] == "true":
			leaving = true
			continue
		case n.Annotations[AnnotationReplace] != "":
			replacing = &gws[i]
			continue
		}
		live++
		s := gatewaySeen{node: n}
		var pod corev1.Pod
		err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: n.Name}, &pod)
		switch {
		case apierrors.IsNotFound(err):
		case err != nil:
			return err
		default:
			d, why := sc.drift(c, &n, &pod, r.TrialsOnly)
			if why != "" {
				if unknown == "" {
					unknown = n.Name + ": " + why
				}
			} else {
				s.drift, s.compared = d, true
			}
		}
		seen = append(seen, s)
	}
	report := func(status metav1.ConditionStatus, reason, msg string) {
		r.setCondition(c, CondGatewayPodsCurrent, status, reason, msg)
	}

	// A replace under way finishes in either mode: its new gateway is
	// made already, and only the marked one is left to retire.
	if replacing != nil {
		return r.finishGatewayReplace(ctx, c, sc, replacing, seen, live, report)
	}
	var drifted []gatewaySeen
	for _, s := range seen {
		if len(s.drift.settings) > 0 {
			drifted = append(drifted, s)
		}
	}
	switch {
	case sc.held != "":
		report(metav1.ConditionFalse, ReasonTemplatesNotCurrent, sc.held)
		return nil
	case !sc.ok:
		report(metav1.ConditionUnknown, ReasonTemplatesNotRead, sc.why)
		return nil
	case len(drifted) == 0 && unknown != "":
		report(metav1.ConditionUnknown, ReasonTemplatesNotRead, unknown)
		return nil
	case len(drifted) == 0:
		report(metav1.ConditionTrue, "Current", fmt.Sprintf("every gateway runs the chart's values for the settings that reach running gateways (%d compared)", countCompared(seen)))
		return nil
	}
	msg := gatewayDriftWords(drifted, len(gws))
	if !sc.roll {
		report(metav1.ConditionFalse, ReasonSettingsDrift, msg+". The operator only reports it (cluster.chartSettingsRoll.gateways: report). Set it to roll, or replace each such gateway yourself, one at a time")
		return nil
	}
	return r.startGatewayReplace(ctx, c, sc, drifted, seen, live, leaving, rolloutRead, msg, report)
}

func countCompared(seen []gatewaySeen) int {
	n := 0
	for _, s := range seen {
		if s.compared {
			n++
		}
	}
	return n
}

// gatewayDriftWords names the drifted gateways, their settings and notes,
// never a value.
func gatewayDriftWords(drifted []gatewaySeen, total int) string {
	var names, settings, notes, structural []string
	for _, d := range drifted {
		names = append(names, d.node.Name)
		for _, s := range d.drift.settings {
			if !slices.Contains(settings, s) {
				settings = append(settings, s)
			}
		}
		for _, s := range d.drift.notes {
			if !slices.Contains(notes, s) {
				notes = append(notes, s)
			}
		}
		for _, s := range d.drift.structural {
			if !slices.Contains(structural, s) {
				structural = append(structural, s)
			}
		}
	}
	msg := fmt.Sprintf("%d of %d gateways (%s) run other values than the chart's for %s", len(drifted), total, strings.Join(names, ", "), strings.Join(settings, ", "))
	if len(notes) > 0 {
		msg += " (" + strings.Join(notes, "; ") + ")"
	}
	if len(structural) > 0 {
		msg += ". " + strings.Join(structural, ", ") + " changes what a gateway is: it reaches new gateways only, so the operator does not replace a gateway for it"
	}
	return msg
}

// finishGatewayReplace retires the marked gateway once its replacement
// serves: every other gateway up, as many as the cell keeps.
func (r *ClusterReconciler) finishGatewayReplace(ctx context.Context, c *v1.AerolCluster, sc *roleChart, old *v1.AerolNode, seen []gatewaySeen, live int, report func(metav1.ConditionStatus, string, string)) error {
	at, err := time.Parse(time.RFC3339, old.Annotations[AnnotationReplace])
	if err != nil {
		at = r.now()
	}
	// The record comes back from the mark if its write was lost.
	rec, err := r.gatewayRollRecord(ctx, c)
	if err != nil {
		return err
	}
	if rec.node != old.Name {
		rec = gatewayRollRecord{node: old.Name, at: at, marked: at, want: sc.want}
		if err := r.writeGatewayRollRecord(ctx, c, rec); err != nil {
			return err
		}
		if rec, err = r.gatewayRollRecord(ctx, c); err != nil {
			return err
		}
	}
	for _, s := range seen {
		if s.node.Status.State != v1.StateServing {
			report(metav1.ConditionFalse, "Replacing", fmt.Sprintf("replacing %s: waiting for %s to serve before %s goes", old.Name, s.node.Name, old.Name))
			return nil
		}
	}
	if live < wantedGateways(c) {
		report(metav1.ConditionFalse, "Replacing", fmt.Sprintf("replacing %s: waiting for its replacement to be made", old.Name))
		return nil
	}
	// Every gateway serves: the replacement's certificates are issued
	// from now, so the cap counts from now; and load balancers get
	// gatewaySettle to send to it before the old one goes.
	now, settle := r.now(), gatewaySettle(c)
	if rec.serving.IsZero() {
		next := rec
		next.serving = now
		rv, err := r.putGatewayRollRecord(ctx, c, next, rec.rv)
		if err != nil {
			return err
		}
		rec, rec.rv = next, rv
	}
	if now.Before(rec.serving.Add(settle)) {
		report(metav1.ConditionFalse, "Replacing", fmt.Sprintf("replacing %s: its replacement serves; %s goes at %s, after %s for load balancers to send to the new one", old.Name, old.Name, rec.serving.Add(settle).UTC().Format(time.RFC3339), settle))
		return nil
	}
	next := rec
	next.at = rec.serving
	if _, err := r.putGatewayRollRecord(ctx, c, next, rec.rv); err != nil {
		return err
	}
	if err := r.markDecommission(ctx, c, old.Name, "replaced: its pod ran other chart settings, and its replacement serves"); err != nil {
		return err
	}
	report(metav1.ConditionFalse, "Replacing", fmt.Sprintf("replacing %s: its replacement serves, and it goes now; its open connections get 45 s", old.Name))
	return nil
}

// startGatewayReplace marks one drifted gateway for a replace, when every
// rule allows; else it says which rule waits.
func (r *ClusterReconciler) startGatewayReplace(ctx context.Context, c *v1.AerolCluster, sc *roleChart, drifted, seen []gatewaySeen, live int, leaving, rolloutRead bool,
	msg string, report func(metav1.ConditionStatus, string, string)) error {
	waiting := func(why string) error {
		report(metav1.ConditionFalse, "Waiting", msg+". The next replace waits: "+why)
		return nil
	}
	rec, err := r.gatewayRollRecord(ctx, c)
	if err != nil {
		return err
	}
	// The loop guard: a gateway made after the last replace's mark for
	// these settings that still differs (a webhook writes the old value
	// back) is not replaced again for them. From the mark, not from at:
	// at is the replacement's first Serving, after it was made.
	since := rec.marked
	if since.IsZero() {
		since = rec.at
	}
	if rec.want != "" && rec.want == sc.want {
		for _, d := range drifted {
			if d.node.CreationTimestamp.After(since) && len(d.drift.structural) == 0 {
				why := fmt.Sprintf("%s was made after the last replace for these settings and still runs other values than the chart's: the operator does not replace a gateway again for them. Check what changes its pod (a mutating webhook, the pod template)", d.node.Name)
				if cond := meta.FindStatusCondition(c.Status.Conditions, CondGatewayPodsCurrent); cond == nil || cond.Reason != "Stuck" {
					r.event(c, corev1.EventTypeWarning, "GatewaySettingsStuck", why)
				}
				report(metav1.ConditionFalse, "Stuck", msg+". "+why)
				return nil
			}
		}
	}
	var candidates []gatewaySeen
	for _, d := range drifted {
		if len(d.drift.structural) == 0 {
			candidates = append(candidates, d)
		}
	}
	every := gatewayReplaceEvery(c)
	// No record (it was deleted, or there never was a replace): the cap
	// counts from the newest gateway's start, which a replace would have
	// made. The first replace on a new cell waits the same.
	from := rec.at
	if from.IsZero() {
		for _, s := range seen {
			if t := s.node.CreationTimestamp.Time; t.After(from) {
				from = t
			}
		}
	}
	ro := c.Status.Rollout
	switch {
	case len(candidates) == 0:
		report(metav1.ConditionFalse, ReasonSettingsDrift, msg)
		return nil
	case leaving:
		return waiting("a gateway is leaving")
	case !rolloutRead:
		return waiting("the leader's rollout could not be read")
	case ro != nil && rolloutActive(ro.State):
		return waiting(fmt.Sprintf("rollout %s is %s", ro.ID, ro.State))
	case c.Status.Version != "" && c.Status.Version != c.Spec.Version:
		return waiting(fmt.Sprintf("the cell runs %s and spec.version asks for %s", c.Status.Version, c.Spec.Version))
	case live != wantedGateways(c):
		return waiting(fmt.Sprintf("the cell has %d gateways and keeps %d", live, wantedGateways(c)))
	case !from.IsZero() && r.now().Before(from.Add(every)):
		return waiting(fmt.Sprintf("at most one replace per %s, as a new gateway issues each custom domain's certificate again; the next one after %s", every, from.Add(every).UTC().Format(time.RFC3339)))
	}
	// A gateway that does not serve first: the others must all serve.
	target := candidates[0]
	for _, d := range candidates {
		if d.node.Status.State != v1.StateServing {
			target = d
			break
		}
	}
	for _, s := range seen {
		if s.node.Name != target.node.Name && s.node.Status.State != v1.StateServing {
			return waiting(fmt.Sprintf("%s is %s, not serving", s.node.Name, strings.ToLower(s.node.Status.State)))
		}
	}
	now := r.now()
	var n v1.AerolNode
	if err := r.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: target.node.Name}, &n); err != nil {
		return client.IgnoreNotFound(err)
	}
	// The record first, over the one this pass read: a pass whose lists
	// are behind, racing one that just marked, gets a conflict here and
	// marks nothing. A mark lost after this waits the cap, never doubles.
	if _, err := r.putGatewayRollRecord(ctx, c, gatewayRollRecord{node: n.Name, at: now, marked: now, want: sc.want}, rec.rv); err != nil {
		return err
	}
	patch := client.MergeFrom(n.DeepCopy())
	if n.Annotations == nil {
		n.Annotations = map[string]string{}
	}
	n.Annotations[AnnotationReplace] = now.UTC().Format(time.RFC3339)
	if err := r.Patch(ctx, &n, patch); err != nil {
		return err
	}
	why := fmt.Sprintf("replacing %s: it runs other values than the chart's for %s. A new gateway is made first, then %s goes, its open connections cut after 45 s", n.Name, strings.Join(target.drift.settings, ", "), n.Name)
	r.event(c, corev1.EventTypeWarning, "GatewaySettingsReplace", why)
	report(metav1.ConditionFalse, "Replacing", why)
	return nil
}
