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
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// The chart's worker settings that must reach running workers (#2803,
// part 3; servers: chart_settings.go, gateways: gateway_settings.go).
//
// A worker is replaced only by a decommission: a drain window, then
// evacuate passes that move its sandboxes, then its pod and node go, and
// the scaler makes another. At 2,000 workers that is days of moves, so
// list W holds only security and compliance settings, never tuning ones,
// and the roll retires drifted workers the way maxMachineAge retires old
// machines (ensureWorkers): one per zone at a time, only while no zone is
// short of room, a drifted worker before an old one.
//
// The workers' deny floor from the chart (worker.egressDenyFloor) needs no
// roll: syncEgressFloor writes it into the floor file every worker watches.
// A range added reaches running workers at once; a range taken out stays in
// an older worker's env until it is made again.
//
// As for servers and gateways, drift is always reported
// (WorkerPodsCurrent), and the roll acts only when the cell asks for it
// (chartSettingsRoll.workers: roll). The default only reports.

const (
	// CondWorkerPodsCurrent says whether every worker runs the chart's
	// settings on workerChartSettings.
	CondWorkerPodsCurrent = "WorkerPodsCurrent"

	workerRollWant = "want"
	workerRollAt   = "at"
)

// WorkerRollConfigMap is the workers' roll record: when it last retired a
// worker for the chart's settings, and for which (a digest), for the loop
// guard. A ConfigMap, as the gateways' (GatewayRollConfigMap).
func WorkerRollConfigMap(cluster string) string { return cluster + "-worker-roll" }

// workerChartSettings is list W (#2803 design, 2.6 and 12.4).
var workerChartSettings = []chartSetting{
	{values: "identity", env: identityEnvNames, volumes: []string{"identity-file"}},
	{values: "cloudIdentity", env: cloudIdentityEnvNames},
	{values: "audit", env: auditEnvNames, volumes: []string{"aws-ca"}, account: true},
	{values: "cluster.agentSandboxAPI", env: []string{"SB_AGENT_SANDBOX_API", "SB_AGENT_SANDBOX_API_NAMESPACES"}},
	{values: "worker.blockPrivateByDefault", env: []string{"SB_EGRESS_BLOCK_PRIVATE_BY_DEFAULT"}},
	{values: "worker.egressPrivateRanges", env: []string{"SB_EGRESS_PRIVATE_DEFAULT_CIDRS"}, cidrs: true},
	// Only where no floor file carries it live: pod mode's workers.
	{values: "worker.egressDenyFloor", env: []string{"SB_EGRESS_DENY_FLOOR_CIDRS"}, cidrs: true, unlessEnv: "SB_EGRESS_DENY_FLOOR_FILE"},
	{values: "cluster.orchestrator.remote.proxy", env: []string{"HTTPS_PROXY", "NO_PROXY"}},
	{values: "cluster.orchestrator.remote.gatewayRootPin", env: []string{"SB_GATEWAY_ROOT_FILE"}, volumes: []string{"gateway-root"}},
	{values: "podMode.networkPolicyEnforced", env: []string{"SB_KUBEPOD_EGRESS_ENFORCED"}},
	{values: "podMode.egressOperatorFile", env: []string{"SB_EGRESS_OPERATOR_FILE"}, volumes: []string{"egress-operator"}},
	{values: "edge.exposeTCP", env: []string{"SB_EXPOSE_TCP", "SB_TCP_PUBLIC_URL"}},
}

// workerDrift is one pass's comparison of the workers with the chart.
type workerDrift struct {
	sc *roleChart
	// drifted maps a worker to the settings its pod differs in.
	drifted map[string][]string
	// act: the roll may retire drifted workers this pass.
	act bool
	// held: every retirement waits, an old machine's too: a worker made
	// again now would get a template the spec does not name.
	held bool
}

// workerSettings compares every worker with the chart's list W, reports
// it, and says whether the roll may act this pass. It reads the rollout
// the last pass stored: this runs before the upgrade step.
func (r *ClusterReconciler) workerSettings(ctx context.Context, c *v1.AerolCluster, nodes []v1.AerolNode) (workerDrift, error) {
	wd := workerDrift{drifted: map[string][]string{}}
	var workers []v1.AerolNode
	for _, n := range nodes {
		if n.Spec.Role == v1.RoleWorker && !ended(n) && n.Annotations[v1.AnnotationDecommission] != "true" {
			workers = append(workers, n)
		}
	}
	if len(workers) == 0 {
		meta.RemoveStatusCondition(&c.Status.Conditions, CondWorkerPodsCurrent)
		return wd, nil
	}
	slices.SortFunc(workers, func(a, b v1.AerolNode) int { return strings.Compare(a.Name, b.Name) })
	sc := r.readRoleChart(ctx, c, TemplateWorker)
	wd.sc, wd.held = sc, sc.held != ""
	ns := r.WorkerNamespace
	if ns == "" {
		ns = c.Namespace
	}
	report := func(status metav1.ConditionStatus, reason, msg string) {
		r.setCondition(c, CondWorkerPodsCurrent, status, reason, msg)
	}
	switch {
	case sc.held != "":
		report(metav1.ConditionFalse, ReasonTemplatesNotCurrent, sc.held)
		return wd, nil
	case !sc.ok:
		report(metav1.ConditionUnknown, ReasonTemplatesNotRead, sc.why)
		return wd, nil
	}
	var names, settings, notes []string
	compared := 0
	born := map[string]time.Time{}
	for _, n := range workers {
		var pod corev1.Pod
		err := r.Get(ctx, types.NamespacedName{Namespace: ns, Name: n.Name}, &pod)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return wd, err
		}
		d, why := sc.drift(c, &n, &pod, r.TrialsOnly)
		if why != "" {
			continue
		}
		compared++
		if len(d.settings) == 0 {
			continue
		}
		wd.drifted[n.Name] = d.settings
		born[n.Name] = n.CreationTimestamp.Time
		names = append(names, n.Name)
		for _, s := range d.settings {
			if !slices.Contains(settings, s) {
				settings = append(settings, s)
			}
		}
		for _, s := range d.notes {
			if !slices.Contains(notes, s) {
				notes = append(notes, s)
			}
		}
	}
	if len(names) == 0 {
		report(metav1.ConditionTrue, "Current", fmt.Sprintf("every worker runs the chart's values for the settings that reach running workers (%d compared)", compared))
		return wd, nil
	}
	shown := names
	if len(shown) > 5 {
		shown = append(shown[:5:5], fmt.Sprintf("and %d more", len(names)-5))
	}
	msg := fmt.Sprintf("%d of %d workers (%s) run other values than the chart's for %s", len(names), len(workers), strings.Join(shown, ", "), strings.Join(settings, ", "))
	if len(notes) > 0 {
		msg += " (" + strings.Join(notes, "; ") + ")"
	}
	if !sc.roll {
		report(metav1.ConditionFalse, ReasonSettingsDrift, msg+". The operator only reports it (cluster.chartSettingsRoll.workers: report). Set it to roll, or replace each such worker yourself (cordon its machine), one per zone at a time")
		return wd, nil
	}
	// The loop guard: a worker made after the last retirement for these
	// settings that still differs (a webhook writes the old value back)
	// stops the roll for them.
	rec, err := r.workerRollRecord(ctx, c)
	if err != nil {
		return wd, err
	}
	if rec.want != "" && rec.want == sc.want {
		for _, name := range names {
			if born[name].After(rec.at) {
				why := fmt.Sprintf("%s was made after the last retirement for these settings and still runs other values than the chart's: the operator retires no worker again for them. Check what changes its pod (a mutating webhook, the pod template)", name)
				if cond := meta.FindStatusCondition(c.Status.Conditions, CondWorkerPodsCurrent); cond == nil || cond.Reason != "Stuck" {
					r.event(c, corev1.EventTypeWarning, "WorkerSettingsStuck", why)
				}
				report(metav1.ConditionFalse, "Stuck", msg+". "+why)
				return wd, nil
			}
		}
	}
	ro := c.Status.Rollout
	switch {
	case ro != nil && rolloutActive(ro.State):
		report(metav1.ConditionFalse, "Waiting", msg+fmt.Sprintf(". Retiring them waits: rollout %s is %s", ro.ID, ro.State))
		return wd, nil
	case c.Status.Version != "" && c.Status.Version != c.Spec.Version:
		report(metav1.ConditionFalse, "Waiting", msg+fmt.Sprintf(". Retiring them waits: the cell runs %s and spec.version asks for %s", c.Status.Version, c.Spec.Version))
		return wd, nil
	}
	wd.act = true
	report(metav1.ConditionFalse, "Retiring", msg+". The operator retires them through a decommission (a drain window, then their sandboxes move), one per zone at a time, while no zone is short of room")
	return wd, nil
}

// workerRollRecord is WorkerRollConfigMap's content.
type workerRollRecord struct {
	want string
	at   time.Time
}

// noteWorkerRetirement records a retirement for the settings want. The time
// is the FIRST retirement for them, moved only when they change: a later
// zone's retirement must not move it past a replacement made in between,
// which the loop guard (made after the time?) would then never see.
func (r *ClusterReconciler) noteWorkerRetirement(ctx context.Context, c *v1.AerolCluster, want string) error {
	rec, err := r.workerRollRecord(ctx, c)
	if err != nil {
		return err
	}
	if rec.want == want && !rec.at.IsZero() {
		return nil
	}
	return r.writeWorkerRollRecord(ctx, c, workerRollRecord{want: want, at: r.now()})
}

func (r *ClusterReconciler) workerRollRecord(ctx context.Context, c *v1.AerolCluster) (workerRollRecord, error) {
	var cm corev1.ConfigMap
	err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: WorkerRollConfigMap(c.Name)}, &cm)
	if apierrors.IsNotFound(err) {
		return workerRollRecord{}, nil
	}
	if err != nil {
		return workerRollRecord{}, err
	}
	at, _ := time.Parse(time.RFC3339, cm.Data[workerRollAt])
	return workerRollRecord{want: cm.Data[workerRollWant], at: at}, nil
}

func (r *ClusterReconciler) writeWorkerRollRecord(ctx context.Context, c *v1.AerolCluster, rec workerRollRecord) error {
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: WorkerRollConfigMap(c.Name), Namespace: c.Namespace}}
	_, err := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
		cm.Labels = clusterLabels(c)
		cm.Data = map[string]string{workerRollWant: rec.want, workerRollAt: rec.at.UTC().Format(time.RFC3339)}
		return controllerutil.SetControllerReference(c, cm, r.Scheme)
	})
	return err
}

// retirement is one worker to decommission, and why.
type retirement struct {
	name, why string
	// chart: retired for the chart's settings (the record is written).
	chart bool
}

// retirements picks, per zone, at most one serving worker to retire: one
// whose pod runs other chart settings first (when the roll may act), else
// oldMachines' pick (born: machine births; cutoff nil: no maxMachineAge).
// A zone with a worker already leaving, still starting or being added this
// pass waits its turn, as in oldMachines: one retirement per zone at a
// time, whatever the reason.
func retirements(zoneOrder []string, zones map[string]*zoneWorkers, adding map[string]int, wd workerDrift, born map[string]time.Time, cutoff *time.Time, age time.Duration) []retirement {
	old := map[string]bool{}
	if cutoff != nil {
		for _, name := range oldMachines(zoneOrder, zones, adding, born, *cutoff) {
			old[name] = true
		}
	}
	var out []retirement
	for _, z := range zoneOrder {
		zw := zones[z]
		if zw == nil || zw.leaving > 0 || zw.pending > 0 || adding[z] > 0 {
			continue
		}
		var pick *retirement
		for _, n := range zw.live {
			if s := wd.drifted[n.Name]; wd.act && len(s) > 0 && n.Status.State == v1.StateServing {
				pick = &retirement{name: n.Name, why: "its pod runs other values than the chart's for " + strings.Join(s, ", "), chart: true}
				break
			}
		}
		for _, n := range zw.live {
			if pick == nil && old[n.Name] {
				pick = &retirement{name: n.Name, why: fmt.Sprintf("its machine is older than maxMachineAge (%s)", age)}
			}
		}
		if pick != nil {
			out = append(out, *pick)
		}
	}
	return out
}
