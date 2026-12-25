package controller

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
)

// A trial cell (orchestrator.controlOnly.trial) runs one server, which
// enforces the cell's limits itself (internal/cluster/cell_limits.go):
// SB_CLUSTER_TRIAL refuses a failover.policy=recreate create on a pod-mode
// worker, and the two caps refuse creates and worker joins past them.
const (
	envClusterTrial        = "SB_CLUSTER_TRIAL"
	envClusterMaxSandboxes = "SB_CLUSTER_MAX_SANDBOXES"
	envClusterMaxWorkers   = "SB_CLUSTER_MAX_WORKERS"
)

// cellLimitEnvNames are the settings the roll compares, in the order the
// cell's messages list them.
var cellLimitEnvNames = []string{envClusterTrial, envClusterMaxSandboxes, envClusterMaxWorkers}

// CondCellLimitsInSync says whether every server runs the cell limits the
// spec asks for: False while one differs (reason Rolling, Waiting or
// Stuck), True on a trial cell once all match. A cell with no limits and
// no server that differs carries no such condition.
const CondCellLimitsInSync = "CellLimitsInSync"

func trialOf(c *v1.AerolCluster) *v1.TrialSpec {
	if !controlOnly(c) {
		return nil
	}
	return c.Spec.Orchestrator.ControlOnly.Trial
}

// refuseTrial names what is wrong with a control-only cell's trial
// settings, or "". The caps are required so a trial is never uncapped by
// mistake, and the CRD's minimum does not hold for an object written
// before it.
func refuseTrial(c *v1.AerolCluster) string {
	t, s := trialOf(c), c.Spec.Servers
	switch {
	case t == nil:
		return ""
	case t.MaxSandboxes < 1 || t.MaxWorkers < 1:
		return "orchestrator.controlOnly.trial needs maxSandboxes and maxWorkers of 1 or more: a trial is never left without a cap"
	case s.Count != 1:
		return "orchestrator.controlOnly.trial runs one server: set servers.count to 1"
	case s.LogStorage != nil:
		return "orchestrator.controlOnly.trial takes no servers.logStorage: its one server keeps its Raft log on its data disk"
	}
	return ""
}

// refuseTrialServers refuses a trial on a cell that has more than one
// server already: the operator never removes a server, so servers.count
// cannot go from 3 down to 1. Read from the AerolNodes, not from the
// status, which a refused pass leaves as it was.
func refuseTrialServers(c *v1.AerolCluster, nodes []v1.AerolNode) string {
	if trialOf(c) == nil {
		return ""
	}
	if n := len(liveServers(nodes)); n > 1 {
		return fmt.Sprintf("orchestrator.controlOnly.trial runs one server, and this cell has %d: servers are never removed, so a cell with more than one cannot become a trial", n)
	}
	return ""
}

// cellLimitsEnv is a trial server's settings; none for any other server.
func cellLimitsEnv(c *v1.AerolCluster) []corev1.EnvVar {
	t := trialOf(c)
	if t == nil {
		return nil
	}
	return []corev1.EnvVar{
		{Name: envClusterTrial, Value: "true"},
		{Name: envClusterMaxSandboxes, Value: strconv.Itoa(int(t.MaxSandboxes))},
		{Name: envClusterMaxWorkers, Value: strconv.Itoa(int(t.MaxWorkers))},
	}
}

// wantCellLimits is the cell limits the spec asks every server for, as
// NAME=value pairs; "" for none.
func wantCellLimits(c *v1.AerolCluster) string {
	m := map[string]string{}
	for _, e := range cellLimitsEnv(c) {
		m[e.Name] = e.Value
	}
	return cellLimitsString(m)
}

// podCellLimits is the cell limits a server pod was made with, in the same
// form. A setting from a source the operator never writes (valueFrom)
// reads as "(from a reference)", so it differs from any value the spec
// gives, and the roll replaces it.
func podCellLimits(pod *corev1.Pod) string {
	m := map[string]string{}
	i := containerIndex(pod.Spec.Containers, AgentContainer)
	if i < 0 {
		return ""
	}
	for _, e := range pod.Spec.Containers[i].Env {
		for _, name := range cellLimitEnvNames {
			if e.Name != name {
				continue
			}
			v := e.Value
			if e.ValueFrom != nil {
				v = "(from a reference)"
			}
			m[name] = v
		}
	}
	return cellLimitsString(m)
}

func cellLimitsString(m map[string]string) string {
	var parts []string
	for _, name := range cellLimitEnvNames {
		if v, ok := m[name]; ok {
			parts = append(parts, name+"="+v)
		}
	}
	return strings.Join(parts, ",")
}

func limitsWords(s string) string {
	if s == "" {
		return "no cell limits"
	}
	return s
}

// liveServers is the cell's server AerolNodes that have not ended, by name.
func liveServers(nodes []v1.AerolNode) []v1.AerolNode {
	var out []v1.AerolNode
	for _, n := range nodes {
		if n.Spec.Role == v1.RoleServer && !ended(n) {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// syncCellLimits keeps every server's cell limits the same as the spec's.
// A pod's environment is set when the pod is made and never after (an
// upgrade swaps only its image, swapAgent). So a limit changed on a
// running trial would never reach its server, and a trial made a paid
// cell would keep server 0 enforcing the trial's caps whenever it leads.
// A server whose pod differs is ended, and the node controller makes it
// again from its volume (createPod; setup finds its cluster files there
// and joins nothing), with the spec's limits.
//
// One server at a time, and only when nothing else moves the servers: no
// rollout (rolloutActive in upgrade.go, the upgrade driver's own check, so
// this is never a second rollout driver; plan Phase 7 item 1), a running
// version that is spec.version, no server held for maintenance, and every
// other server serving and a voter. The leader goes last, after it hands
// Raft leadership to another voter. A cell of one server has no one to
// hand it to, so its server restarts as it is: creates get 503 until it is
// back, a few seconds.
//
// A pod made again that still differs is not ended again for the same
// limits (status.cellLimitsRoll): the cell says Stuck and a Warning names
// the server, instead of ending its pod at every pass. A change of the
// spec's limits starts a new try.
//
// rolloutRead is whether this pass read the leader's rollout
// (reconcileUpgrade returned no error), so c.Status.Rollout is current.
func (r *ClusterReconciler) syncCellLimits(ctx context.Context, c *v1.AerolCluster, api AerolAPI, nodes []v1.AerolNode, members []aerolapi.Node, membersRead, rolloutRead bool) error {
	if !controlOnly(c) {
		// Only a control-only cell's servers carry cell limits.
		return nil
	}
	want := wantCellLimits(c)
	servers := liveServers(nodes)
	type drift struct {
		node v1.AerolNode
		pod  *corev1.Pod
		have string
	}
	var drifted []drift
	missing := ""
	for _, n := range servers {
		var pod corev1.Pod
		err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: n.Name}, &pod)
		if apierrors.IsNotFound(err) {
			// Being made: new, or between this roll's end and the node
			// controller making it again. Its limits are unknown until then.
			if missing == "" {
				missing = n.Name
			}
			continue
		}
		if err != nil {
			return err
		}
		have := podCellLimits(&pod)
		if have == want {
			continue
		}
		if pod.DeletionTimestamp != nil {
			// Going already (this roll's end, or any other): the pod made
			// after it gets the spec's limits.
			r.setCondition(c, CondCellLimitsInSync, metav1.ConditionFalse, "Rolling", fmt.Sprintf("waiting for %s's pod to end, so it is made again with %s", n.Name, limitsWords(want)))
			return nil
		}
		drifted = append(drifted, drift{node: n, pod: &pod, have: have})
	}
	if missing != "" {
		// Nothing is in sync while a server has no pod, and the record
		// stays. A pass that cleared it here, after this roll's end and
		// before the pod is made again, would let a pod made again that
		// still differs be ended again, and on a one-server cell that is an
		// outage at every cycle. No other server is ended meanwhile.
		switch ro := c.Status.CellLimitsRoll; {
		case ro != nil && ro.Node == missing:
			r.setCondition(c, CondCellLimitsInSync, metav1.ConditionFalse, "Rolling", fmt.Sprintf("waiting for %s's pod to be made again with %s", missing, limitsWords(want)))
		case want != "" || meta.FindStatusCondition(c.Status.Conditions, CondCellLimitsInSync) != nil:
			r.setCondition(c, CondCellLimitsInSync, metav1.ConditionFalse, "Waiting", fmt.Sprintf("waiting for %s's pod to be made", missing))
		}
		return nil
	}
	if len(drifted) == 0 {
		c.Status.CellLimitsRoll = nil
		if want == "" {
			meta.RemoveStatusCondition(&c.Status.Conditions, CondCellLimitsInSync)
			return nil
		}
		r.setCondition(c, CondCellLimitsInSync, metav1.ConditionTrue, "InSync", "every server runs "+want)
		return nil
	}

	// The loop guard: a server this roll already ended for these limits,
	// whose pod was made again (another UID) and still differs. The same
	// UID, not ending (an ending pod returned above), is an end that never
	// landed: the roll tries it again below.
	if ro := c.Status.CellLimitsRoll; ro != nil && ro.Want == want {
		for _, d := range drifted {
			if d.node.Name != ro.Node || string(d.pod.UID) == ro.PodUID {
				continue
			}
			msg := fmt.Sprintf("%s's pod was made again and still runs %s, not %s: the operator does not end it again for the same limits. Check what changes its pod (a mutating webhook, the pod template), then change the limits or delete the pod to try again", d.node.Name, limitsWords(d.have), limitsWords(want))
			if cond := meta.FindStatusCondition(c.Status.Conditions, CondCellLimitsInSync); cond == nil || cond.Reason != "Stuck" {
				r.event(c, corev1.EventTypeWarning, "CellLimitsStuck", msg)
			}
			r.setCondition(c, CondCellLimitsInSync, metav1.ConditionFalse, "Stuck", msg)
			return nil
		}
	}

	waiting := func(why string) error {
		r.setCondition(c, CondCellLimitsInSync, metav1.ConditionFalse, "Waiting", fmt.Sprintf("%d of %d servers run other cell limits than %s; the restart waits: %s", len(drifted), len(servers), limitsWords(want), why))
		return nil
	}
	ro := c.Status.Rollout
	switch {
	case !rolloutRead:
		return waiting("the leader's rollout could not be read")
	case ro != nil && rolloutActive(ro.State):
		return waiting(fmt.Sprintf("rollout %s is %s", ro.ID, ro.State))
	case c.Status.Version != "" && c.Status.Version != c.Spec.Version:
		return waiting(fmt.Sprintf("the cell runs %s and spec.version asks for %s", c.Status.Version, c.Spec.Version))
	case anyMaintenance(nodes):
		return waiting("a server is held for maintenance")
	}

	target := drifted[0]
	if len(servers) > 1 {
		if !membersRead {
			return waiting("the members could not be read")
		}
		byID := map[string]aerolapi.Node{}
		for _, m := range members {
			byID[m.NodeID] = m
		}
		// The leader last: a follower first, if one differs.
		for _, d := range drifted {
			if !byID[d.node.Name].Leader {
				target = d
				break
			}
		}
		for _, n := range servers {
			if n.Name == target.node.Name {
				continue
			}
			if n.Status.State != v1.StateServing {
				return waiting(fmt.Sprintf("%s is %s, not serving", n.Name, strings.ToLower(n.Status.State)))
			}
			if m, ok := byID[n.Name]; !ok || !m.Voter {
				return waiting(n.Name + " is not a Raft voter yet")
			}
		}
		if byID[target.node.Name].Leader {
			tr, err := api.TransferLeadership(ctx)
			if err != nil {
				return waiting(fmt.Sprintf("%s leads, and handing its leadership to another server failed: %v", target.node.Name, err))
			}
			if tr.Leader == "" || tr.Leader == target.node.Name {
				return waiting(target.node.Name + " still leads after the leadership transfer")
			}
		}
	}

	// The record first, so the loop guard holds even if this pass's last
	// status write fails after the pod is gone.
	uid := target.pod.UID
	c.Status.CellLimitsRoll = &v1.CellLimitsRollStatus{Node: target.node.Name, PodUID: string(uid), Want: want, At: metav1.NewTime(r.now())}
	if err := r.Status().Update(ctx, c); err != nil {
		return err
	}
	if err := r.Delete(ctx, target.pod, client.Preconditions{UID: &uid}); err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	msg := fmt.Sprintf("restarting %s: it runs %s and the spec asks for %s; its pod is made again from its volume", target.node.Name, limitsWords(target.have), limitsWords(want))
	if len(servers) == 1 {
		msg += ". It is the cell's only server, so creates get 503 until it is back"
	}
	r.event(c, corev1.EventTypeWarning, "CellLimitsRestart", msg)
	r.setCondition(c, CondCellLimitsInSync, metav1.ConditionFalse, "Rolling", msg)
	return nil
}
