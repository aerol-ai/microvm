package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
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
	case t.MaxSandboxes > maxTrialSandboxes || t.MaxWorkers > maxTrialWorkers:
		// The bounds sandboxd takes in its limits file
		// (internal/cluster/cell_limits_file.go): past them a server keeps
		// the caps it had, and the spec would say what no server runs.
		return fmt.Sprintf("orchestrator.controlOnly.trial takes at most %d maxSandboxes and %d maxWorkers", maxTrialSandboxes, maxTrialWorkers)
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

// A control-only server also reads its edge state settings (Phase 6 item
// 2) and its fleet ticket settings only when it starts. So a change of any
// of them reaches a running server only through this same roll (#2166):
// a fleet key rotation must reach every server before the fleet manager
// signs with the new key. The roll compares them as one digest, never as
// text, so the condition, the events and status.cellLimitsRoll carry no
// ticket key and no deny list.
//
// The link endpoints (#2199) are read only at start too: a server hands
// them to each remote gateway in its join answer, so a change would
// otherwise reach no running server. They are only addresses, so a
// server restarted with the new list is safe while the others still hand
// out the old one.
const (
	envLinkEndpoints      = "SB_CLUSTER_LINK_ENDPOINTS"
	envEdgeDomain         = "SB_CLUSTER_EDGE_DOMAIN"
	envEdgeDeny           = "SB_CLUSTER_EDGE_DENY"
	envEdgeHostZones      = "SB_CLUSTER_EDGE_HOST_ZONES"
	envFleetCellID        = "SB_FLEET_CELL_ID"
	envFleetTicketKey     = "SB_FLEET_TICKET_KEY"
	envFleetTicketKeyNext = "SB_FLEET_TICKET_KEY_NEXT"
	// The opt-in for a shared cloud host zone (#2207): an edge setting.
	envEdgeAllowSharedCloudZone = "SB_CLUSTER_EDGE_ALLOW_SHARED_CLOUD_ZONE"
	// The join listener behind trusted proxies (#2785): read only at
	// start, as the settings above.
	envJoinTrustedProxies = "SB_CLUSTER_JOIN_TRUSTED_PROXIES"
	envJoinProxyHeader    = "SB_CLUSTER_JOIN_PROXY_HEADER"
)

// serverSettingEnvNames are those settings, in the one order the digest
// reads them. A name is only ever added at the end: a setting with no
// value is not read, so a cell without the new one keeps its digest, and
// an operator upgrade restarts nothing.
var serverSettingEnvNames = []string{envEdgeDomain, envEdgeDeny, envEdgeHostZones, envFleetCellID, envFleetTicketKey, envFleetTicketKeyNext, envLinkEndpoints,
	envEdgeAllowSharedCloudZone, envBackupRecipients, envJoinTrustedProxies, envJoinProxyHeader}

// serverSettingsEnv is a control-only server's link endpoints, edge and
// fleet settings. Each is set only when it has a value, so a cell without
// them renders as before. The pod's env (addOrchestrator) and the roll's
// want both come from here, so the two cannot drift apart. The link
// endpoints come first, where the pod has always listed them.
func serverSettingsEnv(c *v1.AerolCluster) []corev1.EnvVar {
	if !controlOnly(c) {
		return nil
	}
	co := c.Spec.Orchestrator.ControlOnly
	var env []corev1.EnvVar
	add := func(name, value string) {
		if value != "" {
			env = append(env, corev1.EnvVar{Name: name, Value: value})
		}
	}
	add(envLinkEndpoints, strings.Join(co.LinkEndpoints, ","))
	add(envEdgeDomain, co.EdgeDomain)
	add(envEdgeDeny, strings.Join(co.EdgeDeny, ","))
	add(envEdgeHostZones, strings.Join(co.EdgeHostZones, ","))
	if co.AllowSharedCloudZone {
		add(envEdgeAllowSharedCloudZone, "true")
	}
	if f := co.Fleet; f != nil {
		add(envFleetCellID, f.CellID)
		add(envFleetTicketKey, f.TicketKey)
		add(envFleetTicketKeyNext, f.TicketKeyNext)
	}
	// The backup recipients file (backup_recipients.go): a server pod has
	// it only when made while the cell names recipients, and sandboxd
	// with it set never backs up plain. So naming keys makes each server
	// made before again, once, as for any setting, and so does dropping
	// them. A cell that never names keys keeps its digest (#2667).
	if backupRecipientsNamed(c) {
		add(envBackupRecipients, backupRecipientsFile)
	}
	// The join listener behind trusted proxies (#2785), from
	// status.joinProxyTarget, not the spec: the step the servers are to
	// run now (join_proxy_status.go), so a pod made again for any reason
	// gets no step early. Only with ranges, so a cell that sets none keeps
	// its digest, and an operator upgrade restarts nothing. The mode is
	// always written with them, required when unset, so a switch either
	// way is a change the roll sees.
	if t := c.Status.JoinProxyTarget; t != nil && len(t.TrustedProxies) > 0 {
		add(envJoinTrustedProxies, strings.Join(t.TrustedProxies, ","))
		mode := t.ProxyHeader
		if mode == "" {
			mode = joinProxyHeaderRequired
		}
		add(envJoinProxyHeader, mode)
	}
	return env
}

// settingValue is a setting as sandboxd reads it: an empty or blank
// variable is unset (internal/config trims each one).
func settingValue(v string) string {
	if strings.TrimSpace(v) == "" {
		return ""
	}
	return v
}

// settingsDigest is one digest of the settings in m. It reads them in
// serverSettingEnvNames order, so the order a pod lists them in does not
// matter. A setting with no value counts as unset, so an edit that only
// empties a list, or clears a key that was never set, changes nothing.
// Each value goes in with its name and length, so text can never move
// from one setting into the next. "" when none is set: a cell without
// them keeps the want it had before them, and an operator upgrade rolls
// nothing.
func settingsDigest(m map[string]string) string {
	h := sha256.New()
	set := false
	for _, name := range serverSettingEnvNames {
		v := settingValue(m[name])
		if v == "" {
			continue
		}
		fmt.Fprintf(h, "%s=%d:%s\n", name, len(v), v)
		set = true
	}
	if !set {
		return ""
	}
	return "settings=sha256:" + hex.EncodeToString(h.Sum(nil))[:16]
}

// changedSettings names the settings whose value differs between a pod and
// the spec, for the restart's event; names only, never a value.
func changedSettings(pod *corev1.Pod, c *v1.AerolCluster) []string {
	have, want := podEnv(pod, serverSettingEnvNames), envMap(serverSettingsEnv(c))
	var out []string
	for _, name := range serverSettingEnvNames {
		if settingValue(have[name]) != settingValue(want[name]) {
			out = append(out, name)
		}
	}
	return out
}

func envMap(env []corev1.EnvVar) map[string]string {
	m := map[string]string{}
	for _, e := range env {
		m[e.Name] = e.Value
	}
	return m
}

// joinWant puts the limits and the settings digest in one want, each
// only when set.
func joinWant(limits, settings string) string {
	switch {
	case limits == "":
		return settings
	case settings == "":
		return limits
	}
	return limits + "," + settings
}

// wantCellLimits is what the spec asks every server for: the cell limits
// as NAME=value pairs, then the settings digest; "" for neither.
func wantCellLimits(c *v1.AerolCluster) string {
	return joinWant(cellLimitsString(envMap(cellLimitsEnv(c))), settingsDigest(envMap(serverSettingsEnv(c))))
}

// podCellLimits is what a server pod was made with, in the same form.
func podCellLimits(pod *corev1.Pod) string {
	return joinWant(cellLimitsString(podEnv(pod, cellLimitEnvNames)), settingsDigest(podEnv(pod, serverSettingEnvNames)))
}

// podWantAndHave are the want and the have the roll compares for one
// server pod. A server that reads the limits file (cell_limits_file.go)
// runs the file's caps, whatever its env says, so the two caps are left
// out of both: a change of the caps restarts no such server.
func podWantAndHave(c *v1.AerolCluster, n *v1.AerolNode, pod *corev1.Pod) (want, have string) {
	if !serverReadsLimitsFile(n, pod) {
		return wantCellLimits(c), podCellLimits(pod)
	}
	trialOnly := map[string]string{}
	if v, ok := envMap(cellLimitsEnv(c))[envClusterTrial]; ok {
		trialOnly[envClusterTrial] = v
	}
	want = joinWant(cellLimitsString(trialOnly), settingsDigest(envMap(serverSettingsEnv(c))))
	have = joinWant(cellLimitsString(podEnv(pod, []string{envClusterTrial})), settingsDigest(podEnv(pod, serverSettingEnvNames)))
	return want, have
}

// podEnv is the agent's value of each of names it sets. A value from a
// source the operator never writes (valueFrom) reads as "(from a
// reference)", so it differs from any value the spec gives, and the roll
// replaces it.
func podEnv(pod *corev1.Pod, names []string) map[string]string {
	m := map[string]string{}
	i := containerIndex(pod.Spec.Containers, AgentContainer)
	if i < 0 {
		return m
	}
	for _, e := range pod.Spec.Containers[i].Env {
		if !slices.Contains(names, e.Name) {
			continue
		}
		v := e.Value
		if e.ValueFrom != nil {
			v = "(from a reference)"
		}
		m[e.Name] = v
	}
	return m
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
	// The chart's part (#2803) in words; a digest, never a value.
	s = strings.ReplaceAll(s, "chart=differs", "other chart settings")
	return strings.ReplaceAll(s, "chart=sha256:", "the chart's settings sha256:")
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

// syncCellLimits keeps every server's cell limits, and its edge and fleet
// settings (serverSettingsEnv), the same as the spec's.
// A pod's environment is set when the pod is made and never after (an
// upgrade swaps only its image, swapAgent). So a limit changed on a
// running trial would never reach its server, and a trial made a paid
// cell would keep server 0 enforcing the trial's caps whenever it leads.
// In the same way, a fleet key added for a rotation would never reach a
// running server, and a ticket signed with it would be refused there.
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
	servers := liveServers(nodes)
	// First: status.joinProxy, the link routers' label and the join
	// settings the servers are to run now, which serverSettingsEnv reads
	// (join_proxy_status.go).
	join := r.syncJoinProxy(ctx, c, servers, members, membersRead)
	co := controlOnly(c)
	// The chart's settings that reach running servers (#2803,
	// chart_settings.go): compared on every cell with servers, and always
	// reported. The roll takes them only when the cell asks for it.
	sc := r.readRoleChart(ctx, c, TemplateServer)
	type seen struct {
		node  v1.AerolNode
		pod   *corev1.Pod
		chart []string
	}
	var (
		pods       []seen
		chartDrift []serverDrift
		compared   int
		unknown    string
		missing    string
	)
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
		s := seen{node: n, pod: &pod}
		// A server held for maintenance runs no sandboxd: it is not
		// compared, and its pod is made again when it comes back.
		if pod.Labels[v1.AnnotationMaintenance] != "true" {
			switch d, why := sc.drift(c, &n, &pod, r.TrialsOnly); {
			case why != "":
				if unknown == "" {
					unknown = n.Name + ": " + why
				}
			case len(d.settings) > 0:
				compared++
				s.chart = d.settings
				chartDrift = append(chartDrift, serverDrift{node: n.Name, settings: d.settings, notes: d.notes})
			default:
				compared++
			}
		}
		pods = append(pods, s)
	}
	r.reportServerChart(c, sc, len(servers), compared, chartDrift, unknown)
	if !co && !sc.roll {
		// Only a control-only cell's servers carry cell limits, and this
		// cell only reports the chart's settings: nothing to roll. A cell
		// set back from roll keeps no condition or record of it.
		meta.RemoveStatusCondition(&c.Status.Conditions, CondCellLimitsInSync)
		c.Status.CellLimitsRoll = nil
		return nil
	}
	want := ""
	if co {
		want = joinWant(wantCellLimits(c), accountWant(c, r.TrialsOnly))
	}
	if sc.roll {
		// The chart's part is in the want, and so in the roll's record
		// and CellLimitsInSync, only in roll mode: a cell that reports
		// keeps the want, the record and the condition it had.
		want = joinWant(want, sc.want)
	}
	type drift struct {
		node       v1.AerolNode
		pod        *corev1.Pod
		have, want string
		chart      []string
	}
	var drifted []drift
	for _, s := range pods {
		podWant, have := "", ""
		if co {
			// The spec's part: a control-only cell's alone. On any other
			// cell the template sets the join settings, which the spec
			// part would read as drift from its empty want.
			podWant, have = podWantAndHave(c, &s.node, s.pod)
			aw, ah := accountWantAndHave(c, r.TrialsOnly, s.pod)
			podWant, have = joinWant(podWant, aw), joinWant(have, ah)
		}
		if sc.roll && sc.want != "" {
			chartHave := sc.want
			if len(s.chart) > 0 {
				chartHave = "chart=differs"
			}
			podWant, have = joinWant(podWant, sc.want), joinWant(have, chartHave)
		}
		if have == podWant {
			continue
		}
		if s.pod.DeletionTimestamp != nil {
			// Going already (this roll's end, or any other): the pod made
			// after it gets the spec's limits.
			r.setCondition(c, CondCellLimitsInSync, metav1.ConditionFalse, "Rolling", fmt.Sprintf("waiting for %s's pod to end, so it is made again with %s", s.node.Name, limitsWords(want)))
			return nil
		}
		drifted = append(drifted, drift{node: s.node, pod: s.pod, have: have, want: podWant, chart: s.chart})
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
		if sc.roll && sc.held != "" {
			// What the servers run was compared with a ConfigMap that is
			// not the spec's: not in sync with the spec yet.
			r.setCondition(c, CondCellLimitsInSync, metav1.ConditionFalse, "Waiting", sc.held)
			return nil
		}
		if join.why != "" {
			// Every server runs the join target, which is a step on the
			// way to the spec's: not in sync with the spec yet.
			r.setCondition(c, CondCellLimitsInSync, metav1.ConditionFalse, "Waiting", join.why)
			return nil
		}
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
			msg := fmt.Sprintf("%s's pod was made again and still runs %s, not %s: the operator does not end it again for the same limits. Check what changes its pod (a mutating webhook, the pod template), then change the limits or delete the pod to try again", d.node.Name, limitsWords(d.have), limitsWords(d.want))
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
	case sc.held != "":
		// Every roll, the spec's part too: a server made again now would
		// get the ConfigMap's template, which is not the one the spec
		// names (#2803).
		return waiting(sc.held)
	case join.hold != "":
		return waiting(join.hold)
	case !rolloutRead:
		return waiting("the leader's rollout could not be read")
	case ro != nil && rolloutActive(ro.State):
		return waiting(fmt.Sprintf("rollout %s is %s", ro.ID, ro.State))
	case c.Status.Version != "" && c.Status.Version != c.Spec.Version:
		return waiting(fmt.Sprintf("the cell runs %s and spec.version asks for %s", c.Status.Version, c.Spec.Version))
	case anyMaintenance(nodes):
		return waiting("a server is held for maintenance")
	case join.changed:
		return waiting("the join settings the servers are to run changed in this pass; the restart waits a pass, so a pod made again gets them too")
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
		// A server that does not serve first: its pod cannot start or
		// cannot catch up, so ending it costs no quorum, and a roll that
		// picked a serving one instead would wait for it for ever (the
		// others must all serve). Then a follower; the leader last.
		picked := false
		for _, d := range drifted {
			if d.node.Status.State != v1.StateServing && !byID[d.node.Name].Leader {
				target, picked = d, true
				break
			}
		}
		for _, d := range drifted {
			if picked {
				break
			}
			if !byID[d.node.Name].Leader {
				target, picked = d, true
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
	differ := ""
	var names []string
	if co {
		names = changedSettings(target.pod, c)
		if _, ah := accountWantAndHave(c, r.TrialsOnly, target.pod); ah == accountDefault {
			names = append(names, "the servers' account ("+ServerServiceAccount(c.Name)+")")
		}
	}
	if sc.roll {
		for _, s := range target.chart {
			names = append(names, "the chart's "+s)
		}
	}
	if len(names) > 0 {
		differ = " (settings that differ: " + strings.Join(names, ", ") + ")"
	}
	msg := fmt.Sprintf("restarting %s: it runs %s and the spec asks for %s%s; its pod is made again from its volume", target.node.Name, limitsWords(target.have), limitsWords(target.want), differ)
	if len(servers) == 1 {
		msg += ". It is the cell's only server, so creates get 503 until it is back"
	}
	r.event(c, corev1.EventTypeWarning, "CellLimitsRestart", msg)
	r.setCondition(c, CondCellLimitsInSync, metav1.ConditionFalse, "Rolling", msg)
	return nil
}
