package controller

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// The chart's server settings that must reach running servers (#2803).
//
// The operator reads the chart's pod templates only when it makes a pod,
// and an upgrade swaps only a pod's image (swapAgent). So a chart value
// changed on a running cell, such as the servers' resources or their audit
// target, reached a server only when its pod happened to be made again.
//
// Only the settings on serverChartSettings count, never the whole
// template: the template holds the image, and a hash of it would make
// every server again on every chart bump, against swapAgent's in-place
// design. Each setting is compared between what a pod made now would get
// (Stamp, from the current template and spec) and what the live pod runs,
// on its own fields, normalized. A pod an older operator made carries no
// record and needs none: it is judged by the values it really runs.
//
// The comparison is always reported (ServerPodsCurrent). The servers' one
// roll (syncCellLimits) acts on it only when the cell asks for it
// (spec.chartSettingsRoll.servers: roll). The default only reports: drift
// built up before this release would otherwise start a roll in every cell
// at the operator upgrade.

const (
	// CondServerPodsCurrent says whether every server runs the chart's
	// settings on serverChartSettings.
	CondServerPodsCurrent = "ServerPodsCurrent"
	// ReasonSettingsDrift: some servers run other values.
	ReasonSettingsDrift = "Drift"
	// ReasonTemplatesNotCurrent: the ConfigMap the operator reads is not
	// the one spec.podTemplatesDigest names, and every roll waits.
	ReasonTemplatesNotCurrent = "TemplatesNotCurrent"
	// ReasonTemplatesNotRead: there is no server template to compare with.
	ReasonTemplatesNotRead = "TemplatesNotRead"

	// AnnotationExtraEnvKeys is the chart's list of the worker.extraEnv
	// keys a control role's agent takes (aerolvm.controlPassesExtraEnv).
	// Stamp copies it to the pod, so each pod keeps the list it was made
	// with, and a key taken out of the values is seen too.
	AnnotationExtraEnvKeys = "aerolvm.io/extra-env-keys"
)

// chartSetting is one chart value, or group of values, whose change must
// reach running pods, and the pod fields it shows in.
type chartSetting struct {
	// values names it for the condition and events: the chart's values
	// key, never a value.
	values string
	// env are the agent's env names it sets.
	env []string
	// volumes are the volumes it sets, compared by kind and the object
	// they name.
	volumes []string
	// resources: the agent's resources, only the requests and limits the
	// want names. A limit a LimitRange or a webhook adds is not drift; a
	// limit taken out of the values reaches servers on their next make.
	resources bool
	// containers are more containers whose resources it sets, compared
	// the same way ("edge": edge.resources).
	containers []string
	// structural: a difference changes what the pod is (the edge
	// container there or not), not a value in it. It is reported, and no
	// roll acts on it: such a pod changes on its next make.
	structural bool
	// cidrs: its env are lists of ranges the operator merges live cluster
	// addresses into at make (setEgressRanges). A pod differs only when a
	// range of the template's is in none of the pod's: a range taken out
	// of the values, or an address merged in, is not drift.
	cidrs bool
	// unlessEnv: not compared on a pod that sets this variable (the deny
	// floor file, which carries the template's floor live).
	unlessEnv string
	// account: the pod's service account.
	account bool
	// extraEnv: the keys in AnnotationExtraEnvKeys, the template's and
	// the pod's.
	extraEnv bool
	// specOwnedOnControlOnly: on a control-only cell the AerolCluster spec
	// sets it (serverSettingsEnv), and the roll's spec part compares it.
	specOwnedOnControlOnly bool
}

// serverChartSettings is list S (#2803 design, 2.2 and 12). A setting goes
// on it when someone changes it on a running cell to change behavior, and
// old values left on some servers are wrong, not only untidy. Images,
// constants, scheduling and structural switches never do.
var serverChartSettings = []chartSetting{
	{values: "cluster.servers.resources", resources: true},
	{values: "worker.extraEnv", extraEnv: true},
	{values: "cluster.join", env: []string{envJoinTrustedProxies, envJoinProxyHeader}, specOwnedOnControlOnly: true},
	{values: "identity", env: []string{"SB_IDENTITY_ENABLED", "SB_TOKEN_MAX_TTL", "SB_IDENTITY_FILE"}, volumes: []string{"identity-file"}},
	{values: "cloudIdentity", env: []string{"SB_IDENTITY_ISSUER_URL", "SB_IDENTITY_ISSUER_BUCKET", "SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN"}},
	{values: "audit", env: []string{
		"SB_AUDIT_WITNESS_BACKEND", "SB_AUDIT_WITNESS_S3_BUCKET", "SB_AUDIT_WITNESS_S3_PREFIX", "SB_AUDIT_WITNESS_S3_REGION",
		"SB_AUDIT_WITNESS_S3_ENDPOINT", "SB_AUDIT_WITNESS_S3_PATH_STYLE",
		"SB_AUDIT_EXPORT_BACKEND", "SB_AUDIT_EXPORT_S3_BUCKET", "SB_AUDIT_EXPORT_S3_PREFIX", "SB_AUDIT_EXPORT_S3_REGION",
		"SB_AUDIT_EXPORT_S3_ENDPOINT", "SB_AUDIT_EXPORT_S3_PATH_STYLE", "SB_SECRET_AUDIT_EXPORT_URL", "SB_SECRET_AUDIT_EXPORT_BEARER_TOKEN",
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_CA_BUNDLE", "SB_MOVE_CARRIES_AUDIT_RECORDS",
	}, volumes: []string{"aws-ca"}, account: true},
	{values: "cluster.agentSandboxAPI", env: []string{"SB_AGENT_SANDBOX_API", "SB_AGENT_SANDBOX_API_NAMESPACES"}},
	{values: "worker.defaultRuntime", env: []string{"SB_CONTAINER_RUNTIME"}},
	{values: "edge.exposeTCP", env: []string{"SB_EXPOSE_TCP", "SB_TCP_PUBLIC_URL"}},
}

// missingNotes say plainly what a server runs when its pod has none of the
// variable at all, for the Drift message. A pod made before the chart gave
// servers the variable has none (TestOldServerPodsShowNoDrift).
var missingNotes = map[string]map[string]string{
	TemplateServer:  {"SB_CONTAINER_RUNTIME": runtimeMissing},
	TemplateGateway: {"SB_CONTAINER_RUNTIME": runtimeMissing},
	// The worker, which owns the sandbox, refuses or allows the expose.
	TemplateWorker: {"SB_EXPOSE_TCP": "SB_EXPOSE_TCP missing: TCP exposure is on, whatever edge.exposeTCP says"},
}

const runtimeMissing = "SB_CONTAINER_RUNTIME missing: a create that names no runtime is placed with sandboxd's own default, whatever worker.defaultRuntime says"

// roleChart is one pass's read of the chart's template for one role.
type roleChart struct {
	// role is TemplateServer ("" too) or TemplateGateway.
	role string
	tpl  corev1.PodTemplateSpec
	// ok: tpl was read and parsed. Without it nothing is compared, and
	// nothing reads as drift.
	ok bool
	// why says why not, for the condition.
	why string
	// held is why every roll waits (the ConfigMap is not the spec's
	// digest), or "".
	held string
	// roll: the cell asks for the role's roll (spec.chartSettingsRoll).
	roll bool
	// want is the chart part of the roll's want, cell-wide, set by the
	// first pod compared; "" until then. Only in roll mode: nothing reads
	// it in report mode.
	want string
	// key is the want's HMAC key (settingsWantKey), read in roll mode.
	key []byte
}

// readRoleChart reads the chart's template for role in c, and whether the
// ConfigMap is the one spec.podTemplatesDigest names.
func (r *ClusterReconciler) readRoleChart(ctx context.Context, c *v1.AerolCluster, role string) *roleChart {
	mode := c.Spec.ChartSettingsRoll.Servers
	switch role {
	case TemplateGateway:
		mode = c.Spec.ChartSettingsRoll.Gateways
	case TemplateWorker:
		mode = c.Spec.ChartSettingsRoll.Workers
	}
	sc := &roleChart{role: role, roll: mode == v1.ChartSettingsRoll}
	cm, name, err := r.podTemplates(ctx, c.Namespace)
	switch {
	case err != nil:
		sc.why = fmt.Sprintf("the pod templates %s could not be read: %v", orNone(name), err)
		return sc
	case cm == nil:
		sc.why = "this operator reads no pod templates"
		return sc
	}
	if d := c.Spec.PodTemplatesDigest; d != "" && d != podTemplatesDigest(cm) {
		sc.held = fmt.Sprintf("the pod templates the operator reads (ConfigMap %s) are not the ones spec.podTemplatesDigest names: a helm upgrade still being applied, or the ConfigMap edited by hand. No %s is made again until they match", name, sc.noun(false))
	}
	tpl, err := ParsePodTemplate(cm.Data[sc.template()])
	if err != nil {
		sc.why = fmt.Sprintf("the %s template in %s does not parse: %v", sc.template(), name, err)
		return sc
	}
	if sc.roll {
		if sc.key, err = r.settingsWantKey(ctx, c); err != nil {
			sc.why = fmt.Sprintf("the chart settings' key (Secret %s) could not be read: %v", SettingsKeySecret(c.Name), err)
			return sc
		}
	}
	sc.tpl, sc.ok = tpl, true
	return sc
}

// SettingsKeySecret names the Secret that holds a cell's key for the
// chart settings' want: 32 random bytes the operator makes once
// (ensureMadeKey) and never changes. Every cell mode has one when a role
// rolls: the admin token is not there on a remote cell, and the data
// ring's key is rewrapped.
func SettingsKeySecret(cluster string) string { return cluster + "-settings-key" }

const (
	settingsKeyKey = "key"
	// wantKeyLabel keeps the want's key apart from any other use of the
	// Secret's bytes (HKDF's info).
	wantKeyLabel = "aerolvm chart-settings want v1"
)

// settingsWantKey is the cell's HMAC key for chartWant, derived with HKDF
// from its settings key Secret (made if missing). It is the same after an
// operator restart, as the Secret is. If the Secret is deleted, a new one
// gives every want a new value: that rolls nothing (a pod rolls for its
// own fields, never for the want), but the roll's loop guard and the
// workers' first-retirement time start again once, as for new settings.
func (r *ClusterReconciler) settingsWantKey(ctx context.Context, c *v1.AerolCluster) ([]byte, error) {
	if k, ok := r.wantKeys.Load(c.UID); ok {
		return k.([]byte), nil
	}
	secret, err := r.ensureMadeKey(ctx, c, SettingsKeySecret(c.Name), settingsKeyKey)
	if err != nil {
		return nil, err
	}
	k, err := hkdf.Key(sha256.New, secret, nil, wantKeyLabel, sha256.Size)
	if err != nil {
		return nil, err
	}
	if c.UID != "" {
		r.wantKeys.Store(c.UID, k)
	}
	return k, nil
}

func (sc *roleChart) template() string {
	if sc.role == "" {
		return TemplateServer
	}
	return sc.role
}

// noun is the role's pods' word, one or many.
func (sc *roleChart) noun(many bool) string {
	word := sc.template()
	if many {
		word += "s"
	}
	return word
}

// settings is the role's list.
func (sc *roleChart) settings() []chartSetting {
	switch sc.template() {
	case TemplateGateway:
		return gatewayChartSettings
	case TemplateWorker:
		return workerChartSettings
	}
	return serverChartSettings
}

// podDrift is how one pod differs from the chart, by setting.
type podDrift struct {
	// settings are the listed settings that differ, in list order.
	settings []string
	// notes say plainly what the pod runs without (missingNotes).
	notes []string
	// structural are the settings whose difference is structural: no
	// roll acts on the pod for them.
	structural []string
}

// podTemplatesDigest is the chart's spec.podTemplatesDigest of cm: the
// sha256 of "server:<h>\ngateway:<h>\nworker:<h>\n", each <h> the sha256 of
// that role's string as the ConfigMap stores it (aerolvm.podTemplatesDigest
// in the chart's _helpers.tpl).
func podTemplatesDigest(cm *corev1.ConfigMap) string {
	var b strings.Builder
	for _, role := range []string{TemplateServer, TemplateGateway, TemplateWorker} {
		sum := sha256.Sum256([]byte(cm.Data[role]))
		fmt.Fprintf(&b, "%s:%s\n", role, hex.EncodeToString(sum[:]))
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// drift says, by setting, how node n's pod differs from what a pod made
// now would get, with a plain note for each variable in missingNotes the
// pod has none of. It also sets sc.want, the first time. A zero podDrift
// and "" when they match; why when it cannot tell.
func (sc *roleChart) drift(c *v1.AerolCluster, n *v1.AerolNode, pod *corev1.Pod, shared bool) (podDrift, string) {
	var d podDrift
	if !sc.ok {
		return d, sc.why
	}
	version := newNodeVersion(c)
	if v := n.Annotations[AnnotationAgentVersion]; v != "" {
		version = v
	}
	// The inputs a make would use. None of the listed fields depends on
	// Version, Bootstrap, JoinCA or the claims (TestChartSettingsStampInputs).
	// A joining pod's setup container gets a join URL and CA, which the
	// cluster controller does not hold: placeholders, as only that
	// container reads them, and it is never compared.
	in := StampInput{Cluster: c, Node: n, Namespace: pod.Namespace, Version: version, SharedOperator: shared,
		JoinURL: "https://join.compare.invalid", JoinCA: []byte("compare")}
	if sc.template() == TemplateServer {
		in.PVC, in.LogPVC = PVCName(n.Name), podClaim(pod, RaftLogVolume)
	}
	var made *corev1.Pod
	if sc.template() == TemplateWorker {
		// Stamp changes none of list W's fields on a worker
		// (TestWorkerSettingsStampKeepsTheList), and stamping one per
		// worker would read the cluster's addresses each time: the
		// template's own fields are the want.
		made = &corev1.Pod{Spec: *sc.tpl.Spec.DeepCopy()}
	} else {
		var err error
		if made, err = Stamp(*sc.tpl.DeepCopy(), in); err != nil {
			return d, "a pod made now would not stamp: " + err.Error()
		}
	}
	keys := extraEnvKeys(sc.tpl.Annotations, pod.Annotations)
	wantAll := map[string]string{}
	notes := missingNotes[sc.template()]
	for _, s := range sc.settings() {
		if s.specOwnedOnControlOnly && controlOnly(c) {
			continue
		}
		if s.unlessEnv != "" && agentEnvValue(&pod.Spec, s.unlessEnv) != "" {
			continue
		}
		want, have := settingFields(s, &made.Spec, keys), settingFields(s, &pod.Spec, keys)
		tpl := settingFields(s, &sc.tpl.Spec, keys)
		differs := false
		for _, k := range unionKeys(want, have) {
			if ownedByOperator(k, want, tpl) {
				// Stamp sets it from the spec or the node (setEnv,
				// useServerAccount): not the chart's value to compare.
				continue
			}
			if strings.HasPrefix(k, "res:") && want[k] == "" {
				continue
			}
			if want[k] != "" {
				wantAll[k] = want[k]
			}
			if s.cidrs && strings.HasPrefix(k, "env:") {
				if !cidrsCovered(want[k], have[k]) {
					differs = true
				}
				continue
			}
			if want[k] != have[k] {
				differs = true
				if note, ok := notes[strings.TrimPrefix(k, "env:")]; ok && have[k] == "" {
					d.notes = append(d.notes, note)
				}
			}
		}
		switch {
		case differs && s.structural:
			d.structural = append(d.structural, s.values)
			d.settings = append(d.settings, s.values)
		case differs:
			d.settings = append(d.settings, s.values)
		}
	}
	if sc.want == "" && sc.roll {
		sc.want = chartWant(sc.key, wantAll)
	}
	return d, ""
}

// cidrsCovered reports whether every range in want (a comma list) lies in
// a range of have: the operator merges and aggregates ranges at make, so a
// template's range may sit inside a wider one. A range that does not parse
// must be there as written.
func cidrsCovered(want, have string) bool {
	var haves []netip.Prefix
	for _, s := range strings.Split(have, ",") {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			haves = append(haves, p.Masked())
		}
	}
	for _, s := range strings.Split(want, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			if !slices.Contains(strings.Split(have, ","), s) {
				return false
			}
			continue
		}
		p = p.Masked()
		if !slices.ContainsFunc(haves, func(h netip.Prefix) bool {
			return h.Addr().BitLen() == p.Addr().BitLen() && h.Bits() <= p.Bits() && h.Contains(p.Addr())
		}) {
			return false
		}
	}
	return true
}

// ownedByOperator reports a field Stamp sets over the template's value:
// an env or the account whose stamped value is not the template's.
func ownedByOperator(k string, made, tpl map[string]string) bool {
	return (strings.HasPrefix(k, "env:") || k == "sa") && made[k] != tpl[k]
}

// chartWant is the chart part of the roll's want: an HMAC-SHA256 of the
// compared fields' values with the cell's key, never the values. Keyed:
// the fields hold env values a user sets in the chart, and the want is
// stored where anyone who reads the AerolCluster or the roll's ConfigMaps
// sees it (status.cellLimitsRoll, the gateway and worker roll records);
// an unkeyed digest of a short value could be matched by trying values.
func chartWant(key []byte, m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	mac := hmac.New(sha256.New, key)
	for _, k := range keys {
		fmt.Fprintf(mac, "%s=%d:%s\n", k, len(m[k]), m[k])
	}
	return "chart=hmac:" + hex.EncodeToString(mac.Sum(nil))[:16]
}

// settingFields are setting s's fields in spec, normalized: "env:NAME" →
// the value (a reference as its kind, name and key), "vol:NAME" → its
// source's kind and object, "res:requests.cpu" → the quantity in
// thousandths, "sa" → the account. An empty value is left out: sandboxd
// reads an empty variable as an unset one.
func settingFields(s chartSetting, spec *corev1.PodSpec, extraKeys []string) map[string]string {
	out := map[string]string{}
	agent := containerIndex(spec.Containers, AgentContainer)
	names := s.env
	if s.extraEnv {
		names = extraKeys
	}
	if agent >= 0 && len(names) > 0 {
		for _, e := range spec.Containers[agent].Env {
			if !slices.Contains(names, e.Name) {
				continue
			}
			// The last one wins, as in the kubelet.
			if v := envFieldValue(e); v != "" {
				out["env:"+e.Name] = v
			} else {
				delete(out, "env:"+e.Name)
			}
		}
	}
	for _, v := range spec.Volumes {
		if slices.Contains(s.volumes, v.Name) {
			out["vol:"+v.Name] = volumeSourceOf(v)
		}
	}
	if s.resources && agent >= 0 {
		addResources(out, "res:", spec.Containers[agent].Resources)
	}
	for _, name := range s.containers {
		if i := containerIndex(spec.Containers, name); i >= 0 {
			addResources(out, "res:"+name+":", spec.Containers[i].Resources)
		}
	}
	if s.account {
		// The API server names no account "default".
		out["sa"] = cmpOr(spec.ServiceAccountName, "default")
	}
	return out
}

// addResources puts res's requests and limits in out, in thousandths.
func addResources(out map[string]string, prefix string, res corev1.ResourceRequirements) {
	for name, q := range res.Requests {
		out[prefix+"requests."+string(name)] = strconv.FormatInt(q.MilliValue(), 10)
	}
	for name, q := range res.Limits {
		out[prefix+"limits."+string(name)] = strconv.FormatInt(q.MilliValue(), 10)
	}
}

func envFieldValue(e corev1.EnvVar) string {
	switch f := e.ValueFrom; {
	case f == nil:
		return e.Value
	case f.SecretKeyRef != nil:
		return "secret:" + f.SecretKeyRef.Name + "/" + f.SecretKeyRef.Key
	case f.ConfigMapKeyRef != nil:
		return "configmap:" + f.ConfigMapKeyRef.Name + "/" + f.ConfigMapKeyRef.Key
	case f.FieldRef != nil:
		return "field:" + f.FieldRef.FieldPath
	case f.ResourceFieldRef != nil:
		return "resource:" + f.ResourceFieldRef.ContainerName + "/" + f.ResourceFieldRef.Resource
	}
	return "(from a reference)"
}

func volumeSourceOf(v corev1.Volume) string {
	switch s := v.VolumeSource; {
	case s.ConfigMap != nil:
		return "configMap:" + s.ConfigMap.Name
	case s.Secret != nil:
		return "secret:" + s.Secret.SecretName
	case s.PersistentVolumeClaim != nil:
		return "pvc:" + s.PersistentVolumeClaim.ClaimName
	case s.HostPath != nil:
		return "hostPath:" + s.HostPath.Path
	case s.EmptyDir != nil:
		return "emptyDir"
	case s.Projected != nil:
		return "projected"
	}
	return "other"
}

// extraEnvKeys is the union of the key lists in the annotations given.
func extraEnvKeys(annotations ...map[string]string) []string {
	var out []string
	for _, a := range annotations {
		for _, k := range strings.Split(a[AnnotationExtraEnvKeys], ",") {
			if k = strings.TrimSpace(k); k != "" && !slices.Contains(out, k) {
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}

func unionKeys(a, b map[string]string) []string {
	var out []string
	for k := range a {
		out = append(out, k)
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// podClaim is the claim pod mounts as volume name, or "".
func podClaim(pod *corev1.Pod, name string) string {
	for _, v := range pod.Spec.Volumes {
		if v.Name == name && v.PersistentVolumeClaim != nil {
			return v.PersistentVolumeClaim.ClaimName
		}
	}
	return ""
}

// serverDrift is one server whose pod runs other chart settings.
type serverDrift struct {
	node     string
	settings []string
	notes    []string
}

// reportServerChart sets ServerPodsCurrent from one pass's comparison.
// compared counts the servers compared; unknown is why some could not be.
func (r *ClusterReconciler) reportServerChart(c *v1.AerolCluster, sc *roleChart, servers, compared int, drifted []serverDrift, unknown string) {
	switch {
	case servers == 0:
		meta.RemoveStatusCondition(&c.Status.Conditions, CondServerPodsCurrent)
	case sc.held != "":
		r.setCondition(c, CondServerPodsCurrent, metav1.ConditionFalse, ReasonTemplatesNotCurrent, sc.held)
	case !sc.ok:
		r.setCondition(c, CondServerPodsCurrent, metav1.ConditionUnknown, ReasonTemplatesNotRead, sc.why)
	case len(drifted) > 0:
		var names, settings, notes []string
		for _, d := range drifted {
			names = append(names, d.node)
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
		msg := fmt.Sprintf("%d of %d servers (%s) run other values than the chart's for %s", len(drifted), servers, strings.Join(names, ", "), strings.Join(settings, ", "))
		if len(notes) > 0 {
			msg += " (" + strings.Join(notes, "; ") + ")"
		}
		if sc.roll {
			msg += ". The servers' roll makes them again, one at a time, the leader last: see CellLimitsInSync"
		} else {
			msg += ". The operator only reports it (cluster.chartSettingsRoll.servers: report). Set it to roll, or make each such server's pod again yourself, one at a time, the leader last"
		}
		r.setCondition(c, CondServerPodsCurrent, metav1.ConditionFalse, ReasonSettingsDrift, msg)
	case unknown != "":
		r.setCondition(c, CondServerPodsCurrent, metav1.ConditionUnknown, ReasonTemplatesNotRead, unknown)
	default:
		r.setCondition(c, CondServerPodsCurrent, metav1.ConditionTrue, "Current", fmt.Sprintf("every server runs the chart's values for the settings that reach running servers (%d compared)", compared))
	}
}
