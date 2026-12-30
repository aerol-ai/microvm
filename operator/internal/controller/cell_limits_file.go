package controller

import (
	"context"
	"encoding/json"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/release"
)

// A trial's caps change live (plans/managed-sandbox-plane.md Phase 6 item
// 6; trial PR 6). The operator writes the spec's caps into a ConfigMap,
// <cluster>-cell-limits, key limits.json, which every server mounts and
// reads again when kubelet changes it (SB_CLUSTER_LIMITS_FILE,
// internal/cluster/cell_limits_file.go). So a change of maxSandboxes or
// maxWorkers restarts nothing: the roll (cell_limits.go) leaves the two
// caps out of what it compares for a pod that reads the file. The two
// settings stay in the pod's env as the caps a server starts with, before
// it reads the file, and if the file is ever gone.
//
// The CR is the one writer: no API and nothing in the FSM. Servers may
// disagree for up to kubelet's sync window after a change (a minute or
// two). A server still behind after 10 minutes raises
// AerolVMCellLimitsBehind, which compares aerolvm_operator_cell_limits_generation
// with each server's aerolvm_cluster_cell_limits_generation.
//
// A server learns to read the file in limitsFileSince. An older one keeps
// its caps in env only, and the roll restarts it for a change, as before;
// so does a server rolled back to an older one (serverReadsLimitsFile).
// An upgrade swaps a pod's image and nothing else, so a server upgraded
// into it reads the file only once its pod is made again: at the next
// change of the caps, which then restarts it one last time.
const (
	envClusterLimitsFile = "SB_CLUSTER_LIMITS_FILE"
	// CellLimitsVolume is the file's volume in a server pod.
	CellLimitsVolume = "cell-limits"
	cellLimitsDir    = "/etc/aerolvm/cell-limits"
	// CellLimitsKey is the file's key in the ConfigMap.
	CellLimitsKey = "limits.json"
)

// The most a trial may cap: the bounds sandboxd takes in the limits file.
const (
	maxTrialSandboxes = 1_000_000
	maxTrialWorkers   = 10_000
)

// limitsFileSince is the first release whose sandboxd reads
// SB_CLUSTER_LIMITS_FILE.
var limitsFileSince = release.Version{Major: 0, Minor: 8, Patch: 1}

// CellLimitsConfigMap is the cluster's limits file.
func CellLimitsConfigMap(cluster string) string { return cluster + "-cell-limits" }

// readsLimitsFile reports whether a server of version reads the file. A
// version that does not parse (a development build) does not: its caps
// stay in env, as before.
func readsLimitsFile(version string) bool {
	v, err := release.ParseVersion(version)
	return err == nil && v.Compare(limitsFileSince) >= 0
}

// limitsFile is the file's form; sandboxd needs all three fields.
type limitsFile struct {
	MaxSandboxes int32 `json:"max_sandboxes"`
	MaxWorkers   int32 `json:"max_workers"`
	Generation   int64 `json:"generation"`
}

// limitsFileBody is the file for caps at generation.
func limitsFileBody(f limitsFile) string {
	raw, _ := json.Marshal(f) // three numbers: cannot fail
	return string(raw) + "\n"
}

// parseLimitsFileBody reads a file this operator wrote.
func parseLimitsFileBody(body string) (limitsFile, bool) {
	var f limitsFile
	if err := json.Unmarshal([]byte(body), &f); err != nil {
		return limitsFile{}, false
	}
	return f, true
}

// addCellLimitsFile mounts the limits file in a trial's server and points
// sandboxd at it, for a version that reads it. Optional: a pod made in
// the pass before the ConfigMap is written starts with the env caps, and
// kubelet fills the file in when it is made.
func addCellLimitsFile(spec *corev1.PodSpec, in StampInput) []corev1.EnvVar {
	i := containerIndex(spec.Containers, AgentContainer)
	if i < 0 || trialOf(in.Cluster) == nil || !readsLimitsFile(in.Version) {
		return nil
	}
	spec.Volumes = append(spec.Volumes, corev1.Volume{Name: CellLimitsVolume, VolumeSource: corev1.VolumeSource{
		ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: CellLimitsConfigMap(in.Cluster.Name)},
			Items:                []corev1.KeyToPath{{Key: CellLimitsKey, Path: CellLimitsKey}},
			Optional:             ptr(true),
		},
	}})
	// A directory, never a subPath: kubelet does not change a subPath
	// mount when the ConfigMap changes.
	spec.Containers[i].VolumeMounts = append(spec.Containers[i].VolumeMounts,
		corev1.VolumeMount{Name: CellLimitsVolume, MountPath: cellLimitsDir, ReadOnly: true})
	return []corev1.EnvVar{{Name: envClusterLimitsFile, Value: cellLimitsDir + "/" + CellLimitsKey}}
}

// serverReadsLimitsFile reports whether server n's pod reads the limits
// file: the pod was made to, and the version n runs, and the one it was
// last ordered to run, both read it. A rollback swaps an older image
// under a pod made to read the file (swapAgent), and that sandboxd does
// not read it: the roll restarts it for a change of the caps, as before.
func serverReadsLimitsFile(n *v1.AerolNode, pod *corev1.Pod) bool {
	if podEnv(pod, []string{envClusterLimitsFile})[envClusterLimitsFile] == "" {
		return false
	}
	for _, v := range []string{n.Annotations[AnnotationAgentVersion], n.Status.Version} {
		if v != "" && !readsLimitsFile(v) {
			return false
		}
	}
	return true
}

// syncLimitsFile writes the spec's caps into the cell's limits file. The
// generation is the cell's when the caps last changed: an edit of
// anything else leaves the file as it is, so kubelet has nothing to send.
// A cell that is no longer a trial gets caps of 0 (no cap) in a file it
// has, so a server still mounting it lets go of the trial's caps at once;
// the roll then restarts it for SB_CLUSTER_TRIAL, and its new pod has no
// file. A cell that never had one gets none.
func (r *ClusterReconciler) syncLimitsFile(ctx context.Context, c *v1.AerolCluster) error {
	key := types.NamespacedName{Namespace: c.Namespace, Name: c.Name}
	t := trialOf(c)
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: CellLimitsConfigMap(c.Name), Namespace: c.Namespace}}
	want := limitsFile{}
	if t == nil {
		cellLimitsGeneration.DeleteLabelValues(key.Namespace, key.Name)
		switch err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: cm.Name}, cm); {
		case apierrors.IsNotFound(err):
			return nil
		case err != nil:
			return err
		}
	} else {
		want.MaxSandboxes, want.MaxWorkers = t.MaxSandboxes, t.MaxWorkers
	}
	var written limitsFile
	err := r.apply(ctx, c, cm, func() {
		cm.Labels = clusterLabels(c)
		// Kept only as this operator writes it: a file edited by hand,
		// even to the same caps, may be one sandboxd refuses (a field
		// left out), and the server would keep older caps.
		body := cm.Data[CellLimitsKey]
		have, ok := parseLimitsFileBody(body)
		if ok && body == limitsFileBody(have) && have.MaxSandboxes == want.MaxSandboxes && have.MaxWorkers == want.MaxWorkers {
			written = have
			return
		}
		want.Generation = c.Generation
		written = want
		cm.Data = map[string]string{CellLimitsKey: limitsFileBody(want)}
	})
	if err != nil {
		if t != nil {
			// The generation the file should hold, not the one it held:
			// servers stay behind it, and AerolVMCellLimitsBehind fires
			// while the write keeps failing (#2696 review, P2-1). A pass
			// that read nothing (the read failed) wants the cell's own.
			gen := written.Generation
			if gen == 0 {
				gen = c.Generation
			}
			cellLimitsGeneration.WithLabelValues(key.Namespace, key.Name).Set(float64(gen))
		}
		return err
	}
	if t != nil {
		cellLimitsGeneration.WithLabelValues(key.Namespace, key.Name).Set(float64(written.Generation))
	}
	return nil
}

// limitsFileNotWritten says on a trial that its limits file could not be
// written: CellLimitsInSync False, reason FileNotWritten, though every
// server's pod matches (a server that reads the file is in sync only
// with the file). A condition already False (a roll under way, Stuck,
// Waiting) stays as the roll set it: it says not in sync too, and the
// gauge raises the alert either way. The Warning event goes once, when
// the reason starts. since is when it started, if the pass began with
// it: the condition keeps that time while the write keeps failing,
// though syncCellLimits set it True in between (review r2, P3-1).
//
// A paid cell has no such condition: the roll restarts its servers for
// the trial switch, and a paid server's pod does not mount the file. The
// ConfigMap stays, at 0/0 (no cap), until the cell is deleted (its
// owner).
func (r *ClusterReconciler) limitsFileNotWritten(c *v1.AerolCluster, err error, since *metav1.Time) {
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondCellLimitsInSync); cond != nil && cond.Status == metav1.ConditionFalse && cond.Reason != ReasonFileNotWritten {
		return
	}
	name := CellLimitsConfigMap(c.Name)
	why := "Check the operator's rights on ConfigMaps in this namespace, a quota, or an admission webhook"
	if apierrors.IsAlreadyExists(err) {
		// The operator reads ConfigMaps through a cache that holds only
		// those with its labels: one of the name without them reads as
		// not there, and the create finds it.
		why = fmt.Sprintf("A ConfigMap %s is there without the cell's labels, so the operator does not see it: delete it, and the operator writes it again", name)
	}
	msg := fmt.Sprintf("the operator cannot write ConfigMap %s, the servers' cell limits file: %v. The servers keep the caps they have. %s", name, err, why)
	if since == nil {
		r.event(c, corev1.EventTypeWarning, "CellLimitsFileNotWritten", msg)
	}
	r.setCondition(c, CondCellLimitsInSync, metav1.ConditionFalse, ReasonFileNotWritten, msg)
	if since != nil {
		meta.FindStatusCondition(c.Status.Conditions, CondCellLimitsInSync).LastTransitionTime = *since
	}
}

// ReasonFileNotWritten: the cell's limits file could not be written.
const ReasonFileNotWritten = "FileNotWritten"
