package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// Role pins (plans/managed-sandbox-plane.md Phase 4h): in external-CA mode
// the customer's root signs one CA for the orchestrator (Aerol's) and one
// for the gateways and workers (the customer's). The pins say which may
// sign which role, and sandboxd checks them on every cluster connection
// (internal/cluster/ca_pins.go).
//
//	spec.security.externalCA.rolePins ─► ConfigMap <cell>-ca-pins
//	  (pins.json, in the cell's namespace and the worker namespace)
//	  ─► every node pod, a directory mount ─► SB_CLUSTER_CA_PINS_FILE
//	a change to the lists ─► the kubelet swaps the file ─► sandboxd
//	  reloads it within seconds and closes what it now refuses
//
// A remote cell needs pins, or the lab annotation: on a remote cell the
// orchestrator's CA is Aerol's, and without pins it could sign a worker of
// its own, which the cell's gateways would then send work to.

const (
	// AnnotationInsecureNoRolePins lets a remote cell run with no role
	// pins: a lab only.
	AnnotationInsecureNoRolePins = "aerolvm.io/insecure-no-role-pins"
	// envInsecureNoRolePins is the lab switch sandboxd reads on a remote
	// gateway or worker: with it, the node starts with no role pins.
	envInsecureNoRolePins = "SB_CLUSTER_INSECURE_NO_ROLE_PINS"
	// CAPinsVolume holds the pins file in every node pod.
	CAPinsVolume = "ca-pins"
	// CAPinsKey is the ConfigMap key and the file's name.
	CAPinsKey = "pins.json"
	// caPinsDir is where it is mounted. A whole-directory mount, never
	// subPath: the kubelet swaps a ConfigMap's files in place only in a
	// directory mount, and sandboxd re-reads the file.
	caPinsDir = "/etc/aerolvm/ca-pins"
)

// CAPinsConfigMap holds a cell's pins file.
func CAPinsConfigMap(cluster string) string { return cluster + "-ca-pins" }

var pinPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// rolePins is the cell's role pins: the spec's, and on a remote cell that
// traded an enrollment token, the sub-CA the operator had signed added to
// orchestrator (enroll.go). The spec is never changed.
func rolePins(c *v1.AerolCluster) *v1.RolePinsSpec {
	ca := c.Spec.Security.ExternalCA
	if ca == nil || ca.RolePins == nil {
		return nil
	}
	if pin := enrolledPin(c); pin != "" && !slices.Contains(ca.RolePins.Orchestrator, pin) {
		p := *ca.RolePins
		p.Orchestrator = append(slices.Clone(p.Orchestrator), pin)
		return &p
	}
	return ca.RolePins
}

// insecureNoRolePins: a lab remote cell, which runs with no role pins.
func insecureNoRolePins(c *v1.AerolCluster) bool {
	return c.Annotations[AnnotationInsecureNoRolePins] == "true"
}

// checkRolePins mirrors sandboxd's check of the file
// (internal/config/ca_pins.go), so a cell the nodes would refuse at start
// is refused before any pod. The CRD checks the form too; this also holds
// for a CRD older than the operator.
//
// awaitsEnrollment lets orchestrator be empty: a cell that trades an
// enrollment token pins the sub-CA it has signed, which it has only once
// the trade gets that far.
func checkRolePins(p *v1.RolePinsSpec, awaitsEnrollment bool) string {
	if p == nil {
		return ""
	}
	seen := map[string]string{}
	for _, l := range []struct {
		name string
		pins []string
	}{{"orchestrator", p.Orchestrator}, {"dataPlane", p.DataPlane}} {
		if len(l.pins) == 0 && !(awaitsEnrollment && l.name == "orchestrator") {
			return "security.externalCA.rolePins." + l.name + " is empty: list at least one CA"
		}
		for _, pin := range l.pins {
			if !pinPattern.MatchString(pin) {
				return fmt.Sprintf("security.externalCA.rolePins.%s: %q is not sha256: and 64 lower-case hex digits", l.name, pin)
			}
			switch seen[pin] {
			case "":
				seen[pin] = l.name
			case l.name:
				return fmt.Sprintf("security.externalCA.rolePins.%s lists %s twice", l.name, pin)
			default:
				return fmt.Sprintf("security.externalCA.rolePins: %s is in both orchestrator and dataPlane: a CA signs one side only", pin)
			}
		}
	}
	return ""
}

// checkRemotePins: a remote cell runs with external CA and role pins, or
// with the lab annotation.
func checkRemotePins(c *v1.AerolCluster) string {
	pinned := rolePins(c) != nil
	switch {
	case pinned && insecureNoRolePins(c):
		return "security.externalCA.rolePins and the annotation " + AnnotationInsecureNoRolePins + " are both set: use one"
	case !pinned && !insecureNoRolePins(c):
		return "orchestrator.remote needs security.externalCA with rolePins: the orchestrator's CA is not yours, and without pins it could sign a gateway or worker your nodes would trust; for a lab on one machine set the annotation " + AnnotationInsecureNoRolePins + `: "true"`
	}
	return ""
}

// caPinsFile is the pins file, as sandboxd reads it
// (config.ParseCAPinsFile).
func caPinsFile(p *v1.RolePinsSpec) (string, error) {
	raw, err := json.MarshalIndent(struct {
		Orchestrator []string `json:"orchestrator"`
		DataPlane    []string `json:"data_plane"`
	}{p.Orchestrator, p.DataPlane}, "", "  ")
	if err != nil {
		return "", err
	}
	return string(raw) + "\n", nil
}

// syncCAPins writes the pins file where node pods mount it: the cell's
// namespace (owned by the cell) and the worker namespace (a copy, since a
// ConfigMap volume is namespaced and an owner reference does not cross
// namespaces). Rewritten on every pass, so a change to the lists reaches
// the running nodes. With no pins it changes nothing: a ConfigMap left
// from earlier pins stays, and the pods that mount it keep those pins
// until they are replaced.
func (r *ClusterReconciler) syncCAPins(ctx context.Context, c *v1.AerolCluster) error {
	p := rolePins(c)
	if p == nil || len(p.Orchestrator) == 0 {
		// No pins, or an enrollment that has not signed the sub-CA yet:
		// sandboxd refuses an empty list, and no node runs before it.
		return nil
	}
	body, err := caPinsFile(p)
	if err != nil {
		return err
	}
	data := map[string]string{CAPinsKey: body}
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: CAPinsConfigMap(c.Name), Namespace: c.Namespace}}
	if err := r.apply(ctx, c, cm, func() {
		cm.Labels = clusterLabels(c)
		cm.Data = data
	}); err != nil {
		return err
	}
	if r.WorkerNamespace == "" || r.WorkerNamespace == c.Namespace {
		return nil
	}
	dst := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: CAPinsConfigMap(c.Name), Namespace: r.WorkerNamespace}}
	_, err = controllerutil.CreateOrUpdate(ctx, r.Client, dst, func() error {
		dst.Labels = clusterLabels(c)
		if dst.Annotations == nil {
			dst.Annotations = map[string]string{}
		}
		dst.Annotations[AnnotationCopiedFrom] = c.Namespace + "/" + c.Name
		dst.Data = data
		return nil
	})
	return err
}

// addCAPins gives the agent the pins file. Not optional: sandboxd refuses
// to start with SB_CLUSTER_CA_PINS_FILE set and no file, so the pod waits
// for the ConfigMap (syncCAPins makes it before any node). A maintenance
// pod runs no sandboxd and must start without it.
func addCAPins(spec *corev1.PodSpec, c *v1.AerolCluster, optional bool) {
	if rolePins(c) == nil {
		return
	}
	spec.Volumes = append(spec.Volumes, corev1.Volume{Name: CAPinsVolume, VolumeSource: corev1.VolumeSource{
		ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: CAPinsConfigMap(c.Name)},
			Items:                []corev1.KeyToPath{{Key: CAPinsKey, Path: CAPinsKey}},
			Optional:             ptr(optional),
		},
	}})
	i := containerIndex(spec.Containers, AgentContainer)
	spec.Containers[i].VolumeMounts = append(spec.Containers[i].VolumeMounts,
		corev1.VolumeMount{Name: CAPinsVolume, MountPath: caPinsDir, ReadOnly: true})
	setEnv(spec, AgentContainer, []corev1.EnvVar{{Name: "SB_CLUSTER_CA_PINS_FILE", Value: caPinsDir + "/" + CAPinsKey}})
}
