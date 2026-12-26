package controller

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// envSharedRing is the server setting the lab annotation turns on
// (addOrchestrator).
const envSharedRing = "SB_CLUSTER_INSECURE_SHARED_RING"

// ringRunbook is where an operator reads what to do about a shared-ring
// refusal.
const ringRunbook = `setup/runbooks/kubernetes.md, "The lab switch for one shared key ring"`

// ringFromPods fills an empty shared-ring record (#2256) from the ring the
// cell's server pods were made with. It runs only on a control-only cell
// that has started and has no record: a cell that started under an
// operator from before the record (#2247). Before it, a change of the
// annotation reached only the server pods made after it, so on such a
// cell the annotation can differ from the ring the servers hold, and a
// record taken from the annotation would name the wrong ring. The pods
// say which ring the servers hold.
//
// Every server pod that exists counts: a pod that is ending, a pod of a
// Dead or Suspect node, and an evicted pod were made with a ring too, and
// what they sealed may still be read. A node with no pod, in the cache
// and past it, is skipped. When
// every pod holds the same ring, that is the record, and a Warning names
// it when the annotation differs (syncSharedRing then refuses the
// annotation with SharedRingChanged, as for any change on a started
// cell). When none exists, nothing is recorded here and syncSharedRing
// takes the annotation, as before.
//
// When the pods hold different rings, or one pod's ring cannot be read,
// no ring is right to record: it returns the SharedRingMixed refusal and
// records nothing, and the caller skips syncSharedRing, which would
// otherwise record the annotation. A pod that cannot be read for an API
// error stops the pass with that error and records nothing: a pass that
// recorded from the pods it could read might name the wrong ring.
//
// It runs before refuseLabRingInEnterprise, which reads the record: run
// after it, an enterprise cell whose servers hold the shared ring with no
// annotation would pass that check once, be refused as SharedRingChanged,
// and then flip to Unsupported on the next pass.
func (r *ClusterReconciler) ringFromPods(ctx context.Context, c *v1.AerolCluster, nodes []v1.AerolNode) (string, error) {
	held := map[bool][]string{}
	var unread []string
	for _, n := range nodes {
		if n.Spec.Role != v1.RoleServer {
			continue
		}
		var pod corev1.Pod
		key := types.NamespacedName{Namespace: c.Namespace, Name: n.Name}
		err := r.Get(ctx, key, &pod)
		if apierrors.IsNotFound(err) {
			// The cache can lag the API server: a pod the node controller
			// made a moment ago, from the annotation as it was, may not be
			// in it yet. Skipped, the record would come from the other
			// pods, or from the annotation as it is now, and could name a
			// ring that pod does not hold, with nothing to refuse. So a
			// missing pod is read again past the cache. Only this path
			// pays for the read: a started cell with no record, and a
			// server node the cache shows with no pod.
			err = r.apiReader().Get(ctx, key, &pod)
		}
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		on, why := podRing(&pod)
		if why != "" {
			unread = append(unread, fmt.Sprintf("%s's ring cannot be read (%s)", n.Name, why))
			continue
		}
		held[on] = append(held[on], n.Name)
	}
	for _, names := range held {
		slices.Sort(names)
	}
	if len(unread) == 0 && len(held) < 2 {
		for on, names := range held {
			c.Status.InsecureSharedRing = &on
			if on != insecureSharedRing(c) {
				r.event(c, corev1.EventTypeWarning, "SharedRingFromPods", fmt.Sprintf(
					"status.insecureSharedRing recorded as %t, read from the running server pods: %s %s. The annotation %s says %t. Nothing was restarted. See %s",
					on, strings.Join(names, ", "), heldRing(on), AnnotationInsecureSharedRing, insecureSharedRing(c), ringRunbook))
			}
		}
		return "", nil
	}
	var parts []string
	for _, on := range []bool{true, false} {
		if names := held[on]; len(names) > 0 {
			parts = append(parts, strings.Join(names, ", ")+" "+heldRing(on))
		}
	}
	slices.Sort(unread)
	parts = append(parts, unread...)
	return fmt.Sprintf("this cell's server pods do not all hold the same key ring, so the operator cannot tell which one the cell runs with (status.insecureSharedRing): %s. No ring is recorded and nothing was restarted. A new AerolCluster is the safe fix; see %s",
		strings.Join(parts, "; "), ringRunbook), nil
}

// heldRing says which ring servers hold.
func heldRing(shared bool) string {
	if shared {
		return "hold one shared key ring (" + envSharedRing + "=true)"
	}
	return "hold the control ring alone"
}

// podRing is whether a server pod was made with one shared key ring, read
// from its agent container as sandboxd reads it (envBoolStrict in
// internal/config): trimmed, empty or absent is false, anything else is
// strconv.ParseBool's. A repeated name: the last one wins, as Kubernetes
// resolves it. why says when the value cannot be read: no agent
// container, a value from a reference (valueFrom), or one that is not a
// bool. A value only from envFrom is not read: the operator never sets
// this setting that way.
func podRing(pod *corev1.Pod) (shared bool, why string) {
	i := containerIndex(pod.Spec.Containers, AgentContainer)
	if i < 0 {
		return false, "no " + AgentContainer + " container"
	}
	var last *corev1.EnvVar
	for j := range pod.Spec.Containers[i].Env {
		if e := &pod.Spec.Containers[i].Env[j]; e.Name == envSharedRing {
			last = e
		}
	}
	switch {
	case last == nil:
		return false, ""
	case last.ValueFrom != nil:
		return false, envSharedRing + " is set from a reference (valueFrom)"
	}
	raw := strings.TrimSpace(last.Value)
	if raw == "" {
		return false, ""
	}
	on, err := strconv.ParseBool(raw)
	if err != nil {
		if r := []rune(raw); len(r) > 20 {
			raw = string(r[:20]) + "…"
		}
		return false, fmt.Sprintf("%s is %q, not true or false", envSharedRing, raw)
	}
	return on, ""
}
