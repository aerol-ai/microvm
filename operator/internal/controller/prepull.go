package controller

import (
	"context"
	"fmt"
	"hash/fnv"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// The pre-pull (M4 PR 12). An in-place swap restarts the agent, and the
// kubelet pulls the new image only once it has stopped the old container:
// the agent is down for the whole pull. A pod-mode worker renews its
// sandbox pods' leases (15 s by default) and a fenced sandbox ends when
// its lease runs out, so a slow pull ended them all; on every worker, one
// after the other, if the registry was slow for the whole rollout. Every
// other role is down for the pull too. So before the swap the operator
// runs a small pod on the node's machine with the new images, and swaps
// only once the kubelet has them: the agent is then down for its restart
// alone. The fence itself is unchanged.

// LabelPrePull marks a pre-pull pod. Its value is the AerolNode it pulls
// for, as LabelNode's is, so the pod watch wakes that node when it ends.
const LabelPrePull = "aerolvm.io/pre-pull"

// prePullPoll is how often a node waiting on its pull is looked at again,
// besides the wake-up the pull pod's own status changes give.
const prePullPoll = 5 * time.Second

// prePullResources is a pull pod's size: it runs a version command and
// ends.
var prePullResources = corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("10m"), corev1.ResourceMemory: resource.MustParse("32Mi")}

// pullTarget is one image the swap runs, with a command that only prints
// its version: the container must start for the kubelet to pull, and must
// end at once.
type pullTarget struct {
	name, image string
	command     []string
}

// prePullTargets is what swapAgent would change on pod: the agent's image
// (the egress gateway runs the same one) and the edge's. Images the pod
// already runs are left out.
func prePullTargets(c *v1.AerolCluster, pod *corev1.Pod, version string) []pullTarget {
	want := ReleaseImage(c.Spec.Images.Registry, "aerolvm", version)
	i := containerIndex(pod.Spec.Containers, AgentContainer)
	if i < 0 || pod.Spec.Containers[i].Image == want {
		return nil
	}
	out := []pullTarget{{name: "aerolvm", image: want, command: []string{"/usr/local/bin/sandboxd", "--version"}}}
	if j := containerIndex(pod.Spec.Containers, "edge"); j >= 0 {
		if edge := ReleaseImage(c.Spec.Images.Registry, "aerolvm-edge", version); pod.Spec.Containers[j].Image != edge {
			out = append(out, pullTarget{name: "edge", image: edge, command: []string{"/usr/bin/caddy", "version"}})
		}
	}
	return out
}

// prePullName is the pull pod's name for these images on this node: a new
// version is a new pod, never an old one's result.
func prePullName(node string, targets []pullTarget) string {
	h := fnv.New32a()
	for _, t := range targets {
		_, _ = h.Write([]byte(t.image + "\n"))
	}
	return fmt.Sprintf("%s-pull-%08x", node, h.Sum32())
}

// prePull reports whether pod's machine holds the images a swap to version
// runs. Not yet: it makes the pull pod, or waits on it. Yes: there is
// nothing to pull, the pod is on no machine yet (it pulls its images when
// it starts), or the pull pod pulled them and is removed.
func (r *NodeReconciler) prePull(ctx context.Context, c *v1.AerolCluster, n *v1.AerolNode, pod *corev1.Pod, version string) (bool, error) {
	targets := prePullTargets(c, pod, version)
	if len(targets) == 0 || pod.Spec.NodeName == "" {
		return true, nil
	}
	name := prePullName(n.Name, targets)
	var pull corev1.Pod
	err := r.Get(ctx, types.NamespacedName{Namespace: pod.Namespace, Name: name}, &pull)
	switch {
	case apierrors.IsNotFound(err):
		if err := r.sweepPrePulls(ctx, pod.Namespace, n.Name, name); err != nil {
			return false, err
		}
		p := prePullPod(pod, n.Name, name, targets)
		if err := r.Create(ctx, p); err != nil && !apierrors.IsAlreadyExists(err) {
			return false, err
		}
		if r.Recorder != nil {
			r.Recorder.Event(n, corev1.EventTypeNormal, "PrePull", fmt.Sprintf("pulling %s on %s before the agent restarts", imagesOf(targets), pod.Spec.NodeName))
		}
		return false, nil
	case err != nil:
		return false, err
	}
	if pull.DeletionTimestamp != nil {
		return false, nil
	}
	pulled, why := pullDone(&pull, len(targets))
	switch {
	case pulled:
		if err := client.IgnoreNotFound(r.Delete(ctx, &pull)); err != nil {
			return false, err
		}
		return true, nil
	case pull.Status.Phase == corev1.PodFailed:
		// Ended without the images (its deadline, or the kubelet refused
		// it): a new pod tries again.
		if r.Recorder != nil {
			r.Recorder.Event(n, corev1.EventTypeWarning, "PrePullFailing", fmt.Sprintf("the pull of %s on %s ended without it (%s); trying again", imagesOf(targets), pod.Spec.NodeName, pull.Status.Reason))
		}
		return false, client.IgnoreNotFound(r.Delete(ctx, &pull))
	case why != "":
		// Visible where kubectl describe shows it; the swap waits, and the
		// agent keeps running the old version meanwhile.
		if r.Recorder != nil {
			r.Recorder.Event(n, corev1.EventTypeWarning, "PrePullFailing", fmt.Sprintf("%s on %s: %s; the agent keeps running until it is pulled", imagesOf(targets), pod.Spec.NodeName, why))
		}
		log.FromContext(ctx).Info("pre-pull waiting", "node", n.Name, "pod", name, "why", why)
	}
	return false, nil
}

// pullDone reports a pull pod whose every container got its image: it ran
// or ended (the image is on the machine either way). why is a pull the
// kubelet is failing at, for the event.
func pullDone(p *corev1.Pod, want int) (bool, string) {
	if len(p.Status.ContainerStatuses) < want {
		return false, ""
	}
	var why []string
	for _, cs := range p.Status.ContainerStatuses {
		switch {
		case cs.State.Running != nil, cs.State.Terminated != nil:
		case cs.State.Waiting != nil && isPullFailure(cs.State.Waiting.Reason):
			why = append(why, strings.TrimSpace(cs.Name+": "+cs.State.Waiting.Reason+" "+cs.State.Waiting.Message))
		default:
			return false, ""
		}
	}
	if len(why) > 0 {
		return false, strings.Join(why, "; ")
	}
	return true, ""
}

func isPullFailure(reason string) bool {
	switch reason {
	case "ErrImagePull", "ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull", "RegistryUnavailable":
		return true
	}
	return false
}

func imagesOf(ts []pullTarget) string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.image
	}
	return strings.Join(out, ", ")
}

// prePullPod runs the images on the node pod's machine and nothing else:
// no service account token, no host anything, as Pod Security restricted
// asks (a pod-mode worker namespace enforces it). It tolerates what the
// node pod tolerates and pulls with its pull secrets and pull policy.
func prePullPod(owner *corev1.Pod, node, name string, targets []pullTarget) *corev1.Pod {
	policy := corev1.PullIfNotPresent
	if i := containerIndex(owner.Spec.Containers, AgentContainer); i >= 0 && owner.Spec.Containers[i].ImagePullPolicy != "" {
		policy = owner.Spec.Containers[i].ImagePullPolicy
	}
	containers := make([]corev1.Container, len(targets))
	for i, t := range targets {
		containers[i] = corev1.Container{
			Name: t.name, Image: t.image, Command: t.command, ImagePullPolicy: policy,
			Resources: corev1.ResourceRequirements{Requests: prePullResources, Limits: prePullResources},
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: ptr(false),
				ReadOnlyRootFilesystem:   ptr(true),
				Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			},
		}
	}
	sort.SliceStable(containers, func(i, j int) bool { return containers[i].Name < containers[j].Name })
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: owner.Namespace,
			Labels: map[string]string{LabelNode: node, LabelPrePull: node, LabelManagedBy: "aerolvm-operator"},
		},
		Spec: corev1.PodSpec{
			NodeName:                     owner.Spec.NodeName,
			RestartPolicy:                corev1.RestartPolicyNever,
			AutomountServiceAccountToken: ptr(false),
			EnableServiceLinks:           ptr(false),
			ImagePullSecrets:             owner.Spec.ImagePullSecrets,
			Tolerations:                  owner.Spec.Tolerations,
			// A pull stuck past this ends the pod; the next pass makes a
			// new one.
			ActiveDeadlineSeconds:         ptr(int64(600)),
			TerminationGracePeriodSeconds: ptr(int64(0)),
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot:   ptr(true),
				RunAsUser:      ptr(int64(65532)),
				RunAsGroup:     ptr(int64(65532)),
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			Containers: containers,
		},
	}
}

// sweepPrePulls removes this node's pull pods but keep: an earlier
// version's, left by a rollout that moved on, or a node that went away.
// Read from the cache.
func (r *NodeReconciler) sweepPrePulls(ctx context.Context, ns, node, keep string) error {
	var pods corev1.PodList
	if err := r.List(ctx, &pods, client.InNamespace(ns), client.MatchingLabels{LabelPrePull: node}); err != nil {
		return err
	}
	for i := range pods.Items {
		p := &pods.Items[i]
		if p.Name == keep || p.Labels[LabelManagedBy] != "aerolvm-operator" {
			continue
		}
		if err := client.IgnoreNotFound(r.Delete(ctx, p)); err != nil {
			return err
		}
	}
	return nil
}
