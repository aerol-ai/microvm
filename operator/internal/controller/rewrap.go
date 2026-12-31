package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	"github.com/aerol-ai/microvm/pkg/ringwire"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// A remote cell's data ring rewrap (Phase 4a.1; review P2-2).
//
// The gateways and workers start from the operator's copy of the ring and
// never rewrap it themselves: a rewrap made in one pod would last only
// until that pod is made again, and nodes would hold different files.
// Raising dataRing.rewrapGeneration rewraps it once, for all of them:
//
//	rewrapGeneration ─▶ Job (worker service account, no Kubernetes API
//	  rights, the node Secret read-only) ─▶ termination message: the new
//	  file, ciphertext only ─▶ operator: same ring? ─▶ status (Writing) ─▶
//	  wrappedKeySecret over the resourceVersion the Job started from, the
//	  old file kept as wrapped.prev ─▶ status (Succeeded) ─▶ node Secrets
//	  ─▶ each node's watch takes it (no restart) ─▶ GET /health ─▶
//	  podsUpdated of podsTotal
//
// Only the operator writes Secrets. The Job may only hand back a file, and
// the operator takes it only when it is the cell's own ring, with the same
// keys, in the same states: a worker identity cannot use the Job to put
// another ring in front of the nodes.

const (
	// WrappedDataRingPrevKey keeps the file before the last rewrap, in
	// wrappedKeySecret and the node Secrets: a node that cannot open the
	// new one yet starts from it, while it holds the same keys (a rotation
	// step since then makes it an older state, and it is dropped).
	WrappedDataRingPrevKey = "wrapped.prev"
	// LiveRingVolume is sandboxd's own, live view of the ring's two files
	// (addDataRing), and liveRingDir where it is mounted.
	LiveRingVolume = "data-ring-live"
	liveRingDir    = "/etc/aerolvm/data-ring-live"
	// LabelRewrapJob marks a rewrap Job's pod with the Job's name.
	LabelRewrapJob = "aerolvm.io/data-ring-rewrap"
	// componentRewrap is a rewrap Job's LabelComponent: not a node's.
	componentRewrap = "data-ring-rewrap"
	rewrapContainer = "rewrap"
	terminationLog  = "/dev/termination-log"
	// rewrapUser is the Job's user and group: distroless's nonroot, as
	// the pre-pull pods use.
	rewrapUser = 65532
	// The rewrap's phases (status.dataRing.rewrap.phase).
	rewrapRunning   = "Running"
	rewrapWriting   = "Writing"
	rewrapSucceeded = "Succeeded"
	rewrapFailed    = "Failed"
	// rewrapDeadline bounds the Job: one key-store call per ring key.
	rewrapDeadline = 300
	// rewrapJobTTL lets Kubernetes remove a Job the operator never got
	// back to; the operator removes it itself once it has read it.
	rewrapJobTTL = 3600
	// rewrapMessageCap keeps a failed Job's log tail short in status.
	rewrapMessageCap = 1024
	// probeConcurrency and probeTimeout bound counting the nodes on a new
	// wrapping: a few GET /health at a time, each short.
	probeConcurrency = 16
	probeTimeout     = 3 * time.Second
)

// countDeadline bounds one count, so a cell of thousands of pods that do
// not answer holds the reconcile 20 s, not pods/16 × 3 s. A pod not reached
// in time counts as not on the new file: the count can only be low, and the
// next pass counts again. A var for the tests.
var countDeadline = 20 * time.Second

// RewrapJobName is the rewrap Job for rewrapGeneration gen.
func RewrapJobName(cluster string, gen int64) string {
	return fmt.Sprintf("%s-data-ring-rewrap-%d", cluster, gen)
}

// rewrapWrote: the rewrap in status is writing a file wrapped under wk. A
// pass that stopped between the write and the status update then still
// takes the file as the rewrap's own (decideRing).
func rewrapWrote(rec *v1.DataRingStatus, wk string) bool {
	rw := rec.Rewrap
	return rw != nil && rw.Phase == rewrapWriting && rw.WrappingKey == wk
}

// errSourceMoved: wrappedKeySecret is not the version the Job read.
var errSourceMoved = errors.New("wrappedKeySecret changed while the rewrap ran")

// syncRewrap moves the cell's rewrap one step: finish the one running,
// else start the one rewrapGeneration asks for, else count the nodes on
// the last one's file. src is the ring syncDataRing just gave the nodes.
// Only API errors come back; a rewrap that fails says why in status.
func (r *ClusterReconciler) syncRewrap(ctx context.Context, c *v1.AerolCluster, src dataRingSource) error {
	d := remoteOrchestrator(c).DataRing
	rec := c.Status.DataRing
	if d == nil || rec == nil || rec.Kind != ringWrapped {
		return nil
	}
	rw := rec.Rewrap
	switch {
	case rw != nil && (rw.Phase == rewrapRunning || rw.Phase == rewrapWriting):
		return r.finishRewrap(ctx, c, d, src, *rw)
	case d.RewrapGeneration > 0 && (rw == nil || d.RewrapGeneration > rw.Generation):
		return r.startRewrap(ctx, c, d, src)
	case rw != nil && rw.Phase == rewrapSucceeded && (rw.PodsTotal == 0 || rw.PodsUpdated < rw.PodsTotal):
		return r.countRewrapped(ctx, c, *rw)
	}
	return nil
}

// startRewrap makes the Job, then records it: a Job made by a pass that
// stopped before the record is found again by its name, which carries the
// generation.
func (r *ClusterReconciler) startRewrap(ctx context.Context, c *v1.AerolCluster, d *v1.DataRingSpec, src dataRingSource) error {
	gen := d.RewrapGeneration
	rw := v1.DataRingRewrapStatus{Generation: gen, Phase: rewrapRunning, Job: RewrapJobName(c.Name, gen), SourceResourceVersion: src.resourceVersion}
	job, why, err := r.rewrapJob(ctx, c, d, gen)
	if err != nil {
		return err
	}
	if why != "" {
		rw.Job = ""
		return r.failRewrap(ctx, c, rw, why, nil)
	}
	err = r.Create(ctx, job)
	if apierrors.IsAlreadyExists(err) {
		var have batchv1.Job
		if err := r.Get(ctx, client.ObjectKeyFromObject(job), &have); err != nil {
			return err
		}
		if !ownedCopy(&have, c, c.Namespace+"/"+c.Name) {
			rw.Job = ""
			return r.failRewrap(ctx, c, rw, fmt.Sprintf("a Job %s/%s is there and is not this cell's: the operator does not use it; move it out of the way and raise rewrapGeneration again", job.Namespace, job.Name), nil)
		}
	} else if err != nil {
		return err
	}
	r.event(c, corev1.EventTypeNormal, "DataRingRewrapStarted", fmt.Sprintf("rewrapping the data ring (generation %d): Job %s/%s", gen, job.Namespace, job.Name))
	return r.setRewrap(ctx, c, rw)
}

// rewrapJob is the Job for generation gen, or why there is none. It runs
// sandboxd's own image under the workers' service account, which holds
// the key store identity, with no Kubernetes API token at all. It mounts
// the node Secret read-only, and its only output is the new file in its
// termination message.
func (r *ClusterReconciler) rewrapJob(ctx context.Context, c *v1.AerolCluster, d *v1.DataRingSpec, gen int64) (*batchv1.Job, string, error) {
	cm, tname, err := r.podTemplates(ctx, c.Namespace)
	if _, why, ok := templatesRefusal(err); ok {
		return nil, why, nil
	}
	switch {
	case apierrors.IsNotFound(err):
		return nil, fmt.Sprintf("the pod templates ConfigMap %s is not there", tname), nil
	case err != nil:
		return nil, "", err
	case cm == nil:
		return nil, "the operator has no pod templates (--pod-templates) to take the workers' image and service account from", nil
	}
	tpl, err := ParsePodTemplate(cm.Data[TemplateWorker])
	if err != nil {
		return nil, "the worker template: " + err.Error(), nil
	}
	// ParsePodTemplate made sure it has one.
	agent := tpl.Spec.Containers[containerIndex(tpl.Spec.Containers, AgentContainer)]
	// The same image the workers run: pinned by digest once the cell has one.
	setReleaseImage(&agent, c, newNodeVersion(c))
	if c.Spec.Images.PullPolicy != "" {
		agent.ImagePullPolicy = c.Spec.Images.PullPolicy
	}
	// The agent's hardening, but never its user: the worker agent runs as
	// root, and a rewrap reads one file and calls the key store (#1966
	// review R3-P3-7). readMode below opens the Secret's files to this
	// user; the kubelet makes the termination log writable by any user.
	sc := setupSecurity(agent.SecurityContext)
	sc.RunAsNonRoot, sc.RunAsUser, sc.RunAsGroup = ptr(true), ptr[int64](rewrapUser), ptr[int64](rewrapUser)
	sc.SeccompProfile = &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}
	spec := corev1.PodSpec{
		RestartPolicy:                corev1.RestartPolicyNever,
		ServiceAccountName:           tpl.Spec.ServiceAccountName,
		AutomountServiceAccountToken: ptr(false),
		EnableServiceLinks:           ptr(false),
		ImagePullSecrets:             append(append([]corev1.LocalObjectReference{}, tpl.Spec.ImagePullSecrets...), c.Spec.Images.PullSecrets...),
		NodeSelector:                 tpl.Spec.NodeSelector,
		Tolerations:                  tpl.Spec.Tolerations,
		SecurityContext:              tpl.Spec.SecurityContext,
	}
	items := []corev1.KeyToPath{{Key: WrappedDataRingKey, Path: WrappedDataRingKey}}
	env := []corev1.EnvVar{
		{Name: "SB_CREDENTIAL_KEY_CUSTODY", Value: "wrapped"},
		{Name: "SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH", Value: dataRingDir + "/" + WrappedDataRingKey},
	}
	if d.VaultTokenSecret != nil {
		items = append(items, corev1.KeyToPath{Key: nodeVaultTokenKey, Path: nodeVaultTokenKey})
		env = append(env, corev1.EnvVar{Name: "SB_SECRET_VAULT_TOKEN_FILE", Value: dataRingDir + "/" + nodeVaultTokenKey})
	}
	if d.VaultCASecret != nil {
		items = append(items, corev1.KeyToPath{Key: nodeVaultCAKey, Path: nodeVaultCAKey})
		env = append(env, corev1.EnvVar{Name: "SB_SECRET_VAULT_CACERT", Value: dataRingDir + "/" + nodeVaultCAKey})
	}
	spec.Volumes = []corev1.Volume{{Name: DataRingVolume, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
		SecretName:  NodeDataRingSecret(c.Name),
		Items:       items,
		DefaultMode: ptr(readMode(&spec, sc, 0o400)),
	}}}}
	spec.Containers = []corev1.Container{{
		Name:            rewrapContainer,
		Image:           agent.Image,
		ImagePullPolicy: agent.ImagePullPolicy,
		Command:         []string{"sandboxd", "key", "rewrap", "--out", terminationLog},
		Env:             env,
		EnvFrom: []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: NodeKeyStoreSecret(c.Name)},
		}}},
		VolumeMounts:    []corev1.VolumeMount{{Name: DataRingVolume, MountPath: dataRingDir, ReadOnly: true}},
		SecurityContext: sc,
		// The new file on success; the log's tail when it fails.
		TerminationMessagePath:   terminationLog,
		TerminationMessagePolicy: corev1.TerminationMessageFallbackToLogsOnError,
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("50m"), corev1.ResourceMemory: resource.MustParse("64Mi")},
			Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("256Mi")},
		},
	}}
	ns := r.workerNamespace(c)
	name := RewrapJobName(c.Name, gen)
	labels := clusterLabels(c)
	labels[LabelComponent] = componentRewrap
	podLabels := map[string]string{LabelRewrapJob: name}
	for k, v := range labels {
		podLabels[k] = v
	}
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: labels},
		Spec: batchv1.JobSpec{
			BackoffLimit:            ptr[int32](0),
			ActiveDeadlineSeconds:   ptr[int64](rewrapDeadline),
			TTLSecondsAfterFinished: ptr[int32](rewrapJobTTL),
			Template:                corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: podLabels}, Spec: spec},
		},
	}
	// Owned as writeNodeSecret owns its copies: a reference in the cell's
	// namespace, labels and AnnotationCopiedFrom in another.
	if ns == c.Namespace {
		if err := controllerutil.SetControllerReference(c, job, r.Scheme); err != nil {
			return nil, "", err
		}
	} else {
		job.Annotations = map[string]string{AnnotationCopiedFrom: c.Namespace + "/" + c.Name}
	}
	return job, "", nil
}

func (r *ClusterReconciler) workerNamespace(c *v1.AerolCluster) string {
	if r.WorkerNamespace == "" {
		return c.Namespace
	}
	return r.WorkerNamespace
}

// finishRewrap reads the Job's result and, when it is the cell's own ring,
// writes it. Writing again after a pass that stopped part way is safe: the
// write is over the resourceVersion the Job started from, once.
func (r *ClusterReconciler) finishRewrap(ctx context.Context, c *v1.AerolCluster, d *v1.DataRingSpec, src dataRingSource, rw v1.DataRingRewrapStatus) error {
	if rw.Phase == rewrapWriting && src.wire.Wrapping == rw.Wrapping {
		// The write happened; the pass that made it stopped before saying so.
		return r.rewrapDone(ctx, c, rw, nil)
	}
	var job batchv1.Job
	err := r.Get(ctx, types.NamespacedName{Namespace: r.workerNamespace(c), Name: rw.Job}, &job)
	if apierrors.IsNotFound(err) {
		return r.failRewrap(ctx, c, rw, fmt.Sprintf("the Job %s is gone before the operator read it; wrappedKeySecret is untouched: raise rewrapGeneration to rewrap again", rw.Job), nil)
	}
	if err != nil {
		return err
	}
	switch {
	case jobFailed(&job):
		msg, err := r.rewrapMessage(ctx, &job)
		if err != nil {
			return err
		}
		return r.failRewrap(ctx, c, rw, "the rewrap Job failed, and wrappedKeySecret is untouched: "+orNone(strings.TrimSpace(msg)), &job)
	case job.Status.Succeeded == 0:
		return nil
	}
	raw, err := r.rewrapMessage(ctx, &job)
	if err != nil {
		return err
	}
	id, why := checkRewrapped([]byte(raw), src, d)
	if why != "" {
		return r.failRewrap(ctx, c, rw, "the rewrap Job's file is refused, and wrappedKeySecret is untouched: "+why, &job)
	}
	// Recorded before the write (rewrapWrote).
	rw.Phase, rw.WrappingKey, rw.Wrapping = rewrapWriting, id.WrappingKey(), id.Wrapping
	if err := r.setRewrap(ctx, c, rw); err != nil {
		return err
	}
	if err := r.writeRewrapped(ctx, c, d, rw.SourceResourceVersion, []byte(raw)); err != nil {
		if errors.Is(err, errSourceMoved) || apierrors.IsConflict(err) {
			return r.failRewrap(ctx, c, rw, "wrappedKeySecret changed while the rewrap ran, so the new file was not written: raise rewrapGeneration to rewrap the Secret as it is now", &job)
		}
		return err
	}
	return r.rewrapDone(ctx, c, rw, &job)
}

func jobFailed(j *batchv1.Job) bool {
	for _, cond := range j.Status.Conditions {
		if cond.Type == batchv1.JobFailed && cond.Status == corev1.ConditionTrue {
			return true
		}
	}
	return j.Status.Failed > 0
}

// rewrapMessage is the termination message of the Job's newest pod. Only a
// pod the Job controls counts (its controller reference names the Job's
// UID): the label alone is anyone's who may make a pod in the worker
// namespace (#1966 review R3-P3-5).
func (r *ClusterReconciler) rewrapMessage(ctx context.Context, job *batchv1.Job) (string, error) {
	var pods corev1.PodList
	if err := r.List(ctx, &pods, client.InNamespace(job.Namespace), client.MatchingLabels{LabelRewrapJob: job.Name}); err != nil {
		return "", err
	}
	sort.Slice(pods.Items, func(i, j int) bool {
		return pods.Items[j].CreationTimestamp.Before(&pods.Items[i].CreationTimestamp)
	})
	for _, p := range pods.Items {
		if owner := metav1.GetControllerOf(&p); owner == nil || owner.UID != job.UID {
			continue
		}
		for _, s := range p.Status.ContainerStatuses {
			if s.Name == rewrapContainer && s.State.Terminated != nil {
				return s.State.Terminated.Message, nil
			}
		}
	}
	return "", nil
}

// checkRewrapped takes the Job's file only as the ring the nodes have now:
// the same fingerprint, the same keys in the same states (a key rotation
// step since the Job started is refused), the provider the cell names, and
// the key the key-store Secret names, which is the one the Job wrapped
// under (sandboxd key rewrap writes KeyStoreRef). The operator cannot open
// the file; the key check keeps a file wrapped under some other key out
// (#1966 review R3-P3-5).
func checkRewrapped(raw []byte, src dataRingSource, d *v1.DataRingSpec) (ringwire.Identity, string) {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return ringwire.Identity{}, "the Job wrote no file"
	}
	id, err := ringwire.Parse(raw)
	switch {
	case err != nil:
		return id, err.Error()
	case id.Fingerprint != src.wire.Fingerprint:
		return id, fmt.Sprintf("it is another ring (%s), and the cell's is %s", id.Fingerprint, src.wire.Fingerprint)
	case id.Shape != src.wire.Shape:
		return id, "its keys are not the ones the cell's ring holds now: a key was staged, promoted or retired while the Job ran"
	case id.Provider != dataRingProvider(d):
		return id, fmt.Sprintf("it is wrapped by %s, and orchestrator.remote.dataRing.provider is %s", orNone(id.Provider), dataRingProvider(d))
	case id.KeyRef != keyStoreRef(dataRingProvider(d), src.keyStore):
		return id, fmt.Sprintf("it names the key %s, and secret %s names %s", orNone(id.KeyRef), d.KeyStoreSecret.Name, orNone(keyStoreRef(dataRingProvider(d), src.keyStore)))
	}
	return id, ""
}

// keyStoreRef is the key the key-store settings name, as sandboxd writes
// it into a wrapped file's key_ref (internal/service KeyStoreRef, which
// this module cannot import): the AWS KMS key id, or Vault's
// <transit mount>/<key name>.
func keyStoreRef(provider string, settings map[string][]byte) string {
	get := func(k string) string { return strings.TrimSpace(string(settings[k])) }
	switch provider {
	case providerAWSKMS:
		return get("SB_SECRET_AWS_KMS_KEY_ID")
	case providerVault:
		mount := get("SB_SECRET_VAULT_TRANSIT_MOUNT")
		if mount == "" {
			mount = "transit"
		}
		return strings.Trim(mount, "/") + "/" + get("SB_SECRET_VAULT_KEY_NAME")
	}
	return ""
}

// writeRewrapped writes the new file over the version the Job read, and
// keeps the old one as wrapped.prev. The read is past the cache, and the
// update carries the version, so the API server refuses it too if the
// Secret moved in between.
func (r *ClusterReconciler) writeRewrapped(ctx context.Context, c *v1.AerolCluster, d *v1.DataRingSpec, rv string, raw []byte) error {
	var s corev1.Secret
	if err := r.apiReader().Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: d.WrappedKeySecret.Name}, &s); err != nil {
		return err
	}
	// Only the version the Job read, which held the ring: never a nil map.
	if s.ResourceVersion != rv || s.Data == nil {
		return errSourceMoved
	}
	s.Data[WrappedDataRingPrevKey] = s.Data[WrappedDataRingKey]
	s.Data[WrappedDataRingKey] = raw
	return r.Update(ctx, &s)
}

// rewrapDone records the new wrapping as the cell's: from here on the
// Secret may hold only it (decideRing).
func (r *ClusterReconciler) rewrapDone(ctx context.Context, c *v1.AerolCluster, rw v1.DataRingRewrapStatus, job *batchv1.Job) error {
	was := c.Status.DataRing.WrappingKey
	c.Status.DataRing.WrappingKey = rw.WrappingKey
	rw.Phase, rw.Message, rw.PodsUpdated, rw.PodsTotal = rewrapSucceeded, "", 0, 0
	if err := r.setRewrap(ctx, c, rw); err != nil {
		return err
	}
	r.event(c, corev1.EventTypeNormal, "DataRingRewrapped", fmt.Sprintf("the data ring is now wrapped under %s (was %s); the gateways and workers take it at their next key re-check", rw.WrappingKey, was))
	return r.removeJob(ctx, job)
}

func (r *ClusterReconciler) failRewrap(ctx context.Context, c *v1.AerolCluster, rw v1.DataRingRewrapStatus, why string, job *batchv1.Job) error {
	if len(why) > rewrapMessageCap {
		why = why[:rewrapMessageCap] + "..."
	}
	rw.Phase, rw.Message = rewrapFailed, why
	if err := r.setRewrap(ctx, c, rw); err != nil {
		return err
	}
	r.event(c, corev1.EventTypeWarning, "DataRingRewrapFailed", why)
	return r.removeJob(ctx, job)
}

func (r *ClusterReconciler) removeJob(ctx context.Context, job *batchv1.Job) error {
	if job == nil {
		return nil
	}
	return client.IgnoreNotFound(r.Delete(ctx, job, client.PropagationPolicy(metav1.DeletePropagationBackground)))
}

func (r *ClusterReconciler) setRewrap(ctx context.Context, c *v1.AerolCluster, rw v1.DataRingRewrapStatus) error {
	c.Status.DataRing.Rewrap = &rw
	return r.Status().Update(ctx, c)
}

// countRewrapped counts the gateways and workers whose GET /health shows
// the new file's wrapping. It stops once all of them do; pods made after
// that copy the new file at their start.
func (r *ClusterReconciler) countRewrapped(ctx context.Context, c *v1.AerolCluster, rw v1.DataRingRewrapStatus) error {
	var pods []corev1.Pod
	for _, ns := range r.nodeNamespaces(c) {
		for _, role := range []string{v1.RoleGateway, v1.RoleWorker} {
			var list corev1.PodList
			if err := r.List(ctx, &list, client.InNamespace(ns), client.MatchingLabels{LabelCluster: c.Name, LabelComponent: role}); err != nil {
				return err
			}
			for _, p := range list.Items {
				if p.DeletionTimestamp == nil {
					pods = append(pods, p)
				}
			}
		}
	}
	probe := r.PodWrapping
	if probe == nil {
		probe = podWrapping
	}
	pctx, cancel := context.WithTimeout(ctx, countDeadline)
	defer cancel()
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		updated int32
		slots   = make(chan struct{}, probeConcurrency)
	)
	for i := range pods {
		p := &pods[i]
		if p.Status.PodIP == "" || p.Status.Phase != corev1.PodRunning {
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			if got, err := probe(pctx, p); err == nil && got == rw.Wrapping {
				mu.Lock()
				updated++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if updated == rw.PodsUpdated && int32(len(pods)) == rw.PodsTotal {
		return nil
	}
	rw.PodsUpdated, rw.PodsTotal = updated, int32(len(pods))
	return r.setRewrap(ctx, c, rw)
}

// podWrapping reads data_ring_wrapping from a gateway's or worker's GET
// /health on the API port: a digest that names no key, not a secret.
func podWrapping(ctx context.Context, p *corev1.Pod) (string, error) {
	return fetchWrapping(ctx, http.DefaultClient, "http://"+net.JoinHostPort(p.Status.PodIP, strconv.Itoa(APIPort))+"/health")
}

func fetchWrapping(ctx context.Context, hc *http.Client, url string) (string, error) {
	var h struct {
		DataRingWrapping string `json:"data_ring_wrapping"`
	}
	if err := fetchHealth(ctx, hc, url, &h); err != nil {
		return "", err
	}
	return h.DataRingWrapping, nil
}

// fetchHealth reads a node's GET /health into out, within probeTimeout and
// 64 KiB.
func fetchHealth(ctx context.Context, hc *http.Client, url string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(out)
}
