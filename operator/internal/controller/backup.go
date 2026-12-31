package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/backupwire"
)

// The cell's backup schedule (gap row R5, spec.backup). A CronJob in the
// cell's namespace runs `sandboxd backup-push` from the servers' own image,
// as the rewrap Job runs `sandboxd key rewrap`: it asks server 0 for an
// online backup and streams it into the region's bucket, under
// cells/<namespace>/, with the region's key. The archive never touches a
// disk: the pod has a read-only root and no writable volume.
//
// The job's AWS rights come from EKS Pod Identity only, through the
// ServiceAccount spec.backup names; it gets no AWS setting from here. It
// calls the servers with the operator's own token when the cell has one,
// else the admin token, both mounted read only: the archive it handles
// holds the cell's config folder anyway, admin token included.
//
// The operator reads each finished run into status.backup and the
// backup metrics, which AerolVMBackupFailing and AerolVMBackupStale
// alert on. It never deletes a backup: the bucket's lifecycle rule does.
//
// There is no release-version gate. Whether the servers can back up is
// what they answer: a server on a release without online backup answers
// 404 (or 405) to the route, and when every server asked does,
// backup-push exits 3 and names them. The
// operator reports that as BackupNotSupported (a condition and
// aerolvm_operator_backup_not_supported), not as a failure, and the next
// run asks again; the first run after the servers' upgrade stores a
// backup. The job runs the cell's target version (newNodeVersion), never
// older than its servers but in a rollback. An image without backup-push
// starts sandboxd's daemon instead. In the job's read-only pod that fails,
// or meets the Job's deadline, with no result of backup-push's, and the
// failure says so.

// +kubebuilder:rbac:groups=batch,resources=cronjobs,verbs=get;list;watch;create;update;delete

const (
	// DefaultBackupServiceAccount runs the job when spec.backup names
	// none: the name the hosting side's Pod Identity association uses.
	DefaultBackupServiceAccount = "aerolvm-backup"
	// CondBackup says whether the newest run stored a backup, or why
	// there is no schedule.
	CondBackup = "BackupStored"

	componentBackup  = "backup"
	backupContainer  = "backup-push"
	backupTokenDir   = "/var/run/aerolvm-backup"
	backupTokenVol   = "api-tokens"
	backupOpToken    = "operator-token"
	backupAdminToken = "admin-token"
	// backupUser runs the job: no root, as distroless's nonroot.
	backupUser = 65532
	// backupPushTimeout bounds one push; backupDeadline the Job, with
	// room for the pull and the abort.
	backupPushTimeout = 30 * time.Minute
	backupDeadline    = int64(35 * 60)
	// backupHistory is how many runs of each outcome the CronJob keeps
	// for the operator to read.
	backupHistory = int32(3)
	// backupStartWindow: a run that could not start this long after its
	// time is skipped, not started late.
	backupStartWindow = int64(300)
	// annotationBackupSpec is the hash of the CronJob the operator last
	// wrote. The API server fills in defaults the operator does not set, so
	// the stored spec never equals the one built: comparing them would
	// write the CronJob on every pass.
	annotationBackupSpec = "aerolvm.io/backup-spec-hash"
)

// BackupCronJobName is cluster's backup CronJob.
func BackupCronJobName(cluster string) string { return cluster + "-backup" }

// backupServiceAccount is the ServiceAccount the job runs under.
func backupServiceAccount(b *v1.BackupSpec) string {
	if b.ServiceAccount != "" {
		return b.ServiceAccount
	}
	return DefaultBackupServiceAccount
}

// backupHeld says why cell c gets no backup CronJob now, or "".
func backupHeld(c *v1.AerolCluster) string {
	if remoteOrchestrator(c) != nil {
		return "the servers of this cell run elsewhere (orchestrator.remote); their own cell backs them up"
	}
	return ""
}

// syncBackup keeps the backup CronJob as spec.backup says, and reads its
// finished runs into status.backup and the metrics. The caller logs its
// error and goes on: a backup never stops the rest of the pass.
func (r *ClusterReconciler) syncBackup(ctx context.Context, c *v1.AerolCluster) error {
	if r.TrialsOnly {
		// A shared operator holds no CronJob or Job rights (the chart
		// grants it none, and refuses cluster.backup for its cells). A
		// read here would start a cluster-wide informer the API server
		// refuses, and the pass would wait on it for good. So nothing is
		// read: a trial asking for backups is held, and the stale alert
		// still counts, as for any cell that asks and gets none.
		if c.Spec.Backup == nil {
			forgetBackup(types.NamespacedName{Namespace: c.Namespace, Name: c.Name})
			c.Status.Backup = nil
			meta.RemoveStatusCondition(&c.Status.Conditions, CondBackup)
			return nil
		}
		r.holdBackup(c, "Held", "the shared trial operator makes no backup schedule: hand the cell to an operator of its own first (Trial to paid)")
		return nil
	}
	name := types.NamespacedName{Namespace: c.Namespace, Name: BackupCronJobName(c.Name)}
	var have batchv1.CronJob
	getErr := r.Get(ctx, name, &have)
	if getErr != nil && !apierrors.IsNotFound(getErr) {
		return getErr
	}
	found := getErr == nil
	ours := found && metav1.IsControlledBy(&have, c)
	b := c.Spec.Backup
	if b == nil {
		forgetBackup(types.NamespacedName{Namespace: c.Namespace, Name: c.Name})
		c.Status.Backup = nil
		meta.RemoveStatusCondition(&c.Status.Conditions, CondBackup)
		// A ConfigMap left from recipients the spec had is written empty:
		// servers made while the cell named keys fail their backups until
		// they are made again, never back up for keys the spec dropped.
		if _, err := r.syncBackupRecipients(ctx, c); err != nil {
			return err
		}
		return r.deleteBackupCronJob(ctx, &have, ours)
	}
	if found && !ours {
		// A CronJob of that name that this cell does not control: never
		// taken over, nor deleted.
		r.holdBackup(c, "NameTaken", "the CronJob "+name.Name+" exists and is not this cell's")
		return nil
	}
	why := backupHeld(c)
	if why == "" {
		var err error
		if why, err = r.syncBackupRecipients(ctx, c); err != nil {
			return err
		}
	}
	var want *batchv1.CronJob
	if why == "" {
		var err error
		if want, why, err = r.backupCronJob(ctx, c); err != nil {
			return err
		}
	}
	if why != "" {
		r.holdBackup(c, "Held", why)
		return r.deleteBackupCronJob(ctx, &have, ours)
	}
	switch {
	case !ours:
		if err := r.Create(ctx, want); err != nil {
			return err
		}
		have = *want
		r.event(c, corev1.EventTypeNormal, "BackupScheduled", fmt.Sprintf("backups of this cell run at %q (UTC) into s3://%s/cells/%s/", b.Schedule, b.Bucket, c.Namespace))
	case have.Annotations[annotationBackupSpec] != want.Annotations[annotationBackupSpec] || !equality.Semantic.DeepEqual(have.Labels, want.Labels):
		if have.Annotations == nil {
			have.Annotations = map[string]string{}
		}
		have.Annotations[annotationBackupSpec] = want.Annotations[annotationBackupSpec]
		have.Spec, have.Labels = want.Spec, want.Labels
		if err := r.Update(ctx, &have); err != nil {
			return err
		}
	}
	return r.readBackupRuns(ctx, c, &have, true)
}

// holdBackup records why spec.backup has no schedule now. The stale
// alert still counts from when the hold began: a cell that asks for
// backups and gets none for hours pages, whatever the reason.
func (r *ClusterReconciler) holdBackup(c *v1.AerolCluster, reason, why string) {
	r.setCondition(c, CondBackup, metav1.ConditionFalse, reason, why)
	st := c.Status.Backup
	if st == nil {
		st = &v1.BackupStatus{CronJob: BackupCronJobName(c.Name)}
	}
	if st.Since == nil {
		now := metav1.NewTime(r.now())
		st.Since = &now
	}
	c.Status.Backup = st
	setBackupMetrics(c, st, false, false)
}

// deleteBackupCronJob deletes the cell's own CronJob, and its Jobs with it.
func (r *ClusterReconciler) deleteBackupCronJob(ctx context.Context, cj *batchv1.CronJob, ours bool) error {
	if !ours {
		return nil
	}
	return client.IgnoreNotFound(r.Delete(ctx, cj, client.PropagationPolicy(metav1.DeletePropagationBackground)))
}

// backupCronJob is the CronJob spec.backup asks for, or why there is none
// yet.
func (r *ClusterReconciler) backupCronJob(ctx context.Context, c *v1.AerolCluster) (*batchv1.CronJob, string, error) {
	b := c.Spec.Backup
	tpl, ok, err := r.serverTemplate(ctx, c)
	if err != nil {
		return nil, "", err
	}
	if !ok {
		return nil, "the operator has no server pod template (--templates) to take the servers' image from", nil
	}
	// ParsePodTemplate made sure it has one.
	agent := tpl.Spec.Containers[containerIndex(tpl.Spec.Containers, AgentContainer)]
	setReleaseImage(&agent, c, newNodeVersion(c))
	if c.Spec.Images.PullPolicy != "" {
		agent.ImagePullPolicy = c.Spec.Images.PullPolicy
	}
	sc := &corev1.SecurityContext{
		RunAsNonRoot:             ptr(true),
		RunAsUser:                ptr[int64](backupUser),
		RunAsGroup:               ptr[int64](backupUser),
		Privileged:               ptr(false),
		AllowPrivilegeEscalation: ptr(false),
		ReadOnlyRootFilesystem:   ptr(true),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
		SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
	}
	// Server 0 only. A new cell starts from server 0's backup alone
	// (spec.servers.restoreFrom passes it as --node-id; restore --bootstrap
	// refuses another node's with NodeIDMismatch). A backup of server 1
	// would count as stored, and the stale alert would stay quiet, while
	// the newest backup a restore can use grew old. With server 0 down, the
	// runs fail and the alerts say so.
	server0 := ServerName(c.Name, 0)
	args := []string{
		"--server", fmt.Sprintf("%s=http://%s:%d", server0, ServerDNS(server0, c.Name, c.Namespace), APIPort),
		// The operator's own token first: in enterprise mode the servers
		// refuse the admin token from outside their pods.
		"--token-file", backupTokenDir + "/" + backupOpToken,
		"--token-file", backupTokenDir + "/" + backupAdminToken,
		// The pod's own namespace, which Pod Identity tags the session
		// with: the prefix can never differ from what the policy allows.
		"--namespace", "$(POD_NAMESPACE)",
		"--bucket", b.Bucket,
		"--region", b.Region,
		"--kms-key-id", b.KMSKeyID,
		"--timeout", backupPushTimeout.String(),
		"--result", corev1.TerminationMessagePathDefault,
	}
	if rs := wireRecipients(b); len(rs) > 0 {
		// From the spec, never from the ConfigMap the servers read: a
		// changed or stale file makes a backup the job refuses (#2667).
		args = append(args, "--require-format", backupwire.FormatEncrypted, "--expect-recipients", backupwire.DescribeRecipients(rs))
	}
	spec := corev1.PodSpec{
		RestartPolicy:      corev1.RestartPolicyNever,
		ServiceAccountName: backupServiceAccount(b),
		// No Kubernetes API token: Pod Identity mounts its own.
		AutomountServiceAccountToken: ptr(false),
		EnableServiceLinks:           ptr(false),
		// The token files are the group's, so the non-root user reads them.
		SecurityContext:  &corev1.PodSecurityContext{FSGroup: ptr[int64](backupUser)},
		ImagePullSecrets: append(append([]corev1.LocalObjectReference{}, tpl.Spec.ImagePullSecrets...), c.Spec.Images.PullSecrets...),
		NodeSelector:     tpl.Spec.NodeSelector,
		Tolerations:      tpl.Spec.Tolerations,
	}
	spec.Volumes = []corev1.Volume{{Name: backupTokenVol, VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
		DefaultMode: ptr(readMode(&spec, sc, 0o400)),
		Sources: []corev1.VolumeProjection{
			// Optional both: a cell has the operator's own token only while
			// its servers are host-scoped. backup-push skips a missing file.
			{Secret: &corev1.SecretProjection{
				LocalObjectReference: corev1.LocalObjectReference{Name: OperatorTokenSecret(c.Name)},
				Items:                []corev1.KeyToPath{{Key: opTokenKey, Path: backupOpToken}},
				Optional:             ptr(true),
			}},
			{Secret: &corev1.SecretProjection{
				LocalObjectReference: corev1.LocalObjectReference{Name: AdminSecret(c.Name)},
				Items:                []corev1.KeyToPath{{Key: "token", Path: backupAdminToken}},
				Optional:             ptr(true),
			}},
		},
	}}}}
	spec.Containers = []corev1.Container{{
		Name:            backupContainer,
		Image:           agent.Image,
		ImagePullPolicy: agent.ImagePullPolicy,
		Command:         []string{"sandboxd", "backup-push"},
		Args:            args,
		Env: []corev1.EnvVar{{Name: "POD_NAMESPACE", ValueFrom: &corev1.EnvVarSource{
			FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"},
		}}},
		VolumeMounts:    []corev1.VolumeMount{{Name: backupTokenVol, MountPath: backupTokenDir, ReadOnly: true}},
		SecurityContext: sc,
		// The result on success, {"error": ...} on a failure it saw, the
		// log's tail when it died.
		TerminationMessagePath:   corev1.TerminationMessagePathDefault,
		TerminationMessagePolicy: corev1.TerminationMessageFallbackToLogsOnError,
		// One part in memory (16 MiB) and the SDK: the archive is never on
		// disk, so the limit bounds all of it.
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("50m"), corev1.ResourceMemory: resource.MustParse("64Mi")},
			Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("128Mi")},
		},
	}}
	labels := clusterLabels(c)
	labels[LabelComponent] = componentBackup
	// The pods also take the server template's labels, as every node pod
	// does (Stamp): the chart's server-ingress NetworkPolicy lets in only
	// the release's own pods, by its instance label.
	podLabels := map[string]string{}
	for k, v := range tpl.Labels {
		podLabels[k] = v
	}
	for k, v := range labels {
		podLabels[k] = v
	}
	cj := &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{Name: BackupCronJobName(c.Name), Namespace: c.Namespace, Labels: labels},
		Spec: batchv1.CronJobSpec{
			Schedule:                   b.Schedule,
			TimeZone:                   ptr("Etc/UTC"),
			Suspend:                    ptr(b.Suspend),
			ConcurrencyPolicy:          batchv1.ForbidConcurrent,
			StartingDeadlineSeconds:    ptr(backupStartWindow),
			SuccessfulJobsHistoryLimit: ptr(backupHistory),
			FailedJobsHistoryLimit:     ptr(backupHistory),
			JobTemplate: batchv1.JobTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: batchv1.JobSpec{
					// The next scheduled run is the retry, with a new backup.
					BackoffLimit:          ptr[int32](0),
					ActiveDeadlineSeconds: ptr(backupDeadline),
					Template:              corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: podLabels}, Spec: spec},
				},
			},
		},
	}
	// A spec always marshals.
	raw, _ := json.Marshal(cj.Spec)
	sum := sha256.Sum256(raw)
	cj.Annotations = map[string]string{annotationBackupSpec: hex.EncodeToString(sum[:])}
	if err := controllerutil.SetControllerReference(c, cj, r.Scheme); err != nil {
		return nil, "", err
	}
	return cj, "", nil
}

// backupResult is what backup-push writes as its termination message:
// internal/backuppush.Result, or on a failure {"error": ...}, with
// "not_supported": true and the "servers" when every server had no backup
// route (cmd/sandboxd backup_push.go, exit 3).
type backupResult struct {
	Node         string   `json:"node"`
	Key          string   `json:"key"`
	SHA256       string   `json:"sha256"`
	Bytes        int64    `json:"bytes"`
	RaftIndex    int64    `json:"raft_index"`
	Error        string   `json:"error"`
	NotSupported bool     `json:"not_supported"`
	Servers      []string `json:"servers"`
}

// observeBackup reads the finished backup runs into the backup metrics
// only, for a pass that ends before syncBackup: a refused spec, or an
// error in an earlier step. The servers and the CronJob run on meanwhile,
// and the alerts read the metrics, so without this a backup stored during
// such a spell would still page AerolVMBackupStale. It writes nothing: no
// CronJob, no status and no event. The next full pass writes the status,
// and sends the events then, once.
func (r *ClusterReconciler) observeBackup(ctx context.Context, c *v1.AerolCluster) {
	if r.TrialsOnly || c.Spec.Backup == nil || backupHeld(c) != "" {
		// No schedule, or a held one: syncBackup's own metrics stand. A
		// shared trial operator holds no CronJob or Job rights, so it
		// reads none: a read would start a cluster-wide informer the API
		// server refuses, and the Get would wait on its sync for good,
		// holding a worker. Trial cells return early every 1 to 5 s, so
		// they would use up every worker.
		return
	}
	var cj batchv1.CronJob
	if err := r.Get(ctx, types.NamespacedName{Namespace: c.Namespace, Name: BackupCronJobName(c.Name)}, &cj); err != nil || !metav1.IsControlledBy(&cj, c) {
		return
	}
	if err := r.readBackupRuns(ctx, c.DeepCopy(), &cj, false); err != nil {
		log.FromContext(ctx).Info("reading the backup runs failed", "err", err.Error())
	}
}

// readBackupRuns reads cj's finished Jobs into status.backup: the newest
// success and the newest failure, each read once, with a Warning event for
// each new failure when emit is set. Older runs the CronJob dropped stay
// in the status.
func (r *ClusterReconciler) readBackupRuns(ctx context.Context, c *v1.AerolCluster, cj *batchv1.CronJob, emit bool) error {
	st := c.Status.Backup
	if st == nil || st.CronJob != cj.Name {
		st = &v1.BackupStatus{CronJob: cj.Name}
	}
	if !cj.CreationTimestamp.IsZero() {
		since := cj.CreationTimestamp
		st.Since = &since
	}
	var jobs batchv1.JobList
	if err := r.List(ctx, &jobs, client.InNamespace(c.Namespace), client.MatchingLabels{LabelCluster: c.Name, LabelComponent: componentBackup}); err != nil {
		return err
	}
	var newestOK, newestFail *batchv1.Job
	var okAt, failAt time.Time
	for i := range jobs.Items {
		j := &jobs.Items[i]
		// Only the CronJob's own: the labels are anyone's who may make a
		// Job in this namespace.
		if owner := metav1.GetControllerOf(j); owner == nil || cj.UID == "" || owner.UID != cj.UID {
			continue
		}
		switch at, ok := backupJobEnd(j); {
		case !ok:
		case j.Status.Succeeded > 0 && at.After(okAt):
			newestOK, okAt = j, at
		case jobFailed(j) && at.After(failAt):
			newestFail, failAt = j, at
		}
	}
	if newestOK != nil && (st.LastSuccess == nil || st.LastSuccess.Job != newestOK.Name) && okAt.After(runTime(st.LastSuccess)) {
		msg, _, err := r.backupMessage(ctx, newestOK)
		if err != nil {
			return err
		}
		run := &v1.BackupRun{Job: newestOK.Name, Finished: metav1.NewTime(okAt)}
		var res backupResult
		if json.Unmarshal([]byte(msg), &res) == nil {
			run.Key, run.SHA256, run.Bytes, run.Node, run.RaftIndex = res.Key, res.SHA256, res.Bytes, res.Node, res.RaftIndex
		}
		st.LastSuccess = run
	}
	if newestFail != nil && (st.LastFailure == nil || st.LastFailure.Job != newestFail.Name) && failAt.After(runTime(st.LastFailure)) {
		msg, ended, err := r.backupMessage(ctx, newestFail)
		if err != nil {
			return err
		}
		run := &v1.BackupRun{Job: newestFail.Name, Finished: metav1.NewTime(failAt)}
		var res backupResult
		msg = strings.TrimSpace(msg)
		switch {
		case json.Unmarshal([]byte(msg), &res) == nil && res.Error != "":
			msg = res.Error
			if res.NotSupported {
				run.NotSupported = res.Servers
			}
		case msg == "":
			msg = "the job ended with no message: " + jobFailReason(newestFail)
		default:
			// backup-push writes its result on every exit but --help, so
			// this is the pod's log: the image has no backup-push, or the
			// run was killed before it could write one.
			msg = "the run wrote no result (" + ended + "): either its image has no backup-push and started the daemon, or it was killed before its end (out of memory, a lost node); its log ends: " + msg
		}
		run.Message = truncate(msg, 1024)
		st.LastFailure = run
		switch {
		case !emit:
		case len(run.NotSupported) > 0:
			r.event(c, corev1.EventTypeWarning, "BackupNotSupported", "the backup job "+run.Job+" stored nothing: "+notSupportedWhy(run.NotSupported))
		default:
			r.event(c, corev1.EventTypeWarning, "BackupFailed", "the backup job "+run.Job+" stored nothing: "+run.Message)
		}
	}
	c.Status.Backup = st
	failedLast := st.LastFailure != nil && st.LastFailure.Finished.After(runTime(st.LastSuccess))
	notSupported := failedLast && len(st.LastFailure.NotSupported) > 0
	switch {
	case notSupported:
		r.setCondition(c, CondBackup, metav1.ConditionFalse, "BackupNotSupported", notSupportedWhy(st.LastFailure.NotSupported)+". The next run asks again")
	case failedLast:
		r.setCondition(c, CondBackup, metav1.ConditionFalse, "Failed", "the newest run ("+st.LastFailure.Job+") stored nothing: "+st.LastFailure.Message)
	case st.LastSuccess != nil:
		r.setCondition(c, CondBackup, metav1.ConditionTrue, "Stored", fmt.Sprintf("s3://%s/%s at %s", c.Spec.Backup.Bucket, st.LastSuccess.Key, st.LastSuccess.Finished.UTC().Format(time.RFC3339)))
	default:
		r.setCondition(c, CondBackup, metav1.ConditionUnknown, "NoRunYet", "no run has finished yet")
	}
	setBackupMetrics(c, st, failedLast && !notSupported, notSupported)
	return nil
}

// notSupportedWhy says which servers have no backup route.
func notSupportedWhy(nodes []string) string {
	return strings.Join(nodes, ", ") + " answered 404 or 405 to the backup route: a release without online backup runs there; upgrade the servers"
}

// backupJobEnd is when a finished Job ended.
func backupJobEnd(j *batchv1.Job) (time.Time, bool) {
	for _, cond := range j.Status.Conditions {
		if (cond.Type == batchv1.JobComplete || cond.Type == batchv1.JobFailed) && cond.Status == corev1.ConditionTrue {
			return cond.LastTransitionTime.Time, true
		}
	}
	if t := j.Status.CompletionTime; t != nil {
		return t.Time, true
	}
	return time.Time{}, false
}

func jobFailReason(j *batchv1.Job) string {
	for _, cond := range j.Status.Conditions {
		if cond.Type == batchv1.JobFailed && cond.Status == corev1.ConditionTrue {
			return orNone(strings.TrimSpace(cond.Reason + " " + cond.Message))
		}
	}
	return "none"
}

func runTime(r *v1.BackupRun) time.Time {
	if r == nil {
		return time.Time{}
	}
	return r.Finished.Time
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// backupMessage is the termination message of the Job's newest pod that
// the Job controls, and how its container ended ("exit code 137,
// OOMKilled").
func (r *ClusterReconciler) backupMessage(ctx context.Context, job *batchv1.Job) (msg, ended string, err error) {
	var pods corev1.PodList
	if err := r.List(ctx, &pods, client.InNamespace(job.Namespace), client.MatchingLabels{batchv1.JobNameLabel: job.Name}); err != nil {
		return "", "", err
	}
	sort.Slice(pods.Items, func(i, j int) bool {
		return pods.Items[j].CreationTimestamp.Before(&pods.Items[i].CreationTimestamp)
	})
	for _, p := range pods.Items {
		if owner := metav1.GetControllerOf(&p); owner == nil || owner.UID != job.UID {
			continue
		}
		for _, s := range p.Status.ContainerStatuses {
			if t := s.State.Terminated; s.Name == backupContainer && t != nil {
				ended = fmt.Sprintf("exit code %d", t.ExitCode)
				if t.Reason != "" {
					ended += ", " + t.Reason
				}
				return t.Message, ended, nil
			}
		}
	}
	return "", "", nil
}

// setBackupMetrics publishes st for the cell's alerts.
func setBackupMetrics(c *v1.AerolCluster, st *v1.BackupStatus, failedLast, notSupported bool) {
	if st.Since != nil {
		backupSince.WithLabelValues(c.Namespace, c.Name).Set(float64(st.Since.Unix()))
	}
	if st.LastSuccess != nil {
		backupLastSuccess.WithLabelValues(c.Namespace, c.Name).Set(float64(st.LastSuccess.Finished.Unix()))
	}
	failed := 0.0
	if failedLast {
		failed = 1
	}
	backupLastRunFailed.WithLabelValues(c.Namespace, c.Name).Set(failed)
	no := 0.0
	if notSupported {
		no = 1
	}
	backupNotSupported.WithLabelValues(c.Namespace, c.Name).Set(no)
}

// forgetBackup drops the cell's backup series: no schedule, no alert.
func forgetBackup(name types.NamespacedName) {
	backupSince.DeleteLabelValues(name.Namespace, name.Name)
	backupLastSuccess.DeleteLabelValues(name.Namespace, name.Name)
	backupLastRunFailed.DeleteLabelValues(name.Namespace, name.Name)
	backupNotSupported.DeleteLabelValues(name.Namespace, name.Name)
	forgetBackupRecipients(name)
}
