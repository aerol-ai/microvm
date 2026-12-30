package controller

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

var backupNow = time.Date(2026, 12, 29, 18, 0, 0, 0, time.UTC)

// backupCell is a running cell on a release with backups, asking for them.
func backupCell() *v1.AerolCluster {
	c := bootstrapped(testCluster())
	c.Spec.Version, c.Status.Version = "v0.8.1", "v0.8.1"
	c.Spec.Backup = &v1.BackupSpec{
		Schedule: "*/15 * * * *", Bucket: "aerol-backups-eu-west-1", Region: "eu-west-1",
		KMSKeyID: "arn:aws:kms:eu-west-1:111122223333:key/backup",
	}
	return c
}

func backupRig(t *testing.T, c *v1.AerolCluster, objs ...client.Object) (*ClusterReconciler, client.Client, *record.FakeRecorder) {
	t.Helper()
	cl := newFakeClient(t, append([]client.Object{c, templates(t)}, objs...)...)
	rec := record.NewFakeRecorder(20)
	return &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: rec, Templates: "aerolvm-pod-templates", Now: fixedClock(backupNow)}, cl, rec
}

// syncCell runs syncBackup on the stored cell and returns it as the pass
// leaves it (in memory: the pass's own status write is the caller's).
func syncCell(t *testing.T, r *ClusterReconciler) *v1.AerolCluster {
	t.Helper()
	var c v1.AerolCluster
	if err := r.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	if err := r.syncBackup(context.Background(), &c); err != nil {
		t.Fatalf("syncBackup: %v", err)
	}
	if err := r.Status().Update(context.Background(), &c); err != nil {
		t.Fatal(err)
	}
	return &c
}

func backupCronJob(t *testing.T, cl client.Client) *batchv1.CronJob {
	t.Helper()
	var cj batchv1.CronJob
	err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-backup"}, &cj)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return &cj
}

func TestBackupCronJobSpec(t *testing.T) {
	r, cl, rec := backupRig(t, backupCell())
	c := syncCell(t, r)
	cj := backupCronJob(t, cl)
	if cj == nil {
		t.Fatal("no CronJob")
	}
	if !metav1.IsControlledBy(cj, c) || cj.Labels[LabelComponent] != componentBackup || cj.Labels[LabelCluster] != "prod" {
		t.Fatalf("owner %v, labels %v", cj.OwnerReferences, cj.Labels)
	}
	if len(cj.Annotations[annotationBackupSpec]) != 64 {
		t.Fatalf("annotations %v", cj.Annotations)
	}
	s := cj.Spec
	if s.Schedule != "*/15 * * * *" || *s.TimeZone != "Etc/UTC" || *s.Suspend || s.ConcurrencyPolicy != batchv1.ForbidConcurrent ||
		*s.StartingDeadlineSeconds != 300 || *s.SuccessfulJobsHistoryLimit != 3 || *s.FailedJobsHistoryLimit != 3 {
		t.Fatalf("schedule %+v", s)
	}
	// The template's labels too: the servers' NetworkPolicy lets in the
	// release's pods by them.
	if l := s.JobTemplate.Spec.Template.Labels; l["t"] != "1" || l[LabelComponent] != componentBackup || l[LabelCluster] != "prod" {
		t.Fatalf("pod labels %v", l)
	}
	js := s.JobTemplate.Spec
	if *js.BackoffLimit != 0 || *js.ActiveDeadlineSeconds != 35*60 {
		t.Fatalf("job %+v", js)
	}
	pod := js.Template.Spec
	if pod.ServiceAccountName != DefaultBackupServiceAccount || *pod.AutomountServiceAccountToken || *pod.EnableServiceLinks || pod.RestartPolicy != corev1.RestartPolicyNever {
		t.Fatalf("pod %+v", pod)
	}
	// Nothing on disk: no volume but the read-only tokens, and a read-only
	// root.
	if len(pod.Volumes) != 1 || pod.Volumes[0].Projected == nil {
		t.Fatalf("volumes %+v", pod.Volumes)
	}
	for _, src := range pod.Volumes[0].Projected.Sources {
		if src.Secret == nil || !*src.Secret.Optional {
			t.Fatalf("token source %+v", src)
		}
	}
	if names := []string{pod.Volumes[0].Projected.Sources[0].Secret.Name, pod.Volumes[0].Projected.Sources[1].Secret.Name}; !slices.Equal(names, []string{"prod-operator-token", "prod-admin"}) {
		t.Fatalf("token Secrets %v, want the operator's own first", names)
	}
	ctr := pod.Containers[0]
	sc := ctr.SecurityContext
	if !*sc.ReadOnlyRootFilesystem || !*sc.RunAsNonRoot || *sc.RunAsUser != backupUser || *sc.AllowPrivilegeEscalation || *sc.Privileged || sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Fatalf("security %+v", sc)
	}
	if len(ctr.VolumeMounts) != 1 || !ctr.VolumeMounts[0].ReadOnly {
		t.Fatalf("mounts %+v", ctr.VolumeMounts)
	}
	if ctr.Image != "registry.example/aerol/aerolvm:v0.8.1" || !slices.Equal(ctr.Command, []string{"sandboxd", "backup-push"}) {
		t.Fatalf("image %s, command %v", ctr.Image, ctr.Command)
	}
	want := []string{
		"--server", "prod-server-0=http://prod-server-0.prod-servers.aerolvm-system.svc:21212",
		"--token-file", "/var/run/aerolvm-backup/operator-token",
		"--token-file", "/var/run/aerolvm-backup/admin-token",
		"--namespace", "$(POD_NAMESPACE)",
		"--bucket", "aerol-backups-eu-west-1", "--region", "eu-west-1",
		"--kms-key-id", "arn:aws:kms:eu-west-1:111122223333:key/backup",
		"--timeout", "30m0s", "--result", "/dev/termination-log",
	}
	if !slices.Equal(ctr.Args, want) {
		t.Fatalf("args\n%v\nwant\n%v", ctr.Args, want)
	}
	// No AWS setting at all: Pod Identity is the only credential.
	for _, e := range ctr.Env {
		if strings.HasPrefix(e.Name, "AWS_") {
			t.Fatalf("env %s", e.Name)
		}
	}
	if len(ctr.Env) != 1 || ctr.Env[0].ValueFrom.FieldRef.FieldPath != "metadata.namespace" {
		t.Fatalf("env %+v", ctr.Env)
	}
	if ctr.Resources.Limits.Memory().String() != "128Mi" {
		t.Fatalf("memory limit %s", ctr.Resources.Limits.Memory())
	}
	if ev := <-rec.Events; !strings.Contains(ev, "BackupScheduled") || !strings.Contains(ev, "s3://aerol-backups-eu-west-1/cells/aerolvm-system/") {
		t.Fatalf("event %q", ev)
	}
	cond := meta.FindStatusCondition(c.Status.Conditions, CondBackup)
	if cond == nil || cond.Status != metav1.ConditionUnknown || cond.Reason != "NoRunYet" || c.Status.Backup == nil || c.Status.Backup.CronJob != "prod-backup" {
		t.Fatalf("condition %+v, status %+v", cond, c.Status.Backup)
	}
}

// A changed spec reaches the CronJob; a named ServiceAccount and suspend
// too. Unset backup deletes it and the status.
func TestBackupFollowsTheSpec(t *testing.T) {
	r, cl, _ := backupRig(t, backupCell())
	syncCell(t, r)
	var c v1.AerolCluster
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	c.Spec.Backup.Schedule, c.Spec.Backup.ServiceAccount, c.Spec.Backup.Suspend = "0 * * * *", "cell-writer", true
	if err := cl.Update(context.Background(), &c); err != nil {
		t.Fatal(err)
	}
	syncCell(t, r)
	cj := backupCronJob(t, cl)
	if cj.Spec.Schedule != "0 * * * *" || !*cj.Spec.Suspend || cj.Spec.JobTemplate.Spec.Template.Spec.ServiceAccountName != "cell-writer" {
		t.Fatalf("not updated: %+v", cj.Spec)
	}
	// The same spec again: no write, even with the defaults the API server
	// fills in.
	cj.Spec.JobTemplate.Spec.Template.Spec.DNSPolicy = corev1.DNSClusterFirst
	cj.Spec.JobTemplate.Spec.Template.Spec.SchedulerName = corev1.DefaultSchedulerName
	if err := cl.Update(context.Background(), cj); err != nil {
		t.Fatal(err)
	}
	rv := backupCronJob(t, cl).ResourceVersion
	syncCell(t, r)
	if backupCronJob(t, cl).ResourceVersion != rv {
		t.Fatal("an unchanged CronJob was written")
	}
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	c.Spec.Backup = nil
	if err := cl.Update(context.Background(), &c); err != nil {
		t.Fatal(err)
	}
	got := syncCell(t, r)
	if backupCronJob(t, cl) != nil || got.Status.Backup != nil || meta.FindStatusCondition(got.Status.Conditions, CondBackup) != nil {
		t.Fatalf("left %+v, %+v", got.Status.Backup, got.Status.Conditions)
	}
	if backupSince.DeleteLabelValues(testNS, "prod") || backupLastRunFailed.DeleteLabelValues(testNS, "prod") || backupNotSupported.DeleteLabelValues(testNS, "prod") {
		t.Fatal("backup series left")
	}
}

func TestBackupHeld(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*v1.AerolCluster)
		want string
	}{
		{"remote", func(c *v1.AerolCluster) {
			c.Spec.Orchestrator = &v1.OrchestratorSpec{Remote: &v1.RemoteOrchestratorSpec{APIURL: "https://api.example"}}
		}, "orchestrator.remote"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A CronJob made before the hold is deleted by it.
			r, cl, _ := backupRig(t, backupCell())
			syncCell(t, r)
			var c v1.AerolCluster
			if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
				t.Fatal(err)
			}
			c.Status.Backup.Since = nil
			tc.edit(&c)
			if err := cl.Update(context.Background(), &c); err != nil {
				t.Fatal(err)
			}
			// Update gives back the stored status: edit it again for the
			// status write.
			c.Status.Backup.Since = nil
			tc.edit(&c)
			if err := cl.Status().Update(context.Background(), &c); err != nil {
				t.Fatal(err)
			}
			got := syncCell(t, r)
			cond := meta.FindStatusCondition(got.Status.Conditions, CondBackup)
			if backupCronJob(t, cl) != nil || cond == nil || cond.Reason != "Held" || !strings.Contains(cond.Message, tc.want) {
				t.Fatalf("condition %+v", cond)
			}
			// The stale alert counts from the hold.
			if got.Status.Backup.Since == nil || !got.Status.Backup.Since.Time.Equal(backupNow) || gauge(backupSince.WithLabelValues(testNS, "prod")) != float64(backupNow.Unix()) {
				t.Fatalf("since %v", got.Status.Backup.Since)
			}
		})
	}
	// No version gate: a cell whose nodes run an older release, or have not
	// said which yet, gets its schedule. What its servers answer decides
	// (TestBackupNotSupported).
	for _, v := range [][2]string{{"v0.7.14", "v0.7.14"}, {"v0.8.0", ""}, {"dev", "dev"}} {
		c := backupCell()
		c.Spec.Version, c.Status.Version = v[0], v[1]
		if why := backupHeld(c); why != "" {
			t.Fatalf("%v: %s", v, why)
		}
	}
	// No server template: held, not an error.
	r, cl, _ := backupRig(t, backupCell())
	r.Templates = ""
	got := syncCell(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondBackup); backupCronJob(t, cl) != nil || cond == nil || !strings.Contains(cond.Message, "no server pod template") {
		t.Fatalf("condition %+v", cond)
	}
}

// A CronJob of that name the cell does not own is left alone.
// A shared operator holds no CronJob or Job rights: syncBackup reads
// neither for its cells, so no cluster-wide informer starts that the API
// server would refuse (a cache read would wait on it for good). A trial
// that asks for backups is held; one that does not gets nothing.
func TestBackupSharedOperatorReadsNoCronJob(t *testing.T) {
	ctx := context.Background()
	var reads []string
	noRights := interceptor.Funcs{
		Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			switch obj.(type) {
			case *batchv1.CronJob, *batchv1.Job:
				reads = append(reads, "get "+key.Name)
				return apierrors.NewForbidden(batchv1.Resource("cronjobs"), key.Name, errors.New("no rights"))
			}
			return cl.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, cl client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			switch list.(type) {
			case *batchv1.CronJobList, *batchv1.JobList:
				reads = append(reads, "list")
				return apierrors.NewForbidden(batchv1.Resource("jobs"), "", errors.New("no rights"))
			}
			return cl.List(ctx, list, opts...)
		},
	}
	for _, asks := range []bool{false, true} {
		c := backupCell()
		if !asks {
			c.Spec.Backup = nil
		}
		cl := newFakeClientWith(t, noRights, c, templates(t))
		r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(20), Now: fixedClock(backupNow), TrialsOnly: true}
		reads = nil
		if err := r.syncBackup(ctx, c); err != nil || len(reads) != 0 {
			t.Fatalf("asks %v: syncBackup = %v, reads %v; want no CronJob or Job read", asks, err, reads)
		}
		cond := meta.FindStatusCondition(c.Status.Conditions, CondBackup)
		switch {
		case asks && (cond == nil || cond.Reason != "Held" || !strings.Contains(cond.Message, "shared trial operator") || c.Status.Backup == nil || c.Status.Backup.Since == nil):
			t.Fatalf("a trial asking for backups: condition %+v, status %+v; want held", cond, c.Status.Backup)
		case !asks && (cond != nil || c.Status.Backup != nil):
			t.Fatalf("a trial not asking: condition %+v, status %+v; want none", cond, c.Status.Backup)
		}
	}
}

func TestBackupNameTaken(t *testing.T) {
	other := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: "prod-backup", Namespace: testNS}, Spec: batchv1.CronJobSpec{Schedule: "1 1 * * *"}}
	r, cl, _ := backupRig(t, backupCell(), other)
	got := syncCell(t, r)
	if cj := backupCronJob(t, cl); cj == nil || cj.Spec.Schedule != "1 1 * * *" {
		t.Fatalf("someone else's CronJob changed: %+v", cj)
	}
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondBackup); cond == nil || cond.Reason != "NameTaken" {
		t.Fatalf("condition %+v", cond)
	}
	// Unset, it is still not deleted.
	var c v1.AerolCluster
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	c.Spec.Backup = nil
	if err := cl.Update(context.Background(), &c); err != nil {
		t.Fatal(err)
	}
	syncCell(t, r)
	if backupCronJob(t, cl) == nil {
		t.Fatal("someone else's CronJob deleted")
	}
}

// backupRun is Kubernetes running one of the CronJob's Jobs to its end,
// with msg as its pod's termination message.
func backupRun(t *testing.T, cl client.Client, name string, ok bool, at time.Time, msg string) {
	t.Helper()
	ctx := context.Background()
	cj := backupCronJob(t, cl)
	if cj.UID == "" {
		cj.UID = "uid-cronjob"
		if err := cl.Update(ctx, cj); err != nil {
			t.Fatal(err)
		}
	}
	j := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNS, UID: types.UID("uid-" + name), Labels: cj.Spec.JobTemplate.Labels,
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "CronJob", Name: cj.Name, UID: cj.UID, Controller: ptr(true)}}}}
	if err := cl.Create(ctx, j); err != nil {
		t.Fatal(err)
	}
	cond, code := batchv1.JobComplete, int32(0)
	j.Status.Succeeded = 1
	if !ok {
		cond, code = batchv1.JobFailed, 1
		j.Status.Succeeded, j.Status.Failed = 0, 1
	}
	j.Status.Conditions = []batchv1.JobCondition{{Type: cond, Status: corev1.ConditionTrue, LastTransitionTime: metav1.NewTime(at), Reason: "BackoffLimitExceeded"}}
	if err := cl.Status().Update(ctx, j); err != nil {
		t.Fatal(err)
	}
	labels := map[string]string{batchv1.JobNameLabel: name}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name + "-x", Namespace: testNS, Labels: labels,
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: name, UID: j.UID, Controller: ptr(true)}}},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: backupContainer,
			State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: code, Message: msg}}}}},
	}
	if err := cl.Create(ctx, pod); err != nil {
		t.Fatal(err)
	}
}

func TestBackupReadsItsRuns(t *testing.T) {
	r, cl, rec := backupRig(t, backupCell())
	syncCell(t, r)
	<-rec.Events
	t0 := backupNow.Add(-30 * time.Minute)
	backupRun(t, cl, "prod-backup-1", true, t0, `{"node":"prod-server-0","bucket":"b","key":"cells/aerolvm-system/20261229T173000Z-prod-server-0.tar.gz","sha256":"`+strings.Repeat("ab", 32)+`","bytes":1234,"parts":1,"raft_index":42,"raft_term":3}`)
	c := syncCell(t, r)
	ok := c.Status.Backup.LastSuccess
	if ok == nil || ok.Job != "prod-backup-1" || ok.Key != "cells/aerolvm-system/20261229T173000Z-prod-server-0.tar.gz" || ok.SHA256 != strings.Repeat("ab", 32) ||
		ok.Bytes != 1234 || ok.Node != "prod-server-0" || ok.RaftIndex != 42 || !ok.Finished.Time.Equal(t0) {
		t.Fatalf("last success %+v", ok)
	}
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondBackup); cond.Status != metav1.ConditionTrue || !strings.Contains(cond.Message, "s3://aerol-backups-eu-west-1/cells/aerolvm-system/") {
		t.Fatalf("condition %+v", cond)
	}
	if gauge(backupLastSuccess.WithLabelValues(testNS, "prod")) != float64(t0.Unix()) || gauge(backupLastRunFailed.WithLabelValues(testNS, "prod")) != 0 {
		t.Fatal("metrics after a success")
	}

	// A failure after it: the status, a Warning once, the metric.
	t1 := t0.Add(15 * time.Minute)
	backupRun(t, cl, "prod-backup-2", false, t1, `{"error":"no server sent a backup (prod-server-0: 409 Conflict: busy)"}`)
	c = syncCell(t, r)
	bad := c.Status.Backup.LastFailure
	if bad == nil || bad.Job != "prod-backup-2" || bad.Message != "no server sent a backup (prod-server-0: 409 Conflict: busy)" || c.Status.Backup.LastSuccess.Job != "prod-backup-1" {
		t.Fatalf("status %+v %+v", c.Status.Backup.LastSuccess, bad)
	}
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondBackup); cond.Status != metav1.ConditionFalse || cond.Reason != "Failed" {
		t.Fatalf("condition %+v", cond)
	}
	if ev := <-rec.Events; !strings.Contains(ev, "Warning BackupFailed the backup job prod-backup-2 stored nothing: no server sent a backup") {
		t.Fatalf("event %q", ev)
	}
	if gauge(backupLastRunFailed.WithLabelValues(testNS, "prod")) != 1 {
		t.Fatal("the failed flag")
	}
	syncCell(t, r)
	select {
	case ev := <-rec.Events:
		t.Fatalf("a second event for the same failure: %q", ev)
	default:
	}

	// A run that died with no message of its own, and one that is not the
	// CronJob's: the first is read with the Job's reason, the second not.
	t2 := t1.Add(15 * time.Minute)
	backupRun(t, cl, "prod-backup-3", false, t2, "")
	stray := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "stray", Namespace: testNS, Labels: map[string]string{LabelCluster: "prod", LabelComponent: componentBackup}},
		Status: batchv1.JobStatus{Succeeded: 1, CompletionTime: ptr(metav1.NewTime(t2.Add(time.Minute)))}}
	if err := cl.Create(context.Background(), stray); err != nil {
		t.Fatal(err)
	}
	c = syncCell(t, r)
	if c.Status.Backup.LastFailure.Message != "the job ended with no message: BackoffLimitExceeded" || c.Status.Backup.LastSuccess.Job != "prod-backup-1" {
		t.Fatalf("status %+v %+v", c.Status.Backup.LastFailure, c.Status.Backup.LastSuccess)
	}

	// A success after the failures clears the flag.
	backupRun(t, cl, "prod-backup-4", true, t2.Add(15*time.Minute), "not json")
	c = syncCell(t, r)
	if c.Status.Backup.LastSuccess.Job != "prod-backup-4" || c.Status.Backup.LastSuccess.Key != "" || gauge(backupLastRunFailed.WithLabelValues(testNS, "prod")) != 0 {
		t.Fatalf("status %+v", c.Status.Backup.LastSuccess)
	}
	if cond := meta.FindStatusCondition(c.Status.Conditions, CondBackup); cond.Status != metav1.ConditionTrue {
		t.Fatalf("condition %+v", cond)
	}
	forgetBackup(types.NamespacedName{Namespace: testNS, Name: "prod"})
}

// No release gate: a cell whose servers run an older release gets its
// schedule, and what the servers answer decides. A run that found no
// backup route (backup-push exit 3, not_supported) is BackupNotSupported,
// not a failure; one whose image had no backup-push says so; the first
// run after the upgrade stores a backup.
func TestBackupNotSupported(t *testing.T) {
	c := backupCell()
	c.Spec.Version, c.Status.Version = "v0.8.0", "v0.8.0"
	r, cl, rec := backupRig(t, c)
	syncCell(t, r)
	if backupCronJob(t, cl) == nil {
		t.Fatal("no schedule for a cell on an older release")
	}
	<-rec.Events
	t0 := backupNow.Add(-45 * time.Minute)
	backupRun(t, cl, "prod-backup-1", false, t0, `{"error":"no server has the backup route yet: prod-server-0 answered 404 or 405 to the backup route, so they run a release without online backup; upgrade them (prod-server-0: no backup route: 404 Not Found: 404 page not found)","not_supported":true,"servers":["prod-server-0"]}`)
	got := syncCell(t, r)
	cond := meta.FindStatusCondition(got.Status.Conditions, CondBackup)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != "BackupNotSupported" ||
		cond.Message != "prod-server-0 answered 404 or 405 to the backup route: a release without online backup runs there; upgrade the servers. The next run asks again" {
		t.Fatalf("condition %+v", cond)
	}
	if f := got.Status.Backup.LastFailure; f == nil || !slices.Equal(f.NotSupported, []string{"prod-server-0"}) {
		t.Fatalf("last failure %+v", f)
	}
	if gauge(backupNotSupported.WithLabelValues(testNS, "prod")) != 1 || gauge(backupLastRunFailed.WithLabelValues(testNS, "prod")) != 0 {
		t.Fatal("metrics: not supported is not a failed run")
	}
	if ev := <-rec.Events; !strings.Contains(ev, "Warning BackupNotSupported the backup job prod-backup-1 stored nothing: prod-server-0 answered 404 or 405") {
		t.Fatalf("event %q", ev)
	}

	// An image without backup-push: its daemon's log, not a result.
	t1 := t0.Add(15 * time.Minute)
	backupRun(t, cl, "prod-backup-2", false, t1, `{"level":"ERROR","msg":"open store: read-only file system"}`+"\n")
	got = syncCell(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondBackup); cond.Reason != "Failed" || !strings.Contains(cond.Message, "the run wrote no result (exit code 1): either its image has no backup-push") || !strings.Contains(cond.Message, "read-only file system") {
		t.Fatalf("condition %+v", cond)
	}
	if gauge(backupNotSupported.WithLabelValues(testNS, "prod")) != 0 || gauge(backupLastRunFailed.WithLabelValues(testNS, "prod")) != 1 {
		t.Fatal("metrics after a run with no result")
	}
	<-rec.Events

	// The servers are upgraded: the next run stores a backup.
	backupRun(t, cl, "prod-backup-3", true, t1.Add(15*time.Minute), `{"node":"prod-server-0","key":"cells/aerolvm-system/20261229T180000Z-prod-server-0.tar.gz"}`)
	got = syncCell(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondBackup); cond.Status != metav1.ConditionTrue || cond.Reason != "Stored" {
		t.Fatalf("condition %+v", cond)
	}
	if gauge(backupNotSupported.WithLabelValues(testNS, "prod")) != 0 || gauge(backupLastRunFailed.WithLabelValues(testNS, "prod")) != 0 {
		t.Fatal("metrics after a stored backup")
	}
	forgetBackup(types.NamespacedName{Namespace: testNS, Name: "prod"})
	if backupNotSupported.DeleteLabelValues(testNS, "prod") {
		t.Fatal("the not-supported series was left")
	}
}

// The Kubernetes API failing: syncBackup says so, and the caller goes on.
func TestBackupAPIFailures(t *testing.T) {
	boom := errors.New("api down")
	for _, tc := range []struct {
		name  string
		funcs interceptor.Funcs
	}{
		{"get", interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*batchv1.CronJob); ok {
				return boom
			}
			return c.Get(ctx, key, obj, opts...)
		}}},
		{"create", interceptor.Funcs{Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, ok := obj.(*batchv1.CronJob); ok {
				return boom
			}
			return c.Create(ctx, obj, opts...)
		}}},
		{"list jobs", interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*batchv1.JobList); ok {
				return boom
			}
			return c.List(ctx, list, opts...)
		}}},
		{"templates", interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok {
				return boom
			}
			return c.Get(ctx, key, obj, opts...)
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := backupCell()
			cl := newFakeClientWith(t, tc.funcs, c, templates(t))
			r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Templates: "aerolvm-pod-templates", Now: fixedClock(backupNow)}
			if err := r.syncBackup(context.Background(), c); !errors.Is(err, boom) {
				t.Fatalf("err %v", err)
			}
		})
	}
	// Update and the pods' list fail the same way.
	r, cl, _ := backupRig(t, backupCell())
	syncCell(t, r)
	backupRun(t, cl, "prod-backup-1", true, backupNow, "{}")
	for name, funcs := range map[string]interceptor.Funcs{
		"update": {Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if _, ok := obj.(*batchv1.CronJob); ok {
				return boom
			}
			return c.Update(ctx, obj, opts...)
		}},
		"list pods": {List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*corev1.PodList); ok {
				return boom
			}
			return c.List(ctx, list, opts...)
		}},
	} {
		var c v1.AerolCluster
		if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
			t.Fatal(err)
		}
		if name == "update" {
			c.Spec.Backup.Schedule = "5 * * * *"
		}
		var objs []client.Object
		for _, l := range []client.ObjectList{&batchv1.CronJobList{}, &batchv1.JobList{}, &corev1.PodList{}} {
			if err := cl.List(context.Background(), l); err != nil {
				t.Fatal(err)
			}
			items, _ := meta.ExtractList(l)
			for _, o := range items {
				objs = append(objs, o.(client.Object))
			}
		}
		fc := newFakeClientWith(t, funcs, append(objs, &c, templates(t))...)
		r2 := &ClusterReconciler{Client: fc, Scheme: fc.Scheme(), Templates: "aerolvm-pod-templates", Now: fixedClock(backupNow)}
		if err := r2.syncBackup(context.Background(), &c); !errors.Is(err, boom) {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

// The reconcile makes the CronJob on a running cell, and a failure to
// keep it stops nothing else.
func TestReconcileKeepsTheBackupSchedule(t *testing.T) {
	c := backupCell()
	r, _, cl := clusterRig(t, c, templates(t))
	r.Templates = "aerolvm-pod-templates"
	got := reconcileCluster(t, r)
	if backupCronJob(t, cl) == nil || got.Status.Backup == nil {
		t.Fatalf("no schedule: %+v", got.Status.Backup)
	}
	forgetBackup(types.NamespacedName{Namespace: testNS, Name: "prod"})
}

func TestBackupJobEnd(t *testing.T) {
	at := metav1.NewTime(backupNow)
	if got, ok := backupJobEnd(&batchv1.Job{Status: batchv1.JobStatus{CompletionTime: &at}}); !ok || !got.Equal(backupNow) {
		t.Fatalf("completion time: %v %v", got, ok)
	}
	if _, ok := backupJobEnd(&batchv1.Job{}); ok {
		t.Fatal("a running Job ended")
	}
	if jobFailReason(&batchv1.Job{}) != "none" || truncate("abcdef", 3) != "abc…" || truncate("ab", 3) != "ab" {
		t.Fatal("helpers")
	}
}

// gauge reads one gauge.
func gauge(g prometheus.Gauge) float64 {
	var m dto.Metric
	_ = g.Write(&m)
	return m.GetGauge().GetValue()
}

// A deleted cell, or one a shared operator lets go of, takes its backup
// series with it (forgetCell), so AerolVMBackupStale stops for it.
func TestForgetCellDropsTheBackupSeries(t *testing.T) {
	key := types.NamespacedName{Namespace: testNS, Name: "gone"}
	series := map[string]*prometheus.GaugeVec{
		"since": backupSince, "last success": backupLastSuccess,
		"last run failed": backupLastRunFailed, "not supported": backupNotSupported,
	}
	for _, g := range series {
		g.WithLabelValues(key.Namespace, key.Name).Set(1)
	}
	(&ClusterReconciler{}).forgetCell(key)
	for name, g := range series {
		if g.DeleteLabelValues(key.Namespace, key.Name) {
			t.Errorf("the %s series of a forgotten cell is still there", name)
		}
	}
}

// A trial that stops asking for backups loses its backup series too, or
// the old since series would keep AerolVMBackupStale firing for a cell
// that asks for none (#2670 review r3, B3).
func TestBackupSharedOperatorForgetsADroppedAsk(t *testing.T) {
	ctx := context.Background()
	c := backupCell()
	t.Cleanup(func() { forgetBackup(types.NamespacedName{Namespace: c.Namespace, Name: c.Name}) })
	cl := newFakeClient(t, c, templates(t))
	r := &ClusterReconciler{Client: cl, Scheme: cl.Scheme(), Recorder: record.NewFakeRecorder(20), Now: fixedClock(backupNow), TrialsOnly: true}
	if err := r.syncBackup(ctx, c); err != nil {
		t.Fatal(err)
	}
	if got := gauge(backupSince.WithLabelValues(c.Namespace, c.Name)); got != float64(backupNow.Unix()) {
		t.Fatalf("a held trial's since series = %v, want %d", got, backupNow.Unix())
	}
	c.Spec.Backup = nil
	if err := r.syncBackup(ctx, c); err != nil {
		t.Fatal(err)
	}
	if backupSince.DeleteLabelValues(c.Namespace, c.Name) {
		t.Fatal("the since series is still there: AerolVMBackupStale would fire for a cell that asks for no backups")
	}
	if c.Status.Backup != nil || meta.FindStatusCondition(c.Status.Conditions, CondBackup) != nil {
		t.Fatalf("status %+v, conditions %+v; want neither", c.Status.Backup, c.Status.Conditions)
	}
}
