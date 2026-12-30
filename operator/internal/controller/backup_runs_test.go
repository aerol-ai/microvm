package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// Only the CronJob's own Jobs, and only each Job's own pods, are read:
// the labels are anyone's who may make a Job or a pod in the namespace,
// and so is a controller reference to some other owner.
func TestBackupReadsOnlyItsOwnRuns(t *testing.T) {
	r, cl, _ := backupRig(t, backupCell())
	syncCell(t, r)
	defer forgetBackup(types.NamespacedName{Namespace: testNS, Name: "prod"})
	t0 := backupNow.Add(-30 * time.Minute)
	backupRun(t, cl, "prod-backup-1", true, t0, `{"node":"prod-server-0","key":"cells/aerolvm-system/real.tar.gz"}`)
	ctx := context.Background()
	cj := backupCronJob(t, cl)

	// A Job with the backup labels, newer, controlled by another CronJob.
	other := &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: "prod-backup-forged", Namespace: testNS, UID: "uid-forged", Labels: cj.Spec.JobTemplate.Labels,
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "CronJob", Name: "other", UID: "uid-other-cronjob", Controller: ptr(true)}}}}
	if err := cl.Create(ctx, other); err != nil {
		t.Fatal(err)
	}
	other.Status.Succeeded = 1
	other.Status.Conditions = []batchv1.JobCondition{{Type: batchv1.JobComplete, Status: corev1.ConditionTrue, LastTransitionTime: metav1.NewTime(t0.Add(10 * time.Minute))}}
	if err := cl.Status().Update(ctx, other); err != nil {
		t.Fatal(err)
	}
	// A newer pod of the real Job's name, controlled by something else,
	// with a message of its own.
	forged := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "prod-backup-1-forged", Namespace: testNS, Labels: map[string]string{batchv1.JobNameLabel: "prod-backup-1"},
			CreationTimestamp: metav1.NewTime(t0.Add(time.Minute)),
			OwnerReferences:   []metav1.OwnerReference{{APIVersion: "batch/v1", Kind: "Job", Name: "prod-backup-1", UID: "uid-not-the-job", Controller: ptr(true)}}},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{Name: backupContainer,
			State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Message: `{"node":"prod-server-0","key":"cells/aerolvm-system/forged.tar.gz"}`}}}}},
	}
	if err := cl.Create(ctx, forged); err != nil {
		t.Fatal(err)
	}
	c := syncCell(t, r)
	if ok := c.Status.Backup.LastSuccess; ok == nil || ok.Job != "prod-backup-1" || ok.Key != "cells/aerolvm-system/real.tar.gz" || !ok.Finished.Time.Equal(t0) {
		t.Fatalf("last success %+v", ok)
	}
	if gauge(backupLastSuccess.WithLabelValues(testNS, "prod")) != float64(t0.Unix()) {
		t.Fatal("the metric took another owner's run")
	}
}

// A run read once is never replaced by an older one: a Job the CronJob
// still keeps can be older than the newest run read, when the newer Job
// was deleted.
func TestBackupKeepsTheNewestRunRead(t *testing.T) {
	r, cl, rec := backupRig(t, backupCell())
	syncCell(t, r)
	<-rec.Events
	defer forgetBackup(types.NamespacedName{Namespace: testNS, Name: "prod"})
	t0 := backupNow.Add(-time.Hour)
	ctx := context.Background()
	var c v1.AerolCluster
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
		t.Fatal(err)
	}
	newer := metav1.NewTime(t0.Add(30 * time.Minute))
	c.Status.Backup.LastSuccess = &v1.BackupRun{Job: "prod-backup-gone-ok", Finished: newer, Key: "cells/aerolvm-system/newer.tar.gz"}
	c.Status.Backup.LastFailure = &v1.BackupRun{Job: "prod-backup-gone-bad", Finished: metav1.NewTime(t0.Add(20 * time.Minute)), Message: "newer failure"}
	if err := cl.Status().Update(ctx, &c); err != nil {
		t.Fatal(err)
	}
	backupRun(t, cl, "prod-backup-1", true, t0, `{"key":"cells/aerolvm-system/older.tar.gz"}`)
	backupRun(t, cl, "prod-backup-2", false, t0.Add(10*time.Minute), `{"error":"older failure"}`)
	got := syncCell(t, r)
	if s := got.Status.Backup.LastSuccess; s.Job != "prod-backup-gone-ok" || !s.Finished.Equal(&newer) {
		t.Fatalf("last success %+v", s)
	}
	if f := got.Status.Backup.LastFailure; f.Job != "prod-backup-gone-bad" || f.Message != "newer failure" {
		t.Fatalf("last failure %+v", f)
	}
	select {
	case ev := <-rec.Events:
		t.Fatalf("an event for an older run: %q", ev)
	default:
	}
}

// A held schedule pages as stale from when the hold began, however many
// passes keep it held.
func TestBackupHoldKeepsItsStart(t *testing.T) {
	c := backupCell()
	c.Spec.Orchestrator = &v1.OrchestratorSpec{Remote: &v1.RemoteOrchestratorSpec{APIURL: "https://api.example"}}
	r, _, _ := backupRig(t, c)
	defer forgetBackup(types.NamespacedName{Namespace: testNS, Name: "prod"})
	got := syncCell(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondBackup); cond == nil || cond.Reason != "Held" {
		t.Fatalf("condition %+v", cond)
	}
	for _, later := range []time.Duration{time.Hour, 3 * time.Hour} {
		r.Now = fixedClock(backupNow.Add(later))
		got = syncCell(t, r)
		if since := got.Status.Backup.Since; since == nil || !since.Time.Equal(backupNow) || gauge(backupSince.WithLabelValues(testNS, "prod")) != float64(backupNow.Unix()) {
			t.Fatalf("%v later: since %v", later, since)
		}
	}
}

// A pass that ends before syncBackup still reads the finished runs into
// the metrics, and only into them: a backup stored while the spec is
// refused does not page AerolVMBackupStale, a failed one still counts,
// and the status and the events wait for the next full pass.
func TestReconcileReadsBackupRunsOnAnEarlyReturn(t *testing.T) {
	c := backupCell()
	r, _, cl := clusterRig(t, c, templates(t))
	r.Templates = "aerolvm-pod-templates"
	rec := record.NewFakeRecorder(100)
	r.Recorder = rec
	defer forgetBackup(types.NamespacedName{Namespace: testNS, Name: "prod"})
	reconcileCluster(t, r)
	if backupCronJob(t, cl) == nil {
		t.Fatal("no schedule")
	}
	ctx := context.Background()
	setZones := func(zones []string) {
		t.Helper()
		var c v1.AerolCluster
		if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod"}, &c); err != nil {
			t.Fatal(err)
		}
		c.Spec.Zones = zones
		if err := cl.Update(ctx, &c); err != nil {
			t.Fatal(err)
		}
	}
	zones := testCluster().Spec.Zones
	setZones(nil)
	t0 := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	backupRun(t, cl, "prod-backup-1", true, t0, `{"node":"prod-server-0","key":"cells/aerolvm-system/a.tar.gz"}`)
	got := reconcileCluster(t, r)
	if cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused); cond == nil || cond.Status != metav1.ConditionTrue {
		t.Fatalf("not refused: %+v", got.Status.Conditions)
	}
	if gauge(backupLastSuccess.WithLabelValues(testNS, "prod")) != float64(t0.Unix()) {
		t.Fatal("a backup stored during the refusal is not in the metric")
	}
	if got.Status.Backup != nil && got.Status.Backup.LastSuccess != nil {
		t.Fatalf("the refused pass wrote the backup status: %+v", got.Status.Backup.LastSuccess)
	}

	t1 := t0.Add(5 * time.Minute)
	backupRun(t, cl, "prod-backup-2", false, t1, `{"error":"no server sent a backup (prod-server-0: 409 Conflict: busy)"}`)
	reconcileCluster(t, r)
	if gauge(backupLastRunFailed.WithLabelValues(testNS, "prod")) != 1 {
		t.Fatal("a failed run during the refusal is not in the metric")
	}
	for len(rec.Events) > 0 {
		if ev := <-rec.Events; strings.Contains(ev, "BackupFailed") {
			t.Fatalf("the refused pass sent %q", ev)
		}
	}

	// The spec is fixed: the full pass writes the status, and the event
	// goes out once.
	setZones(zones)
	got = reconcileCluster(t, r)
	if s, f := got.Status.Backup.LastSuccess, got.Status.Backup.LastFailure; s == nil || s.Job != "prod-backup-1" || f == nil || f.Job != "prod-backup-2" {
		t.Fatalf("status after the fix %+v %+v", s, f)
	}
	failed := 0
	for len(rec.Events) > 0 {
		if strings.Contains(<-rec.Events, "Warning BackupFailed the backup job prod-backup-2") {
			failed++
		}
	}
	if failed != 1 {
		t.Fatalf("%d BackupFailed events, want 1", failed)
	}
}

// observeBackup reads nothing for a cell with no schedule of its own.
func TestObserveBackupNeedsItsOwnSchedule(t *testing.T) {
	key := types.NamespacedName{Namespace: testNS, Name: "prod"}
	defer forgetBackup(key)
	for name, setup := range map[string]func(*testing.T) (*ClusterReconciler, *v1.AerolCluster){
		"no spec.backup": func(t *testing.T) (*ClusterReconciler, *v1.AerolCluster) {
			c := backupCell()
			c.Spec.Backup = nil
			r, _, _ := backupRig(t, c)
			return r, c
		},
		"held": func(t *testing.T) (*ClusterReconciler, *v1.AerolCluster) {
			c := backupCell()
			c.Spec.Orchestrator = &v1.OrchestratorSpec{Remote: &v1.RemoteOrchestratorSpec{APIURL: "https://api.example"}}
			r, _, _ := backupRig(t, c)
			return r, c
		},
		"no CronJob": func(t *testing.T) (*ClusterReconciler, *v1.AerolCluster) {
			c := backupCell()
			r, _, _ := backupRig(t, c)
			return r, c
		},
		"someone else's CronJob": func(t *testing.T) (*ClusterReconciler, *v1.AerolCluster) {
			c := backupCell()
			other := &batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Name: "prod-backup", Namespace: testNS}, Spec: batchv1.CronJobSpec{Schedule: "1 1 * * *"}}
			r, _, _ := backupRig(t, c, other)
			return r, c
		},
	} {
		forgetBackup(key)
		r, c := setup(t)
		r.observeBackup(context.Background(), c)
		if backupLastRunFailed.DeleteLabelValues(testNS, "prod") || backupSince.DeleteLabelValues(testNS, "prod") {
			t.Errorf("%s: metrics were set", name)
		}
	}
}

// A run killed before its end (out of memory here) wrote no result: the
// message says how its container ended, then its log.
func TestBackupKilledRunSaysHowItEnded(t *testing.T) {
	r, cl, _ := backupRig(t, backupCell())
	syncCell(t, r)
	defer forgetBackup(types.NamespacedName{Namespace: testNS, Name: "prod"})
	backupRun(t, cl, "prod-backup-1", false, backupNow.Add(-10*time.Minute), "sent part 3 of 9")
	ctx := context.Background()
	var pod corev1.Pod
	if err := cl.Get(ctx, types.NamespacedName{Namespace: testNS, Name: "prod-backup-1-x"}, &pod); err != nil {
		t.Fatal(err)
	}
	end := pod.Status.ContainerStatuses[0].State.Terminated
	end.ExitCode, end.Reason = 137, "OOMKilled"
	if err := cl.Status().Update(ctx, &pod); err != nil {
		t.Fatal(err)
	}
	got := syncCell(t, r).Status.Backup.LastFailure
	if want := "the run wrote no result (exit code 137, OOMKilled): "; got == nil || !strings.HasPrefix(got.Message, want) || !strings.HasSuffix(got.Message, "its log ends: sent part 3 of 9") {
		t.Fatalf("last failure %+v, want %q... and the log", got, want)
	}
}

// When the runs cannot be read on an early return, observeBackup leaves
// the metrics as they were, and the pass goes on.
func TestObserveBackupReadFails(t *testing.T) {
	key := types.NamespacedName{Namespace: testNS, Name: "prod"}
	r, cl, _ := backupRig(t, backupCell())
	syncCell(t, r)
	backupRun(t, cl, "prod-backup-1", true, backupNow.Add(-10*time.Minute), "{}")
	forgetBackup(key)
	defer forgetBackup(key)
	ctx := context.Background()
	var c v1.AerolCluster
	if err := cl.Get(ctx, key, &c); err != nil {
		t.Fatal(err)
	}
	objs := backupObjects(t, cl)
	fc := newFakeClientWith(t, interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
		if _, ok := list.(*batchv1.JobList); ok {
			return errors.New("api down")
		}
		return c.List(ctx, list, opts...)
	}}, append(objs, &c)...)
	r2 := &ClusterReconciler{Client: fc, Scheme: fc.Scheme(), Now: fixedClock(backupNow)}
	r2.observeBackup(ctx, &c)
	if backupLastSuccess.DeleteLabelValues(testNS, "prod") || backupLastRunFailed.DeleteLabelValues(testNS, "prod") {
		t.Fatal("metrics were set from runs that could not be read")
	}
}

// A shared trial operator holds no CronJob or Job rights. On it a read of
// one starts a cluster-wide informer the API server refuses, and the Get
// waits on its sync for good, holding a worker; trial cells return early
// every 1 to 5 s, so they would use up every worker. So observeBackup reads
// nothing there, though the cell asks for backups and a schedule and a
// finished run are there to read. The same objects on an operator of the
// cell's own are read, so the test does not pass for want of a run.
func TestObserveBackupReadsNothingOnASharedOperator(t *testing.T) {
	key := types.NamespacedName{Namespace: testNS, Name: "prod"}
	r, cl, _ := backupRig(t, backupCell())
	syncCell(t, r)
	backupRun(t, cl, "prod-backup-1", true, backupNow.Add(-10*time.Minute), "{}")
	forgetBackup(key)
	defer forgetBackup(key)
	ctx := context.Background()
	var c v1.AerolCluster
	if err := cl.Get(ctx, key, &c); err != nil {
		t.Fatal(err)
	}
	objs := backupObjects(t, cl)

	own := newFakeClientWith(t, interceptor.Funcs{}, append(objs, c.DeepCopy())...)
	(&ClusterReconciler{Client: own, Scheme: own.Scheme(), Now: fixedClock(backupNow)}).observeBackup(ctx, c.DeepCopy())
	if !backupLastSuccess.DeleteLabelValues(testNS, "prod") {
		t.Fatal("an operator of the cell's own did not read the stored run")
	}
	forgetBackup(key)

	refused := func(what string) error {
		t.Errorf("the shared trial operator read %s: on a real cluster this waits for good", what)
		return errors.New("forbidden")
	}
	shared := newFakeClientWith(t, interceptor.Funcs{
		Get: func(ctx context.Context, cw client.WithWatch, k client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			switch obj.(type) {
			case *batchv1.CronJob, *batchv1.Job:
				return refused(k.String())
			}
			return cw.Get(ctx, k, obj, opts...)
		},
		List: func(ctx context.Context, cw client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			switch list.(type) {
			case *batchv1.CronJobList, *batchv1.JobList, *corev1.PodList:
				return refused("a " + strings.TrimPrefix(fmt.Sprintf("%T", list), "*"))
			}
			return cw.List(ctx, list, opts...)
		},
	}, append(objs, c.DeepCopy())...)
	r2 := &ClusterReconciler{Client: shared, Scheme: shared.Scheme(), Now: fixedClock(backupNow), TrialsOnly: true}
	r2.observeBackup(ctx, &c)
	if backupLastSuccess.DeleteLabelValues(testNS, "prod") || backupLastRunFailed.DeleteLabelValues(testNS, "prod") {
		t.Error("the shared trial operator set backup metrics")
	}
}

// backupObjects is every CronJob, Job and pod cl holds, to seed another
// fake client with the same runs.
func backupObjects(t *testing.T, cl client.Client) []client.Object {
	t.Helper()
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
	return objs
}
