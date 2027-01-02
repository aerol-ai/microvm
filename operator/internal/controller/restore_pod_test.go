package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/restorewire"
)

// serverTemplate is the chart's server template, with what the restore
// pod must not take: a second container, a setup step, probes, a Secret in
// the environment, mounts it does not need.
func restoreTemplate(t *testing.T) corev1.PodTemplateSpec {
	t.Helper()
	tpl, err := ParsePodTemplate(templates(t).Data[TemplateServer])
	if err != nil {
		t.Fatal(err)
	}
	a := &tpl.Spec.Containers[0]
	a.Command, a.Args = []string{"/bin/bash", "-c"}, []string{"exec sandboxd"}
	a.Ports = []corev1.ContainerPort{{Name: "api", ContainerPort: 21212}}
	a.ReadinessProbe = &corev1.Probe{}
	a.SecurityContext = &corev1.SecurityContext{RunAsUser: ptr[int64](65532)}
	a.Env = append(a.Env, corev1.EnvVar{Name: "SB_DB_PATH", Value: "/var/lib/sandboxd/db/state.db"},
		corev1.EnvVar{Name: "SB_PAT_TOKEN", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "prod-admin"}, Key: "token"}}},
		corev1.EnvVar{Name: "SB_CELL_ID_KEY", Value: "k"})
	a.EnvFrom = []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "s"}}},
		{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "cm"}}}}
	a.VolumeMounts = append(a.VolumeMounts, corev1.VolumeMount{Name: "tmp", MountPath: "/tmp"}, corev1.VolumeMount{Name: "edge-cert", MountPath: "/etc/aerolvm/tls"})
	tpl.Spec.Volumes = append(tpl.Spec.Volumes, corev1.Volume{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		corev1.Volume{Name: "edge-cert", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "edge"}}})
	tpl.Spec.Containers = append(tpl.Spec.Containers, corev1.Container{Name: "edge", Image: "ghcr.io/aerol-ai/aerolvm-edge:v0.7.1"})
	tpl.Spec.InitContainers = []corev1.Container{{Name: "x", Image: "x"}}
	tpl.Spec.SecurityContext = &corev1.PodSecurityContext{RunAsUser: ptr[int64](65532), FSGroup: ptr[int64](65532)}
	tpl.Spec.AutomountServiceAccountToken = ptr(true)
	return tpl
}

func TestRestorePod(t *testing.T) {
	for _, tc := range []struct {
		name     string
		external bool
		logPVC   string
		volume   corev1.VolumeSource
	}{
		{name: "built-in CA", volume: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "backup"}}},
		{name: "external CA, a log claim, a CSI volume", external: true, logPVC: "raftlog-prod-server-0",
			volume: corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "s3.csi.aws.com"}}},
		{name: "an NFS volume", volume: corev1.VolumeSource{NFS: &corev1.NFSVolumeSource{Server: "nfs", Path: "/b"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := restoreCluster()
			c.Spec.Servers.RestoreFrom.Volume = v1.RawVolume(tc.volume)
			if tc.external {
				c.Spec.Security.ExternalCA = &v1.ExternalCASpec{IssuerRef: v1.IssuerRef{Kind: "ClusterIssuer", Name: "bank-ca"}}
				c.Spec.Servers.RestoreFrom.NodeCertSecret = "server-0-tls"
			}
			pod, err := restorePod(restoreTemplate(t), c, tc.logPVC, false)
			if err != nil {
				t.Fatal(err)
			}
			if pod.Name != "prod-restore-r1" || pod.Namespace != testNS || pod.Labels[LabelComponent] != componentRestore ||
				pod.Labels[LabelNode] != "" || pod.Labels[v1.AnnotationMaintenance] != "" || pod.Labels[LabelCluster] != "prod" {
				t.Fatalf("meta = %s/%s %v", pod.Namespace, pod.Name, pod.Labels)
			}
			s := pod.Spec
			if s.Hostname != "" || s.Subdomain != "" || s.RestartPolicy != corev1.RestartPolicyNever || *s.AutomountServiceAccountToken ||
				*s.EnableServiceLinks || len(s.InitContainers) != 0 || len(s.Containers) != 1 {
				t.Fatalf("spec = %+v", s)
			}
			// Server 0's zone: its claim binds where this pod runs.
			if got := s.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms[0].MatchExpressions; len(got) != 1 || got[0].Values[0] != "z-a" {
				t.Fatalf("zone = %+v", got)
			}
			ctr := s.Containers[0]
			want := "sandboxd restore --bootstrap --input /restore/backups/server-0.tar.gz --sha256 " + strings.Repeat("ab", 32) +
				" --cluster-id sha256:" + strings.Repeat("0", 64) + " --node-id prod-server-0 --advertise prod-server-0.prod-servers." + testNS + ".svc"
			if tc.external {
				want += " --node-tls /restore-tls"
			}
			if got := strings.Join(ctr.Command, " "); ctr.Name != restoreContainer || got != want || ctr.Args != nil {
				t.Fatalf("command = %s %q, want %q", ctr.Name, got, want)
			}
			if ctr.ReadinessProbe != nil || ctr.Ports != nil || ctr.TerminationMessagePolicy != corev1.TerminationMessageFallbackToLogsOnError {
				t.Fatalf("container = %+v", ctr)
			}
			if sc := ctr.SecurityContext; *sc.Privileged || *sc.AllowPrivilegeEscalation || !*sc.ReadOnlyRootFilesystem ||
				len(sc.Capabilities.Drop) != 1 || sc.Capabilities.Drop[0] != "ALL" || *sc.RunAsUser != 65532 {
				t.Fatalf("security = %+v", sc)
			}
			env := map[string]corev1.EnvVar{}
			for _, e := range ctr.Env {
				env[e.Name] = e
			}
			if _, ok := env["SB_PAT_TOKEN"]; ok || env["SB_CELL_ID_KEY"].Name != "" || env["SB_DB_PATH"].Value != "/var/lib/sandboxd/db/state.db" {
				t.Fatalf("env = %v", ctr.Env)
			}
			// From Stamp (nodeEnv), never set here: sandboxd refuses a
			// restore with no --advertise only where it is set (#2202),
			// so a Stamp that dropped it would lose that refusal quietly.
			if got := env["SB_UPGRADE_DRIVER"].Value; got != "operator" {
				t.Fatalf("SB_UPGRADE_DRIVER = %q, want operator", got)
			}
			if len(ctr.EnvFrom) != 1 || ctr.EnvFrom[0].ConfigMapRef == nil {
				t.Fatalf("envFrom = %+v", ctr.EnvFrom)
			}
			if got := env["SB_RAFT_WAL_DIR"].Value; (tc.logPVC != "") != (got == raftLogDir) {
				t.Fatalf("SB_RAFT_WAL_DIR = %q", got)
			}
			mounts := map[string]corev1.VolumeMount{}
			for _, m := range ctr.VolumeMounts {
				mounts[m.Name] = m
			}
			wantMounts := []string{EtcVolume, StateVolume, "tmp", restoreBackupVolume}
			if tc.logPVC != "" {
				wantMounts = append(wantMounts, RaftLogVolume)
			}
			if tc.external {
				wantMounts = append(wantMounts, restoreTLSVolume)
			}
			if len(mounts) != len(wantMounts) {
				t.Fatalf("mounts = %+v", ctr.VolumeMounts)
			}
			for _, m := range wantMounts {
				if _, ok := mounts[m]; !ok {
					t.Fatalf("no %s mount: %+v", m, ctr.VolumeMounts)
				}
			}
			if mounts[EtcVolume].SubPath != "etc" || mounts[StateVolume].SubPath != "state" ||
				!mounts[restoreBackupVolume].ReadOnly || mounts[restoreBackupVolume].MountPath != "/restore" {
				t.Fatalf("mounts = %+v", ctr.VolumeMounts)
			}
			vols := map[string]corev1.Volume{}
			for _, v := range s.Volumes {
				vols[v.Name] = v
			}
			// One per mount: etc and state share the one claim, as two
			// volumes. edge-cert and the rest are gone.
			if len(vols) != len(wantMounts) {
				t.Fatalf("volumes = %+v", s.Volumes)
			}
			if vols[StateVolume].PersistentVolumeClaim.ClaimName != "data-prod-server-0" {
				t.Fatalf("state = %+v", vols[StateVolume])
			}
			b := vols[restoreBackupVolume]
			switch {
			case b.PersistentVolumeClaim != nil && !b.PersistentVolumeClaim.ReadOnly,
				b.CSI != nil && !*b.CSI.ReadOnly:
				t.Fatalf("the backup is not read only: %+v", b)
			}
			if spec, _ := c.Spec.Servers.RestoreFrom.VolumeSource(); spec.PersistentVolumeClaim != nil && spec.PersistentVolumeClaim.ReadOnly {
				t.Fatal("the spec's volume was changed")
			}
			if tc.external {
				sec := vols[restoreTLSVolume].Secret
				if sec.SecretName != "server-0-tls" || len(sec.Items) != 3 || sec.Items[1].Path != "node.crt" || sec.Items[2].Path != "node.key" || *sec.DefaultMode != 0o400 {
					t.Fatalf("tls = %+v", sec)
				}
				if _, ok := vols[TLSVolume]; ok {
					t.Fatal("server 0's own certificate Secret is mounted")
				}
			}
		})
	}
	// A template with no agent.
	tpl := restoreTemplate(t)
	tpl.Spec.Containers[0].Name = "other"
	if _, err := restorePod(tpl, restoreCluster(), "", false); err == nil {
		t.Fatal("a template with no agent made a pod")
	}
}

// restoreRig is a cluster with servers.restoreFrom, the pod templates and
// a clock, and the restore started (pass 1).
func restoreRig(t *testing.T, c *v1.AerolCluster, objs ...client.Object) (*ClusterReconciler, *fakeAPI, client.Client, *time.Time) {
	t.Helper()
	r, api, cl := clusterRig(t, c, append([]client.Object{templates(t)}, objs...)...)
	r.Templates = "aerolvm-pod-templates"
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	r.Now = func() time.Time { return now }
	api.ready = false
	if c := reconcileCluster(t, r); c.Status.Restore == nil || c.Status.Restore.Phase != v1.RestorePhaseRestoring {
		t.Fatalf("pass 1: %+v", c.Status.Restore)
	}
	drain(r)
	return r, api, cl, &now
}

func restorePodOf(t *testing.T, cl client.Client) *corev1.Pod {
	t.Helper()
	var p corev1.Pod
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-restore-r1"}, &p); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		t.Fatal(err)
	}
	return &p
}

// endPod ends the restore pod as the kubelet would.
func endPod(t *testing.T, cl client.Client, phase corev1.PodPhase, exit int32, msg string, at time.Time) {
	t.Helper()
	p := restorePodOf(t, cl)
	p.Status.Phase = phase
	if phase == corev1.PodFailed || phase == corev1.PodSucceeded {
		p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: restoreContainer, State: corev1.ContainerState{
			Terminated: &corev1.ContainerStateTerminated{ExitCode: exit, Message: msg, FinishedAt: metav1.NewTime(at)}}}}
	}
	if err := cl.Status().Update(context.Background(), p); err != nil {
		t.Fatal(err)
	}
}

func restoreCond(c *v1.AerolCluster) *metav1.Condition {
	return meta.FindStatusCondition(c.Status.Conditions, CondRestore)
}

// The whole restore with the built-in CA: the claim and the pod, the pod's
// end, server 0, then the old servers' records, then the rest.
func TestRestoreFlow(t *testing.T) {
	c0 := restoreCluster()
	c0.Spec.Servers.LogStorage = &v1.StorageSpec{Size: resource.MustParse("5Gi")}
	r, api, cl, now := restoreRig(t, c0)

	c := reconcileCluster(t, r)
	var claim corev1.PersistentVolumeClaim
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "data-prod-server-0"}, &claim); err != nil ||
		claim.Annotations[AnnotationRestoreID] != "r1" || claim.Annotations[AnnotationLogClaim] != "raftlog-prod-server-0" {
		t.Fatalf("claim = %v %v", claim.Annotations, err)
	}
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "raftlog-prod-server-0"}, &claim); err != nil {
		t.Fatalf("log claim: %v", err)
	}
	pod := restorePodOf(t, cl)
	if pod == nil || !metav1.IsControlledBy(pod, c) || !slices.ContainsFunc(pod.Spec.Volumes, func(v corev1.Volume) bool {
		return v.Name == RaftLogVolume && v.PersistentVolumeClaim.ClaimName == "raftlog-prod-server-0"
	}) {
		t.Fatalf("pod = %+v", pod)
	}
	if cond := restoreCond(c); cond.Reason != ReasonRestoring || !strings.Contains(cond.Message, "prod-restore-r1") {
		t.Fatalf("condition = %+v", cond)
	}

	// Running: the pass waits.
	endPod(t, cl, corev1.PodRunning, 0, "", *now)
	c = reconcileCluster(t, r)
	if n := nodesByRole(t, cl); len(n) != 0 || !strings.Contains(restoreCond(c).Message, "Running") {
		t.Fatalf("running: nodes %v, condition %+v", n, restoreCond(c))
	}

	// A crash, not a refusal: the pod is made again, not at once.
	endPod(t, cl, corev1.PodFailed, 137, "copying\nkilled\n", *now)
	c = reconcileCluster(t, r)
	if cond := restoreCond(c); cond.Reason != ReasonRestoreFailed || !strings.Contains(cond.Message, "exit 137") ||
		!strings.Contains(cond.Message, "killed") || restorePodOf(t, cl) == nil || c.Status.Restore.Phase != v1.RestorePhaseRestoring {
		t.Fatalf("crash: %+v, %+v", cond, c.Status.Restore)
	}
	*now = now.Add(restoreRetryAfter)
	reconcileCluster(t, r)
	if restorePodOf(t, cl) != nil {
		t.Fatal("the crashed pod stays")
	}
	if got := drain(r); len(got) != 1 || !strings.HasPrefix(got[0], "Warning RestorePodFailed pod prod-restore-r1 failed (exit 137)") {
		t.Fatalf("events = %q", got)
	}
	reconcileCluster(t, r)
	if restorePodOf(t, cl) == nil {
		t.Fatal("no new pod")
	}

	// Done: the phase first, then server 0's pod in place of this one.
	endPod(t, cl, corev1.PodSucceeded, 0, "", *now)
	c = reconcileCluster(t, r)
	if c.Status.Restore.Phase != v1.RestorePhaseSecretWritten || len(nodesByRole(t, cl)) != 0 {
		t.Fatalf("succeeded: %+v", c.Status.Restore)
	}
	c = reconcileCluster(t, r)
	if restorePodOf(t, cl) != nil {
		t.Fatal("the restore pod stays")
	}
	if n := nodesByRole(t, cl); len(n[v1.RoleServer]) != 1 || n[v1.RoleServer][0].Name != "prod-server-0" {
		t.Fatalf("servers = %v", n)
	}

	// Server 0 leads: Bootstrapped, from the backup.
	api.ready = true
	c = reconcileCluster(t, r)
	b := meta.FindStatusCondition(c.Status.Conditions, CondBootstrapped)
	if b == nil || b.Status != metav1.ConditionTrue || b.Reason != "Restored" || c.Status.Restore.Phase != v1.RestorePhaseRestored {
		t.Fatalf("bootstrapped = %+v, restore %+v", b, c.Status.Restore)
	}
	if got := drain(r); !slices.ContainsFunc(got, func(e string) bool {
		// The backup's SHA-256 says which file it was, for the record.
		return e == "Normal Restored prod-server-0 leads with the records of backup backups/server-0.tar.gz, sha256 "+strings.Repeat("ab", 32)+" (restore r1)"
	}) {
		t.Fatalf("events = %q", got)
	}

	// The old servers' records, read once. Still one server.
	api.members = []aerolapi.Node{{NodeID: "prod-server-0", Role: "server", Alive: true}, {NodeID: "prod-server-2", Role: "server", Alive: true},
		{NodeID: "prod-server-1", Role: "server"}, {NodeID: "prod-gateway-x", Role: "ingress"}}
	c = reconcileCluster(t, r)
	if st := c.Status.Restore; st.Phase != v1.RestorePhaseGrowing || strings.Join(st.OldServers, ",") != "prod-server-1,prod-server-2" || len(api.deleted) != 0 {
		t.Fatalf("listed: %+v, deleted %v", st, api.deleted)
	}
	if n := nodesByRole(t, cl); len(n[v1.RoleServer]) != 1 {
		t.Fatalf("servers = %v", n[v1.RoleServer])
	}
	// One is gone, one answers: the old cell runs.
	c = reconcileCluster(t, r)
	if strings.Join(api.deleted, ",") != "prod-server-1" || !api.deleteForced[0] || strings.Join(c.Status.Restore.Deleted, ",") != "prod-server-1" ||
		restoreCond(c).Reason != ReasonOldServerNotDeleted || !strings.Contains(restoreCond(c).Message, "prod-server-2 answers") {
		t.Fatalf("deleted %v, restore %+v, condition %+v", api.deleted, c.Status.Restore, restoreCond(c))
	}
	if n := nodesByRole(t, cl); len(n[v1.RoleServer]) != 1 {
		t.Fatalf("servers = %v", n[v1.RoleServer])
	}
	// A record deleted once is never deleted again, even when a new
	// server takes its ID.
	api.members[1].Alive = false
	c = reconcileCluster(t, r)
	if strings.Join(api.deleted, ",") != "prod-server-1,prod-server-2" || len(c.Status.Restore.Deleted) != 2 {
		t.Fatalf("deleted %v, restore %+v", api.deleted, c.Status.Restore)
	}
	// The status write after that delete is lost: the next pass makes no
	// server and deletes again, so the repeat finds the old record or
	// nothing. The new servers come only after a stored list.
	var stored v1.AerolCluster
	if err := cl.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: "prod"}, &stored); err != nil {
		t.Fatal(err)
	}
	stored.Status.Restore.Deleted = []string{"prod-server-1"}
	if err := cl.Status().Update(context.Background(), &stored); err != nil {
		t.Fatal(err)
	}
	c = reconcileCluster(t, r)
	if n := nodesByRole(t, cl); len(n[v1.RoleServer]) != 1 || strings.Join(api.deleted, ",") != "prod-server-1,prod-server-2,prod-server-2" ||
		len(c.Status.Restore.Deleted) != 2 {
		t.Fatalf("lost write: servers %v, deleted %v, restore %+v", n[v1.RoleServer], api.deleted, c.Status.Restore)
	}
	reconcileCluster(t, r)
	n := nodesByRole(t, cl)
	if len(n[v1.RoleServer]) != 3 || len(api.deleted) != 3 {
		t.Fatalf("servers = %v, deleted %v", n[v1.RoleServer], api.deleted)
	}
	if c = reconcileCluster(t, r); c.Status.Restore.Phase != v1.RestorePhaseGrowing || !strings.Contains(restoreCond(c).Message, "0 of 3 servers serve") {
		t.Fatalf("growing: %+v, %+v", c.Status.Restore, restoreCond(c))
	}
	for _, s := range n[v1.RoleServer] {
		s.Status.State = v1.StateServing
		if err := cl.Status().Update(context.Background(), &s); err != nil {
			t.Fatal(err)
		}
	}
	c = reconcileCluster(t, r)
	if st := c.Status.Restore; st.Phase != v1.RestorePhaseDone || st.FinishedAt == nil || restoreCond(c).Status != metav1.ConditionTrue {
		t.Fatalf("done: %+v, %+v", st, restoreCond(c))
	}
	// Each old record went before the first new server came.
	got := drain(r)
	lastDelete := -1
	for i, e := range got {
		if strings.Contains(e, "deleted old server") {
			lastDelete = i
		}
	}
	firstNew := slices.IndexFunc(got, func(e string) bool { return strings.HasPrefix(e, "Normal NodeAdded server ") })
	if lastDelete < 0 || firstNew < lastDelete {
		t.Fatalf("events = %q", got)
	}
	// Done stays done.
	reconcileCluster(t, r)
	if len(api.deleted) != 3 {
		t.Fatalf("deleted again: %v", api.deleted)
	}
}

// A refusal ends the restore with the code, and the cluster ID's has its
// own event; nothing else is made.
func TestRestorePodRefuses(t *testing.T) {
	for _, tc := range []struct {
		code, event string
	}{
		{restorewire.BadArchive, "Warning RestoreRefused BadArchive: the file is not a usable backup"},
		{restorewire.ClusterID, "Warning RestoreClusterIDMismatch ClusterIDMismatch: the backup is of another cluster"},
		{"SomethingNew", "Warning RestoreRefused UnknownRefusal: sandboxd refused the restore with code SomethingNew"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			r, _, cl, now := restoreRig(t, restoreCluster())
			reconcileCluster(t, r)
			endPod(t, cl, corev1.PodFailed, restorewire.ExitRefused, "checking\n"+restorewire.Line(tc.code, "why")+"\n", *now)
			c := reconcileCluster(t, r)
			if st := c.Status.Restore; st.Phase != v1.RestorePhaseFailed || st.FinishedAt == nil || !strings.Contains(st.Message, "(sandboxd: why)") {
				t.Fatalf("restore = %+v", st)
			}
			if got := drain(r); len(got) != 1 || !strings.HasPrefix(got[0], tc.event) {
				t.Fatalf("events = %q", got)
			}
			// It stays failed: the pod stays for its log, nothing is made.
			*now = now.Add(time.Hour)
			reconcileCluster(t, r)
			if restorePodOf(t, cl) == nil || len(nodesByRole(t, cl)) != 0 {
				t.Fatal("a failed restore went on")
			}
		})
	}
}

// What is already there is never taken: a claim the restore did not make,
// an old log, server 0's certificate Secret, a pod of the same name.
func TestRestoreRefusesWhatIsThere(t *testing.T) {
	k := newCertKit(t)
	certPEM, keyPEM := k.leaf(k.server, k.ca, k.caKey)
	good := k.secret(map[string][]byte{"ca.crt": k.caPEM, "tls.crt": certPEM, "tls.key": keyPEM})
	for _, tc := range []struct {
		name   string
		c      *v1.AerolCluster
		obj    client.Object
		reason string
	}{
		{"a data claim", restoreCluster(), &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data-prod-server-0", Namespace: testNS}}, ReasonClaimExists},
		{"another restore's claim", restoreCluster(), &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "data-prod-server-0", Namespace: testNS,
			Annotations: map[string]string{AnnotationRestoreID: "r0"}}}, ReasonClaimExists},
		{"an old log", func() *v1.AerolCluster {
			c := restoreCluster()
			c.Spec.Servers.LogStorage = &v1.StorageSpec{Size: resource.MustParse("5Gi")}
			return c
		}(), &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: "raftlog-prod-server-0", Namespace: testNS}}, ReasonClaimExists},
		{"server 0's certificate", externalRestoreCluster(k.hash), &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "prod-server-0-cert", Namespace: testNS}}, ReasonNodeCertExists},
		{"a pod of the same name", restoreCluster(), &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "prod-restore-r1", Namespace: testNS}}, ReasonRestorePodNot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			objs := []client.Object{tc.obj}
			if externalCA(tc.c) {
				objs = append(objs, good.DeepCopy())
			}
			r, _, cl, _ := restoreRig(t, tc.c, objs...)
			c := reconcileCluster(t, r)
			if st := c.Status.Restore; st.Phase != v1.RestorePhaseFailed || st.Reason != tc.reason {
				t.Fatalf("restore = %+v", st)
			}
			if p := restorePodOf(t, cl); p != nil && p.Labels[LabelComponent] == componentRestore {
				t.Fatal("a restore pod was made")
			}
			if len(nodesByRole(t, cl)) != 0 {
				t.Fatal("a node was made")
			}
		})
	}
}

// External CA: server 0's certificate Secret is written once, from
// nodeCertSecret, before server 0; never over a key that is there.
func TestRestoreWritesTheNodeCert(t *testing.T) {
	k := newCertKit(t)
	certPEM, keyPEM := k.leaf(k.server, k.ca, k.caKey)
	src := k.secret(map[string][]byte{"ca.crt": k.caPEM, "tls.crt": certPEM, "tls.key": keyPEM})
	r, _, cl, now := restoreRig(t, externalRestoreCluster(k.hash), src)
	c := reconcileCluster(t, r)
	pod := restorePodOf(t, cl)
	if !slices.Contains(pod.Spec.Containers[0].Command, "--node-tls") {
		t.Fatalf("command = %v", pod.Spec.Containers[0].Command)
	}
	endPod(t, cl, corev1.PodSucceeded, 0, "", *now)
	reconcileCluster(t, r)

	// The source is gone: server 0 waits for it.
	if err := cl.Delete(context.Background(), src.DeepCopy()); err != nil {
		t.Fatal(err)
	}
	c = reconcileCluster(t, r)
	if restoreCond(c).Reason != ReasonWaitingForInput || len(nodesByRole(t, cl)) != 0 {
		t.Fatalf("no source: %+v", restoreCond(c))
	}
	if err := cl.Create(context.Background(), k.secret(src.Data)); err != nil {
		t.Fatal(err)
	}
	c = reconcileCluster(t, r)
	var s corev1.Secret
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-server-0-cert"}, &s); err != nil {
		t.Fatal(err)
	}
	if string(s.Data["tls.key"]) != string(keyPEM) || string(s.Data["tls.crt"]) != string(certPEM) || string(s.Data["ca.crt"]) != string(k.caPEM) ||
		s.Labels[LabelNode] != "prod-server-0" || s.Labels[LabelManagedBy] != "aerolvm-operator" || len(s.OwnerReferences) != 1 ||
		s.OwnerReferences[0].Name != "prod" || s.Annotations["cert-manager.io/certificate-name"] != "prod-server-0-cert" ||
		s.Annotations["cert-manager.io/issuer-name"] != "bank-ca" || s.Annotations["cert-manager.io/issuer-kind"] != "ClusterIssuer" {
		t.Fatalf("secret = %+v", s)
	}
	if n := nodesByRole(t, cl); len(n[v1.RoleServer]) != 1 {
		t.Fatalf("servers = %v", n)
	}
	// cert-manager signs it again with the same key: never written over.
	s.Data["tls.crt"] = []byte("signed again")
	if err := cl.Update(context.Background(), &s); err != nil {
		t.Fatal(err)
	}
	reconcileCluster(t, r)
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-server-0-cert"}, &s); err != nil || string(s.Data["tls.crt"]) != "signed again" {
		t.Fatalf("written over: %q %v", s.Data["tls.crt"], err)
	}
	// Once it is written, the source is not read again: deleting it (it
	// holds server 0's key) does not stop the restore.
	if err := cl.Delete(context.Background(), k.secret(nil)); err != nil {
		t.Fatal(err)
	}
	c = reconcileCluster(t, r)
	if cond := restoreCond(c); cond.Reason != ReasonRestoring || c.Status.Restore.Phase != v1.RestorePhaseSecretWritten {
		t.Fatalf("source deleted after the write: %+v, %+v", cond, c.Status.Restore)
	}

	// A Secret this restore did not write is judged against the source,
	// which it then needs. An owner is not enough: cert-manager makes its
	// Certificate an owner of the Secrets it writes; only this
	// AerolCluster's owner reference says the restore wrote it.
	s.OwnerReferences = []metav1.OwnerReference{{APIVersion: "cert-manager.io/v1", Kind: "Certificate",
		Name: "prod-server-0-cert", UID: "certificate-uid"}}
	if err := cl.Update(context.Background(), &s); err != nil {
		t.Fatal(err)
	}
	c = reconcileCluster(t, r)
	if cond := restoreCond(c); cond.Reason != ReasonWaitingForInput {
		t.Fatalf("owned by its Certificate only, no source: %+v", cond)
	}
	s.OwnerReferences = nil
	if err := cl.Update(context.Background(), &s); err != nil {
		t.Fatal(err)
	}
	c = reconcileCluster(t, r)
	if cond := restoreCond(c); cond.Reason != ReasonWaitingForInput {
		t.Fatalf("not ours, no source: %+v", cond)
	}
	if err := cl.Create(context.Background(), k.secret(src.Data)); err != nil {
		t.Fatal(err)
	}
	// The same key in another encoding is the same key.
	block, _ := pem.Decode(keyPEM)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(key.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	s.Data["tls.key"] = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})
	if err := cl.Update(context.Background(), &s); err != nil {
		t.Fatal(err)
	}
	c = reconcileCluster(t, r)
	if cond := restoreCond(c); cond.Reason != ReasonRestoring {
		t.Fatalf("the same key re-encoded: %+v", cond)
	}
	// Another key there: said, never written over.
	_, otherKey := k.leaf(k.server, k.ca, k.caKey)
	s.Data["tls.key"] = otherKey
	if err := cl.Update(context.Background(), &s); err != nil {
		t.Fatal(err)
	}
	c = reconcileCluster(t, r)
	if cond := restoreCond(c); cond.Reason != ReasonNodeCertExists || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, "which this restore did not write") {
		t.Fatalf("another key: %+v", cond)
	}
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: "prod-server-0-cert"}, &s); err != nil || string(s.Data["tls.key"]) != string(otherKey) {
		t.Fatalf("written over: %v", err)
	}
}

// The restore pod waits for the template and the pinned images, as every
// server pod does.
func TestRestorePodWaits(t *testing.T) {
	r, _, cl, _ := restoreRig(t, restoreCluster())
	r.Templates = "missing"
	c := reconcileCluster(t, r)
	if restoreCond(c).Reason != ReasonNoTemplate || restorePodOf(t, cl) != nil {
		t.Fatalf("no template: %+v", restoreCond(c))
	}
	r.Templates = "aerolvm-pod-templates"
	var cm corev1.ConfigMap
	if err := cl.Get(context.Background(), types.NamespacedName{Namespace: testNS, Name: r.Templates}, &cm); err != nil {
		t.Fatal(err)
	}
	cm.Data[TemplateServer] = "containers: [{name: other}]"
	if err := cl.Update(context.Background(), &cm); err != nil {
		t.Fatal(err)
	}
	c = reconcileCluster(t, r)
	if restoreCond(c).Reason != ReasonNoTemplate || restorePodOf(t, cl) != nil {
		t.Fatalf("bad template: %+v", restoreCond(c))
	}
	cm.Data[TemplateServer] = templates(t).Data[TemplateServer]
	if err := cl.Update(context.Background(), &cm); err != nil {
		t.Fatal(err)
	}
	// No digest for the version: fail closed (releaseimages.go).
	r.Pins = &ImagePins{Resolver: &fakeResolver{}}
	c = reconcileCluster(t, r)
	if cond := restoreCond(c); cond.Reason != ReasonWaitingImages || !strings.Contains(cond.Message, "v0.7.2") || restorePodOf(t, cl) != nil {
		t.Fatalf("no digests: %+v", cond)
	}
	r.Pins = nil
	reconcileCluster(t, r)
	if restorePodOf(t, cl) == nil {
		t.Fatal("no pod once the template is back")
	}
}

func TestLastLine(t *testing.T) {
	for in, want := range map[string]string{"": "", "a\nb\n": "b", "a\r\n  b  \r\n": "b", "one": "one"} {
		if got := lastLine(in); got != want {
			t.Errorf("lastLine(%q) = %q, want %q", in, got, want)
		}
	}
	if got := restoreEndedAt(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{CreationTimestamp: metav1.NewTime(time.Unix(5, 0))}}); !got.Equal(time.Unix(5, 0)) {
		t.Fatalf("restoreEndedAt = %v", got)
	}
	if exit, out := restoreEnd(&corev1.Pod{}); exit != -1 || out != "" {
		t.Fatalf("restoreEnd = %d %q", exit, out)
	}
}
