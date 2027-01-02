package v1alpha1

import (
	"reflect"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// The generated deep copies are real copies: a change to the copy never
// reaches the original (controllers mutate what they read from the cache).
func TestDeepCopies(t *testing.T) {
	d := metav1.Duration{}
	class := "gp3"
	cpu := resource.MustParse("1")
	c := &AerolCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "prod"},
		Spec: AerolClusterSpec{
			Version: "v1.0.0", Zones: []string{"a"},
			Servers:     ServerSpec{Count: 3, NodeSelector: map[string]string{"k": "v"}, Storage: StorageSpec{StorageClassName: &class}},
			Gateways:    GatewaySpec{MinReplicas: 1, GatewayRef: &GatewayRef{Name: "g"}, Service: GatewayServiceSpec{Annotations: map[string]string{"a": "b"}}},
			WorkerPools: []WorkerPoolSpec{{Name: "p", Runtimes: []string{"gvisor"}, Images: []string{"x"}, Decommission: DecommissionSpec{DrainWindow: &d, Deadline: &d}, AgentCPU: &cpu}},
			Edge:        EdgeSpec{IssuerRef: &IssuerRef{Kind: "ClusterIssuer", Name: "i"}},
			Security:    SecuritySpec{ExternalCA: &ExternalCASpec{}},
			// Never both on a real cell; here only to copy each.
			Orchestrator: &OrchestratorSpec{
				Remote: &RemoteOrchestratorSpec{Endpoints: []string{"link:443"}, CABundleSecret: &corev1.LocalObjectReference{Name: "ca"},
					DataRing: &DataRingSpec{WrappedKeySecret: corev1.LocalObjectReference{Name: "w"}, KeyStoreSecret: corev1.LocalObjectReference{Name: "k"}, Provider: "vault", VaultTokenSecret: &corev1.LocalObjectReference{Name: "t"}}},
				ControlOnly: &ControlOnlySpec{LinkEndpoints: []string{"link:443"}, LinkService: GatewayServiceSpec{Annotations: map[string]string{"a": "b"}}, UpgradeFromMin: "v0.9.0",
					EdgeDomain: "acme.aerol.cloud", EdgeDeny: []string{"44.200.0.0/16"}, EdgeHostZones: []string{"elb.amazonaws.com"},
					Fleet: &FleetTicketSpec{CellID: "use1-acme-7", TicketKey: "k", TicketKeyNext: "n"}},
			},
		},
		Status: AerolClusterStatus{Rollout: &RolloutStatus{ID: "r"}, DataRing: &DataRingStatus{Kind: "Wrapped", Fingerprint: "f", Keys: []DataRingKey{{ID: 0, State: "current", Check: "c"}}, Rewrap: &DataRingRewrapStatus{Generation: 1, Phase: "Succeeded", PodsUpdated: 2, PodsTotal: 3}}, Conditions: []metav1.Condition{{Type: "Ready"}},
			ReleaseImages:    []ReleaseImages{{Version: "v1.0.0", Registry: "r", Digests: map[string]string{"aerolvm": "sha256:a"}}},
			RanBeforePinning: &VersionsSeen{Versions: []string{"v0.9.0"}, Digests: []VersionDigests{{Version: "v0.9.0", Digests: map[string]string{"aerolvm": "sha256:b"}}}}},
	}
	cp := c.DeepCopy()
	if !reflect.DeepEqual(c, cp) {
		t.Fatal("copy differs")
	}
	cp.Spec.Zones[0] = "changed"
	cp.Spec.WorkerPools[0].Runtimes[0] = "changed"
	*cp.Spec.Servers.Storage.StorageClassName = "changed"
	cp.Spec.WorkerPools[0].AgentCPU.Add(resource.MustParse("1"))
	cp.Status.ReleaseImages[0].Digests["aerolvm"] = "changed"
	cp.Status.RanBeforePinning.Versions[0] = "changed"
	cp.Status.RanBeforePinning.Digests[0].Digests["aerolvm"] = "changed"
	if c.Spec.Zones[0] != "a" || c.Spec.WorkerPools[0].Runtimes[0] != "gvisor" || class != "gp3" || cpu.String() != "1" ||
		c.Status.ReleaseImages[0].Digests["aerolvm"] != "sha256:a" || c.Status.RanBeforePinning.Versions[0] != "v0.9.0" ||
		c.Status.RanBeforePinning.Digests[0].Digests["aerolvm"] != "sha256:b" {
		t.Fatal("the copy shares memory with the original")
	}
	// A copy's data ring, endpoints or CA never reach the original's.
	cp.Spec.Orchestrator.Remote.DataRing.WrappedKeySecret.Name = "changed"
	cp.Spec.Orchestrator.Remote.DataRing.VaultTokenSecret.Name = "changed"
	cp.Status.DataRing.Fingerprint = "changed"
	cp.Status.DataRing.Rewrap.PodsUpdated = 9
	cp.Spec.Orchestrator.Remote.Endpoints[0] = "changed"
	cp.Spec.Orchestrator.Remote.CABundleSecret.Name = "changed"
	cp.Spec.Orchestrator.ControlOnly.LinkEndpoints[0] = "changed"
	cp.Spec.Orchestrator.ControlOnly.EdgeDeny[0] = "changed"
	cp.Spec.Orchestrator.ControlOnly.EdgeHostZones[0] = "changed"
	cp.Spec.Orchestrator.ControlOnly.Fleet.CellID = "changed"
	if o := c.Spec.Orchestrator; o.Remote.DataRing.WrappedKeySecret.Name != "w" || o.Remote.DataRing.VaultTokenSecret.Name != "t" || c.Status.DataRing.Fingerprint != "f" || c.Status.DataRing.Rewrap.PodsUpdated != 2 || o.Remote.Endpoints[0] != "link:443" ||
		o.Remote.CABundleSecret.Name != "ca" || o.ControlOnly.LinkEndpoints[0] != "link:443" ||
		o.ControlOnly.EdgeDeny[0] != "44.200.0.0/16" || o.ControlOnly.EdgeHostZones[0] != "elb.amazonaws.com" || o.ControlOnly.Fleet.CellID != "use1-acme-7" {
		t.Fatal("the orchestrator copy shares memory with the original")
	}
	// The data ring types on their own, nil included.
	if got := c.Status.DataRing.Rewrap.DeepCopy(); got == c.Status.DataRing.Rewrap || !reflect.DeepEqual(got, c.Status.DataRing.Rewrap) {
		t.Fatal("rewrap status copy")
	}
	if got := c.Status.DataRing.DeepCopy(); got.Rewrap == c.Status.DataRing.Rewrap || !reflect.DeepEqual(got, c.Status.DataRing) {
		t.Fatal("data ring status copy")
	}
	if got := c.Spec.Orchestrator.Remote.DataRing.DeepCopy(); got.VaultTokenSecret == c.Spec.Orchestrator.Remote.DataRing.VaultTokenSecret || !reflect.DeepEqual(got, c.Spec.Orchestrator.Remote.DataRing) {
		t.Fatal("data ring spec copy")
	}
	if (*DataRingRewrapStatus)(nil).DeepCopy() != nil || (*DataRingStatus)(nil).DeepCopy() != nil || (*DataRingSpec)(nil).DeepCopy() != nil || (*FleetTicketSpec)(nil).DeepCopy() != nil {
		t.Fatal("a nil copy is not nil")
	}
	// The restore's: the volume and the old-server lists are the copy's own.
	c.Spec.Servers.RestoreFrom = &RestoreSpec{ID: "r1", File: "f", Volume: RawVolume(corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "b"}})}
	now := metav1.Now()
	c.Status.Restore = &RestoreStatus{ID: "r1", OldServers: []string{"s1"}, Deleted: []string{"s1"}, StartedAt: &now, FinishedAt: &now}
	cp = c.DeepCopy()
	if !reflect.DeepEqual(c, cp) {
		t.Fatal("restore copy differs")
	}
	cp.Spec.Servers.RestoreFrom.Volume.Raw[0] = ' '
	cp.Status.Restore.OldServers[0], cp.Status.Restore.Deleted[0] = "changed", "changed"
	cp.Status.Restore.StartedAt.Time = now.Add(time.Hour)
	if v, err := c.Spec.Servers.RestoreFrom.VolumeSource(); err != nil || v.PersistentVolumeClaim.ClaimName != "b" || c.Status.Restore.OldServers[0] != "s1" ||
		c.Status.Restore.Deleted[0] != "s1" || !c.Status.Restore.StartedAt.Equal(&now) {
		t.Fatal("the restore copy shares memory with the original")
	}
	if (*RestoreSpec)(nil).DeepCopy() != nil || (*RestoreStatus)(nil).DeepCopy() != nil {
		t.Fatal("a nil restore copy is not nil")
	}
	// The backup's: its runs are the copy's own.
	c.Spec.Backup = &BackupSpec{Schedule: "0 * * * *", Bucket: "b"}
	c.Status.Backup = &BackupStatus{CronJob: "prod-backup", Since: &now, LastSuccess: &BackupRun{Job: "j1", Finished: now}, LastFailure: &BackupRun{Job: "j2", Message: "m"}}
	cp = c.DeepCopy()
	if !reflect.DeepEqual(c, cp) {
		t.Fatal("backup copy differs")
	}
	cp.Spec.Backup.Bucket = "changed"
	cp.Status.Backup.LastSuccess.Job, cp.Status.Backup.LastFailure.Message = "changed", "changed"
	cp.Status.Backup.Since.Time = now.Add(time.Hour)
	if c.Spec.Backup.Bucket != "b" || c.Status.Backup.LastSuccess.Job != "j1" || c.Status.Backup.LastFailure.Message != "m" || !c.Status.Backup.Since.Equal(&now) {
		t.Fatal("the backup copy shares memory with the original")
	}
	if (*BackupSpec)(nil).DeepCopy() != nil || (*BackupStatus)(nil).DeepCopy() != nil || (*BackupRun)(nil).DeepCopy() != nil {
		t.Fatal("a nil backup copy is not nil")
	}
	n := &AerolNode{Status: AerolNodeStatus{Decommission: &DecommissionStatus{Moved: 1}, Conditions: []metav1.Condition{{Type: "X"}}}}
	if !reflect.DeepEqual(n, n.DeepCopy()) {
		t.Fatal("node copy differs")
	}
	for _, o := range []runtime.Object{c, n, &AerolClusterList{Items: []AerolCluster{*c}}, &AerolNodeList{Items: []AerolNode{*n}}} {
		if !reflect.DeepEqual(o, o.DeepCopyObject()) {
			t.Fatalf("%T DeepCopyObject differs", o)
		}
	}
	var nilC *AerolCluster
	if nilC.DeepCopy() != nil {
		t.Fatal("nil copy")
	}
	s := runtime.NewScheme()
	if err := AddToScheme(s); err != nil || !s.Recognizes(GroupVersion.WithKind("AerolNode")) {
		t.Fatalf("scheme = %v", err)
	}
}
