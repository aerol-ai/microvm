package v1alpha1

import (
	"reflect"
	"testing"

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
				ControlOnly: &ControlOnlySpec{LinkEndpoints: []string{"link:443"}, LinkService: GatewayServiceSpec{Annotations: map[string]string{"a": "b"}}},
			},
		},
		Status: AerolClusterStatus{Rollout: &RolloutStatus{ID: "r"}, DataRing: &DataRingStatus{Kind: "Wrapped", Fingerprint: "f", Keys: []DataRingKey{{ID: 0, State: "current", Check: "c"}}}, Conditions: []metav1.Condition{{Type: "Ready"}},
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
	cp.Spec.Orchestrator.Remote.Endpoints[0] = "changed"
	cp.Spec.Orchestrator.Remote.CABundleSecret.Name = "changed"
	cp.Spec.Orchestrator.ControlOnly.LinkEndpoints[0] = "changed"
	if o := c.Spec.Orchestrator; o.Remote.DataRing.WrappedKeySecret.Name != "w" || o.Remote.DataRing.VaultTokenSecret.Name != "t" || c.Status.DataRing.Fingerprint != "f" || o.Remote.Endpoints[0] != "link:443" ||
		o.Remote.CABundleSecret.Name != "ca" || o.ControlOnly.LinkEndpoints[0] != "link:443" {
		t.Fatal("the orchestrator copy shares memory with the original")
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
