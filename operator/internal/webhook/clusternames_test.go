package webhook

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/controller"
	"github.com/aerol-ai/microvm/pkg/gossipwire"
)

func namedCluster(name, namespace, pool, domain string) *v1.AerolCluster {
	return &v1.AerolCluster{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: v1.AerolClusterSpec{Version: "v0.7.8", Zones: []string{"z-a"}, Edge: v1.EdgeSpec{Domain: domain},
			WorkerPools: []v1.WorkerPoolSpec{{Name: "general"}, {Name: pool}}},
	}
}

func clusterRequest(t *testing.T, op admissionv1.Operation, c *v1.AerolCluster, reqNS string) admission.Request {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	req := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Operation: op, Namespace: reqNS, Object: runtime.RawExtension{Raw: raw}}}
	if op == admissionv1.Update {
		req.OldObject = req.Object
	}
	return req
}

// longestWorkerNamespace is the longest worker namespace in which pool's
// workers' records fit whole, found with the operator's record builder
// (controller.NodeRecord) and gossip's encoder, never hand-counted.
func longestWorkerNamespace(t *testing.T, c *v1.AerolCluster, pool string) string {
	t.Helper()
	best := ""
	for ns := "w"; len(ns) <= 63; ns += "n" {
		m := controller.NodeRecord(c, v1.RoleWorker, controller.WorkerName(c.Name, pool, "xxxxx"), ns)
		if len(gossipwire.Encode(m)) > gossipwire.MaxSize {
			if best == "" {
				t.Fatal("no worker namespace fits; pick shorter names")
			}
			return best
		}
		best = ns
	}
	t.Fatal("every worker namespace up to 63 characters fits; pick longer names")
	return ""
}

// TestClusterNames: a create whose names would cut a gateway's or a
// worker's record, or a server's past its first cut-down copy, is
// refused, naming the limit; one at the longest allowed names passes. An
// update is never refused for names.
func TestClusterNames(t *testing.T) {
	const domain = "sandboxes.payments-bank.example.com"
	base := namedCluster("payments-prod", ns, "gvisor-general", domain)
	longestNS := longestWorkerNamespace(t, base, "gvisor-general")
	longCluster := strings.Repeat("c", 60)
	cases := []struct {
		name     string
		op       admissionv1.Operation
		cluster  *v1.AerolCluster
		reqNS    string
		workerNS string
		want     string // "" when allowed
	}{
		{name: "the chart's names", op: admissionv1.Create, cluster: namedCluster("aerolvm", ns, "gvisor-general", domain), workerNS: "aerolvm-workers"},
		{name: "the longest worker namespace allowed", op: admissionv1.Create, cluster: base, workerNS: longestNS},
		{name: "one character longer", op: admissionv1.Create, cluster: base, workerNS: longestNS + "n",
			want: "a worker in pool gvisor-general would gossip"},
		{name: "a server's names", op: admissionv1.Create, cluster: namedCluster(longCluster, ns, "a", domain), workerNS: "w",
			want: "a server would gossip"},
		// A server's cut-down copy has no public host, so a long domain
		// binds the gateway first.
		{name: "a gateway's names", op: admissionv1.Create, cluster: namedCluster("aerolvm", ns, "a", strings.Repeat("d", 200)+".example.com"), workerNS: "w",
			want: "a gateway would gossip"},
		{name: "the namespace from the request", op: admissionv1.Create, cluster: namedCluster(longCluster, "", "a", domain), reqNS: ns, workerNS: "w",
			want: "namespace " + ns},
		{name: "an update is never refused", op: admissionv1.Update, cluster: namedCluster(longCluster, ns, "a", domain), workerNS: "w"},
		{name: "a delete", op: admissionv1.Delete, cluster: namedCluster(longCluster, ns, "a", domain), workerNS: "w"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &ClusterNames{WorkerNamespace: tc.workerNS}
			resp := h.Handle(context.Background(), clusterRequest(t, tc.op, tc.cluster, tc.reqNS))
			if resp.Allowed != (tc.want == "") {
				t.Fatalf("allowed = %v, want %v: %+v", resp.Allowed, tc.want == "", resp.Result)
			}
			if tc.want != "" && (!strings.Contains(resp.Result.Message, tc.want) || !strings.Contains(resp.Result.Message, "512-byte limit")) {
				t.Fatalf("message = %q, want %q and the limit", resp.Result.Message, tc.want)
			}
		})
	}
	unreadable := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Operation: admissionv1.Create, Object: runtime.RawExtension{Raw: []byte("{")}}}
	if resp := (&ClusterNames{}).Handle(context.Background(), unreadable); !resp.Allowed {
		t.Fatalf("an unreadable object is left to the API server's schema check: %+v", resp.Result)
	}
}
