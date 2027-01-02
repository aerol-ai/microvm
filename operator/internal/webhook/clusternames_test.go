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

// cellJSON is an AerolCluster as the API server sends it to the webhook.
func cellJSON(finalizers, spec string) []byte {
	return []byte(`{"apiVersion":"aerolvm.io/v1alpha1","kind":"AerolCluster","metadata":{"name":"prod","namespace":"` + ns +
		`","finalizers":[` + finalizers + `]},"spec":` + spec + `}`)
}

// What the operator could not read is refused, create or update, with the
// field (#2833). With a ratchet: an update of a cell already held is
// refused only if it changes the spec, so a change to its metadata alone
// (a finalizer taken off) goes through, and the cell can still be deleted.
func TestClusterNamesRefusesWhatTheOperatorCannotRead(t *testing.T) {
	good := `{"version":"v0.8.3","workerPools":[{"name":"general","maxMachineAge":"720h"}]}`
	bad := `{"version":"v0.8.3","workerPools":[{"name":"general","maxMachineAge":"3d"}]}`
	worse := `{"version":"v0.8.4","workerPools":[{"name":"general","maxMachineAge":"3d"}]}`
	good2 := `{"version":"v0.8.4","workerPools":[{"name":"general","maxMachineAge":"720h"}]}`
	fin := `"aerolvm.io/cleanup"`
	req := func(op admissionv1.Operation, obj, old []byte) admission.Request {
		r := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Operation: op, Namespace: ns, Object: runtime.RawExtension{Raw: obj}}}
		if old != nil {
			r.OldObject = runtime.RawExtension{Raw: old}
		}
		return r
	}
	for _, tc := range []struct {
		name string
		req  admission.Request
		want string // "" when allowed
	}{
		{name: "a create that reads", req: req(admissionv1.Create, cellJSON("", good), nil)},
		{name: "a create the operator cannot read", req: req(admissionv1.Create, cellJSON("", bad), nil),
			want: "spec.workerPools[0].maxMachineAge"},
		{name: "an update that breaks a cell that read", req: req(admissionv1.Update, cellJSON(fin, bad), cellJSON(fin, good)),
			want: "spec.workerPools[0].maxMachineAge"},
		{name: "a held cell's finalizer taken off", req: req(admissionv1.Update, cellJSON("", bad), cellJSON(fin, bad))},
		{name: "a held cell's spec changed, still unreadable", req: req(admissionv1.Update, cellJSON(fin, worse), cellJSON(fin, bad)),
			want: "fix every such value in the same change"},
		{name: "a held cell fixed", req: req(admissionv1.Update, cellJSON(fin, good), cellJSON(fin, bad))},
		{name: "an update that reads", req: req(admissionv1.Update, cellJSON(fin, good), cellJSON(fin, good))},
		{name: "a delete", req: req(admissionv1.Delete, cellJSON(fin, bad), nil)},
		{name: "metadata that does not read: the API server's", req: req(admissionv1.Update, []byte(`{"metadata":"x"}`), cellJSON(fin, bad))},
		// A status the operator cannot read comes with every update of
		// the main resource: not this change's to fix (review of #2842).
		{name: "a spec change with a status that does not read", req: req(admissionv1.Update, withStatus(cellJSON(fin, good2), badStatus), withStatus(cellJSON(fin, good), badStatus))},
		{name: "a create with a status that does not read", req: req(admissionv1.Create, withStatus(cellJSON("", good), badStatus), nil)},
		{name: "a bad spec and a bad status: the spec is named", req: req(admissionv1.Create, withStatus(cellJSON("", bad), badStatus), nil),
			want: "spec.workerPools[0].maxMachineAge"},
		// An old object that does not parse at all reads as held: a spec
		// change that leaves a bad value is refused.
		{name: "an old object that does not parse", req: req(admissionv1.Update, cellJSON(fin, bad), []byte("{")),
			want: "fix every such value in the same change"},
		// The old cell's spec read (its status did not): breaking the spec
		// is refused as for any cell that read.
		{name: "an update that breaks the spec of a cell whose status did not read", req: req(admissionv1.Update, withStatus(cellJSON(fin, bad), badStatus), withStatus(cellJSON(fin, good), badStatus)),
			want: "spec.workerPools[0].maxMachineAge"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := (&ClusterNames{}).Handle(context.Background(), tc.req)
			if resp.Allowed != (tc.want == "") {
				t.Fatalf("allowed = %v, want %v: %+v", resp.Allowed, tc.want == "", resp.Result)
			}
			if tc.want != "" && !strings.Contains(resp.Result.Message, tc.want) {
				t.Fatalf("message %q, want %q", resp.Result.Message, tc.want)
			}
		})
	}
	// The specs compare as JSON, not as text; integers exactly, past 2^53
	// too (review of #2842).
	if !sameSpec([]byte(`{"spec":{"a":1,"b":[2]}}`), []byte(`{"spec": {"b": [2], "a": 1}}`)) || sameSpec([]byte(`{"spec":{"a":1}}`), []byte(`x`)) ||
		sameSpec([]byte(`{"spec":{"n":9007199254740993}}`), []byte(`{"spec":{"n":9007199254740992}}`)) {
		t.Fatal("sameSpec")
	}
}

// badStatus is a status the Go types cannot read (a time Go's RFC 3339
// parse refuses).
const badStatus = `{"restore":{"id":"r1","startedAt":"2026-01-02t15:04:05z"}}`

// withStatus is an AerolCluster's JSON with status added.
func withStatus(obj []byte, status string) []byte {
	return []byte(strings.TrimSuffix(string(obj), "}") + `,"status":` + status + `}`)
}
