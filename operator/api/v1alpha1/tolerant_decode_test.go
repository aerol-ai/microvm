package v1alpha1

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
)

func codec(t *testing.T) runtime.Decoder {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return serializer.NewCodecFactory(scheme).UniversalDeserializer()
}

const goodStatus = `"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True","reason":"Up","message":"","lastTransitionTime":"2026-12-01T00:00:00Z"}]}`

func cellJSON(name, spec, status string) string {
	if status == "" {
		status = goodStatus
	}
	return `{"apiVersion":"aerolvm.io/v1alpha1","kind":"AerolCluster","metadata":{"name":"` + name + `","namespace":"aerolvm","resourceVersion":"7","uid":"u-` + name + `"},"spec":` + spec + `,` + status + `}`
}

// A list with one AerolCluster the Go types cannot read decodes, through
// the scheme's codec as the operator's cache decodes it: the others are
// whole, and the bad one is a stub with its metadata, its status when that
// reads, and the error with the field it names (#2833). Before, the whole
// list failed, and with it every cell in the informer's scope.
func TestTolerantDecodeKeepsAStub(t *testing.T) {
	decode := codec(t)
	good := `{"workerPools":[{"name":"general","minWorkers":3,"maxWorkers":9,"machine":{"cpu":8,"memoryGiB":32}}]}`
	for _, tc := range []struct {
		name, spec, status, field, err string
		statusUnread                   bool
	}{
		{name: "a duration in days", spec: `{"workerPools":[{"name":"general","maxMachineAge":"3d"}]}`,
			field: "spec.workerPools[0].maxMachineAge", err: `unknown unit "d"`},
		{name: "a quantity with a decimal exponent", spec: `{"workerPools":[{"name":"general","agentCPU":"1e1.5"}]}`,
			field: "spec.workerPools[0].agentCPU", err: "quantit"},
		{name: "an int32 past its range", spec: `{"workerPools":[{"name":"general","maxWorkers":3000000000}]}`,
			field: "spec.workerPools[0].maxWorkers", err: "int32"},
		// The quantities #2837's CEL rule does not reach: the rule names
		// cpu, memory and ephemeral-storage, to keep its cost bounded.
		{name: "a GPU quantity with a decimal exponent", spec: `{"servers":{"resources":{"limits":{"nvidia.com/gpu":"1e1.5"}}}}`,
			field: "spec.servers.resources.limits[nvidia.com/gpu]", err: "quantit"},
		{name: "a hugepages quantity with a decimal exponent", spec: `{"gateways":{"resources":{"requests":{"hugepages-2Mi":"1e1.5"}}}}`,
			field: "spec.gateways.resources.requests[hugepages-2Mi]", err: "quantit"},
		{name: "a status time Go does not read", spec: good, status: `"status":{"restore":{"id":"r1","startedAt":"2026-01-02t15:04:05z"}}`,
			field: "status.restore.startedAt", err: "parsing time", statusUnread: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			list := `{"apiVersion":"aerolvm.io/v1alpha1","kind":"AerolClusterList","metadata":{"resourceVersion":"9"},"items":[` +
				cellJSON("a", good, "") + "," + cellJSON("bad", tc.spec, tc.status) + "," + cellJSON("c", good, "") + `]}`
			obj, _, err := decode.Decode([]byte(list), nil, nil)
			if err != nil {
				t.Fatalf("the list does not decode: %v", err)
			}
			items := obj.(*AerolClusterList).Items
			if len(items) != 3 {
				t.Fatalf("%d items", len(items))
			}
			for _, i := range []int{0, 2} {
				if err := items[i].Undecodable(); err != nil || items[i].Spec.WorkerPools[0].MaxWorkers != 9 || items[i].Status.Phase != "Running" {
					t.Fatalf("good item %s: %v %+v", items[i].Name, err, items[i].Spec.WorkerPools)
				}
			}
			bad := items[1]
			err = bad.Undecodable()
			var u *UndecodableError
			if !IsUndecodable(err) || !errors.As(err, &u) || u.Field != tc.field || !strings.Contains(err.Error(), tc.err) ||
				u.Kind != "AerolCluster" || u.Namespace != "aerolvm" || u.Name != "bad" {
				t.Fatalf("stub error %v (%+v), want field %q and %q", err, u, tc.field, tc.err)
			}
			if bad.ResourceVersion != "7" || string(bad.UID) != "u-bad" || len(bad.Spec.WorkerPools) != 0 || bad.StatusUnread() != tc.statusUnread {
				t.Fatalf("stub %+v, statusUnread %v", bad.ObjectMeta, bad.StatusUnread())
			}
			if !tc.statusUnread && (bad.Status.Phase != "Running" || len(bad.Status.Conditions) != 1) {
				t.Fatalf("the stub lost its status: %+v", bad.Status)
			}
			// One object, as a watch event carries it.
			one, _, err := decode.Decode([]byte(cellJSON("bad", tc.spec, tc.status)), nil, nil)
			if err != nil || one.(*AerolCluster).Undecodable() == nil {
				t.Fatalf("one object: %v %v", err, one)
			}
			// A copy keeps the mark; writing it back is refused.
			cp := bad.DeepCopy()
			if cp.Undecodable() == nil {
				t.Fatal("the copy lost the mark")
			}
			if _, err := json.Marshal(cp); err == nil || !strings.Contains(err.Error(), "refusing to write") {
				t.Fatalf("a stub was encoded: %v", err)
			}
			if _, err := json.Marshal(obj); err == nil {
				t.Fatal("a list holding a stub was encoded")
			}
		})
	}
}

// The AerolNode the same way.
func TestTolerantDecodeKeepsANodeStub(t *testing.T) {
	decode := codec(t)
	node := func(name, status string) string {
		return `{"apiVersion":"aerolvm.io/v1alpha1","kind":"AerolNode","metadata":{"name":"` + name + `","namespace":"aerolvm","labels":{"aerolvm.io/cluster":"prod"}},` +
			`"spec":{"cluster":"prod","role":"worker","pool":"general","zone":"z-a"},"status":` + status + `}`
	}
	list := `{"apiVersion":"aerolvm.io/v1alpha1","kind":"AerolNodeList","metadata":{},"items":[` +
		node("w1", `{"state":"Serving","sandboxes":2}`) + "," + node("w2", `{"state":"Serving","sandboxes":3000000000}`) + `]}`
	obj, _, err := decode.Decode([]byte(list), nil, nil)
	if err != nil {
		t.Fatalf("the list does not decode: %v", err)
	}
	items := obj.(*AerolNodeList).Items
	if len(items) != 2 || items[0].Undecodable() != nil || items[0].Spec.Cluster != "prod" {
		t.Fatalf("items %+v", items)
	}
	var u *UndecodableError
	if err := items[1].Undecodable(); !errors.As(err, &u) || u.Kind != "AerolNode" || u.Field != "status.sandboxes" ||
		items[1].Labels["aerolvm.io/cluster"] != "prod" || items[1].Spec.Cluster != "" {
		t.Fatalf("node stub %v %+v", err, items[1])
	}
	if _, err := json.Marshal(items[1]); err == nil {
		t.Fatal("a node stub was encoded")
	}
}

// A good object decodes as before: into an object that holds values, as
// encoding/json does (what the JSON does not set stays); and a stub
// decoded again from good JSON is whole, its mark gone.
func TestTolerantDecodeOfGoodObjects(t *testing.T) {
	var c AerolCluster
	if err := json.Unmarshal([]byte(cellJSON("a", `{"workerPools":[{"name":"p","maxMachineAge":"3d"}]}`, "")), &c); err != nil || c.Undecodable() == nil {
		t.Fatalf("stub: %v", err)
	}
	if err := json.Unmarshal([]byte(cellJSON("a", `{"version":"v0.8.3"}`, "")), &c); err != nil || c.Undecodable() != nil || c.Spec.Version != "v0.8.3" {
		t.Fatalf("decoded again: %v %v", err, c.Undecodable())
	}
	c.Spec.Cell = 4
	if err := json.Unmarshal([]byte(`{"metadata":{"name":"a"}}`), &c); err != nil || c.Spec.Cell != 4 || c.Spec.Version != "v0.8.3" {
		t.Fatalf("a partial decode lost what it did not set: %+v", c.Spec)
	}
	raw, err := json.Marshal(c)
	if err != nil || !strings.Contains(string(raw), `"version":"v0.8.3"`) || strings.Contains(string(raw), "decode") {
		t.Fatalf("encode %s %v", raw, err)
	}
	// Metadata that does not decode is the error it was.
	if err := json.Unmarshal([]byte(`{"metadata":"x","spec":{"workerPools":"x"}}`), &c); err == nil {
		t.Fatal("an object with no readable metadata decoded")
	}
}

// The small paths: the error unwraps to its cause; a status of null reads
// as none; a status of the wrong shape marks the stub's status unread; a
// spec field of the wrong shape is named; a good node encodes.
func TestTolerantDecodeSmallPaths(t *testing.T) {
	var c AerolCluster
	if err := json.Unmarshal([]byte(cellJSON("a", `{"workerPools":[{"name":"p","maxMachineAge":"3d"}]}`, `"status":null`)), &c); err != nil {
		t.Fatal(err)
	}
	if err := c.Undecodable(); err == nil || c.StatusUnread() || errors.Unwrap(err) == nil {
		t.Fatalf("null status: %v, unread %v", err, c.StatusUnread())
	}
	if err := json.Unmarshal([]byte(cellJSON("a", `{"workerPools":"x"}`, `"status":"x"`)), &c); err != nil || !c.StatusUnread() {
		t.Fatalf("status of the wrong shape: %v, unread %v", err, c.StatusUnread())
	}
	var u *UndecodableError
	if !errors.As(c.Undecodable(), &u) || u.Field != "spec.workerPools" {
		t.Fatalf("field %+v", u)
	}
	n := AerolNode{}
	n.Name = "w1"
	if raw, err := json.Marshal(n); err != nil || !strings.Contains(string(raw), `"name":"w1"`) {
		t.Fatalf("a good node: %s %v", raw, err)
	}
}
