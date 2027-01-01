package main

import (
	"strings"
	"testing"
)

// unOtherCell is a worker namespace two cells of one name share: this
// release's cell (namespace aerolvm-system), and a cell named aerolvm too,
// from namespace team-b. The operator labels each object with its cell's
// name and namespace; an older operator, with the name alone.
const unOtherCell = `{"items":[
 {"kind":"ConfigMap","metadata":{"name":"aerolvm-ca-pins","labels":{"aerolvm.io/cluster":"aerolvm","aerolvm.io/cluster-namespace":"aerolvm-system"}}},
 {"kind":"Secret","metadata":{"name":"aerolvm-gossip","labels":{"aerolvm.io/cluster":"aerolvm"}}},
 {"kind":"ConfigMap","metadata":{"name":"aerolvm-ca-pins-b","labels":{"aerolvm.io/cluster":"aerolvm","aerolvm.io/cluster-namespace":"team-b"}}},
 {"kind":"Service","metadata":{"name":"aerolvm-workers-b","labels":{"aerolvm.io/cluster":"aerolvm","aerolvm.io/cluster-namespace":"team-b"}}}]}`

// A cell's operator objects are told from a same-named cell's from another
// namespace by the operator's namespace label, so uninstalling one cell in
// a shared worker namespace leaves the other's: the namespace stays, the
// deletes select this cell's namespace (or an older operator's objects,
// with no such label), and the leftover check does not count the other's
// (#2792).
func TestK8sUninstallTellsSameNamedCellsApart(t *testing.T) {
	instPinStubs(t)
	f := unCell(t, unOwned)
	f.set(unNSList("aerolvm-workers"), unOtherCell)
	f.set(unListNS, unRow("ConfigMap", "aerolvm-workers", "aerolvm-ca-pins-b", "", "", "aerolvm", "", "", "team-b"))
	left, un, _, notes, err := unRun(t, f, unOptions(f))
	if err != nil || len(left) != 0 {
		t.Fatalf("%v %v\n%s", err, left, notes)
	}
	joined := strings.Join(un.notes, "\n")
	for _, w := range []string{"namespace aerolvm-workers stays", "ConfigMap aerolvm-ca-pins-b", "Service aerolvm-workers-b"} {
		if !strings.Contains(joined, w) {
			t.Errorf("notes lack %q: %s", w, joined)
		}
	}
	if strings.Contains(joined, "ConfigMap aerolvm-ca-pins,") || strings.Contains(joined, "Secret aerolvm-gossip") {
		t.Errorf("this cell's own objects were named as someone else's: %s", joined)
	}
	rec := f.record()
	if strings.Contains(rec, "delete namespace aerolvm-workers") {
		t.Error("the shared worker namespace was deleted with the other cell's objects in it")
	}
	for _, w := range []string{
		"-n aerolvm-workers delete pods,services,secrets,configmaps,serviceaccounts,roles,rolebindings,networkpolicies,certificates.cert-manager.io,issuers.cert-manager.io -l aerolvm.io/cluster=aerolvm,aerolvm.io/cluster-namespace=aerolvm-system ",
		"-l aerolvm.io/cluster=aerolvm,!aerolvm.io/cluster-namespace ",
	} {
		if !strings.Contains(rec, w) {
			t.Errorf("the calls lack %q", w)
		}
	}
	if strings.Contains(rec, "-l aerolvm.io/cluster=aerolvm --") {
		t.Error("a delete selected by the cluster's name alone, which takes a same-named cell's objects")
	}
}

// cellMarked, one object's labels at a time.
func TestK8sUninstallCellMarked(t *testing.T) {
	un := unFor(map[string]string{}, "aerolvm-system", "aerolvm-workers")
	for _, tc := range []struct {
		name   string
		labels map[string]string
		want   bool
	}{
		{"this cell, with its namespace", map[string]string{"aerolvm.io/cluster": "aerolvm", "aerolvm.io/cluster-namespace": "aerolvm-system"}, true},
		{"this cell, from an older operator", map[string]string{"aerolvm.io/cluster": "aerolvm"}, true},
		{"a same-named cell of another namespace", map[string]string{"aerolvm.io/cluster": "aerolvm", "aerolvm.io/cluster-namespace": "team-b"}, false},
		{"another cell", map[string]string{"aerolvm.io/cluster": "cell-b", "aerolvm.io/cluster-namespace": "aerolvm-system"}, false},
		{"no cell", map[string]string{"aerolvm.io/cluster-namespace": "aerolvm-system"}, false},
		{"an empty namespace label", map[string]string{"aerolvm.io/cluster": "aerolvm", "aerolvm.io/cluster-namespace": ""}, false},
	} {
		if got := un.cellMarked(tc.labels); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	// In the leftover check too.
	for _, tc := range []struct {
		cellNS string
		want   bool
	}{{"aerolvm-system", true}, {"", true}, {"team-b", false}} {
		o := k8sLeftObject{kind: "ConfigMap", ns: "aerolvm-workers", name: "x-ca-pins", cell: "aerolvm", cellNS: tc.cellNS}
		if got := un.ownLeftover(o); got != tc.want {
			t.Errorf("cell namespace %q: %v, want %v", tc.cellNS, got, tc.want)
		}
	}
}
