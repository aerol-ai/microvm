package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

// The chart takes the values aerolvm k8s install --managed writes for a
// k3s cell (cmd/aerolvm's TestK8sInstallK3sValuesFile pins them): a remote
// cell wrapped by Vault, in the zone the install labelled, with the worker
// pool it sized from the node, and its gateways private.
func TestChartK8sInstallK3sValues(t *testing.T) {
	helm := chartHelm(t)
	file := filepath.Join("..", "..", "cmd", "aerolvm", "testdata", "k8s_install", "k3s", "values-managed.yaml")
	if _, err := os.Stat(file); err != nil {
		t.Fatal(err)
	}
	out, err := renderChart(helm, "-f", file)
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	for _, d := range chartDocs(t, out) {
		if d["kind"] == "AerolCluster" {
			spec = dig(d, "spec")
		}
	}
	if spec == nil {
		t.Fatal("the install's values render no AerolCluster")
	}
	remote := dig(spec, "orchestrator", "remote")
	ring := dig(remote, "dataRing")
	if ring["provider"] != "vault" || dig(ring, "vaultTokenSecret")["name"] != "aerolvm-vault-token" ||
		dig(remote, "enrollmentTokenSecret")["name"] != "aerolvm-enrollment-token" {
		t.Errorf("spec.orchestrator.remote = %v", remote)
	}
	if svc := dig(spec, "gateways", "service"); svc["type"] != "ClusterIP" {
		t.Errorf("spec.gateways.service = %v, want ClusterIP", svc)
	}
	pools, _ := spec["workerPools"].([]any)
	if len(pools) != 1 {
		t.Fatalf("spec.workerPools = %v", pools)
	}
	pool, _ := pools[0].(map[string]any)
	if m := dig(pool, "machine"); pool["name"] != "general" || m["allocatableMemoryMiB"] != 31949 || pool["provisioner"] != "none" {
		t.Errorf("the pool is %v", pool)
	}
	if zones, _ := spec["zones"].([]any); len(zones) != 1 || zones[0] != "rack-1" {
		t.Errorf("spec.zones = %v", spec["zones"])
	}
}
