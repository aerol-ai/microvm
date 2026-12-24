package cluster

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/hashicorp/memberlist"
	"gopkg.in/yaml.v3"
)

// chartNames reads the names the Helm chart gives a cluster: its name and
// worker namespace from values.yaml, and a pool name from the bank example
// (values.yaml ships no pool).
func chartNames(t *testing.T) (cluster, workerNS, pool string) {
	t.Helper()
	read := func(file string, into any) {
		raw, err := os.ReadFile(filepath.Join("..", "..", "charts", "aerolvm", file))
		if err != nil {
			t.Fatal(err)
		}
		if err := yaml.Unmarshal(raw, into); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
	}
	var values, bank struct {
		Cluster struct {
			Name            string `yaml:"name"`
			WorkerNamespace string `yaml:"workerNamespace"`
			WorkerPools     []struct {
				Name string `yaml:"name"`
			} `yaml:"workerPools"`
		} `yaml:"cluster"`
	}
	read("values.yaml", &values)
	read("values-bank-eks.yaml", &bank)
	if values.Cluster.Name == "" || values.Cluster.WorkerNamespace == "" || len(bank.Cluster.WorkerPools) == 0 {
		t.Fatalf("chart names not found: %+v %+v", values, bank)
	}
	return values.Cluster.Name, values.Cluster.WorkerNamespace, bank.Cluster.WorkerPools[0].Name
}

// TestNodeMetaFitsOperatorNodeNames is the 512-byte trap for the stable
// names the Kubernetes operator gives gateways and workers: each advertises
// <node>.<cluster>-gateways|workers.<namespace>.svc for its API URL and data
// plane (the cluster stores both with each sandbox it places), its pod IP
// for its internal URL (only gossip carries that, refreshed at each start),
// and, as every Agent does, no Raft address. The extras are the worst a
// node sends: a long public host, host PAT scope, a long pre-release
// version, the restart notice and, on a gateway, "cl" (a remote cell's
// gateway sends it while it holds the link). With the chart's own names
// nothing is cut; with longer ones the cut-down copy still keeps the two fields
// forwarding and links need. The operator refuses names past the limit
// (operator/internal/controller RefuseLongNames).
func TestNodeMetaFitsOperatorNodeNames(t *testing.T) {
	cluster, workerNS, pool := chartNames(t)
	const releaseNS = "aerolvm-system" // the namespace the docs install into
	cases := []struct {
		name, node, service, namespace, role string
		// full is true when no field may be cut.
		full bool
	}{
		{name: "worker with the chart's names", node: cluster + "-" + pool + "-k2m4q", service: cluster + "-workers", namespace: workerNS, role: config.NodeRoleWorker, full: true},
		{name: "gateway with the chart's names", node: cluster + "-gateway-k2m4q", service: cluster + "-gateways", namespace: releaseNS, role: config.NodeRoleIngress, full: true},
		{name: "worker with longer names", node: "payments-prod-gvisor-general-k2m4q", service: "payments-prod-workers", namespace: "aerolvm-workers-payments", role: config.NodeRoleWorker},
		{name: "gateway with longer names", node: "payments-prod-gateway-k2m4q", service: "payments-prod-gateways", namespace: "aerolvm-system-payments", role: config.NodeRoleIngress},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := tc.node + "." + tc.service + "." + tc.namespace + ".svc"
			d := newGossipDelegate(tc.node, tc.node, "http://"+host+":21212", host, "", "https://10.244.123.234:7002",
				tc.role, "sandboxes.payments-bank.example.com", nil)
			d.buildVersion = "v10.20.30-rc.10"
			d.patScope = "host"
			d.restarting = true
			d.cellLinked = tc.role == config.NodeRoleIngress
			d.refreshMeta()
			enc := d.NodeMeta(memberlist.MetaMaxSize)
			t.Logf("%s: full meta %d bytes, gossiped %d bytes", host, len(d.encoded), len(enc))
			if len(enc) > memberlist.MetaMaxSize {
				t.Fatalf("meta is %d bytes", len(enc))
			}
			if tc.full && len(d.encoded) > memberlist.MetaMaxSize {
				t.Fatalf("full meta is %d bytes, over %d: peers get a cut-down copy", len(d.encoded), memberlist.MetaMaxSize)
			}
			var meta nodeMeta
			if err := json.Unmarshal(enc, &meta); err != nil {
				t.Fatal(err)
			}
			if meta.InternalURL != "https://10.244.123.234:7002" || meta.DataPlaneHost != host || meta.APIURL != "http://"+host+":21212" {
				t.Fatalf("decoded meta lost an address: %+v (%d bytes, full meta %d bytes)", meta, len(enc), len(d.encoded))
			}
		})
	}
}
