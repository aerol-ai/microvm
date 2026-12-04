package controller

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/yaml"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/pkg/gossipwire"
)

// TestNodeRecordIsWhatTheStampedNodeSends: the record the name check
// measures holds the addresses a stamped gateway or worker pod gives
// sandboxd. Node ID, name and role come from the pod's env; the name it
// advertises from its setup command, which internal/nodejoin's
// addressSettings turns into its API URL and data-plane host; its internal
// URL from the pod IP.
func TestNodeRecordIsWhatTheStampedNodeSends(t *testing.T) {
	c := testCluster()
	c.Spec.Edge.Domain = "sandboxes.example.com"
	cases := []struct {
		template string
		in       StampInput
	}{
		{TemplateGateway, StampInput{Node: node("prod-gateway-k2m4q", v1.RoleGateway, "", "z-b"), Namespace: testNS}},
		{TemplateWorker, StampInput{Node: node("prod-general-abcde", v1.RoleWorker, "general", "z-c"), Namespace: testWorkerNS, Pool: &c.Spec.WorkerPools[0]}},
	}
	for _, tc := range cases {
		t.Run(tc.in.Node.Spec.Role, func(t *testing.T) {
			in := tc.in
			in.Cluster, in.Version, in.JoinURL, in.JoinCA = c, "v0.7.2", testJoinURL, testJoinCA
			pod, err := Stamp(mustTemplate(t, tc.template), in)
			if err != nil {
				t.Fatal(err)
			}
			vars := kubeletEnv(pod.Spec.Containers[containerIndex(pod.Spec.Containers, AgentContainer)].Env, recordPodIP)
			get := func(name string) (v string) {
				for _, kv := range vars {
					if k, val, _ := strings.Cut(kv, "="); k == name {
						v = val
					}
				}
				return v
			}
			setup := pod.Spec.InitContainers[len(pod.Spec.InitContainers)-1].Command[2]
			_, rest, ok := strings.Cut(setup, "--advertise ")
			adv, err := strconv.Unquote(strings.Fields(rest)[0])
			if !ok || err != nil {
				t.Fatalf("no --advertise in %s", setup)
			}
			want := gossipwire.NodeMeta{
				NodeID: get("SB_NODE_ID"), NodeName: get("SB_NODE_NAME"), Role: get("SB_NODE_ROLE"),
				APIURL: "http://" + net.JoinHostPort(adv, get("SB_API_PORT")), DataPlaneHost: adv,
				InternalURL: get("SB_CLUSTER_INTERNAL_ADVERTISE"), PublicHost: c.Spec.Edge.Domain,
			}
			got := NodeRecord(c, in.Node.Spec.Role, in.Node.Name, in.Namespace)
			if got.BuildVersion != c.Spec.Version+strings.Repeat("x", recordVersionRoom-len(c.Spec.Version)) || got.PATScope != "host" ||
				!got.Restarting || got.FSMOpsVersion != recordFSMOps || got.Arch != recordArch {
				t.Fatalf("room for the values the spec does not fix: %+v", got)
			}
			got.BuildVersion, got.PATScope, got.Restarting, got.FSMOpsVersion, got.Arch = "", "", false, 0, ""
			if got != want {
				t.Fatalf("NodeRecord = %+v\n the pod sends %+v", got, want)
			}
		})
	}
	// A version longer than the room kept is counted whole.
	long := testCluster()
	long.Spec.Version = "v0.7.2-rc.1+" + strings.Repeat("b", 40)
	if got := NodeRecord(long, v1.RoleWorker, "w", testWorkerNS).BuildVersion; got != long.Spec.Version {
		t.Fatalf("BuildVersion = %q", got)
	}
}

// chartNames are the names the chart gives a cluster: its name and worker
// namespace from values.yaml, and a pool name from the bank example.
func chartNames(t *testing.T) (cluster, workerNS, pool string) {
	t.Helper()
	read := func(file string, into any) {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "charts", "aerolvm", file))
		if err != nil {
			t.Fatal(err)
		}
		if err := yaml.Unmarshal(raw, into); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
	}
	var values, bank struct {
		Cluster struct {
			Name            string `json:"name"`
			WorkerNamespace string `json:"workerNamespace"`
			WorkerPools     []struct {
				Name string `json:"name"`
			} `json:"workerPools"`
		} `json:"cluster"`
	}
	read("values.yaml", &values)
	read("values-bank-eks.yaml", &bank)
	if values.Cluster.Name == "" || values.Cluster.WorkerNamespace == "" || len(bank.Cluster.WorkerPools) == 0 {
		t.Fatalf("chart names not found: %+v %+v", values, bank)
	}
	return values.Cluster.Name, values.Cluster.WorkerNamespace, bank.Cluster.WorkerPools[0].Name
}

// longest is the longest name of the form prefix+"n..." whose node
// record stays within the limit, found with the real record builder:
// record(name) is the record that name gives.
func longest(t *testing.T, prefix string, max int, record func(string) gossipwire.NodeMeta) string {
	t.Helper()
	best := ""
	for n := 1; len(prefix)+n <= max; n++ {
		name := prefix + strings.Repeat("n", n)
		if len(gossipwire.Encode(record(name))) > gossipwire.MaxSize {
			break
		}
		best = name
	}
	if best == "" || len(best) == max {
		t.Fatalf("prefix %q: longest name that fits is %q; the search needs a name that does not", prefix, best)
	}
	return best
}

// withNames is testCluster renamed, with one pool and an edge domain.
func withNames(cluster, pool, domain string) *v1.AerolCluster {
	c := testCluster()
	c.Name, c.Spec.WorkerPools[0].Name, c.Spec.Edge.Domain = cluster, pool, domain
	return c
}

// TestRefuseLongNames: the chart's own names fit whole with room to
// spare. At the longest names that fit (found with the real record
// builder, for each of the worker namespace, the pool name and the cluster
// name), nothing is cut and nothing is refused; one character more is
// refused, at the size where gossip would cut the record.
func TestRefuseLongNames(t *testing.T) {
	const domain = "sandboxes.payments-bank.example.com"
	cluster, workerNS, pool := chartNames(t)
	chart := withNames(cluster, pool, domain)
	for _, n := range []struct{ role, name, ns string }{
		{v1.RoleGateway, GatewayName(cluster, "k2m4q"), testNS},
		{v1.RoleWorker, WorkerName(cluster, pool, "k2m4q"), workerNS},
	} {
		t.Logf("chart names, %s: %d bytes", n.role, len(gossipwire.Encode(NodeRecord(chart, n.role, n.name, n.ns))))
	}
	if why := RefuseLongNames(chart, workerNS); why != "" {
		t.Fatalf("the chart's names are refused: %s", why)
	}
	// With the chart's names, a long edge domain still fits.
	longDomain := longest(t, "d.", 253, func(d string) gossipwire.NodeMeta {
		return NodeRecord(withNames(cluster, pool, d), v1.RoleWorker, WorkerName(cluster, pool, "xxxxx"), workerNS)
	})
	if t.Logf("chart names: the longest edge.domain is %d characters", len(longDomain)); len(longDomain) < 80 {
		t.Fatalf("with the chart's names, edge.domain fits only up to %d characters", len(longDomain))
	}

	// From the chart's names: the longest worker namespace, the longest
	// pool, and the longest cluster name (its gateways in the release
	// namespace bind first).
	worker := func(cluster, pool, ns string) gossipwire.NodeMeta {
		return NodeRecord(withNames(cluster, pool, domain), v1.RoleWorker, WorkerName(cluster, pool, "xxxxx"), ns)
	}
	ns := longest(t, workerNS+"-", 63, func(ns string) gossipwire.NodeMeta { return worker(cluster, pool, ns) })
	longPool := longest(t, pool+"-", 40, func(p string) gossipwire.NodeMeta { return worker(cluster, p, workerNS) })
	longCluster := longest(t, cluster+"-", 253, func(name string) gossipwire.NodeMeta {
		return NodeRecord(withNames(name, "a", domain), v1.RoleGateway, GatewayName(name, "xxxxx"), testNS)
	})
	t.Logf("longest from the chart's names, with a %d-character edge.domain: worker namespace %d characters, pool %d, cluster name %d",
		len(domain), len(ns), len(longPool), len(longCluster))
	cases := []struct {
		name                    string
		cluster, pool, workerNS string
		want                    string
	}{
		{name: "the longest worker namespace", cluster: cluster, pool: pool, workerNS: ns},
		{name: "a worker namespace one character longer", cluster: cluster, pool: pool, workerNS: ns + "n", want: "a worker in pool " + pool},
		{name: "the longest pool", cluster: cluster, pool: longPool, workerNS: workerNS},
		{name: "a pool one character longer", cluster: cluster, pool: longPool + "n", workerNS: workerNS,
			want: "the pool name (" + strconv.Itoa(len(longPool)+1) + ")"},
		{name: "the longest cluster name", cluster: longCluster, pool: "a", workerNS: "w"},
		{name: "a cluster name one character longer", cluster: longCluster + "n", pool: "a", workerNS: "w", want: "a gateway would gossip"},
		{name: "no worker namespace: the workers run beside the gateways", cluster: cluster, pool: pool},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			why := RefuseLongNames(withNames(tc.cluster, tc.pool, domain), tc.workerNS)
			if why != "" {
				t.Log(why)
			}
			if (why == "") != (tc.want == "") || !strings.Contains(why, tc.want) {
				t.Fatalf("RefuseLongNames = %q, want %q", why, tc.want)
			}
			if why != "" && (!strings.Contains(why, "512-byte limit") || !strings.Contains(why, "edge.domain (35)")) {
				t.Fatalf("the refusal must name the limit and what to shorten: %s", why)
			}
		})
	}
	// At the boundary, the refusal and gossip agree: what passes is sent
	// whole, and one character more is what gossip would cut down.
	if _, dropped := gossipwire.Fit(worker(cluster, pool, ns), gossipwire.MaxSize); dropped != nil {
		t.Fatalf("the longest allowed names lose %v", dropped)
	}
	if _, dropped := gossipwire.Fit(worker(cluster, pool, ns+"n"), gossipwire.MaxSize); dropped == nil {
		t.Fatal("one character over the longest allowed names is not cut")
	}
	// No edge domain: the message leaves it out.
	if why := RefuseLongNames(withNames(longCluster+strings.Repeat("n", 80), "a", ""), ""); !strings.Contains(why, "or namespace "+testNS) ||
		strings.Contains(why, "edge.domain") {
		t.Fatalf("without a domain: %s", why)
	}
}

// TestNewClusterWithLongNamesIsRefused: a cluster whose names do not fit
// is refused before its first server starts, the case where the webhook
// could not answer; one already started is never refused for its names.
func TestNewClusterWithLongNamesIsRefused(t *testing.T) {
	long := func() *v1.AerolCluster { return withNames("prod", "general", strings.Repeat("d", 200)+".example.com") }
	r, _, cl := clusterRig(t, long(), templates(t))
	got := reconcileCluster(t, r)
	cond := meta.FindStatusCondition(got.Status.Conditions, CondRefused)
	if got.Status.Phase != "Refused" || cond == nil || cond.Reason != "NamesTooLong" || !strings.Contains(cond.Message, "512-byte limit") {
		t.Fatalf("status = %+v", got.Status)
	}
	if nodes := nodesByRole(t, cl); len(nodes) != 0 {
		t.Fatalf("a refused cluster made nodes: %v", nodes)
	}
	r, _, cl = clusterRig(t, bootstrapped(long()), templates(t))
	got = reconcileCluster(t, r)
	if meta.FindStatusCondition(got.Status.Conditions, CondRefused) != nil || got.Status.Phase == "Refused" {
		t.Fatalf("a started cluster was refused for its names: %+v", got.Status)
	}
	if nodes := nodesByRole(t, cl); len(nodes[v1.RoleServer]) == 0 {
		t.Fatalf("a started cluster stopped making nodes: %v", nodes)
	}
}
