package controller

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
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
// URL from the pod IP. A server's internal URL and Raft address are its
// advertised name too, at the ports internal/nodejoin's addressSettings
// writes.
func TestNodeRecordIsWhatTheStampedNodeSends(t *testing.T) {
	c := testCluster()
	c.Spec.Edge.Domain = "sandboxes.example.com"
	cases := []struct {
		template string
		in       StampInput
	}{
		{TemplateGateway, StampInput{Node: node("prod-gateway-k2m4q", v1.RoleGateway, "", "z-b"), Namespace: testNS}},
		{TemplateWorker, StampInput{Node: node("prod-general-abcde", v1.RoleWorker, "general", "z-c"), Namespace: testWorkerNS, Pool: &c.Spec.WorkerPools[0]}},
		{TemplateServer, StampInput{Node: node("prod-server-2", v1.RoleServer, "", "z-c"), Namespace: testNS, PVC: "data-prod-server-2"}},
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
			if in.Node.Spec.Role == v1.RoleServer {
				if want.InternalURL != "" {
					t.Fatalf("a server pod sets SB_CLUSTER_INTERNAL_ADVERTISE=%s; the record expects its name", want.InternalURL)
				}
				want.InternalURL = "https://" + net.JoinHostPort(adv, "7002")
				want.RaftAddr = net.JoinHostPort(adv, "7000")
			}
			got := NodeRecord(c, in.Node.Spec.Role, in.Node.Name, in.Namespace)
			if got.BuildVersion != c.Spec.Version+strings.Repeat("x", recordVersionRoom-len(c.Spec.Version)) || got.PATScope != "host" ||
				!got.Restarting || got.FSMOpsVersion != recordFSMOps || got.Arch != recordArch {
				t.Fatalf("room for the values the spec does not fix: %+v", got)
			}
			// A server with the cluster's own CA says "ck", true or false
			// by what it holds at run time; the room kept is for false.
			if isServer := in.Node.Spec.Role == v1.RoleServer; (got.CAKeyHeld != nil) != isServer || (isServer && *got.CAKeyHeld) {
				t.Fatalf("ck = %v for a %s", got.CAKeyHeld, in.Node.Spec.Role)
			}
			// Any server may run behind trusted join proxies (#2785): the
			// room kept is a token's length.
			if isServer := in.Node.Spec.Role == v1.RoleServer; (got.JoinProxy == recordJoinProxy) != isServer {
				t.Fatalf("jp = %q for a %s", got.JoinProxy, in.Node.Spec.Role)
			}
			got.BuildVersion, got.PATScope, got.Restarting, got.FSMOpsVersion, got.Arch, got.CAKeyHeld, got.JoinProxy = "", "", false, 0, "", nil, ""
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

// TestNodeRecordCountsEveryField: the record the name check measures sets
// every field a node of that role, in that shape of cell, can gossip. Only
// fields it never sends are left empty: the Raft address off a server, "lk"
// off a control-only cell's server, "cl" off a remote cell's gateway. A
// field added to gossipwire.NodeMeta fails here until NodeRecord counts
// it, so the check never measures less than a node sends ("cl" and "lk"
// were missed that way). Each flag is checked against the settings
// addOrchestrator gives the pod, which are what make sandboxd send it.
func TestNodeRecordCountsEveryField(t *testing.T) {
	shapes := map[string]func() *v1.AerolCluster{"flat": testCluster, "remote": remoteCluster, "control-only": controlOnlyCluster, "external-CA": externalCACluster}
	for _, tc := range []struct {
		shape, role string
		absent      []string
	}{
		{"flat", v1.RoleServer, []string{"cl", "lk"}},
		{"flat", v1.RoleGateway, []string{"raft_addr", "cl", "lk", "ck", "jp"}},
		{"flat", v1.RoleWorker, []string{"raft_addr", "cl", "lk", "ck", "jp"}},
		{"control-only", v1.RoleServer, []string{"cl"}},
		{"remote", v1.RoleGateway, []string{"raft_addr", "lk", "ck", "jp"}},
		{"remote", v1.RoleWorker, []string{"raft_addr", "cl", "lk", "ck", "jp"}},
		// The bank's issuer signs every certificate: no node holds a CA
		// key, so none says "ck".
		{"external-CA", v1.RoleServer, []string{"cl", "lk", "ck"}},
	} {
		t.Run(tc.shape+" "+tc.role, func(t *testing.T) {
			c := shapes[tc.shape]()
			c.Spec.Edge.Domain = "sandboxes.example.com"
			name := "prod-" + tc.role + "-1"
			m := NodeRecord(c, tc.role, name, testNS)
			if got := unset(m); !slices.Equal(got, tc.absent) {
				t.Fatalf("NodeRecord leaves %q empty, want only %q", got, tc.absent)
			}
			spec := corev1.PodSpec{Containers: []corev1.Container{{Name: AgentContainer}}}
			addOrchestrator(&spec, StampInput{Cluster: c, Node: node(name, tc.role, "", "z-a")})
			env := spec.Containers[0].Env
			serves := envValue(env, "SB_CLUSTER_LINK_LISTEN") != ""
			holds := tc.role == v1.RoleGateway && envValue(env, "SB_CLUSTER_ORCHESTRATOR") == "remote"
			if m.LinkServer != serves || m.CellLinked != holds {
				t.Fatalf("lk %v, cl %v; the pod serves the link %v, holds it %v", m.LinkServer, m.CellLinked, serves, holds)
			}
			// "ck" is counted at its longer value, false.
			if m.CAKeyHeld != nil && *m.CAKeyHeld {
				t.Fatal("ck counted as true; false is the longer record")
			}
		})
	}
}

// TestRefuseLongNamesCountsTheLinkFlags: in a control-only cell a server
// sends "lk", so its names are bound sooner than a flat cell's: the
// longest cluster name a flat cell takes is refused there, before a
// server's cut-down copy would lose its internal URL to the flag. In a
// remote cell a gateway sends "cl", so its whole record is bound sooner
// too. A flat cell's bounds do not move (its nodes send neither flag).
func TestRefuseLongNamesCountsTheLinkFlags(t *testing.T) {
	cluster, _, _ := chartNames(t)
	shaped := func(shape func() *v1.AerolCluster, name string) *v1.AerolCluster {
		c := shape()
		c.Name = name
		return c
	}
	flatServer := longestBy(t, cluster+"-", 253, func(name string) bool { return serverKeepsInternalURL(withNames(name, "a", "")) })
	linkServer := longestBy(t, cluster+"-", 253, func(name string) bool { return serverKeepsInternalURL(shaped(controlOnlyCluster, name)) })
	gatewayOf := func(shape func() *v1.AerolCluster) string {
		return longest(t, cluster+"-", 253, func(name string) gossipwire.NodeMeta {
			return NodeRecord(shaped(shape, name), v1.RoleGateway, GatewayName(name, "xxxxx"), testNS)
		})
	}
	flatGateway, linkedGateway := gatewayOf(testCluster), gatewayOf(remoteCluster)
	t.Logf("longest cluster name in namespace %s: servers %d (control-only %d), gateways %d (remote %d)",
		testNS, len(flatServer), len(linkServer), len(flatGateway), len(linkedGateway))
	if len(linkServer) >= len(flatServer) || len(linkedGateway) >= len(flatGateway) {
		t.Fatalf("the link flags bind no sooner: servers %d vs %d, gateways %d vs %d",
			len(linkServer), len(flatServer), len(linkedGateway), len(flatGateway))
	}
	if why := RefuseLongNames(shaped(controlOnlyCluster, linkServer), ""); why != "" {
		t.Fatalf("a control-only cell at its bound is refused: %s", why)
	}
	if why := RefuseLongNames(shaped(controlOnlyCluster, flatServer), ""); !strings.Contains(why, "a server would gossip") {
		t.Fatalf("a control-only cell with the longest flat name: refusal %q, want a server's", why)
	}
	if why := RefuseLongNames(withNames(flatServer, "a", ""), ""); why != "" {
		t.Fatalf("a flat cell at its bound is refused: %s", why)
	}
}

// unset is the JSON keys of m's empty fields.
func unset(m gossipwire.NodeMeta) []string {
	v := reflect.ValueOf(m)
	var out []string
	for i := range v.NumField() {
		if v.Field(i).IsZero() {
			key, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ",")
			out = append(out, key)
		}
	}
	return out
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
	return longestBy(t, prefix, max, func(name string) bool { return len(gossipwire.Encode(record(name))) <= gossipwire.MaxSize })
}

// serverKeepsInternalURL: what gossip sends for c's last server, its
// record whole or cut down by the real rule, still holds its internal URL.
func serverKeepsInternalURL(c *v1.AerolCluster) bool {
	rec := NodeRecord(c, v1.RoleServer, ServerName(c.Name, int(c.Spec.Servers.Count)-1), c.Namespace)
	_, dropped := gossipwire.Fit(rec, gossipwire.MaxSize)
	return !slices.Contains(dropped, "internal_url")
}

// longestBy is the longest name of the form prefix+"n..." that fits says
// fits.
func longestBy(t *testing.T, prefix string, max int, fits func(string) bool) string {
	t.Helper()
	best := ""
	for n := 1; len(prefix)+n <= max; n++ {
		name := prefix + strings.Repeat("n", n)
		if !fits(name) {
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
	// The cluster name binds a gateway (whole record) and a server (its
	// first cut-down copy), both in the release namespace; the shorter
	// bound wins.
	gatewayCluster := longest(t, cluster+"-", 253, func(name string) gossipwire.NodeMeta {
		return NodeRecord(withNames(name, "a", domain), v1.RoleGateway, GatewayName(name, "xxxxx"), testNS)
	})
	serverCluster := longestBy(t, cluster+"-", 253, func(name string) bool { return serverKeepsInternalURL(withNames(name, "a", domain)) })
	longCluster, clusterBinds := gatewayCluster, "a gateway would gossip"
	if len(serverCluster) < len(gatewayCluster) {
		longCluster, clusterBinds = serverCluster, "a server would gossip"
	}
	t.Logf("longest from the chart's names, with a %d-character edge.domain: worker namespace %d characters, pool %d, cluster name %d (gateways %d, servers %d)",
		len(domain), len(ns), len(longPool), len(longCluster), len(gatewayCluster), len(serverCluster))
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
		{name: "a cluster name one character longer", cluster: longCluster + "n", pool: "a", workerNS: "w", want: clusterBinds},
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
			// A server's first cut-down copy has no public host, so the
			// domain is not what to shorten there.
			shorten := "edge.domain (35)"
			if strings.Contains(why, "a server") {
				shorten = "internal URL"
			}
			if why != "" && (!strings.Contains(why, "512-byte limit") || !strings.Contains(why, shorten)) {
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

// TestRefuseLongServerNames: a server's name is in its record four times,
// so its whole record is cut long before a gateway's. That alone is not
// refused: its first cut-down copy loses only the display name. It is
// refused once that copy does not fit either, which would lose its
// internal URL. The bound is found with the real record builder and the
// real cut-down rule (gossipwire.Fit).
func TestRefuseLongServerNames(t *testing.T) {
	cluster, _, _ := chartNames(t)
	rec := NodeRecord(withNames(cluster, "a", ""), v1.RoleServer, ServerName(cluster, 2), testNS)
	if t.Logf("chart names, server: %d bytes", len(gossipwire.Encode(rec))); len(gossipwire.Encode(rec)) > gossipwire.MaxSize {
		t.Fatalf("the chart's server record is cut: %d bytes", len(gossipwire.Encode(rec)))
	}
	long := longestBy(t, cluster+"-", 253, func(name string) bool { return serverKeepsInternalURL(withNames(name, "a", "")) })
	gateway := longest(t, cluster+"-", 253, func(name string) gossipwire.NodeMeta {
		return NodeRecord(withNames(name, "a", ""), v1.RoleGateway, GatewayName(name, "xxxxx"), testNS)
	})
	t.Logf("in namespace %s with no edge domain: servers allow a cluster name of %d characters, gateways %d", testNS, len(long), len(gateway))
	if len(long) >= len(gateway) {
		t.Fatalf("servers should bind first here: servers %d, gateways %d", len(long), len(gateway))
	}
	// At the bound the whole record is cut, but what gossip sends keeps
	// the internal URL, and nothing is refused. It goes without the
	// display name, "ck" (#2473) and "jp" (#2785), which a cut drops first.
	c := withNames(long, "a", "")
	rec = NodeRecord(c, v1.RoleServer, ServerName(long, 2), testNS)
	sent, dropped := gossipwire.Fit(rec, gossipwire.MaxSize)
	t.Logf("at the bound: %d bytes whole, %d bytes sent without %v", len(gossipwire.Encode(rec)), len(sent), dropped)
	if len(gossipwire.Encode(rec)) <= gossipwire.MaxSize || !slices.Equal(dropped, []string{"node_name", "ck", "jp"}) {
		t.Fatalf("at the bound: %d bytes, cut-down drops %v", len(gossipwire.Encode(rec)), dropped)
	}
	if why := RefuseLongNames(c, ""); why != "" {
		t.Fatalf("a server whose cut-down copy fits is refused: %s", why)
	}
	// One character more: the cut-down copy loses the internal URL.
	why := RefuseLongNames(withNames(long+"n", "a", ""), "")
	t.Log(why)
	for _, want := range []string{"a server would gossip", "512-byte limit", "internal URL",
		"the cluster name (" + strconv.Itoa(len(long)+1) + " characters)", "namespace " + testNS + " (" + strconv.Itoa(len(testNS)) + ")"} {
		if !strings.Contains(why, want) {
			t.Fatalf("refusal %q lacks %q", why, want)
		}
	}
	if strings.Contains(why, "edge.domain") {
		t.Fatalf("a server's cut-down copy has no public host; the domain is not what to shorten: %s", why)
	}
	// Five servers: the last name is as long (one digit), so the bound is
	// the same.
	five := withNames(long, "a", "")
	five.Spec.Servers.Count = 5
	if why := RefuseLongNames(five, ""); why != "" {
		t.Fatalf("five servers at the bound: %s", why)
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

	// Nodes but no Bootstrapped condition: a status lost in a restore, or
	// servers made before server 0 answered. Something runs, so the names
	// are not refused and the reconcile goes on.
	server := node(ServerName("prod", 0), v1.RoleServer, "", "z-a")
	server.Labels = map[string]string{LabelCluster: "prod"}
	r, _, cl = clusterRig(t, long(), templates(t), server)
	got = reconcileCluster(t, r)
	if meta.FindStatusCondition(got.Status.Conditions, CondRefused) != nil || got.Status.Phase == "Refused" {
		t.Fatalf("a cluster with nodes was refused for its names: %+v", got.Status)
	}
	if nodes := nodesByRole(t, cl); len(nodes[v1.RoleServer]) != 1 {
		t.Fatalf("servers = %v", nodes[v1.RoleServer])
	}

	// Refused, then fixed (a shorter domain): the next pass clears it.
	r, _, cl = clusterRig(t, long(), templates(t))
	if got := reconcileCluster(t, r); got.Status.Phase != "Refused" {
		t.Fatalf("status = %+v", got.Status)
	}
	got.Spec.Edge.Domain = "sandboxes.example.com"
	if err := cl.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	got = reconcileCluster(t, r)
	if meta.FindStatusCondition(got.Status.Conditions, CondRefused) != nil || got.Status.Phase == "Refused" {
		t.Fatalf("still refused after the fix: %+v", got.Status)
	}
	if nodes := nodesByRole(t, cl); len(nodes[v1.RoleServer]) == 0 {
		t.Fatalf("the fixed cluster made no servers: %v", nodes)
	}
}
