package daemon

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// peersValues writes a values file that sets networkPolicy.extraEgressPeers
// to list (YAML), and returns its path.
func peersValues(t *testing.T, list string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "values.yaml")
	if err := os.WriteFile(path, []byte("networkPolicy:\n  extraEgressPeers: "+list+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// workerEgressRules is the egress rules of the worker pods' policy.
func workerEgressRules(t *testing.T, rendered string) []any {
	t.Helper()
	np := chartObject(chartDocs(t, rendered), "NetworkPolicy", "t-worker-egress")
	if np == nil {
		t.Fatal("no worker egress NetworkPolicy")
	}
	rules, _ := dig(np, "spec")["egress"].([]any)
	return rules
}

// networkPolicy.extraEgressPeers opens pods by their labels, on the ports
// given, as rules of the worker pods' egress policy: a key store in the
// same cluster, which a CIDR rule cannot admit under Cilium (#2780). Each
// entry is one rule, added after the chart's own, which stay as they were.
// Single and cluster mode alike.
func TestChartExtraEgressPeers(t *testing.T) {
	helm := chartHelm(t)
	const list = `
    - to:
        - namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: openbao } }
          podSelector: { matchLabels: { app.kubernetes.io/name: openbao } }
      ports:
        - { protocol: TCP, port: 8200 }
    - to:
        - namespaceSelector:
            matchExpressions: [{ key: kubernetes.io/metadata.name, operator: In, values: [vault, vault-dr] }]
          podSelector:
            matchExpressions: [{ key: app, operator: In, values: [vault] }]
      ports:
        - { port: 8201 }`
	var want []any
	if err := yaml.Unmarshal([]byte(list), &want); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []struct {
		name  string
		flags []string
	}{{"single", nil}, {"cluster", chartClusterFlags}} {
		t.Run(mode.name, func(t *testing.T) {
			base, err := renderChart(helm, mode.flags...)
			if err != nil {
				t.Fatal(err)
			}
			out, err := renderChart(helm, append(slices.Clone(mode.flags), "-f", peersValues(t, list))...)
			if err != nil {
				t.Fatal(err)
			}
			before, after := workerEgressRules(t, base), workerEgressRules(t, out)
			if len(after) != len(before)+2 {
				t.Fatalf("%d rules, want the chart's %d and the 2 entries", len(after), len(before))
			}
			if !reflect.DeepEqual(after[:len(before)], before) {
				t.Errorf("the chart's own rules changed:\n%v\nwant\n%v", after[:len(before)], before)
			}
			if !reflect.DeepEqual(after[len(before):], want) {
				t.Errorf("the entries rendered as\n%v\nwant\n%v", after[len(before):], want)
			}
		})
	}
	// With none, the policy has no such rule.
	out, err := renderChart(helm)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "networkPolicy.extraEgressPeers") {
		t.Error("the default render names networkPolicy.extraEgressPeers")
	}
}

// What would undo the wall is refused, naming the entry. The worker pod is
// privileged and carries every sandbox's traffic, so a peer must name a
// namespace and pods in it by label values it lists: a selector that is
// empty or missing, or that uses Exists, DoesNotExist or NotIn, selects
// (almost) everything (#2794 review). A namespace is named by
// kubernetes.io/metadata.name alone, since another label can pick the
// cell's own, and the cell's own namespaces are refused. Also refused: an address (that is extraEgressCIDRs), a rule
// with no ports, and a shape the chart does not know.
func TestChartExtraEgressPeersRefusals(t *testing.T) {
	helm := chartHelm(t)
	const (
		ns   = `namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: openbao}}`
		pods = `podSelector: {matchLabels: {app: bao}}`
		port = `ports: [{port: 8200}]`
		ok   = `{to: [{` + ns + `, ` + pods + `}], ` + port + `}`
	)
	peer := func(p string) string { return `[{to: [{` + p + `}], ` + port + `}]` }
	for _, tc := range []struct {
		name, list, want string
		cluster          bool
	}{
		{name: "an address", list: peer(`ipBlock: {cidr: 10.1.2.3/32}`),
			want: "networkPolicy.extraEgressPeers[0].to[0]: an ipBlock goes in networkPolicy.extraEgressCIDRs"},
		// Empty selectors.
		{name: "every namespace", list: peer(`namespaceSelector: {}, ` + pods), want: "networkPolicy.extraEgressPeers[0].to[0].namespaceSelector selects everything"},
		{name: "every pod", list: peer(ns + `, podSelector: {}`), want: "networkPolicy.extraEgressPeers[0].to[0].podSelector selects everything"},
		{name: "empty labels and expressions", list: peer(`namespaceSelector: {matchLabels: {}, matchExpressions: []}, ` + pods),
			want: "networkPolicy.extraEgressPeers[0].to[0].namespaceSelector selects everything"},
		{name: "an empty peer", list: peer(``), want: "networkPolicy.extraEgressPeers[0].to[0].namespaceSelector: name the key store's namespace by a label"},
		// A missing selector: the worker's own namespace, or every pod of one.
		{name: "pods with no namespace", list: peer(pods), want: "to[0].namespaceSelector: name the key store's namespace by a label: a peer with no namespaceSelector opens the worker's own namespace"},
		{name: "a namespace with no pods", list: peer(ns), want: "to[0].podSelector: name the key store's pods by a label: a peer with no podSelector opens every pod of the namespace"},
		// Operators that select almost everything (the review's shapes).
		{name: "Exists on the namespace", list: peer(`namespaceSelector: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: Exists}]}, ` + pods),
			want: "to[0].namespaceSelector: each matchExpressions entry must be operator In with its values listed"},
		{name: "DoesNotExist on the namespace", list: peer(`namespaceSelector: {matchExpressions: [{key: team, operator: DoesNotExist}]}, ` + pods),
			want: "to[0].namespaceSelector: each matchExpressions entry must be operator In"},
		{name: "NotIn a namespace that is not there", list: peer(`namespaceSelector: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: NotIn, values: [nonexistent]}]}, ` + pods),
			want: "to[0].namespaceSelector: each matchExpressions entry must be operator In"},
		{name: "Exists on the pods", list: peer(ns + `, podSelector: {matchExpressions: [{key: app, operator: Exists}]}`),
			want: "to[0].podSelector: each matchExpressions entry must be operator In"},
		{name: "In with no values", list: peer(ns + `, podSelector: {matchExpressions: [{key: app, operator: In, values: []}]}`),
			want: "to[0].podSelector: each matchExpressions entry must be operator In with its values listed"},
		{name: "a good label beside a bad expression", list: peer(`namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: openbao}, matchExpressions: [{key: x, operator: Exists}]}, ` + pods),
			want: "to[0].namespaceSelector: each matchExpressions entry must be operator In"},
		{name: "an expression not a map", list: peer(ns + `, podSelector: {matchExpressions: [app]}`), want: "to[0].podSelector: each matchExpressions entry is a map"},
		{name: "a field a selector has not", list: peer(ns + `, podSelector: {matchLabels: {app: bao}, matchFields: {}}`),
			want: "to[0].podSelector: matchFields is not a field of a selector"},
		// A namespace named by another label: it can pick the cell's own
		// (#2794 review). The worker namespace carries
		// pod-security.kubernetes.io/enforce: privileged, so this peer
		// would open its workers' API on 21212; the release's namespace
		// the same way by its labels.
		{name: "the worker namespace by its pod-security label", cluster: true,
			list: `[{to: [{namespaceSelector: {matchLabels: {pod-security.kubernetes.io/enforce: privileged}}, podSelector: {matchLabels: {app.kubernetes.io/name: aerolvm}}}], ports: [{protocol: TCP, port: 21212}]}]`,
			want: "to[0].namespaceSelector may name namespaces by kubernetes.io/metadata.name alone"},
		{name: "the release's namespace by an expression on another label",
			list: peer(`namespaceSelector: {matchExpressions: [{key: pod-security.kubernetes.io/enforce, operator: In, values: [privileged, baseline]}]}, ` + pods),
			want: "to[0].namespaceSelector may name namespaces by kubernetes.io/metadata.name alone"},
		{name: "the name and another label", list: peer(`namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: openbao, team: platform}}, ` + pods),
			want: "to[0].namespaceSelector may name namespaces by kubernetes.io/metadata.name alone"},
		{name: "the name in both forms", list: peer(`namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: openbao}, matchExpressions: [{key: kubernetes.io/metadata.name, operator: In, values: [openbao]}]}, ` + pods),
			want: "to[0].namespaceSelector may name namespaces by kubernetes.io/metadata.name alone"},
		{name: "the name and an expression on another label", list: peer(`namespaceSelector: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: In, values: [openbao]}, {key: team, operator: In, values: [platform]}]}, ` + pods),
			want: "to[0].namespaceSelector may name namespaces by kubernetes.io/metadata.name alone"},
		// The cell's own namespaces.
		{name: "the release's namespace by label", list: peer(`namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: aerolvm-system}}, ` + pods),
			want: "to[0].namespaceSelector names namespace aerolvm-system, one of this cell's own"},
		{name: "the release's namespace in a list", list: peer(`namespaceSelector: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: In, values: [openbao, aerolvm-system]}]}, ` + pods),
			want: "to[0].namespaceSelector names namespace aerolvm-system, one of this cell's own"},
		{name: "the worker namespace", list: peer(`namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: aerolvm-workers}}, ` + pods), cluster: true,
			want: "to[0].namespaceSelector names namespace aerolvm-workers, one of this cell's own (aerolvm-system, aerolvm-workers)"},
		// The entry's shape.
		{name: "no ports", list: `[{to: [{` + ns + `, ` + pods + `}]}]`, want: "networkPolicy.extraEgressPeers[0].ports: list the ports to open"},
		{name: "an empty port list", list: `[{to: [{` + ns + `, ` + pods + `}], ports: []}]`, want: "networkPolicy.extraEgressPeers[0].ports: list the ports to open"},
		{name: "no peers", list: `[{` + port + `}]`, want: "networkPolicy.extraEgressPeers[0].to: list at least one peer"},
		{name: "peers not a list", list: `[{to: {` + pods + `}, ` + port + `}]`, want: "networkPolicy.extraEgressPeers[0].to: list at least one peer"},
		{name: "a field of another kind of rule", list: `[{to: [{` + ns + `, ` + pods + `}], ` + port + `, from: []}]`,
			want: "networkPolicy.extraEgressPeers[0]: from is not a field of an entry"},
		{name: "a field a peer has not", list: peer(pods + `, namespace: openbao`), want: "networkPolicy.extraEgressPeers[0].to[0]: namespace is not a field of a peer"},
		{name: "an entry not a map", list: `[openbao]`, want: "networkPolicy.extraEgressPeers[0]: each entry is a map"},
		{name: "a peer not a map", list: `[{to: [openbao], ` + port + `}]`, want: "networkPolicy.extraEgressPeers[0].to[0]: each peer is a map"},
		{name: "the second entry too", list: `[` + ok + `, {to: [{namespaceSelector: {}, ` + pods + `}], ` + port + `}]`,
			want: "networkPolicy.extraEgressPeers[1].to[0].namespaceSelector selects everything"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var flags []string
			if tc.cluster {
				flags = slices.Clone(chartClusterFlags)
			}
			_, err := renderChart(helm, append(flags, "-f", peersValues(t, tc.list))...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	// What a key store needs passes: a namespace and its pods by listed
	// label values, in single and cluster mode. The worker namespace's name
	// is a cell's own only in cluster mode.
	for _, tc := range []struct {
		list    string
		cluster bool
	}{
		{`[` + ok + `]`, false},
		{`[` + ok + `]`, true},
		{peer(`namespaceSelector: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: In, values: [openbao]}]}, podSelector: {matchLabels: {app: bao}, matchExpressions: [{key: tier, operator: In, values: [a, b]}]}`), true},
		{peer(`namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: aerolvm-workers}}, ` + pods), false},
	} {
		var flags []string
		if tc.cluster {
			flags = slices.Clone(chartClusterFlags)
		}
		if _, err := renderChart(helm, append(flags, "-f", peersValues(t, tc.list))...); err != nil {
			t.Errorf("%s (cluster %v): %v", tc.list, tc.cluster, err)
		}
	}
}
