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
        - podSelector:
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

// What would undo the wall is refused, naming the entry: a peer that
// selects every pod (what aerolvm k8s verify fails), an address (that is
// extraEgressCIDRs), a rule with no ports, and a shape the chart does not
// know.
func TestChartExtraEgressPeersRefusals(t *testing.T) {
	helm := chartHelm(t)
	const ok = `{to: [{podSelector: {matchLabels: {app: bao}}}], ports: [{port: 8200}]}`
	for _, tc := range []struct {
		name, list, want string
	}{
		{"an address", `[{to: [{ipBlock: {cidr: 10.1.2.3/32}}], ports: [{port: 8200}]}]`,
			"networkPolicy.extraEgressPeers[0].to[0]: an ipBlock goes in networkPolicy.extraEgressCIDRs"},
		{"every pod in every namespace", `[{to: [{namespaceSelector: {}}], ports: [{port: 8200}]}]`, "networkPolicy.extraEgressPeers[0].to[0] selects every pod"},
		{"both selectors empty", `[{to: [{namespaceSelector: {}, podSelector: {}}], ports: [{port: 8200}]}]`, "networkPolicy.extraEgressPeers[0].to[0] selects every pod"},
		{"empty labels", `[{to: [{namespaceSelector: {matchLabels: {}}, podSelector: {matchExpressions: []}}], ports: [{port: 8200}]}]`,
			"networkPolicy.extraEgressPeers[0].to[0] selects every pod"},
		{"an empty peer", `[{to: [{}], ports: [{port: 8200}]}]`, "networkPolicy.extraEgressPeers[0].to[0] selects every pod"},
		{"no ports", `[{to: [{podSelector: {matchLabels: {app: bao}}}]}]`, "networkPolicy.extraEgressPeers[0].ports: list the ports to open"},
		{"an empty port list", `[{to: [{podSelector: {matchLabels: {app: bao}}}], ports: []}]`, "networkPolicy.extraEgressPeers[0].ports: list the ports to open"},
		{"no peers", `[{ports: [{port: 8200}]}]`, "networkPolicy.extraEgressPeers[0].to: list at least one peer"},
		{"peers not a list", `[{to: {podSelector: {matchLabels: {app: bao}}}, ports: [{port: 8200}]}]`, "networkPolicy.extraEgressPeers[0].to: list at least one peer"},
		{"a field of another kind of rule", `[{to: [{podSelector: {matchLabels: {app: bao}}}], ports: [{port: 8200}], from: []}]`,
			"networkPolicy.extraEgressPeers[0]: from is not a field of an entry"},
		{"a field a peer has not", `[{to: [{podSelector: {matchLabels: {app: bao}}, namespace: openbao}], ports: [{port: 8200}]}]`,
			"networkPolicy.extraEgressPeers[0].to[0]: namespace is not a field of a peer"},
		{"an entry not a map", `[openbao]`, "networkPolicy.extraEgressPeers[0]: each entry is a map"},
		{"a peer not a map", `[{to: [openbao], ports: [{port: 8200}]}]`, "networkPolicy.extraEgressPeers[0].to[0]: each peer is a map"},
		{"the second entry too", `[` + ok + `, {to: [{namespaceSelector: {}}], ports: [{port: 8200}]}]`, "networkPolicy.extraEgressPeers[1].to[0] selects every pod"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := renderChart(helm, "-f", peersValues(t, tc.list))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	// A peer that names a namespace only, or pods in every namespace by
	// their labels, is not every pod.
	for _, list := range []string{
		`[{to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: openbao}}}], ports: [{port: 8200}]}]`,
		`[{to: [{namespaceSelector: {}, podSelector: {matchLabels: {app: bao}}}], ports: [{port: 8200}]}]`,
	} {
		if _, err := renderChart(helm, "-f", peersValues(t, list)); err != nil {
			t.Errorf("%s: %v", list, err)
		}
	}
}
