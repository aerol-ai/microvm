package daemon

import (
	"fmt"
	"slices"
	"testing"
)

// A trial cell's servers read their caps live from the ConfigMap
// <cluster>-cell-limits (operator cell_limits_file.go). Who may write it
// may lift a trial's caps. The operator updates it by name; no other
// account the chart makes writes any ConfigMap that could be it.
func TestChartOnlyTheOperatorWritesTheCellLimits(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, append(slices.Clone(chartClusterFlags),
		"--set", "cluster.orchestrator.controlOnly.enabled=true", "--set", "identity.enabled=true")...)
	if err != nil {
		t.Fatal(err)
	}
	docs := chartDocs(t, out)
	const name = "aerolvm-cell-limits"
	op := fmt.Sprint(dig(dig(dig(chartObject(docs, "Deployment", "t-operator"), "spec"), "template"), "spec")["serviceAccountName"])

	list := func(rule map[string]any, key string) []string {
		var out []string
		raw, _ := rule[key].([]any)
		for _, v := range raw {
			out = append(out, fmt.Sprint(v))
		}
		return out
	}
	anyOf := func(have []string, want ...string) bool {
		for _, w := range want {
			if slices.Contains(have, w) {
				return true
			}
		}
		return false
	}
	writes := func(rule map[string]any, verbs ...string) bool {
		named := list(rule, "resourceNames")
		return anyOf(list(rule, "apiGroups"), "", "*") && anyOf(list(rule, "resources"), "configmaps", "*") &&
			anyOf(list(rule, "verbs"), verbs...) && (len(named) == 0 || slices.Contains(named, name))
	}

	updatesByName := false
	for _, rules := range rulesGrantedTo(docs, op) {
		for _, r := range rules {
			m, _ := r.(map[string]any)
			if writes(m, "update") && slices.Contains(list(m, "resourceNames"), name) {
				updatesByName = true
			}
		}
	}
	if !updatesByName {
		t.Fatalf("the operator cannot update %s by name: a change of a trial's caps would never reach its servers", name)
	}

	accounts := map[string]bool{}
	for _, b := range docs {
		if b["kind"] != "RoleBinding" && b["kind"] != "ClusterRoleBinding" {
			continue
		}
		subjects, _ := b["subjects"].([]any)
		for _, s := range subjects {
			if m, _ := s.(map[string]any); m["kind"] == "ServiceAccount" {
				accounts[fmt.Sprint(m["name"])] = true
			}
		}
	}
	if len(accounts) < 2 {
		t.Fatalf("the render binds %v: want the operator's and others", accounts)
	}
	for account := range accounts {
		if account == op {
			continue
		}
		for role, rules := range rulesGrantedTo(docs, account) {
			for _, r := range rules {
				if m, _ := r.(map[string]any); writes(m, "create", "update", "patch", "delete", "deletecollection", "*") {
					t.Errorf("%s may write %s via %s: %v", account, name, role, m)
				}
			}
		}
	}
}
