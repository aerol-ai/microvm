package daemon

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A remote data plane's gateways send the edge state report the operator
// writes to the ConfigMap <cluster>-edge-report (#2268; operator
// edge_state_report.go). Aerol writes public DNS records from it, so who
// may write ConfigMaps in the cell's namespace may say what the edge is.
// That must stay the operator alone: not the gateways' account, which
// holds a Kubernetes API token, and no other account the chart makes.
func TestChartOnlyTheOperatorWritesTheEdgeReport(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, slices.Concat(remoteCellFlags, chartEdgeFlags, []string{"--set", "edge.records=aerol"})...)
	if err != nil {
		t.Fatal(err)
	}
	docs := chartDocs(t, out)

	// Every subject any binding in the render names.
	subjects := map[string]bool{}
	for _, b := range docs {
		if b["kind"] != "RoleBinding" && b["kind"] != "ClusterRoleBinding" {
			continue
		}
		list, _ := b["subjects"].([]any)
		for _, s := range list {
			m, _ := s.(map[string]any)
			if m["kind"] != "ServiceAccount" {
				t.Fatalf("%s %v binds a %v, not an account: this test reads accounts only", b["kind"], dig(b, "metadata")["name"], m["kind"])
			}
			subjects[fmt.Sprint(m["name"])] = true
		}
	}
	// The operator's account, as its Deployment names it.
	op := fmt.Sprint(dig(dig(dig(chartObject(docs, "Deployment", "t-operator"), "spec"), "template"), "spec")["serviceAccountName"])
	if !subjects[gatewayAcct] || !subjects[op] {
		t.Fatalf("the render binds %v: want the gateways' and the operator's accounts among them", subjects)
	}

	writes := func(rule map[string]any) bool {
		has := func(key string, want ...string) bool {
			list, _ := rule[key].([]any)
			for _, v := range list {
				if slices.Contains(want, fmt.Sprint(v)) {
					return true
				}
			}
			return false
		}
		// A rule that names its ConfigMaps writes the report only if it
		// names the report's. The gateways update their root ConfigMap by
		// name (#2004): that is not the report, and a rule naming it does
		// not let them write the report.
		named, _ := rule["resourceNames"].([]any)
		return has("apiGroups", "", "*") && has("resources", "configmaps", "*") &&
			has("verbs", "create", "update", "patch", "delete", "deletecollection", "*") &&
			(len(named) == 0 || has("resourceNames", "aerolvm-edge-report"))
	}
	var writers []string
	for account := range subjects {
		for role, rules := range rulesGrantedTo(docs, account) {
			for _, r := range rules {
				if m, _ := r.(map[string]any); writes(m) {
					writers = append(writers, account+" via "+role)
				}
			}
		}
	}
	slices.Sort(writers)
	writers = slices.Compact(writers)
	for _, w := range writers {
		if !strings.HasPrefix(w, op+" via ") {
			t.Fatalf("ConfigMap writers %q: only the operator may write ConfigMaps", writers)
		}
	}
	if len(writers) == 0 {
		t.Fatal("no account writes ConfigMaps: the operator cannot write the report")
	}
}
