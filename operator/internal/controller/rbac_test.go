package controller

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

// clusterScoped are the resources the operator reads that live outside any
// namespace: the chart must grant them in its ClusterRole. A new one in a
// +kubebuilder:rbac marker goes here too.
var clusterScoped = []string{"nodes", "nodeclaims", "servicecidrs", "tokenreviews", "customresourcedefinitions"}

// releaseOnly are rights the operator uses only in its own namespace, where
// the servers run: the chart grants them there and not in the worker
// namespace.
var releaseOnly = []string{"pods/portforward"}

// workerOnly are rights the operator uses only in the worker namespace:
// the data ring rewrap Job runs there and nowhere else (#1966 review
// R3-P3-7).
var workerOnly = []string{"jobs"}

// sandboxOnly are rights the operator uses only in the sandbox namespace
// (pod mode, the gateway policies): the chart grants them in its Role
// there, when it renders one, and nowhere else.
var sandboxOnly = []string{"networkpolicies"}

// The chart grants the operator every right its +kubebuilder:rbac markers
// ask for (config/rbac/role.yaml, generated): cluster-scoped ones in its
// ClusterRole, the rest in both namespaces it works in, and the default
// namespace's in a Role there. A right only the markers have fails live,
// on a real cluster, and nowhere else. CI renders templates/operator.yaml
// with every gated right on (external-CA mode's Certificates) and points
// AEROLVM_CHART_OPERATOR at it; without it the test skips. Enterprise
// mode's port-forward right is gated too, so CI renders with it on. CI
// renders pod mode in a cluster too (AEROLVM_CHART_OPERATOR_PODMODE), whose
// sandbox namespace Role must hold the sandbox-only rights.
func TestChartGrantsGeneratedRBAC(t *testing.T) {
	for _, env := range []string{"AEROLVM_CHART_OPERATOR", "AEROLVM_CHART_OPERATOR_PODMODE"} {
		t.Run(env, func(t *testing.T) {
			path := os.Getenv(env)
			if path == "" {
				t.Skip(env + " not set: no rendered chart to check")
			}
			checkChartGrants(t, path, env == "AEROLVM_CHART_OPERATOR_PODMODE")
		})
	}
}

func checkChartGrants(t *testing.T, path string, podMode bool) {
	chart := readRBAC(t, path)
	gen := readRBAC(t, "../../config/rbac/role.yaml")
	const releaseNS, workerNS = "aerolvm-system", "aerolvm-workers"
	sandboxNS := ""
	for ns := range chart.roles {
		if ns != releaseNS && ns != workerNS && ns != "default" {
			sandboxNS = ns
		}
	}
	if podMode && sandboxNS == "" {
		t.Fatal("a pod-mode render with no Role in a sandbox namespace")
	}
	for _, g := range gen.clusterRoles {
		for _, rule := range g.Rules {
			eachRight(rule, func(group, res, verb string) {
				if slices.Contains(sandboxOnly, res) {
					if grants(chart.clusterRoles, group, res, verb, nil) || grants(chart.roles[releaseNS], group, res, verb, nil) ||
						grants(chart.roles[workerNS], group, res, verb, nil) {
						t.Errorf("the chart grants %s %s/%s outside the sandbox namespace", verb, group, res)
					}
					if sandboxNS != "" && !grants(chart.roles[sandboxNS], group, res, verb, nil) {
						t.Errorf("the chart lacks %s %s/%s in the sandbox namespace %s", verb, group, res, sandboxNS)
					}
					return
				}
				if slices.Contains(clusterScoped, strings.Split(res, "/")[0]) {
					if !grants(chart.clusterRoles, group, res, verb, rule.ResourceNames) {
						t.Errorf("the chart's ClusterRole lacks %s %s/%s %v", verb, group, res, rule.ResourceNames)
					}
					return
				}
				for _, ns := range []string{releaseNS, workerNS} {
					if ns == workerNS && slices.Contains(releaseOnly, res) {
						if grants(chart.clusterRoles, group, res, verb, nil) || grants(chart.roles[ns], group, res, verb, nil) {
							t.Errorf("the chart grants %s %s/%s in %s; the operator needs it only in its own namespace", verb, group, res, ns)
						}
						continue
					}
					if ns == releaseNS && slices.Contains(workerOnly, res) {
						if grants(chart.clusterRoles, group, res, verb, nil) || grants(chart.roles[ns], group, res, verb, nil) {
							t.Errorf("the chart grants %s %s/%s in %s; the operator needs it only in the worker namespace", verb, group, res, ns)
						}
						continue
					}
					if !grants(chart.clusterRoles, group, res, verb, nil) && !grants(chart.roles[ns], group, res, verb, nil) {
						t.Errorf("the chart lacks %s %s/%s in %s", verb, group, res, ns)
					}
				}
			})
		}
	}
	for ns, roles := range gen.roles {
		for _, r := range roles {
			for _, rule := range r.Rules {
				eachRight(rule, func(group, res, verb string) {
					if !grants(chart.roles[ns], group, res, verb, rule.ResourceNames) {
						t.Errorf("the chart lacks %s %s/%s %v in %s", verb, group, res, rule.ResourceNames, ns)
					}
				})
			}
		}
	}
	for _, p := range crdRuleProblems(chart) {
		t.Error(p)
	}
}

// crdRuleProblems: the operator may get AerolVM's own two CRDs, by name,
// and nothing more on any CRD. The checks above only ask for at least what
// the markers need, so a rule with more names, no names or more verbs
// would pass them.
func crdRuleProblems(chart rbacDocs) []string {
	var out []string
	all := slices.Clone(chart.clusterRoles)
	for _, roles := range chart.roles {
		all = append(all, roles...)
	}
	want := slices.Sorted(slices.Values(AerolCRDs))
	found := 0
	for _, r := range all {
		for _, rule := range r.Rules {
			if !slices.Contains(rule.Resources, "customresourcedefinitions") && !slices.Contains(rule.Resources, "*") {
				continue
			}
			found++
			if !slices.Equal(rule.APIGroups, []string{"apiextensions.k8s.io"}) || !slices.Equal(rule.Resources, []string{"customresourcedefinitions"}) || !slices.Equal(rule.Verbs, []string{"get"}) ||
				!slices.Equal(slices.Sorted(slices.Values(rule.ResourceNames)), want) {
				out = append(out, fmt.Sprintf("%s: CRD rule %+v, want get on %v only", r.Name, rule, want))
			}
		}
	}
	if found != 1 {
		out = append(out, fmt.Sprintf("the chart has %d rules on CRDs, want exactly one", found))
	}
	return out
}

// The check itself, on rules the chart must never have.
func TestCheckCRDRuleRefusesWiderRules(t *testing.T) {
	good := rbacv1.PolicyRule{APIGroups: []string{"apiextensions.k8s.io"}, Resources: []string{"customresourcedefinitions"},
		ResourceNames: []string{"aerolnodes.aerolvm.io", "aerolclusters.aerolvm.io"}, Verbs: []string{"get"}}
	for _, tc := range []struct {
		name string
		edit func(*rbacv1.PolicyRule)
		ok   bool
	}{
		{"the rule as the chart has it", func(*rbacv1.PolicyRule) {}, true},
		{"no names: every CRD", func(r *rbacv1.PolicyRule) { r.ResourceNames = nil }, false},
		{"one name", func(r *rbacv1.PolicyRule) { r.ResourceNames = r.ResourceNames[:1] }, false},
		{"a third name", func(r *rbacv1.PolicyRule) { r.ResourceNames = append(r.ResourceNames, "other.example.com") }, false},
		{"list too", func(r *rbacv1.PolicyRule) { r.Verbs = []string{"get", "list"} }, false},
		{"update too", func(r *rbacv1.PolicyRule) { r.Verbs = []string{"get", "update"} }, false},
		{"every resource", func(r *rbacv1.PolicyRule) { r.Resources = []string{"*"} }, false},
	} {
		rule := good
		rule.ResourceNames = slices.Clone(good.ResourceNames)
		tc.edit(&rule)
		got := crdRuleProblems(rbacDocs{clusterRoles: []rbacv1.ClusterRole{{Rules: []rbacv1.PolicyRule{rule}}}, roles: map[string][]rbacv1.ClusterRole{}})
		if (len(got) == 0) != tc.ok {
			t.Errorf("%s: problems = %v, want ok %v", tc.name, got, tc.ok)
		}
	}
	// The rule in a Role counts too, and a second rule is one too many.
	two := rbacDocs{clusterRoles: []rbacv1.ClusterRole{{Rules: []rbacv1.PolicyRule{good}}},
		roles: map[string][]rbacv1.ClusterRole{"aerolvm-system": {{Rules: []rbacv1.PolicyRule{good}}}}}
	if got := crdRuleProblems(two); len(got) != 1 {
		t.Errorf("two CRD rules: problems = %v, want one", got)
	}
	if got := crdRuleProblems(rbacDocs{roles: map[string][]rbacv1.ClusterRole{}}); len(got) != 1 {
		t.Errorf("no CRD rule: problems = %v, want one", got)
	}
}

type rbacDocs struct {
	clusterRoles []rbacv1.ClusterRole
	roles        map[string][]rbacv1.ClusterRole // by namespace; a Role's rules
}

func readRBAC(t *testing.T, path string) rbacDocs {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := rbacDocs{roles: map[string][]rbacv1.ClusterRole{}}
	for _, doc := range strings.Split("\n"+string(raw), "\n---") {
		var head struct {
			Kind     string `json:"kind"`
			Metadata struct {
				Namespace string `json:"namespace"`
			} `json:"metadata"`
		}
		if err := yaml.Unmarshal([]byte(doc), &head); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		var r rbacv1.ClusterRole
		switch head.Kind {
		case "ClusterRole", "Role":
			if err := yaml.Unmarshal([]byte(doc), &r); err != nil {
				t.Fatalf("%s: %v", path, err)
			}
		default:
			continue
		}
		if head.Kind == "ClusterRole" {
			out.clusterRoles = append(out.clusterRoles, r)
		} else {
			out.roles[head.Metadata.Namespace] = append(out.roles[head.Metadata.Namespace], r)
		}
	}
	return out
}

func eachRight(rule rbacv1.PolicyRule, f func(group, res, verb string)) {
	for _, g := range rule.APIGroups {
		for _, res := range rule.Resources {
			for _, v := range rule.Verbs {
				f(g, res, v)
			}
		}
	}
}

// grants reports whether one of roles allows verb on group/res, for every
// one of names (none: on all of them).
func grants(roles []rbacv1.ClusterRole, group, res, verb string, names []string) bool {
	for _, r := range roles {
		for _, rule := range r.Rules {
			if !slices.Contains(rule.APIGroups, group) || !slices.Contains(rule.Resources, res) || !slices.Contains(rule.Verbs, verb) {
				continue
			}
			if len(rule.ResourceNames) == 0 {
				return true
			}
			if len(names) > 0 && !slices.ContainsFunc(names, func(n string) bool { return !slices.Contains(rule.ResourceNames, n) }) {
				return true
			}
		}
	}
	return false
}
