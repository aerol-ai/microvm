package controller

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

// clusterScoped are the resources the operator reads that live outside any
// namespace: the chart must grant them in its ClusterRole. A new one in a
// +kubebuilder:rbac marker goes here too.
var clusterScoped = []string{"nodes", "nodeclaims", "servicecidrs", "tokenreviews", "customresourcedefinitions", "namespaces"}

// sharedOnly are rights only a shared operator uses: it reads which
// namespaces are trial cells' (shared_cells.go). An operator of one cell
// never reads a Namespace, and the chart grants it none.
var sharedOnly = []string{"namespaces"}

// workerOnly are rights the operator uses only in the worker namespace,
// by group/resource: the data ring rewrap Job is made there and nowhere
// else (#1966 review R3-P3-7). The backup schedule's Jobs are in the
// release namespace, but the CronJob makes them: there the operator only
// reads them (backup.go).
var workerOnly = map[string][]string{"batch/jobs": {"create", "delete"}}

// workerRights are all the rights the operator has in the worker namespace
// (#2463), by group/resource: what it makes there (worker pods, their
// Secrets, the ConfigMap and Service copies, the rewrap Job, the workers'
// Certificates in external-CA mode, and their Issuing condition, which a
// remote cell sets to have them signed again once the root is renewed on
// its own key, #2797), and get, list and watch on every kind
// its cache reads there. Its cache watches the AerolCluster and AerolNodes
// in both namespaces, but they live in the release namespace, so only the
// reads are here. Volume claims, Events, leases and the status writes are
// the release namespace's alone. The chart grants exactly these there.
var workerRights = map[string][]string{
	"/pods":                               {"get", "list", "watch", "create", "patch", "delete"},
	"/secrets":                            {"get", "list", "watch", "create", "update", "patch", "delete"},
	"/services":                           {"get", "list", "watch", "create", "update"},
	"/configmaps":                         {"get", "list", "watch", "create", "update"},
	"batch/jobs":                          {"get", "list", "watch", "create", "delete"},
	"aerolvm.io/aerolclusters":            {"get", "list", "watch"},
	"aerolvm.io/aerolnodes":               {"get", "list", "watch"},
	"cert-manager.io/certificates":        {"get", "list", "watch", "create", "delete"},
	"cert-manager.io/certificates/status": {"update"},
}

// chartCluster is the AerolCluster's name in CI's render: the chart's
// default cluster.name.
const chartCluster = "aerolvm"

// namedConfigMaps are the ConfigMaps the operator updates in one namespace
// (#2463). The chart names them in the update right, so the operator's
// account cannot update any other ConfigMap there: not the gateways' root,
// the identity file or the pod templates. The create-policy copy is the
// one the chart names in spec.security.createPolicy (templates/cluster.yaml).
// TestOperatorConfigMapsAreNamed keeps this list whole.
func namedConfigMaps(cluster string, release, worker, podMode bool) []string {
	var out []string
	if release {
		out = append(out, CAPinsConfigMap(cluster), OrchestratorConfigMap(cluster), EdgeReportConfigMap(cluster), CellLimitsConfigMap(cluster), BackupRecipientsConfigMap(cluster),
			GatewayRollConfigMap(cluster), WorkerRollConfigMap(cluster))
		if podMode {
			out = append(out, WorkerCAConfigMap(cluster))
		}
	}
	if worker {
		out = append(out, EgressFloorConfigMap(cluster))
		if !release {
			out = append(out, cluster+"-create-policy", CAPinsConfigMap(cluster))
		}
	}
	slices.Sort(out)
	return out
}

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

// sharedNone are rights a shared operator never uses: it runs control-only
// trial cells only, so no remote cell (the rewrap Job, the sub-CA's
// CertificateRequests), no pod mode (the sandbox policies), no external CA
// (Certificates, Issuers), no enterprise mode (port-forward), no
// workers, whose machines alone it would retire (Karpenter NodeClaims),
// no backup schedule (CronJobs; syncBackup reads none for it), and no
// servers' account (ServiceAccounts): it refuses a cell with a control
// ring key store (sharedKeyStore, #2660).
var sharedNone = []string{"jobs", "cronjobs", "networkpolicies", "certificaterequests", "certificates", "certificates/status", "issuers", "pods/portforward", "nodeclaims", "serviceaccounts"}

// trialOnly are rights a shared operator holds only in trial namespaces
// (#2670 review, r3): through the chart's trial Secrets ClusterRole, which
// no ClusterRoleBinding names and a RoleBinding in each trial namespace
// binds. A ClusterRole would let a taken-over operator read every Secret
// in the Kubernetes cluster.
var trialOnly = []string{"secrets"}

// A shared operator (cluster.operator.scope: cluster; #1900, Phase 6 item
// 6) works in every trial cell's namespace, and those come and go: the
// chart grants it each right its markers ask for in a ClusterRole, but
// sharedNone, and its leader lease in its own namespace only. CI renders
// it (AEROLVM_CHART_OPERATOR_SHARED); without it the test skips.
func TestChartGrantsSharedOperator(t *testing.T) {
	path := os.Getenv("AEROLVM_CHART_OPERATOR_SHARED")
	if path == "" {
		t.Skip("AEROLVM_CHART_OPERATOR_SHARED not set: no rendered chart to check")
	}
	for _, p := range sharedGrantProblems(readRBAC(t, path), readRBAC(t, "../../config/rbac/role.yaml")) {
		t.Error(p)
	}
}

func sharedGrantProblems(chart, gen rbacDocs) []string {
	const ownNS = "aerolvm-system"
	var out []string
	for _, g := range gen.clusterRoles {
		for _, rule := range g.Rules {
			eachRight(rule, func(group, res, verb string) {
				switch {
				case slices.Contains(sharedNone, res):
					if grantsAny(chart.clusterRoles, group, res, verb) || grantsAny(chart.roles[ownNS], group, res, verb) || grantsAny(chart.unbound, group, res, verb) {
						out = append(out, fmt.Sprintf("the chart grants a shared operator %s %s/%s, which it never uses", verb, group, res))
					}
				case slices.Contains(trialOnly, res):
					if grantsAny(chart.clusterRoles, group, res, verb) || grantsAny(chart.roles[ownNS], group, res, verb) {
						out = append(out, fmt.Sprintf("the chart grants a shared operator %s %s/%s outside the trial namespaces", verb, group, res))
					}
					if !grants(chart.unbound, group, res, verb, nil) {
						out = append(out, fmt.Sprintf("the trial Secrets ClusterRole lacks %s %s/%s", verb, group, res))
					}
				case slices.Contains(clusterScoped, strings.Split(res, "/")[0]):
					if !grants(chart.clusterRoles, group, res, verb, rule.ResourceNames) {
						out = append(out, fmt.Sprintf("the chart's ClusterRole lacks %s %s/%s %v", verb, group, res, rule.ResourceNames))
					}
				case !grants(chart.clusterRoles, group, res, verb, nil):
					out = append(out, fmt.Sprintf("a shared operator lacks %s %s/%s in every namespace", verb, group, res))
				}
			})
		}
	}
	for ns, roles := range gen.roles {
		for _, r := range roles {
			for _, rule := range r.Rules {
				eachRight(rule, func(group, res, verb string) {
					if !grants(chart.roles[ns], group, res, verb, rule.ResourceNames) {
						out = append(out, fmt.Sprintf("the chart lacks %s %s/%s %v in %s", verb, group, res, rule.ResourceNames, ns))
					}
				})
			}
		}
	}
	// Its leader lease: in its own namespace, and only there.
	for _, verb := range []string{"get", "create", "update"} {
		if !grants(chart.roles[ownNS], "coordination.k8s.io", "leases", verb, nil) {
			out = append(out, "a shared operator lacks "+verb+" on leases in its own namespace")
		}
	}
	if grantsAny(chart.clusterRoles, "coordination.k8s.io", "leases", "update") {
		out = append(out, "the chart lets a shared operator update leases in every namespace")
	}
	for ns := range chart.roles {
		if ns != ownNS && ns != "default" {
			out = append(out, "a shared operator has a Role in "+ns+": it has no worker or sandbox namespace")
		}
	}
	// The trial Secrets ClusterRole holds Secrets and nothing else: each
	// trial namespace's RoleBinding gives the shared operator all of it.
	for _, r := range chart.unbound {
		for _, rule := range r.Rules {
			eachRight(rule, func(group, res, verb string) {
				if !slices.Contains(trialOnly, res) {
					out = append(out, fmt.Sprintf("%s, bound in each trial namespace, grants %s %s/%s", r.Name, verb, group, res))
				}
			})
		}
	}
	if len(chart.unbound) != 1 {
		out = append(out, fmt.Sprintf("the chart has %d ClusterRoles no ClusterRoleBinding names, want the trial Secrets one alone", len(chart.unbound)))
	}
	// Nothing in its ClusterRoles that no marker asks for.
	for _, r := range append(slices.Clone(chart.clusterRoles), chart.unbound...) {
		for _, rule := range r.Rules {
			eachRight(rule, func(group, res, verb string) {
				if !grantsAny(gen.clusterRoles, group, res, verb) {
					out = append(out, fmt.Sprintf("%s grants %s %s/%s, which no +kubebuilder:rbac marker asks for", r.Name, verb, group, res))
				}
			})
		}
	}
	return append(out, crdRuleProblems(chart)...)
}

// The shared check itself, on rights the chart must never give.
func TestSharedGrantProblems(t *testing.T) {
	gen := readRBAC(t, "../../config/rbac/role.yaml")
	cells := rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"pods", "secrets", "services", "persistentvolumeclaims"},
		Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}}
	base := func() rbacDocs {
		var own []rbacv1.PolicyRule
		for _, g := range gen.clusterRoles {
			for _, rule := range g.Rules {
				keep := rbacv1.PolicyRule{APIGroups: rule.APIGroups, ResourceNames: rule.ResourceNames, Verbs: rule.Verbs}
				for _, res := range rule.Resources {
					if !slices.Contains(sharedNone, res) && !slices.Contains(trialOnly, res) {
						keep.Resources = append(keep.Resources, res)
					}
				}
				if len(keep.Resources) > 0 {
					own = append(own, keep)
				}
			}
		}
		lease := rbacv1.PolicyRule{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases"}, Verbs: []string{"get", "create", "update"}}
		secrets := rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}}
		return rbacDocs{clusterRoles: []rbacv1.ClusterRole{{Rules: own}},
			roles:   map[string][]rbacv1.ClusterRole{"aerolvm-system": {{Rules: []rbacv1.PolicyRule{lease}}}, "default": gen.roles["default"]},
			unbound: []rbacv1.ClusterRole{{ObjectMeta: metav1.ObjectMeta{Name: "t-operator-trial-secrets"}, Rules: []rbacv1.PolicyRule{secrets}}}}
	}
	if got := sharedGrantProblems(base(), gen); len(got) != 0 {
		t.Fatalf("the rights a shared operator needs: %v", got)
	}
	for _, tc := range []struct {
		name string
		edit func(*rbacDocs)
	}{
		{"a right for cells it never runs", func(d *rbacDocs) {
			d.clusterRoles[0].Rules = append(d.clusterRoles[0].Rules, rbacv1.PolicyRule{APIGroups: []string{"batch"}, Resources: []string{"jobs"}, Verbs: []string{"create"}})
		}},
		{"pods in one namespace only", func(d *rbacDocs) {
			d.clusterRoles[0].Rules = slices.DeleteFunc(d.clusterRoles[0].Rules, func(r rbacv1.PolicyRule) bool { return slices.Contains(r.Resources, "pods") })
			d.roles["aerolvm-system"] = append(d.roles["aerolvm-system"], rbacv1.ClusterRole{Rules: []rbacv1.PolicyRule{cells}})
		}},
		{"no lease", func(d *rbacDocs) { d.roles["aerolvm-system"] = nil }},
		{"leases everywhere", func(d *rbacDocs) {
			d.clusterRoles[0].Rules = append(d.clusterRoles[0].Rules, rbacv1.PolicyRule{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases"}, Verbs: []string{"update"}})
		}},
		{"a worker namespace", func(d *rbacDocs) {
			d.roles["aerolvm-workers"] = []rbacv1.ClusterRole{{Rules: []rbacv1.PolicyRule{cells}}}
		}},
		{"a right no marker asks for", func(d *rbacDocs) {
			d.clusterRoles[0].Rules = append(d.clusterRoles[0].Rules, rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"serviceaccounts"}, Verbs: []string{"create"}})
		}},
		// #2670 review, P3-1: it has no workers, whose machines alone it
		// would retire.
		{"NodeClaims", func(d *rbacDocs) {
			d.clusterRoles[0].Rules = append(d.clusterRoles[0].Rules, rbacv1.PolicyRule{APIGroups: []string{"karpenter.sh"}, Resources: []string{"nodeclaims"}, Verbs: []string{"delete"}})
		}},
		// AerolClusters only change; a shared operator makes and deletes none.
		{"AerolClusters made or deleted", func(d *rbacDocs) {
			d.clusterRoles[0].Rules = append(d.clusterRoles[0].Rules, rbacv1.PolicyRule{APIGroups: []string{"aerolvm.io"}, Resources: []string{"aerolclusters"}, Verbs: []string{"delete"}})
		}},
		// #2670 review, r3: Secrets only where a trial's RoleBinding gives
		// them, and that role holds nothing else.
		{"Secrets in every namespace", func(d *rbacDocs) {
			d.clusterRoles[0].Rules = append(d.clusterRoles[0].Rules, rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}})
		}},
		{"Secrets in its own namespace", func(d *rbacDocs) {
			d.roles["aerolvm-system"] = append(d.roles["aerolvm-system"], rbacv1.ClusterRole{Rules: []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"list"}}}})
		}},
		{"no trial Secrets role", func(d *rbacDocs) { d.unbound = nil }},
		{"a Secret verb short", func(d *rbacDocs) { d.unbound[0].Rules[0].Verbs = []string{"get", "list", "watch"} }},
		{"pods in the trial Secrets role", func(d *rbacDocs) {
			d.unbound[0].Rules = append(d.unbound[0].Rules, rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create"}})
		}},
		{"two unbound roles", func(d *rbacDocs) { d.unbound = append(d.unbound, d.unbound[0]) }},
		{"no namespace reads", func(d *rbacDocs) {
			for i := range d.clusterRoles[0].Rules {
				d.clusterRoles[0].Rules[i].Resources = slices.DeleteFunc(slices.Clone(d.clusterRoles[0].Rules[i].Resources), func(r string) bool { return r == "namespaces" })
			}
		}},
	} {
		d := base()
		tc.edit(&d)
		if got := sharedGrantProblems(d, gen); len(got) == 0 {
			t.Errorf("%s: no problem found", tc.name)
		}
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
				if slices.Contains(sharedOnly, res) {
					if grantsAny(chart.clusterRoles, group, res, verb) || grantsAny(chart.roles[releaseNS], group, res, verb) || grantsAny(chart.roles[workerNS], group, res, verb) {
						t.Errorf("the chart grants %s %s/%s to an operator of one cell; only a shared operator reads it", verb, group, res)
					}
					return
				}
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
					if ns == workerNS && !slices.Contains(workerRights[group+"/"+res], verb) {
						if grantsAny(chart.clusterRoles, group, res, verb) || grantsAny(chart.roles[ns], group, res, verb) {
							t.Errorf("the chart grants %s %s/%s in %s; the operator needs it only in its own namespace", verb, group, res, ns)
						}
						continue
					}
					if ns == releaseNS && slices.Contains(workerOnly[group+"/"+res], verb) {
						if grantsAny(chart.clusterRoles, group, res, verb) || grantsAny(chart.roles[ns], group, res, verb) {
							t.Errorf("the chart grants %s %s/%s in %s; the operator needs it only in the worker namespace", verb, group, res, ns)
						}
						continue
					}
					if group == "" && res == "configmaps" && verb == "update" {
						if grants(chart.clusterRoles, group, res, verb, nil) || grants(chart.roles[ns], group, res, verb, nil) {
							t.Errorf("the chart lets the operator update every ConfigMap in %s; it names the ones the operator writes (#2463)", ns)
						}
						want := namedConfigMaps(chartCluster, ns == releaseNS, ns == workerNS, podMode)
						if got := ruleNames(chart.roles[ns], group, res, verb); !slices.Equal(got, want) {
							t.Errorf("the chart lets the operator update ConfigMaps %v in %s, want %v", got, ns, want)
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
	// The worker namespace holds workerRights and nothing more, and each
	// of them is one the markers ask for.
	for _, r := range chart.roles[workerNS] {
		for _, rule := range r.Rules {
			eachRight(rule, func(group, res, verb string) {
				if !slices.Contains(workerRights[group+"/"+res], verb) {
					t.Errorf("the chart grants %s %s/%s in %s, which the operator does not use there", verb, group, res, workerNS)
				}
			})
		}
	}
	for gr, verbs := range workerRights {
		group, res, _ := strings.Cut(gr, "/")
		for _, verb := range verbs {
			if !grantsAny(gen.clusterRoles, group, res, verb) {
				t.Errorf("workerRights has %s %s, which no +kubebuilder:rbac marker asks for", verb, gr)
			}
		}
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
	// unbound are the ClusterRoles of a chart render that no
	// ClusterRoleBinding names: rights a RoleBinding gives in one
	// namespace. Empty for the markers' role.yaml, which has no bindings.
	unbound []rbacv1.ClusterRole
}

func readRBAC(t *testing.T, path string) rbacDocs {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := rbacDocs{roles: map[string][]rbacv1.ClusterRole{}}
	var bound []string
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
		case "ClusterRoleBinding":
			var b rbacv1.ClusterRoleBinding
			if err := yaml.Unmarshal([]byte(doc), &b); err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			bound = append(bound, b.RoleRef.Name)
			continue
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
	if len(bound) == 0 {
		return out
	}
	all := out.clusterRoles
	out.clusterRoles = nil
	for _, r := range all {
		if slices.Contains(bound, r.Name) {
			out.clusterRoles = append(out.clusterRoles, r)
		} else {
			out.unbound = append(out.unbound, r)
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

// grantsAny reports whether one of roles allows verb on group/res for any
// name: by name or on all of them.
func grantsAny(roles []rbacv1.ClusterRole, group, res, verb string) bool {
	return grants(roles, group, res, verb, nil) || len(ruleNames(roles, group, res, verb)) > 0
}

// ruleNames are the names, sorted, that roles allow verb on group/res by
// name.
func ruleNames(roles []rbacv1.ClusterRole, group, res, verb string) []string {
	var out []string
	for _, r := range roles {
		for _, rule := range r.Rules {
			if slices.Contains(rule.APIGroups, group) && slices.Contains(rule.Resources, res) && slices.Contains(rule.Verbs, verb) {
				out = append(out, rule.ResourceNames...)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// operatorConfigMaps are the names the operator gives the ConfigMaps it
// makes, as its code spells them, and the one each stands for. The chart
// lets it update only namedConfigMaps (#2463), so a ConfigMap made under
// any other name fails live, on its first update.
var operatorConfigMaps = map[string]string{
	"CAPinsConfigMap(c.Name)":           "the role pins, and their copy in the worker namespace",
	"OrchestratorConfigMap(c.Name)":     "a remote cell's orchestrator file",
	"EdgeReportConfigMap(c.Name)":       "the edge report",
	"CellLimitsConfigMap(c.Name)":       "a trial's caps, which its servers read live",
	"BackupRecipientsConfigMap(c.Name)": "the keys backups are encrypted for, which servers read at each backup",
	"EgressFloorConfigMap(c.Name)":      "the workers' egress floor",
	"GatewayRollConfigMap(c.Name)":      "the gateways' chart-settings roll record",
	"WorkerRollConfigMap(c.Name)":       "the workers' chart-settings roll record",
	"ref.Name":                          "the create policy's copy: spec.security.createPolicy, <cluster>-create-policy in the chart",
	"name":                              "pod mode's worker CA (putWorkerCA: WorkerCAConfigMap)",
}

// Every ConfigMap the operator's code makes is one the chart names in the
// update right. The check reads the code: each corev1.ConfigMap literal
// that sets a name must use one of operatorConfigMaps.
func TestOperatorConfigMapsAreNamed(t *testing.T) {
	seen := map[string]bool{}
	for _, dir := range []string{".", "../../cmd/aerolvm-operator"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range files {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				lit, ok := n.(*ast.CompositeLit)
				if !ok || lit.Type == nil || exprText(fset, lit.Type) != "corev1.ConfigMap" {
					return true
				}
				name := field(field(lit, "ObjectMeta"), "Name")
				if name == nil {
					return true // a read target: no name set here
				}
				text := exprText(fset, name)
				if _, ok := operatorConfigMaps[text]; !ok {
					t.Errorf("%s: the operator makes a ConfigMap named %s: name it in the chart's update right (templates/operator.yaml), namedConfigMaps and operatorConfigMaps", fset.Position(lit.Pos()), text)
				}
				seen[text] = true
				return true
			})
		}
	}
	for text, what := range operatorConfigMaps {
		if !seen[text] {
			t.Errorf("operatorConfigMaps has %s (%s), which no code uses any more", text, what)
		}
	}
}

// field is the value of key in a composite literal, or nil.
func field(e ast.Expr, key string) ast.Expr {
	lit, ok := e.(*ast.CompositeLit)
	if !ok {
		return nil
	}
	for _, el := range lit.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok && id.Name == key {
				return kv.Value
			}
		}
	}
	return nil
}

func exprText(fset *token.FileSet, e ast.Expr) string {
	var b strings.Builder
	_ = printer.Fprint(&b, fset, e)
	return b.String()
}
