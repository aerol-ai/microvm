package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Pod mode (install.mode: pod; plans/security-gaps-m1-m4.md §6, M4 PR 12).
// The worker runs no privileged container, and each sandbox is a pod of its
// own in a sandbox namespace, so its walls are not the default install's:
// the worker namespace enforces restricted, and a NetworkPolicy on the
// sandbox namespace, not one on the worker, is what holds a sandbox's
// traffic. verify finds pod mode in the worker pods' own settings and
// checks these walls in place of the default install's.

// The pod-mode rules, in k8sVerifyRules with the others.
const (
	k8sRulePodWorkerNS    = "in pod mode, the worker namespace enforces restricted Pod Security"
	k8sRuleSandboxNS      = "in pod mode, the sandbox namespace enforces baseline or restricted Pod Security"
	k8sRulePodRights      = "in pod mode, the worker's Kubernetes rights stop at pods in the sandbox namespace"
	k8sRuleSandboxPolicy  = "in pod mode, a NetworkPolicy limits what each sandbox pod reaches and who reaches it"
	k8sRuleGatewayPolicy  = "in pod mode, each worker's sandbox pods may reach only that worker's egress gateway"
	k8sRuleRuntimeClasses = "in pod mode, the sandbox RuntimeClasses exist and an admission policy requires one"
)

// k8sNodeLabel is the operator's worker label: on a worker pod it names the
// worker, and on a sandbox pod the worker it belongs to.
const k8sNodeLabel = "aerolvm.io/node"

// k8sPodWorkerVerbs are the only rights a pod-mode worker needs, on pods in
// the sandbox namespace (charts/aerolvm/templates/podmode.yaml).
var k8sPodWorkerVerbs = map[string]bool{"create": true, "delete": true, "get": true, "list": true, "watch": true}

// k8sIssuerDiscoveryURLs are the API server's OIDC discovery document and
// keys: the worker checks each sandbox pod's projected token against them.
// Reading them is the one right a pod-mode worker has outside its namespace.
var k8sIssuerDiscoveryURLs = map[string]bool{
	"/.well-known/openid-configuration": true, "/.well-known/openid-configuration/": true,
	"/openid/v1/jwks": true, "/openid/v1/jwks/": true,
}

// agentEnv is the value the pod's agent container sets for name, or ""
// when it sets none. A list that names it twice gives the container the
// last value (the kubelet builds the environment in order, a later entry
// over an earlier one), so that is the one read here.
func (p k8sPod) agentEnv(name string) string {
	v := ""
	for _, c := range p.Spec.Containers {
		if c.Name != "agent" {
			continue
		}
		for _, e := range c.Env {
			if e.Name == name {
				v = e.Value
			}
		}
	}
	return v
}

// k8sPodRuntimeClasses is the AerolVM runtimes a pod-mode worker offers,
// each to its RuntimeClass (SB_KUBEPOD_RUNTIME_CLASSES, "rt=class,...").
func (p k8sPod) k8sPodRuntimeClasses() map[string]string {
	out := map[string]string{}
	for _, pair := range strings.Split(p.agentEnv("SB_KUBEPOD_RUNTIME_CLASSES"), ",") {
		if rt, class, ok := strings.Cut(strings.TrimSpace(pair), "="); ok && rt != "" && class != "" {
			out[rt] = class
		}
	}
	return out
}

// k8sPodRuntimes is the runtimes a pod-mode worker offers.
func (p k8sPod) k8sPodRuntimes() map[string]bool {
	out := map[string]bool{}
	for rt := range p.k8sPodRuntimeClasses() {
		out[rt] = true
	}
	return out
}

// podMode reports a pod-mode worker: its sandboxd makes each sandbox a pod
// of its own (SB_CONTAINER_ENGINE=kubepod), so it needs no right on its
// machine.
func (p k8sPod) podMode() bool {
	return p.Metadata.Labels[k8sComponent] == "worker" && p.agentEnv("SB_CONTAINER_ENGINE") == "kubepod"
}

// k8sPodModeInstall is what verify reads off the pod-mode workers' own
// settings: where their sandbox pods run and which RuntimeClasses they get.
type k8sPodModeInstall struct {
	workers   []k8sPod
	sandboxNS string
	// runtimes are the AerolVM runtimes the workers offer, and classes the
	// RuntimeClasses those name; both sorted, each once.
	runtimes, classes []string
	// mixed are worker pods that do not run pod mode beside ones that do,
	// and conflicts settings the pod-mode workers disagree on.
	mixed, conflicts []string
}

// k8sPodModeOf reads the install's pod-mode workers, or nil when it has
// none: the default install's layout.
func k8sPodModeOf(pods []k8sPod) *k8sPodModeInstall {
	pm := &k8sPodModeInstall{}
	namespaces := map[string]bool{}
	runtimes, classes := map[string]bool{}, map[string]bool{}
	for _, p := range pods {
		if p.Metadata.Labels[k8sComponent] != "worker" {
			continue
		}
		if !p.podMode() {
			pm.mixed = append(pm.mixed, p.Metadata.Name)
			continue
		}
		pm.workers = append(pm.workers, p)
		namespaces[p.agentEnv("SB_KUBEPOD_NAMESPACE")] = true
		for rt, class := range p.k8sPodRuntimeClasses() {
			runtimes[rt], classes[class] = true, true
		}
	}
	if len(pm.workers) == 0 {
		return nil
	}
	pm.runtimes, pm.classes = slices.Sorted(maps.Keys(runtimes)), slices.Sorted(maps.Keys(classes))
	names := slices.Sorted(maps.Keys(namespaces))
	pm.sandboxNS = names[0]
	if len(names) > 1 {
		pm.conflicts = append(pm.conflicts, "the workers name different sandbox namespaces: "+strings.Join(names, ", "))
	}
	return pm
}

// k8sPodModeChecks runs the checks only pod mode has, after the namespace
// labels: the sandbox namespace's label, the worker's Kubernetes rights,
// the sandbox pods' NetworkPolicy, each worker's own gateway policy (cluster
// mode), and the RuntimeClasses.
func k8sPodModeChecks(ctx context.Context, env k8sEnv, o k8sVerifyOptions, pm *k8sPodModeInstall) []k8sCheck {
	nsLabels, nsErr := k8sNamespaceLabels(ctx, env, pm.sandboxNS)
	checks := []k8sCheck{k8sSandboxNamespace(pm, nsLabels, nsErr), k8sPodRights(ctx, env, pm)}
	policies, err := k8sPolicies(ctx, env, pm.sandboxNS)
	checks = append(checks, k8sSandboxPolicy(pm, nsLabels, policies, err))
	if o.workerNamespace != o.namespace {
		checks = append(checks, k8sGatewayPolicies(pm, o.workerNamespace, policies, err),
			k8sCrossWorkerGateways(ctx, env, o, pm, policies, err))
	}
	return append(checks, k8sRuntimeClasses(ctx, env, pm, nsLabels))
}

// k8sNamespaceLabels reads a namespace's labels.
func k8sNamespaceLabels(ctx context.Context, env k8sEnv, ns string) (map[string]string, error) {
	raw, err := env.kubectl(ctx, "get", "namespace", ns, "-o", "json")
	if err != nil {
		return nil, err
	}
	var n k8sNamespace
	if err := json.Unmarshal(raw, &n); err != nil {
		return nil, fmt.Errorf("kubectl output: %w", err)
	}
	return n.Metadata.Labels, nil
}

// k8sPolicies reads the NetworkPolicies of one namespace.
func k8sPolicies(ctx context.Context, env k8sEnv, ns string) ([]k8sNetworkPolicy, error) {
	raw, err := env.kubectl(ctx, "get", "networkpolicies", "-n", ns, "-o", "json")
	if err != nil {
		return nil, err
	}
	var list k8sNetworkPolicyList
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("kubectl output: %w", err)
	}
	return list.Items, nil
}

// k8sSandboxNamespace checks the sandbox namespace refuses a privileged
// pod, a host folder or the host's network: Pod Security baseline does, and
// restricted more so. Anyone who may make a pod there gets no more than a
// sandbox pod has, the worker included.
func k8sSandboxNamespace(pm *k8sPodModeInstall, labels map[string]string, err error) k8sCheck {
	const name = k8sRuleSandboxNS
	got := labels[k8sPodSecurityEnforce]
	switch {
	case len(pm.conflicts) > 0:
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(pm.conflicts, "; ")}
	case err != nil:
		return k8sCheck{Name: name, Result: k8sFail, Detail: err.Error()}
	case got != "baseline" && got != "restricted":
		return k8sCheck{Name: name, Result: k8sFail, Detail: fmt.Sprintf("namespace %s enforces %q; set %s to baseline (no privileged pod, no host folder or network)",
			pm.sandboxNS, got, k8sPodSecurityEnforce)}
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: fmt.Sprintf("namespace %s: %s=%s", pm.sandboxNS, k8sPodSecurityEnforce, got)}
}

// k8sBindingList is the part of `kubectl get rolebindings` and `kubectl get
// clusterrolebindings` verify reads.
type k8sBindingList struct {
	Items []k8sBinding `json:"items"`
}

// k8sBinding is one RoleBinding or ClusterRoleBinding.
type k8sBinding struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	RoleRef struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"roleRef"`
	Subjects []struct {
		Kind      string `json:"kind"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"subjects"`
}

// k8sRole is the part of a Role or ClusterRole verify reads.
type k8sRole struct {
	Rules []k8sRule `json:"rules"`
}

// k8sRule is one rule of a Role or ClusterRole.
type k8sRule struct {
	APIGroups       []string `json:"apiGroups"`
	Resources       []string `json:"resources"`
	ResourceNames   []string `json:"resourceNames"`
	Verbs           []string `json:"verbs"`
	NonResourceURLs []string `json:"nonResourceURLs"`
}

// beyond names the first right the role gives that a pod-mode worker must
// not have, or "" when it gives none. podsHere is whether the binding is in
// the sandbox namespace, where pods with the worker's verbs are allowed.
// clusterWide is whether a ClusterRoleBinding gives it, the one place its
// URL rules count, and they may name only the issuer discovery URLs.
func (r k8sRole) beyond(podsHere, clusterWide bool) string {
	for _, rule := range r.Rules {
		if len(rule.NonResourceURLs) > 0 {
			if !clusterWide {
				continue // a RoleBinding gives none of these
			}
			for _, u := range rule.NonResourceURLs {
				if !k8sIssuerDiscoveryURLs[u] {
					return "URL " + u
				}
			}
			for _, v := range rule.Verbs {
				if v != "get" {
					return v + " on " + strings.Join(rule.NonResourceURLs, ", ")
				}
			}
			continue
		}
		if len(rule.Resources) == 0 {
			continue
		}
		what := strings.Join(rule.Verbs, ",") + " " + strings.Join(rule.Resources, ",")
		if !podsHere {
			return what
		}
		for _, g := range rule.APIGroups {
			if g != "" {
				return what + " in API group " + g
			}
		}
		for _, res := range rule.Resources {
			if res != "pods" {
				return what
			}
		}
		for _, v := range rule.Verbs {
			if !k8sPodWorkerVerbs[v] {
				return what
			}
		}
	}
	return ""
}

// k8sPodRights checks a pod-mode worker's own account, which its sandboxd
// needs to make sandbox pods. Every binding that names the account, or
// every account of its namespace, may give it only create, delete, get,
// list and watch on pods in the sandbox namespace, and the cluster's OIDC
// discovery document and keys.
func k8sPodRights(ctx context.Context, env k8sEnv, pm *k8sPodModeInstall) k8sCheck {
	accounts := map[k8sAccount]bool{}
	for _, w := range pm.workers {
		accounts[w.account()] = true
	}
	return k8sAccountRights(ctx, env, k8sRulePodRights, accounts, "no binding names the worker's account",
		func(b k8sBinding, r k8sRole, clusterWide bool) string {
			return r.beyond(!clusterWide && b.Metadata.Namespace == pm.sandboxNS, clusterWide)
		})
}

// k8sAccount is a service account, by namespace and name.
type k8sAccount struct{ ns, name string }

// account is the service account the pod runs as.
func (p k8sPod) account() k8sAccount {
	return k8sAccount{p.Metadata.Namespace, cmp.Or(p.Spec.ServiceAccountName, "default")}
}

// k8sAccountRights reads every binding that names one of accounts, or
// every account of its namespace, and holds the role it binds to judge,
// which names the first right the role gives too many, or "" when there is
// none. Rights a cluster gives every account (the system:serviceaccounts
// and system:authenticated groups) are the cluster's own, not the
// install's, and are not read here. none is the detail when no binding
// names the accounts.
func k8sAccountRights(ctx context.Context, env k8sEnv, name string, accounts map[k8sAccount]bool, none string,
	judge func(b k8sBinding, r k8sRole, clusterWide bool) string) k8sCheck {
	list := func(kind string, args ...string) (k8sBindingList, error) {
		var l k8sBindingList
		raw, err := env.kubectl(ctx, append([]string{"get", kind}, append(args, "-o", "json")...)...)
		if err != nil {
			return l, err
		}
		if err := json.Unmarshal(raw, &l); err != nil {
			return l, fmt.Errorf("kubectl output: %w", err)
		}
		return l, nil
	}
	roles := map[string]k8sRole{}
	role := func(kind, ns, ref string) (k8sRole, error) {
		args := []string{"get", "clusterrole", ref, "-o", "json"}
		if kind == "Role" {
			args = []string{"get", "role", ref, "-n", ns, "-o", "json"}
		}
		key := strings.Join(args, " ")
		if r, ok := roles[key]; ok {
			return r, nil
		}
		var r k8sRole
		raw, err := env.kubectl(ctx, args...)
		if err != nil {
			return r, err
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return r, fmt.Errorf("kubectl output: %w", err)
		}
		roles[key] = r
		return r, nil
	}
	var bad, found []string
	for _, kind := range []string{"rolebindings", "clusterrolebindings"} {
		var args []string
		if kind == "rolebindings" {
			args = []string{"-A"}
		}
		l, err := list(kind, args...)
		if err != nil {
			return k8sCheck{Name: name, Result: k8sFail, Detail: err.Error()}
		}
		clusterWide := kind == "clusterrolebindings"
		for _, b := range l.Items {
			names := false
			for _, s := range b.Subjects {
				ns := s.Namespace
				if ns == "" {
					ns = b.Metadata.Namespace
				}
				switch s.Kind {
				case "ServiceAccount":
					names = names || accounts[k8sAccount{ns, s.Name}]
				case "User":
					// The same account, by the user name its token
					// authenticates as.
					if rest, ok := strings.CutPrefix(s.Name, "system:serviceaccount:"); ok {
						if saNS, sa, ok := strings.Cut(rest, ":"); ok {
							names = names || accounts[k8sAccount{saNS, sa}]
						}
					}
				case "Group":
					for a := range accounts {
						names = names || s.Name == "system:serviceaccounts:"+a.ns
					}
				}
			}
			if !names {
				continue
			}
			where := "RoleBinding " + b.Metadata.Namespace + "/" + b.Metadata.Name
			if clusterWide {
				where = "ClusterRoleBinding " + b.Metadata.Name
			}
			r, err := role(b.RoleRef.Kind, b.Metadata.Namespace, b.RoleRef.Name)
			if err != nil {
				bad = append(bad, fmt.Sprintf("%s: %s %s: %v", where, b.RoleRef.Kind, b.RoleRef.Name, err))
				continue
			}
			if extra := judge(b, r, clusterWide); extra != "" {
				bad = append(bad, fmt.Sprintf("%s gives %s (%s %s)", where, extra, b.RoleRef.Kind, b.RoleRef.Name))
				continue
			}
			found = append(found, where)
		}
	}
	if len(bad) > 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(bad, "; ")}
	}
	sort.Strings(found)
	if len(found) == 0 {
		return k8sCheck{Name: name, Result: k8sPass, Detail: none}
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: strings.Join(found, ", ")}
}

// k8sSandboxPeer reports a NetworkPolicy peer that selects pods in the
// sandbox namespace itself: one sandbox pod to or from another. A peer with
// a pod selector and no namespace selector means the policy's own
// namespace; nothing but sandbox pods runs there.
func k8sSandboxPeer(ns, pods *k8sLabelSelector, sandboxNSLabels map[string]string) bool {
	if ns == nil {
		return pods != nil
	}
	return ns.matches(sandboxNSLabels)
}

// k8sSandboxPolicy checks the sandbox pods' wall (§6.3). A sandbox pod has
// no firewall of its own, so a NetworkPolicy that selects every pod in the
// sandbox namespace must limit both what it reaches and who reaches it.
// None of the namespace's policies may open a whole private range, every
// address or every pod, nor let one sandbox pod reach another: policies
// add up, so one such rule undoes the wall. Each worker must count on the
// policy too (SB_KUBEPOD_EGRESS_ENFORCED, the chart's
// podMode.networkPolicyEnforced), or it refuses every sandbox's network
// rules, since nothing would hold them. Whether the cluster's network
// plugin enforces NetworkPolicy at all is what the probe tests.
func k8sSandboxPolicy(pm *k8sPodModeInstall, nsLabels map[string]string, policies []k8sNetworkPolicy, err error) k8sCheck {
	const name = k8sRuleSandboxPolicy
	if err != nil {
		return k8sCheck{Name: name, Result: k8sFail, Detail: err.Error()}
	}
	if nsLabels == nil {
		nsLabels = map[string]string{"kubernetes.io/metadata.name": pm.sandboxNS}
	}
	var bad, egress, ingress []string
	for _, w := range pm.workers {
		if w.agentEnv("SB_KUBEPOD_EGRESS_ENFORCED") != "true" {
			bad = append(bad, w.Metadata.Name+": SB_KUBEPOD_EGRESS_ENFORCED is not true, so it refuses sandbox network rules (podMode.networkPolicyEnforced in the chart)")
		}
	}
	for _, np := range policies {
		all := np.Spec.PodSelector.selectsAll()
		if np.limitsEgress() {
			if open := np.opens(); open != "" {
				bad = append(bad, fmt.Sprintf("NetworkPolicy %s %s", np.Metadata.Name, open))
			}
			for _, rule := range np.Spec.Egress {
				for _, peer := range rule.To {
					if k8sSandboxPeer(peer.NamespaceSelector, peer.PodSelector, nsLabels) {
						bad = append(bad, fmt.Sprintf("NetworkPolicy %s lets a sandbox pod reach another", np.Metadata.Name))
					}
				}
			}
			if all {
				egress = append(egress, np.Metadata.Name)
			}
		}
		if np.limitsIngress() {
			if open := np.admitsAnyone(); open != "" {
				bad = append(bad, fmt.Sprintf("NetworkPolicy %s %s", np.Metadata.Name, open))
			}
			for _, rule := range np.Spec.Ingress {
				for _, peer := range rule.From {
					if k8sSandboxPeer(peer.NamespaceSelector, peer.PodSelector, nsLabels) {
						bad = append(bad, fmt.Sprintf("NetworkPolicy %s lets a sandbox pod reach another", np.Metadata.Name))
					}
				}
			}
			if all {
				ingress = append(ingress, np.Metadata.Name)
			}
		}
	}
	if len(egress) == 0 {
		bad = append(bad, "no NetworkPolicy in "+pm.sandboxNS+" limits every sandbox pod's egress (networkPolicy.enabled in the chart)")
	}
	if len(ingress) == 0 {
		bad = append(bad, "no NetworkPolicy in "+pm.sandboxNS+" limits who reaches every sandbox pod (networkPolicy.enabled in the chart)")
	}
	if len(bad) > 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(slices.Compact(bad), "; ")}
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: fmt.Sprintf("namespace %s: egress %s, ingress %s; %d worker(s) count on it",
		pm.sandboxNS, strings.Join(egress, ", "), strings.Join(ingress, ", "), len(pm.workers))}
}

// selectsAll reports a pod selector that selects every pod: {} as the API
// server returns it.
func (s k8sLabelSelector) selectsAll() bool {
	return len(s.MatchLabels) == 0 && len(s.MatchExpressions) == 0
}

// k8sGatewayPolicies checks, in cluster mode, that a worker's sandbox pods
// reach that worker's egress gateway and no other. A gateway holds the
// rules of its own worker's sandboxes only. The chart's sandbox policy
// reaches no worker in cluster mode, and the operator makes one policy per
// worker, <worker>-gateway, for its sandbox pods to its pod alone. So each
// worker must have one, and any egress rule in the sandbox namespace to the
// worker namespace must name one worker, for that worker's sandbox pods.
func k8sGatewayPolicies(pm *k8sPodModeInstall, workerNS string, policies []k8sNetworkPolicy, err error) k8sCheck {
	const name = k8sRuleGatewayPolicy
	if err != nil {
		return k8sCheck{Name: name, Result: k8sFail, Detail: err.Error()}
	}
	var bad, ok []string
	byName := map[string]bool{}
	for _, np := range policies {
		byName[np.Metadata.Name] = true
		if !np.limitsEgress() {
			continue
		}
		own := np.Spec.PodSelector.MatchLabels[k8sNodeLabel]
		for _, rule := range np.Spec.Egress {
			for _, peer := range rule.To {
				ns := peer.NamespaceSelector
				if ns == nil || (!ns.empty() && ns.MatchLabels["kubernetes.io/metadata.name"] != workerNS) {
					continue // not the worker namespace
				}
				var to string
				if peer.PodSelector != nil {
					to = peer.PodSelector.MatchLabels[k8sNodeLabel]
				}
				if to == "" || to != own {
					bad = append(bad, fmt.Sprintf("NetworkPolicy %s lets sandbox pods reach workers other than their own", np.Metadata.Name))
				}
			}
		}
	}
	for _, w := range pm.workers {
		node := w.Metadata.Labels[k8sNodeLabel]
		switch {
		case node == "":
			bad = append(bad, w.Metadata.Name+": no "+k8sNodeLabel+" label, so no gateway policy can name it")
		case !byName[node+"-gateway"]:
			bad = append(bad, fmt.Sprintf("%s: no NetworkPolicy %s-gateway in %s (the operator makes it), so its sandbox pods reach no gateway", w.Metadata.Name, node, pm.sandboxNS))
		default:
			ok = append(ok, node+"-gateway")
		}
	}
	if len(bad) > 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(slices.Compact(bad), "; ")}
	}
	return k8sCheck{Name: name, Result: k8sPass, Detail: strings.Join(ok, ", ")}
}

// k8sAdmissionPolicyList is the part of `kubectl get
// validatingadmissionpolicies` verify reads.
type k8sAdmissionPolicyList struct {
	Items []struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
		Spec struct {
			FailurePolicy    string            `json:"failurePolicy"`
			MatchConstraints k8sAdmissionMatch `json:"matchConstraints"`
			MatchConditions  []json.RawMessage `json:"matchConditions"`
		} `json:"spec"`
	} `json:"items"`
}

// k8sAdmissionRule is what an admission policy is called for.
type k8sAdmissionRule struct {
	Resources  []string `json:"resources"`
	Operations []string `json:"operations"`
}

// podCreates: a rule for pod creates.
func (r k8sAdmissionRule) podCreates() bool {
	return (slices.Contains(r.Resources, "pods") || slices.Contains(r.Resources, "*")) &&
		(slices.Contains(r.Operations, "CREATE") || slices.Contains(r.Operations, "*"))
}

// k8sAdmissionMatch is which requests a policy sees (its matchConstraints)
// or a binding passes on to it (its matchResources).
type k8sAdmissionMatch struct {
	NamespaceSelector    *k8sLabelSelector  `json:"namespaceSelector"`
	ObjectSelector       *k8sLabelSelector  `json:"objectSelector"`
	ResourceRules        []k8sAdmissionRule `json:"resourceRules"`
	ExcludeResourceRules []k8sAdmissionRule `json:"excludeResourceRules"`
}

// coversPodCreates reports whether m takes in every pod create in a
// namespace with labels ns. An object selector that selects less than
// everything lets a pod out by its labels, and an exclusion of pod creates
// lets some out, so either fails it. A binding with no rules (orRules)
// takes all its policy's; a policy must name pods.
func (m *k8sAdmissionMatch) coversPodCreates(ns map[string]string, orRules bool) bool {
	if m == nil {
		return orRules
	}
	if m.NamespaceSelector != nil && !m.NamespaceSelector.matches(ns) {
		return false
	}
	if m.ObjectSelector != nil && !m.ObjectSelector.empty() {
		return false
	}
	if slices.ContainsFunc(m.ExcludeResourceRules, k8sAdmissionRule.podCreates) {
		return false
	}
	if len(m.ResourceRules) == 0 {
		return orRules
	}
	return slices.ContainsFunc(m.ResourceRules, k8sAdmissionRule.podCreates)
}

// k8sAdmissionBindingList is the part of `kubectl get
// validatingadmissionpolicybindings` verify reads.
type k8sAdmissionBindingList struct {
	Items []struct {
		Spec struct {
			PolicyName        string             `json:"policyName"`
			ValidationActions []string           `json:"validationActions"`
			MatchResources    *k8sAdmissionMatch `json:"matchResources"`
		} `json:"spec"`
	} `json:"items"`
}

// k8sVAPDenied is the API server's ValidatingAdmissionPolicy refusal of a
// pod, as kubectl prints it: the first form when the policy sets reason
// Forbidden, the second when it sets none (both read off Kubernetes 1.37).
// It is matched from the start of the line, so a webhook's message that
// quotes the phrase does not count.
var k8sVAPDenied = regexp.MustCompile(`^(?:Error from server \(Forbidden\): error when creating "STDIN": pods "[^"]*" is forbidden|The pods "[^"]*" is invalid: ): ValidatingAdmissionPolicy '([^']+)' with binding '[^']+' denied request`)

// k8sErrorLines start the line kubectl prints for a failed create.
var k8sErrorLines = []string{"Error from server", `The pods "`, "The request is invalid", "error: "}

// k8sRuntimeClassDryImage is never pulled: the dry run stops at admission.
const k8sRuntimeClassDryImage = "alpine:3.20"

// k8sRuntimeClasses checks the sandbox pods run where the install says.
// Each RuntimeClass the workers name must exist, and an admission policy,
// bound to deny, must refuse a pod in the sandbox namespace that names no
// RuntimeClass, so no pod made there runs on the cluster's default runtime
// by leaving the class out. The policy objects show that a Deny binding
// covers the namespace; only a server-side dry run shows that a pod with no
// class is refused. The dry run is one pod made by the caller: a policy
// whose expression lets another account or label through is not seen. It
// makes nothing, so --no-probes still runs it, and it needs no AerolVM login.
func k8sRuntimeClasses(ctx context.Context, env k8sEnv, pm *k8sPodModeInstall, nsLabels map[string]string) k8sCheck {
	const name = k8sRuleRuntimeClasses
	var bad []string
	if len(pm.classes) == 0 {
		bad = append(bad, "the workers name no RuntimeClass (SB_KUBEPOD_RUNTIME_CLASSES, podMode.runtimeClasses in the chart)")
	}
	for _, class := range pm.classes {
		if _, err := env.kubectl(ctx, "get", "runtimeclass", class, "-o", "name"); err != nil {
			bad = append(bad, fmt.Sprintf("RuntimeClass %s: %v", class, err))
		}
	}
	if nsLabels == nil {
		nsLabels = map[string]string{"kubernetes.io/metadata.name": pm.sandboxNS}
	}
	var policies k8sAdmissionPolicyList
	var bindings k8sAdmissionBindingList
	raw, err := env.kubectl(ctx, "get", "validatingadmissionpolicies", "-o", "json")
	if err == nil {
		err = json.Unmarshal(raw, &policies)
	}
	if err == nil {
		raw, err = env.kubectl(ctx, "get", "validatingadmissionpolicybindings", "-o", "json")
	}
	if err == nil {
		err = json.Unmarshal(raw, &bindings)
	}
	if err != nil {
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(append(bad, "admission policies: "+err.Error()), "; ")}
	}
	// A binding denies only what its own match passes on: one scoped to
	// other namespaces, or to labelled pods, does not hold the sandbox
	// namespace.
	denies := map[string]bool{}
	for _, b := range bindings.Items {
		if slices.Contains(b.Spec.ValidationActions, "Deny") && b.Spec.MatchResources.coversPodCreates(nsLabels, true) {
			denies[b.Spec.PolicyName] = true
		}
	}
	// The policies that cover the namespace, each with whether it has
	// matchConditions, which may leave some pods out.
	scoped := map[string]bool{}
	for _, p := range policies.Items {
		s := p.Spec
		if !denies[p.Metadata.Name] || s.FailurePolicy == "Ignore" || !s.MatchConstraints.coversPodCreates(nsLabels, false) {
			continue
		}
		scoped[p.Metadata.Name] = len(s.MatchConditions) > 0
	}
	if len(scoped) == 0 {
		bad = append(bad, "no ValidatingAdmissionPolicy bound to Deny covers pod creates in "+pm.sandboxNS)
	}
	if len(bad) > 0 {
		return k8sCheck{Name: name, Result: k8sFail, Detail: strings.Join(bad, "; ")}
	}
	return k8sRuntimeClassDryRun(ctx, env, pm, scoped)
}

// k8sRuntimeClassDryRun asks the API server whether a pod with no
// RuntimeClass is refused in the sandbox namespace. A control with one of
// pm.classes must be admitted, or a refusal of the first pod may be
// something else (Pod Security, a quota). Both creates carry
// --dry-run=server, so nothing is stored.
func k8sRuntimeClassDryRun(ctx context.Context, env k8sEnv, pm *k8sPodModeInstall, scoped map[string]bool) k8sCheck {
	unproven := func(why string) k8sCheck {
		return k8sCheck{Name: k8sRuleRuntimeClasses, Result: k8sSkip, Detail: "not proven: " + why}
	}
	if env.kubectlIn == nil {
		return unproven("kubectl create is not available")
	}
	none, noneErr := k8sRuntimeClassCreate(ctx, env, pm.sandboxNS, "")
	if err := ctx.Err(); err != nil {
		return unproven(err.Error())
	}
	_, controlErr := k8sRuntimeClassCreate(ctx, env, pm.sandboxNS, pm.classes[0])
	if err := ctx.Err(); err != nil {
		return unproven(err.Error())
	}
	if noneErr == nil {
		class, err := k8sDryRunClass(none)
		if err != nil {
			return unproven("the dry run of a pod with no RuntimeClass gave no pod: " + err.Error())
		}
		switch {
		case class == "":
			return k8sCheck{Name: k8sRuleRuntimeClasses, Result: k8sFail,
				Detail: "a dry run of a pod with no RuntimeClass in " + pm.sandboxNS + " was admitted"}
		case slices.Contains(pm.classes, class):
			// The pod reached the policies with a class, so none was tried,
			// and what set it may not always run.
			return unproven("the cluster gave a pod with no RuntimeClass the class " + class + ", so no admission policy was tested")
		default:
			return k8sCheck{Name: k8sRuleRuntimeClasses, Result: k8sFail,
				Detail: fmt.Sprintf("a dry run of a pod with no RuntimeClass in %s was given RuntimeClass %s, which the workers do not name", pm.sandboxNS, class)}
		}
	}
	if controlErr != nil {
		return unproven("the control pod with RuntimeClass " + pm.classes[0] + " was refused: " + controlErr.Error())
	}
	by := k8sVAPDeniedName(noneErr.Error())
	conditions, ok := scoped[by]
	switch {
	case by == "":
		return unproven(noneErr.Error())
	case !ok:
		return unproven("ValidatingAdmissionPolicy " + by + " refused a pod with no RuntimeClass, and that policy is not one this check holds to the sandbox namespace: " + noneErr.Error())
	case conditions:
		return unproven("ValidatingAdmissionPolicy " + by + " refused a pod with no RuntimeClass, but its matchConditions may leave other pods out")
	}
	return k8sCheck{Name: k8sRuleRuntimeClasses, Result: k8sPass,
		Detail: fmt.Sprintf("RuntimeClass %s; ValidatingAdmissionPolicy %s", strings.Join(pm.classes, ", "), by)}
}

// k8sRuntimeClassCreate is a server-side dry run of one restricted pod in
// ns. class "" leaves runtimeClassName out. -o json is how a mutation of
// that field is read back.
func k8sRuntimeClassCreate(ctx context.Context, env k8sEnv, ns, class string) ([]byte, error) {
	return env.kubectlIn(ctx, k8sRuntimeClassDryPod(ns, class), "create", "--dry-run=server", "-o", "json", "-f", "-")
}

// k8sRuntimeClassDryPod is a pod that restricted Pod Security admits, with
// no service account token, and with the CPU and memory a quota may ask
// for. The two dry-run pods differ only in class.
func k8sRuntimeClassDryPod(ns, class string) []byte {
	small := map[string]any{"cpu": "10m", "memory": "16Mi"}
	spec := map[string]any{
		"automountServiceAccountToken": false,
		"restartPolicy":                "Never",
		"securityContext": map[string]any{
			"runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532,
			"seccompProfile": map[string]any{"type": "RuntimeDefault"},
		},
		"containers": []any{map[string]any{
			"name": "c", "image": k8sRuntimeClassDryImage, "command": []any{"true"},
			"securityContext": map[string]any{
				"runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532,
				"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
				"capabilities": map[string]any{"drop": []any{"ALL"}},
			},
			"resources": map[string]any{"requests": small, "limits": small},
		}},
	}
	if class != "" {
		spec["runtimeClassName"] = class
	}
	raw, _ := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"generateName": "aerolvm-verify-runtimeclass-", "namespace": ns},
		"spec":     spec,
	})
	return raw
}

// k8sDryRunClass is the RuntimeClass on a dry-run create's JSON, "" when
// the pod still names none.
func k8sDryRunClass(raw []byte) (string, error) {
	var pod struct {
		Spec struct {
			RuntimeClassName string `json:"runtimeClassName"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(raw, &pod); err != nil {
		return "", err
	}
	return pod.Spec.RuntimeClassName, nil
}

// k8sVAPDeniedName is the ValidatingAdmissionPolicy named in a refusal, ""
// when the refusal is not one. Warnings, kubectl's own log lines and a login
// plugin's output can come first, with any text, so only the first line that
// is an error is judged. No later line is: a webhook's message can hold line
// breaks.
func k8sVAPDeniedName(msg string) string {
	// kubectlRun puts the command it ran before kubectl's stderr.
	if _, stderr, ok := strings.Cut(msg, " -f -: "); ok {
		msg = stderr
	}
	for line := range strings.Lines(msg) {
		if !slices.ContainsFunc(k8sErrorLines, func(p string) bool { return strings.HasPrefix(line, p) }) {
			continue
		}
		if m := k8sVAPDenied.FindStringSubmatch(line); m != nil {
			return m[1]
		}
		break
	}
	return ""
}
