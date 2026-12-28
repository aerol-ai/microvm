package main

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"
)

// A remote cell's gateways (plans/managed-sandbox-plane.md Phase 4b) keep
// the keys that sign sandbox tokens in one Secret, so each holds a
// Kubernetes API token, in its agent container alone (the chart's
// gateway-signer.yaml). The no-credential check lets that one token
// through; this check holds what it may do to what the chart's Roles give:
// read and update that Secret and the root ConfigMap the gateways publish
// their root to (#2004), and read the identity file's ConfigMap (#2168).

const k8sRuleSignerRights = "a remote cell's gateways may only read and update their signing Secret and root ConfigMap"

// signerSecret is the Secret a remote cell's gateway keeps its signing
// keys in, or "" for any other pod.
func (p k8sPod) signerSecret() string {
	if p.Metadata.Labels[k8sComponent] != "gateway" {
		return ""
	}
	return p.agentEnv("SB_CLUSTER_GATEWAY_SIGNER_SECRET")
}

// mountedOutsideAgent reports whether a container other than agent, init
// containers included, mounts volume.
func (p k8sPod) mountedOutsideAgent(volume string) bool {
	for _, c := range p.Spec.InitContainers {
		if slices.ContainsFunc(c.VolumeMounts, func(m k8sVolumeMount) bool { return m.Name == volume }) {
			return true
		}
	}
	for _, c := range p.Spec.Containers {
		if c.Name != "agent" && slices.ContainsFunc(c.VolumeMounts, func(m k8sVolumeMount) bool { return m.Name == volume }) {
			return true
		}
	}
	return false
}

// k8sSignerRights checks the accounts of a remote cell's gateways. Every
// binding that names one, or every account of its namespace, may give it
// only these, by name:
//
//	get, update  the gateways' signing Secret, in their own namespace
//	get, update  the root ConfigMap (#2004), in any namespace: the chart
//	             puts one in the gateways' namespace and one in the
//	             workers', which this check does not know; the name is the
//	             cluster's, so another namespace's copy is one nothing of
//	             this cluster mounts
//	get          the identity file's ConfigMap (#2168), in their own
//	             namespace
//
// The Secret's and the root's names are the chart's, <cluster>-gateway-signer
// and <cluster>-gateway-root from the pod's aerolvm.io/cluster label, never
// what the pod's own setting names: a gateway told to keep its keys in
// another Secret, such as the data ring's, with a Role to match, would
// otherwise pass. The identity ConfigMap's name is the pod's setting
// (identity.file.existingConfigMap names any), and the right is read
// only. An install with no such gateway reports nothing.
//
// With the agent-sandbox API on (SB_AGENT_SANDBOX_API on the gateway's
// agent), the gateways also hold the three bindings that API's template
// makes for them, and only those: see k8sAgentSandboxGrants (#2441).
func k8sSignerRights(ctx context.Context, env k8sEnv, pods []k8sPod) []k8sCheck {
	accounts := map[k8sAccount]bool{}
	secrets := map[string]map[string]bool{}  // by namespace
	identity := map[string]map[string]bool{} // by namespace
	roots := map[string]bool{}
	apiAccounts := map[k8sAccount]string{} // the cluster of each gateway account with the agent-sandbox API on
	var wrong []string
	add := func(m map[string]map[string]bool, ns, name string) {
		if m[ns] == nil {
			m[ns] = map[string]bool{}
		}
		m[ns][name] = true
	}
	for _, p := range pods {
		s := p.signerSecret()
		if s == "" {
			continue
		}
		accounts[p.account()] = true
		cluster := p.Metadata.Labels["aerolvm.io/cluster"]
		want := cluster + "-gateway-signer"
		if s != want {
			wrong = append(wrong, p.Metadata.Namespace+"/"+p.Metadata.Name+" keeps its keys in "+s+", not "+want)
			continue
		}
		add(secrets, p.Metadata.Namespace, s)
		roots[cluster+"-gateway-root"] = true
		// sandboxd reads the setting with strconv.ParseBool
		// (internal/config getEnvBool); a value it reads as off gets
		// the API's bindings no pass here either.
		if on, _ := strconv.ParseBool(strings.TrimSpace(p.agentEnv("SB_AGENT_SANDBOX_API"))); on {
			apiAccounts[p.account()] = cluster
		}
		if cm := p.agentEnv("SB_CLUSTER_GATEWAY_IDENTITY_CONFIGMAP"); cm != "" {
			add(identity, p.Metadata.Namespace, cm)
		}
	}
	if len(accounts) == 0 {
		return nil
	}
	if len(wrong) > 0 {
		slices.Sort(wrong)
		return []k8sCheck{{Name: k8sRuleSignerRights, Result: k8sFail, Detail: strings.Join(wrong, "; ")}}
	}
	judge := func(b k8sBinding, r k8sRole, clusterWide bool) string {
		if why, ok := k8sAgentSandboxRights(b, r, clusterWide, apiAccounts); ok {
			return why
		}
		for _, rule := range r.Rules {
			if len(rule.NonResourceURLs) > 0 {
				if clusterWide {
					return "URL " + strings.Join(rule.NonResourceURLs, ", ")
				}
				continue // a RoleBinding gives none of these
			}
			if len(rule.Resources) == 0 {
				continue
			}
			what := strings.Join(rule.Verbs, ",") + " " + strings.Join(rule.Resources, ",")
			// A ClusterRoleBinding has no namespace and gives it in every
			// one: nothing here is allowed everywhere.
			if clusterWide {
				return what
			}
			ns := b.Metadata.Namespace
			if !slices.Equal(rule.APIGroups, []string{""}) {
				return what + " in API groups " + strings.Join(rule.APIGroups, ",")
			}
			if ok, why := signerRuleOK(rule.Resources, rule.ResourceNames, rule.Verbs, secrets[ns], identity[ns], roots); !ok {
				if why == " in API groups " {
					why += strings.Join(rule.APIGroups, ",")
				}
				return what + why
			}
		}
		return ""
	}
	return []k8sCheck{k8sAccountRights(ctx, env, k8sRuleSignerRights, accounts,
		"no binding names the gateways' account (they cannot read their signing Secret)", judge)}
}

// signerRuleOK reports whether one namespaced rule of the core API group
// gives the gateways only what k8sSignerRights allows, given this
// namespace's signing Secrets and identity ConfigMaps and the cluster's
// root ConfigMaps. When it does not, why follows the rule's verbs and
// resources in the check's detail.
func signerRuleOK(resources, names, verbs []string, secrets, identity, roots map[string]bool) (ok bool, why string) {
	only := func(allowed ...string) bool {
		for _, v := range verbs {
			if !slices.Contains(allowed, v) {
				return false
			}
		}
		return true
	}
	switch {
	case slices.Equal(resources, []string{"secrets"}):
		switch {
		case secrets == nil:
			// A RoleBinding where no signing Secret is.
			return false, ""
		case len(names) == 0:
			return false, " on every Secret"
		}
		for _, n := range names {
			if !secrets[n] {
				return false, " on Secret " + n
			}
		}
		return only("get", "update"), ""
	case slices.Equal(resources, []string{"configmaps"}):
		if len(names) == 0 {
			return false, " on every ConfigMap"
		}
		for _, n := range names {
			switch {
			case roots[n] && only("get", "update"):
			case identity[n] && only("get"):
			default:
				return false, " on ConfigMap " + n
			}
		}
		return true, ""
	}
	return false, " in API groups "
}

// k8sAgentSandboxGrant is one binding that the chart's agent-sandbox API
// template (charts/aerolvm/templates/agent-sandbox-api.yaml) makes for a
// cluster's gateways, and the only rules its role may hold.
type k8sAgentSandboxGrant struct {
	name      string // the binding's name after "<cluster>-"
	namespace string // a RoleBinding's namespace; "" for a ClusterRoleBinding
	roleKind  string
	role      string // the role's name, after "<cluster>-" when own is set
	own       bool   // the chart's own role, named for the cluster; else Kubernetes' built-in one
	rules     []k8sRule
}

// k8sAgentSandboxGrants is what the agent-sandbox API template gives the
// gateways. Two of the roles are Kubernetes' own, which every API server
// makes the same way (its RBAC bootstrap policy). A role with any rule
// beyond these, the same binding name on another role or namespace, and
// any other cluster-wide binding still fail: the check's rule that the
// gateways hold nothing in every namespace stands for everything else.
var k8sAgentSandboxGrants = []k8sAgentSandboxGrant{
	// An aggregated API server asks the API server who a caller is
	// (TokenReview) and what it may do (SubjectAccessReview).
	{name: "gateway-auth-delegator", roleKind: "ClusterRole", role: "system:auth-delegator", rules: []k8sRule{
		{APIGroups: []string{"authentication.k8s.io"}, Resources: []string{"tokenreviews"}, Verbs: []string{"create"}},
		{APIGroups: []string{"authorization.k8s.io"}, Resources: []string{"subjectaccessreviews"}, Verbs: []string{"create"}},
	}},
	// The front-proxy CA it checks the API server's calls with: one
	// ConfigMap, in kube-system.
	{name: "gateway-auth-reader", namespace: "kube-system", roleKind: "Role", role: "extension-apiserver-authentication-reader", rules: []k8sRule{
		{APIGroups: []string{""}, Resources: []string{"configmaps"}, ResourceNames: []string{"extension-apiserver-authentication"}, Verbs: []string{"get", "list", "watch"}},
	}},
	// The sandbox templates and warm pools, AerolVM's own API group, in
	// every namespace an agent-sandbox client works in.
	{name: "gateway-store", roleKind: "ClusterRole", role: "gateway-store", own: true, rules: []k8sRule{
		{APIGroups: []string{"k8s.aerolvm.io"}, Resources: []string{"sandboxtemplates", "sandboxwarmpools"}, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
	}},
}

// k8sAgentSandboxRights reports whether b is one of k8sAgentSandboxGrants
// for a gateway account whose agent-sandbox API is on (apiAccounts, the
// account's cluster): the binding's kind, name and namespace, and the
// kind and name of its role, all the chart's. When it is, why names the
// first rule of r beyond the chart's, or is "". A role with fewer whole
// rules of the chart's gives less, so it passes. When b is not one, the
// caller judges it as any other binding.
func k8sAgentSandboxRights(b k8sBinding, r k8sRole, clusterWide bool, apiAccounts map[k8sAccount]string) (why string, ok bool) {
	g, ok := k8sAgentSandboxGrantOf(b, clusterWide, apiAccounts)
	if !ok {
		return "", false
	}
	for _, rule := range r.Rules {
		if len(rule.Resources) == 0 && (len(rule.NonResourceURLs) == 0 || !clusterWide) {
			continue // it gives nothing, as in judge
		}
		if !slices.ContainsFunc(g.rules, rule.same) {
			return k8sRuleText(rule) + ", beyond the chart's agent-sandbox API rights", true
		}
	}
	return "", true
}

// k8sAgentSandboxGrantOf finds the grant b is. Every subject must be a
// gateway account with the API on, all of one cluster: any other subject
// (another account, a group such as system:authenticated, a user) gets
// the same rights, so such a binding is not the chart's, and the caller
// judges it as any other binding. The binding's name carries that
// cluster's prefix, so a binding named for one cluster gives nothing to
// another cluster's gateways.
func k8sAgentSandboxGrantOf(b k8sBinding, clusterWide bool, apiAccounts map[k8sAccount]string) (k8sAgentSandboxGrant, bool) {
	cluster := ""
	for _, s := range b.Subjects {
		c, on := "", false
		if s.Kind == "ServiceAccount" {
			c, on = apiAccounts[k8sAccount{cmp.Or(s.Namespace, b.Metadata.Namespace), s.Name}]
		}
		if !on || c == "" || (cluster != "" && c != cluster) {
			return k8sAgentSandboxGrant{}, false
		}
		cluster = c
	}
	if cluster == "" {
		return k8sAgentSandboxGrant{}, false
	}
	for _, g := range k8sAgentSandboxGrants {
		role := g.role
		if g.own {
			role = cluster + "-" + role
		}
		if b.Metadata.Name == cluster+"-"+g.name && clusterWide == (g.namespace == "") &&
			(clusterWide || b.Metadata.Namespace == g.namespace) &&
			b.RoleRef.Kind == g.roleKind && b.RoleRef.Name == role {
			return g, true
		}
	}
	return k8sAgentSandboxGrant{}, false
}

// same reports whether two rules give the same rights: each list holds
// the same values, in any order.
func (a k8sRule) same(b k8sRule) bool {
	eq := func(x, y []string) bool {
		x, y = slices.Clone(x), slices.Clone(y)
		slices.Sort(x)
		slices.Sort(y)
		return slices.Equal(slices.Compact(x), slices.Compact(y))
	}
	return eq(a.APIGroups, b.APIGroups) && eq(a.Resources, b.Resources) && eq(a.ResourceNames, b.ResourceNames) &&
		eq(a.Verbs, b.Verbs) && eq(a.NonResourceURLs, b.NonResourceURLs)
}

// k8sRuleText is one rule as a check's detail reads it.
func k8sRuleText(r k8sRule) string {
	if len(r.Resources) == 0 {
		return strings.Join(r.Verbs, ",") + " URL " + strings.Join(r.NonResourceURLs, ", ")
	}
	s := strings.Join(r.Verbs, ",") + " " + strings.Join(r.Resources, ",")
	if len(r.ResourceNames) > 0 {
		s += " named " + strings.Join(r.ResourceNames, ",")
	}
	groups := make([]string, len(r.APIGroups))
	for i, g := range r.APIGroups {
		groups[i] = cmp.Or(g, `""`)
	}
	return s + " in API groups " + strings.Join(groups, ",")
}
