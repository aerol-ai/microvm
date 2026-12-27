package main

import (
	"context"
	"slices"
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
func k8sSignerRights(ctx context.Context, env k8sEnv, pods []k8sPod) []k8sCheck {
	accounts := map[k8sAccount]bool{}
	secrets := map[string]map[string]bool{}  // by namespace
	identity := map[string]map[string]bool{} // by namespace
	roots := map[string]bool{}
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
