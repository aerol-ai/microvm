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
// through; this check holds what it may do to reading and updating that
// Secret, as the chart's Role gives.

const k8sRuleSignerRights = "a remote cell's gateways may only read and update their signing Secret"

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
// get and update on the gateways' signing Secret, by name, in their own
// namespace, and nothing else. The Secret's name is the chart's,
// <cluster>-gateway-signer from the pod's aerolvm.io/cluster label, never
// what the pod's own setting names: a gateway told to keep its keys in
// another Secret, such as the data ring's, with a Role to match, would
// otherwise pass. An install with no such gateway reports nothing.
func k8sSignerRights(ctx context.Context, env k8sEnv, pods []k8sPod) []k8sCheck {
	accounts := map[k8sAccount]bool{}
	secrets := map[string]map[string]bool{} // by namespace
	var wrong []string
	for _, p := range pods {
		s := p.signerSecret()
		if s == "" {
			continue
		}
		accounts[p.account()] = true
		want := p.Metadata.Labels["aerolvm.io/cluster"] + "-gateway-signer"
		if s != want {
			wrong = append(wrong, p.Metadata.Namespace+"/"+p.Metadata.Name+" keeps its keys in "+s+", not "+want)
			continue
		}
		if secrets[p.Metadata.Namespace] == nil {
			secrets[p.Metadata.Namespace] = map[string]bool{}
		}
		secrets[p.Metadata.Namespace][s] = true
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
			// one, and a RoleBinding elsewhere gives it where no signing
			// Secret is: both find no Secret here.
			own := secrets[b.Metadata.Namespace]
			if own == nil {
				return what
			}
			if !slices.Equal(rule.APIGroups, []string{""}) || !slices.Equal(rule.Resources, []string{"secrets"}) {
				return what + " in API groups " + strings.Join(rule.APIGroups, ",")
			}
			if len(rule.ResourceNames) == 0 {
				return what + " on every Secret"
			}
			for _, n := range rule.ResourceNames {
				if !own[n] {
					return what + " on Secret " + n
				}
			}
			for _, v := range rule.Verbs {
				if v != "get" && v != "update" {
					return what
				}
			}
		}
		return ""
	}
	return []k8sCheck{k8sAccountRights(ctx, env, k8sRuleSignerRights, accounts,
		"no binding names the gateways' account (they cannot read their signing Secret)", judge)}
}
