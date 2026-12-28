package main

import (
	"context"
	"slices"
	"strings"
)

const k8sRuleOperatorRights = "the operator's Kubernetes rights, listed: its token is worth admin of the namespaces it may make pods in"

// k8sOperatorRights lists the rights of the operator's account, binding by
// binding (#2463). It judges nothing. The operator writes to the Kubernetes
// API by design (§7.4), and Kubernetes lets an account that may create pods
// in a namespace run a pod there as any account of that namespace. So the
// operator's token is worth admin of each namespace it may make pods in,
// and of the machines under a privileged pod in the worker namespace
// (docs: kubernetes/security, "What the operator's token is worth"). This
// row shows what a live install gives it, so its owner can guard the token
// to match. A read it cannot make warns and does not fail the run: the
// row proves nothing either way.
func k8sOperatorRights(ctx context.Context, env k8sEnv, pods []k8sPod, releaseNamespace string) []k8sCheck {
	accounts := map[k8sAccount]bool{}
	for _, p := range pods {
		if p.Metadata.Labels[k8sComponent] == "operator" && p.Metadata.Namespace == releaseNamespace {
			accounts[p.account()] = true
		}
	}
	if len(accounts) == 0 {
		return nil
	}
	var rights []string
	judge := func(b k8sBinding, r k8sRole, clusterWide bool) string {
		where := "in " + b.Metadata.Namespace
		if clusterWide {
			where = "cluster-wide"
		}
		var rules []string
		for _, rule := range r.Rules {
			rules = append(rules, rule.text())
		}
		rights = append(rights, where+" ("+b.RoleRef.Kind+" "+b.RoleRef.Name+"): "+strings.Join(rules, "; "))
		return ""
	}
	c := k8sAccountRights(ctx, env, k8sRuleOperatorRights, accounts, "no binding names the operator's account: it holds no rights", judge)
	switch {
	case c.Result == k8sFail:
		// judge never refuses, so a failure is a read verify could not make.
		return []k8sCheck{{Name: k8sRuleOperatorRights, Result: k8sWarn, Detail: "cannot read the operator's rights: " + c.Detail}}
	case len(rights) == 0:
		return []k8sCheck{c}
	}
	slices.Sort(rights)
	return []k8sCheck{{Name: k8sRuleOperatorRights, Result: k8sPass, Detail: strings.Join(rights, " | ")}}
}

// text is the rule as one line: its verbs, then its resources (each with
// its API group, when not the core one), then the names it is limited to.
func (r k8sRule) text() string {
	if len(r.NonResourceURLs) > 0 {
		return strings.Join(r.Verbs, ",") + " URL " + strings.Join(r.NonResourceURLs, ",")
	}
	var res []string
	for _, g := range r.APIGroups {
		for _, name := range r.Resources {
			if g != "" {
				name = g + "/" + name
			}
			res = append(res, name)
		}
	}
	out := strings.Join(r.Verbs, ",") + " " + strings.Join(res, ",")
	if len(r.ResourceNames) > 0 {
		out += " named " + strings.Join(r.ResourceNames, ",")
	}
	return out
}
