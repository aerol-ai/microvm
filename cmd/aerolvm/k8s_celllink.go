package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The cell link rule: on a remote cell, each gateway holds its link to the
// control cell. Before the
// install nothing on your side holds the cell's CA, so preflight can only
// warn about a device that ends TLS on the way. Once the cell runs, each
// gateway checks the cell's real chain on every link dial, so a gateway
// whose link is up has passed that check. The rule reads, for each
// gateway, its /health (cluster_link: up or down, through the API
// server's pod proxy) and, for one that is down, the last failed dial in
// its log. On a cell installed from Aerol's console it also reads the
// AerolCluster's Enrolled condition, which turns True (Linked) at the
// first link and never before.
//
// It needs get on pods/proxy and pods/log in the release namespace, as
// support bundles do. A /health it cannot read proves nothing, so it
// reports "not proven" as a skip, never a pass.

const k8sRuleCellLink = "a remote cell's gateways hold the link to the control cell"

// k8sCellLinkLogTail is how many of a gateway's last log lines the rule
// reads for its last failed dial.
const k8sCellLinkLogTail = 500

// k8sDialFailed is the message sandboxd logs for a failed link dial
// (internal/cluster link.go), in slog's text form.
const k8sDialFailed = `msg="cluster link: dial orchestrator failed"`

var k8sLogField = regexp.MustCompile(`(?:^| )(endpoint|error)=("(?:[^"\\]|\\.)*"|[^ ]*)`)

func k8sCellLink(ctx context.Context, env k8sEnv, pods []k8sPod, o k8sVerifyOptions) []k8sCheck {
	const rule = k8sRuleCellLink
	var gws []k8sPod
	for _, p := range pods {
		if p.signerSecret() != "" {
			gws = append(gws, p)
		}
	}
	if len(gws) == 0 {
		return nil
	}
	slices.SortFunc(gws, func(a, b k8sPod) int { return strings.Compare(a.Metadata.Name, b.Metadata.Name) })
	var up, down, unknown []string
	for _, p := range gws {
		state, err := k8sGatewayLinkState(ctx, env, p)
		switch {
		case err != nil:
			unknown = append(unknown, p.Metadata.Name+": cannot read its /health through the pod proxy: "+err.Error())
		case state == "up":
			up = append(up, p.Metadata.Name)
		case state == "":
			unknown = append(unknown, p.Metadata.Name+": its /health does not say whether its link is up (a sandboxd from before cluster_link)")
		default:
			down = append(down, p.Metadata.Name+": its link is "+state+k8sLastDialError(ctx, env, p))
		}
	}
	cluster := cmp.Or(gws[0].Metadata.Labels["aerolvm.io/cluster"], o.cluster)
	// The gateways' /health proves the link; the AerolCluster only adds
	// the operator's view of the trade, so one it cannot read is a note.
	token, enrolled, err := k8sEnrolled(ctx, env, gws[0].Metadata.Namespace, cluster)
	note := ""
	if err != nil {
		note = "; " + err.Error() + ", so its Enrolled condition is not checked"
	}
	if len(down) > 0 || (token && enrolled != "") {
		why := down
		if token && enrolled != "" {
			why = append(why, enrolled)
		}
		return []k8sCheck{{Name: rule, Result: k8sFail, Detail: strings.Join(why, "; ") + note +
			". A gateway dials the link endpoints (orchestrator.remote.endpoints) on its own and checks the cell's chain on each dial: let it reach them on 443 with TLS passed through, as `aerolvm k8s preflight` checks"}}
	}
	if len(unknown) > 0 {
		return []k8sCheck{{Name: rule, Result: k8sSkip, Detail: "not proven: " + strings.Join(unknown, "; ") + note}}
	}
	detail := fmt.Sprintf("%d gateway(s) hold it: %s", len(up), strings.Join(up, ", "))
	if token {
		detail += "; AerolCluster " + cluster + " is Enrolled (Linked)"
	}
	return []k8sCheck{{Name: rule, Result: k8sPass, Detail: detail + note}}
}

// k8sGatewayLinkState is a gateway's cluster_link state on its /health:
// "up", "down", or "" when it reports none. /health needs no token and
// says only up or down (models.ClusterLinkStatus).
func k8sGatewayLinkState(ctx context.Context, env k8sEnv, p k8sPod) (string, error) {
	port := 0
	for _, c := range p.Spec.Containers {
		if c.Name == "agent" && len(c.Ports) > 0 {
			port = c.Ports[0].ContainerPort
		}
	}
	port = cmp.Or(port, k8sAPIPort)
	raw, err := env.kubectl(ctx, "get", "--raw", fmt.Sprintf("/api/v1/namespaces/%s/pods/%s:%d/proxy/health", p.Metadata.Namespace, p.Metadata.Name, port))
	if err != nil {
		return "", err
	}
	var h struct {
		ClusterLink *struct {
			State string `json:"state"`
		} `json:"cluster_link"`
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		return "", fmt.Errorf("not JSON: %w", err)
	}
	if h.ClusterLink == nil {
		return "", nil
	}
	return cmp.Or(h.ClusterLink.State, "down"), nil
}

// k8sAPIPort is sandboxd's API port in a gateway pod when its agent
// container names none (the operator's APIPort).
const k8sAPIPort = 21212

// k8sLastDialError is the last failed link dial in a gateway's log, as
// "; its last failed dial, of <endpoint>: <error>", or why there is none.
func k8sLastDialError(ctx context.Context, env k8sEnv, p k8sPod) string {
	raw, err := env.kubectl(ctx, "logs", "-n", p.Metadata.Namespace, p.Metadata.Name, "-c", "agent", "--tail="+strconv.Itoa(k8sCellLinkLogTail))
	if err != nil {
		return "; its log, which would name the failed dial, cannot be read: " + err.Error()
	}
	var last string
	for line := range strings.Lines(string(raw)) {
		if strings.Contains(line, k8sDialFailed) {
			last = line
		}
	}
	if last == "" {
		return fmt.Sprintf("; its last %d log lines name no failed dial", k8sCellLinkLogTail)
	}
	fields := map[string]string{}
	for _, m := range k8sLogField.FindAllStringSubmatch(strings.TrimSpace(last), -1) {
		v := m[2]
		if u, err := strconv.Unquote(v); err == nil {
			v = u
		}
		fields[m[1]] = v
	}
	return fmt.Sprintf("; its last failed dial, of %s: %s", k8sOr(fields["endpoint"], "a link endpoint"), k8sOr(fields["error"], "(no error logged)"))
}

// k8sEnrolled reads the AerolCluster: token is set on a cell installed from
// Aerol's console (orchestrator.remote.enrollmentTokenSecret), and why
// says why its Enrolled condition is not True (Linked), "" when it is.
func k8sEnrolled(ctx context.Context, env k8sEnv, ns, cluster string) (token bool, why string, err error) {
	raw, err := env.kubectl(ctx, "get", "aerolcluster", cluster, "-n", ns, "-o", "json")
	if err != nil {
		return false, "", fmt.Errorf("cannot read AerolCluster %s/%s: %w", ns, cluster, err)
	}
	var c struct {
		Spec struct {
			Orchestrator struct {
				Remote struct {
					EnrollmentTokenSecret *struct {
						Name string `json:"name"`
					} `json:"enrollmentTokenSecret"`
				} `json:"remote"`
			} `json:"orchestrator"`
		} `json:"spec"`
		Status struct {
			Conditions []struct {
				Type    string `json:"type"`
				Status  string `json:"status"`
				Reason  string `json:"reason"`
				Message string `json:"message"`
			} `json:"conditions"`
		} `json:"status"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return false, "", fmt.Errorf("AerolCluster %s/%s: %w", ns, cluster, err)
	}
	if t := c.Spec.Orchestrator.Remote.EnrollmentTokenSecret; t == nil || t.Name == "" {
		return false, "", nil
	}
	for _, cond := range c.Status.Conditions {
		if cond.Type != "Enrolled" {
			continue
		}
		if cond.Status == "True" && cond.Reason == "Linked" {
			return true, "", nil
		}
		return true, fmt.Sprintf("AerolCluster %s is not Enrolled: %s (%s): %s", cluster, cond.Status, cond.Reason, cond.Message), nil
	}
	return true, "AerolCluster " + cluster + " has no Enrolled condition yet: the operator has not traded its enrollment token", nil
}
