package main

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// A gateway's log line for a failed link dial, as sandboxd's text handler
// writes it (internal/cluster link.go).
const k8sDialFailedLine = `time=2026-12-25T10:00:01Z level=WARN msg="cluster link: dial orchestrator failed" endpoint=link-1.a.example:443 aim=leader lane=0 error="tls: failed to verify certificate: x509: certificate signed by unknown authority (possibly because of \"crypto/rsa: verification error\")"` + "\n"

func k8sTokenCluster(conditions string) string {
	return `{"spec":{"orchestrator":{"remote":{"enrollmentTokenSecret":{"name":"aerolvm-enrollment-token"}}}},"status":{"conditions":[` + conditions + `]}}`
}

// The cell link rule: each remote-cell gateway's /health says its link is
// up; one that is down is named with its last failed dial; a cell from
// Aerol's console must also be Enrolled (Linked). What cannot be read
// proves nothing, so it skips.
func TestK8sVerifyCellLink(t *testing.T) {
	down := `{"status":"ok","cluster_link":{"state":"down"}}`
	for _, tc := range []struct {
		name   string
		change func(f *fakeK8s)
		want   string // "^…" is the whole result
	}{
		{"up", func(*fakeK8s) {}, "^pass: 1 gateway(s) hold it: prod-gateway-abc"},
		{"two gateways, named in order", func(f *fakeK8s) {
			i := strings.Index(f.pods, `{"metadata":{"name":"prod-gateway-abc"`)
			second := strings.Replace(f.pods[i:len(f.pods)-2], "prod-gateway-abc", "prod-gateway-aaa", 1)
			f.pods = f.pods[:len(f.pods)-2] + ",\n " + second + "]}"
			f.health["prod-gateway-aaa"] = f.health["prod-gateway-abc"]
		}, "^pass: 2 gateway(s) hold it: prod-gateway-aaa, prod-gateway-abc"},
		{"up and Enrolled", func(f *fakeK8s) {
			f.aerolClusterJSON["aerolvm-system/prod"] = k8sTokenCluster(`{"type":"Ready","status":"True"},{"type":"Enrolled","status":"True","reason":"Linked","message":"linked"}`)
		}, "^pass: 1 gateway(s) hold it: prod-gateway-abc; AerolCluster prod is Enrolled (Linked)"},
		{"up, the trade not done", func(f *fakeK8s) {
			f.aerolClusterJSON["aerolvm-system/prod"] = k8sTokenCluster(`{"type":"Enrolled","status":"False","reason":"CellStarting","message":"the cell's credential is in Secret prod-enrollment; waiting for the first link"}`)
		}, "fail: AerolCluster prod is not Enrolled: False (CellStarting): the cell's credential is in Secret prod-enrollment; waiting for the first link. A gateway dials"},
		// The operator sets True only at Linked: True under another reason
		// is an operator this rule does not know, so it is not a pass.
		{"up, True under another reason", func(f *fakeK8s) {
			f.aerolClusterJSON["aerolvm-system/prod"] = k8sTokenCluster(`{"type":"Enrolled","status":"True","reason":"Relinked","message":"later"}`)
		}, "fail: AerolCluster prod is not Enrolled: True (Relinked): later"},
		{"up, the token not traded yet", func(f *fakeK8s) {
			f.aerolClusterJSON["aerolvm-system/prod"] = k8sTokenCluster("")
		}, "fail: AerolCluster prod has no Enrolled condition yet: the operator has not traded its enrollment token"},
		{"down, a dial refused", func(f *fakeK8s) {
			f.health["prod-gateway-abc"] = down
			// An older failed dial comes first: the last one is named.
			older := "time=x level=WARN msg=\"cluster link: dial orchestrator failed\" endpoint=link-0.a.example:443 aim=leader lane=0 error=\"dial tcp: i/o timeout\"\n"
			f.logs = map[string]string{"prod-gateway-abc": older + "time=x level=INFO msg=\"cluster link: linked to orchestrator\"\n" + k8sDialFailedLine}
		}, `fail: prod-gateway-abc: its link is down; its last failed dial, of link-1.a.example:443: tls: failed to verify certificate: x509: certificate signed by unknown authority (possibly because of "crypto/rsa: verification error"). A gateway dials the link endpoints`},
		{"down, the log names no dial", func(f *fakeK8s) {
			f.health["prod-gateway-abc"] = down
			f.logs = map[string]string{"prod-gateway-abc": "time=x level=INFO msg=started\n"}
		}, "fail: prod-gateway-abc: its link is down; its last 500 log lines name no failed dial"},
		{"down, the log names a dial with no fields", func(f *fakeK8s) {
			f.health["prod-gateway-abc"] = down
			f.logs = map[string]string{"prod-gateway-abc": `level=WARN msg="cluster link: dial orchestrator failed"` + "\n"}
		}, "its last failed dial, of a link endpoint: (no error logged)"},
		{"down, the log unreadable", func(f *fakeK8s) {
			f.health["prod-gateway-abc"] = `{"cluster_link":{}}`
		}, "fail: prod-gateway-abc: its link is down; its log, which would name the failed dial, cannot be read: forbidden"},
		{"down and not Enrolled", func(f *fakeK8s) {
			f.health["prod-gateway-abc"] = down
			f.aerolClusterJSON["aerolvm-system/prod"] = k8sTokenCluster(`{"type":"Enrolled","status":"False","reason":"CellStarting","message":"waiting"}`)
		}, "cannot be read: forbidden; AerolCluster prod is not Enrolled: False (CellStarting): waiting"},
		{"/health unreadable", func(f *fakeK8s) { delete(f.health, "prod-gateway-abc") },
			"^skip: not proven: prod-gateway-abc: cannot read its /health through the pod proxy: Error from server (ServiceUnavailable): the server is currently unable to handle the request"},
		{"/health not JSON", func(f *fakeK8s) { f.health["prod-gateway-abc"] = "<html>" },
			"^skip: not proven: prod-gateway-abc: cannot read its /health through the pod proxy: not JSON: invalid character '<' looking for beginning of value"},
		{"an old sandboxd", func(f *fakeK8s) { f.health["prod-gateway-abc"] = `{"status":"ok"}` },
			"^skip: not proven: prod-gateway-abc: its /health does not say whether its link is up (a sandboxd from before cluster_link)"},
		{"no AerolCluster", func(f *fakeK8s) { delete(f.aerolClusterJSON, "aerolvm-system/prod") },
			`^pass: 1 gateway(s) hold it: prod-gateway-abc; cannot read AerolCluster aerolvm-system/prod: Error from server (NotFound): aerolclusters.aerolvm.io "prod" not found, so its Enrolled condition is not checked`},
		{"an AerolCluster not JSON", func(f *fakeK8s) { f.aerolClusterJSON["aerolvm-system/prod"] = "{" },
			"^pass: 1 gateway(s) hold it: prod-gateway-abc; AerolCluster aerolvm-system/prod: unexpected end of JSON input, so its Enrolled condition is not checked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := remoteCellK8s()
			tc.change(f)
			got, ok := k8sResults(k8sVerify(context.Background(), f.env(), k8sClusterOpts))[k8sRuleCellLink]
			if !ok {
				t.Fatal("no cell link row")
			}
			if want, whole := strings.CutPrefix(tc.want, "^"); whole && got != want || !whole && !strings.Contains(got, tc.want) {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

// The rule reads /health on the agent's own port, and only on remote-cell
// gateways: an install with none reports no row and reads nothing.
func TestK8sVerifyCellLinkReads(t *testing.T) {
	f := remoteCellK8s()
	f.pods = strings.Replace(f.pods, `"ports":[{"containerPort":21212}],
       "env":[{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET"`, `"ports":[{"containerPort":8080}],
       "env":[{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET"`, 1)
	if !strings.Contains(f.pods, `"containerPort":8080`) {
		t.Fatal("the fixture's gateway agent port moved: k8sSignerGatewaySpec changed")
	}
	k8sVerify(context.Background(), f.env(), k8sClusterOpts)
	if !strings.Contains(strings.Join(f.kubectlCalls, "\n"), "get --raw /api/v1/namespaces/aerolvm-system/pods/prod-gateway-abc:8080/proxy/health") {
		t.Fatalf("calls:\n%s", strings.Join(f.kubectlCalls, "\n"))
	}

	// A link down reads the agent container's log, its last
	// k8sCellLinkLogTail lines: another container's log holds no failed
	// dial, and the whole log can be large.
	f = remoteCellK8s()
	f.health["prod-gateway-abc"] = `{"status":"ok","cluster_link":{"state":"down"}}`
	k8sVerify(context.Background(), f.env(), k8sClusterOpts)
	if want := "logs -n aerolvm-system prod-gateway-abc -c agent --tail=500"; !slices.Contains(f.kubectlCalls, want) {
		t.Fatalf("no call %q in:\n%s", want, strings.Join(f.kubectlCalls, "\n"))
	}

	// No port named: sandboxd's API port.
	f = remoteCellK8s()
	f.pods = strings.Replace(f.pods, `"ports":[{"containerPort":21212}],
       "env":[{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET"`, `"env":[{"name":"SB_CLUSTER_GATEWAY_SIGNER_SECRET"`, 1)
	k8sVerify(context.Background(), f.env(), k8sClusterOpts)
	if !strings.Contains(strings.Join(f.kubectlCalls, "\n"), "pods/prod-gateway-abc:21212/proxy/health") {
		t.Fatalf("calls:\n%s", strings.Join(f.kubectlCalls, "\n"))
	}

	f = clusterK8s()
	checks := k8sVerify(context.Background(), f.env(), k8sClusterOpts)
	if _, ok := k8sResults(checks)[k8sRuleCellLink]; ok {
		t.Fatal("a cell with no remote-cell gateway reports the cell link rule")
	}
	for _, c := range f.kubectlCalls {
		if strings.Contains(c, "/proxy/health") || strings.HasPrefix(c, "logs ") {
			t.Fatalf("read %q on a cell with no remote-cell gateway", c)
		}
	}
}
