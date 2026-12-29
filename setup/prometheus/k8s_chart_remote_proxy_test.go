package prometheus_test

import (
	"strings"
	"testing"
)

// A remote cell's way out through an HTTP CONNECT proxy (#2128): with
// cluster.orchestrator.remote.proxy.url, the gateways' and workers' agent
// (whose env setup copies, for the join) and the operator get HTTPS_PROXY,
// and NO_PROXY keeps the cluster's own names and the Kubernetes API off it.
// Nothing else changes: no proxy outside a remote cell or with no url. A
// URL that is not a proxy's, or a proxy set twice, is refused, and the
// refusal never shows the URL (it may hold a password).
func TestKubernetesChartRemoteProxy(t *testing.T) {
	root := repoRoot(t)
	helm := chartTool(t, "HELM", "helm")
	if v, _ := runTool(t, root, helm, "version", "--short"); !helmAtLeast(v, 3, 8) {
		t.Skipf("helm %s is older than 3.8, the chart's minimum", strings.TrimSpace(v))
	}
	cluster := []string{"mode=cluster", "cluster.name=prod", "cluster.zones={a}", "cluster.workerPools[0].name=g",
		"cluster.workerPools[0].machine.cpu=8", "cluster.workerPools[0].machine.memoryGiB=32"}
	remote := append(append([]string{}, cluster...),
		"cluster.orchestrator.remote.apiURL=https://orchestrator.example",
		"cluster.orchestrator.remote.joinURL=https://join.orchestrator.example:443",
		"cluster.orchestrator.remote.endpoints={link.orchestrator.example:443}",
		"cluster.orchestrator.remote.enrollmentSecret=enrollment",
		"cluster.orchestrator.remote.dataRing.wrappedKeySecret=data-ring-wrapped",
		"cluster.orchestrator.remote.dataRing.keyStoreSecret=key-store",
		"cluster.externalCA.issuerRef.name=data-plane-ca", "cluster.externalCA.rolePins.orchestrator={sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}",
		"cluster.externalCA.rolePins.dataPlane={sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd}")
	with := func(base []string, sets ...string) []string { return append(append([]string{}, base...), sets...) }
	const proxyURL = "http://user:s3cret@proxy.bank.example:3128"
	const wantNoProxy = `{ name: NO_PROXY, value: "$(KUBERNETES_SERVICE_HOST),localhost,127.0.0.1,.svc,.cluster.local,kms.bank.example,10.0.0.0/8" }`
	const wantProxy = `{ name: HTTPS_PROXY, value: "` + proxyURL + `" }`

	operatorEnv := func(docs []map[string]any) map[string]string {
		out := map[string]string{}
		for _, d := range docsOfKind(docs, "Deployment") {
			cs, _ := dig(d, "spec", "template", "spec", "containers").([]any)
			for _, c := range cs {
				if dig(c, "name") != "operator" {
					continue
				}
				env, _ := dig(c, "env").([]any)
				for _, e := range env {
					n, _ := dig(e, "name").(string)
					v, _ := dig(e, "value").(string)
					out[n] = v
				}
			}
		}
		return out
	}

	for _, tc := range []struct {
		name  string
		sets  []string
		proxy bool
	}{
		{name: "a remote cell with a proxy", proxy: true,
			sets: with(remote, "cluster.orchestrator.remote.proxy.url="+proxyURL, `cluster.orchestrator.remote.proxy.noProxy=kms.bank.example\, 10.0.0.0/8\,`)},
		// A pod-mode worker's agent is another spec (podWorkerPodSpec); setup
		// copies its env too, so its join goes through the proxy as well.
		{name: "a remote cell in pod mode with a proxy", proxy: true,
			sets: with(remote, "install.mode=pod", "podMode.networkPolicyEnforced=true",
				"cluster.orchestrator.remote.proxy.url="+proxyURL, `cluster.orchestrator.remote.proxy.noProxy=kms.bank.example\, 10.0.0.0/8\,`)},
		{name: "a remote cell with no proxy", sets: remote},
		{name: "a local cell, whatever the proxy says", sets: with(cluster, "cluster.orchestrator.remote.proxy.url="+proxyURL)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docs, err := renderChart(t, root, helm, tc.sets...)
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			templates := podTemplates(t, docs)
			for _, role := range []string{"gateway", "worker"} {
				body := templates[role]
				if got := strings.Contains(body, wantProxy) && strings.Contains(body, wantNoProxy); got != tc.proxy {
					t.Errorf("the %s template has the proxy: %v, want %v", role, got, tc.proxy)
				}
				if !tc.proxy && (strings.Contains(body, "HTTPS_PROXY") || strings.Contains(body, "NO_PROXY")) {
					t.Errorf("the %s template names a proxy", role)
				}
			}
			if strings.Contains(templates["server"], "HTTPS_PROXY") {
				t.Error("a server got the proxy")
			}
			env := operatorEnv(docs)
			if got := env["HTTPS_PROXY"] == proxyURL && strings.HasPrefix(env["NO_PROXY"], "$(KUBERNETES_SERVICE_HOST),"); got != tc.proxy {
				t.Errorf("the operator has the proxy: %v (%v), want %v", got, env, tc.proxy)
			}
		})
	}

	for _, tc := range []struct {
		name string
		sets []string
		want string
	}{
		{"not http", with(remote, "cluster.orchestrator.remote.proxy.url=socks5://user:s3cret@proxy.bank.example:1080"), "is the proxy's http:// or https:// URL"},
		{"no scheme", with(remote, "cluster.orchestrator.remote.proxy.url=proxy.bank.example:3128"), "is the proxy's http:// or https:// URL"},
		{"a path", with(remote, "cluster.orchestrator.remote.proxy.url=http://user:s3cret@proxy.bank.example:3128/x"), "is the proxy's http:// or https:// URL"},
		{"set twice", with(remote, "cluster.orchestrator.remote.proxy.url="+proxyURL, "worker.extraEnv.https_proxy=http://other:3128"), "HTTPS_PROXY is set twice"},
	} {
		_, err := renderChart(t, root, helm, tc.sets...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: rendered, or refused for another reason: %v", tc.name, err)
			continue
		}
		// The error quotes the helm command line first; the chart's own
		// refusal is what follows "Error:".
		if _, refusal, _ := strings.Cut(err.Error(), "Error:"); strings.Contains(refusal, "s3cret") {
			t.Errorf("%s: the refusal shows the proxy's password: %v", tc.name, refusal)
		}
	}
}
