package prometheus_test

import (
	"strings"
	"testing"
)

// A remote cell's monitoring (BYOC route wall): its gateways and workers
// refuse the admin token from the network, and the install has no
// <cluster>-admin Secret, so Prometheus reads them with a viewer API token
// made on the orchestrator. The chart refuses what cannot scrape (identity
// off, no token, the admin Secret) when it renders, not at the first
// scrape; a cell that runs its own servers is as before.
func TestKubernetesChartRemoteCellMonitoring(t *testing.T) {
	root := repoRoot(t)
	helm := chartTool(t, "HELM", "helm")
	if v, _ := runTool(t, root, helm, "version", "--short"); !helmAtLeast(v, 3, 8) {
		t.Skipf("helm %s is older than 3.8, the chart's minimum", strings.TrimSpace(v))
	}
	cluster := []string{"mode=cluster", "cluster.name=prod", "cluster.zones={a}", "cluster.workerPools[0].name=g",
		"cluster.workerPools[0].machine.cpu=8", "cluster.workerPools[0].machine.memoryGiB=32", "monitoring.enabled=true"}
	remote := append(append([]string{}, cluster...),
		"cluster.orchestrator.remote.apiURL=https://orchestrator.example",
		"cluster.orchestrator.remote.joinURL=https://join.orchestrator.example:443",
		"cluster.orchestrator.remote.endpoints={link.orchestrator.example:443}",
		"cluster.orchestrator.remote.enrollmentSecret=enrollment",
		// A remote cell needs its data ring (Phase 4a); monitoring does
		// not depend on it.
		"cluster.orchestrator.remote.dataRing.wrappedKeySecret=data-ring-wrapped",
		"cluster.orchestrator.remote.dataRing.keyStoreSecret=key-store",
		// And its role pins (Phase 4h).
		"cluster.externalCA.issuerRef.name=data-plane-ca", "cluster.externalCA.rolePins.orchestrator={sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}",
		"cluster.externalCA.rolePins.dataPlane={sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd}")
	with := func(base []string, sets ...string) []string { return append(append([]string{}, base...), sets...) }

	for _, tc := range []struct {
		name string
		sets []string
		want string
	}{
		{"identity off", with(remote, "monitoring.scrapeToken.existingSecret=prom"), "needs identity.enabled=true"},
		{"no scrape token", with(remote, "identity.enabled=true"), "Make the token on the orchestrator"},
		{"the admin token's Secret", with(remote, "identity.enabled=true", "monitoring.scrapeToken.existingSecret=prod-admin"),
			"refuse the admin token from the network"},
	} {
		if _, err := renderChart(t, root, helm, tc.sets...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("remote cell, %s: rendered, or refused for another reason: %v", tc.name, err)
		}
	}

	docs, err := renderChart(t, root, helm, with(remote, "identity.enabled=true", "monitoring.scrapeToken.existingSecret=prom")...)
	if err != nil {
		t.Fatalf("remote cell with a viewer token: %v", err)
	}
	scraped := map[string]bool{}
	for _, sm := range docsOfKind(docs, "ServiceMonitor") {
		component, _ := dig(sm, "spec", "selector", "matchLabels", "aerolvm.io/metrics").(string)
		ep := dig(sm, "spec", "endpoints", 0)
		if component == "operator" {
			continue
		}
		scraped[component] = true
		if dig(ep, "path") != "/v1/metrics" || dig(ep, "authorization", "credentials", "name") != "prom" ||
			dig(ep, "authorization", "credentials", "key") != "token" {
			t.Errorf("remote cell, %s: scrape endpoint %v", component, ep)
		}
	}
	if !scraped["gateway"] || !scraped["worker"] {
		t.Errorf("remote cell: scraped %v, want the gateways and workers", scraped)
	}

	// A cell that runs its own servers may still name the admin Secret.
	if _, err := renderChart(t, root, helm, with(cluster, "monitoring.scrapeToken.existingSecret=prod-admin")...); err != nil {
		t.Errorf("a local cell scraping with its admin Secret: %v", err)
	}
}
