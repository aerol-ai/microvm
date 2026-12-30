package prometheus_test

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

// The edge's DNS and certificate choices (plans/managed-sandbox-plane.md
// Phase 6 item 2, ER15), as the chart renders them. Who writes the records:
// manual (nothing rendered), ExternalDNS (its hostname annotation on the
// edge's Service) or Aerol (nothing rendered). The certificate: the
// customer's issuer (edge.certManager.issuerRef, as before), the chart's
// acme-dns Issuer (edge.acmeDNS), or a brought Secret (edge.existingTLSSecret).
// The chart never renders a DNS provider's credentials.

const edgeTestDomain = "sbx.example.com"

var (
	edgeClusterSets = []string{"mode=cluster", "cluster.zones={a}", "cluster.workerPools[0].name=g",
		"cluster.workerPools[0].machine.cpu=8", "cluster.workerPools[0].machine.memoryGiB=32"}
	edgeOnSets  = []string{"edge.enabled=true", "edge.domain=" + edgeTestDomain}
	acmeDNSSets = []string{"edge.acmeDNS.host=https://auth.acme-dns.example", "edge.acmeDNS.loginSecret=acme-login"}
)

func sets(parts ...[]string) []string {
	var out []string
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// edgeHostnameAnnotation is ExternalDNS's annotation as the chart writes it.
const edgeHostnameAnnotation = "external-dns.alpha.kubernetes.io/hostname"

func namedDoc(docs []map[string]any, kind, name string) map[string]any {
	for _, d := range docsOfKind(docs, kind) {
		if dig(d, "metadata", "name") == name {
			return d
		}
	}
	return nil
}

func TestKubernetesChartEdgeRecordsAndCertificates(t *testing.T) {
	root := repoRoot(t)
	helm := chartTool(t, "HELM", "helm")
	if v, _ := runTool(t, root, helm, "version", "--short"); !helmAtLeast(v, 3, 8) {
		if os.Getenv("AEROLVM_CHART_TOOLS") == "require" {
			t.Fatalf("helm %s is older than 3.8, the chart's minimum", strings.TrimSpace(v))
		}
		t.Skipf("helm %s is older than 3.8, the chart's minimum", strings.TrimSpace(v))
	}
	issuer := []string{"edge.certManager.issuerRef.name=bank-issuer"}

	t.Run("manual records and the customer's issuer: as before", func(t *testing.T) {
		for _, mode := range [][]string{nil, edgeClusterSets} {
			docs, err := renderChart(t, root, helm, sets(mode, edgeOnSets, issuer)...)
			if err != nil {
				t.Fatal(err)
			}
			if svc := namedDoc(docs, "Service", "t-edge"); mode == nil && (svc == nil || dig(svc, "metadata", "annotations") != nil) {
				t.Errorf("single mode's edge Service: %v", svc)
			}
			if ac := docsOfKind(docs, "AerolCluster"); len(ac) == 1 {
				if a := dig(ac[0], "spec", "gateways", "service", "annotations"); a != nil {
					t.Errorf("manual records annotated the gateways' Service: %v", a)
				}
				if a := dig(ac[0], "metadata", "annotations"); a != nil {
					t.Errorf("no acme-dns, but the AerolCluster has annotations %v", a)
				}
			}
			if namedDoc(docs, "Issuer", "t-edge") != nil {
				t.Error("an acme-dns Issuer rendered without edge.acmeDNS")
			}
			cert := namedDoc(docs, "Certificate", "t-edge")
			if dig(cert, "spec", "issuerRef", "name") != "bank-issuer" || dig(cert, "spec", "issuerRef", "kind") != "ClusterIssuer" {
				t.Errorf("Certificate issuerRef %v", dig(cert, "spec", "issuerRef"))
			}
		}
	})

	// helm upgrade --reuse-values keeps the old release's values, which have
	// no edge.records and no edge.acmeDNS.
	t.Run("values from before the records and acme-dns settings", func(t *testing.T) {
		for _, mode := range [][]string{nil, edgeClusterSets} {
			docs, err := renderChart(t, root, helm, sets(mode, edgeOnSets, issuer, []string{"edge.records=null", "edge.acmeDNS=null"})...)
			if err != nil {
				t.Fatal(err)
			}
			cert := namedDoc(docs, "Certificate", "t-edge")
			if dig(cert, "spec", "issuerRef", "name") != "bank-issuer" || namedDoc(docs, "Issuer", "t-edge") != nil {
				t.Errorf("Certificate %v", dig(cert, "spec"))
			}
			// No records setting is manual records: no ExternalDNS
			// annotation appears on an upgrade.
			if svc := namedDoc(docs, "Service", "t-edge"); mode == nil && (svc == nil || dig(svc, "metadata", "annotations") != nil) {
				t.Errorf("single mode's edge Service: %v", svc)
			}
			if ac := docsOfKind(docs, "AerolCluster"); len(ac) == 1 && dig(ac[0], "spec", "gateways", "service", "annotations") != nil {
				t.Errorf("the gateways' Service: %v", dig(ac[0], "spec", "gateways", "service", "annotations"))
			}
		}
	})

	t.Run("ExternalDNS writes the records", func(t *testing.T) {
		want := edgeTestDomain + ",*." + edgeTestDomain
		docs, err := renderChart(t, root, helm, sets(edgeOnSets, issuer, []string{"edge.records=externalDNS"})...)
		if err != nil {
			t.Fatal(err)
		}
		if got := dig(namedDoc(docs, "Service", "t-edge"), "metadata", "annotations", edgeHostnameAnnotation); got != want {
			t.Errorf("single mode's edge Service: annotation %v, want %q", got, want)
		}
		// The API Service is not the edge: no annotation there.
		if a := dig(namedDoc(docs, "Service", "t"), "metadata", "annotations"); a != nil {
			t.Errorf("the API Service got annotations %v", a)
		}

		docs, err = renderChart(t, root, helm, sets(edgeClusterSets, edgeOnSets, issuer,
			[]string{"edge.records=externalDNS", "cluster.gateways.service.annotations.lb-type=nlb"})...)
		if err != nil {
			t.Fatal(err)
		}
		ann := dig(docsOfKind(docs, "AerolCluster")[0], "spec", "gateways", "service", "annotations")
		if dig(ann, edgeHostnameAnnotation) != want || dig(ann, "lb-type") != "nlb" {
			t.Errorf("the gateways' Service annotations %v: want ExternalDNS's and the values' own", ann)
		}

		// An annotation of the same name in the values wins.
		docs, err = renderChart(t, root, helm, sets(edgeClusterSets, edgeOnSets, issuer,
			[]string{"edge.records=externalDNS", `cluster.gateways.service.annotations.external-dns\.alpha\.kubernetes\.io/hostname=api.other.example`})...)
		if err != nil {
			t.Fatal(err)
		}
		if got := dig(docsOfKind(docs, "AerolCluster")[0], "spec", "gateways", "service", "annotations", edgeHostnameAnnotation); got != "api.other.example" {
			t.Errorf("the values' own hostname annotation lost: %v", got)
		}

		// Behind the bank's Gateway: ExternalDNS reads the routes instead.
		docs, err = renderChart(t, root, helm, sets(edgeClusterSets, edgeOnSets, issuer,
			[]string{"edge.records=externalDNS", "cluster.gateways.gatewayRef.name=gw"})...)
		if err != nil {
			t.Fatal(err)
		}
		if a := dig(docsOfKind(docs, "AerolCluster")[0], "spec", "gateways", "service", "annotations"); a != nil {
			t.Errorf("behind a Gateway, the gateways' Service got %v", a)
		}
	})

	t.Run("Aerol writes the records", func(t *testing.T) {
		for _, mode := range [][]string{nil, edgeClusterSets} {
			docs, err := renderChart(t, root, helm, sets(mode, edgeOnSets, issuer, []string{"edge.records=aerol"})...)
			if err != nil {
				t.Fatal(err)
			}
			if a := dig(namedDoc(docs, "Service", "t-edge"), "metadata", "annotations"); a != nil {
				t.Errorf("edge Service annotations %v", a)
			}
			if ac := docsOfKind(docs, "AerolCluster"); len(ac) == 1 && dig(ac[0], "spec", "gateways", "service", "annotations") != nil {
				t.Errorf("gateways' Service annotations %v", dig(ac[0], "spec", "gateways", "service", "annotations"))
			}
		}
	})

	t.Run("the acme-dns Issuer", func(t *testing.T) {
		docs, err := renderChart(t, root, helm, sets(edgeClusterSets, edgeOnSets, acmeDNSSets, []string{"edge.acmeDNS.email=ops@example.com"})...)
		if err != nil {
			t.Fatal(err)
		}
		is := namedDoc(docs, "Issuer", "t-edge")
		if is == nil {
			t.Fatal("no Issuer t-edge")
		}
		acme := dig(is, "spec", "acme")
		if dig(acme, "server") != "https://acme-v02.api.letsencrypt.org/directory" || dig(acme, "email") != "ops@example.com" ||
			dig(acme, "privateKeySecretRef", "name") != "t-edge-acme-account" || dig(acme, "externalAccountBinding") != nil ||
			dig(acme, "caBundle") != nil {
			t.Errorf("Issuer acme %v", acme)
		}
		solver := dig(acme, "solvers", 0)
		if dig(solver, "dns01", "acmeDNS", "host") != "https://auth.acme-dns.example" ||
			dig(solver, "dns01", "acmeDNS", "accountSecretRef", "name") != "aerolvm-edge-acme-dns" ||
			dig(solver, "dns01", "acmeDNS", "accountSecretRef", "key") != "acmedns.json" ||
			dig(solver, "selector", "dnsNames", 0) != edgeTestDomain || dig(solver, "selector", "dnsNames", 1) != "*."+edgeTestDomain {
			t.Errorf("Issuer solver %v", solver)
		}
		cert := namedDoc(docs, "Certificate", "t-edge")
		if dig(cert, "spec", "issuerRef", "name") != "t-edge" || dig(cert, "spec", "issuerRef", "kind") != "Issuer" ||
			dig(cert, "spec", "secretName") != "t-edge-tls" {
			t.Errorf("Certificate %v", dig(cert, "spec"))
		}
		ac := docsOfKind(docs, "AerolCluster")[0]
		if dig(ac, "metadata", "annotations", "aerolvm.io/edge-acme-dns-login") != "acme-login" || dig(ac, "spec", "edge", "tlsSecret") != "t-edge-tls" ||
			dig(ac, "metadata", "annotations", "aerolvm.io/edge-acme-dns-host") != "https://auth.acme-dns.example" ||
			dig(ac, "metadata", "annotations", "aerolvm.io/edge-acme-dns-insecure") != nil {
			t.Errorf("AerolCluster %v / %v", dig(ac, "metadata", "annotations"), dig(ac, "spec", "edge"))
		}
		// No DNS provider credential, and no login, is in the render: the
		// login stays in its own Secret, which the chart does not make.
		for _, s := range docsOfKind(docs, "Secret") {
			if n, _ := dig(s, "metadata", "name").(string); n == "acme-login" || n == "aerolvm-edge-acme-dns" {
				t.Errorf("the chart rendered Secret %s", n)
			}
		}

		// Another ACME CA, with external account binding.
		docs, err = renderChart(t, root, helm, sets(edgeClusterSets, edgeOnSets, acmeDNSSets, []string{
			"edge.acmeDNS.server=https://acme.zerossl.com/v2/DV90",
			"edge.acmeDNS.externalAccountBinding.keyID=kid-1", "edge.acmeDNS.externalAccountBinding.keySecret=zerossl-eab"})...)
		if err != nil {
			t.Fatal(err)
		}
		acme = dig(namedDoc(docs, "Issuer", "t-edge"), "spec", "acme")
		if dig(acme, "server") != "https://acme.zerossl.com/v2/DV90" || dig(acme, "email") != nil ||
			dig(acme, "externalAccountBinding", "keyID") != "kid-1" ||
			dig(acme, "externalAccountBinding", "keySecretRef", "name") != "zerossl-eab" ||
			dig(acme, "externalAccountBinding", "keySecretRef", "key") != "secret" {
			t.Errorf("Issuer with EAB %v", acme)
		}
	})

	// The edge lab (integration-tests/k8s/edgelab.sh) found that a private
	// ACME server could not be used: cert-manager refused its TLS
	// certificate ("x509: certificate signed by unknown authority") and the
	// chart had no way to name its CA.
	t.Run("a private ACME server's CA", func(t *testing.T) {
		const pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
		docs, err := renderChart(t, root, helm, sets(edgeClusterSets, edgeOnSets, acmeDNSSets, []string{
			"edge.acmeDNS.server=https://acme.bank.internal/directory", "edge.acmeDNS.caBundle=" + pem})...)
		if err != nil {
			t.Fatal(err)
		}
		acme := dig(namedDoc(docs, "Issuer", "t-edge"), "spec", "acme")
		if dig(acme, "caBundle") != base64.StdEncoding.EncodeToString([]byte(pem)) || dig(acme, "server") != "https://acme.bank.internal/directory" {
			t.Errorf("Issuer acme %v", acme)
		}
	})

	// review of #1940, P3-1: plain HTTP only when a lab says so.
	t.Run("a lab's plain-HTTP acme-dns server", func(t *testing.T) {
		docs, err := renderChart(t, root, helm, sets(edgeClusterSets, edgeOnSets, []string{
			"edge.acmeDNS.host=http://acme-dns.edgelab", "edge.acmeDNS.loginSecret=acme-login", "edge.acmeDNS.allowInsecureHTTP=true"})...)
		if err != nil {
			t.Fatal(err)
		}
		ann := dig(docsOfKind(docs, "AerolCluster")[0], "metadata", "annotations")
		if dig(ann, "aerolvm.io/edge-acme-dns-host") != "http://acme-dns.edgelab" || dig(ann, "aerolvm.io/edge-acme-dns-insecure") != "true" {
			t.Errorf("AerolCluster annotations %v", ann)
		}
	})

	// review of #1940, P2-2: the DNS check's settings reach the
	// AerolCluster, and the defaults add nothing.
	t.Run("the DNS check's settings", func(t *testing.T) {
		docs, err := renderChart(t, root, helm, sets(edgeClusterSets, edgeOnSets, issuer, []string{
			"edge.dnsCheck.enabled=false", "edge.dnsCheck.nameservers={1.1.1.1,tcp://10.0.0.2:53}",
			"edge.dnsCheck.alsoAccept={10.0.0.0/8,internal-gw.elb.example}", "edge.dnsCheck.nat64Prefixes={2001:db8:64::/96}"})...)
		if err != nil {
			t.Fatal(err)
		}
		ann, _ := dig(docsOfKind(docs, "AerolCluster")[0], "metadata", "annotations").(map[string]any)
		want := map[string]any{
			"aerolvm.io/edge-dns-check":          "off",
			"aerolvm.io/edge-dns-nameservers":    "1.1.1.1,tcp://10.0.0.2:53",
			"aerolvm.io/edge-dns-also-accept":    "10.0.0.0/8,internal-gw.elb.example",
			"aerolvm.io/edge-dns-nat64-prefixes": "2001:db8:64::/96",
		}
		if len(ann) != len(want) {
			t.Errorf("AerolCluster annotations %v, want %v", ann, want)
		}
		for k, v := range want {
			if ann[k] != v {
				t.Errorf("annotation %s = %v, want %v", k, ann[k], v)
			}
		}
		docs, err = renderChart(t, root, helm, sets(edgeClusterSets, edgeOnSets, issuer, []string{"edge.dnsCheck.enabled=true"})...)
		if err != nil {
			t.Fatal(err)
		}
		if ann := dig(docsOfKind(docs, "AerolCluster")[0], "metadata", "annotations"); ann != nil {
			t.Errorf("the default settings rendered annotations %v", ann)
		}
	})

	// The AerolCluster has one annotations block for the edge's settings
	// and the remote orchestrator's insecure-API flag (#1936): each renders
	// when its values ask for it, alone or together, and nothing else does.
	t.Run("the edge's annotations next to the remote orchestrator's", func(t *testing.T) {
		remote := []string{"cluster.orchestrator.remote.joinURL=https://join.example",
			"cluster.orchestrator.remote.endpoints={10.0.0.1:7946}", "cluster.orchestrator.remote.enrollmentSecret=enroll",
			"cluster.orchestrator.remote.dataRing.wrappedKeySecret=data-ring-wrapped", "cluster.orchestrator.remote.dataRing.keyStoreSecret=key-store",
			// A remote cell needs role pins (Phase 4h); the annotations do not depend on them.
			"cluster.externalCA.issuerRef.name=data-plane-ca", "cluster.externalCA.rolePins.orchestrator={sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}",
			"cluster.externalCA.rolePins.dataPlane={sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd}"}
		insecure := []string{"cluster.orchestrator.remote.apiURL=http://orch.example:8080", "cluster.orchestrator.remote.insecureAPI=true"}
		secure := []string{"cluster.orchestrator.remote.apiURL=https://orch.example"}
		dnsCheck := []string{"edge.dnsCheck.nameservers={10.0.0.2}"}
		const (
			insecureKey = "aerolvm.io/insecure-orchestrator-api"
			dnsKey      = "aerolvm.io/edge-dns-nameservers"
		)
		for _, tc := range []struct {
			name string
			sets []string
			want map[string]any
		}{
			{"insecure orchestrator, no edge", sets(edgeClusterSets, remote, insecure), map[string]any{insecureKey: "true"}},
			{"insecure orchestrator and the DNS check", sets(edgeClusterSets, remote, insecure, edgeOnSets, issuer, dnsCheck),
				map[string]any{insecureKey: "true", dnsKey: "10.0.0.2"}},
			{"https orchestrator and the DNS check", sets(edgeClusterSets, remote, secure, edgeOnSets, issuer, dnsCheck), map[string]any{dnsKey: "10.0.0.2"}},
			{"https orchestrator, no edge", sets(edgeClusterSets, remote, secure), nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				docs, err := renderChart(t, root, helm, tc.sets...)
				if err != nil {
					t.Fatal(err)
				}
				raw := dig(docsOfKind(docs, "AerolCluster")[0], "metadata", "annotations")
				if tc.want == nil {
					if raw != nil {
						t.Fatalf("annotations %v, want none", raw)
					}
					return
				}
				ann, _ := raw.(map[string]any)
				if len(ann) != len(tc.want) {
					t.Errorf("annotations %v, want %v", ann, tc.want)
				}
				for k, v := range tc.want {
					if ann[k] != v {
						t.Errorf("annotation %s = %v, want %v", k, ann[k], v)
					}
				}
			})
		}
	})

	t.Run("a brought certificate", func(t *testing.T) {
		docs, err := renderChart(t, root, helm, sets(edgeClusterSets, edgeOnSets, []string{"edge.existingTLSSecret=own-tls"})...)
		if err != nil {
			t.Fatal(err)
		}
		if namedDoc(docs, "Certificate", "t-edge") != nil || namedDoc(docs, "Issuer", "t-edge") != nil {
			t.Error("a brought certificate still rendered a Certificate or the acme-dns Issuer")
		}
		if got := dig(docsOfKind(docs, "AerolCluster")[0], "spec", "edge", "tlsSecret"); got != "own-tls" {
			t.Errorf("AerolCluster edge tlsSecret %v", got)
		}
	})

	t.Run("refused values", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			sets []string
			want string
		}{
			{"no certificate", sets(edgeClusterSets, edgeOnSets),
				"edge.enabled needs a certificate: set edge.certManager.issuerRef.name (cert-manager issues it), edge.acmeDNS.host (cluster mode: ACME through acme-dns) or edge.existingTLSSecret"},
			{"no domain", sets(edgeClusterSets, []string{"edge.enabled=true"}, issuer), "edge.enabled needs edge.domain"},
			{"an unknown records choice", sets(edgeOnSets, issuer, []string{"edge.records=route53"}),
				`edge.records is "route53": use manual (you add the two records), externalDNS (ExternalDNS writes them) or aerol`},
			{"acme-dns in single mode", sets(edgeOnSets, acmeDNSSets), "edge.acmeDNS needs mode: cluster"},
			{"acme-dns and an issuer", sets(edgeClusterSets, edgeOnSets, acmeDNSSets, issuer), "edge.acmeDNS is one way to get the certificate"},
			{"acme-dns and a brought Secret", sets(edgeClusterSets, edgeOnSets, acmeDNSSets, []string{"edge.existingTLSSecret=own"}), "edge.acmeDNS is one way to get the certificate"},
			{"acme-dns without its login", sets(edgeClusterSets, edgeOnSets, []string{"edge.acmeDNS.host=https://auth.acme-dns.example"}), "edge.acmeDNS needs loginSecret"},
			{"acme-dns host without a scheme", sets(edgeClusterSets, edgeOnSets, []string{"edge.acmeDNS.host=auth.acme-dns.example", "edge.acmeDNS.loginSecret=l"}),
				`edge.acmeDNS.host is "auth.acme-dns.example": give the acme-dns server's URL`},
			{"a plain-HTTP acme-dns server", sets(edgeClusterSets, edgeOnSets, []string{"edge.acmeDNS.host=http://auth.acme-dns.example", "edge.acmeDNS.loginSecret=l"}),
				`edge.acmeDNS.host is "http://auth.acme-dns.example", plain HTTP: the acme-dns login would cross the network unencrypted, and anyone on the path could get a certificate for *.` + edgeTestDomain + ` with it. Use https://, or set edge.acmeDNS.allowInsecureHTTP for a lab`},
			{"half an external account binding", sets(edgeClusterSets, edgeOnSets, acmeDNSSets, []string{"edge.acmeDNS.externalAccountBinding.keyID=kid"}),
				"edge.acmeDNS.externalAccountBinding needs both keyID and keySecret"},
			{"a CA bundle already in base64", sets(edgeClusterSets, edgeOnSets, acmeDNSSets, []string{"edge.acmeDNS.caBundle=LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t"}),
				"edge.acmeDNS.caBundle is PEM"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := renderChart(t, root, helm, tc.sets...); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("rendered with %v: %v; want %q", tc.sets, err, tc.want)
				}
			})
		}
	})
}

// The edge alerts (ER15) render with the edge, and only then: an install
// without an edge keeps its PrometheusRule as it was. disabledAlerts may
// name them either way, so one values file fits both.
func TestKubernetesChartRendersEdgeAlerts(t *testing.T) {
	root := repoRoot(t)
	helm := chartTool(t, "HELM", "helm")
	if v, _ := runTool(t, root, helm, "version", "--short"); !helmAtLeast(v, 3, 8) {
		if os.Getenv("AEROLVM_CHART_TOOLS") == "require" {
			t.Fatalf("helm %s is older than 3.8, the chart's minimum", strings.TrimSpace(v))
		}
		t.Skipf("helm %s is older than 3.8, the chart's minimum", strings.TrimSpace(v))
	}
	edgeAlerts := func(docs []map[string]any) []string {
		var out []string
		groups, _ := dig(docsOfKind(docs, "PrometheusRule")[0], "spec", "groups").([]any)
		for _, g := range groups {
			if dig(g, "name") != "aerolvm.kubernetes.edge" {
				continue
			}
			rules, _ := dig(g, "rules").([]any)
			for _, r := range rules {
				out = append(out, dig(r, "alert").(string))
			}
		}
		return out
	}
	monitoring := []string{"monitoring.enabled=true"}
	edge := sets(edgeOnSets, []string{"edge.certManager.issuerRef.name=ci"})

	for _, tc := range []struct {
		name string
		sets []string
		want string
	}{
		{"edge off", monitoring, ""},
		{"edge off, an edge alert disabled", sets(monitoring, []string{"monitoring.prometheusRule.disabledAlerts={AerolVMEdgeCertExpiring}"}), ""},
		{"edge on", sets(monitoring, edge), "AerolVMEdgeDNSNotOnEdge,AerolVMEdgeACMEDNSLoginNotHeld,AerolVMEdgeCertExpiring,AerolVMEdgeCertReloadFailing,AerolVMEdgeCertWrongNames,AerolVMEdgeTLSDown,AerolVMEdgeCertReadFailing"},
		{"edge on, cluster mode", sets(edgeClusterSets, monitoring, []string{"monitoring.scrapeToken.existingSecret=s"}, edge), "AerolVMEdgeDNSNotOnEdge,AerolVMEdgeACMEDNSLoginNotHeld,AerolVMEdgeCertExpiring,AerolVMEdgeCertReloadFailing,AerolVMEdgeCertWrongNames,AerolVMEdgeTLSDown,AerolVMEdgeCertReadFailing"},
		{"edge on, the DNS alert disabled", sets(monitoring, edge, []string{"monitoring.prometheusRule.disabledAlerts={AerolVMEdgeDNSNotOnEdge}"}), "AerolVMEdgeACMEDNSLoginNotHeld,AerolVMEdgeCertExpiring,AerolVMEdgeCertReloadFailing,AerolVMEdgeCertWrongNames,AerolVMEdgeTLSDown,AerolVMEdgeCertReadFailing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			docs, err := renderChart(t, root, helm, tc.sets...)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(edgeAlerts(docs), ","); got != tc.want {
				t.Fatalf("edge alerts %q, want %q", got, tc.want)
			}
		})
	}
}
