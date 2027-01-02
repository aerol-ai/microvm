package daemon

import (
	"slices"
	"strings"
	"testing"
)

// The sub-CA renewal's rights go only to the shape that uses them
// (decision D6, least privilege). A control-only cell reads its node
// Issuer (issuers get); a remote cell asks the issuer you name for one CA
// certificate per renewal (certificaterequests), and no cell gets
// CertificateRequests without the issuer's name. Only a control-only cell
// and a remote cell have cert-manager sign their node certificates again
// (certificates/status update): the control-only cell for a renewed
// sub-CA or root, the remote cell (in the customer's cluster) for the
// customer's root renewed on its own key (#2797). An external-CA install
// of neither shape renews nothing, and gets no such right.
func TestChartSubCARenewalRBACByShape(t *testing.T) {
	helm := chartHelm(t)
	externalCA := []string{"--set", "cluster.externalCA.issuerRef.name=bank-ca", "--set", "identity.enabled=true"}
	controlOnly := []string{"--set", "cluster.orchestrator.controlOnly.enabled=true"}
	subCAIssuer := []string{"--set", "cluster.orchestrator.remote.subCAIssuerRef.name=bank-root"}
	rules := map[string]string{
		"issuers":             "resources: [issuers]",
		"certificates/status": "resources: [certificates/status]",
		"certificaterequests": "resources: [certificaterequests]",
	}
	for _, tc := range []struct {
		name  string
		flags []string
		want  []string
	}{
		{name: "no external CA", flags: chartClusterFlags},
		{name: "an external CA, no BYOC shape", flags: slices.Concat(chartClusterFlags, externalCA)},
		{name: "a sub-CA issuer, not a remote cell", flags: slices.Concat(chartClusterFlags, externalCA, subCAIssuer), want: []string{"certificaterequests"}},
		{name: "a remote cell", flags: remoteCellFlags, want: []string{"certificates/status"}},
		{name: "a remote cell with a sub-CA issuer", flags: slices.Concat(remoteCellFlags, subCAIssuer), want: []string{"certificaterequests", "certificates/status"}},
		{name: "a control-only cell", flags: slices.Concat(chartClusterFlags, externalCA, controlOnly), want: []string{"issuers", "certificates/status"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, append(tc.flags, "--show-only", "templates/operator.yaml")...)
			if err != nil {
				t.Fatal(err)
			}
			for name, rule := range rules {
				if got, want := strings.Contains(out, rule), slices.Contains(tc.want, name); got != want {
					t.Errorf("the operator's %s rule: rendered %v, want %v", name, got, want)
				}
			}
		})
	}
}
