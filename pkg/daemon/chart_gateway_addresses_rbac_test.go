package daemon

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The operator may read the bank's Gateway only when
// cluster.gateways.gatewayRef.readAddresses is on (#2173): get, on that one
// Gateway by name, in its namespace, bound to the operator alone. Off, or
// with no gatewayRef, the chart grants no right on any Gateway, and the
// AerolCluster asks for no read.
func TestChartGatewayAddressesRBAC(t *testing.T) {
	helm := chartHelm(t)
	ref := []string{"--set", "cluster.gateways.gatewayRef.name=bank-gw"}
	on := []string{"--set", "cluster.gateways.gatewayRef.readAddresses=true"}
	for _, tc := range []struct {
		name  string
		flags []string
		// ns is the Role's namespace; "" for no Role.
		ns string
	}{
		{name: "no gatewayRef", flags: chartClusterFlags},
		{name: "a gatewayRef, readAddresses off", flags: slices.Concat(chartClusterFlags, ref, []string{"--set", "cluster.gateways.gatewayRef.namespace=gateways"})},
		{name: "on, the Gateway in its own namespace", flags: slices.Concat(chartClusterFlags, ref, on, []string{"--set", "cluster.gateways.gatewayRef.namespace=gateways"}), ns: "gateways"},
		{name: "on, no namespace: the release's", flags: slices.Concat(chartClusterFlags, ref, on), ns: "aerolvm-system"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, tc.flags...)
			if err != nil {
				t.Fatal(err)
			}
			docs := chartDocs(t, out)
			// No other object names Gateways: only this Role may grant them.
			var gatewayRules []string
			for _, d := range docs {
				if d["kind"] != "Role" && d["kind"] != "ClusterRole" {
					continue
				}
				rules, _ := d["rules"].([]any)
				for _, r := range rules {
					if s := fmt.Sprint(r); strings.Contains(s, "gateway.networking.k8s.io") || strings.Contains(s, "gateways") || strings.Contains(s, "*") {
						gatewayRules = append(gatewayRules, fmt.Sprintf("%s %s: %s", d["kind"], dig(d, "metadata")["name"], s))
					}
				}
			}
			role := chartObject(docs, "Role", "t-operator-gateway-addresses")
			binding := chartObject(docs, "RoleBinding", "t-operator-gateway-addresses")
			cluster := chartObject(docs, "AerolCluster", "aerolvm")
			if cluster == nil {
				t.Fatal("no AerolCluster in the render")
			}
			read := fmt.Sprint(dig(dig(dig(cluster, "spec"), "gateways"), "gatewayRef")["readAddresses"])
			if tc.ns == "" {
				if role != nil || binding != nil || len(gatewayRules) > 0 {
					t.Fatalf("readAddresses off: Role %v, RoleBinding %v, Gateway rules %q, want none", role != nil, binding != nil, gatewayRules)
				}
				if read == "true" {
					t.Fatal("readAddresses off, but the AerolCluster asks to read the Gateway")
				}
				return
			}
			if role == nil || binding == nil {
				t.Fatalf("readAddresses on: Role %v, RoleBinding %v, want both", role != nil, binding != nil)
			}
			if read != "true" {
				t.Fatalf("the AerolCluster's readAddresses = %s, want true", read)
			}
			if len(gatewayRules) != 1 {
				t.Fatalf("rules on Gateways = %q, want this Role's one", gatewayRules)
			}
			for _, o := range []map[string]any{role, binding} {
				if ns := dig(o, "metadata")["namespace"]; ns != tc.ns {
					t.Errorf("%s in namespace %v, want %s", o["kind"], ns, tc.ns)
				}
			}
			rules, _ := role["rules"].([]any)
			want := "map[apiGroups:[gateway.networking.k8s.io] resourceNames:[bank-gw] resources:[gateways] verbs:[get]]"
			if len(rules) != 1 || fmt.Sprint(rules[0]) != want {
				t.Fatalf("rules = %v, want only %s", rules, want)
			}
			if got := fmt.Sprint(binding["roleRef"], binding["subjects"]); got != "map[apiGroup:rbac.authorization.k8s.io kind:Role name:t-operator-gateway-addresses] [map[kind:ServiceAccount name:t-operator namespace:aerolvm-system]]" {
				t.Fatalf("binding = %s, want the operator's account only", got)
			}
		})
	}
	// readAddresses with no Gateway named: the render fails and says why.
	if _, err := renderChart(helm, slices.Concat(chartClusterFlags, on)...); err == nil || !strings.Contains(err.Error(), "readAddresses needs cluster.gateways.gatewayRef.name") {
		t.Fatalf("readAddresses with no name: err = %v, want the render refused", err)
	}
}
