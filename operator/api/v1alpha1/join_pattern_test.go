package v1alpha1

import (
	"strings"
	"testing"

	"k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
)

// The API server refuses, at admission, join settings sandboxd would
// refuse at start (internal/config join_proxies.go), so a bad one never
// reaches a server's env and crash-loops it: an entry that is no address
// or range, IPv4 wider than /16, IPv6 wider than /48 (and so a range of
// every address), and a mode that is neither required nor optional. The
// operator's checkJoinSettings holds the same, apart, for what the
// pattern cannot (an IPv4-mapped range). The API server's own schema
// validator, on the generated CRD, so a marker loosened fails here.
func TestJoinSettingsSchema(t *testing.T) {
	v, _, err := validation.NewSchemaValidator(controlOnlyFieldSchema(t, "join"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		obj   map[string]any
		field string // the one field refused, or "" when taken
	}{
		{"IPv4 ranges and addresses", map[string]any{"trustedProxies": []any{"10.40.102.0/28", "10.40.0.0/16", "10.40.102.4", "10.40.102.5/32"}}, ""},
		{"IPv6 ranges and addresses", map[string]any{"trustedProxies": []any{"2001:db8:1::/64", "2001:db8::/48", "2001:db8::4", "fd00::1/128"}}, ""},
		{"optional", map[string]any{"trustedProxies": []any{"10.40.102.0/28"}, "proxyHeader": "optional"}, ""},
		{"required", map[string]any{"trustedProxies": []any{"10.40.102.0/28"}, "proxyHeader": "required"}, ""},
		{"nothing", map[string]any{}, ""},
		{"every IPv4 address", map[string]any{"trustedProxies": []any{"0.0.0.0/0"}}, "join.trustedProxies[0]"},
		{"every IPv6 address", map[string]any{"trustedProxies": []any{"10.40.102.0/28", "::/0"}}, "join.trustedProxies[1]"},
		{"IPv4 wider than /16", map[string]any{"trustedProxies": []any{"10.40.0.0/15"}}, "join.trustedProxies[0]"},
		{"IPv4 /8", map[string]any{"trustedProxies": []any{"10.0.0.0/8"}}, "join.trustedProxies[0]"},
		{"IPv6 wider than /48", map[string]any{"trustedProxies": []any{"2001:db8::/47"}}, "join.trustedProxies[0]"},
		{"IPv4 past /32", map[string]any{"trustedProxies": []any{"10.0.0.0/33"}}, "join.trustedProxies[0]"},
		{"IPv6 past /128", map[string]any{"trustedProxies": []any{"fd00::/129"}}, "join.trustedProxies[0]"},
		{"a name", map[string]any{"trustedProxies": []any{"routers"}}, "join.trustedProxies[0]"},
		{"a list in one entry", map[string]any{"trustedProxies": []any{"10.0.0.0/28,10.0.1.0/28"}}, "join.trustedProxies[0]"},
		{"a zone", map[string]any{"trustedProxies": []any{"fe80::1%eth0"}}, "join.trustedProxies[0]"},
		{"a bad mode", map[string]any{"trustedProxies": []any{"10.40.102.0/28"}, "proxyHeader": "sometimes"}, "join.proxyHeader"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errs := validation.ValidateCustomResource(field.NewPath("join"), tc.obj, v)
			if tc.field == "" {
				if len(errs) != 0 {
					t.Fatalf("refused: %v", errs.ToAggregate())
				}
				return
			}
			if len(errs) != 1 || !strings.Contains(errs[0].Error(), tc.field) {
				t.Fatalf("errors %v, want one on %s", errs.ToAggregate(), tc.field)
			}
		})
	}

	// More than 16 ranges is refused: the roll's digest and the env stay small.
	var many []any
	for range 17 {
		many = append(many, "10.40.102.0/28")
	}
	if errs := validation.ValidateCustomResource(field.NewPath("join"), map[string]any{"trustedProxies": many}, v); len(errs) != 1 {
		t.Fatalf("17 ranges: %v, want one error", errs.ToAggregate())
	}
}
