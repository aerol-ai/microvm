package dnssuffix

import "testing"

func TestIsPublicSuffix(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"com", true},
		{"co.uk", true},
		{"github.io", true},
		// The list's default rule: a top-level domain it does not know.
		{"internal", true},
		{"corp", true},
		// The ALB and Classic ELB zone of a region: a private-section rule.
		{"us-east-1.elb.amazonaws.com", true},
		{"example.com", false},
		{"acme.github.io", false},
		{"amazonaws.com", false},
		{"elb.us-east-1.amazonaws.com", false},
	} {
		if got := IsPublicSuffix(tc.name); got != tc.want {
			t.Errorf("IsPublicSuffix(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}
