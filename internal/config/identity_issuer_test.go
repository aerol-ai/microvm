package config

import (
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
)

// TestIdentityIssuerURL: SB_IDENTITY_ISSUER_URL is canonicalised, and one the
// clouds could not use (not HTTPS, or with a path) stops the daemon at boot
// instead of failing later as an AssumeRoleWithWebIdentity error in a
// customer's account (plans/sandbox-cloud-identity.md D1.1).
func TestIdentityIssuerURL(t *testing.T) {
	for _, tc := range []struct {
		name, value, want, wantErr string
	}{
		{name: "unset is off", value: ""},
		{name: "canonical", value: " https://API.example.com/ ", want: "https://api.example.com"},
		{name: "with a port", value: "https://api.example.com:8443", want: "https://api.example.com:8443"},
		{name: "http", value: "http://api.example.com", wantErr: "SB_IDENTITY_ISSUER_URL"},
		{name: "a path", value: "https://api.example.com/identity", wantErr: "no path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_PAT_TOKEN", "pat-token")
			t.Setenv("SB_ENTERPRISE_MODE", "false")
			t.Setenv("SB_IDENTITY_ISSUER_URL", tc.value)
			cfg, err := Load()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Load error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || cfg.IdentityIssuerURL != tc.want {
				t.Fatalf("IdentityIssuerURL = %q, %v; want %q", cfg.IdentityIssuerURL, err, tc.want)
			}
		})
	}
}

// TestIdentityKeyLead: SB_IDENTITY_KEY_LEAD defaults to fifteen minutes, and
// a typo or a lead outside 6m..24h stops the boot: a lead shorter than the
// 30 s re-read plus the 5 min JWKS cache would let a new key sign before
// clouds can see it.
func TestIdentityKeyLead(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		want        time.Duration
		wantErr     bool
	}{
		{name: "default", want: cloudidentity.DefaultNextKeyLead},
		{name: "longer, for copies made each hour", value: " 2h ", want: 2 * time.Hour},
		{name: "the shortest", value: "6m", want: cloudidentity.MinNextKeyLead},
		{name: "the longest", value: "24h", want: cloudidentity.MaxNextKeyLead},
		{name: "under the cache", value: "5m", wantErr: true},
		{name: "zero", value: "0s", wantErr: true},
		{name: "over a day", value: "25h", wantErr: true},
		{name: "a bare number", value: "900", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_PAT_TOKEN", "pat-token")
			t.Setenv("SB_ENTERPRISE_MODE", "false")
			t.Setenv("SB_IDENTITY_KEY_LEAD", tc.value)
			cfg, err := Load()
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "SB_IDENTITY_KEY_LEAD") {
					t.Fatalf("Load = %v, want an SB_IDENTITY_KEY_LEAD error", err)
				}
				return
			}
			if err != nil || cfg.IdentityKeyLead != tc.want {
				t.Fatalf("IdentityKeyLead = %v, %v; want %v", cfg.IdentityKeyLead, err, tc.want)
			}
		})
	}
}
