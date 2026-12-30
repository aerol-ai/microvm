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

// TestIdentityIssuerBucket: SB_IDENTITY_ISSUER_BUCKET must be the bucket
// the issuer URL names, and its region comes from that URL. A bucket the
// issuer does not name, or a write role with no bucket, stops the boot:
// the gateways would write documents no cloud reads.
func TestIdentityIssuerBucket(t *testing.T) {
	const bucket = "aerolvm-issuer-0f1e2d3c"
	issuer := "https://" + bucket + ".s3.eu-west-1.amazonaws.com"
	role := "arn:aws:iam::" + strings.Repeat("1", 12) + ":role/aerolvm-issuer-writer"
	for _, tc := range []struct {
		name, issuer, bucket, role string
		wantRegion, wantErr        string
	}{
		{name: "unset", issuer: issuer},
		{name: "the issuer's bucket", issuer: issuer, bucket: " " + bucket + " ", wantRegion: "eu-west-1"},
		{name: "with its write role", issuer: issuer, bucket: bucket, role: role, wantRegion: "eu-west-1"},
		{name: "another bucket", issuer: issuer, bucket: "another-bucket", wantErr: "SB_IDENTITY_ISSUER_BUCKET must be the bucket"},
		{name: "an issuer that is no bucket", issuer: "https://api.example.com", bucket: bucket, wantErr: "SB_IDENTITY_ISSUER_BUCKET must be the bucket"},
		{name: "a bucket with no issuer", bucket: bucket, wantErr: "need SB_IDENTITY_ISSUER_URL"},
		{name: "a role with no issuer", role: role, wantErr: "need SB_IDENTITY_ISSUER_URL"},
		{name: "a role with no bucket", issuer: issuer, role: role, wantErr: "needs SB_IDENTITY_ISSUER_BUCKET"},
		{name: "a role that is no role", issuer: issuer, bucket: bucket, role: "arn:aws:iam::1:user/alice", wantErr: "not an IAM role ARN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_PAT_TOKEN", "pat-token")
			t.Setenv("SB_ENTERPRISE_MODE", "false")
			t.Setenv("SB_IDENTITY_ISSUER_URL", tc.issuer)
			t.Setenv("SB_IDENTITY_ISSUER_BUCKET", tc.bucket)
			t.Setenv("SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN", tc.role)
			cfg, err := Load()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Load error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.IdentityIssuerBucket != strings.TrimSpace(tc.bucket) || cfg.IdentityIssuerBucketRegion != tc.wantRegion || cfg.IdentityIssuerBucketRole != tc.role {
				t.Fatalf("bucket %q in %q as %q; want %q in %q as %q", cfg.IdentityIssuerBucket, cfg.IdentityIssuerBucketRegion,
					cfg.IdentityIssuerBucketRole, strings.TrimSpace(tc.bucket), tc.wantRegion, tc.role)
			}
		})
	}
}
