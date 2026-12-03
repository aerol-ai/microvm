package config

import (
	"slices"
	"strings"
	"testing"
)

// The confidential tier's release settings: none by default (a guest
// keeps its disk key to itself, as before); a KMS key needs an issuer, and
// every list takes only what the tier knows.
func TestLoadConfidential(t *testing.T) {
	key := "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	agent := "sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name         string
		env          map[string]string
		wantKey      string
		wantAgents   []string
		wantProfiles []string
		wantProfile  string
		wantErr      string
	}{
		// Sealed only by default (plan §5.2 point 5); a node without KMS
		// keeps open guests, as nothing is released to them.
		{name: "nothing set", wantProfiles: []string{"sealed"}, wantProfile: "open"},
		{name: "a KMS node runs sealed guests",
			env:     map[string]string{"SB_CONFIDENTIAL_KMS_KEY_ARN": key, "SB_IDENTITY_ISSUER_URL": "https://id.example.com"},
			wantKey: key, wantProfiles: []string{"sealed"}, wantProfile: "sealed"},
		{name: "an operator allows open too",
			env:     map[string]string{"SB_CONFIDENTIAL_KMS_KEY_ARN": key, "SB_IDENTITY_ISSUER_URL": "https://id.example.com", "SB_CONFIDENTIAL_PROFILES": "sealed,open", "SB_FIRECRACKER_NITRO_PROFILE": "open"},
			wantKey: key, wantProfiles: []string{"sealed", "open"}, wantProfile: "open"},
		{name: "a key in another partition",
			env:     map[string]string{"SB_CONFIDENTIAL_KMS_KEY_ARN": "arn:aws-cn:kms:cn-north-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab", "SB_IDENTITY_ISSUER_URL": "https://id.example.com"},
			wantErr: "aws partition"},
		{name: "a key, an issuer, agents and a sealed node",
			env: map[string]string{"SB_CONFIDENTIAL_KMS_KEY_ARN": " " + key + " ", "SB_IDENTITY_ISSUER_URL": "https://id.example.com",
				"SB_CONFIDENTIAL_AGENT_SHA256": agent + ", ", "SB_CONFIDENTIAL_PROFILES": "Sealed", "SB_FIRECRACKER_NITRO_PROFILE": "SEALED"},
			wantKey: key, wantAgents: []string{agent}, wantProfiles: []string{"sealed"}, wantProfile: "sealed"},
		{name: "a key with no issuer", env: map[string]string{"SB_CONFIDENTIAL_KMS_KEY_ARN": key}, wantErr: "needs SB_IDENTITY_ISSUER_URL"},
		{name: "an alias", env: map[string]string{"SB_CONFIDENTIAL_KMS_KEY_ARN": "alias/x", "SB_IDENTITY_ISSUER_URL": "https://id.example.com"},
			wantErr: "SB_CONFIDENTIAL_KMS_KEY_ARN"},
		{name: "an agent that is not a digest", env: map[string]string{"SB_CONFIDENTIAL_AGENT_SHA256": "md5:x"}, wantErr: "SB_CONFIDENTIAL_AGENT_SHA256"},
		{name: "no profile", env: map[string]string{"SB_CONFIDENTIAL_PROFILES": " , "}, wantErr: "name at least one"},
		{name: "an unknown profile", env: map[string]string{"SB_CONFIDENTIAL_PROFILES": "open,debug"}, wantErr: `"debug"`},
		{name: "an unknown node profile", env: map[string]string{"SB_FIRECRACKER_NITRO_PROFILE": "half"}, wantErr: `"half"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_PAT_TOKEN", "operator-pat")
			for _, k := range []string{"SB_CONFIDENTIAL_KMS_KEY_ARN", "SB_CONFIDENTIAL_AGENT_SHA256", "SB_CONFIDENTIAL_PROFILES",
				"SB_FIRECRACKER_NITRO_PROFILE", "SB_IDENTITY_ISSUER_URL"} {
				t.Setenv(k, "")
			}
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			cfg, err := Load()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.ConfidentialKMSKeyARN != tc.wantKey || !slices.Equal(cfg.ConfidentialAgentSHA256, tc.wantAgents) ||
				!slices.Equal(cfg.ConfidentialProfiles, tc.wantProfiles) || cfg.FirecrackerNitroProfile != tc.wantProfile {
				t.Fatalf("key %q agents %v profiles %v node %q", cfg.ConfidentialKMSKeyARN, cfg.ConfidentialAgentSHA256,
					cfg.ConfidentialProfiles, cfg.FirecrackerNitroProfile)
			}
		})
	}
}
