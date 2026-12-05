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

// The env key (SB_CONFIDENTIAL_ENV_KEY_ARN, SB_CONFIDENTIAL_ENV_PUBLIC_KEY)
// comes with its public key or not at all, needs the disk key's KMS in its
// region, and is a P-256 key other than the disk key. Nothing calls AWS.
func TestLoadConfidentialEnvKey(t *testing.T) {
	disk := "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	envKey := "arn:aws:kms:eu-west-1:111122223333:key/0987dcba-09ab-cd34-ef56-0987654321ba"
	// pkg/envbox/testdata/vectors.json's env key.
	pub := "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgVE1EKmCtGhc8BgdifvMIs4PtLYDk12t4JTHPIPFESv2povu40vNasxunYOgfsI9HBiyyHfEyh85MBeayP5CHQ=="
	// A P-384 key: the wrong spec.
	p384 := "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE" + strings.Repeat("A", 128)
	issuer := "https://id.example.com"
	for _, tc := range []struct {
		name    string
		env     map[string]string
		wantKey bool
		wantErr string
	}{
		{name: "neither"},
		{name: "both, with the disk key",
			env:     map[string]string{"SB_CONFIDENTIAL_KMS_KEY_ARN": disk, "SB_CONFIDENTIAL_ENV_KEY_ARN": " " + envKey + " ", "SB_CONFIDENTIAL_ENV_PUBLIC_KEY": " " + pub + " "},
			wantKey: true},
		{name: "the ARN alone", env: map[string]string{"SB_CONFIDENTIAL_KMS_KEY_ARN": disk, "SB_CONFIDENTIAL_ENV_KEY_ARN": envKey},
			wantErr: "set both, or neither"},
		{name: "the public key alone", env: map[string]string{"SB_CONFIDENTIAL_KMS_KEY_ARN": disk, "SB_CONFIDENTIAL_ENV_PUBLIC_KEY": pub},
			wantErr: "set both, or neither"},
		{name: "no disk key", env: map[string]string{"SB_CONFIDENTIAL_ENV_KEY_ARN": envKey, "SB_CONFIDENTIAL_ENV_PUBLIC_KEY": pub},
			wantErr: "needs SB_CONFIDENTIAL_KMS_KEY_ARN"},
		{name: "the disk key twice", env: map[string]string{"SB_CONFIDENTIAL_KMS_KEY_ARN": disk, "SB_CONFIDENTIAL_ENV_KEY_ARN": disk, "SB_CONFIDENTIAL_ENV_PUBLIC_KEY": pub},
			wantErr: "is the disk key"},
		{name: "an alias", env: map[string]string{"SB_CONFIDENTIAL_KMS_KEY_ARN": disk, "SB_CONFIDENTIAL_ENV_KEY_ARN": "alias/env", "SB_CONFIDENTIAL_ENV_PUBLIC_KEY": pub},
			wantErr: "SB_CONFIDENTIAL_ENV_KEY_ARN: "},
		{name: "another region", env: map[string]string{"SB_CONFIDENTIAL_KMS_KEY_ARN": disk,
			"SB_CONFIDENTIAL_ENV_KEY_ARN": strings.Replace(envKey, "eu-west-1", "us-east-1", 1), "SB_CONFIDENTIAL_ENV_PUBLIC_KEY": pub},
			wantErr: "one regional KMS"},
		{name: "not base64", env: map[string]string{"SB_CONFIDENTIAL_KMS_KEY_ARN": disk, "SB_CONFIDENTIAL_ENV_KEY_ARN": envKey, "SB_CONFIDENTIAL_ENV_PUBLIC_KEY": "not base64!"},
			wantErr: "not base64"},
		{name: "not a P-256 key", env: map[string]string{"SB_CONFIDENTIAL_KMS_KEY_ARN": disk, "SB_CONFIDENTIAL_ENV_KEY_ARN": envKey, "SB_CONFIDENTIAL_ENV_PUBLIC_KEY": p384},
			wantErr: "ECC_NIST_P256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_PAT_TOKEN", "operator-pat")
			for _, k := range []string{"SB_CONFIDENTIAL_KMS_KEY_ARN", "SB_CONFIDENTIAL_ENV_KEY_ARN", "SB_CONFIDENTIAL_ENV_PUBLIC_KEY",
				"SB_CONFIDENTIAL_AGENT_SHA256", "SB_CONFIDENTIAL_PROFILES", "SB_FIRECRACKER_NITRO_PROFILE"} {
				t.Setenv(k, "")
			}
			t.Setenv("SB_IDENTITY_ISSUER_URL", issuer)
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
			if got := cfg.ConfidentialEnvKeyARN != "" && len(cfg.ConfidentialEnvPublicKey) > 0; got != tc.wantKey {
				t.Fatalf("env key %q (%d bytes)", cfg.ConfidentialEnvKeyARN, len(cfg.ConfidentialEnvPublicKey))
			}
			if tc.wantKey && cfg.ConfidentialEnvKeyARN != envKey {
				t.Fatalf("env key %q", cfg.ConfidentialEnvKeyARN)
			}
		})
	}
}
