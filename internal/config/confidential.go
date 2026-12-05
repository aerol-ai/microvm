package config

import (
	"encoding/base64"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/envbox"
)

// The confidential tier's release settings (plans/security-gaps-m1-m4.md
// §5.2 point 4; eng review D7, D12, D13, D19). A server reads them to check
// a guest's attestation before it releases the guest's token; a Nitro node
// in confidential mode reads them to tell its guests where their disk key
// lives (PCR19). None is set by default: a confidential sandbox then keeps
// its disk key only in the guest, as before.
//
//	SB_CONFIDENTIAL_KMS_KEY_ARN   the customer's KMS key: guests wrap their
//	                              disk key with it, as the sandbox's own
//	                              team role (aws_role_arn of its identity)
//	SB_CONFIDENTIAL_AGENT_SHA256  the agents (toolboxd) a server releases to,
//	                              sha256:<hex>, comma-separated; empty is
//	                              the SHA-256 of SB_TOOLBOX_BINARY_PATH on
//	                              the server, the release's own toolboxd
//	SB_CONFIDENTIAL_PROFILES      the profiles a server releases to:
//	                              sealed by default; sealed,open to also
//	                              release to open guests
//	SB_FIRECRACKER_NITRO_PROFILE  the profile this node's confidential
//	                              guests run: sealed by default on a node
//	                              with SB_CONFIDENTIAL_KMS_KEY_ARN, open on
//	                              any other
//	SB_CONFIDENTIAL_ENV_KEY_ARN   the customer's env key (pkg/envbox): a
//	                              second KMS key, ECC_NIST_P256 for key
//	                              agreement, that a create's sealed env is
//	                              sealed to; only a guest opens it
//	SB_CONFIDENTIAL_ENV_PUBLIC_KEY  that key's public key, base64 of the
//	                              DER SubjectPublicKeyInfo (what KMS
//	                              GetPublicKey answers): GET
//	                              /v1/confidential gives it to the SDKs,
//	                              which seal to it with no AWS credentials
//
// The two env settings come together or not at all, and need
// SB_CONFIDENTIAL_KMS_KEY_ARN in the same region: the guest opens the
// sealed env after its disk key, with the same role, from the same
// regional KMS. Nothing here calls AWS: the key's spec is checked by its
// public key (P-256); its usage (KEY_AGREEMENT) and its policy are the
// customer's, and a guest whose key cannot derive fails its boot.
//
// Why sealed by default (plan §5.2 point 5): an open guest lets the host
// exec, read files and open sessions in it, so the host could read
// whatever KMS released to the guest. A server therefore releases only to
// sealed guests unless the operator says otherwise, and a KMS node runs
// sealed guests so the two defaults meet. A node without KMS keeps open:
// nothing is released to its guests, and its confidential sandboxes keep
// the host operations they had before this setting.

var agentDigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// loadConfidential reads and checks the settings.
func loadConfidential(cfg *Config) error {
	cfg.ConfidentialKMSKeyARN = strings.TrimSpace(os.Getenv("SB_CONFIDENTIAL_KMS_KEY_ARN"))
	cfg.ConfidentialAgentSHA256 = splitConfidentialList(os.Getenv("SB_CONFIDENTIAL_AGENT_SHA256"))
	cfg.ConfidentialProfiles = splitConfidentialList(getEnv("SB_CONFIDENTIAL_PROFILES", confidential.ProfileSealed))
	nodeProfile := confidential.ProfileOpen
	if cfg.ConfidentialKMSKeyARN != "" {
		nodeProfile = confidential.ProfileSealed
	}
	cfg.FirecrackerNitroProfile = strings.ToLower(strings.TrimSpace(getEnv("SB_FIRECRACKER_NITRO_PROFILE", nodeProfile)))
	cfg.ConfidentialEnvKeyARN = strings.TrimSpace(os.Getenv("SB_CONFIDENTIAL_ENV_KEY_ARN"))
	if raw := strings.TrimSpace(os.Getenv("SB_CONFIDENTIAL_ENV_PUBLIC_KEY")); raw != "" {
		der, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return fmt.Errorf("SB_CONFIDENTIAL_ENV_PUBLIC_KEY: not base64 (the DER SubjectPublicKeyInfo KMS GetPublicKey answers): %w", err)
		}
		cfg.ConfidentialEnvPublicKey = der
	}
	return validateConfidential(*cfg)
}

func validateConfidential(cfg Config) error {
	if cfg.ConfidentialKMSKeyARN != "" {
		if _, err := confidential.KeyRegion(cfg.ConfidentialKMSKeyARN); err != nil {
			return fmt.Errorf("SB_CONFIDENTIAL_KMS_KEY_ARN: %w", err)
		}
		// The guest assumes the customer's role with the sandbox's own
		// OIDC token (D7): no issuer, no token.
		if cfg.IdentityIssuerURL == "" {
			return fmt.Errorf("SB_CONFIDENTIAL_KMS_KEY_ARN needs SB_IDENTITY_ISSUER_URL: a confidential guest assumes the customer's role with its sandbox's OIDC token")
		}
	}
	if err := validateConfidentialEnvKey(cfg); err != nil {
		return err
	}
	for _, d := range cfg.ConfidentialAgentSHA256 {
		if !agentDigestRE.MatchString(d) {
			return fmt.Errorf("SB_CONFIDENTIAL_AGENT_SHA256: %q is not sha256:<64 lower-case hex digits>", d)
		}
	}
	if len(cfg.ConfidentialProfiles) == 0 {
		return fmt.Errorf("SB_CONFIDENTIAL_PROFILES: name at least one of %s, %s", confidential.ProfileOpen, confidential.ProfileSealed)
	}
	for _, p := range append([]string{cfg.FirecrackerNitroProfile}, cfg.ConfidentialProfiles...) {
		if !confidential.KnownProfile(p) {
			return fmt.Errorf("confidential profile %q: must be %s or %s (SB_FIRECRACKER_NITRO_PROFILE, SB_CONFIDENTIAL_PROFILES)",
				p, confidential.ProfileOpen, confidential.ProfileSealed)
		}
	}
	return nil
}

// validateConfidentialEnvKey checks the env key settings: both or
// neither, a KMS key ARN other than the disk key's, in the disk key's
// region, and a P-256 public key.
func validateConfidentialEnvKey(cfg Config) error {
	switch {
	case cfg.ConfidentialEnvKeyARN == "" && len(cfg.ConfidentialEnvPublicKey) == 0:
		return nil
	case cfg.ConfidentialEnvKeyARN == "" || len(cfg.ConfidentialEnvPublicKey) == 0:
		return fmt.Errorf("SB_CONFIDENTIAL_ENV_KEY_ARN and SB_CONFIDENTIAL_ENV_PUBLIC_KEY come together: set both, or neither")
	case cfg.ConfidentialKMSKeyARN == "":
		return fmt.Errorf("SB_CONFIDENTIAL_ENV_KEY_ARN needs SB_CONFIDENTIAL_KMS_KEY_ARN: a guest opens its sealed env with KMS, after its disk key")
	case cfg.ConfidentialEnvKeyARN == cfg.ConfidentialKMSKeyARN:
		return fmt.Errorf("SB_CONFIDENTIAL_ENV_KEY_ARN is the disk key: the env key is a second key, ECC_NIST_P256 for key agreement")
	}
	region, err := confidential.KeyRegion(cfg.ConfidentialEnvKeyARN)
	if err != nil {
		return fmt.Errorf("SB_CONFIDENTIAL_ENV_KEY_ARN: %w", err)
	}
	if diskRegion, _ := confidential.KeyRegion(cfg.ConfidentialKMSKeyARN); region != diskRegion {
		return fmt.Errorf("SB_CONFIDENTIAL_ENV_KEY_ARN is in %s and SB_CONFIDENTIAL_KMS_KEY_ARN in %s: a guest asks one regional KMS for both", region, diskRegion)
	}
	if _, err := envbox.ParsePublicKey(cfg.ConfidentialEnvPublicKey); err != nil {
		return fmt.Errorf("SB_CONFIDENTIAL_ENV_PUBLIC_KEY: %w (an ECC_NIST_P256 key's public key)", err)
	}
	return nil
}

func splitConfidentialList(raw string) []string {
	var out []string
	for _, f := range strings.Split(raw, ",") {
		if f = strings.ToLower(strings.TrimSpace(f)); f != "" {
			out = append(out, f)
		}
	}
	return out
}
