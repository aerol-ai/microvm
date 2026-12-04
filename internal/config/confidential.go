package config

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/aerol-ai/microvm/pkg/confidential"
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

func splitConfidentialList(raw string) []string {
	var out []string
	for _, f := range strings.Split(raw, ",") {
		if f = strings.ToLower(strings.TrimSpace(f)); f != "" {
			out = append(out, f)
		}
	}
	return out
}
