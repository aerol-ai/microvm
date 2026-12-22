package release

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckSigner(t *testing.T) {
	const at = "https://github.com/aerol-ai/microvm/.github/workflows/release.yml@refs/tags/"
	tests := []struct {
		name, identity, issuer, version string
		want                            string // "" passes; else a part of the error
	}{
		{"exact tag", at + "v0.7.5", SignerIssuer, "v0.7.5", ""},
		{"any release, no version", at + "v0.7.5", SignerIssuer, "", ""},
		{"a prerelease tag", at + "v0.8.0-rc.1", SignerIssuer, "v0.8.0-rc.1", ""},
		// A tag moved back to an older release's signed image.
		{"another release's signature", at + "v0.7.4", SignerIssuer, "v0.7.5", "at v0.7.4, not at v0.7.5"},
		{"a longer tag", at + "v0.7.50", SignerIssuer, "v0.7.5", "not at v0.7.5"},
		{"another issuer", at + "v0.7.5", "https://accounts.google.com", "v0.7.5", "issuer"},
		{"no issuer", at + "v0.7.5", "", "", "issuer"},
		{"a branch", "https://github.com/aerol-ai/microvm/.github/workflows/release.yml@refs/heads/main", SignerIssuer, "", "not AerolVM's release workflow"},
		{"another workflow", "https://github.com/aerol-ai/microvm/.github/workflows/test.yml@refs/tags/v0.7.5", SignerIssuer, "", "not AerolVM's release workflow"},
		{"a fork", "https://github.com/evil/microvm/.github/workflows/release.yml@refs/tags/v0.7.5", SignerIssuer, "", "not AerolVM's release workflow"},
		// The regexp's unescaped dots match any character; the prefix
		// check does not let that through.
		{"a dot the regexp would let by", "https://githubXcom/aerol-ai/microvm/.github/workflows/release.yml@refs/tags/v0.7.5", SignerIssuer, "", "not AerolVM's release workflow"},
		{"a tag that is not a version", at + "latest", SignerIssuer, "", "not AerolVM's release workflow"},
		{"the bare prefix", at, SignerIssuer, "", "not AerolVM's release workflow"},
		{"empty", "", SignerIssuer, "", "not AerolVM's release workflow"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckSigner(tt.identity, tt.issuer, tt.version)
			switch {
			case tt.want == "" && err != nil:
				t.Fatalf("CheckSigner: %v", err)
			case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
				t.Fatalf("CheckSigner = %v, want an error with %q", err, tt.want)
			}
		})
	}
	if got := SignerIdentity("v0.7.5"); got != at+"v0.7.5" {
		t.Fatalf("SignerIdentity = %q", got)
	}
}

// The people who check a release by hand read the rule in
// RELEASE-VERIFICATION.md and the Kyverno example: they must print the
// same identity and issuer as the code checks.
func TestSignerRuleMatchesTheDocs(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, doc := range []string{"RELEASE-VERIFICATION.md", filepath.Join("charts", "aerolvm", "examples", "kyverno-signed-images.yaml")} {
		raw, err := os.ReadFile(filepath.Join(root, doc))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{SignerIdentityRegexp, SignerIssuer} {
			if !strings.Contains(string(raw), want) {
				t.Errorf("%s does not print %q", doc, want)
			}
		}
	}
}
