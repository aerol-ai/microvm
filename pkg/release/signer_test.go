package release

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
