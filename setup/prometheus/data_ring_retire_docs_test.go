package prometheus_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestDataRingRetireRuleWaitsForRows (#1966 review R3-P2-2): every place
// that says when to retire the old key version after a data ring rewrap
// also waits for the row sweep. A remote node's cluster secret rows wrap
// their own data keys under the key store, and the rewrap Job does not
// move them: podsUpdated = podsTotal alone would retire a version rows
// still need.
//
// A move to another AWS KMS key is offered again since the rows name their
// key (#1994), and only with both of its rules: both keys listed in
// SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS first, so every node opens the rows
// either way, and the old key kept until aerolvm_key_rows_stale is 0. The
// docs that offer it are the ones a cell's admin reads for a rewrap.
func TestDataRingRetireRuleWaitsForRows(t *testing.T) {
	root := repoRoot(t)
	anchor := regexp.MustCompile(`(?i)retire the old (key version|version only when)`)
	awsMove := regexp.MustCompile(`(?i)to another AWS KMS key`)
	markers := regexp.MustCompile(`(^|\s)(#|//)(\s|$)`)
	for _, tc := range []struct {
		rel        string
		offersMove bool
	}{
		{"charts/aerolvm/values.yaml", true},
		{"charts/aerolvm/monitoring/rules.yaml", false},
		{"docs/src/content/docs/kubernetes/values.mdx", true},
		{"operator/api/v1alpha1/orchestrator_types.go", true},
		{"setup/prometheus/sandboxd-alerts.yml", false},
		{"setup/runbooks/secrets-and-audit.md", true},
	} {
		raw, err := os.ReadFile(filepath.Join(root, tc.rel))
		if err != nil {
			t.Fatal(err)
		}
		// One line of words, comment markers out, so a rule that wraps
		// over comment lines reads as one sentence.
		text := strings.Join(strings.Fields(markers.ReplaceAllString(strings.Join(strings.Fields(string(raw)), " "), " ")), " ")
		at := anchor.FindAllStringIndex(text, -1)
		if len(at) == 0 {
			t.Errorf("%s: no retire rule found; has it moved?", tc.rel)
		}
		for _, m := range at {
			window := text[m[0]:min(len(text), m[0]+700)]
			if !strings.Contains(window, "aerolvm_key_rows_stale") {
				t.Errorf("%s: %q does not wait for aerolvm_key_rows_stale", tc.rel, window[:min(len(window), 160)])
			}
		}
		moves := awsMove.FindAllStringIndex(text, -1)
		if tc.offersMove && len(moves) == 0 {
			t.Errorf("%s: does not say how to move to another AWS KMS key", tc.rel)
		}
		for _, m := range moves {
			window := text[m[0]:min(len(text), m[0]+900)]
			for _, rule := range []string{"SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS", "aerolvm_key_rows_stale"} {
				if !strings.Contains(window, rule) {
					t.Errorf("%s: %q offers a move to another AWS KMS key without %s", tc.rel, window[:min(len(window), 160)], rule)
				}
			}
		}
	}
}
