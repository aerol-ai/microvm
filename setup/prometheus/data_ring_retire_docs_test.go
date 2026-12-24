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
// still need. No place offers a move to another AWS KMS key, which the
// sweep cannot follow (an AWS row does not name its key).
func TestDataRingRetireRuleWaitsForRows(t *testing.T) {
	root := repoRoot(t)
	anchor := regexp.MustCompile(`(?i)retire the old (key version|version only when)`)
	markers := regexp.MustCompile(`(^|\s)(#|//)(\s|$)`)
	for _, rel := range []string{
		"charts/aerolvm/values.yaml",
		"charts/aerolvm/monitoring/rules.yaml",
		"docs/src/content/docs/kubernetes/values.mdx",
		"operator/api/v1alpha1/orchestrator_types.go",
		"setup/prometheus/sandboxd-alerts.yml",
		"setup/runbooks/secrets-and-audit.md",
	} {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		// One line of words, comment markers out, so a rule that wraps
		// over comment lines reads as one sentence.
		text := strings.Join(strings.Fields(markers.ReplaceAllString(strings.Join(strings.Fields(string(raw)), " "), " ")), " ")
		at := anchor.FindAllStringIndex(text, -1)
		if len(at) == 0 {
			t.Errorf("%s: no retire rule found; has it moved?", rel)
		}
		for _, m := range at {
			window := text[m[0]:min(len(text), m[0]+700)]
			if !strings.Contains(window, "aerolvm_key_rows_stale") {
				t.Errorf("%s: %q does not wait for aerolvm_key_rows_stale", rel, window[:min(len(window), 160)])
			}
		}
		if strings.Contains(strings.ToLower(text), "or to move to another aws") {
			t.Errorf("%s offers a move to another AWS KMS key, which strands the rows under the old key", rel)
		}
	}
}
