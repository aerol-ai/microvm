package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The chart's identity file ConfigMap holds identity.file.content byte for
// byte (#2822): the nodes' hash of the file (aerolvm_identity_file_info,
// the gateways' signed version) must be the sha256sum of the file the
// customer wrote, which `aerolvm access review --identity-file` and a
// person compare it with. A YAML block scalar would add or drop trailing
// newlines, turn CRLF into LF, and fail on an indented first line.
func TestChartIdentityFileKeepsItsBytes(t *testing.T) {
	helm := chartHelm(t)
	base := "version: 1\nissuers:\n  - { name: corp, url: https://sso.example.com, audiences: [a] }\nbindings:\n  - { issuer: corp, group: admins, role: admin }"
	for name, content := range map[string]string{
		"one newline":          base + "\n",
		"no newline":           base,
		"three newlines":       base + "\n\n\n",
		"CRLF":                 strings.ReplaceAll(base+"\n", "\n", "\r\n"),
		"an indented first":    "  # an indented first line\n" + base + "\n",
		"trailing spaces":      strings.Replace(base, "[a] }", "[a] }   ", 1) + "\n",
		"HTML-ish and unicode": base + "\n# <b>&amp;</b> é ✓ \u2028\n",
		"a tab":                "\t# tab\n" + base + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			q, err := json.Marshal(content)
			if err != nil {
				t.Fatal(err)
			}
			values := filepath.Join(t.TempDir(), "values.yaml")
			if err := os.WriteFile(values, []byte("mode: single\nidentity:\n  enabled: true\n  file:\n    content: "+string(q)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := renderChart(helm, "-f", values, "--show-only", "templates/identity-file.yaml")
			if err != nil {
				t.Fatal(err)
			}
			cm := chartObject(chartDocs(t, out), "ConfigMap", "t-identity")
			if cm == nil {
				t.Fatalf("no ConfigMap t-identity:\n%s", out)
			}
			got, _ := dig(cm, "data")["identity.yaml"].(string)
			if got != content {
				t.Fatalf("the ConfigMap holds %q, want the file's bytes %q", got, content)
			}
		})
	}
}
