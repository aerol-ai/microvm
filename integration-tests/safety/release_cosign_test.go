package safety

import (
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// cosign v3.1.6 fixes four advisories in v3.1.5 (GHSA-2x42-5f92-cm4x,
// GHSA-vv3j-mww7-7h5p, GHSA-m887-h3mp-ww97, GHSA-8984-84r5-8mvx), and the
// release signs every image and the chart with it. Every installer is
// pinned by commit with its version beside it, and installs v3.1.6 or
// later: through cosign-release, or by an installer newer than v4.1.4, the
// last one whose default is below v3.1.6.
func TestReleaseInstallsAFixedCosign(t *testing.T) {
	wf := readRepoFile(t, ".github", "workflows", "release.yml")
	var parsed struct {
		Jobs map[string]struct {
			Steps []struct {
				Uses string            `yaml:"uses"`
				With map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(wf), &parsed); err != nil {
		t.Fatalf("parse release.yml: %v", err)
	}
	sha := regexp.MustCompile(`^sigstore/cosign-installer@[0-9a-f]{40}$`)
	seen := 0
	for name, j := range parsed.Jobs {
		for _, s := range j.Steps {
			if !strings.HasPrefix(s.Uses, "sigstore/cosign-installer@") {
				continue
			}
			seen++
			// yaml drops the comment, so read it from the line itself.
			m := regexp.MustCompile(`\n        uses: ` + regexp.QuoteMeta(s.Uses) + ` # (v\d+\.\d+\.\d+)\n`).FindStringSubmatch(wf)
			if !sha.MatchString(s.Uses) || m == nil {
				t.Errorf("job %s: cosign-installer %q is not pinned by commit with a # vX.Y.Z comment", name, s.Uses)
				continue
			}
			cosign := s.With["cosign-release"]
			switch {
			case cosign != "":
				if semverParts(cosign) == nil || semverLess(cosign, "v3.1.6") {
					t.Errorf("job %s installs cosign %q, want v3.1.6 or later", name, cosign)
				}
			case !semverLess("v4.1.4", m[1]):
				t.Errorf("job %s: installer %s defaults to cosign below v3.1.6; set cosign-release", name, m[1])
			}
		}
	}
	if n := strings.Count(wf, "sigstore/cosign-installer@"); seen == 0 || seen != n {
		t.Errorf("found %d cosign-installer steps, but release.yml names it %d times", seen, n)
	}
}
