package v1alpha1

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// The generated CRD's spec.backup patterns take the names the hosting
// side really uses (its region buckets, AWS regions, the default
// ServiceAccount) and refuse the ones S3, AWS and Kubernetes would.
func TestBackupSpecPatterns(t *testing.T) {
	raw, err := os.ReadFile("../../config/crd/aerolvm.io_aerolclusters.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd struct {
		Spec struct {
			Versions []struct {
				Schema struct {
					OpenAPIV3Schema struct {
						Properties struct {
							Spec struct {
								Properties struct {
									Backup struct {
										Required   []string `json:"required"`
										Properties map[string]struct {
											Pattern string `json:"pattern"`
											Default string `json:"default"`
										} `json:"properties"`
									} `json:"backup"`
								} `json:"properties"`
							} `json:"spec"`
						} `json:"properties"`
					} `json:"openAPIV3Schema"`
				} `json:"schema"`
			} `json:"versions"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(raw, &crd); err != nil || len(crd.Spec.Versions) != 1 {
		t.Fatalf("CRD: %v", err)
	}
	b := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties.Spec.Properties.Backup
	if got := strings.Join(b.Required, ","); got != "bucket,kmsKeyID,region,schedule" {
		t.Errorf("required = %s", got)
	}
	if d := b.Properties["serviceAccount"].Default; d != "aerolvm-backup" {
		t.Errorf("serviceAccount default = %q", d)
	}
	for field, tc := range map[string]struct{ ok, bad []string }{
		"bucket": {
			ok:  []string{"aerol-backups-eu-west-1", "abc", "a.b-c", strings.Repeat("a", 63)},
			bad: []string{"ab", "Aerol-backups", "-aerol", "aerol-", "aerol_backups", strings.Repeat("a", 64)},
		},
		"region": {
			ok:  []string{"eu-west-1", "us-east-1", "us-gov-west-1", "ap-southeast-2"},
			bad: []string{"eu-west", "EU-west-1", "eu_west_1", "euwest1", "eu-west-1a"},
		},
		"serviceAccount": {
			ok:  []string{"aerolvm-backup", "cell.writer", "a"},
			bad: []string{"-a", "a-", "Aerolvm", "a_b"},
		},
	} {
		p := b.Properties[field].Pattern
		re, err := regexp.Compile(p)
		if err != nil || p == "" {
			t.Errorf("%s: pattern %q: %v", field, p, err)
			continue
		}
		for _, v := range tc.ok {
			if !re.MatchString(v) {
				t.Errorf("%s refuses %q", field, v)
			}
		}
		for _, v := range tc.bad {
			if re.MatchString(v) {
				t.Errorf("%s takes %q", field, v)
			}
		}
	}
}
