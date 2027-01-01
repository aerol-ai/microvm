package controller

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

// The values `aerolvm k8s install --managed` renders (the CLI's goldens,
// which its tests hold equal to what it writes: cmd/aerolvm
// testdata/k8s_install/*/values-managed*.yaml) pass this operator's
// dataRing check with the chart's default cluster name (microvm#2781).
// Before, the CLI named its wrapped ring aerolvm-data-ring, which is
// DataRingSecret("aerolvm"): every install that kept the chart's default
// name was refused.
func TestManagedInstallValuesPassDataRingCheck(t *testing.T) {
	var chart struct {
		Cluster struct {
			Name string `json:"name"`
		} `json:"cluster"`
	}
	readYAMLFile(t, filepath.Join("..", "..", "..", "charts", "aerolvm", "values.yaml"), &chart)
	if chart.Cluster.Name == "" {
		t.Fatal("the chart's values.yaml has no cluster.name")
	}
	files, err := filepath.Glob(filepath.Join("..", "..", "..", "cmd", "aerolvm", "testdata", "k8s_install", "*", "values-managed*.yaml"))
	if err != nil || len(files) < 3 {
		t.Fatalf("the install's rendered values: %v %v", files, err)
	}
	for _, f := range files {
		t.Run(filepath.Base(filepath.Dir(f))+"/"+filepath.Base(f), func(t *testing.T) {
			var vals struct {
				Cluster struct {
					Name         string `json:"name"`
					Orchestrator struct {
						Remote struct {
							DataRing struct {
								WrappedKeySecret string `json:"wrappedKeySecret"`
								KeyStoreSecret   string `json:"keyStoreSecret"`
								Provider         string `json:"provider"`
								VaultTokenSecret string `json:"vaultTokenSecret"`
								VaultCASecret    string `json:"vaultCASecret"`
							} `json:"dataRing"`
						} `json:"remote"`
					} `json:"orchestrator"`
				} `json:"cluster"`
			}
			readYAMLFile(t, f, &vals)
			name := vals.Cluster.Name
			if name == "" {
				name = chart.Cluster.Name
			}
			r := vals.Cluster.Orchestrator.Remote.DataRing
			// As the chart's cluster.yaml renders the AerolCluster's
			// orchestrator.remote.dataRing from these values.
			d := &v1.DataRingSpec{
				WrappedKeySecret: corev1.LocalObjectReference{Name: r.WrappedKeySecret},
				KeyStoreSecret:   corev1.LocalObjectReference{Name: r.KeyStoreSecret},
				Provider:         r.Provider,
			}
			if d.Provider == "" {
				d.Provider = providerAWSKMS
			}
			if r.VaultTokenSecret != "" {
				d.VaultTokenSecret = &corev1.LocalObjectReference{Name: r.VaultTokenSecret}
			}
			if r.VaultCASecret != "" {
				d.VaultCASecret = &corev1.LocalObjectReference{Name: r.VaultCASecret}
			}
			c := &v1.AerolCluster{ObjectMeta: metav1.ObjectMeta{Name: name}}
			if why := checkDataRing(c, d); why != "" {
				t.Fatalf("cluster %q: the install's dataRing is refused: %s", name, why)
			}
			// The name the install used before is the operator's own here.
			d.WrappedKeySecret.Name = "aerolvm-data-ring"
			if why := checkDataRing(c, d); name == "aerolvm" && !strings.Contains(why, "a Secret the operator makes") {
				t.Fatalf("the old name with the default cluster name: %q", why)
			}
		})
	}
}

func readYAMLFile(t *testing.T, path string, out any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(raw, out); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}
