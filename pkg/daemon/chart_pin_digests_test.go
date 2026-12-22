package daemon

import (
	"fmt"
	"slices"
	"testing"
)

// The operator runs release images by digest unless the install says
// otherwise (G9): the chart passes cluster.operator.pinImageDigests through,
// true by default. Each digest is checked against the release's signed
// image list (cluster.operator.verifyImageSignatures, true by default),
// fetched from cluster.operator.releaseURL: GitHub unless a mirror is named.
func TestChartOperatorPinsImageDigests(t *testing.T) {
	helm := chartHelm(t)
	const github = "--release-url=https://github.com/aerol-ai/microvm/releases/download"
	for _, tc := range []struct {
		name string
		set  []string
		want []string
	}{
		{"default", nil, []string{"--pin-image-digests=true", "--verify-image-signatures=true", github}},
		{"off", []string{"--set", "cluster.operator.pinImageDigests=false"},
			[]string{"--pin-image-digests=false", "--verify-image-signatures=true", github}},
		{"check off", []string{"--set", "cluster.operator.verifyImageSignatures=false"},
			[]string{"--pin-image-digests=true", "--verify-image-signatures=false", github}},
		{"mirror", []string{"--set", "cluster.operator.releaseURL=https://mirror.example/aerolvm/releases"},
			[]string{"--pin-image-digests=true", "--verify-image-signatures=true", "--release-url=https://mirror.example/aerolvm/releases"}},
		// Quoted: a value YAML would read as a comment or a map stays one
		// argument, for the operator to refuse or use as it is.
		{"quoted", []string{"--set-string", "cluster.operator.releaseURL=https://mirror.example/x #y: \"z\""},
			[]string{`--release-url=https://mirror.example/x #y: "z"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, append(slices.Clone(chartClusterFlags), tc.set...)...)
			if err != nil {
				t.Fatal(err)
			}
			dep := chartObject(chartDocs(t, out), "Deployment", "t-operator")
			containers, _ := dig(dep, "spec", "template", "spec")["containers"].([]any)
			if len(containers) == 0 {
				t.Fatal("operator Deployment has no container")
			}
			c, _ := containers[0].(map[string]any)
			args, _ := c["args"].([]any)
			got := make([]string, 0, len(args))
			for _, a := range args {
				got = append(got, fmt.Sprint(a))
			}
			for _, w := range tc.want {
				if !slices.Contains(got, w) {
					t.Fatalf("operator args %q have no %q", got, w)
				}
			}
		})
	}
}
