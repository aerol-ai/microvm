package daemon

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The operator runs release images by digest unless the install says
// otherwise (G9): the chart passes cluster.operator.pinImageDigests through,
// true by default.
func TestChartOperatorPinsImageDigests(t *testing.T) {
	helm := chartHelm(t)
	for _, tc := range []struct {
		name string
		set  []string
		want string
	}{
		{"default", nil, "--pin-image-digests=true"},
		{"off", []string{"--set", "cluster.operator.pinImageDigests=false"}, "--pin-image-digests=false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, append(slices.Clone(chartClusterFlags), tc.set...)...)
			if err != nil {
				t.Fatal(err)
			}
			dep := fmt.Sprint(chartObject(chartDocs(t, out), "Deployment", "t-operator"))
			if !strings.Contains(dep, tc.want) {
				t.Fatalf("operator Deployment has no %s", tc.want)
			}
		})
	}
}
