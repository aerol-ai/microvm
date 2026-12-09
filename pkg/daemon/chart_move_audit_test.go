package daemon

import (
	"slices"
	"strings"
	"testing"
)

// audit.moveCarriesRecords reaches sandboxd as SB_MOVE_CARRIES_AUDIT_RECORDS,
// on a single node and on a cluster's workers; off, the chart sets nothing
// and sandboxd's default (off) stands. Set in worker.extraEnv as well, the
// install fails, as for every setting the audit block owns.
func TestChartMoveCarriesAuditRecords(t *testing.T) {
	helm := chartHelm(t)
	for name, base := range map[string][]string{"single": nil, "cluster": chartClusterFlags} {
		t.Run(name, func(t *testing.T) {
			off, err := renderChart(helm, base...)
			if err != nil {
				t.Fatal(err)
			}
			if _, set := workerEnv(t, off, "agent")["SB_MOVE_CARRIES_AUDIT_RECORDS"]; set {
				t.Fatal("the chart sets SB_MOVE_CARRIES_AUDIT_RECORDS by default")
			}
			on, err := renderChart(helm, append(slices.Clone(base), "--set", "audit.moveCarriesRecords=true")...)
			if err != nil {
				t.Fatal(err)
			}
			if v := workerEnv(t, on, "agent")["SB_MOVE_CARRIES_AUDIT_RECORDS"]; v != "true" {
				t.Fatalf("SB_MOVE_CARRIES_AUDIT_RECORDS = %q", v)
			}
			_, err = renderChart(helm, append(slices.Clone(base), "--set", "audit.moveCarriesRecords=true",
				"--set", "worker.extraEnv.SB_MOVE_CARRIES_AUDIT_RECORDS=true")...)
			if err == nil || !strings.Contains(err.Error(), "SB_MOVE_CARRIES_AUDIT_RECORDS is set twice") {
				t.Fatalf("a setting given twice: %v", err)
			}
		})
	}
}
