package daemon

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// cluster.servers.restoreFrom reaches the AerolCluster as written (the
// operator and its CRD check it), only when set, and never on a remote
// cell, whose servers run elsewhere.
func TestChartRestoreFrom(t *testing.T) {
	helm := chartHelm(t)
	sum := strings.Repeat("ab", 32)
	values := filepath.Join(t.TempDir(), "restore.yaml")
	body := "cluster:\n  servers:\n    restoreFrom:\n      id: r1\n      volume:\n        persistentVolumeClaim: {claimName: backups}\n" +
		"      file: server-0.tar.gz\n      sha256: " + sum + "\n      clusterID: sha256:" + strings.Repeat("0", 64) + "\n"
	if err := os.WriteFile(values, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := renderChart(helm, append(slices.Clone(chartClusterFlags), "-f", values)...)
	if err != nil {
		t.Fatal(err)
	}
	rf := dig(renderedServers(t, out), "restoreFrom")
	if rf["id"] != "r1" || rf["file"] != "server-0.tar.gz" || rf["sha256"] != sum || rf["clusterID"] != "sha256:"+strings.Repeat("0", 64) ||
		dig(rf, "volume", "persistentVolumeClaim")["claimName"] != "backups" {
		t.Fatalf("restoreFrom = %v", rf)
	}

	out, err = renderChart(helm, chartClusterFlags...)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := renderedServers(t, out)["restoreFrom"]; ok {
		t.Fatal("restoreFrom rendered with none set")
	}

	_, err = renderChart(helm, append(slices.Clone(remoteCellFlags), "-f", values)...)
	if err == nil || !strings.Contains(err.Error(), "cluster.servers.restoreFrom is for a cell that runs its servers") {
		t.Fatalf("a remote cell with restoreFrom: err = %v", err)
	}
}
