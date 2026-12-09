package daemon

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// renderedServers is the rendered AerolCluster's spec.servers.
func renderedServers(t *testing.T, rendered string) map[string]any {
	t.Helper()
	dec := yaml.NewDecoder(strings.NewReader(rendered))
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatal(err)
		}
		if doc["kind"] == "AerolCluster" {
			return dig(doc, "spec", "servers")
		}
	}
	t.Fatal("rendered no AerolCluster")
	return nil
}

// The one-click EKS stack's RaftLogDisk (packaging/eks/aerolvm-eks.yaml:
// its installer's /tmp/values.yaml, then /tmp/values-raft-log.yaml) asks
// the operator for a 40 GiB Raft log claim per server: in the stack's
// aerolvm-gp3 class by default, in aerolvm-io2 with io2. The data claim
// stays as it was. The stack's own values alone, as with RaftLogDisk
// Disabled, ask for none.
func TestChartEKSStackRaftLogValues(t *testing.T) {
	helm := chartHelm(t)
	files := eksStackValuesFiles(t)
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, name := range []string{"values.yaml", "values-raft-log.yaml"} {
		if _, ok := files[name]; !ok {
			t.Fatalf("the stack's installer writes no /tmp/%s", name)
		}
	}
	base := write("values.yaml", files["values.yaml"])
	gp3 := write("values-raft-log.yaml", files["values-raft-log.yaml"])
	io2 := write("values-raft-log-io2.yaml", strings.Replace(files["values-raft-log.yaml"], "storageClassName: aerolvm-gp3", "storageClassName: aerolvm-io2", 1))
	for _, tc := range []struct {
		name    string
		flags   []string
		wantLog string
	}{
		{"default gp3", []string{"-f", base, "-f", gp3}, "map[size:40Gi storageClassName:aerolvm-gp3]"},
		{"io2", []string{"-f", base, "-f", io2}, "map[size:40Gi storageClassName:aerolvm-io2]"},
		{"Disabled", []string{"-f", base}, "map[]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, tc.flags...)
			if err != nil {
				t.Fatal(err)
			}
			servers := renderedServers(t, out)
			if got := fmt.Sprint(dig(servers, "logStorage")); got != tc.wantLog {
				t.Errorf("the servers' logStorage is %s, want %s", got, tc.wantLog)
			}
			if got := fmt.Sprint(dig(servers, "storage")); got != "map[size:20Gi storageClassName:aerolvm-gp3]" {
				t.Errorf("the servers' data claim is %s, want the chart's 20Gi in aerolvm-gp3", got)
			}
		})
	}
}
