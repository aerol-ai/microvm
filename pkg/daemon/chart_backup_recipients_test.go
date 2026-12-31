package daemon

import (
	"fmt"
	"slices"
	"testing"
)

// cluster.backup.recipients reach the AerolCluster as
// spec.backup.recipients, each name with its key, in order. None renders
// no recipients: backups stay plain.
func TestChartBackupRecipients(t *testing.T) {
	helm := chartHelm(t)
	const kms = "awskms:arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	flags := append(slices.Clone(chartClusterFlags), backupFlags...)
	flags = append(flags, "--set", "cluster.backup.recipients[0].name=customer", "--set", "cluster.backup.recipients[0].key=age1pq1qqqq",
		"--set", "cluster.backup.recipients[1].name=operator", "--set", "cluster.backup.recipients[1].key="+kms)
	out, err := renderChart(helm, flags...)
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	for _, d := range chartDocs(t, out) {
		if d["kind"] == "AerolCluster" {
			spec = dig(d, "spec", "backup")
		}
	}
	if got := fmt.Sprint(spec["recipients"]); got != "[map[key:age1pq1qqqq name:customer] map[key:"+kms+" name:operator]]" {
		t.Fatalf("spec.backup.recipients = %s", got)
	}

	out, err = renderChart(helm, append(slices.Clone(chartClusterFlags), backupFlags...)...)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range chartDocs(t, out) {
		if d["kind"] == "AerolCluster" {
			if _, ok := dig(d, "spec", "backup")["recipients"]; ok {
				t.Fatal("recipients rendered with none set")
			}
		}
	}
}
