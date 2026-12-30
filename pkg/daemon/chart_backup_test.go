package daemon

import (
	"slices"
	"strings"
	"testing"
)

// backupFlags turn cluster.backup on with every setting it needs.
var backupFlags = []string{"--set", "cluster.backup.enabled=true", "--set", "cluster.backup.bucket=aerol-backups-eu-west-1",
	"--set", "cluster.backup.region=eu-west-1", "--set", "cluster.backup.kmsKeyID=arn:aws:kms:eu-west-1:111122223333:key/backup"}

// cluster.backup reaches the AerolCluster as spec.backup, with the
// ServiceAccount the chart makes for the job. Off, nothing of it renders.
// On a remote cell, or with a setting missing, the install fails.
func TestChartBackup(t *testing.T) {
	helm := chartHelm(t)
	out, err := renderChart(helm, append(slices.Clone(chartClusterFlags), backupFlags...)...)
	if err != nil {
		t.Fatal(err)
	}
	docs := chartDocs(t, out)
	var spec map[string]any
	for _, d := range docs {
		if d["kind"] == "AerolCluster" {
			spec = dig(d, "spec", "backup")
		}
	}
	want := map[string]any{"schedule": "0 * * * *", "bucket": "aerol-backups-eu-west-1", "region": "eu-west-1",
		"kmsKeyID": "arn:aws:kms:eu-west-1:111122223333:key/backup", "serviceAccount": "aerolvm-backup"}
	for k, v := range want {
		if spec[k] != v {
			t.Errorf("spec.backup.%s = %v, want %v", k, spec[k], v)
		}
	}
	if _, ok := spec["suspend"]; ok {
		t.Error("suspend rendered unset")
	}
	// The job's account holds no Kubernetes rights and mounts no token:
	// its AWS rights come from Pod Identity, by namespace and name.
	sa := chartObject(docs, "ServiceAccount", "aerolvm-backup")
	if sa == nil || sa["automountServiceAccountToken"] != false || dig(sa, "metadata")["namespace"] != "aerolvm-system" {
		t.Fatalf("ServiceAccount = %v", sa)
	}
	for _, kind := range []string{"RoleBinding", "ClusterRoleBinding"} {
		for _, b := range chartKinds(docs, kind) {
			subjects, _ := b["subjects"].([]any)
			for _, s := range subjects {
				if m, _ := s.(map[string]any); m["name"] == "aerolvm-backup" {
					t.Errorf("%s %v binds the backup ServiceAccount", kind, dig(b, "metadata")["name"])
				}
			}
		}
	}

	// Your own account, and suspended.
	out, err = renderChart(helm, append(slices.Clone(chartClusterFlags), append(slices.Clone(backupFlags),
		"--set", "cluster.backup.serviceAccount.create=false", "--set", "cluster.backup.serviceAccount.name=cell-writer",
		"--set", "cluster.backup.suspend=true", "--set", "cluster.backup.schedule=*/15 * * * *")...)...)
	if err != nil {
		t.Fatal(err)
	}
	docs = chartDocs(t, out)
	for _, d := range docs {
		if d["kind"] == "AerolCluster" {
			spec = dig(d, "spec", "backup")
		}
	}
	if spec["serviceAccount"] != "cell-writer" || spec["suspend"] != true || spec["schedule"] != "*/15 * * * *" {
		t.Fatalf("spec.backup = %v", spec)
	}
	if chartObject(docs, "ServiceAccount", "cell-writer") != nil || chartObject(docs, "ServiceAccount", "aerolvm-backup") != nil {
		t.Fatal("a ServiceAccount made with create=false")
	}

	// Off: nothing.
	out, err = renderChart(helm, chartClusterFlags...)
	if err != nil {
		t.Fatal(err)
	}
	docs = chartDocs(t, out)
	if chartObject(docs, "ServiceAccount", "aerolvm-backup") != nil {
		t.Fatal("the ServiceAccount rendered with backups off")
	}
	for _, d := range docs {
		if d["kind"] == "AerolCluster" && dig(d, "spec", "backup") != nil {
			t.Fatal("spec.backup rendered with backups off")
		}
	}

	for _, tc := range []struct {
		name  string
		flags []string
		want  string
	}{
		{"remote", append(slices.Clone(remoteCellFlags), backupFlags...), "cluster.backup is for a cell that runs its servers"},
		{"no bucket", append(slices.Clone(chartClusterFlags), "--set", "cluster.backup.enabled=true", "--set", "cluster.backup.region=r", "--set", "cluster.backup.kmsKeyID=k"), "cluster.backup.enabled needs cluster.backup.bucket"},
		{"no region", append(slices.Clone(chartClusterFlags), "--set", "cluster.backup.enabled=true", "--set", "cluster.backup.bucket=b", "--set", "cluster.backup.kmsKeyID=k"), "cluster.backup.enabled needs cluster.backup.region"},
		{"no key", append(slices.Clone(chartClusterFlags), "--set", "cluster.backup.enabled=true", "--set", "cluster.backup.bucket=b", "--set", "cluster.backup.region=r"), "cluster.backup.enabled needs cluster.backup.kmsKeyID"},
		{"no schedule", append(slices.Clone(chartClusterFlags), append(slices.Clone(backupFlags), "--set", "cluster.backup.schedule=")...), "cluster.backup.enabled needs cluster.backup.schedule"},
		{"key in another region", append(slices.Clone(chartClusterFlags), append(slices.Clone(backupFlags), "--set", "cluster.backup.kmsKeyID=arn:aws:kms:us-east-1:111122223333:key/backup")...),
			"cluster.backup.kmsKeyID is a key in us-east-1, but cluster.backup.region is eu-west-1"},
	} {
		if _, err := renderChart(helm, tc.flags...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}
