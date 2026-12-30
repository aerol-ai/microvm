package daemon

import (
	"slices"
	"strings"
	"testing"
)

// An issuer in an S3 bucket (cloudIdentity.issuerBucket), in a remote
// cell, whose signer gateways write the bucket: every node gets the bucket
// and the write role with the issuer. Values sandboxd would refuse at boot
// are refused at render, and so is a bucket that nothing would write.
func TestChartIssuerBucket(t *testing.T) {
	helm := chartHelm(t)
	const bucket = "aerolvm-issuer-0f1e2d3c"
	const issuer = "https://" + bucket + ".s3.eu-west-1.amazonaws.com"
	role := "arn:aws:iam::" + strings.Repeat("1", 12) + ":role/aerolvm-issuer-writer"
	with := func(extra ...string) []string {
		return append(slices.Clone(remoteCellFlags), extra...)
	}
	out, err := renderChart(helm, with("--set", "cloudIdentity.issuerURL="+issuer,
		"--set", "cloudIdentity.issuerBucket="+bucket, "--set", "cloudIdentity.issuerBucketRoleARN="+role)...)
	if err != nil {
		t.Fatal(err)
	}
	for where, env := range map[string]map[string]string{"gateway": controlEnv(t, out, "gateway"), "worker": workerEnv(t, out, "agent")} {
		if env["SB_IDENTITY_ISSUER_URL"] != issuer || env["SB_IDENTITY_ISSUER_BUCKET"] != bucket || env["SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN"] != role {
			t.Fatalf("the %s's env: issuer %q, bucket %q, role %q", where, env["SB_IDENTITY_ISSUER_URL"], env["SB_IDENTITY_ISSUER_BUCKET"], env["SB_IDENTITY_ISSUER_BUCKET_ROLE_ARN"])
		}
	}

	// Without a bucket nothing is set.
	out, err = renderChart(helm, with("--set", "cloudIdentity.issuerURL=https://api.example.test")...)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "SB_IDENTITY_ISSUER_BUCKET") {
		t.Fatal("a chart with no bucket sets SB_IDENTITY_ISSUER_BUCKET")
	}

	for _, tc := range []struct {
		name  string
		flags []string
		want  string
	}{
		{name: "a bucket the issuer does not name", flags: with("--set", "cloudIdentity.issuerURL=https://api.example.test",
			"--set", "cloudIdentity.issuerBucket="+bucket), want: "needs cloudIdentity.issuerURL set to the bucket's regional address"},
		{name: "a bucket with no issuer", flags: with("--set", "cloudIdentity.issuerBucket="+bucket),
			want: "needs cloudIdentity.issuerURL set to the bucket's regional address"},
		{name: "a dotted bucket", flags: with("--set", "cloudIdentity.issuerURL=https://a.b.s3.eu-west-1.amazonaws.com",
			"--set", "cloudIdentity.issuerBucket=a.b"), want: "is not an S3 bucket name with no dot"},
		{name: "a role with no bucket", flags: with("--set", "cloudIdentity.issuerURL="+issuer,
			"--set", "cloudIdentity.issuerBucketRoleARN="+role), want: "needs cloudIdentity.issuerBucket"},
		{name: "a role that is no role", flags: with("--set", "cloudIdentity.issuerURL="+issuer, "--set", "cloudIdentity.issuerBucket="+bucket,
			"--set", "cloudIdentity.issuerBucketRoleARN=arn:aws:iam::1:user/alice"), want: "is not an IAM role ARN"},
		{name: "the bucket in worker.extraEnv", flags: with("--set", "cloudIdentity.issuerURL="+issuer,
			"--set", "worker.extraEnv.SB_IDENTITY_ISSUER_BUCKET="+bucket), want: "worker.extraEnv.SB_IDENTITY_ISSUER_BUCKET"},
		// Only a remote cell's gateways write the bucket.
		{name: "a bucket in a cluster with its own orchestrator", flags: append(slices.Clone(chartClusterFlags),
			"--set", "cloudIdentity.issuerURL="+issuer, "--set", "cloudIdentity.issuerBucket="+bucket),
			want: "cloudIdentity.issuerBucket is for a remote cell (cluster.orchestrator.remote.apiURL) only"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := renderChart(helm, tc.flags...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("render: %v, want %q", err, tc.want)
			}
		})
	}
}
