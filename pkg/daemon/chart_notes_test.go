package daemon

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// renderNotes renders the chart's NOTES.txt with args. helm template never
// prints NOTES.txt, and helm install --dry-run needs a cluster, so a copy
// of the chart carries the notes as a file and a ConfigMap template that
// renders it with tpl, in the chart's own template set.
func renderNotes(t *testing.T, helm string, args ...string) string {
	t.Helper()
	return renderNotesOf(t, helm, filepath.Join("..", "..", "charts", "aerolvm"), args...)
}

// renderNotesOf is renderNotes of the chart in src (chartOnACluster's copy).
func renderNotesOf(t *testing.T, helm, src string, args ...string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "aerolvm")
	if err := os.CopyFS(dir, os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	notes, err := os.ReadFile(filepath.Join(dir, "templates", "NOTES.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes-under-test.tmpl"), notes, 0o600); err != nil {
		t.Fatal(err)
	}
	wrapper := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: notes-under-test}\ndata:\n  notes: |\n{{ tpl (.Files.Get \"notes-under-test.tmpl\") . | indent 4 }}\n"
	if err := os.WriteFile(filepath.Join(dir, "templates", "zz-notes-under-test.yaml"), []byte(wrapper), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := renderChartDir(helm, dir, append(args, "--show-only", "templates/zz-notes-under-test.yaml")...)
	if err != nil {
		t.Fatal(err)
	}
	var cm struct {
		Data map[string]string `yaml:"data"`
	}
	if err := yaml.Unmarshal([]byte(out), &cm); err != nil {
		t.Fatalf("notes ConfigMap: %v\n%s", err, out)
	}
	return cm.Data["notes"]
}

// TestChartNotesMatchTheInstallMode: the notes a pod-mode cluster install
// prints say every AerolVM namespace enforces restricted (no privileged
// worker), and give the aerolvm k8s verify command, which checks pod mode's
// own walls there (M4 PR 12). The default cluster install keeps its text.
func TestChartNotesMatchTheInstallMode(t *testing.T) {
	helm := chartHelm(t)
	pod := renderNotes(t, helm, podClusterFlags...)
	for _, want := range []string{
		"This namespace and aerolvm-workers must enforce restricted Pod Security",
		"no AerolVM pod runs\nprivileged",
		"Sandbox pods run in aerolvm-sandboxes, which enforces baseline.",
		"aerolvm k8s verify --namespace aerolvm-system --worker-namespace aerolvm-workers",
		"section 12 for pod mode",
	} {
		if !strings.Contains(pod, want) {
			t.Errorf("pod-mode cluster notes lack %q:\n%s", want, pod)
		}
	}
	for _, bad := range []string{"run privileged in", "does not cover pod mode"} {
		if strings.Contains(pod, bad) {
			t.Errorf("pod-mode cluster notes say %q:\n%s", bad, pod)
		}
	}

	def := renderNotes(t, helm, chartClusterFlags...)
	for _, want := range []string{"Worker pods run privileged in\naerolvm-workers", "aerolvm k8s verify --namespace aerolvm-system --worker-namespace aerolvm-workers"} {
		if !strings.Contains(def, want) {
			t.Errorf("default cluster notes lack %q:\n%s", want, def)
		}
	}

	// Single mode: no privilege, and an upgrade moves the egress gateway
	// with sandboxd (both run its image), never sandboxd alone.
	single := renderNotes(t, helm, "--set", "install.mode=pod", "--set", "podMode.networkPolicyEnforced=true")
	if !strings.Contains(single, "(pod mode)") || strings.Contains(single, "privileged") ||
		!strings.Contains(single, "set image pod/t-0 agent=<image> egress=<image>") ||
		!strings.Contains(single, "aerolvm k8s verify --namespace ") {
		t.Errorf("single-mode pod-mode notes:\n%s", single)
	}
}

// With confidential sandboxes on and no audit export that leaves the nodes,
// the notes warn that a worker's audit records go with its pod. A warning,
// never a failure: each of these installs still renders.
func TestChartNotesWarnWhenConfidentialWorkersKeepAuditRecordsAlone(t *testing.T) {
	helm := chartHelm(t)
	const warning = "Warning: confidential sandboxes are on, and no audit export is set"
	const key = "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	nitroConfidential := []string{"--set", "worker.firecracker.enabled=true", "--set", "worker.firecracker.backend=nitro",
		"--set", "worker.firecracker.nitroMode=confidential"}
	cluster := append(slices.Clone(chartClusterFlags), "--set", "cluster.workerPools[0].machine.allocatableMemoryMiB=20000")
	with := func(base []string, more ...string) []string { return append(slices.Clone(base), more...) }
	for _, tc := range []struct {
		name  string
		flags []string
		warn  bool
	}{
		{name: "cluster, Nitro confidential, no export", flags: with(cluster, nitroConfidential...), warn: true},
		{name: "cluster, Nitro confidential, an s3 export",
			flags: with(with(cluster, nitroConfidential...), "--set", "audit.export.backend=s3", "--set", "audit.export.s3.bucket=audit")},
		{name: "cluster, Nitro confidential, a webhook export",
			flags: with(with(cluster, nitroConfidential...), "--set", "audit.export.backend=webhook", "--set", "audit.export.webhook.url=https://audit.example")},
		{name: "cluster, a KMS key in worker.extraEnv, no export",
			flags: with(cluster, "--set", "cloudIdentity.issuerURL=https://api.example.test", "--set", "worker.extraEnv.SB_CONFIDENTIAL_KMS_KEY_ARN="+key), warn: true},
		{name: "cluster, an export through worker.extraEnv",
			flags: with(with(cluster, nitroConfidential...), "--set", "worker.extraEnv.SB_SECRET_AUDIT_EXPORT_URL=https://audit.example")},
		{name: "cluster, a stdout export keeps records on the node",
			flags: with(with(cluster, nitroConfidential...), "--set", "worker.extraEnv.SB_AUDIT_EXPORT_BACKEND=stdout"), warn: true},
		{name: "cluster, Nitro direct", flags: with(cluster, "--set", "worker.firecracker.enabled=true", "--set", "worker.firecracker.backend=nitro")},
		{name: "cluster, no confidential settings", flags: cluster},
		{name: "single, Nitro confidential on the emptyDir state volume", flags: nitroConfidential, warn: true},
		{name: "single, Nitro confidential on a volume that outlives the pod",
			flags: with(nitroConfidential, "--set", "worker.stateVolume.emptyDir=null", "--set", "worker.stateVolume.persistentVolumeClaim.claimName=state")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := renderChart(helm, tc.flags...); err != nil {
				t.Fatalf("the install no longer renders: %v", err)
			}
			notes := renderNotes(t, helm, tc.flags...)
			if got := strings.Contains(notes, warning); got != tc.warn {
				t.Fatalf("warning shown %v, want %v:\n%s", got, tc.warn, notes)
			}
			if tc.warn && !strings.Contains(notes, "set\naudit.export.backend to s3 or webhook.") {
				t.Fatalf("the warning does not say how to keep the records:\n%s", notes)
			}
			if tc.warn && (!strings.Contains(notes, "A move carries a sandbox's\nattestation, token and secret records to its new worker") ||
				!strings.Contains(notes, "such as egress and API calls")) {
				t.Fatalf("the warning does not say what a move carries and what still needs an export:\n%s", notes)
			}
		})
	}
}

// The notes say who writes the edge's two records (edge.records, ER15),
// where the operator reports them, and, with acme-dns, what the
// certificate waits for. Manual records keep their words.
func TestChartNotesNameWhoWritesTheEdgeRecords(t *testing.T) {
	helm := chartHelm(t)
	edge := []string{"--set", "edge.enabled=true", "--set", "edge.domain=aerolvm.test", "--set", "edge.certManager.issuerRef.name=ci"}
	with := func(base []string, more ...string) []string { return append(slices.Clone(base), more...) }
	cluster := with(chartClusterFlags, edge...)
	acme := with(chartClusterFlags, "--set", "edge.enabled=true", "--set", "edge.domain=aerolvm.test",
		"--set", "edge.acmeDNS.host=https://auth.acme-dns.example", "--set", "edge.acmeDNS.loginSecret=acme-login")
	for _, tc := range []struct {
		name  string
		flags []string
		want  []string
		not   []string
	}{
		{name: "cluster, manual", flags: cluster,
			want: []string{"2. Point aerolvm.test and *.aerolvm.test at the gateways' Service:\n\n   kubectl -n aerolvm-system get svc aerolvm-gateway",
				"EdgeDNS condition says which one to fix", "describe aerolcluster aerolvm"},
			not: []string{"ExternalDNS", "acme-dns"}},
		{name: "cluster, ExternalDNS", flags: with(cluster, "--set", "edge.records=externalDNS"),
			want: []string{"2. ExternalDNS writes aerolvm.test and *.aerolvm.test from the annotation on the gateways' Service:\n\n   kubectl"}},
		{name: "cluster, Aerol", flags: with(cluster, "--set", "edge.records=aerol"),
			want: []string{"2. Aerol writes aerolvm.test and *.aerolvm.test once the gateways' Service has its address:"}},
		{name: "cluster, acme-dns", flags: with(acme, "--set", "edge.records=aerol"),
			want: []string{"It waits for the Secret\n   acme-login", "a CNAME from _acme-challenge.aerolvm.test to that fulldomain."}},
		{name: "single, manual", flags: edge,
			want: []string{"2. Point aerolvm.test and *.aerolvm.test at the edge Service's address:\n\n   kubectl"}},
		{name: "single, ExternalDNS", flags: with(edge, "--set", "edge.records=externalDNS"),
			want: []string{"2. ExternalDNS writes aerolvm.test and *.aerolvm.test from the annotation on the edge Service:\n\n   kubectl"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			notes := renderNotes(t, helm, tc.flags...)
			for _, want := range tc.want {
				if !strings.Contains(notes, want) {
					t.Errorf("notes lack %q:\n%s", want, notes)
				}
			}
			for _, bad := range tc.not {
				if strings.Contains(notes, bad) {
					t.Errorf("notes say %q:\n%s", bad, notes)
				}
			}
		})
	}
}

// An upgrade with the edge on says that pods an older chart made keep
// Caddy's admin API on loopback until they are made again (the chart makes
// no pod again), and how each kind of pod is. A new install, or one with
// no edge, says nothing of it.
func TestChartNotesSayOlderPodsKeepTheAdminPort(t *testing.T) {
	helm := chartHelm(t)
	edge := []string{"--set", "edge.enabled=true", "--set", "edge.domain=aerolvm.test", "--set", "edge.certManager.issuerRef.name=ci"}
	with := func(base []string, more ...string) []string { return append(slices.Clone(base), more...) }
	const said = "A pod an older chart made keeps it on 127.0.0.1:2019,\nand keeps working, until the pod is made again:"
	for _, tc := range []struct {
		name  string
		flags []string
		want  string
	}{
		{name: "single upgrade", flags: with(edge, "--is-upgrade"), want: " the worker pod when you delete it,\nwhich ends every sandbox on it."},
		{name: "cluster upgrade", flags: with(chartClusterFlags, with(edge, "--is-upgrade")...), want: " a gateway or server pod when you\nreplace it, a worker when its machine is replaced (kubectl cordon <node>)."},
		{name: "single install", flags: edge},
		{name: "cluster install", flags: with(chartClusterFlags, edge...)},
		{name: "single upgrade, no edge", flags: []string{"--is-upgrade"}},
		{name: "cluster upgrade, no edge", flags: with(chartClusterFlags, "--is-upgrade")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			notes := renderNotes(t, helm, tc.flags...)
			if tc.want == "" {
				if strings.Contains(notes, "127.0.0.1:2019") {
					t.Errorf("the notes speak of the admin port:\n%s", notes)
				}
				return
			}
			if !strings.Contains(notes, said+tc.want) {
				t.Errorf("the notes do not say %q:\n%s", said+tc.want, notes)
			}
		})
	}
}
