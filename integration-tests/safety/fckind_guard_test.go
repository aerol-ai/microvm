package safety

import (
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The live proof of the guard (fckind's guard proof, k8s/fckind/guard.sh)
// takes every object from aerolvm k8s install --managed's dry run on the
// kind cluster. Its helpers must cut them out of a real plan: here the
// plan the CLI's own golden pins (cmd/aerolvm/testdata/k8s_install), and
// the CLI's pins out of its source. guard_installer must still give
// exactly INSTALLER_SCRIPT, as CodeBuild gets it.
func TestFCKindGuardCutsTheInstallsObjects(t *testing.T) {
	root := repoRoot(t)
	run := func(script string, args ...string) string {
		t.Helper()
		cmd := exec.Command("bash", append([]string{"-c", `say() { :; }; . "$0"; ` + script, filepath.Join(root, "integration-tests", "k8s", "fckind", "guard.sh")}, args...)...)
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
		return string(out)
	}
	stack := filepath.Join(root, "packaging", "eks", "aerolvm-eks.yaml")
	want := eksInstallerScript(t, eksStack(t))
	if got := run(`guard_installer "$1"`, stack); strings.TrimRight(got, "\n") != strings.TrimRight(want, "\n") {
		t.Fatalf("guard_installer does not cut INSTALLER_SCRIPT as CodeBuild gets it:\n%s", lineDiff(want, got))
	}
	plan := filepath.Join(root, "cmd", "aerolvm", "testdata", "k8s_install", "k3s_dry_run.golden")
	policies := yamlDocs(t, run(`guard_block "$1" 'kind: CertificateRequestPolicy'`, plan))
	var names []string
	for _, d := range policies {
		if d != nil && d["kind"] == "CertificateRequestPolicy" {
			names = append(names, guardStr(d, "metadata", "name"))
		}
	}
	if strings.Join(names, ",") != "aerolvm-operator-sub-ca,aerolvm-nodes,aerolvm-operator-webhook-ca,aerolvm-operator-webhook" {
		t.Errorf("guard_block cut the policies %v", names)
	}
	// The CA issuers (#2799): ClusterIssuer aerolvm-root on the Secret the
	// CLI makes, and the data-plane CA under it. No SelfSigned issuer and
	// no root Certificate: the CLI makes the root itself, so the guard
	// proof makes one as it does (guard_root).
	cas := run(`guard_block "$1" 'kind: ClusterIssuer'`, plan)
	for _, w := range []string{"metadata: { name: aerolvm-root }\nspec: { ca: { secretName: aerolvm-root-ca } }", "metadata: { name: aerolvm-data-plane-ca, namespace: cert-manager }", "metadata: { name: aerolvm-data-plane-ca }"} {
		if !strings.Contains(cas, w) {
			t.Errorf("guard_block cut CAs without %q:\n%s", w, cas)
		}
	}
	for _, no := range []string{"aerolvm-selfsigned", "selfSigned", "metadata: { name: aerolvm-root, namespace: cert-manager }"} {
		if strings.Contains(cas, no) {
			t.Errorf("guard_block cut CAs with %q, which the install no longer makes:\n%s", no, cas)
		}
	}
	// guard_root makes the root as the CLI does: P-384, path length 1, and
	// the label the install writes, whose name and value are the CLI's own
	// (k8sRootLabel, k8sRootOwn), which root renew wants (#2807).
	src0 := readRepoFile(t, "integration-tests", "k8s", "fckind", "guard.sh")
	rootSrc := readRepoFile(t, "cmd", "aerolvm", "k8s_root.go")
	label := regexp.MustCompile(`(?m)^\s*k8sRootLabel\s*=\s*"([^"]+)"`).FindStringSubmatch(rootSrc)
	own := regexp.MustCompile(`(?m)^\s*k8sRootOwn\s*=\s*"([^"]+)"`).FindStringSubmatch(rootSrc)
	if label == nil || own == nil {
		t.Fatalf("k8s_root.go has no k8sRootLabel (%v) or k8sRootOwn (%v)", label, own)
	}
	for _, w := range []string{"secp384r1", "pathlen:1", "create secret generic aerolvm-root-ca", "--type=kubernetes.io/tls",
		"kubectl label --local -f - " + label[1] + "=" + own[1] + " ", "kubectl create -f -"} {
		if !strings.Contains(src0, w) {
			t.Errorf("guard.sh does not make the root as the CLI does: no %q", w)
		}
	}
	if strings.Contains(cas, "CertificateRequestPolicy") || strings.Contains(cas, "EOF") {
		t.Errorf("guard_block cut more than the CAs:\n%s", cas)
	}
	values := yamlDocs(t, run(`guard_file "$1" '<work>/values-approver-policy.yaml'`, plan))
	if len(values) != 1 || len(guardStrs(values[0], "app", "approveSignerNames")) != 4 || guardStr(values[0], "image", "digest") == "" {
		t.Errorf("guard_file cut approver-policy's values %v", values)
	}
	for _, name := range []string{"k8sCertManagerVersion", "k8sApproverPolicyVersion", "k8sApproverPolicySHA256", "k8sApproverPolicyImageDigest"} {
		if got := strings.TrimSpace(run(`guard_pin "$1"`, name)); got == "" || got != guardPin(t, name) {
			t.Errorf("guard_pin %s gave %q, want %q", name, got, guardPin(t, name))
		}
	}
	// guard_plan builds this tree's CLI and asks for the plan on the kind
	// cluster: the flags it gives are the CLI's own.
	src := readRepoFile(t, "integration-tests", "k8s", "fckind", "guard.sh")
	for _, flag := range []string{"--managed", "--dry-run", "--kube-context kind-guard", "--work-dir /root/guard-install", "--key-store awskms", "--no-preflight"} {
		if !strings.Contains(src, flag) {
			t.Errorf("guard_plan does not run the install with %s", flag)
		}
	}
}
