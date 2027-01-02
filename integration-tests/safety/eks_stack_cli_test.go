package safety

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// A managed stack installs its cell with the aerolvm CLI's k8s install
// --managed (cmd/aerolvm/k8s_install.go), the command every other
// Kubernetes uses. The stack tests run that real CLI against the stub
// kubectl and helm, so the EKS path tests the same code.

var eksRealCLIOnce struct {
	sync.Once
	path string
	err  error
}

// eksStubApproverChart is what the stub helm pull writes.
const eksStubApproverChart = "approver-policy stub chart\n"

// eksStubCertManagerDeploy is cert-manager's controller once its
// manifest is applied, as cert-manager's own manifest makes it: the
// cluster resource namespace is $(POD_NAMESPACE), from a fieldRef.
const eksStubCertManagerDeploy = `{"items":[{"metadata":{"namespace":"cert-manager","labels":{"app.kubernetes.io/version":"v1.21.3"}},"spec":{"template":{"spec":{"containers":[{
  "args":["--v=2","--cluster-resource-namespace=$(POD_NAMESPACE)","--leader-election-namespace=kube-system","--controllers=*,-certificaterequests-approver"],
  "env":[{"name":"POD_NAMESPACE","valueFrom":{"fieldRef":{"apiVersion":"v1","fieldPath":"metadata.namespace"}}}]}]}}}}]}`

// eksRealCLI builds the aerolvm CLI once for the run, with the stub
// cert-manager manifest's and approver-policy chart's checksums in place
// of the pinned ones, and no wait between its looks. A release build
// never sets these.
func eksRealCLI(t *testing.T) string {
	t.Helper()
	eksRealCLIOnce.Do(func() {
		root := repoRoot(t)
		dir, err := os.MkdirTemp("", "eks-cli-")
		if err != nil {
			eksRealCLIOnce.err = err
			return
		}
		manifest, err := os.ReadFile(filepath.Join(root, "integration-tests", "safety", "testdata", "eks_stack", "cert-manager-controller.yaml"))
		if err != nil {
			eksRealCLIOnce.err = err
			return
		}
		cm, ap := sha256.Sum256(manifest), sha256.Sum256([]byte(eksStubApproverChart))
		bin := filepath.Join(dir, "aerolvm")
		cmd := exec.Command("go", "build", "-o", bin, "-ldflags",
			fmt.Sprintf("-X main.k8sCertManagerSHA256=%s -X main.k8sApproverPolicySHA256=%s -X main.k8sInstallPoll=0s", hex.EncodeToString(cm[:]), hex.EncodeToString(ap[:])),
			"./cmd/aerolvm")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			eksRealCLIOnce.err = fmt.Errorf("go build ./cmd/aerolvm: %v\n%s", err, out)
			return
		}
		eksRealCLIOnce.path = bin
	})
	if eksRealCLIOnce.err != nil {
		t.Fatal(eksRealCLIOnce.err)
	}
	return eksRealCLIOnce.path
}

// #2799 changed how the managed install makes its root, in cmd/aerolvm,
// and broke four tests here unseen: installer_harness did not run for
// cmd/aerolvm. The CLI code these tests run or read must start the job:
// every file a test here reads by name, the install itself
// (k8s_install*.go), and each file it calls for the root, the cert-manager
// checks, and what managed_install.golden pins. The rest of cmd/aerolvm
// must not: go-tests covers it, and this job takes minutes.
func TestInstallerHarnessRunsForTheCLIItTests(t *testing.T) {
	root := repoRoot(t)
	filter := installerHarnessFilter(t)
	runs := func(p string) bool {
		return slices.ContainsFunc(filter, func(f string) bool { return pathFilterMatch(f, p) })
	}
	// What the tests read by name: filepath.Join or readRepoFile's
	// segments in Go, and the paths guard.sh's helpers (run by
	// fckind_guard_test) read.
	read := map[string]bool{}
	segs := regexp.MustCompile(`"cmd", "aerolvm"((?:, "[^"]+")+)`)
	quoted := regexp.MustCompile(`"([^"]+)"`)
	tests, err := filepath.Glob(filepath.Join(root, "integration-tests", "safety", "*_test.go"))
	if err != nil || len(tests) == 0 {
		t.Fatalf("no safety tests found: %v", err)
	}
	for _, f := range tests {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range segs.FindAllStringSubmatch(string(src), -1) {
			p := "cmd/aerolvm"
			for _, q := range quoted.FindAllStringSubmatch(m[1], -1) {
				p += "/" + q[1]
			}
			if !strings.Contains(p, "*") { // this test's own glob below
				read[p] = true
			}
		}
	}
	for _, l := range strings.Split(readRepoFile(t, "integration-tests", "k8s", "fckind", "guard.sh"), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		for _, p := range regexp.MustCompile(`cmd/aerolvm/[A-Za-z0-9_./-]+`).FindAllString(l, -1) {
			read[p] = true
		}
	}
	for _, want := range []string{"cmd/aerolvm/k8s_install_manifests.go", "cmd/aerolvm/testdata/k8s_install/k3s_dry_run.golden"} {
		if !read[want] {
			t.Errorf("the scan did not find %s, which the tests read", want)
		}
	}
	// The install itself, every file of it.
	install, err := filepath.Glob(filepath.Join(root, "cmd", "aerolvm", "k8s_install*.go"))
	if err != nil || len(install) < 4 {
		t.Fatalf("the install's files: %v %v", install, err)
	}
	var installSrc strings.Builder
	for _, f := range install {
		if !strings.HasSuffix(f, "_test.go") {
			read["cmd/aerolvm/"+filepath.Base(f)] = true
			installSrc.WriteString(readRepoFile(t, "cmd", "aerolvm", filepath.Base(f)))
		}
	}
	// The files the install calls into, each for one thing the stub runs
	// go through: the install must still call it (so a file that no longer
	// matters can leave the filter) and the file must declare it.
	for file, fn := range map[string]string{
		"k8s_root.go":      "makeRoot",                  // the root, created once (#2799)
		"k8s.go":           "k8sEnvFor",                 // the kubectl every call in the golden goes through
		"k8s_preflight.go": "k8sCertManagerApprovesAll", // cert-manager's own approval is off
		"k8s_uninstall.go": "k8sHasCRD",                 // the cert-manager and approver-policy CRDs
		"k8s_nodes.go":     "k8sReadNodes",              // the pool the values size
		"k8s_edge.go":      "k8sNodeServiceAccount",     // the node account the ring pod runs as
		"k8s_identity.go":  "planIdentity",              // the identity file (--identity-file, #2819)
	} {
		if !regexp.MustCompile(`(?m)^(func (\([^)]*\) )?` + fn + `[\[(]|var ` + fn + ` =)`).MatchString(readRepoFile(t, "cmd", "aerolvm", file)) {
			t.Errorf("cmd/aerolvm/%s no longer declares %s: find where it went, and put that file in the filter", file, fn)
		}
		if !regexp.MustCompile(`\b` + fn + `\(`).MatchString(installSrc.String()) {
			t.Errorf("the install (k8s_install*.go) no longer calls %s: if cmd/aerolvm/%s no longer matters to it, take it out of the filter", fn, file)
		}
		read["cmd/aerolvm/"+file] = true
	}
	// One step further: the identity file check runs sandboxd's rules,
	// copied into their own file.
	for file, via := range map[string][2]string{
		"k8s_identity_parse.go": {"k8s_identity.go", "k8sParseIdentityFile"},
	} {
		if !regexp.MustCompile(`(?m)^func ` + via[1] + `\(`).MatchString(readRepoFile(t, "cmd", "aerolvm", file)) {
			t.Errorf("cmd/aerolvm/%s no longer declares %s: find where it went, and put that file in the filter", file, via[1])
		}
		if !regexp.MustCompile(`\b` + via[1] + `\(`).MatchString(readRepoFile(t, "cmd", "aerolvm", via[0])) {
			t.Errorf("cmd/aerolvm/%s no longer calls %s: if cmd/aerolvm/%s no longer matters to the install, take it out of the filter", via[0], via[1], file)
		}
		read["cmd/aerolvm/"+file] = true
	}
	for p := range read {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(p))); err != nil {
			t.Errorf("%s: %v", p, err)
		}
		if !runs(p) {
			t.Errorf("%s is not in test.yml's installer_harness filter: a change to it alone would not run the tests that use it", p)
		}
	}
	// k8s_install*.go matches the install's own _test.go files too: cheap,
	// and they change with the code.
	for _, p := range []string{"cmd/aerolvm/shell.go", "cmd/aerolvm/upgrade.go", "cmd/aerolvm/k8s_probe.go"} {
		if runs(p) {
			t.Errorf("%s starts installer_harness, which does not test it: keep the filter to the CLI code it runs", p)
		}
	}
}

// eksCertRequests is cert-manager's CertificateRequests as kubectl get -o
// json lists them: each {name, the Certificate it is for, its verdict
// (Approved, Denied, or "" for none)}, made by cert-manager's account for
// a CA from the issuer the Certificate names.
func eksCertRequests(reqs ...[3]string) string {
	issuer := map[string]string{"aerolvm-root": "aerolvm-selfsigned", "aerolvm-data-plane-ca": "aerolvm-root"}
	items := []any{}
	for _, r := range reqs {
		status := map[string]any{}
		if r[2] != "" {
			status["conditions"] = []any{map[string]any{"type": r[2], "status": "True"}}
		}
		items = append(items, map[string]any{
			"metadata": map[string]any{"name": r[0], "annotations": map[string]any{"cert-manager.io/certificate-name": r[1]},
				"ownerReferences": []any{map[string]any{"kind": "Certificate", "name": r[1]}}},
			"spec": map[string]any{"username": "system:serviceaccount:cert-manager:cert-manager", "isCA": true,
				"issuerRef": map[string]any{"name": issuer[r[1]], "kind": "ClusterIssuer"}},
			"status": status,
		})
	}
	b, _ := json.Marshal(map[string]any{"items": items})
	return string(b)
}

var eksTestKeyOnce struct {
	sync.Once
	key ed25519.PrivateKey
	pem string
	dir string
}

func eksTestKey(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	eksTestKeyOnce.Do(func() {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			panic(err)
		}
		eksTestKeyOnce.key = priv
		eksTestKeyOnce.pem = strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
		if eksTestKeyOnce.dir, err = os.MkdirTemp("", "eks-sig-"); err != nil {
			panic(err)
		}
	})
	return eksTestKeyOnce.key, eksTestKeyOnce.pem
}

// eksTestReleaseKey puts the test's key in the installer script in place
// of the release keys, as a 14-space-indented block becomes in the
// script CodeBuild gets.
func eksTestReleaseKey(t *testing.T, script string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)\nRELEASE_PUBLIC_KEYS='(.*?)'\n`).FindStringSubmatchIndex(script)
	if m == nil {
		t.Fatal("the installer has no RELEASE_PUBLIC_KEYS")
	}
	_, key := eksTestKey(t)
	return script[:m[2]] + key + script[m[3]:]
}

// eksCLISignature is a file with the test key's signature over body, as a
// release's checksums.txt.sig holds it (base64).
func eksCLISignature(t *testing.T, body string) string {
	t.Helper()
	priv, _ := eksTestKey(t)
	sum := sha256.Sum256([]byte(body))
	p := filepath.Join(eksTestKeyOnce.dir, hex.EncodeToString(sum[:8])+".sig")
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(body)))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The keys a managed stack checks the CLI with are the ones every
// sandboxd has built in: one release key, one list.
func TestEKSStackReleaseKeysMatchTheNodes(t *testing.T) {
	m := regexp.MustCompile(`(?s)\nRELEASE_PUBLIC_KEYS='(.*?)'\n`).FindStringSubmatch(eksInstallerScript(t, eksStack(t)))
	if m == nil {
		t.Fatal("the installer has no RELEASE_PUBLIC_KEYS")
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "internal", "rootswap", "release-keys.pub"))
	if err != nil {
		t.Fatal(err)
	}
	got, want := publicKeyBlocks(t, []byte(m[1])), publicKeyBlocks(t, raw)
	if len(want) == 0 || !slices.Equal(got, want) {
		t.Fatalf("the stack's RELEASE_PUBLIC_KEYS = %q, internal/rootswap/release-keys.pub = %q", got, want)
	}
}

// A managed stack runs the whole install with the CLI it downloads, so it
// runs only a CLI whose checksums.txt a release key signed: a signature
// over something else, or none, stops it before the cluster is touched.
func TestEKSStackManagedChecksTheCLISignature(t *testing.T) {
	for _, tc := range []struct {
		name  string
		extra map[string]string
	}{
		{"a signature over another checksums.txt", map[string]string{"STUB_CLI_SIG": eksCLISignature(t, "0000 another\n")}},
		{"no signature", map[string]string{"STUB_NO_CLI_SIG": "1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, _ := managedRun(t, eksManagedInstallerEnv(), tc.extra)
			status, reason, _ := eksRunAnswer(run)
			if status != "FAILED" || !strings.Contains(reason, "checking that an AerolVM release key signed the CLI's checksums.txt") {
				t.Fatalf("the installer answered %s %q\n%s", status, reason, run.output)
			}
			for _, s := range []string{"aerolvm k8s", "aws eks update-kubeconfig", "kubectl "} {
				if strings.Contains(run.log, s) {
					t.Errorf("the installer ran %q with an unsigned CLI", s)
				}
			}
		})
	}
	// A default stack is not changed: it checks checksums.txt, as before.
	run := runEKSInstaller(t, eksInstallerScript(t, eksStack(t)), eksInstallerEnv(), eksChartValues(t), map[string]string{"STUB_NO_CLI_SIG": "1"})
	if status, reason, _ := eksRunAnswer(run); status != "SUCCESS" {
		t.Fatalf("a default stack answered %s %q", status, reason)
	}
}
