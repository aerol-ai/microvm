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

// A cell with no edge gets a private gateway Service, but an update of a
// cell whose Service is a load balancer already (made when the chart's
// default was one) keeps it, and its address: the stack does not ask for
// ClusterIP then, and the chart's lookup keeps the type.
func TestEKSStackManagedKeepsAGatewayLoadBalancer(t *testing.T) {
	for _, tc := range []struct {
		name, gwType string
		clusterIP    bool
	}{
		{"a first install", "", true},
		{"a private Service", "ClusterIP", true},
		{"a load balancer already", "LoadBalancer", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, _ := managedRun(t, eksManagedInstallerEnv(), map[string]string{"STUB_GATEWAY_TYPE": tc.gwType})
			if status, reason, _ := eksRunAnswer(run); status != "SUCCESS" {
				t.Fatalf("the installer answered %s %q\n%s", status, reason, run.output)
			}
			var install string
			for _, l := range strings.Split(run.log, "\n") {
				if strings.HasPrefix(l, "aerolvm k8s install ") {
					install = l
				}
			}
			if install == "" {
				t.Fatalf("no aerolvm k8s install in the log:\n%s", run.log)
			}
			if got := strings.Contains(install, "--gateway-service clusterip"); got != tc.clusterIP {
				t.Errorf("--gateway-service clusterip passed: %v, want %v: %s", got, tc.clusterIP, install)
			}
			if !tc.clusterIP && !strings.Contains(run.output, "it stays one, with its address") {
				t.Errorf("the build log does not say the load balancer stays:\n%s", run.output)
			}
		})
	}
}
