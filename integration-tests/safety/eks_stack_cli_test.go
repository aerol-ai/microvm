package safety

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
