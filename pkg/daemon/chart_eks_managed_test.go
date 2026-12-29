package daemon

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The one-click EKS stack's managed mode (packaging/eks/aerolvm-eks.yaml:
// its installer's /tmp/values.yaml, then /tmp/values-raft-log.yaml, then
// /tmp/values-managed.yaml) renders a remote cell the chart accepts: the
// enrollment token's Secret, the trial CAs, the data ring, and the IRSA
// role on exactly the accounts DataRingRole trusts. The release is
// aerolvm in aerolvm-system, as the installer installs it, so the
// accounts' names are the ones the role's trust names.
func TestChartEKSStackManagedValues(t *testing.T) {
	helm := chartHelm(t)
	files := eksStackValuesFiles(t)
	dir := t.TempDir()
	var flags []string
	for _, name := range []string{"values.yaml", "values-raft-log.yaml", "values-managed.yaml"} {
		body, ok := files[name]
		if !ok {
			t.Fatalf("the stack's installer writes no /tmp/%s", name)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		flags = append(flags, "-f", path)
	}
	cmd := exec.Command(helm, append([]string{"template", "aerolvm", filepath.Join("..", "..", "charts", "aerolvm"), "--namespace", "aerolvm-system"}, flags...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("the chart refuses the managed stack's values: %v: %s", err, stderr.String())
	}

	accounts := map[string]map[string]any{}
	var remote map[string]any
	dec := yaml.NewDecoder(strings.NewReader(stdout.String()))
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatal(err)
		}
		meta := dig(doc, "metadata")
		switch doc["kind"] {
		case "ServiceAccount":
			ns, _ := meta["namespace"].(string)
			name, _ := meta["name"].(string)
			accounts[ns+":"+name] = dig(meta, "annotations")
		case "AerolCluster":
			remote = dig(doc, "spec", "orchestrator", "remote")
		}
	}
	if remote == nil {
		t.Fatal("the managed stack's values render no remote cell")
	}
	for key, want := range map[string]string{
		"apiURL": "https://api.cell-1.example", "joinURL": "https://join.cell-1.example:443",
		"enrollURL": "https://enroll.link.example",
	} {
		if remote[key] != want {
			t.Errorf("spec.orchestrator.remote.%s = %v, want %s", key, remote[key], want)
		}
	}
	for path, want := range map[string]string{
		"enrollmentTokenSecret.name": "aerolvm-enrollment-token", "dataPlaneCASecret.name": "aerolvm-data-plane-ca-chain",
		"dataRing.wrappedKeySecret.name": "aerolvm-data-ring", "dataRing.keyStoreSecret.name": "aerolvm-key-store",
		"dataRing.provider": "awskms", "subCAIssuerRef.kind": "ClusterIssuer", "subCAIssuerRef.name": "aerolvm-root",
	} {
		keys := strings.Split(path, ".")
		if got := dig(remote, keys[:len(keys)-1]...)[keys[len(keys)-1]]; got != want {
			t.Errorf("spec.orchestrator.remote.%s = %v, want %s", path, got, want)
		}
	}

	// DataRingRole's trust, read from the template: each account it names
	// must exist and carry the role. (The chart puts the same annotations
	// on the node account in aerolvm-system too, where a remote cell runs
	// no node: the role does not trust it, so it gets nothing.)
	raw, err := os.ReadFile(filepath.Join("..", "..", "packaging", "eks", "aerolvm-eks.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	trusted := regexp.MustCompile(`"system:serviceaccount:([a-z0-9-]+:[a-z0-9-]+)"`).FindAllStringSubmatch(string(raw), -1)
	if len(trusted) != 2 {
		t.Fatalf("DataRingRole's trust names %d accounts, want the nodes' and the gateways'", len(trusted))
	}
	const role = "arn:aws:iam::ACCOUNT:role/aerolvm-DataRingRole"
	for _, m := range trusted {
		ann, ok := accounts[m[1]]
		if !ok {
			t.Errorf("DataRingRole trusts %s, which the chart does not make", m[1])
			continue
		}
		if ann["eks.amazonaws.com/role-arn"] != role {
			t.Errorf("%s has no eks.amazonaws.com/role-arn %s: its pods cannot reach the data ring's key", m[1], role)
		}
	}
}
