// Offline test for cluster.sh down's leftover cleanup (remove_leftovers)
// against a fake aws. Nothing reaches AWS.
//
// Runs in the normal `go test ./...` / `make test` flow (no build tag).
package safety

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeAWSLeftovers answers the reads cluster.sh down's leftover cleanup
// makes. A filtered EC2 list of volumes or network interfaces leaves out
// what is managed unless the call asks (--include-managed-resources).
// FAKE_CLI sets aws --version (default 2.34.35). FAKE_FAIL names a
// describe call that should fail.
const fakeAWSLeftovers = `#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
open(os.environ["FAKE_LOG"], "a").write(" ".join(args) + "\n")
opts, pos, i = {}, [], 0
while i < len(args):
    a = args[i]
    if a.startswith("--"):
        vals, i = [], i + 1
        many = a in ("--filters",)
        while i < len(args) and not args[i].startswith("--") and (many or not vals):
            vals.append(args[i]); i += 1
        opts[a] = vals
    else:
        pos.append(a); i += 1
if "--version" in opts:
    print(os.environ.get("FAKE_CLI", "aws-cli/2.34.35 Python/3.13.11 Linux/6.8 exe/x86_64"))
    sys.exit(0)
W = json.load(open(os.environ["FAKE_WORLD"]))
svc, op = (pos + ["", ""])[:2]
filt = {}
for f in opts.get("--filters", []):
    name, _, vals = f.partition(",Values=")
    filt[name.replace("Name=", "")] = vals.split(",")
asks = "--include-managed-resources" in opts
def visible(things):
    return [t for t in things if asks or not t.get("managed")]
def tagged(things):
    out = []
    for t in things:
        ok = all(t.get("tags", {}).get(k[4:]) in v for k, v in filt.items() if k.startswith("tag:"))
        if "status" in filt and t.get("status", "available") not in filt["status"]:
            ok = False
        if ok: out.append(t)
    return out
fail = os.environ.get("FAKE_FAIL", "")
if fail and fail in " ".join(args):
    sys.stderr.write("An error occurred (RequestLimitExceeded)\n")
    sys.exit(254)
G = lambda k: W.get(k, [])
if svc == "sts":
    print("123456789012")
elif (svc, op) == ("ec2", "describe-network-interfaces"):
    print(json.dumps([{"id": t["id"], "managed": t.get("managed")} for t in tagged(visible(G("enis")))]))
elif (svc, op) == ("ec2", "describe-volumes"):
    print("\t".join(t["id"] for t in tagged(visible(G("volumes")))) or "None")
elif (svc, op) == ("elbv2", "describe-target-groups"):
    print("")
elif (svc, op) == ("ec2", "describe-instances"):
    print("\t".join(G("karpenter_machines")))
elif (svc, op) == ("ec2", "describe-security-groups"):
    print("")
elif (svc, op) == ("iam", "list-instance-profiles-for-role"):
    print("\t".join(G("profiles")))
elif op and op.startswith("describe-"):
    print("[]")
`

func clusterDownLeftovers(t *testing.T, world map[string]any, extra ...string) (string, string, error) {
	t.Helper()
	tfvars := `{"name": "m4t-1", "ttl": "2026-12-31T00:00:00Z", "karpenter": false, "auto_mode": true}`
	if world["karpenter"] == true {
		tfvars = `{"name": "m4t-1", "ttl": "2026-12-31T00:00:00Z", "karpenter": true, "auto_mode": false}`
	}
	needTools(t, "python3", "jq")
	root := t.TempDir()
	for _, f := range []string{"k8s/cluster.sh", "k8s/helm-fetch.sh", "lib/common.sh", "lib/stage.sh"} {
		raw, err := os.ReadFile(filepath.Join(integrationDir(t), f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, f)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, f), raw, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	state := filepath.Join(root, "k8s", ".state", "m4t-1")
	if err := os.MkdirAll(state, 0o755); err != nil {
		t.Fatal(err)
	}
	for f, body := range map[string]string{
		"terraform.tfstate": "{}",
		"run.tfvars.json":   tfvars,
	} {
		if err := os.WriteFile(filepath.Join(state, f), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	raw, err := json.Marshal(world)
	if err != nil {
		t.Fatal(err)
	}
	worldFile, log := filepath.Join(dir, "world.json"), filepath.Join(dir, "calls.log")
	if err := os.WriteFile(worldFile, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "aws"), []byte(fakeAWSLeftovers), 0o755); err != nil {
		t.Fatal(err)
	}
	// FAKE_DESTROY_FAILS_ONCE fails the first whole destroy (no -target), as a
	// leftover that holds the VPC does.
	tf := `#!/bin/sh
case "$*" in *output*region*) echo us-east-1 ;; esac
case "$*" in
  *destroy*-target*) ;;
  *destroy*)
    echo "terraform destroy" >> "$FAKE_LOG"
    if [ -n "$FAKE_DESTROY_FAILS_ONCE" ] && [ ! -e "$FAKE_LOG.once" ]; then : > "$FAKE_LOG.once"; exit 1; fi ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(bin, "terraform"), []byte(tf), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", filepath.Join(root, "k8s", "cluster.sh"), "down", "m4t-1")
	cmd.Env = append(cleanEnviron(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FAKE_WORLD="+worldFile, "FAKE_LOG="+log)
	cmd.Env = append(cmd.Env, extra...)
	out, err := cmd.CombinedOutput()
	return string(out), readLog(t, log), err
}

func leftoverWorld() map[string]any {
	type thing = map[string]any
	return map[string]any{
		"enis": []thing{
			{"id": "eni-managed", "managed": true, "status": "available",
				"tags": map[string]string{"eks:eks-cluster-name": "m4t-1"}},
			{"id": "eni-plain", "status": "available",
				"tags": map[string]string{"eks:eks-cluster-name": "m4t-1"}},
			{"id": "eni-keep-in-use", "status": "in-use",
				"tags": map[string]string{"eks:eks-cluster-name": "m4t-1"}},
			{"id": "eni-keep-other-cluster", "status": "available",
				"tags": map[string]string{"eks:eks-cluster-name": "m4t-2"}},
		},
		"volumes": []thing{
			{"id": "vol-managed", "managed": true, "status": "available",
				"tags": map[string]string{"aerol:run": "m4t-1", "aerol:ttl": "2026-12-31T00:00:00Z", "aerol:purpose": "k8s-phase0"}},
			{"id": "vol-plain", "status": "available",
				"tags": map[string]string{"aerol:run": "m4t-1", "aerol:ttl": "2026-12-31T00:00:00Z", "aerol:purpose": "k8s-phase0"}},
			{"id": "vol-keep-in-use", "status": "in-use",
				"tags": map[string]string{"aerol:run": "m4t-1", "aerol:ttl": "2026-12-31T00:00:00Z", "aerol:purpose": "k8s-phase0"}},
			// Another run of the same name: reap.sh's to judge.
			{"id": "vol-keep-other-ttl", "status": "available",
				"tags": map[string]string{"aerol:run": "m4t-1", "aerol:ttl": "2027-01-31T00:00:00Z", "aerol:purpose": "k8s-phase0"}},
			{"id": "vol-keep-other-run", "status": "available",
				"tags": map[string]string{"aerol:run": "m4t-2", "aerol:ttl": "2026-12-31T00:00:00Z", "aerol:purpose": "k8s-phase0"}},
			{"id": "vol-keep-other-purpose", "status": "available",
				"tags": map[string]string{"aerol:run": "m4t-1", "aerol:ttl": "2026-12-31T00:00:00Z", "aerol:purpose": "other"}},
		},
	}
}

// deletedManaged reports whether a delete call named id.
func deletedManaged(calls, id string) bool {
	for _, l := range strings.Split(calls, "\n") {
		if strings.Contains(l, id) && (strings.Contains(l, "delete-volume") || strings.Contains(l, "delete-network-interface")) {
			return true
		}
	}
	return false
}

// EKS Auto Mode's disks and network interfaces are EC2-managed: leftover
// cleanup asks for them on a new enough CLI, reports a managed
// interface without deleting it, and tries every volume, since a managed one
// can outlive its cluster. An older CLI
// omits the flag so unmanaged cleanup still runs. A failed list is reported
// and down still goes on.
func TestClusterDownLeftoversSkipManagedEC2Resources(t *testing.T) {
	world := leftoverWorld()

	out, calls, err := clusterDownLeftovers(t, world)
	if err != nil {
		t.Fatalf("cluster.sh down: %v\n%s", err, out)
	}
	for _, want := range []string{
		"down: keeping network interface eni-managed: EC2 manages it",
		// EKS does not delete Auto Mode's volumes: a managed one is tried.
		"down: removed a volume the run's claims left: vol-managed",
		"down: removed a network interface the cluster's network left behind (eks:eks-cluster-name): eni-plain",
		"down: removed a volume the run's claims left: vol-plain",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("cluster.sh down did not say %q:\n%s", want, out)
		}
	}
	for _, want := range []string{
		"ec2 describe-network-interfaces --include-managed-resources --region",
		"ec2 describe-volumes --include-managed-resources --region",
		"ec2 delete-network-interface --region us-east-1 --network-interface-id eni-plain",
		"ec2 delete-volume --region us-east-1 --volume-id vol-plain",
		"ec2 delete-volume --region us-east-1 --volume-id vol-managed",
		// The fake does not run --query: the field asked for is checked here.
		"{id: NetworkInterfaceId, managed: Operator.Managed}",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("cluster.sh down did not call %q\n%s", want, calls)
		}
	}
	for _, id := range []string{"eni-keep-in-use", "eni-keep-other-cluster", "vol-keep-in-use",
		"vol-keep-other-ttl", "vol-keep-other-run", "vol-keep-other-purpose"} {
		if deletedManaged(calls, id) {
			t.Errorf("cluster.sh down removed %s, which is in use or not this run's:\n%s", id, calls)
		}
	}
	if deletedManaged(calls, "eni-managed") {
		t.Errorf("cluster.sh down tried to remove a managed interface:\n%s", calls)
	}

	out, calls, err = clusterDownLeftovers(t, world, "FAKE_CLI=aws-cli/2.34.34 Python/3.13.11 Linux/6.8 exe/x86_64")
	if err != nil {
		t.Fatalf("older CLI cluster.sh down: %v\n%s", err, out)
	}
	if !strings.Contains(out, "needs AWS CLI 2.34.35 or newer") {
		t.Errorf("cluster.sh down did not say an older CLI may hide managed leftovers:\n%s", out)
	}
	if strings.Contains(calls, "--include-managed-resources") {
		t.Errorf("an older CLI must not get --include-managed-resources:\n%s", calls)
	}
	for _, want := range []string{
		"ec2 delete-network-interface --region us-east-1 --network-interface-id eni-plain",
		"ec2 delete-volume --region us-east-1 --volume-id vol-plain",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("older CLI lost unmanaged cleanup %q\n%s", want, calls)
		}
	}
	for _, id := range []string{"eni-managed", "vol-managed"} {
		if strings.Contains(out, id) {
			t.Errorf("older CLI must not see managed %s:\n%s", id, out)
		}
		if deletedManaged(calls, id) {
			t.Errorf("older CLI tried to remove managed %s:\n%s", id, calls)
		}
	}

	out, calls, err = clusterDownLeftovers(t, world, "FAKE_FAIL=describe-volumes")
	if err != nil {
		t.Fatalf("failed volume list stopped down: %v\n%s", err, out)
	}
	if !strings.Contains(out, "listing leftover volumes failed") {
		t.Errorf("a failed volume list was not reported:\n%s", out)
	}
	if !strings.Contains(calls, "ec2 delete-network-interface --region us-east-1 --network-interface-id eni-plain") {
		t.Errorf("a failed volume list stopped leftover network interface cleanup:\n%s", calls)
	}
	if strings.Contains(calls, "ec2 delete-volume --region us-east-1 --volume-id vol-plain") {
		t.Errorf("a failed volume list still deleted a volume:\n%s", calls)
	}

	out, _, err = clusterDownLeftovers(t, world, "FAKE_FAIL=delete-volume")
	if err != nil {
		t.Fatalf("a refused volume delete stopped down: %v\n%s", err, out)
	}
	if !strings.Contains(out, "could not remove volume vol-managed") {
		t.Errorf("a refused volume delete was not reported:\n%s", out)
	}

	out, calls, err = clusterDownLeftovers(t, world, "FAKE_FAIL=describe-network-interfaces")
	if err != nil {
		t.Fatalf("failed network interface list stopped down: %v\n%s", err, out)
	}
	if !strings.Contains(out, "listing leftover network interfaces") {
		t.Errorf("a failed network interface list was not reported:\n%s", out)
	}
	if !strings.Contains(calls, "ec2 delete-volume --region us-east-1 --volume-id vol-plain") {
		t.Errorf("a failed network interface list stopped leftover volume cleanup:\n%s", calls)
	}
}

// After a failed destroy, down removes leftovers again and destroys once
// more. An instance profile IAM will not let go must not stop that.
func TestClusterDownRetriesTheDestroyPastAStuckProfile(t *testing.T) {
	world := leftoverWorld()
	world["profiles"] = []string{"stuck-profile"}
	out, calls, err := clusterDownLeftovers(t, world, "FAKE_DESTROY_FAILS_ONCE=1", "FAKE_FAIL=remove-role-from-instance-profile")
	if err != nil {
		t.Fatalf("a stuck instance profile stopped down: %v\n%s", err, out)
	}
	if !strings.Contains(calls, "remove-role-from-instance-profile --instance-profile-name stuck-profile") {
		t.Errorf("down never tried the instance profile:\n%s", calls)
	}
	if n := strings.Count(calls, "terraform destroy"); n != 2 {
		t.Errorf("down ran %d whole destroys, want 2:\n%s", n, calls)
	}
}

// On a Karpenter run, down first ends the machines Karpenter left. When it
// cannot list them, the destroy still runs, or the cluster keeps billing.
func TestClusterDownGoesOnWhenKarpentersMachinesCannotBeListed(t *testing.T) {
	world := leftoverWorld()
	world["karpenter"] = true
	world["karpenter_machines"] = []string{"i-left"}

	out, calls, err := clusterDownLeftovers(t, world)
	if err != nil || !strings.Contains(calls, "ec2 terminate-instances --region us-east-1 --instance-ids i-left") {
		t.Fatalf("down did not end Karpenter's machine: %v\n%s\n%s", err, out, calls)
	}

	out, calls, err = clusterDownLeftovers(t, world, "FAKE_FAIL=describe-instances")
	if err != nil {
		t.Fatalf("a failed machine list stopped down: %v\n%s", err, out)
	}
	if !strings.Contains(out, "listing the machines Karpenter left failed") {
		t.Errorf("the failed list was not reported:\n%s", out)
	}
	if strings.Contains(calls, "terminate-instances") {
		t.Errorf("down ended machines it could not list:\n%s", calls)
	}
	if n := strings.Count(calls, "terraform destroy"); n != 1 {
		t.Errorf("down ran %d whole destroys, want 1:\n%s", n, calls)
	}
}
