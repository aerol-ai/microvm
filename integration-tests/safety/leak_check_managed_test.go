package safety

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The leak check and EKS Auto Mode's machines. Auto Mode's machines are
// EC2 managed instances: EC2 leaves them, and their volumes and network
// interfaces, out of a list that filters by tag unless the call asks for
// them (--include-managed-resources, AWS CLI 2.34.35 and newer), and it
// answers an ask by ID whatever that setting. The m4p-1205a run's machine
// was missed that way. These hold: every EC2 list in leak-check.sh asks;
// an older CLI is refused, never trusted; each ID the run recorded is asked
// for by ID, and one still there fails the check; m4-eks.sh refuses to
// start up on an older CLI, records the IDs, and gives them to the check.
// Fakes only: no AWS, no network.

// fakeEC2 is an aws that answers from FAKE_WORLD (a JSON file) and logs
// each call to FAKE_LOG. A filtered list leaves out what is managed,
// unless the call asks for it and the world honors that (honor_flag); an
// ask by ID always answers, or fails with EC2's NotFound code.
const fakeEC2 = `#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write("aws " + " ".join(a) + "\n")
if a[:1] == ["--version"]:
    print(os.environ.get("FAKE_CLI", "aws-cli/2.34.35 Python/3.13.11 Linux/6.8 exe/x86_64"))
    sys.exit(0)
w = json.load(open(os.environ["FAKE_WORLD"]))
def opt(n):
    return a[a.index(n) + 1] if n in a else None
kinds = {
    "describe-instances": ("--instance-ids", "instances", "InvalidInstanceID.NotFound", ("pending", "running", "stopping", "stopped")),
    "describe-volumes": ("--volume-ids", "volumes", "InvalidVolume.NotFound", None),
    "describe-network-interfaces": ("--network-interface-ids", "enis", "InvalidNetworkInterfaceID.NotFound", None),
}
if a[:1] == ["ec2"] and len(a) > 1 and a[1] in kinds:
    by, key, notfound, live = kinds[a[1]]
    things = w.get(key, [])
    want = opt(by)
    if want:
        if want in w.get("errors", {}):
            print(w["errors"][want], file=sys.stderr)
            sys.exit(254)
        for t in things:
            if t["id"] == want:
                print(t["state"])
                sys.exit(0)
        print("An error occurred (%s) when calling the %s operation: '%s' does not exist" % (notfound, a[1], want), file=sys.stderr)
        sys.exit(254)
    asks = "--include-managed-resources" in a and w.get("honor_flag", False)
    print("\t".join(t["id"] for t in things if (asks or not t.get("managed")) and (live is None or t["state"] in live)))
    sys.exit(0)
if a[:3] == ["ec2", "wait", "instance-terminated"]:
    for t in w.get("instances", []):
        if t["id"] == opt("--instance-ids") and t.get("ends"):
            sys.exit(0)
    print("Waiter InstanceTerminated failed: Max attempts exceeded", file=sys.stderr)
    sys.exit(255)
if a[:2] == ["sts", "get-caller-identity"]:
    print("111122223333")
sys.exit(0)
`

const (
	idMachine = "i-0123456789abcdef0"
	idVolume  = "vol-0123456789abcdef1"
	idENI     = "eni-0123456789abcdef2"
)

type ec2Thing struct {
	ID      string `json:"id"`
	State   string `json:"state"`
	Managed bool   `json:"managed,omitempty"`
	Ends    bool   `json:"ends,omitempty"`
}

type ec2World struct {
	Instances []ec2Thing        `json:"instances,omitempty"`
	Volumes   []ec2Thing        `json:"volumes,omitempty"`
	ENIs      []ec2Thing        `json:"enis,omitempty"`
	Errors    map[string]string `json:"errors,omitempty"`
	Honor     bool              `json:"honor_flag,omitempty"`
}

// runLeakCheck runs leak-check.sh with fakeEC2 as aws, in a world of its
// own. It returns the output, the exit code and the aws calls.
func runLeakCheck(t *testing.T, w ec2World, env []string, args ...string) (string, int, string) {
	t.Helper()
	needTools(t, "python3")
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "aws"), []byte(fakeEC2), 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	world, log := filepath.Join(dir, "world.json"), filepath.Join(dir, "aws.log")
	if err := os.WriteFile(world, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", append([]string{k8sFile(t, "m1", "leak-check.sh")}, args...)...)
	cmd.Env = append(append(m4Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FAKE_WORLD="+world, "FAKE_LOG="+log), env...)
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("leak-check.sh %v: %v\n%s", args, err, out)
	}
	return string(out), code, readLog(t, log)
}

// idsFile writes the run's recorded IDs, one per line, and returns its path.
func idsFile(t *testing.T, ids ...string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "aws-ids.txt")
	if err := os.WriteFile(f, []byte(strings.Join(ids, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// listCall is an EC2 list of machines, volumes or network interfaces by
// filter: each one must ask for managed resources too.
var listCall = regexp.MustCompile(`(?m)^aws ec2 describe-(instances|volumes|network-interfaces) .*--filters.*$`)

func TestLeakCheckFindsManagedMachinesByID(t *testing.T) {
	all := []string{idMachine, idVolume, idENI}
	for _, c := range []struct {
		name  string
		world ec2World
		ids   []string
		code  int
		want  []string
	}{{
		// The m4p-1205a shape: EC2 hides the machine from every list, even
		// one that asks, but the run recorded it.
		name:  "a recorded machine hidden from every list, still running",
		world: ec2World{Instances: []ec2Thing{{ID: idMachine, State: "running", Managed: true}}},
		ids:   all, code: 1,
		want: []string{"instances (run, cluster, VM): none", "recorded IDs (by ID, 3 in ", idMachine + " (running)",
			"leak-check: something of m4t-1 or m4t-1-vm is left"},
	}, {
		name:  "every recorded thing terminated or gone",
		world: ec2World{Instances: []ec2Thing{{ID: idMachine, State: "terminated", Managed: true}}},
		ids:   all, code: 0,
		want: []string{"recorded IDs (by ID, 3 in ", "): none", "leak-check: nothing of m4t-1 or m4t-1-vm is left"},
	}, {
		name:  "a machine shutting down ends within the wait",
		world: ec2World{Instances: []ec2Thing{{ID: idMachine, State: "shutting-down", Managed: true, Ends: true}}},
		ids:   []string{idMachine}, code: 0,
		want: []string{"leak-check: nothing of m4t-1"},
	}, {
		name:  "a machine shutting down that does not end",
		world: ec2World{Instances: []ec2Thing{{ID: idMachine, State: "shutting-down", Managed: true}}},
		ids:   []string{idMachine}, code: 1,
		want: []string{idMachine + " (shutting-down)"},
	}, {
		name:  "a recorded volume EC2 still knows",
		world: ec2World{Volumes: []ec2Thing{{ID: idVolume, State: "available", Managed: true}}},
		ids:   all, code: 1,
		want: []string{"volumes (run tag): none", idVolume + " (available)"},
	}, {
		name:  "a recorded network interface EC2 still knows",
		world: ec2World{ENIs: []ec2Thing{{ID: idENI, State: "in-use", Managed: true}}},
		ids:   all, code: 1,
		want: []string{"network interfaces (VPC CNI, Auto Mode): none", idENI + " (in-use)"},
	}, {
		name:  "an ask that fails for another reason counts as left",
		world: ec2World{Errors: map[string]string{idMachine: "An error occurred (UnauthorizedOperation) when calling the DescribeInstances operation: no"}},
		ids:   all, code: 1,
		want: []string{idMachine + " (could not ask: An error occurred (UnauthorizedOperation)"},
	}, {
		// No recorded IDs: the list itself must ask, and then sees it.
		name:  "a managed machine the list sees once it asks",
		world: ec2World{Instances: []ec2Thing{{ID: idMachine, State: "running", Managed: true}}, Honor: true},
		code:  1,
		want:  []string{"instances (run, cluster, VM): " + idMachine},
	}} {
		t.Run(c.name, func(t *testing.T) {
			args := []string{"m4t-1"}
			if c.ids != nil {
				args = append([]string{"--ids", idsFile(t, c.ids...)}, args...)
			}
			out, code, calls := runLeakCheck(t, c.world, nil, args...)
			if code != c.code {
				t.Errorf("exit %d, want %d\n%s", code, c.code, out)
			}
			for _, w := range c.want {
				if !strings.Contains(out, w) {
					t.Errorf("lacks %q:\n%s", w, out)
				}
			}
			lists := listCall.FindAllString(calls, -1)
			if len(lists) != 5 {
				t.Errorf("%d EC2 lists by filter, want 5:\n%s", len(lists), calls)
			}
			for _, l := range lists {
				if !strings.Contains(l, " --include-managed-resources ") {
					t.Errorf("a list that does not ask for managed resources: %s", l)
				}
			}
			if !strings.HasPrefix(calls, "aws --version\n") {
				t.Errorf("the CLI was not checked first:\n%s", calls)
			}
		})
	}
}

// An AWS CLI older than 2.34.35 cannot ask for managed resources: the
// check refuses it, before any call to AWS, and --cli-check says so too.
func TestLeakCheckRefusesAnOldAWSCLI(t *testing.T) {
	for _, c := range []struct {
		cli string
		ok  bool
	}{
		{"aws-cli/2.34.35 Python/3.13.11 Linux/6.8 exe/x86_64", true},
		{"aws-cli/2.34.36 Python/3.13.11 Darwin/25.4.0 source/arm64", true},
		{"aws-cli/2.35.0 Python/3.13.11", true},
		{"aws-cli/2.100.1 Python/3.13.11", true},
		{"aws-cli/3.0.0 Python/3.14.0", true},
		{"aws-cli/2.34.34 Python/3.13.11 Linux/6.8 exe/x86_64", false},
		{"aws-cli/2.27.35 Python/3.13.4 Darwin/25.4.0 source/arm64", false},
		{"aws-cli/2.4.99 Python/3.9.11", false},
		{"aws-cli/1.44.9 Python/3.12.3 Linux/6.8 botocore/1.40.9", false},
		{"", false},
		{"not an aws cli", false},
	} {
		t.Run(c.cli, func(t *testing.T) {
			env := []string{"FAKE_CLI=" + c.cli}
			out, code, calls := runLeakCheck(t, ec2World{}, env, "--cli-check")
			if want := map[bool]int{true: 0, false: 2}[c.ok]; code != want {
				t.Errorf("--cli-check: exit %d, want %d\n%s", code, want, out)
			}
			if calls != "aws --version\n" {
				t.Errorf("--cli-check made calls besides the version:\n%s", calls)
			}
			out, code, calls = runLeakCheck(t, ec2World{}, env, "--ids", idsFile(t, idMachine), "m4t-1")
			if c.ok {
				if code != 0 || !strings.Contains(out, "leak-check: nothing of m4t-1") {
					t.Errorf("exit %d\n%s", code, out)
				}
				return
			}
			if code != 2 || !strings.Contains(out, "leak-check: needs AWS CLI 2.34.35 or newer to see EKS Auto Mode's machines") ||
				strings.Contains(out, "leak-check: nothing") {
				t.Errorf("exit %d\n%s", code, out)
			}
			if calls != "aws --version\n" {
				t.Errorf("a refused check called AWS:\n%s", calls)
			}
		})
	}
}

// A recorded-IDs file the check cannot read, or a line in it that is not
// an ID, stops the check before any call: it cannot tell what to ask for.
func TestLeakCheckRefusesAnIDsFileItCannotTrust(t *testing.T) {
	for _, c := range []struct {
		name, file, want string
	}{
		{"no such file", filepath.Join(t.TempDir(), "none.txt"), "leak-check: cannot read "},
		{"a line that is not an ID", idsFile(t, idMachine, "i-0123; echo x"), `is not a machine, volume or network interface ID`},
		{"an ID of another kind", idsFile(t, "sg-0123456789abcdef0"), `is not a machine, volume or network interface ID`},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, code, calls := runLeakCheck(t, ec2World{}, nil, "--ids", c.file, "m4t-1")
			if code != 2 || !strings.Contains(out, c.want) {
				t.Errorf("exit %d, want 2 and %q\n%s", code, c.want, out)
			}
			if calls != "" {
				t.Errorf("calls:\n%s", calls)
			}
		})
	}
	// A blank line, and a last line with no newline, are fine.
	f := filepath.Join(t.TempDir(), "aws-ids.txt")
	if err := os.WriteFile(f, []byte(idVolume+"\n\n"+idENI), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code, _ := runLeakCheck(t, ec2World{}, nil, "--ids", f, "m4t-1"); code != 0 || !strings.Contains(out, "recorded IDs (by ID, 2 in ") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

// The dry run says that every EC2 list asks for managed resources, and
// what it would ask by ID, and calls nothing: not even aws --version.
func TestLeakCheckDryRunShowsTheManagedAsks(t *testing.T) {
	out, code, calls := runLeakCheck(t, ec2World{}, []string{"DRY_RUN=1"}, "--ids", filepath.Join(t.TempDir(), "not-yet.txt"), "m4t-1")
	if code != 0 || calls != "" {
		t.Fatalf("exit %d, calls:\n%s\n%s", code, calls, out)
	}
	for _, w := range []string{
		"dry-run: (AWS CLI 2.34.35 or newer, checked first",
		"dry-run: instances (run, cluster, VM): aws ec2 describe-instances --region us-east-1 --include-managed-resources --filters",
		"dry-run: volumes (run tag): aws ec2 describe-volumes --region us-east-1 --include-managed-resources --filters",
		"dry-run: volumes (Kubernetes cluster tag): aws ec2 describe-volumes --region us-east-1 --include-managed-resources --filters",
		"dry-run: recorded IDs (by ID, from ",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("lacks %q:\n%s", w, out)
		}
	}
	if n := strings.Count(out, "aws ec2 describe-network-interfaces --region us-east-1 --include-managed-resources --filters"); n != 2 {
		t.Errorf("%d network interface lists ask for managed resources, want 2:\n%s", n, out)
	}
}

// record_ids, from m4-eks.sh, with the cluster and EC2 faked: it records
// each machine the nodes and NodeClaims name, each EBS volume behind a
// PersistentVolume, and each machine's own disks and network interfaces;
// it keeps what an earlier call recorded, skips anything that is not an
// ID, and says how many are new. With no kubeconfig of the run it reads
// nothing, but the file is there for the check.
func TestM4RecordIDs(t *testing.T) {
	bash := bash4(t)
	needTools(t, "jq")
	fn := shellFunc(t, filepath.Join("m4", "m4-eks.sh"), "record_ids")
	dir := t.TempDir()
	kube := `{"kind": "List", "items": [
  {"kind": "Node", "spec": {"providerID": "aws:///us-east-1a/i-0aaaaaaaaaaaaaaa1"}},
  {"kind": "Node", "spec": {"providerID": "kind://docker/m4/node-x"}},
  {"kind": "Node", "spec": {"providerID": "aws:///us-east-1a/i-0bad; echo x"}},
  {"kind": "NodeClaim", "spec": {}, "status": {"providerID": "aws:///us-east-1b/i-0aaaaaaaaaaaaaaa2"}},
  {"kind": "NodeClaim", "spec": {}, "status": {}},
  {"kind": "PersistentVolume", "spec": {"csi": {"driver": "ebs.csi.eks.amazonaws.com", "volumeHandle": "vol-0ccccccccccccccc1"}}},
  {"kind": "PersistentVolume", "spec": {"csi": {"driver": "efs.csi.aws.com", "volumeHandle": "fs-0123::fsap-1"}}}
]}`
	if err := os.WriteFile(filepath.Join(dir, "kube.json"), []byte(kube), 0o644); err != nil {
		t.Fatal(err)
	}
	// EC2's own disks and interfaces of the first machine; the second is
	// not known to it any more.
	aws := `#!/bin/sh
echo "aws $*" >> "$FAKE_LOG"
case "$*" in
  *"--instance-ids i-0aaaaaaaaaaaaaaa1 "*) printf 'eni-0ddddddddddddddd1\teni-0ddddddddddddddd2\nvol-0eeeeeeeeeeeeeee1\n' ;;
  *) echo "An error occurred (InvalidInstanceID.NotFound)" >&2; exit 254 ;;
esac
`
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "aws"), []byte(aws), 0o755); err != nil {
		t.Fatal(err)
	}
	harness := `set -euo pipefail
dry=0
say() { echo "say: $*"; }
ctx_ok() { [[ "$FAKE_CTX" == 1 ]]; }
kr() { echo "kr $*" >> "$FAKE_LOG"; cat "$FAKE_KUBE"; [[ "$FAKE_KUBE_FAILS" == 0 ]]; }
` + fn + `
record_ids
echo "--- again"
record_ids
`
	run := func(sd, ctx, fails string) (string, string) {
		t.Helper()
		log := filepath.Join(t.TempDir(), "log")
		cmd := exec.Command(bash, "-c", harness)
		cmd.Env = append(m4Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "sd="+sd,
			"FAKE_LOG="+log, "FAKE_KUBE="+filepath.Join(dir, "kube.json"), "FAKE_CTX="+ctx, "FAKE_KUBE_FAILS="+fails)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return string(out), readLog(t, log)
	}

	sd := t.TempDir()
	// One ID from an earlier call, which the cluster no longer names.
	if err := os.WriteFile(filepath.Join(sd, "aws-ids.txt"), []byte("i-0fffffffffffffff9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, calls := run(sd, "1", "0")
	got, err := os.ReadFile(filepath.Join(sd, "aws-ids.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{"eni-0ddddddddddddddd1", "eni-0ddddddddddddddd2", "i-0aaaaaaaaaaaaaaa1", "i-0aaaaaaaaaaaaaaa2",
		"i-0fffffffffffffff9", "vol-0ccccccccccccccc1", "vol-0eeeeeeeeeeeeeee1"}, "\n") + "\n"
	if string(got) != want {
		t.Errorf("aws-ids.txt:\n%s\nwant:\n%s", got, want)
	}
	first, again, _ := strings.Cut(out, "--- again")
	if !strings.Contains(first, "say: ids: 6 more machine, volume or network interface IDs recorded for the leak check (7 in all)") {
		t.Errorf("the first call:\n%s", out)
	}
	if strings.Contains(again, "say:") {
		t.Errorf("the second call found nothing new, but said:\n%s", again)
	}
	if !strings.Contains(calls, "kr get nodes,nodeclaims.karpenter.sh,pv -o json") ||
		!strings.Contains(calls, "aws ec2 describe-instances --region us-east-1 --instance-ids i-0aaaaaaaaaaaaaaa2 ") ||
		strings.Contains(calls, "0bad") || strings.Contains(calls, "--instance-ids i-0fffffffffffffff9") {
		t.Errorf("the calls:\n%s", calls)
	}
	if _, err := os.Stat(filepath.Join(sd, "aws-ids.txt.new")); !os.IsNotExist(err) {
		t.Errorf("aws-ids.txt.new is left: %v", err)
	}

	// The cluster answers only in part: what came is recorded, and it says so.
	sd = t.TempDir()
	out, _ = run(sd, "1", "1")
	if !strings.Contains(out, "say: ids: could not read all of the cluster's nodes, NodeClaims and volumes") {
		t.Errorf("a failed read was not reported:\n%s", out)
	}
	if got, _ := os.ReadFile(filepath.Join(sd, "aws-ids.txt")); !strings.Contains(string(got), "i-0aaaaaaaaaaaaaaa1\n") {
		t.Errorf("aws-ids.txt:\n%s", got)
	}

	// Not the run's kubeconfig: nothing is read, and the file is there, empty.
	sd = t.TempDir()
	out, calls = run(sd, "0", "0")
	if calls != "" || strings.Contains(out, "say:") {
		t.Errorf("calls:\n%s\n%s", calls, out)
	}
	if st, err := os.Stat(filepath.Join(sd, "aws-ids.txt")); err != nil || st.Size() != 0 {
		t.Errorf("aws-ids.txt: %v", err)
	}
}

// up refuses to start on an AWS CLI that cannot see Auto Mode's machines,
// before it makes anything; on a new enough one it goes on to cluster.sh
// up. down never asks: a teardown must run whatever the CLI.
func TestM4UpRefusesAnOldAWSCLI(t *testing.T) {
	root := m4Kit(t)
	k8s := filepath.Join(root, "integration-tests", "k8s")
	log := filepath.Join(t.TempDir(), "fake.log")
	if err := os.WriteFile(filepath.Join(k8s, "cluster.sh"), []byte("#!/bin/sh\necho \"cluster.sh $*\" >> \"$FAKE_LOG\"\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Every tool fails and records the call, as in fakeTools, but aws
	// answers --version as FAKE_CLI says.
	bin, calls := fakeTools(t)
	aws := fmt.Sprintf("#!/bin/sh\necho \"aws $*\" >> %q\n[ \"$1\" = --version ] && [ -n \"$FAKE_CLI\" ] && { echo \"$FAKE_CLI\"; exit 0; }\nexit 99\n", calls)
	if err := os.WriteFile(filepath.Join(bin, "aws"), []byte(aws), 0o755); err != nil {
		t.Fatal(err)
	}
	path := "PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")
	for _, c := range []struct {
		name, cli string
		refused   bool
	}{
		{"an old CLI", "aws-cli/2.27.35 Python/3.13.4 Darwin/25.4.0 source/arm64", true},
		{"no version it can read", "", true},
		{"a new enough CLI", "aws-cli/2.34.35 Python/3.13.11 Darwin/25.4.0 source/arm64", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			_ = os.WriteFile(calls, nil, 0o644)
			_ = os.WriteFile(log, nil, 0o644)
			// m4Run's own PATH comes first in the list; this one, last, wins.
			out, code, _ := m4Run(t, root, []string{path, "FAKE_LOG=" + log, "FAKE_CLI=" + c.cli}, "m4t-9", "up")
			made := readLog(t, log)
			if c.refused {
				if code != 2 || !strings.Contains(out, "m4-eks.sh: the leak check after down needs a newer AWS CLI (above); nothing ran") ||
					!strings.Contains(out, "leak-check: needs AWS CLI 2.34.35 or newer") {
					t.Errorf("exit %d\n%s", code, out)
				}
				if made != "" || readLog(t, calls) != "aws --version\n" {
					t.Errorf("a refused up made calls:\n%s%s", made, readLog(t, calls))
				}
				return
			}
			if strings.Contains(out, "needs a newer AWS CLI") || made != "cluster.sh up m4t-9 --auto-mode --ttl 4h --zones 2 --type m7i.xlarge --ecr aerolvm,aerolvm-operator --teardown\n" {
				t.Errorf("exit %d, cluster.sh calls %q\n%s", code, made, out)
			}
		})
	}
}
