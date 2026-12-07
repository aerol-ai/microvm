package safety

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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
// unless the call asks for it and the world honors that (honor_flag), or
// fails as list_errors says; an ask by ID always answers, or fails with
// EC2's NotFound code. Load balancers (lbs) are all the run's. OIDC
// providers (oidc) map an ARN to its aerol:run tag. A call silent_fail
// names (by its operation, e.g. describe-load-balancers) fails and prints
// nothing.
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
if len(a) > 1 and a[1] in w.get("silent_fail", []):
    sys.exit(254)
if a[:2] == ["iam", "list-open-id-connect-providers"]:
    print("\t".join(w.get("oidc", {})))
    sys.exit(0)
if a[:2] == ["iam", "list-open-id-connect-provider-tags"]:
    run = w.get("oidc", {}).get(opt("--open-id-connect-provider-arn"))
    if run and ("Value=='%s'" % run) in opt("--query"):
        print(run)
    sys.exit(0)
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
    if a[1] in w.get("list_errors", {}):
        print(w["list_errors"][a[1]], file=sys.stderr)
        sys.exit(254)
    asks = "--include-managed-resources" in a and w.get("honor_flag", False)
    print("\t".join(t["id"] for t in things if (asks or not t.get("managed")) and (live is None or t["state"] in live)))
    sys.exit(0)
if a[:2] == ["elbv2", "describe-load-balancers"]:
    print("\t".join(w.get("lbs", [])))
    sys.exit(0)
if a[:2] == ["elbv2", "describe-tags"]:
    if opt("--resource-arns") in w.get("lbs", []):
        print(opt("--resource-arns"))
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
	Instances  []ec2Thing        `json:"instances,omitempty"`
	Volumes    []ec2Thing        `json:"volumes,omitempty"`
	ENIs       []ec2Thing        `json:"enis,omitempty"`
	Errors     map[string]string `json:"errors,omitempty"`      // by ID
	ListErrors map[string]string `json:"list_errors,omitempty"` // by EC2 call, e.g. describe-volumes
	LBs        []string          `json:"lbs,omitempty"`
	Honor      bool              `json:"honor_flag,omitempty"`
	OIDC       map[string]string `json:"oidc,omitempty"`        // ARN to its aerol:run tag
	SilentFail []string          `json:"silent_fail,omitempty"` // operations that fail and print nothing
}

// runLeakCheck runs leak-check.sh with fakeEC2 as aws, in a world of its
// own. It returns the output, the exit code and the aws calls.
func runLeakCheck(t *testing.T, w ec2World, env []string, args ...string) (string, int, string) {
	t.Helper()
	return runLeakCheckWith(t, w, nil, env, args...)
}

// runLeakCheckWith is runLeakCheck with more fake tools (name to script)
// next to the fake aws, first on PATH.
func runLeakCheckWith(t *testing.T, w ec2World, tools map[string]string, env []string, args ...string) (string, int, string) {
	t.Helper()
	needTools(t, "python3")
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	tools = maps.Clone(tools)
	if tools == nil {
		tools = map[string]string{}
	}
	tools["aws"] = fakeEC2
	for n, body := range tools {
		if err := os.WriteFile(filepath.Join(bin, n), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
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

// oidcARN is an EKS OIDC provider's ARN in the test account.
func oidcARN(id string) string {
	return "arn:aws:iam::111122223333:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/" + id
}

// listCall is an EC2 list of machines, volumes or network interfaces by
// filter: each one must ask for managed resources too.
var listCall = regexp.MustCompile(`(?m)^aws ec2 describe-(instances|volumes|network-interfaces) .*--filters.*$`)

// byIDCall is an ask by ID, or the wait for a machine to end.
var byIDCall = regexp.MustCompile(`(?m)^aws ec2 (describe-instances|describe-volumes|describe-network-interfaces|wait instance-terminated) .*--(instance|volume|network-interface)-ids .*$`)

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
		// EC2 answers the ask by ID with nothing (rc 0, {"Reservations": []}):
		// it no longer knows the machine. A terminated machine drops out of
		// its answers about an hour after it ends (run m2e-1207b's KVM
		// machines at down). Gone, said so, and not left.
		name:  "an empty answer by ID is gone, not left",
		world: ec2World{Instances: []ec2Thing{{ID: idMachine, State: "", Managed: true}}},
		ids:   []string{idMachine}, code: 0,
		want: []string{"recorded IDs (by ID, 1 in ", "): none", "leak-check: recorded IDs EC2 no longer knows (NotFound, or no longer in its answers: ended or deleted, then purged), not left: " + idMachine,
			"leak-check: nothing of m4t-1 or m4t-1-vm is left"},
	}, {
		name:  "a NotFound volume and network interface are gone, not left",
		world: ec2World{},
		ids:   []string{idVolume, idENI}, code: 0,
		want: []string{"): none", "not left: " + idVolume + " " + idENI, "leak-check: nothing of m4t-1"},
	}, {
		// Errors stay left: throttling, a timeout, and a NotFound code of
		// another kind of ID (only the ID's own code says gone).
		name:  "throttled asks by ID stay left",
		world: ec2World{Errors: map[string]string{idMachine: "An error occurred (RequestLimitExceeded) when calling the DescribeInstances operation: Request limit exceeded."}},
		ids:   []string{idMachine}, code: 1,
		want: []string{idMachine + " (could not ask: An error occurred (RequestLimitExceeded)", "leak-check: something of m4t-1"},
	}, {
		name:  "an ask by ID that timed out stays left",
		world: ec2World{Errors: map[string]string{idVolume: "Read timeout on endpoint URL: \"https://ec2.us-east-1.amazonaws.com/\""}},
		ids:   []string{idVolume}, code: 1,
		want: []string{idVolume + " (could not ask: Read timeout on endpoint URL", "leak-check: something of m4t-1"},
	}, {
		name:  "another kind's NotFound code stays left",
		world: ec2World{Errors: map[string]string{idMachine: "An error occurred (InvalidVolume.NotFound) when calling the DescribeInstances operation: x"}},
		ids:   []string{idMachine}, code: 1,
		want: []string{idMachine + " (could not ask: An error occurred (InvalidVolume.NotFound)", "leak-check: something of m4t-1"},
	}, {
		// A list that fails says so and counts as left: it is never taken
		// for an empty one.
		name:  "a list that fails is not none",
		world: ec2World{ListErrors: map[string]string{"describe-volumes": "An error occurred (RequestLimitExceeded) when calling the DescribeVolumes operation: Request limit exceeded."}},
		code:  1,
		want: []string{"volumes (run tag): could not list: An error occurred (RequestLimitExceeded)",
			"leak-check: something of m4t-1 or m4t-1-vm is left"},
	}, {
		// No recorded IDs: the list itself must ask, and then sees it.
		name:  "a managed machine the list sees once it asks",
		world: ec2World{Instances: []ec2Thing{{ID: idMachine, State: "running", Managed: true}}, Honor: true},
		code:  1,
		want:  []string{"instances (run, cluster, VM): " + idMachine},
	}, {
		// A call that fails and prints nothing gives an empty string, which
		// must never read as "none": not the ask by ID, not the list a loop
		// reads, not a call inside the loop.
		name:  "an ask by ID that fails with no text counts as left",
		world: ec2World{Errors: map[string]string{idMachine: ""}},
		ids:   []string{idMachine}, code: 1,
		want: []string{idMachine + " (could not ask: (it gave no error text))"},
	}, {
		name:  "a load balancer list that fails with no text is not none",
		world: ec2World{SilentFail: []string{"describe-load-balancers"}},
		code:  1,
		want:  []string{"load balancers: could not list: (it gave no error text)", "leak-check: something of m4t-1"},
	}, {
		name:  "an OIDC provider list that fails with no text is not none",
		world: ec2World{SilentFail: []string{"list-open-id-connect-providers"}},
		code:  1,
		want:  []string{"OIDC providers: could not list: (it gave no error text)"},
	}, {
		name:  "an OIDC provider's tags that fail with no text are not none",
		world: ec2World{OIDC: map[string]string{oidcARN("A1"): "m4t-1"}, SilentFail: []string{"list-open-id-connect-provider-tags"}},
		code:  1,
		want:  []string{"OIDC providers: could not list: (it gave no error text)"},
	}, {
		// The run's provider is named (its ARN masked); another run's is not.
		name:  "an OIDC provider of the run is left",
		world: ec2World{OIDC: map[string]string{oidcARN("A1"): "m4t-1", oidcARN("B2"): "m4t-2"}},
		code:  1,
		want: []string{"OIDC providers: arn:aws:iam::<account>:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/A1\n",
			"leak-check: something of m4t-1"},
	}, {
		name:  "an OIDC provider of another run is not",
		world: ec2World{OIDC: map[string]string{oidcARN("B2"): "m4t-2"}},
		code:  0,
		want:  []string{"OIDC providers: none", "leak-check: nothing of m4t-1"},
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
			// Every ask by ID (and the wait) has a connect and a read timeout;
			// every ask by ID asks for managed resources too, so an empty
			// answer never means only "hidden" (an Auto Mode machine).
			for _, l := range byIDCall.FindAllString(calls, -1) {
				if !strings.Contains(l, " --cli-connect-timeout 10 ") || !strings.Contains(l, " --cli-read-timeout 30 ") {
					t.Errorf("an ask by ID without its timeouts: %s", l)
				}
				if !strings.Contains(l, " wait ") && !strings.Contains(l, " --include-managed-resources ") {
					t.Errorf("an ask by ID that does not ask for managed resources: %s", l)
				}
			}
			if !strings.HasPrefix(calls, "aws --version\n") {
				t.Errorf("the CLI was not checked first:\n%s", calls)
			}
		})
	}
}

// What the leak check prints goes into the run's log, which is quoted in
// reports, so it masks the account ID: in AWS's error text, which can name
// the account, and in what it finds (a load balancer's ARN names it). An
// error is cut to 160 characters, and the mask runs first: an ID cut in
// two is too short for the mask, and its first digits would show. Two of
// these errors put the ID across column 160.
func TestLeakCheckMasksTheAccountID(t *testing.T) {
	across := func(op string) (says, shows string) {
		head := "An error occurred (UnauthorizedOperation) when calling the " + op + " operation: "
		pad := strings.Repeat("x", 154-len(head))
		return head + pad + "111122223333 may not", head + pad + "<accou"
	}
	listSays, listShows := across("DescribeVolumes")
	askSays, askShows := across("DescribeInstances")
	lb := "arn:aws:elasticloadbalancing:us-east-1:%s:loadbalancer/net/k8s-m4t1-gw/0a1b2c3d4e5f6071"
	for _, c := range []struct {
		name  string
		world ec2World
		ids   []string
		want  string
	}{
		{"a list error, the ID across column 160", ec2World{ListErrors: map[string]string{"describe-volumes": listSays}}, nil,
			"volumes (run tag): could not list: " + listShows + "\n"},
		{"an error by ID, the ID across column 160", ec2World{Errors: map[string]string{idMachine: askSays}}, []string{idMachine},
			idMachine + " (could not ask: " + askShows + ")\n"},
		{"an assume-role error", ec2World{ListErrors: map[string]string{"describe-network-interfaces": "An error occurred (AccessDenied) when calling the AssumeRole operation: User: arn:aws:sts::111122223333:assumed-role/itest/x is not authorized"}}, nil,
			"network interfaces (VPC CNI, Auto Mode): could not list: An error occurred (AccessDenied) when calling the AssumeRole operation: User: arn:aws:sts::<account>:assumed-role/itest/x is not authorized"},
		{"a load balancer left", ec2World{LBs: []string{fmt.Sprintf(lb, "111122223333")}}, nil,
			"load balancers: " + fmt.Sprintf(lb, "<account>") + "\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			args := []string{"m4t-1"}
			if c.ids != nil {
				args = append([]string{"--ids", idsFile(t, c.ids...)}, args...)
			}
			out, code, _ := runLeakCheck(t, c.world, nil, args...)
			if code != 1 || !strings.Contains(out, c.want) {
				t.Errorf("exit %d, want 1 and %q:\n%s", code, c.want, out)
			}
			if strings.Contains(out, "111122") {
				t.Errorf("the account ID, or part of it, shows:\n%s", out)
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

// The check masks what it prints with perl. Without perl each masked line
// would come out empty, and the check would pass on nothing, so it refuses
// (exit 2) after the CLI's version and before any other call; --cli-check
// too, so a run's up refuses before it makes anything. PATH here holds only
// a fake aws and sed.
func TestLeakCheckRefusesWithoutPerl(t *testing.T) {
	sed, err := exec.LookPath("sed")
	if err != nil {
		t.Skip("no sed")
	}
	bin, log := t.TempDir(), filepath.Join(t.TempDir(), "aws.log")
	aws := "#!/bin/sh\necho \"aws $*\" >> \"$FAKE_LOG\"\n[ \"$1\" = --version ] && echo 'aws-cli/2.34.35 Python/3.13.11 Linux/6.8 exe/x86_64'\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "aws"), []byte(aws), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sed, filepath.Join(bin, "sed")); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--cli-check"}, {"m4t-1"}} {
		_ = os.WriteFile(log, nil, 0o644)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		cmd := exec.CommandContext(ctx, "bash", append([]string{k8sFile(t, "m1", "leak-check.sh")}, args...)...)
		cmd.Env = append(m4Environ(), "PATH="+bin, "FAKE_LOG="+log)
		out, err := cmd.CombinedOutput()
		cancel()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 2 ||
			!strings.Contains(string(out), perlBroken) {
			t.Errorf("%v: %v\n%s", args, err, out)
		}
		if calls := readLog(t, log); calls != "aws --version\n" {
			t.Errorf("%v: calls:\n%s", args, calls)
		}
	}
}

// perlBroken is what the check says when its mask does not work.
const perlBroken = "leak-check: needs a working perl, to mask the account ID in what it prints; nothing was checked"

// fakePerl is a perl whose first PERL_GOOD runs are the real one
// (REAL_PERL), and every run after that fails (PERL_BAD=fail: exit 1) or
// prints nothing (PERL_BAD=silent: exit 0). PERL_N counts the runs.
const fakePerl = `#!/bin/sh
n=$(( $(cat "$PERL_N" 2>/dev/null || echo 0) + 1 ))
echo "$n" > "$PERL_N"
[ "$n" -le "$PERL_GOOD" ] && exec "$REAL_PERL" "$@"
case "$PERL_BAD" in
  fail) echo "perl: broken" >&2; exit 1 ;;
  silent) cat >/dev/null; exit 0 ;;
esac
exit 3
`

// A perl that is there but does not work must never let the check pass.
// The check runs its mask once on a known line before any call to AWS: a
// perl that fails or prints nothing there is refused (exit 2), --cli-check
// too. A perl that works for that and then breaks mid-run gives lines that
// say the mask failed, never "none" and never unmasked text, and whatever
// was found still counts (exit 1).
func TestLeakCheckNeverPassesOnABrokenPerl(t *testing.T) {
	realPerl, err := exec.LookPath("perl")
	if err != nil {
		t.Skip("no perl")
	}
	left := ec2World{Instances: []ec2Thing{{ID: idMachine, State: "running"}}}
	// What it finds and the errors it gets name the account.
	named := ec2World{
		ListErrors: map[string]string{"describe-volumes": "An error occurred (AccessDenied) when calling the AssumeRole operation: User: arn:aws:sts::111122223333:assumed-role/itest/x is not authorized"},
		Errors:     map[string]string{idVolume: "An error occurred (UnauthorizedOperation): arn:aws:sts::111122223333:assumed-role/itest/x"},
		LBs:        []string{"arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/net/k8s-m4t1-gw/0a1b2c3d4e5f6071"},
	}
	for _, bad := range []string{"fail", "silent"} {
		for _, c := range []struct {
			name  string
			good  int // the runs of perl that work
			world ec2World
			ids   []string
			code  int
			want  []string
		}{
			{"broken from the start", 0, left, nil, 2, []string{perlBroken}},
			{"broken after the check of it, a machine left", 1, left, nil, 1, []string{
				"instances (run, cluster, VM): could not mask what was found; counted as left",
				"leak-check: something of m4t-1 or m4t-1-vm is left"}},
			{"broken after the check of it, the account named", 1, named, []string{idVolume}, 1, []string{
				"volumes (run tag): could not list: (its error could not be masked)",
				"load balancers: could not mask what was found; counted as left",
				"recorded IDs (by ID, 1 in ",
				"leak-check: something of m4t-1 or m4t-1-vm is left"}},
		} {
			t.Run(bad+": "+c.name, func(t *testing.T) {
				args := []string{"m4t-1"}
				if c.ids != nil {
					args = append([]string{"--ids", idsFile(t, c.ids...)}, args...)
				}
				env := []string{"REAL_PERL=" + realPerl, "PERL_N=" + filepath.Join(t.TempDir(), "n"),
					"PERL_GOOD=" + fmt.Sprint(c.good), "PERL_BAD=" + bad}
				tools := map[string]string{"perl": fakePerl}
				out, code, calls := runLeakCheckWith(t, c.world, tools, env, args...)
				if code != c.code {
					t.Errorf("exit %d, want %d\n%s", code, c.code, out)
				}
				for _, w := range c.want {
					if !strings.Contains(out, w) {
						t.Errorf("lacks %q:\n%s", w, out)
					}
				}
				if strings.Contains(out, "111122") || strings.Contains(out, "leak-check: nothing") {
					t.Errorf("unmasked text, or a pass:\n%s", out)
				}
				if c.code == 2 && calls != "aws --version\n" {
					t.Errorf("a refused check called AWS:\n%s", calls)
				}
				if c.code != 2 {
					return
				}
				// --cli-check refuses it too, so a run's up stops first.
				env[1] = "PERL_N=" + filepath.Join(t.TempDir(), "n")
				out, code, _ = runLeakCheckWith(t, c.world, tools, env, "--cli-check")
				if code != 2 || !strings.Contains(out, perlBroken) {
					t.Errorf("--cli-check: exit %d\n%s", code, out)
				}
			})
		}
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

// record_ids, from m1-lib.sh (the M4 and M2-on-EKS kits use it), with the
// cluster and EC2 faked: it records each machine the nodes and NodeClaims
// name, each EBS volume behind a
// PersistentVolume, and each machine's own disks and network interfaces;
// it keeps what an earlier call recorded, skips anything that is not an
// ID, and says how many are new. With no kubeconfig of the run it reads
// nothing, but the file is there for the check.
func TestM4RecordIDs(t *testing.T) {
	bash := bash4(t)
	needTools(t, "jq")
	fn := shellFunc(t, filepath.Join("m1", "m1-lib.sh"), "record_ids")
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
	if !strings.Contains(calls, "kr get nodes,nodeclaims.karpenter.sh,pv --request-timeout=60s -o json") ||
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

// cliTools is fakeTools whose aws answers --version as FAKE_CLI says
// (nothing when it is empty); every other call fails, and all are
// recorded in calls.
func cliTools(t *testing.T) (bin, calls string) {
	t.Helper()
	bin, calls = fakeTools(t)
	aws := fmt.Sprintf("#!/bin/sh\necho \"aws $*\" >> %q\n[ \"$1\" = --version ] && [ -n \"$FAKE_CLI\" ] && { echo \"$FAKE_CLI\"; exit 0; }\nexit 99\n", calls)
	if err := os.WriteFile(filepath.Join(bin, "aws"), []byte(aws), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, calls
}

// kitRun runs a kit's script with bin first on PATH and returns its
// combined output and exit code.
func kitRun(t *testing.T, script, bin string, env []string, args ...string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bash4(t), append([]string{script}, args...)...)
	cmd.Env = append(append(m4Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH")), env...)
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return string(out), ee.ExitCode()
	} else if err != nil {
		t.Fatalf("%s %v: %v\n%s", script, args, err, out)
	}
	return string(out), 0
}

// m1Kit is a git repository of the test's own holding the M1 kit (m1/, as
// in the checkout), with stand-ins written over the given files (relative
// to integration-tests/k8s), so a run's state folder is the test's. It
// returns the kit's k8s folder.
func m1Kit(t *testing.T, standIns map[string]string) string {
	t.Helper()
	needTools(t, "git", "python3", "jq")
	root := t.TempDir()
	k8s := filepath.Join(root, "integration-tests", "k8s")
	if err := os.MkdirAll(filepath.Join(k8s, "m1"), 0o755); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(k8sFile(t, "m1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		raw, err := os.ReadFile(k8sFile(t, "m1", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(k8s, "m1", e.Name()), raw, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for f, body := range standIns {
		if err := os.WriteFile(filepath.Join(k8s, f), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	git := exec.Command("sh", "-c", `git init -q && git add -A && git -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -q -m kit`)
	git.Dir = root
	if out, err := git.CombinedOutput(); err != nil {
		t.Fatalf("git: %v\n%s", err, out)
	}
	return k8s
}

// The CLI cases each kit's up is run with.
var upCLIs = []struct {
	name, cli string
	refused   bool
}{
	{"an old CLI", "aws-cli/2.27.35 Python/3.13.4 Darwin/25.4.0 source/arm64", true},
	{"no version it can read", "", true},
	{"a new enough CLI", "aws-cli/2.34.35 Python/3.13.11 Darwin/25.4.0 source/arm64", false},
}

// checkUpCLI checks one run of a kit's up: refused, it says why, made no
// call but aws --version, and called no cluster.sh; let through, it went
// on to cluster.sh up (wantUp, the stand-in's log line).
func checkUpCLI(t *testing.T, kit string, refused bool, out string, code int, calls, made, wantUp string) {
	t.Helper()
	if refused {
		if code != 2 || !strings.Contains(out, kit+": the leak check after down needs a newer AWS CLI (above); nothing ran") ||
			!strings.Contains(out, "leak-check: needs AWS CLI 2.34.35 or newer") {
			t.Errorf("exit %d\n%s", code, out)
		}
		if made != "" || calls != "aws --version\n" {
			t.Errorf("a refused up made calls:\n%s%s", made, calls)
		}
		return
	}
	if strings.Contains(out, "needs a newer AWS CLI") || made != wantUp {
		t.Errorf("exit %d, cluster.sh calls %q\n%s", code, made, out)
	}
}

// M4's up refuses to start on an AWS CLI that cannot see Auto Mode's
// machines, before it makes anything (all as well, which runs up); on a
// new enough one it goes on to cluster.sh up. down and teardown never
// ask: on an old CLI they still run cluster.sh down and the leak check.
func TestM4UpRefusesAnOldAWSCLI(t *testing.T) {
	root := m4Kit(t)
	k8s := filepath.Join(root, "integration-tests", "k8s")
	log := filepath.Join(t.TempDir(), "fake.log")
	if err := os.WriteFile(filepath.Join(k8s, "cluster.sh"), []byte("#!/bin/sh\necho \"cluster.sh $*\" >> \"$FAKE_LOG\"\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	bin, calls := cliTools(t)
	for _, c := range upCLIs {
		t.Run(c.name, func(t *testing.T) {
			_ = os.WriteFile(calls, nil, 0o644)
			_ = os.WriteFile(log, nil, 0o644)
			out, code := kitRun(t, filepath.Join(k8s, "m4", "m4-eks.sh"), bin, []string{"FAKE_LOG=" + log, "FAKE_CLI=" + c.cli}, "m4t-9", "up")
			checkUpCLI(t, "m4-eks.sh", c.refused, out, code, readLog(t, calls), readLog(t, log),
				"cluster.sh up m4t-9 --auto-mode --ttl 4h --zones 2 --type m7i.xlarge --ecr aerolvm,aerolvm-operator --teardown\n")
		})
	}
	t.Run("all on an old CLI", func(t *testing.T) {
		_ = os.WriteFile(calls, nil, 0o644)
		_ = os.WriteFile(log, nil, 0o644)
		out, code := kitRun(t, filepath.Join(k8s, "m4", "m4-eks.sh"), bin, []string{"FAKE_LOG=" + log, "FAKE_CLI=" + upCLIs[0].cli}, "m4t-8", "all")
		checkUpCLI(t, "m4-eks.sh", true, out, code, readLog(t, calls), readLog(t, log), "")
	})

	// down and teardown, with stand-ins for cluster.sh and the leak check.
	k8s = filepath.Join(m4Kit(t), "integration-tests", "k8s")
	for f, body := range map[string]string{
		"cluster.sh":                         `echo "cluster.sh $*" >> "$FAKE_LOG"; exit 0`,
		filepath.Join("m1", "leak-check.sh"): `echo "leak-check.sh $*" >> "$FAKE_LOG"; echo "leak-check: nothing of $3 is left"`,
	} {
		if err := os.WriteFile(filepath.Join(k8s, f), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []string{"down", "teardown"} {
		t.Run(step+" on an old CLI", func(t *testing.T) {
			_ = os.WriteFile(calls, nil, 0o644)
			_ = os.WriteFile(log, nil, 0o644)
			out, code := kitRun(t, filepath.Join(k8s, "m4", "m4-eks.sh"), bin, []string{"FAKE_LOG=" + log, "FAKE_CLI=" + upCLIs[0].cli}, "m4t-7", step)
			want := "cluster.sh down m4t-7\nleak-check.sh --ids " + filepath.Join(k8s, ".state", "m4t-7", "aws-ids.txt") + " m4t-7\n"
			if got := readLog(t, log); code != 0 || got != want {
				t.Errorf("exit %d, the calls:\n%s\n%s", code, got, out)
			}
			if strings.Contains(out, "needs a newer AWS CLI") || strings.Contains(readLog(t, calls), "aws --version") {
				t.Errorf("%s asked for the CLI's version:\n%s\n%s", step, readLog(t, calls), out)
			}
		})
	}
}

// M1 shares the leak check, so its up refuses an old CLI too, before it
// makes anything (all as well, which runs up). down and teardown never
// ask: on an old CLI they still run cluster.sh down and the leak check.
func TestM1UpRefusesAnOldAWSCLI(t *testing.T) {
	log := filepath.Join(t.TempDir(), "fake.log")
	k8s := m1Kit(t, map[string]string{"cluster.sh": `echo "cluster.sh $*" >> "$FAKE_LOG"; exit 1`})
	bin, calls := cliTools(t)
	for _, c := range upCLIs {
		t.Run(c.name, func(t *testing.T) {
			_ = os.WriteFile(calls, nil, 0o644)
			_ = os.WriteFile(log, nil, 0o644)
			out, code := kitRun(t, filepath.Join(k8s, "m1", "m1-eks.sh"), bin, []string{"FAKE_LOG=" + log, "FAKE_CLI=" + c.cli}, "m1t-9", "up")
			checkUpCLI(t, "m1-eks.sh", c.refused, out, code, readLog(t, calls), readLog(t, log),
				"cluster.sh up m1t-9 --ttl 5h --zones 2 --system 2 --system-type m7i.large --workers 3 --type m7i.xlarge"+
					" --imds-hop-limit 1 --ebs-csi --network-policy --ecr aerolvm,aerolvm-runtime,aerolvm-operator --teardown\n")
			if c.refused {
				if _, err := os.Stat(filepath.Join(k8s, ".state", "m1t-9")); !os.IsNotExist(err) {
					t.Errorf("a refused up made its state folder: %v", err)
				}
			}
		})
	}
	t.Run("all on an old CLI", func(t *testing.T) {
		_ = os.WriteFile(calls, nil, 0o644)
		_ = os.WriteFile(log, nil, 0o644)
		out, code := kitRun(t, filepath.Join(k8s, "m1", "m1-eks.sh"), bin, []string{"FAKE_LOG=" + log, "FAKE_CLI=" + upCLIs[0].cli}, "m1t-8", "all")
		checkUpCLI(t, "m1-eks.sh", true, out, code, readLog(t, calls), readLog(t, log), "")
	})

	// down and teardown, with stand-ins for cluster.sh and the leak check.
	k8s = m1Kit(t, map[string]string{
		"cluster.sh":                         `echo "cluster.sh $*" >> "$FAKE_LOG"; exit 0`,
		filepath.Join("m1", "leak-check.sh"): `echo "leak-check.sh $*" >> "$FAKE_LOG"; echo "leak-check: nothing of $1 or $2 is left"`,
	})
	for _, step := range []string{"down", "teardown"} {
		t.Run(step+" on an old CLI", func(t *testing.T) {
			_ = os.WriteFile(calls, nil, 0o644)
			_ = os.WriteFile(log, nil, 0o644)
			out, _ := kitRun(t, filepath.Join(k8s, "m1", "m1-eks.sh"), bin, []string{"FAKE_LOG=" + log, "FAKE_CLI=" + upCLIs[0].cli}, "m1t-7", step)
			if got := readLog(t, log); got != "cluster.sh down m1t-7\nleak-check.sh m1t-7 m1t-7-vm\n" {
				t.Errorf("the calls:\n%s\n%s", got, out)
			}
			if strings.Contains(out, "needs a newer AWS CLI") || strings.Contains(readLog(t, calls), "aws --version") {
				t.Errorf("%s asked for the CLI's version:\n%s\n%s", step, readLog(t, calls), out)
			}
		})
	}
}

// M1's down, as M4's: a leak check that could not run (exit 2) gives a
// FAIL line in m1.txt with its reason, masked, and "nothing was checked"
// once; what it said on stderr goes to leaks.err, masked. A check that
// finds something left says so, with a FAIL line naming it; a clean one
// gives no FAIL line. Either FAIL ends the run with exit 6 once it is down,
// as in M4 (a leak used to exit 0).
func TestM1DownFailsWhenTheLeakCheckCannotRun(t *testing.T) {
	log := filepath.Join(t.TempDir(), "fake.log")
	k8s := m1Kit(t, map[string]string{
		"cluster.sh": `echo "cluster.sh $*" >> "$FAKE_LOG"; exit 0`,
		filepath.Join("m1", "leak-check.sh"): `echo "leak-check.sh $*" >> "$FAKE_LOG"
case "$FAKE_LEAK" in
  2) echo "leak-check: cannot read /home/u/111122223333/aws-ids.txt" >&2; exit 2 ;;
  1) echo "IAM roles: m1t-6-node"; echo "leak-check: something of $1 or $2 is left (above)"; exit 1 ;;
esac
echo "leak-check: nothing of $1 or $2 is left"`,
	})
	bin, _ := cliTools(t)
	for _, c := range []struct {
		leak, fail, say, errs string
		code                  int
	}{
		{"2", "FAIL leak-check the leak check could not run: cannot read /home/u/<account>/aws-ids.txt; nothing was checked\n",
			"down: the leak check could not run; see ", "leak-check: cannot read /home/u/<account>/aws-ids.txt\n", 6},
		{"1", "FAIL leak-check something of m1t-6 is left in AWS: IAM roles: m1t-6-node;\n", "down: something is left; see ", "", 6},
		{"0", "", "", "", 0},
	} {
		t.Run("exit "+c.leak, func(t *testing.T) {
			sd := filepath.Join(k8s, ".state", "m1t-6")
			_ = os.Remove(filepath.Join(sd, "m1.txt"))
			_ = os.WriteFile(log, nil, 0o644)
			out, code := kitRun(t, filepath.Join(k8s, "m1", "m1-eks.sh"), bin, []string{"FAKE_LOG=" + log, "FAKE_LEAK=" + c.leak}, "m1t-6", "down")
			if code != c.code {
				t.Errorf("exit %d, want %d\n%s", code, c.code, out)
			}
			if got := readLog(t, log); got != "cluster.sh down m1t-6\nleak-check.sh m1t-6 m1t-6-vm\n" {
				t.Errorf("the calls:\n%s\n%s", got, out)
			}
			res, _ := os.ReadFile(filepath.Join(sd, "m1.txt"))
			if c.fail != "" && !strings.Contains(string(res), c.fail) || strings.Count(string(res), "FAIL leak-check") != strings.Count(c.fail, "FAIL leak-check") {
				t.Errorf("m1.txt:\n%s\n%s", res, out)
			}
			said := strings.Contains(out, " down: the leak check could not run") || strings.Contains(out, " down: something is left")
			if c.say != "" && !strings.Contains(out, c.say) || c.say == "" && said {
				t.Errorf("want %q:\n%s", c.say, out)
			}
			errs, _ := os.ReadFile(filepath.Join(sd, "leaks.err"))
			if string(errs) != c.errs {
				t.Errorf("leaks.err:\n%s\nwant:\n%s", errs, c.errs)
			}
			if strings.Contains(out, "111122223333") || strings.Contains(string(res), "111122223333") {
				t.Errorf("the account ID shows:\n%s\n%s", res, out)
			}
		})
	}
}
