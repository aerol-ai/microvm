package safety

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Live run m4p-1205a failed at its nodes step. The NodePool's first machine
// was Ready and tagged about 30 s after it launched, but the check waited
// out its 8 minutes. It looked the machine up with a tag filter, and Auto
// Mode's machines are EC2 managed instances, which EC2 leaves out of
// filtered and listed describe calls by default. wait_until sent each
// try's output to /dev/null, so the log said only "timed out". These run
// the kits' own functions around a fake kubectl (an Auto Mode node, in the
// shape the run's diagnostics showed) and a fake aws that acts like EC2: it
// answers a call that names the instance ID, and a tag filter gets nothing.
// No AWS, no network.

const probeInstance = "i-0123456789abcdef0"

// autoModeNodes is `kubectl get nodes -o json` with these Auto Mode nodes.
func autoModeNodes(t *testing.T, nodes ...map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "List", "items": nodes, "metadata": map[string]string{"resourceVersion": ""}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// autoModeNode is one node of NodePool aerolvm, named after its machine as
// Auto Mode names them.
func autoModeNode(id, ready, providerID string) map[string]any {
	return map[string]any{
		"apiVersion": "v1", "kind": "Node",
		"metadata": map[string]any{"name": id, "labels": map[string]string{
			"eks.amazonaws.com/compute-type": "auto", "karpenter.sh/nodepool": "aerolvm",
			"node.kubernetes.io/instance-type": "m6i.xlarge", "topology.kubernetes.io/zone": "us-east-1b",
		}},
		"spec": map[string]any{"providerID": providerID},
		"status": map[string]any{"conditions": []map[string]string{
			{"type": "MemoryPressure", "status": "False"},
			{"type": "Ready", "status": ready},
			{"type": "KernelReady", "status": "True"},
			{"type": "NetworkingReady", "status": "True"},
		}},
	}
}

// ec2Answer is `aws ec2 describe-instances --instance-ids <id> --output
// json` for a managed instance in the given state with the given tags.
func ec2Answer(t *testing.T, id, state string, tags map[string]string) string {
	t.Helper()
	var tl []map[string]string
	for k, v := range tags {
		tl = append(tl, map[string]string{"Key": k, "Value": v})
	}
	raw, err := json.Marshal(map[string]any{"Reservations": []any{map[string]any{
		"OwnerId": "111122223333",
		"Instances": []any{map[string]any{
			"InstanceId": id, "InstanceType": "m6i.xlarge",
			"State":    map[string]any{"Name": state},
			"Tags":     tl,
			"Operator": map[string]any{"Managed": true, "Principal": "eks.amazonaws.com"},
		}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// runHarness runs script under bash 4 with env added, in at most 60 s.
func runHarness(t *testing.T, script string, env ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	f := filepath.Join(t.TempDir(), "harness.sh")
	if err := os.WriteFile(f, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, bash4(t), f)
	cmd.Env = append(m4Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("harness: %v\n%s", err, out)
	}
	return string(out)
}

// noWaitFiles fails when a wait left its output file in the state folder.
func noWaitFiles(t *testing.T, sd string) {
	t.Helper()
	if left, _ := filepath.Glob(filepath.Join(sd, ".wait.*")); len(left) != 0 {
		t.Errorf("wait_until left %v", left)
	}
}

// otherNode is a node of the NodePool listed before the run's own node,
// with a running machine tagged as given.
type otherNode struct {
	id, ready string
	tags      map[string]string
}

func TestM4NodesProbeFindsTheMachineByInstanceID(t *testing.T) {
	both := map[string]string{"aerol:run": "m4t-1", "eks:eks-cluster-name": "m4t-1", "aerol:purpose": "k8s-phase0"}
	run2 := map[string]string{"aerol:run": "m4t-2", "eks:eks-cluster-name": "m4t-2"}
	cases := []struct {
		desc, ready, providerID, state string
		tags                           map[string]string
		others                         []otherNode
		awsErr                         string
		pass                           bool
		says                           []string // in the log, after the time-out line
		askAWS                         bool
	}{
		{desc: "Ready and tagged", ready: "True", state: "running", tags: both, pass: true, askAWS: true},
		// The run's machine comes last, so the probe must ask about each
		// Ready node in turn and not stop at the first wrong one.
		{desc: "several nodes, one of them this run's", ready: "True", state: "running", tags: both, pass: true, askAWS: true,
			others: []otherNode{
				{id: "i-0a1b2c3d4e5f60718", ready: "True", tags: run2},
				{id: "i-0b2c3d4e5f6071829", ready: "True"},
				{id: "i-0c3d4e5f607182930", ready: "False", tags: run2},
			}},
		{desc: "no run tag", ready: "True", state: "running", askAWS: true,
			tags: map[string]string{"eks:eks-cluster-name": "m4t-1"},
			says: []string{"last try: instance " + probeInstance + " has no tag aerol:run"}},
		{desc: "another run's tag", ready: "True", state: "running", askAWS: true,
			tags: map[string]string{"aerol:run": "m4t-2", "eks:eks-cluster-name": "m4t-1"},
			says: []string{"last try: instance " + probeInstance + " has tag aerol:run=m4t-2, not m4t-1"}},
		{desc: "another cluster's tag", ready: "True", state: "running", askAWS: true,
			tags: map[string]string{"aerol:run": "m4t-1", "eks:eks-cluster-name": "m4t-2"},
			says: []string{"has tag eks:eks-cluster-name=m4t-2, not m4t-1"}},
		{desc: "not running yet", ready: "True", state: "pending", tags: both, askAWS: true,
			says: []string{"instance " + probeInstance + " is pending, not running"}},
		{desc: "node not Ready", ready: "False", state: "running", tags: both,
			says: []string{"node " + probeInstance + " is not Ready"}},
		{desc: "no providerID yet", ready: "True", state: "running", tags: both, providerID: "-",
			says: []string{"node " + probeInstance + " has no EC2 instance in spec.providerID"}},
		{desc: "AWS refuses", ready: "True", state: "running", tags: both, askAWS: true,
			awsErr: "An error occurred (UnauthorizedOperation): not allowed for arn:aws:sts::111122223333:assumed-role/x",
			says: []string{"last try: An error occurred (UnauthorizedOperation): not allowed for arn:aws:sts::<account>:assumed-role/x",
				"last try: instance " + probeInstance + ": AWS gave no answer"}},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			dir := t.TempDir()
			sd, bin, ec2 := filepath.Join(dir, "sd"), filepath.Join(dir, "bin"), filepath.Join(dir, "ec2")
			for _, d := range []string{sd, bin, ec2} {
				if err := os.Mkdir(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			pid := "aws:///us-east-1b/" + probeInstance
			if c.providerID == "-" {
				pid = ""
			}
			files := map[string]string{
				filepath.Join(ec2, probeInstance+".json"): ec2Answer(t, probeInstance, c.state, c.tags),
				filepath.Join(sd, "clock"):                "1000",
				filepath.Join(bin, "kubectl"):             "#!/bin/sh\necho \"kubectl $*\" >> \"$FAKE_LOG\"\ncat \"$FAKE_NODES\"\n",
				// Like EC2 for a managed instance: a tag filter finds
				// nothing; a call that names the instance gets it.
				filepath.Join(bin, "aws"): `#!/bin/sh
echo "aws $*" >> "$FAKE_LOG"
case " $* " in *" --filters "*) exit 0 ;; esac
if [ -n "$FAKE_AWS_ERR" ]; then echo "$FAKE_AWS_ERR" >&2; exit 254; fi
id= prev=
for a in "$@"; do [ "$prev" = --instance-ids ] && id=$a; prev=$a; done
if [ -f "$FAKE_EC2/$id.json" ]; then cat "$FAKE_EC2/$id.json"; else echo '{"Reservations": []}'; fi
`,
			}
			var nodes []map[string]any
			for _, o := range c.others {
				nodes = append(nodes, autoModeNode(o.id, o.ready, "aws:///us-east-1a/"+o.id))
				files[filepath.Join(ec2, o.id+".json")] = ec2Answer(t, o.id, "running", o.tags)
			}
			files[filepath.Join(dir, "nodes.json")] = autoModeNodes(t, append(nodes, autoModeNode(probeInstance, c.ready, pid))...)
			for f, body := range files {
				if err := os.WriteFile(f, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			log := filepath.Join(dir, "calls")
			script := `set -euo pipefail
sd="$SD"; dry=0; name=m4t-1
say() { echo "$*" >> "$sd/m4.log"; }
kr() { kubectl --kubeconfig "$sd/kubeconfig" "$@"; }
now() { cat "$sd/clock"; }
sleep() { echo $(( $(cat "$sd/clock") + $1 )) > "$sd/clock"; }
` + shellFunc(t, "m1/m1-lib.sh", "masked") + shellFunc(t, "m1/m1-lib.sh", "wait_until") +
				shellFunc(t, "m4/m4-eks.sh", "tagged_machine_ready") + shellFunc(t, "m4/m4-eks.sh", "ready_instance_ids") +
				shellFunc(t, "m4/m4-eks.sh", "machine_tagged") + `
if wait_until 15 "a machine of NodePool aerolvm Ready, tagged aerol:run=$name" tagged_machine_ready us-east-1; then
  echo PASSED
else
  echo FAILED
fi
`
			out := runHarness(t, script, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "SD="+sd,
				"FAKE_LOG="+log, "FAKE_NODES="+filepath.Join(dir, "nodes.json"), "FAKE_EC2="+ec2,
				"FAKE_AWS_ERR="+c.awsErr)
			mlog, calls := readLog(t, filepath.Join(sd, "m4.log")), readLog(t, log)
			want := "FAILED"
			if c.pass {
				want = "PASSED"
			}
			if strings.TrimSpace(out) != want {
				t.Fatalf("the probe: %q, want %s\nlog:\n%s\ncalls:\n%s", out, want, mlog, calls)
			}
			if !c.pass && !strings.Contains(mlog, "timed out after 15s: a machine of NodePool aerolvm Ready, tagged aerol:run=m4t-1") {
				t.Errorf("no time-out line:\n%s", mlog)
			}
			for _, s := range c.says {
				if !strings.Contains(mlog, s) {
					t.Errorf("the log does not say %q:\n%s", s, mlog)
				}
			}
			if strings.Contains(mlog, "111122223333") {
				t.Errorf("the log shows the account ID:\n%s", mlog)
			}
			if !strings.Contains(calls, "kubectl --kubeconfig "+sd+"/kubeconfig get nodes -l karpenter.sh/nodepool=aerolvm -o json") {
				t.Errorf("the nodes were not read as JSON:\n%s", calls)
			}
			asked := func(id string) bool {
				return strings.Contains(calls, "aws ec2 describe-instances --region us-east-1 --instance-ids "+id+" --output json")
			}
			if asked(probeInstance) != c.askAWS {
				t.Errorf("asked AWS about %s: %v, want %v:\n%s", probeInstance, asked(probeInstance), c.askAWS, calls)
			}
			// A node that is not Ready has no machine to ask about yet.
			for _, o := range c.others {
				if want := o.ready == "True"; asked(o.id) != want {
					t.Errorf("asked AWS about %s: %v, want %v:\n%s", o.id, asked(o.id), want, calls)
				}
			}
			if strings.Contains(calls, "--filters") {
				t.Errorf("a tag filter, which never sees an Auto Mode machine:\n%s", calls)
			}
			noWaitFiles(t, sd)
		})
	}
}

// Both copies of wait_until (m1-lib.sh's, for the M1 and M4 kits, and
// eks-bank.sh's) keep the last try's exit status and output for the log,
// masked, and leave no file behind. The probe still runs in the caller's
// shell: what it sets stays set. Its third line puts an account ID across
// column 300, where the log cuts a line: cut before the mask, the log
// would show the ID's first six digits.
func TestWaitUntilLogsTheLastTry(t *testing.T) {
	probe := `probe() {
  n=$(( $(cat "$sd/n" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$sd/n"; seen=$n
  echo "try $n out at 1733400000000 ms"
  echo "try $n: denied for arn:aws:iam::111122223333:role/x" >&2
  printf -v pad '%*s' 282 ''; echo "try $n long: ${pad// /x}111122223333 end"
  [[ "$n" -ge "$PASS_AT" ]] && return 0
  return 3
}
`
	// Both limits give three tries: m1-lib.sh's polls every 5 s on its
	// clock; eks-bank.sh's makes one try per 10 s and reads no clock.
	for _, kit := range []struct{ script, limit, clock string }{
		{"m1/m1-lib.sh", "15", `now() { cat "$sd/clock"; }
sleep() { echo $(( $(cat "$sd/clock") + $1 )) > "$sd/clock"; }
`},
		{"eks-bank.sh", "30", "sleep() { :; }\n"},
	} {
		for _, c := range []struct {
			passAt string
			pass   bool
		}{{"3", true}, {"99", false}} {
			t.Run(kit.script+"/pass-at-"+c.passAt, func(t *testing.T) {
				sd := t.TempDir()
				if err := os.WriteFile(filepath.Join(sd, "clock"), []byte("1000"), 0o644); err != nil {
					t.Fatal(err)
				}
				script := `set -euo pipefail
sd="$SD"; dry=0; seen=0
say() { echo "$*" >> "$sd/log"; }
` + kit.clock + probe + shellFunc(t, kit.script, "masked") + shellFunc(t, kit.script, "wait_until") + `
if wait_until ` + kit.limit + ` "the probe" probe; then echo "PASSED seen=$seen"; else echo "FAILED seen=$seen"; fi
`
				out := strings.TrimSpace(runHarness(t, script, "SD="+sd, "PASS_AT="+c.passAt))
				log := readLog(t, filepath.Join(sd, "log"))
				want := "PASSED seen=3"
				if !c.pass {
					want = "FAILED seen=3"
				}
				if out != want {
					t.Fatalf("got %q, want %q\nlog:\n%s", out, want, log)
				}
				if c.pass {
					if log != "" {
						t.Errorf("a wait that passed logged:\n%s", log)
					}
				} else {
					// A 13-digit number (a time in ms) is not an account ID.
					// The long line: 294 characters, then the mask cut at 300.
					for _, s := range []string{"timed out after " + kit.limit + "s", "last try: exit status 3", "last try: try 3 out at 1733400000000 ms",
						"last try: try 3: denied for arn:aws:iam::<account>:role/x",
						"last try: try 3 long: " + strings.Repeat("x", 282) + "<accou\n"} {
						if !strings.Contains(log+"\n", s) {
							t.Errorf("the log does not say %q:\n%s", s, log)
						}
					}
					if strings.Contains(log, "1111") || strings.Contains(log, "try 2") {
						t.Errorf("the log shows the account ID, or part of it, or an older try:\n%s", log)
					}
				}
				noWaitFiles(t, sd)
			})
		}
	}
}
