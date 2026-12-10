package safety

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The M2 spike kit (k8s/m2: spa.sh, spb.sh, leak-check.sh) spends real AWS
// money when it runs. These tests run the scripts for real around a fake
// `aws` that fails and records every call, and pin the guards that keep a
// run short and safe: nothing reaches AWS without --i-have-owner-approval,
// --dry-run prints every call and makes none, the cost is printed first and
// a run past its ceiling is refused, and every machine carries the spike's
// owner tag, a hard deadline and no inbound access. Offline: no AWS, no
// network.

// m2Run runs one kit script with a fake aws first on PATH and its state in
// a temp folder. It returns the combined output, the exit code and the
// calls the fake aws received.
func m2Run(t *testing.T, script string, env []string, args ...string) (string, int, string) {
	t.Helper()
	return m2RunAt(t, k8sFile(t, "m2", script), env, args...)
}

// m2RunAt is m2Run for a script at any path (a kit copied into a repo of
// the test's own).
func m2RunAt(t *testing.T, script string, env []string, args ...string) (string, int, string) {
	t.Helper()
	needTools(t, "python3", "git")
	bin := t.TempDir()
	calls := filepath.Join(t.TempDir(), "aws-calls")
	fake := "#!/bin/sh\necho \"$*\" >> \"$FAKE_AWS_CALLS\"\nexit 99\n"
	if err := os.WriteFile(filepath.Join(bin, "aws"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", append([]string{script}, args...)...)
	cmd.Env = append(os.Environ(), append([]string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"FAKE_AWS_CALLS=" + calls,
		"M2_STATE=" + t.TempDir(),
		"AEROL_PYTHON=python3",
		"DRY_RUN=0",
	}, env...)...)
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("%s: %v", script, err)
	}
	got, _ := os.ReadFile(calls)
	return string(out), code, string(got)
}

func TestM2SpikeDryRunPrintsEveryCallAndMakesNone(t *testing.T) {
	cases := []struct {
		script string
		args   []string
		want   []string
	}{
		{"spa.sh", []string{"--dry-run", "--run", "m2t-spa"}, []string{
			"COST planned", `"NestedVirtualization": "enabled"`, `"InstanceType": "c5.metal"`,
			`"InstanceType": "m8i.4xlarge"`, "'FCK ' lines", "'SPA ' lines",
		}},
		{"spa.sh", []string{"--dry-run", "--run", "m2t-spa2", "--legs", "bench-m8i-redial"}, []string{
			`"InstanceType": "m8i.xlarge"`,
		}},
		// M2 (a): SP-A in the worker pod, fckind's spa proof.
		{"spa.sh", []string{"--dry-run", "--run", "m2t-spa3", "--legs", "pod-m8i"}, []string{
			`"InstanceType": "m8i.2xlarge"`, `"NestedVirtualization": "enabled"`, "'FCK ' lines",
		}},
		{"spb.sh", []string{"--dry-run", "--run", "m2t-spb"}, []string{
			"COST planned", `"EnclaveOptions": {"Enabled": true}`, "al2023-ami-kernel-6.18-x86_64", "'SPB ' lines",
		}},
	}
	for _, c := range cases {
		out, code, calls := m2Run(t, c.script, nil, c.args...)
		if code != 0 {
			t.Fatalf("%s %v: exit %d\n%s", c.script, c.args, code, out)
		}
		if calls != "" {
			t.Fatalf("%s %v: a dry run called aws:\n%s", c.script, c.args, calls)
		}
		for _, w := range append(c.want,
			"dry-run: ec2.run_instances(",
			`"ClientToken": "`,
			`"InstanceInitiatedShutdownBehavior": "terminate"`,
			`{"Key": "owner", "Value": "aerolvm-spike"}`,
			`{"Key": "itest", "Value": "true"}`,
			`"ResourceType": "volume"`, `"ResourceType": "network-interface"`,
			"create-security-group", "Value=aerolvm-spike-m2t-",
			"terminate-instances", "wait instance-terminated", "delete-security-group",
			"leak check instances", "leak check volumes", "leak check security groups",
		) {
			if !strings.Contains(out, w) {
				t.Errorf("%s %v: output lacks %q", c.script, c.args, w)
			}
		}
		// The machines get no inbound rule, and nothing is copied over SSH.
		for _, bad := range []string{"authorize-security-group-ingress", "KeyName", "ssh "} {
			if strings.Contains(out, bad) {
				t.Errorf("%s %v: output has %q", c.script, c.args, bad)
			}
		}
		// Every PUT link a machine gets is SigV4 (launch.py presign-put):
		// boto3's S3 default in us-east-1 is SigV2. (The pod leg has none.)
		if n := strings.Count(out, "generate_presigned_url(put_object"); n != strings.Count(out, ") signed with s3v4") {
			t.Errorf("%s %v: %d PUT links, not all SigV4\n%s", c.script, c.args, n, out)
		}
		// No KMS step, no KMS key to pay for.
		if strings.Contains(out, "kms-key") {
			t.Errorf("%s %v: a KMS key in the cost with no KMS step", c.script, c.args)
		}
	}
}

func TestM2SpikeRefusesWithoutOwnerApproval(t *testing.T) {
	for _, script := range []string{"spa.sh", "spb.sh"} {
		out, code, calls := m2Run(t, script, nil, "--run", "m2t-refuse")
		if code != 4 {
			t.Fatalf("%s without approval: exit %d, want 4\n%s", script, code, out)
		}
		if calls != "" {
			t.Fatalf("%s without approval called aws:\n%s", script, calls)
		}
		if !strings.Contains(out, "COST planned") || !strings.Contains(out, "REFUSED") {
			t.Errorf("%s without approval: want the cost, then a refusal\n%s", script, out)
		}
	}
}

func TestM2SpikeRefusesPastTheCeilingOrWithNoPrice(t *testing.T) {
	cases := []struct {
		script string
		env    []string
		args   []string
		want   string
	}{
		{"spa.sh", nil, []string{"--i-have-owner-approval", "--run", "m2t-ceil", "--ceiling", "1"}, "passes the ceiling"},
		{"spb.sh", []string{"M2_SPB_TYPE=x9.unpriced"}, []string{"--i-have-owner-approval", "--run", "m2t-price"}, "no price for x9.unpriced"},
	}
	for _, c := range cases {
		out, code, calls := m2Run(t, c.script, c.env, c.args...)
		if code != 3 || calls != "" || !strings.Contains(out, c.want) {
			t.Fatalf("%s %v: exit %d (want 3), aws calls %q, output:\n%s", c.script, c.args, code, calls, out)
		}
	}
}

func TestM2SpikeRejectsBadInput(t *testing.T) {
	cases := []struct {
		script string
		env    []string
		args   []string
	}{
		{"spa.sh", nil, []string{"--dry-run", "--run", "m2t-bad", "--legs", "bench-x"}},
		{"spa.sh", nil, []string{"--dry-run", "--run", "m2t-bad", "--legs", "bench-m8i,bench-m8i"}},
		{"spa.sh", nil, []string{"--dry-run", "--run", "Bad Name"}},
		{"spb.sh", []string{"M2_SPB_STEPS=step1 rm"}, []string{"--dry-run", "--run", "m2t-bad"}},
		{"spb.sh", nil, []string{"--dry-run", "--run", "m2t-bad", "--legs", "x"}},
		// The Nitro live check's guest steps boot AerolVM's guest files:
		// none given, or ones that are not the commit's pinned files, and
		// nothing starts.
		{"spb.sh", []string{"M2_SPB_STEPS=eif-attest", "M2_SPB_GUEST_DIR="}, []string{"--dry-run", "--run", "m2t-bad"}},
		{"spb.sh", []string{"M2_SPB_STEPS=kernel-direct sandboxd", "M2_SPB_GUEST_DIR=" + t.TempDir()}, []string{"--dry-run", "--run", "m2t-bad"}},
	}
	for _, c := range cases {
		out, code, calls := m2Run(t, c.script, c.env, c.args...)
		if code != 2 || calls != "" {
			t.Errorf("%s %v %v: exit %d (want 2), aws calls %q\n%s", c.script, c.env, c.args, code, calls, out)
		}
	}
}

func TestM2LeakCheckIsReadOnly(t *testing.T) {
	out, code, calls := m2Run(t, "leak-check.sh", nil, "--dry-run", "--all")
	if code != 0 || calls != "" {
		t.Fatalf("leak-check --dry-run: exit %d, aws calls %q\n%s", code, calls, out)
	}
	// Machines, disks, network interfaces, groups, KMS keys, and the kit in
	// S3.
	verbs := regexp.MustCompile(`leak check [A-Za-z0-9 ]+: aws (ec2|s3api|resourcegroupstaggingapi) ([a-z0-9-]+)`)
	found := verbs.FindAllStringSubmatch(out, -1)
	if len(found) != 6 {
		t.Fatalf("want 6 checks, got %d\n%s", len(found), out)
	}
	for _, m := range found {
		if !strings.HasPrefix(m[2], "describe-") && !strings.HasPrefix(m[2], "list-") && !strings.HasPrefix(m[2], "get-") {
			t.Errorf("leak check makes a call that is not read-only: %s %s", m[1], m[2])
		}
	}
	if !strings.Contains(out, "list-objects-v2") || !strings.Contains(out, "builds/spike-m2/") {
		t.Errorf("leak check does not look at the kit in S3\n%s", out)
	}
}

// m2_follow reads each machine's serial console every 20 s; AWS returns its
// last 64 KB each time. Each line must reach the leg's file once: a line
// printed twice by the machine shows twice, a line that only contains the
// prefix is not taken, a console that rolled over is picked up after the
// last line seen, and a machine that ends before DONE stops the watch.
func TestM2FollowPrintsEachConsoleLineOnce(t *testing.T) {
	needTools(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	// The fake answers call n for an instance with console-<id>-<n>, or the
	// last one there is; describe-instances says terminated once gone-<id>
	// exists.
	fake := `#!/bin/bash
id=""; prev=""
for a in "$@"; do [[ "$prev" == --instance-id || "$prev" == --instance-ids ]] && id="$a"; prev="$a"; done
case "$1 $2" in
  "ec2 get-console-output")
    n=$(cat "$FAKE/n-$id" 2>/dev/null || echo 0); n=$((n + 1)); echo $n > "$FAKE/n-$id"
    while [[ $n -gt 1 && ! -e "$FAKE/console-$id-$n" ]]; do n=$((n - 1)); done
    cat "$FAKE/console-$id-$n" ;;
  "ec2 describe-instances") if [[ -e "$FAKE/gone-$id" ]]; then echo terminated; else echo running; fi ;;
  *) exit 99 ;;
esac
`
	files := map[string]string{
		"bin/aws": fake,
		// a: one line more each call, a repeated line, CRLF endings.
		"console-i-a-1": "boot noise\r\nSPA start\r\n",
		"console-i-a-2": "boot noise\r\nSPA start\r\nSPA same\r\nSPA same\r\n",
		"console-i-a-3": "boot noise\r\nSPA start\r\nSPA same\r\nSPA same\r\nnoise SPA inside\r\nSPA DONE\r\n",
		// b: the console rolls over between calls.
		"console-i-b-1": "FCK one\nFCK two\nFCK three\n",
		"console-i-b-2": "FCK three\nFCK four\nFCK five\n",
		"console-i-b-3": "FCK five\nFCK DONE\n",
		// c: the machine is gone before DONE.
		"console-i-c-1": "SPB first\n",
		"gone-i-c":      "",
	}
	for name, body := range files {
		mode := os.FileMode(0o644)
		if strings.HasPrefix(name, "bin/") {
			mode = 0o755
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	script := `set -euo pipefail
. "$LIB"
sleep() { :; }
dry=0 sd="$FAKE" report="$FAKE/report.txt"
: >"$report"
leg_names=(a b c) leg_ids=(i-a i-b i-c) leg_prefix=(SPA FCK SPB)
leg_state=(open open open) leg_last=("" "" "") leg_seen=(0 0 0)
m2_follow 5
echo "states: ${leg_state[*]}"
`
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FAKE="+dir, "LIB="+k8sFile(t, "m2", "lib.sh"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("m2_follow: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "states: finished finished gone") {
		t.Fatalf("leg states: want finished finished gone\n%s", out)
	}
	want := map[string]string{
		"a.txt": "SPA start\nSPA same\nSPA same\nSPA DONE\n",
		"b.txt": "FCK one\nFCK two\nFCK three\nFCK four\nFCK five\nFCK DONE\n",
		"c.txt": "SPB first\n",
	}
	for f, w := range want {
		got, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != w {
			t.Errorf("%s:\ngot  %q\nwant %q", f, got, w)
		}
	}
}

// m2StandIn is a stand-in for sandboxd's v1 API, just enough for
// spa-bench.py's base phase. Every stop and start succeeds. A sandbox for
// which broken(its creation number) is true comes back from each start the
// way a rebooted guest would: a new boot ID and an empty /tmp.
type m2StandIn struct {
	mu     sync.Mutex
	n      int
	broken func(n int) bool
	sb     map[string]*m2Guest
	// unreachable: a guest of this creation number answers its first exec
	// after each start with 502 "toolbox unavailable", the way a restored
	// guest with a stale gateway MAC did (m2a-pod-1201b).
	unreachable func(n int) bool
	// vars is what GET /debug/vars answers (nil: 404).
	vars map[string]any
	// deleteCode, when set, is what every DELETE answers, and the sandbox
	// stays listed.
	deleteCode int
	// timing, when set, is each create's Server-Timing, one header value an
	// element, by its creation number (nil: "create;dur=50.0").
	timing func(n int) []string
}

type m2Guest struct {
	n       int
	boot    string
	marker  bool
	busy    bool
	counter int
	stale   bool
	deleted bool
}

func (s *m2StandIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case r.URL.Path == "/health":
		reply(200, map[string]bool{"ok": true})
	case r.URL.Path == "/debug/vars" && s.vars != nil:
		reply(200, s.vars)
	case r.Method == "POST" && r.URL.Path == "/v1/templates":
		reply(201, map[string]string{"id": "tpl-standin"})
	case r.Method == "GET" && len(parts) == 3 && parts[1] == "templates":
		reply(200, map[string]string{"id": parts[2], "status": "ready"})
	case r.Method == "POST" && r.URL.Path == "/v1/sandboxes":
		s.n++
		id := fmt.Sprintf("sb-standin-%04d", s.n)
		s.sb[id] = &m2Guest{n: s.n, boot: fmt.Sprintf("%032x", s.n*1000)}
		if s.timing == nil {
			w.Header().Set("Server-Timing", "create;dur=50.0")
		} else {
			for _, v := range s.timing(s.n) {
				w.Header().Add("Server-Timing", v)
			}
		}
		reply(201, map[string]string{"id": id, "status": "started"})
	case r.Method == "GET" && r.URL.Path == "/v1/sandboxes":
		list := []map[string]string{}
		for id, g := range s.sb {
			if !g.deleted {
				list = append(list, map[string]string{"id": id, "status": "started"})
			}
		}
		reply(200, list)
	case len(parts) < 3 || parts[1] != "sandboxes" || s.sb[parts[2]] == nil:
		reply(404, map[string]string{"error": "not found"})
	case r.Method == "DELETE" && s.deleteCode != 0:
		reply(s.deleteCode, map[string]string{"error": "delete failed"})
	case r.Method == "GET", r.Method == "DELETE":
		s.sb[parts[2]].deleted = s.sb[parts[2]].deleted || r.Method == "DELETE"
		reply(200, map[string]string{"id": parts[2], "status": "started"})
	case len(parts) == 4 && parts[3] == "stop":
		reply(200, map[string]string{})
	case len(parts) == 4 && parts[3] == "start":
		g := s.sb[parts[2]]
		if s.broken(g.n) {
			g.boot = fmt.Sprintf("%032x", g.n*1000+g.counter+7)
			g.marker, g.counter = false, 0
		}
		g.stale = s.unreachable != nil && s.unreachable(g.n)
		reply(200, map[string]string{})
	case strings.HasSuffix(r.URL.Path, "/toolbox/process/execute") && s.sb[parts[2]].stale:
		// Slower than the bench's SPA_EXEC_WAIT (0.2 s here), as the live
		// 15-30 s were than its 5 s: the first answer is the last.
		s.sb[parts[2]].stale = false
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("toolbox unavailable\n"))
	case strings.HasSuffix(r.URL.Path, "/toolbox/process/execute"):
		g := s.sb[parts[2]]
		var body struct {
			Command string `json:"command"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		out := "agent-ok\n5.10.245"
		switch {
		case strings.Contains(body.Command, "setsid nohup"):
			g.busy, out = true, ""
		case strings.Contains(body.Command, "echo spa-marker"):
			g.marker, out = true, g.boot+"\n"
		case strings.Contains(body.Command, "cat /tmp/marker"):
			out = g.boot + "\n"
			if g.marker {
				out += "spa-marker\n"
			}
			if g.busy && g.marker {
				g.counter++
				out += fmt.Sprintf("%d\n", g.counter)
			} else if !g.busy {
				out += "0\n"
			}
		}
		reply(200, map[string]string{"stdout": out})
	default:
		reply(404, map[string]string{"error": "no route"})
	}
}

// The pause/resume verdict is every cycle intact, not only none lost: a
// start that works but hands back a rebooted guest must fail the bench and
// SP-A's verdict (review of #1483). Every third sandbox here comes back
// from each start with a new boot ID and an empty /tmp; the same run with
// no broken sandbox passes.
func TestM2BenchFailsWhenAResumeLosesTheGuestsMemory(t *testing.T) {
	needTools(t, "python3")
	cases := []struct {
		name    string
		broken  func(int) bool
		bench   string
		verdict string
	}{
		{"every third sandbox rebooted", func(n int) bool { return n%3 == 0 }, "-> FAIL", "VERDICT SP-A: NO GO"},
		{"every sandbox intact", func(int) bool { return false }, "-> PASS", "VERDICT SP-A: go"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(&m2StandIn{broken: c.broken, sb: map[string]*m2Guest{}})
			defer srv.Close()
			home := t.TempDir()
			if err := os.WriteFile(filepath.Join(home, "pat"), []byte("standin\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("python3", "-I", k8sFile(t, "m2", "spa-bench.py"), "base",
				"--samples", "2", "--cycles", "6", "--idle-cycles", "3", "--leg", "standin")
			cmd.Env = append(os.Environ(), "SPA_API="+srv.URL, "SPA_HOME="+home, "SPA_CYCLE_GAP=0", "SPA_EXEC_WAIT=0.2")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("spa-bench.py: %v\n%s", err, out)
			}
			var spa []string
			for _, l := range strings.Split(string(out), "\n") {
				if strings.HasPrefix(l, "SPA ") {
					spa = append(spa, l)
				}
				if strings.HasPrefix(l, "SPA VERDICT pause/resume") && !strings.HasSuffix(l, c.bench) {
					t.Errorf("bench verdict: want %q at the end\n%s", c.bench, l)
				}
			}
			if !strings.Contains(string(out), "SPA VERDICT pause/resume") {
				t.Fatalf("no pause/resume verdict\n%s", out)
			}
			// verdict.py over the leg, with a passing warm row: the
			// pause/resume row alone decides.
			state := t.TempDir()
			leg := strings.Join(append(spa, "SPA VERDICT warm create p50 20.0 ms over 20 hits of 20 (go: under 100 ms) -> PASS", "SPA DONE"), "\n") + "\n"
			if err := os.WriteFile(filepath.Join(state, "bench-m8i.txt"), []byte(leg), 0o644); err != nil {
				t.Fatal(err)
			}
			vout, _ := exec.Command("python3", "-I", k8sFile(t, "m2", "verdict.py"), state).CombinedOutput()
			if !strings.Contains(string(vout), c.verdict) {
				t.Errorf("verdict.py: want %q\n%s", c.verdict, vout)
			}
		})
	}
}

// A failed pause/resume verdict says why: the first exec after each resume
// with its time, tries and last answer (HTTP code and body), the spread of
// those answers, and the pool and toolbox counters from /debug/vars.
// m2a-pod-1201b printed only "20 of 40 intact" and p50 30,002 ms.
func TestM2BenchPrintsWhyPauseResumeFailed(t *testing.T) {
	needTools(t, "python3")
	srv := httptest.NewServer(&m2StandIn{broken: func(int) bool { return false }, sb: map[string]*m2Guest{},
		unreachable: func(int) bool { return true },
		vars: map[string]any{"aerolvm_vmm_pool_acquire_total": map[string]int{"miss": 20},
			"aerolvm_firecracker_warm_skips_total":            map[string]int{"egress_block_all": 3},
			"aerolvm_vmm_pool_acquire_latency_seconds_bucket": map[string]int{"0.005": 1}, "memstats": map[string]int{"Alloc": 1}}})
	defer srv.Close()
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "pat"), []byte("standin-token-never-printed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-I", k8sFile(t, "m2", "spa-bench.py"), "base",
		"--samples", "1", "--cycles", "3", "--idle-cycles", "1", "--leg", "standin")
	cmd.Env = append(os.Environ(), "SPA_API="+srv.URL, "SPA_HOME="+home, "SPA_CYCLE_GAP=0", "SPA_EXEC_WAIT=0.2")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("spa-bench.py: %v\n%s", err, out)
	}
	o := string(out)
	for _, want := range []string{
		"SPA VERDICT pause/resume",
		`SPA pause/resume (busy) first exec after resume, last answer by HTTP code: {"502": 3}`,
		"SPA pause/resume (busy) cycle 0: stop ",
		` in 1 tries, last HTTP 502 "{\"raw\": \"toolbox unavailable\\n\"}"; not intact`,
		"-> FAIL",
		`SPA pause/resume vars {"aerolvm_firecracker_warm_skips_total":{"egress_block_all":3},"aerolvm_vmm_pool_acquire_total":{"miss":20}}`,
	} {
		if !strings.Contains(o, want) {
			t.Errorf("no %q in the bench's output:\n%s", want, o)
		}
	}
	if strings.Contains(o, "standin-token-never-printed") {
		t.Error("the bench printed its token")
	}
}

// A failed warm verdict says why: the first samples' Server-Timing stages
// (a miss has no fc_warm, and shows the cold load it took) and the pool's
// counters from /debug/vars. m2a-pod-1201b printed only "0 hits of 20".
func TestM2BenchPrintsWhyWarmFailed(t *testing.T) {
	needTools(t, "python3")
	srv := httptest.NewServer(&m2StandIn{broken: func(int) bool { return false }, sb: map[string]*m2Guest{},
		vars: map[string]any{"aerolvm_vmm_pool_slots": map[string]int{"tpl-standin:loaded": 4},
			"aerolvm_firecracker_warm_skips_total": map[string]int{"egress_block_all": 2}}})
	defer srv.Close()
	home := t.TempDir()
	for name, body := range map[string]string{"pat": "standin\n", "spa-state.json": `{"template": "tpl-standin"}`} {
		if err := os.WriteFile(filepath.Join(home, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("python3", "-I", k8sFile(t, "m2", "spa-bench.py"), "warm", "--samples", "2", "--depth", "4", "--leg", "standin")
	cmd.Env = append(os.Environ(), "SPA_API="+srv.URL, "SPA_HOME="+home,
		"SPA_WARM_FIRST_HIT_WAIT=0.1", "SPA_WARM_POLL=0", "SPA_WARM_SETTLE=0", "SPA_WARM_GAP=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("spa-bench.py: %v\n%s", err, out)
	}
	for _, want := range []string{
		"SPA VERDICT warm create p50 None ms over 0 hits of 2 (go: under 100 ms) -> FAIL",
		"SPA INFO warm create: no warm hits, so no worker time or cluster cost to give",
		`SPA warm sample 0: `, `{"create": 50.0}`,
		`SPA warm vars {"aerolvm_firecracker_warm_skips_total":{"egress_block_all":2},"aerolvm_vmm_pool_slots":{"tpl-standin:loaded":4}}`,
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("no %q in the bench's output:\n%s", want, out)
		}
	}
}

// The warm bench says, for each create, how many VMs ran beside it: the
// started sandboxes the API lists and the pool's VMs in memory, and which
// deletes failed. A claim's time could grow with the VMs on the node, and
// the bench deletes every sandbox, so the counts should stay flat; with
// failed deletes they grow, and the line says so (M2 (a), m2a-pod-1202c).
func TestM2BenchCountsTheVMsBesideEachWarmCreate(t *testing.T) {
	needTools(t, "python3")
	for _, c := range []struct {
		deleteCode int
		want       string
	}{
		{0, "SPA warm VMs before each create: started sandboxes [0, 0, 0], pool VMs in memory [4, 4, 4]; failed deletes: none"},
		{500, "SPA warm VMs before each create: started sandboxes [0, 1, 2], pool VMs in memory [4, 4, 4]; failed deletes: [(0, 500), (1, 500), (2, 500)]"},
	} {
		srv := httptest.NewServer(&m2StandIn{broken: func(int) bool { return false }, sb: map[string]*m2Guest{},
			deleteCode: c.deleteCode, vars: map[string]any{"aerolvm_vmm_pool_handles_in_memory": 4}})
		home := t.TempDir()
		for name, body := range map[string]string{"pat": "standin\n", "spa-state.json": `{"template": "tpl-standin"}`} {
			if err := os.WriteFile(filepath.Join(home, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// No wait for a first hit: its creates would count too.
		cmd := exec.Command("python3", "-I", k8sFile(t, "m2", "spa-bench.py"), "warm", "--samples", "3", "--depth", "4", "--leg", "standin")
		cmd.Env = append(os.Environ(), "SPA_API="+srv.URL, "SPA_HOME="+home,
			"SPA_WARM_FIRST_HIT_WAIT=0", "SPA_WARM_POLL=0", "SPA_WARM_SETTLE=0", "SPA_WARM_GAP=0")
		out, err := cmd.CombinedOutput()
		srv.Close()
		if err != nil {
			t.Fatalf("spa-bench.py: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), c.want) {
			t.Errorf("deletes answering %d: no %q in the bench's output:\n%s", c.deleteCode, c.want, out)
		}
	}
}

// The phase-order control's pieces (spa-pod.sh --phase-control 1): base
// --defer-cycles makes the template and leaves pause/resume, with no
// verdict for it; cycles runs them alone, on base's template, and gives the
// verdict; warm --tag EARLY prints "SPA EARLY ..." lines, so its verdict is
// no grader's, and writes spa-warm-early.json beside the graded run's.
func TestM2BenchPhaseOrderControl(t *testing.T) {
	needTools(t, "python3")
	srv := httptest.NewServer(&m2StandIn{broken: func(int) bool { return false }, sb: map[string]*m2Guest{}})
	defer srv.Close()
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "pat"), []byte("standin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("python3", append([]string{"-I", k8sFile(t, "m2", "spa-bench.py")}, args...)...)
		// A settle of 0.3 s: a warm phase's counted creates must start
		// after it (checked on the marks below).
		cmd.Env = append(os.Environ(), "SPA_API="+srv.URL, "SPA_HOME="+home, "SPA_CYCLE_GAP=0", "SPA_EXEC_WAIT=0.2",
			"SPA_WARM_FIRST_HIT_WAIT=0", "SPA_WARM_POLL=0", "SPA_WARM_SETTLE=0.3", "SPA_WARM_GAP=0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("spa-bench.py %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	base := run("base", "--samples", "1", "--cycles", "2", "--idle-cycles", "1", "--leg", "standin", "--defer-cycles")
	if strings.Contains(base, "VERDICT") || !strings.Contains(base, "SPA pause/resume deferred to the cycles phase") {
		t.Errorf("base --defer-cycles ran pause/resume or gave a verdict:\n%s", base)
	}
	early := run("warm", "--samples", "2", "--depth", "4", "--leg", "standin", "--tag", "EARLY")
	for _, l := range strings.Split(strings.TrimSpace(early), "\n") {
		if strings.HasPrefix(l, "SPA ") && !strings.HasPrefix(l, "SPA EARLY ") {
			t.Errorf("a tagged run printed an untagged line: %q", l)
		}
	}
	if !strings.Contains(early, "SPA EARLY VERDICT warm create") {
		t.Errorf("no tagged warm verdict:\n%s", early)
	}
	if _, err := os.Stat(filepath.Join(home, "spa-warm-early.json")); err != nil {
		t.Errorf("no spa-warm-early.json: %v", err)
	}
	cycles := run("cycles", "--cycles", "2", "--idle-cycles", "1", "--leg", "standin")
	if !strings.Contains(cycles, "SPA VERDICT pause/resume: busy 2 of 2 intact (0 lost); idle 1 of 1 intact (0 lost) (go: every cycle intact) -> PASS") {
		t.Errorf("cycles gave no pause/resume verdict:\n%s", cycles)
	}
	late := run("warm", "--samples", "2", "--depth", "4", "--leg", "standin")
	if !strings.Contains(late, "\nSPA VERDICT warm create") && !strings.HasPrefix(late, "SPA VERDICT warm create") {
		t.Errorf("the graded warm run's verdict is missing:\n%s", late)
	}
	if _, err := os.Stat(filepath.Join(home, "spa-warm.json")); err != nil {
		t.Errorf("no spa-warm.json: %v", err)
	}
	cmd := exec.Command("python3", "-I", k8sFile(t, "m2", "spa-bench.py"), "warm", "--tag", "bad tag")
	cmd.Env = append(os.Environ(), "SPA_API="+srv.URL, "SPA_HOME="+home)
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "--tag wants letters, digits and -") {
		t.Errorf("a bad tag: %v\n%s", err, out)
	}

	// Each phase's edges, as m2-eks.sh's io_phase_table reads them: the
	// tag, a name, start or end, wall-clock seconds in order (never 12
	// digits in a row, which the kit's mask would hide), and n= on a warm
	// phase's counted creates, which start after the settle (a
	// --before-warm script's reads, WALWARM's, fall in it, not in them).
	for _, tc := range []struct {
		name, out string
		want      []string
	}{
		{"base", base, []string{"SPA MARK creates start", "SPA MARK creates end"}},
		{"early", early, []string{"SPA EARLY MARK warm start", "SPA EARLY MARK warm-creates start", "SPA EARLY MARK warm-creates end n=2"}},
		{"cycles", cycles, []string{"SPA MARK cycles start", "SPA MARK cycles end"}},
		{"graded", late, []string{"SPA MARK warm start", "SPA MARK warm-creates start", "SPA MARK warm-creates end n=2"}},
	} {
		var got []string
		last := 0.0
		times := map[string]float64{}
		for _, l := range strings.Split(tc.out, "\n") {
			m := benchMark.FindStringSubmatch(l)
			if m == nil {
				if strings.Contains(l, " MARK ") {
					t.Errorf("%s: a MARK line not in its form: %q", tc.name, l)
				}
				continue
			}
			at, err := strconv.ParseFloat(m[2], 64)
			if err != nil || at < last || math.Abs(at-float64(time.Now().Unix())) > 600 {
				t.Errorf("%s: %q is not a time now, in order (after %.3f)", tc.name, l, last)
			}
			last = at
			got = append(got, m[1]+m[3])
			times[m[1]] = at
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: marks %q, want %q:\n%s", tc.name, got, tc.want, tc.out)
		}
		if tag := map[string]string{"early": "SPA EARLY ", "graded": "SPA "}[tc.name]; tag != "" {
			if gap := times[tag+"MARK warm-creates start"] - times[tag+"MARK warm start"]; gap < 0.29 {
				t.Errorf("%s: the counted creates start %.3f s after the phase, inside its 0.3 s settle:\n%s", tc.name, gap, tc.out)
			}
		}
		if twelveDigits.MatchString(tc.out) {
			t.Errorf("%s: a 12-digit number the kit's mask would hide:\n%s", tc.name, tc.out)
		}
	}
	if !strings.Contains(late, "SPA warm pool: first hit ") || !strings.Contains(late, " s after this phase started") || strings.Contains(late, "restart") {
		t.Errorf("the first-hit line says what it is timed from wrongly:\n%s", late)
	}
}

// benchMark is a spa-bench.py MARK line: what it marks, its time, and what
// follows the time.
var benchMark = regexp.MustCompile(`^(SPA (?:[A-Z]+ )?MARK [a-z-]+ (?:start|end)) ([0-9]{10}\.[0-9]{3})((?: [a-z]+=[0-9]+)*)$`)

// spa.sh runs verdict.py with its output redirected into verdict.txt in the
// same folder, so that file exists (empty) while verdict.py reads the legs.
// It must not be read as a leg: runs m2-spa-1126 and m2-spa-fix-1126 printed
// "VERDICT verdict: no DONE line" and NO GO with every real leg a go.
func TestM2VerdictIgnoresItsOwnOutputFile(t *testing.T) {
	needTools(t, "python3")
	state := t.TempDir()
	leg := "SPA VERDICT pause/resume: busy 80 of 80 intact (0 lost); idle 40 of 40 intact (0 lost) (go: every cycle intact) -> PASS\n" +
		"SPA VERDICT warm create p50 75.0 ms over 10 hits of 10 (go: under 100 ms) -> PASS\nSPA DONE\n"
	for name, body := range map[string]string{"bench-m8i.txt": leg, "report.txt": "report\n", "cost.txt": "cost\n", "verdict.txt": ""} {
		if err := os.WriteFile(filepath.Join(state, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command("python3", "-I", k8sFile(t, "m2", "verdict.py"), state).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "VERDICT SP-A: go") || strings.Contains(string(out), "VERDICT verdict:") {
		t.Fatalf("want SP-A go with no verdict.txt leg; err %v\n%s", err, out)
	}
}

// A hangup (the terminal closed) runs the cleanup to its end and reports the
// run's own exit code: stderr is gone, so every write to it fails, and the
// machines, the group and the kit must still be removed and the leak check
// run (review of #1483).
func TestM2CleanupFinishesAfterAHangupWithNoTerminal(t *testing.T) {
	needTools(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	fake := "#!/bin/sh\necho \"$*\" >> \"$OUT/calls\"\ncase \"$2\" in describe-*|list-*) echo None ;; esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "aws"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	script := `set -euo pipefail
. "$LIB"
sleep() { :; }
dry=0 run=m2t-hup sd="$OUT" report="$OUT/report.txt"
m2_bucket=bkt m2_sg=sg-1 leg_ids=(i-1 i-2) m2_tmp_keys=(builds/spike-m2/m2t-hup/kit.tgz)
trap m2_finish EXIT
trap 'exit 129' HUP
exec 2>&-
kill -HUP $$
:
`
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"OUT="+dir, "LIB="+k8sFile(t, "m2", "lib.sh"))
	err := cmd.Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 129 {
		t.Fatalf("exit: %v, want 129 (the hangup's own code)", err)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	for _, w := range []string{
		"ec2 terminate-instances --region us-east-1 --instance-ids i-1 i-2",
		"ec2 wait instance-terminated",
		"ec2 delete-security-group --region us-east-1 --group-id sg-1",
		"s3 rm --only-show-errors --region us-east-1 s3://bkt/builds/spike-m2/m2t-hup/kit.tgz",
		"ec2 describe-instances", "s3api list-objects-v2 --region us-east-1 --bucket bkt --prefix builds/spike-m2/m2t-hup/",
	} {
		if !strings.Contains(string(calls), w) {
			t.Errorf("cleanup did not call %q; calls:\n%s", w, calls)
		}
	}
	report, _ := os.ReadFile(filepath.Join(dir, "report.txt"))
	if !strings.Contains(string(report), "nothing of run m2t-hup is left") || !strings.Contains(string(report), "ended (exit 129)") {
		t.Errorf("report:\n%s", report)
	}
}

// Every machine's user data puts it on a deadline that powers it off (and
// so terminates it), and its downloads are checked against the SHA-256
// the launching script took.
func TestM2SpikeUserDataHasADeadlineAndChecksums(t *testing.T) {
	for _, f := range []string{"spa-userdata.sh", "spb-userdata.sh"} {
		b, err := os.ReadFile(k8sFile(t, "m2", f))
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		for _, w := range []string{"@TTL_MIN@", "sha256sum -c", "@SRC_SHA@", "@KIT_SHA@", "poweroff"} {
			if !strings.Contains(s, w) {
				t.Errorf("%s lacks %q", f, w)
			}
		}
	}
	// The move leg runs fckind's user data: its source is checked too, and
	// fckind.sh fills the checksum in.
	for f, wants := range map[string][]string{
		"fckind/userdata.sh": {"'@SRC_SHA@  src.tgz' | sha256sum -c --quiet -"},
		"fckind.sh":          {`.replace("@SRC_SHA@", os.environ["SUM"])`},
		// The throwaway admin token stays out of spa.log, the console and
		// the results: the installer's output, the journal and the log
		// copy all go through mask.
		"m2/spa-userdata.sh": {"--build-from-source 2>&1 | mask", "| mask | gzip", "mask </var/log/spa.log"},
		// The same for the sandboxd step: its log and its setup log go
		// up masked, and so does a failed setup's tail on the console.
		// The move proof's join token (move.env) is masked in them too.
		"m2/spb-run.sh": {`for f in /var/log/sandboxd.log /root/spb-sandboxd-setup.log; do`, `jt="$(sed -n 's/^TOKEN=//p' /opt/spb/kit/move.env`,
			`sed -e "s/$(cat /root/pat 2>/dev/null || echo NOPAT)/<pat>/g" -e "s/${jt:-NOTOKEN}/<token>/g" "$f" | gzip`, `tail -15 /root/spb-sandboxd-setup.log | sed "s/$(cat /root/pat`},
	} {
		b, err := os.ReadFile(k8sFile(t, f))
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range wants {
			if !strings.Contains(string(b), w) {
				t.Errorf("%s lacks %q", f, w)
			}
		}
	}
	for _, f := range []string{"spa.sh", "spb.sh", "spb-move.sh", "leak-check.sh", "lib.sh", "spa-userdata.sh", "spb-userdata.sh", "spb-run.sh", "spb-setup.sh", "spb-sandboxd.sh", "spa-pod.sh", "spb-attest-init.sh"} {
		if out, err := exec.Command("bash", "-n", k8sFile(t, "m2", f)).CombinedOutput(); err != nil {
			t.Errorf("bash -n %s: %v\n%s", f, err, out)
		}
	}
}

// nitroStandIn is sandboxd on a Nitro node, as far as the SP-B "sandboxd"
// step (spb_sandboxd.py, plan §4.3) asks it things. noEgress makes every
// guest fail to reach the internet; loseEnv makes a start come back
// without the sandbox's env.
type nitroStandIn struct {
	mu       sync.Mutex
	next     int
	noEgress bool
	loseEnv  bool
	// rawRefusal answers a create past the cap as Firecracker would without
	// AerolVM's budget (a 400 from InstanceStart), not with a capacity 503.
	rawRefusal bool
	// memRefusal refuses with the memory pool's name before the vCPU budget
	// is used up.
	memRefusal bool
	// noParked: the parked pool never serves a claim (every create boots).
	noParked bool
	// badBoot: once a sandbox has started again, its boot ID read
	// fails (exit 1) with error text, which differs from the first read.
	badBoot bool
	sb      map[string]*nitroGuest
	// The parked pool (#1525): its one shape, nitroParkedShape, and its
	// counters as /debug/vars shows them.
	parked, hits, misses int
}

// nitroStandInVcpus is the stand-in's sandbox vCPU budget: 5 per host vCPU
// with SPB_HOST_VCPUS=2.
const nitroStandInVcpus = 10

// nitroParkedShape is the shape the stand-in parks, as the test's pool file
// names it: image, vCPUs, memory, count.
var nitroParkedShape = struct {
	image         string
	vcpus, memMiB int
	count         int
	json          string
}{"alpine:3.20", 1, 384, 2, `[{"image":"alpine:3.20","vcpus":1,"memory_mb":384,"count":2}]`}

type nitroGuest struct {
	env       map[string]any
	file      string
	boot, cpu int
}

func (s *nitroStandIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	refuse := func(op string) {
		reply(http.StatusNotImplemented, map[string]string{"error": `runtime "firecracker-nitro" cannot ` + op + ` yet on this build: runtime not yet implemented on this build`})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sb == nil {
		s.sb = map[string]*nitroGuest{}
		s.parked = nitroParkedShape.count
	}
	parts := strings.Split(r.URL.Path, "/")
	var g *nitroGuest
	if len(parts) > 3 {
		g = s.sb[parts[3]]
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/runtimes":
		reply(200, map[string]any{"runtimes": []map[string]any{
			{"name": "docker", "available": true},
			{"name": "firecracker", "backend": "kvm", "available": false},
			{"name": "firecracker-nitro", "backend": "nitro", "available": true},
		}})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes":
		list := []map[string]string{}
		for id := range s.sb {
			list = append(list, map[string]string{"id": id, "status": "started"})
		}
		reply(200, list)
	case r.Method == http.MethodGet && r.URL.Path == "/debug/vars":
		reply(200, map[string]any{"cmdline": []string{"sandboxd"}, "aerolvm_nitro_pool_hits_total": s.hits,
			"aerolvm_nitro_pool_misses_total": s.misses, "aerolvm_nitro_pool_parked": s.parked})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes":
		if body["runtime"] != "firecracker-nitro" {
			reply(http.StatusNotImplemented, map[string]string{"error": fmt.Sprintf(`runtime %q is not offered here (offered: docker, firecracker-nitro)`, body["runtime"])})
			return
		}
		cpu, _ := body["cpu"].(float64)
		mem, _ := body["memory_mb"].(float64)
		used := 0
		for _, o := range s.sb {
			used += o.cpu
		}
		switch {
		case used+int(cpu) > nitroStandInVcpus && s.rawRefusal:
			reply(http.StatusBadRequest, map[string]string{"error": "firecracker runtime: action InstanceStart: A Nitro Enclave does not have enough vCPUs"})
			return
		case used+int(cpu) > nitroStandInVcpus || (s.memRefusal && used+int(cpu) > nitroStandInVcpus/2):
			pool := "Nitro vCPU budget"
			if s.memRefusal {
				pool = "Nitro memory pool"
			}
			reply(http.StatusServiceUnavailable, map[string]string{"error": pool + ": no free slot (host capacity exceeded)"})
			return
		}
		s.next++
		id := fmt.Sprintf("sb-%d", s.next)
		env, _ := body["env"].(map[string]any)
		s.sb[id] = &nitroGuest{env: env, cpu: int(cpu)}
		timing := "create;dur=900.0"
		if body["image"] == nitroParkedShape.image && int(cpu) == nitroParkedShape.vcpus && int(mem) == nitroParkedShape.memMiB {
			if s.noParked || s.parked == 0 {
				s.misses++
			} else {
				// A claim; the pool refills at once here.
				s.hits++
				timing = "create;dur=5.0, fc_parked;dur=3.2;desc=hit"
			}
		}
		w.Header().Set("Server-Timing", timing)
		reply(http.StatusCreated, map[string]any{"id": id, "status": "started", "runtime": "firecracker-nitro", "backend": "nitro"})
	case strings.HasSuffix(r.URL.Path, "/toolbox/process/execute"):
		cmd, _ := body["command"].(string)
		out, code := "", 0
		switch {
		case strings.Contains(cmd, "ran-"):
			out = "ran-42"
		case strings.Contains(cmd, "nitro-file"):
			out = "nitro-file"
		case strings.Contains(cmd, "wget"):
			out = "net-ok"
			if s.noEgress {
				out = "net-fail"
			}
		case strings.Contains(cmd, "> /root/spb-keep.txt"):
			g.file = "persist"
		case cmd == "cat /root/spb-keep.txt":
			out = g.file
		case strings.HasPrefix(cmd, "echo $"):
			out, _ = g.env[strings.TrimPrefix(cmd, "echo $")].(string)
		case cmd == "cat /proc/sys/kernel/random/boot_id":
			out = fmt.Sprintf("0b5e55ed-0000-4000-8000-%012x", g.boot)
			if s.badBoot && g.boot > 0 {
				out, code = "cat: /proc/sys/kernel/random/boot_id: Input/output error", 1
			}
		case strings.HasPrefix(cmd, "ip -4 -o addr show eth0"):
			out = "172.16.0.2/30"
		case cmd == "uname -r":
			out = "6.18.62"
		case cmd == "head -1 /proc/version":
			out = "Linux version 6.18.62 (aerolvm@aerolvm) (gcc (Debian 14.2.0-19) 14.2.0) #1 SMP"
		case cmd == "cat /proc/cmdline":
			out = "console=ttyS0 reboot=k panic=1 nomodules quiet ipv6.disable_ipv6=1 init=/usr/local/bin/toolboxd-init root=/dev/vda"
		default:
			out = "0"
		}
		reply(200, map[string]any{"stdout": out, "exit_code": code})
	case strings.HasSuffix(r.URL.Path, "/stop"):
		reply(200, map[string]any{"status": "stopped"})
	case strings.HasSuffix(r.URL.Path, "/start"):
		g.boot++
		if s.loseEnv {
			g.env = nil
		}
		reply(200, map[string]any{"status": "started"})
	case strings.HasSuffix(r.URL.Path, "/snapshot"):
		refuse("take a snapshot")
	case r.Method == http.MethodDelete:
		delete(s.sb, parts[3])
		w.WriteHeader(http.StatusNoContent)
	default:
		reply(http.StatusNotFound, map[string]string{"error": "stand-in: " + r.Method + " " + r.URL.Path})
	}
}

// The SP-B "sandboxd" step (plan §4.3) judges AerolVM's own sandboxd on a
// Nitro node through its API: run against a stand-in that behaves, the
// verdict is go; with guests that cannot reach the internet it is NO GO.
// The merged Nitro features are each judged: stop and start keep files and
// env, the parked pool (#1525) serves a create of its shape, and the vCPU
// budget refuses with AerolVM's 503 exactly at its cap. Only the steps
// asked for are judged, so a sandboxd-only run is not a failed SP-B for
// steps 1-4 it never ran.
func TestM2SPBSandboxdStepVerdict(t *testing.T) {
	needTools(t, "python3")
	for _, c := range []struct {
		name  string
		stand *nitroStandIn
		want  string
	}{
		{"guests reach the internet, keep their env across a start, and parked VMs serve their shape", &nitroStandIn{}, "VERDICT SP-B: go"},
		{"guests cannot reach the internet", &nitroStandIn{noEgress: true}, "VERDICT SP-B: NO GO"},
		{"a start loses the env", &nitroStandIn{loseEnv: true}, "VERDICT SP-B: NO GO"},
		{"the budget is Firecracker's refusal, not AerolVM's", &nitroStandIn{rawRefusal: true}, "VERDICT SP-B: NO GO"},
		{"the refusal names the memory pool, before the vCPU budget is used", &nitroStandIn{memRefusal: true}, "VERDICT SP-B: NO GO"},
		{"the parked pool never serves a claim", &nitroStandIn{noParked: true}, "VERDICT SP-B: NO GO"},
		{"the boot ID read fails after the start", &nitroStandIn{badBoot: true}, "VERDICT SP-B: NO GO"},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(c.stand)
			defer srv.Close()
			dir := t.TempDir()
			pat, results, pool := filepath.Join(dir, "pat"), filepath.Join(dir, "results.jsonl"), filepath.Join(dir, "parked-pool.json")
			if err := os.WriteFile(pat, []byte("standin\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(pool, []byte(nitroParkedShape.json+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			spb := k8sFile(t, "m2", "spb.py")
			// Not -I: spb.py imports spb_sandboxd from its own folder, as
			// it does on the node (spb-run.sh).
			run := exec.Command("python3", spb, "sandboxd", "--samples", "3", "--results", results)
			run.Env = append(os.Environ(), "SPB_API="+srv.URL, "SPB_PAT_FILE="+pat,
				"SPB_SETTLE=0", "SPB_RETRY_AFTER=0", "SPB_NITRO_SYSFS="+filepath.Join(dir, "no-nitro"),
				"SPB_PARKED_POOL_FILE="+pool, "SPB_SANDBOXD_PID_FILE="+filepath.Join(dir, "no-pid"), "SPB_HOST_VCPUS=2")
			run.Dir = filepath.Dir(spb)
			ran, err := run.CombinedOutput()
			if err != nil {
				t.Fatalf("spb.py sandboxd: %v\n%s", err, ran)
			}
			// A failed boot ID read says so, not just "new boot False".
			if failed := strings.Contains(string(ran), "new boot False (a boot ID read failed)"); failed != c.stand.badBoot {
				t.Errorf("the failed boot ID read named: %v, want %v\n%s", failed, c.stand.badBoot, ran)
			}
			v := exec.Command("python3", spb, "verdict", "--results", results, "--steps", "sandboxd")
			v.Dir = filepath.Dir(spb)
			out, _ := v.CombinedOutput()
			if !strings.Contains(string(out), c.want) || strings.Contains(string(out), "VERDICT step1") {
				t.Fatalf("verdict: want %q and no step1 line\n%s", c.want, out)
			}
		})
	}
}

// M2_SPA_CYCLES=0 and M2_SPA_IDLE_CYCLES=0 skip pause/resume: the bench
// says so (SKIPPED, not a pass of 0 of 0), and verdict.py grades the leg
// no go with a note, while the warm verdict is still printed on its own.
func TestM2BenchSkipsPauseResumeWithZeroCycles(t *testing.T) {
	needTools(t, "python3")
	srv := httptest.NewServer(&m2StandIn{broken: func(int) bool { return false }, sb: map[string]*m2Guest{}})
	defer srv.Close()
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "pat"), []byte("standin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-I", k8sFile(t, "m2", "spa-bench.py"), "base",
		"--samples", "1", "--cycles", "0", "--idle-cycles", "0", "--leg", "standin")
	cmd.Env = append(os.Environ(), "SPA_API="+srv.URL, "SPA_HOME="+home, "SPA_CYCLE_GAP=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("spa-bench.py: %v\n%s", err, out)
	}
	skipped := "SPA VERDICT pause/resume: not run (0 busy and 0 idle cycles asked) -> SKIPPED"
	if !strings.Contains(string(out), skipped) {
		t.Fatalf("no %q in:\n%s", skipped, out)
	}
	state := t.TempDir()
	leg := "FCK " + skipped + "\nFCK SPA VERDICT warm create p50 80.0 ms over 20 hits of 20 (go: under 100 ms) -> PASS\nFCK DONE\n"
	if err := os.WriteFile(filepath.Join(state, "pod-m8i.txt"), []byte(leg), 0o644); err != nil {
		t.Fatal(err)
	}
	vout, _ := exec.Command("python3", "-I", k8sFile(t, "m2", "verdict.py"), state).CombinedOutput()
	for _, want := range []string{"VERDICT pod-m8i: warm create p50 80.0 ms over 20 hits of 20 (go: under 100 ms) -> PASS",
		"VERDICT pod-m8i: a check was skipped", "VERDICT pod-m8i: NO GO", "VERDICT SP-A: NO GO"} {
		if !strings.Contains(string(vout), want) {
			t.Errorf("verdict.py lacks %q:\n%s", want, vout)
		}
	}
}
