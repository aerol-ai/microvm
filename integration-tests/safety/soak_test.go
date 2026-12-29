// Offline tests for the multi-machine soak kit (k8s/soak.sh, issue #84): its
// cost gate, the machines' user data, a dry run that makes nothing, a down
// that no guard stops, and the helpers the machines run (k8s/soak/lib.sh).
// aws, zig and go are stubbed, so nothing touches AWS or builds.
//
// Runs in the normal `go test ./...` / `make test` flow (no build tag).
package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// soakEnv is the environment for one soak.sh call: the caller's, without
// any SOAK_ or DRY_RUN setting, with a state folder of the test's and stubs
// first on PATH. It returns the env and the stubs' call log.
func soakEnv(t *testing.T, stubs map[string]string) ([]string, string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	for name, body := range stubs {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var env []string
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "SOAK_") || strings.HasPrefix(e, "DRY_RUN=") {
			continue
		}
		env = append(env, e)
	}
	env = append(env, "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB_LOG="+log,
		"SOAK_STATE_DIR="+filepath.Join(t.TempDir(), "state"))
	return env, log
}

func soakRun(t *testing.T, env []string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{filepath.Join(integrationDir(t), "k8s", "soak.sh")}, args...)...)
	cmd.Env = env
	out, _ := cmd.CombinedOutput()
	return string(out), cmd.ProcessState.ExitCode()
}

func envValue(env []string, key string) string {
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, key+"="); ok {
			return v
		}
	}
	return ""
}

// The estimate makes nothing and calls nothing, and refuses (exit 3) when
// the worst case, every machine alive until its shutdown timer, passes the
// ceiling.
func TestSoakEstimate(t *testing.T) {
	cases := []struct {
		name     string
		env      []string
		wantCode int
		want     []string
	}{
		{"the default 4 hours", nil, 0, []string{
			"5 servers + 2 worker machines + 1 driver = 8 machines",
			"= $1.0655 an hour", "planned:  $5.06", "worst:    $5.59", "shutdown timer at 315 min"}},
		{"12 hours still fits $15", []string{"SOAK_HOURS=12"}, 0, []string{"worst:    $14.12"}},
		{"13 hours is refused", []string{"SOAK_HOURS=13"}, 3, []string{"REFUSED: the worst case $15.18 is over the ceiling $15.00"}},
		{"a lower ceiling refuses the default", []string{"SOAK_CEILING_USD=5"}, 3, []string{"REFUSED"}},
		{"a type with no price is refused", []string{"SOAK_SERVER_TYPE=x9.huge"}, 1, []string{"no price for x9.huge; set SOAK_PRICE_X9_HUGE"}},
		{"a price can be given", []string{"SOAK_SERVER_TYPE=x9.huge", "SOAK_PRICE_X9_HUGE=0.15"}, 0, []string{"5 x x9.huge", "$0.1500/h"}},
		{"four servers is no quorum shape", []string{"SOAK_SERVERS_N=4"}, 1, []string{"SOAK_SERVERS_N is 3, 5 or 7"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env, log := soakEnv(t, map[string]string{"aws": `echo "aws $*" >> "$STUB_LOG"; exit 1`})
			out, code := soakRun(t, append(env, c.env...), "est", "estimate")
			if code != c.wantCode {
				t.Fatalf("exit %d, want %d:\n%s", code, c.wantCode, out)
			}
			for _, w := range c.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q in:\n%s", w, out)
				}
			}
			if calls := readLog(t, log); calls != "" {
				t.Errorf("the estimate called aws:\n%s", calls)
			}
		})
	}
}

// Bad input stops before anything runs.
func TestSoakRefusesBadInput(t *testing.T) {
	for _, c := range []struct {
		args []string
		env  string
	}{
		{[]string{"Bad_Name", "estimate"}, ""},
		{[]string{"ok"}, ""},
		{[]string{"ok", "estimate"}, "DRY_RUN=yes"},
	} {
		env, log := soakEnv(t, map[string]string{"aws": `echo "aws $*" >> "$STUB_LOG"`})
		if c.env != "" {
			env = append(env, c.env)
		}
		if out, code := soakRun(t, env, c.args...); code != 2 {
			t.Errorf("%v %s: exit %d, want 2:\n%s", c.args, c.env, code, out)
		}
		if calls := readLog(t, log); calls != "" {
			t.Errorf("%v: aws was called:\n%s", c.args, calls)
		}
	}
}

// macOS's /bin/bash 3.2 is refused before anything runs (the kit needs
// mapfile and associative arrays).
func TestSoakRefusesOldBash(t *testing.T) {
	old := oldBash(t)
	env, log := soakEnv(t, map[string]string{"aws": `echo "aws $*" >> "$STUB_LOG"`})
	cmd := exec.Command(old, filepath.Join(integrationDir(t), "k8s", "soak.sh"), "ob", "run")
	cmd.Env = env
	out, _ := cmd.CombinedOutput()
	if code := cmd.ProcessState.ExitCode(); code != 2 || !strings.Contains(string(out), "needs bash 4 or later") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	if calls := readLog(t, log); calls != "" {
		t.Errorf("aws was called:\n%s", calls)
	}
}

// Every machine's user data starts with its shutdown timer, parses, fits
// EC2's 16 KB, and gives its role the parameters it reads; no two machines
// or stand-ins share an address; the driver expects every member.
func TestSoakUserData(t *testing.T) {
	env, _ := soakEnv(t, nil)
	out, code := soakRun(t, env, "ud", "userdata")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	ud := filepath.Join(envValue(env, "SOAK_STATE_DIR"), "ud")
	machines := strings.Fields(readLog(t, filepath.Join(ud, "machines.txt")))
	if len(machines) != 8*3 {
		t.Fatalf("machines.txt has %d fields, want 8 machines:\n%v", len(machines), machines)
	}
	seen := map[string]string{}
	addr := func(who, a string) {
		if prev, ok := seen[a]; ok {
			t.Errorf("%s and %s share %s", prev, who, a)
		}
		seen[a] = who
	}
	for i := 0; i < len(machines); i += 3 {
		id, role, ip := machines[i], machines[i+1], machines[i+2]
		addr(id, ip)
		b, err := os.ReadFile(filepath.Join(ud, id+".sh"))
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if len(b) > 16384 {
			t.Errorf("%s: %d bytes, over EC2's 16 KB", id, len(b))
		}
		if first := firstCommand(s); first != "shutdown -h +315" {
			t.Errorf("%s: first command %q, want the shutdown timer", id, first)
		}
		if !strings.Contains(s, "exec bash /opt/soak/soak/"+role+".sh") {
			t.Errorf("%s: does not run %s.sh", id, role)
		}
		if out, err := exec.Command("bash", "-n", filepath.Join(ud, id+".sh")).CombinedOutput(); err != nil {
			t.Errorf("%s: does not parse: %s", id, out)
		}
		envFile := readLog(t, filepath.Join(ud, id+".env"))
		for _, k := range map[string][]string{
			"server":  {"SOAK_ID=", "SOAK_IP=" + ip, "SOAK_SERVER_IDS=\"s1 s2 s3 s4 s5\""},
			"workers": {"SOAK_MACHINE=", "SOAK_PER=25", "SOAK_ADDRS="},
			"driver":  {"SOAK_SERVERS=", "SOAK_GATEWAYS=", "SOAK_EXPECT=", "SOAK_MIN=240", "SOAK_KILL_WORKER=w01-01"},
		}[role] {
			if !strings.Contains(envFile, k) {
				t.Errorf("%s (%s): env has no %q", id, role, k)
			}
		}
		if role == "workers" {
			addrs := strings.Fields(strings.Trim(envValue(strings.Split(envFile, "\n"), "SOAK_ADDRS"), `"`))
			want := 25
			if id == "m01" {
				want = 27 // and the 2 gateways
			}
			if len(addrs) != want {
				t.Errorf("%s: %d stand-in addresses, want %d", id, len(addrs), want)
			}
			for _, a := range addrs {
				addr(id+" stand-in", a)
			}
		}
		if role == "driver" {
			lines := strings.Split(envFile, "\n")
			expect := strings.Fields(strings.Trim(envValue(lines, "SOAK_EXPECT"), `"`))
			if len(expect) != 5+50+2 || expect[0] != "s1" || expect[5] != "w01-01" || expect[56] != "g2" {
				t.Errorf("driver expects %d members (%v ... ), want 57: s1..s5, w01-01..w02-25, g1, g2", len(expect), expect[:6])
			}
			m01 := strings.Fields(strings.Trim(envValue(strings.Split(readLog(t, filepath.Join(ud, "m01.env")), "\n"), "SOAK_ADDRS"), `"`))
			if gw := strings.Trim(envValue(lines, "SOAK_GATEWAYS"), `"`); gw != m01[25]+" "+m01[26] {
				t.Errorf("gateways %q, want m01's addresses after its 25 workers (%s %s)", gw, m01[25], m01[26])
			}
		}
	}
}

func firstCommand(script string) string {
	for _, l := range strings.Split(script, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			return l
		}
	}
	return ""
}

// soakFakeBuild puts binaries where preflight reuses them (the ref file
// names HEAD), so a test runs every other preflight step for real without
// building: an ELF header of the wanted machine is all preflight reads.
func soakFakeBuild(t *testing.T, state string, machine byte) {
	t.Helper()
	ref, err := exec.Command("git", "-C", integrationDir(t), "rev-parse", "HEAD^{commit}").Output()
	if err != nil {
		t.Skip("no git checkout:", err)
	}
	bin := filepath.Join(state, "bin-amd64")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	elf := append([]byte("\x7fELF\x02\x01\x01"), make([]byte, 13)...)
	elf[18] = machine
	for _, f := range []string{"sandboxd", "toolboxd"} {
		if err := os.WriteFile(filepath.Join(bin, f), elf, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "ref"), []byte(strings.TrimSpace(string(ref))+"-amd64\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// DRY_RUN=1 run does every local step and prints every AWS call without
// making one: 8 machines, each with shutdown behavior terminate.
func TestSoakDryRunMakesNothing(t *testing.T) {
	env, log := soakEnv(t, map[string]string{
		"aws": `echo "aws $*" >> "$STUB_LOG"; exit 1`,
		"zig": `exit 0`, "go": `echo "go $*" >> "$STUB_LOG"; exit 1`,
	})
	soakFakeBuild(t, envValue(env, "SOAK_STATE_DIR"), 62)
	out, code := soakRun(t, append(env, "DRY_RUN=1"), "dry", "run")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if calls := readLog(t, log); calls != "" {
		t.Errorf("a dry run called aws or go:\n%s", calls)
	}
	launches := regexp.MustCompile(`(?m)^DRY aws .* ec2 run-instances .*--instance-initiated-shutdown-behavior terminate .*--user-data file://`).FindAllString(out, -1)
	if len(launches) != 8 {
		t.Errorf("%d launches with shutdown behavior terminate, want 8:\n%s", len(launches), out)
	}
	for _, w := range []string{"preflight ok", "s3 cp", "create-security-group", "DRY_RUN=1: stopping before the wait"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}
	if strings.Contains(out, "terminate-instances") {
		t.Errorf("a dry run ran down:\n%s", out)
	}
}

// A refused estimate stops run before any AWS call; preflight refuses a
// binary that is not linux x86-64.
func TestSoakRunGates(t *testing.T) {
	stubs := map[string]string{"aws": `echo "aws $*" >> "$STUB_LOG"; exit 1`, "zig": `exit 0`, "go": `exit 1`}
	env, log := soakEnv(t, stubs)
	soakFakeBuild(t, envValue(env, "SOAK_STATE_DIR"), 62)
	if out, code := soakRun(t, append(env, "SOAK_HOURS=13"), "gate", "run"); code == 0 || !strings.Contains(out, "REFUSED") {
		t.Errorf("13 hours: exit %d:\n%s", code, out)
	}
	if calls := readLog(t, log); calls != "" {
		t.Errorf("a refused run called aws:\n%s", calls)
	}
	env, _ = soakEnv(t, stubs)
	soakFakeBuild(t, envValue(env, "SOAK_STATE_DIR"), 183) // aarch64
	if out, code := soakRun(t, env, "gate", "preflight"); code == 0 || !strings.Contains(out, "sandboxd is aarch64, not linux x86-64") {
		t.Errorf("an arm64 build: exit %d:\n%s", code, out)
	}
}

// down is never gated: with an estimate that refuses and no state, it
// still finds the run's machines by their tags and terminates them.
func TestSoakDownIsNeverGated(t *testing.T) {
	env, log := soakEnv(t, map[string]string{"aws": `echo "aws $*" >> "$STUB_LOG"
case "$*" in
  *"ec2 describe-instances"*) [ -f "$STUB_LOG.gone" ] && echo None || echo "i-0aaa i-0bbb" ;;
  *"ec2 terminate-instances"*) touch "$STUB_LOG.gone" ;;
  *"describe-security-groups"*) echo sg-0soak ;;
esac`})
	out, code := soakRun(t, append(env, "SOAK_HOURS=100"), "gone", "down")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	calls := readLog(t, log)
	for _, w := range []string{
		"Name=tag:aerol:run,Values=gone", "ec2 terminate-instances --instance-ids i-0aaa i-0bbb",
		"ec2 wait instance-terminated", "ec2 delete-security-group --group-id sg-0soak",
	} {
		if !strings.Contains(calls, w) {
			t.Errorf("down did not call %q:\n%s", w, calls)
		}
	}
	if !strings.Contains(out, "leak check clean") {
		t.Errorf("no clean leak check:\n%s", out)
	}
}

// awscheck reads, and never writes: every call it makes is a describe, a
// get or a head. It passes on an account with room, and stops on each
// thing run would miss.
func TestSoakAWSCheck(t *testing.T) {
	stub := func(quota, offered, used string) string {
		return `echo "aws $*" >> "$STUB_LOG"
case "$*" in
  *"sts get-caller-identity"*) echo test-account ;;
  *"s3api head-bucket"*) exit 0 ;;
  *"ec2 describe-vpcs"*) echo vpc-1 ;;
  *"ec2 describe-subnets"*) printf 'subnet-1\t172.31.0.0/20\n' ;;
  *"ec2 describe-network-interfaces"*) printf '%b\n' '` + used + `' ;;
  *"ssm get-parameter"*) echo ami-0abc ;;
  *"describe-instance-type-offerings"*) for a in "$@"; do case "$a" in Name=instance-type,Values=*) t=${a#*Values=} ;; esac; done
    case " ` + offered + ` " in *" $t "*) echo "$t" ;; *) echo None ;; esac ;;
  *"ec2 describe-instance-types"*) case "$*" in *xlarge*) echo 4 ;; *) echo 2 ;; esac ;;
  *"service-quotas get-service-quota"*) echo ` + quota + ` ;;
  *) echo "unexpected: $*" >&2; exit 9 ;;
esac`
	}
	all := "m7i.large m7i.xlarge"
	for _, c := range []struct {
		name, quota, offered, used, want string
		code                             int
	}{
		// 172.31.14.0/28 is the first prefix the plan would take: it skips it.
		{"room for the run", "640.0", all, "172.31.0.10\\t172.31.14.0/28", "awscheck ok:", 0},
		{"the quota is too small", "16.0", all, "172.31.0.10", "vCPU quota is 16; the run needs 20", 1},
		{"a type not offered in the zone", "640.0", "m7i.large", "172.31.0.10", "m7i.xlarge is not offered in us-east-1a", 1},
		// Offset 2700 in the subnet is s1's fixed address.
		{"a fixed address is taken", "640.0", all, "172.31.10.140", "172.31.10.140 is in use", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			env, log := soakEnv(t, map[string]string{"aws": stub(c.quota, c.offered, c.used)})
			out, code := soakRun(t, env, "chk", "awscheck")
			if code != c.code || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d, want %d and %q:\n%s", code, c.code, c.want, out)
			}
			for _, l := range strings.Split(strings.TrimSpace(readLog(t, log)), "\n") {
				f := strings.Fields(l)
				if len(f) < 5 || !regexp.MustCompile(`^(describe-|get-|head-)`).MatchString(f[4]) {
					t.Errorf("awscheck made a call that is not a read: %s", l)
				}
			}
		})
	}
}

// run executes from a copy of the kit made when it starts, so an edit to
// the checkout during an hours-long run does not change it.
func TestSoakRunsFromACopy(t *testing.T) {
	env, _ := soakEnv(t, map[string]string{"aws": `exit 1`, "zig": `exit 0`, "go": `exit 1`})
	state := envValue(env, "SOAK_STATE_DIR")
	soakFakeBuild(t, state, 62)
	if out, code := soakRun(t, append(env, "DRY_RUN=1"), "copy", "run"); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	for _, f := range []string{"soak.sh", "soak/driver.sh", "soak/lib.sh"} {
		want, _ := os.ReadFile(filepath.Join(integrationDir(t), "k8s", f))
		got, err := os.ReadFile(filepath.Join(state, "running", f))
		if err != nil || string(got) != string(want) {
			t.Errorf("running/%s is not a copy of k8s/%s: %v", f, f, err)
		}
	}
}

// soakLib runs one bash snippet with k8s/soak/lib.sh sourced, in dir.
func soakLib(t *testing.T, dir, snippet string) string {
	t.Helper()
	cmd := exec.Command("bash", "-c", `set -u; . "$1"; `+snippet, "lib", filepath.Join(integrationDir(t), "k8s", "soak", "lib.sh"))
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", snippet, err, out)
	}
	return strings.TrimSpace(string(out))
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The helpers the driver's verdict rests on, on fixtures in the shapes the
// daemon writes (/v1/metrics expvar maps, /v1/cluster/members).
func TestSoakLib(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq is not installed")
	}
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"metrics": `aerolvm_go_goroutines 412
aerolvm_raft_apply_latency_seconds_bucket{key="le_5ms"} 90
aerolvm_raft_apply_latency_seconds_bucket{key="le_10ms"} 5
aerolvm_raft_apply_latency_seconds_bucket{key="le_25ms"} 4
aerolvm_raft_apply_latency_seconds_bucket{key="le_50ms"} 1
aerolvm_raft_apply_latency_seconds_bucket{key="le_1s"} 0
aerolvm_raft_apply_latency_seconds_bucket{key="le_inf"} 0
aerolvm_raft_apply_wait_latency_seconds_bucket{key="le_5ms"} 7
`,
		"members.json": `{"members":[{"node_id":"s2","alive":true},{"node_id":"w01-01","alive":false},{"node_id":"g1","alive":true},{"node_id":"s1","alive":true}]}`,
		"before":       "le_5ms 10\nle_25ms 2\n",
		"after":        "le_5ms 30\nle_25ms 3\n",
		"restarted":    "le_5ms 4\nle_25ms 1\n",
		"ops": `c 201 40 sb-1
c 201 60 sb-2
c 503 5 -
c 201 900 sb-3
d 204 10 sb-0
d 404 12 sb-9
d 500 30 sb-8
`,
		"kill": "1 w01-01 -1\n2 s3 30\n",
	})
	for _, c := range []struct{ name, snippet, want string }{
		{"buckets of one histogram only", `buckets aerolvm_raft_apply_latency_seconds_bucket < metrics | tr '\n' ' '`,
			"le_5ms 90 le_10ms 5 le_25ms 4 le_50ms 1 le_1s 0 le_inf 0"},
		{"a plain metric", `gauge aerolvm_go_goroutines < metrics`, "412"},
		{"p99 is the bucket where 99% is reached", `buckets aerolvm_raft_apply_latency_seconds_bucket < metrics | bucket_quantile 0.99`, "25"},
		{"p50", `buckets aerolvm_raft_apply_latency_seconds_bucket < metrics | bucket_quantile 0.5`, "5"},
		{"p100 reaches the 50 ms bucket", `buckets aerolvm_raft_apply_latency_seconds_bucket < metrics | bucket_quantile 1`, "50"},
		{"no observations", `printf 'le_5ms 0\n' | bucket_quantile 0.99`, "none"},
		{"servers' buckets add up", `printf 'le_5ms 1\nle_1s 0\nle_5ms 98\nle_1s 1\n' | bucket_quantile 0.99`, "5"},
		{"bucket bounds", `for l in le_5ms le_1s le_5s le_inf le_500000ns; do bucket_ms $l; done | tr '\n' ' '`, "5 1000 5000 999999999 0.5"},
		{"accumulating two reads", `bucket_accum before after total; sort total | tr '\n' ' '`, "le_25ms 1 le_5ms 20"},
		{"a restart counts from zero", `bucket_accum before after t2; bucket_accum after restarted t2; sort t2 | tr '\n' ' '`, "le_25ms 2 le_5ms 24"},
		{"alive members, sorted", `alive_ids < members.json | tr '\n' ' '`, "g1 s1 s2"},
		{"creates: ok, total, p50, p99 of the ok ones", `ops_stats ops c`, "3 4 60 900"},
		{"deletes: a 404 is gone too", `ops_stats ops d`, "2 3 10 10"},
		{"no ops", `: > none; ops_stats none c`, "0 0 - -"},
		{"percent", `pct 999 1000; pct 0 0`, "99.900\n100.000"},
		{"at least", `at_least 99.95 99.9 && echo y; at_least 99.8 99.9 || echo n`, "y\nn"},
		{"growth needs both the share and the floor", `grew_too_much 100 300 25 64 && echo leak; grew_too_much 10 40 25 64 || echo small; grew_too_much 1000 1100 25 64 || echo slow`, "leak\nsmall\nslow"},
		{"kills past the last applied", `new_kills kill 1; new_kills kill 2 | grep -c . || true; new_kills missing 0 || true`, "2 s3 30\n0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := soakLib(t, dir, c.snippet); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}
