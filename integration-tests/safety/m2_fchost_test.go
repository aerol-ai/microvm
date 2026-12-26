package safety

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// fchost.sh (k8s/m2) runs the Firecracker host checks on one real KVM
// machine: the warm VM pool's template disk file (#1481) and the jailer's
// user (#1486). It spends real AWS money, so these pin its guards with the
// M2 kit's harness (m2Run: a fake aws that fails and records every call),
// and test the parts of fchost-check.py that read what sandboxd prints and
// does: the switch line in its log, firecracker processes in /proc, the
// settings file edit, the file watcher, and the verdict. Offline: no AWS,
// no network, no root.

func TestFCHostDryRunPrintsEveryCallAndMakesNone(t *testing.T) {
	state := t.TempDir()
	out, code, calls := m2Run(t, "fchost.sh", []string{"M2_STATE=" + state}, "--dry-run", "--run", "m2t-fch")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if calls != "" {
		t.Fatalf("a dry run called aws:\n%s", calls)
	}
	for _, w := range []string{
		"COST planned $0.15; worst $0.26",
		"dry-run: ec2.run_instances(",
		`"InstanceType": "m8i.xlarge"`, `"NestedVirtualization": "enabled"`,
		"/aws/service/canonical/ubuntu/server/24.04/",
		`"ClientToken": "`, `"InstanceInitiatedShutdownBehavior": "terminate"`,
		`{"Key": "owner", "Value": "aerolvm-spike"}`, `{"Key": "itest", "Value": "true"}`,
		`"ResourceType": "volume"`, `"ResourceType": "network-interface"`,
		"builds/spike-m2/m2t-fch/kit.tgz", `"Key": "spike-m2/m2t-fch/fchost-results.tgz"}, ExpiresIn=14400) signed with s3v4`,
		"create-security-group", "'FCH ' lines", "until 'FCH DONE'",
		"terminate-instances", "wait instance-terminated", "delete-security-group",
		"leak check instances", "leak check volumes", "leak check network interfaces",
		"leak check security groups", "leak check S3 kit",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q", w)
		}
	}
	// No inbound rule, and nothing is copied over SSH.
	for _, bad := range []string{"authorize-security-group-ingress", "KeyName", "ssh "} {
		if strings.Contains(out, bad) {
			t.Errorf("output has %q", bad)
		}
	}
	// The machine's user data, as rendered: every placeholder filled, the
	// deadline, the check run with the chosen pool settings.
	ud, err := os.ReadFile(filepath.Join(state, "m2t-fch", "userdata-fchost.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if left := regexp.MustCompile(`@[A-Z_]+@`).FindAllString(string(ud), -1); len(left) > 0 {
		t.Errorf("rendered user data still has %v", left)
	}
	for _, w := range []string{"shutdown -h +60", "fchost-check.py run --depth 2 --warm-samples 4", "--with-firecracker"} {
		if !strings.Contains(string(ud), w) {
			t.Errorf("rendered user data lacks %q", w)
		}
	}
	// The kit carries the check and the API calls it uses.
	list, err := exec.Command("tar", "-tzf", filepath.Join(state, "m2t-fch", "kit.tgz")).CombinedOutput()
	if err != nil {
		t.Fatalf("tar: %v\n%s", err, list)
	}
	if got := strings.Fields(string(list)); len(got) != 2 || got[0] != "fchost-check.py" || got[1] != "spa-bench.py" {
		t.Errorf("kit holds %q, want fchost-check.py and spa-bench.py", got)
	}
}

func TestFCHostRefusals(t *testing.T) {
	cases := []struct {
		name string
		env  []string
		args []string
		code int
		want string
	}{
		{"no approval", nil, []string{"--run", "m2t-fch"}, 4, "REFUSED"},
		{"past the ceiling", nil, []string{"--i-have-owner-approval", "--run", "m2t-fch", "--ceiling", "0.2"}, 3, "passes the ceiling"},
		{"no price", []string{"M2_FCH_TYPE=x9.unpriced"}, []string{"--i-have-owner-approval", "--run", "m2t-fch"}, 3, "no price for x9.unpriced"},
		{"legs", nil, []string{"--dry-run", "--run", "m2t-fch", "--legs", "a"}, 2, "one machine"},
		{"depth", []string{"M2_FCH_DEPTH=0"}, []string{"--dry-run", "--run", "m2t-fch"}, 2, "M2_FCH_DEPTH"},
		{"samples", []string{"M2_FCH_WARM_SAMPLES=1"}, []string{"--dry-run", "--run", "m2t-fch"}, 2, "M2_FCH_WARM_SAMPLES"},
		{"samples word", []string{"M2_FCH_WARM_SAMPLES=x"}, []string{"--dry-run", "--run", "m2t-fch"}, 2, "M2_FCH_WARM_SAMPLES"},
		{"run name", nil, []string{"--dry-run", "--run", "Bad Name"}, 2, "run name"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, code, calls := m2Run(t, "fchost.sh", c.env, c.args...)
			if code != c.code || calls != "" || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d (want %d), aws calls %q, output:\n%s", code, c.code, calls, out)
			}
			if c.code == 4 && !strings.Contains(out, "COST planned") {
				t.Errorf("the cost is not printed before the refusal\n%s", out)
			}
		})
	}
}

// The user data puts the machine on a deadline, checks its downloads
// against fchost.sh's SHA-256s, and keeps the admin token out of the log,
// the console and the results.
func TestFCHostUserDataDeadlineChecksumsAndMask(t *testing.T) {
	b, err := os.ReadFile(k8sFile(t, "m2", "fchost-userdata.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{
		"shutdown -h +@TTL_MIN@", "sha256sum -c", "'@SRC_SHA@'", "'@KIT_SHA@'", "poweroff",
		"--build-from-source 2>&1 | mask", "| mask | gzip", "mask </var/log/fch.log",
		"fchost-check.py run --depth @DEPTH@ --warm-samples @SAMPLES@ 2>&1 | mask",
	} {
		if !strings.Contains(string(b), w) {
			t.Errorf("fchost-userdata.sh lacks %q", w)
		}
	}
	for _, f := range []string{"fchost.sh", "fchost-userdata.sh"} {
		if out, err := exec.Command("bash", "-n", k8sFile(t, "m2", f)).CombinedOutput(); err != nil {
			t.Errorf("bash -n %s: %v\n%s", f, err, out)
		}
	}
}

// fchPy runs code with fchost-check.py loaded as m, and returns stdout.
// sys.argv[2:] are args; stdin is the code's stdin.
func fchPy(t *testing.T, stdin, code string, args ...string) string {
	t.Helper()
	needTools(t, "python3")
	prelude := "import importlib.util, json, os, sys, time\n" +
		"s = importlib.util.spec_from_file_location('fch', sys.argv[1])\n" +
		"m = importlib.util.module_from_spec(s)\ns.loader.exec_module(m)\n"
	cmd := exec.Command("python3", append([]string{"-I", "-B", "-c", prelude + code, k8sFile(t, "m2", "fchost-check.py")}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("python: %v\n%s", err, stderr.String())
	}
	return string(out)
}

// sandboxd logs the jailer-user switch with slog's text handler on stdout:
// cmd/sandboxd builds its logger with daemon.NewLogger(os.Stdout), and
// NewLogger (pkg/daemon log_level.go) is a slog text handler. The line here
// is made the same way, with the message and fields pkg/daemon logs, and
// fchost-check.py must read every field back; the strings it looks for must
// still be in sandboxd's code.
func TestFCHostReadsSandboxdsSwitchLine(t *testing.T) {
	src := map[string][]string{
		filepath.Join("pkg", "daemon", "firecracker_jailer_user.go"): {
			`"firecracker: new VMs run as the system user "+fcruntime.JailerUserName+", not the configured`,
			`"configured_uid", cfg.JailerUID, "configured_gid", cfg.JailerGID,`,
			`"uid", u.UID, "gid", u.GID, "made_user", u.Made,`,
		},
		filepath.Join("internal", "runtime", "firecracker", "jailer_user.go"): {`JailerUserName = "sandboxd-jailer"`},
		filepath.Join("pkg", "daemon", "daemon.go"):                           {`"firecracker: running VMs taken over from the previous sandboxd"`},
		filepath.Join("cmd", "sandboxd", "main.go"):                           {"daemon.NewLogger(os.Stdout)"},
		filepath.Join("pkg", "daemon", "log_level.go"):                        {"slog.New(slog.NewTextHandler(w, "},
	}
	for f, wants := range src {
		b, err := os.ReadFile(filepath.Join(repoRoot(t), f))
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range wants {
			if !strings.Contains(string(b), w) {
				t.Errorf("%s no longer has %q: fchost-check.py reads it", f, w)
			}
		}
	}

	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	log.Info("firecracker: running VMs taken over from the previous sandboxd", "vms", 1)
	log.Warn("firecracker: new VMs run as the system user sandboxd-jailer, not the configured SB_JAILER_UID/SB_JAILER_GID; "+
		"VMs already running keep their user until they stop. To make this the setting, run Ansible's configure-ops.yml, "+
		`or set SB_JAILER_UID and SB_JAILER_GID to these ids in the env file that sets them (/etc/sandboxd/cluster.env on Terraform nodes)`,
		"configured_uid", 1000, "configured_gid", 1000, "uid", 999, "gid", 998, "made_user", true,
		"why", `uid 1000 is the user ubuntu, in the sudo group; uid 1000 is the user ubuntu, with the login shell /bin/bash`)
	b := fchPy(t, buf.String(), "t = sys.stdin.read()\nprint(json.dumps({'switch': m.parse_switch(t), 'adopted': m.ADOPTED in t}))")
	var got struct {
		Switch  []map[string]string `json:"switch"`
		Adopted bool                `json:"adopted"`
	}
	if err := json.Unmarshal([]byte(b), &got); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	if !got.Adopted || len(got.Switch) != 1 {
		t.Fatalf("got %+v", got)
	}
	for k, v := range map[string]string{"configured_uid": "1000", "configured_gid": "1000", "uid": "999", "gid": "998", "made_user": "true"} {
		if got.Switch[0][k] != v {
			t.Errorf("%s = %q, want %q (line %+v)", k, got.Switch[0][k], v, got.Switch[0])
		}
	}
	if !strings.HasPrefix(got.Switch[0]["why"], "uid 1000 is the user ubuntu") {
		t.Errorf("why = %q", got.Switch[0]["why"])
	}
}

// fc_procs finds each firecracker process by the --id the jailer gives it,
// with its ids; the jailer itself and other processes are not taken.
func TestFCHostFindsFirecrackerProcesses(t *testing.T) {
	proc := t.TempDir()
	add := func(pid, cmdline, status string) {
		d := filepath.Join(proc, pid)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		stat := pid + " (firecracker) S 1 1 1 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 4242 1 1"
		for name, body := range map[string]string{"cmdline": cmdline, "status": status, "stat": stat} {
			if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	ids := "Uid:\t999\t999\t999\t999\nGid:\t998\t998\t998\t998\nGroups:\t\n"
	add("101", "/firecracker\x00--id\x00vmms-0123456789abcdef\x00--start-time-us\x001\x00--api-sock\x00api.socket\x00", ids)
	add("102", "firecracker\x00--id\x00sb-x\x00--api-sock\x00api.socket\x00", "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t1000\n")
	add("103", "/usr/local/bin/jailer\x00--id\x00sb-y\x00--exec-file\x00/usr/local/bin/firecracker\x00", ids)
	add("104", "/usr/bin/sleep\x0010\x00", ids)
	add("self", "", "")
	out := fchPy(t, "", "print(json.dumps(m.fc_procs(sys.argv[2]), sort_keys=True))", proc)
	var got map[string]struct {
		PID    int   `json:"pid"`
		UID    []int `json:"uid"`
		GID    []int `json:"gid"`
		Groups []int `json:"groups"`
		Start  string
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(got) != 2 || got["vmms-0123456789abcdef"].PID != 101 || got["sb-x"].PID != 102 {
		t.Fatalf("got %s", out)
	}
	if u := got["vmms-0123456789abcdef"]; len(u.UID) != 4 || u.UID[3] != 999 || u.GID[0] != 998 || len(u.Groups) != 0 || u.Start != "4242" {
		t.Errorf("slot process: %+v", u)
	}
	if g := got["sb-x"].Groups; len(g) != 1 || g[0] != 1000 {
		t.Errorf("sb-x groups %v", g)
	}
}

// The settings edit sets each key once, keeps every other line, and adds a
// key that was missing.
func TestFCHostSetsSettingsLines(t *testing.T) {
	in := "SB_ENABLE_FIRECRACKER=true\nSB_JAILER_UID=999\nSB_PAT_TOKEN=x\nSB_JAILER_UID=5\n"
	out := fchPy(t, "", "sys.stdout.write(m.set_env_lines(sys.argv[2], {'SB_JAILER_UID': '1000', 'SB_FIRECRACKER_VMM_POOL_ENABLED': 'true'}))", in)
	want := "SB_ENABLE_FIRECRACKER=true\nSB_JAILER_UID=1000\nSB_PAT_TOKEN=x\nSB_FIRECRACKER_VMM_POOL_ENABLED=true\n"
	if out != want {
		t.Errorf("got %q, want %q", out, want)
	}
}

// A4 rests on the watcher: an owner, group or mode that holds for a moment
// between two refills must show. Here a mode held for 150 ms is seen, and
// a file left alone shows one state.
func TestFCHostWatcherSeesAShortChange(t *testing.T) {
	dir := t.TempDir()
	changed, still := filepath.Join(dir, "changed"), filepath.Join(dir, "still")
	for _, f := range []string{changed, still} {
		if err := os.WriteFile(f, []byte("x"), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(f, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	out := fchPy(t, "", `
w = m.Watcher(lambda: [sys.argv[2], sys.argv[3]]).start()
time.sleep(0.3)
os.chmod(sys.argv[2], 0o666)
time.sleep(0.15)
os.chmod(sys.argv[2], 0o640)
time.sleep(0.3)
r = w.stop()
print(json.dumps({os.path.basename(v["paths"][0]): sorted(s.split(":")[2] for s in v["states"]) for v in r["files"].values()}))
`, changed, still)
	var got map[string][]string
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Join(got["changed"], ",") != "0640,0666" || strings.Join(got["still"], ",") != "0640" {
		t.Errorf("states seen: %v", got)
	}
}

// fchost.sh's verdict reads the FCH CHECK lines that reached the console:
// go only when every check's last line is PASS; a FAIL, or a check with
// no line (the machine stopped part way), is NO GO, exit 5.
func TestFCHostVerdict(t *testing.T) {
	ids := []string{"A1", "A2", "A3", "A4", "A5", "A6", "A7", "B1", "B2", "B3", "B4", "B5", "B6", "B7", "C1", "C2", "C3"}
	lines := func(skip, fail string) string {
		var b strings.Builder
		b.WriteString("FCH start\nFCH CHECK A1 FAIL: before a retry\n")
		for _, id := range ids {
			switch id {
			case skip:
			case fail:
				b.WriteString("FCH CHECK " + id + " FAIL: no\n")
			default:
				b.WriteString("FCH CHECK " + id + " PASS: yes\n")
			}
		}
		return b.String()
	}
	cases := []struct {
		name, body string
		code       int
		want       string
	}{
		{"all pass", lines("", ""), 0, "VERDICT fchost: go"},
		{"one fails", lines("", "B5"), 5, "NO GO (failed B5)"},
		{"one missing", lines("B7", ""), 5, "NO GO (no line for B7)"},
		{"a part C check fails", lines("", "C2"), 5, "NO GO (failed C2)"},
		{"a part C check missing", lines("C3", ""), 5, "NO GO (no line for C3)"},
		{"no file", "", 5, "no line for A1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			needTools(t, "python3")
			f := filepath.Join(t.TempDir(), "fchost.txt")
			if c.body != "" {
				if err := os.WriteFile(f, []byte(c.body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("python3", "-I", k8sFile(t, "m2", "fchost-check.py"), "verdict", f)
			out, err := cmd.CombinedOutput()
			code := 0
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != c.code || !strings.Contains(string(out), c.want) {
				t.Errorf("exit %d (want %d): %s", code, c.code, out)
			}
		})
	}
}

// A failed exec must say whether the call failed or the command did
// (fchost-1201: a template VM's write to /root answered 200 in 9 ms and
// failed in the guest, and the console showed neither). in_guest keeps the
// HTTP code, the exit code and the ends of stdout and stderr, prints them,
// and never prints what it sent: the bearer token is only in the request.
func TestFCHostRecordsAFailedExec(t *testing.T) {
	out := fchPy(t, "", `
calls = []
def fake(method, path, body=None, timeout=600):
    calls.append(path)
    answers = {
        "sb-ok": (200, {"stdout": "fch-1\n", "stderr": "", "exit_code": 0}),
        "sb-ro": (200, {"stdout": "", "stderr": "sh: can't create /root/fch: Read-only file system\n", "exit_code": 1}),
        "sb-gone": (502, {"raw": "toolbox unavailable\n"}),
        "sb-long": (200, {"stdout": "", "stderr": "x" * 900 + "END", "exit_code": 2, "timed_out": True}),
    }
    st, js = answers[path.split("/")[3]]
    return st, js, {}, 9.0
m.sb.call = fake
m.sb.TOKEN = "TOKEN-NEVER-PRINTED"
res = {sid: m.in_guest(sid, "echo fch-1 > /root/fch && cat /root/fch", "fch-1", "label-" + sid)
       for sid in ("sb-ok", "sb-ro", "sb-gone", "sb-long")}
print(json.dumps({"res": res, "fail": m.data.get("exec_failures", []), "calls": calls,
                  "plain": m.exec_detail(200, None)}))
`)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var got struct {
		Res   map[string][2]any `json:"res"`
		Fail  []map[string]any  `json:"fail"`
		Calls []string          `json:"calls"`
		Plain string            `json:"plain"`
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got.Res["sb-ok"][0] != true || got.Res["sb-ok"][1] != "fch-1" {
		t.Errorf("a working exec: %v", got.Res["sb-ok"])
	}
	for _, sid := range []string{"sb-ro", "sb-gone", "sb-long"} {
		if got.Res[sid][0] != false {
			t.Errorf("%s counted as ok: %v", sid, got.Res[sid])
		}
	}
	if len(got.Fail) != 3 {
		t.Fatalf("failures kept: %v", got.Fail)
	}
	want := map[string][]string{
		"sb-ro":   {"HTTP 200", "exit 1", `stderr "sh: can't create /root/fch: Read-only file system"`},
		"sb-gone": {"HTTP 502", `answer {"raw": "toolbox unavailable\n"}`},
		"sb-long": {"HTTP 200", "exit 2", "timed out", `END"`},
	}
	for _, f := range got.Fail {
		sid, _ := f["sandbox"].(string)
		detail, _ := f["detail"].(string)
		if f["label"] != "label-"+sid {
			t.Errorf("%s label %v", sid, f["label"])
		}
		for _, w := range want[sid] {
			if !strings.Contains(detail, w) {
				t.Errorf("%s detail %q lacks %q", sid, detail, w)
			}
		}
		if len(detail) > 400 {
			t.Errorf("%s detail is %d bytes, want it cut short", sid, len(detail))
		}
	}
	if !strings.Contains(out, "FCH exec label-sb-ro in sb-ro failed after 9 ms: HTTP 200, exit 1") {
		t.Errorf("no console line for the failed exec:\n%s", out)
	}
	if strings.Contains(out, "TOKEN-NEVER-PRINTED") {
		t.Error("the token was printed")
	}
	if got.Plain != "HTTP 200, no JSON answer" {
		t.Errorf("exec_detail with no JSON: %q", got.Plain)
	}
	if len(got.Calls) != 4 || got.Calls[0] != "/v1/sandboxes/sb-ok/toolbox/process/execute" {
		t.Errorf("calls %v", got.Calls)
	}
}

// A template VM's root disk is read-only by design (snapshot.go,
// SnapshotTemplate step 6), so A6 and A7 check the guest runs with a
// marker in /tmp and only record the answer to a write to /root.
func TestFCHostRecordsATemplateRootWrite(t *testing.T) {
	out := fchPy(t, "", `
def fake(method, path, body=None, timeout=600):
    if "/sb-ro/" in path:
        return 200, {"stdout": "", "stderr": "sh: can't create /root/fch: Read-only file system", "exit_code": 1}, {}, 9.0
    return 200, {"stdout": body["command"].split()[1] + "\n", "stderr": "", "exit_code": 0}, {}, 9.0
m.sb.call = fake
print(json.dumps([m.root_write("sb-ro", "fch-r"), m.root_write("sb-rw", "fch-r")]))
`)
	var got []string
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(got) != 2 || !strings.Contains(got[0], "exit 1") || !strings.Contains(got[0], "Read-only file system") || got[1] != "ok" {
		t.Errorf("root writes: %q", got)
	}
	src, err := os.ReadFile(k8sFile(t, "m2", "fchost-check.py"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`"echo fch-warm-%d > /tmp/fch && cat /tmp/fch" % i`, `"echo fch-load > /tmp/fch && cat /tmp/fch"`} {
		if !strings.Contains(string(src), w) {
			t.Errorf("fchost-check.py lacks the template leg's marker in /tmp: %s", w)
		}
	}
}

// Part C's helpers: the template's overlay image is found by the template's
// folder (the newest when a rebuild left two), each sandbox must read back
// only its own marker, and every VM's overlay disk is listed with its owner.
func TestFCHostWritableRootHelpers(t *testing.T) {
	templates, chroots := t.TempDir(), t.TempDir()
	write := func(path string, mtime time.Time) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-time.Hour)
	write(filepath.Join(templates, "tpl-a", "snapshot.overlay"), old)
	write(filepath.Join(templates, "tpl-a", "snapshot.k1.overlay"), time.Now())
	write(filepath.Join(templates, "tpl-a", "rootfs.ext4"), old)
	write(filepath.Join(templates, "tpl-ab", "snapshot.overlay"), time.Now())
	write(filepath.Join(templates, "tpl-old", "snapshot.memory"), old)
	write(filepath.Join(chroots, "vmms-1", "root", "overlay.ext4"), old)
	write(filepath.Join(chroots, "sb-2", "root", "overlay.ext4"), old)
	write(filepath.Join(chroots, "sb-3", "root", "rootfs.ext4"), old)
	out := fchPy(t, "", `
print(json.dumps({
  "a": m.template_overlay_image("tpl-a", sys.argv[2]),
  "old": m.template_overlay_image("tpl-old", sys.argv[2]),
  "missing": m.template_overlay_image("tpl-x", sys.argv[2]),
  "iso_ok": m.isolation({0: "fch-c-0\n", 1: "fch-c-1"}),
  "iso_mixed": m.isolation({0: "fch-c-0 fch-c-1", 1: "fch-c-1"}),
  "iso_empty": m.isolation({}),
  "disks": sorted(os.path.relpath(p, sys.argv[3]) for p in m.overlay_disks(sys.argv[3])),
}))`, templates, chroots)
	var got struct {
		A, Old, Missing *string
		IsoOK           []any    `json:"iso_ok"`
		IsoMixed        []any    `json:"iso_mixed"`
		IsoEmpty        []any    `json:"iso_empty"`
		Disks           []string `json:"disks"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got.A == nil || *got.A != filepath.Join(templates, "tpl-a", "snapshot.k1.overlay") || got.Old != nil || got.Missing != nil {
		t.Errorf("overlay images: %s", out)
	}
	if got.IsoOK[0] != true || got.IsoMixed[0] != false || got.IsoEmpty[0] != false {
		t.Errorf("isolation: %s", out)
	}
	if strings.Join(got.Disks, ",") != "sb-2/root/overlay.ext4,vmms-1/root/overlay.ext4" {
		t.Errorf("overlay disks: %v", got.Disks)
	}
}
