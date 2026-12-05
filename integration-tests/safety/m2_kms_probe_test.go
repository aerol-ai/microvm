package safety

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// probeShellNC stands in for BusyBox nc in the probe's shell: its first
// call hands over the step's tar, its second keeps what run.sh serves,
// and every call after that fails, as a listener nobody dials would.
const probeShellNC = `#!/bin/sh
n=$(cat "$STUB/calls" 2>/dev/null || echo 0)
n=$((n+1))
echo "$n" >"$STUB/calls"
case $n in
1) cat "$STUB/job.tar"; exit 0 ;;
2) cat >"$STUB/served.tmp"; mv "$STUB/served.tmp" "$STUB/served"; exit 1 ;;
*) cat >/dev/null; sleep 1; exit 1 ;;
esac
`

// TestM2KMSProbeShell runs the kit's probe as a program does, with a stub
// nc and a stub tool: the program's short part (spb_kms.probe_boot) takes
// the step's tar (spb_kms.probe_tar) and runs the run.sh in it. run.sh
// serves the tool's JSON line as it is. When the tool fails or prints no
// JSON line, it serves {"error": ...} with the exit code and the end of
// the tool's stderr, as valid JSON: never an empty answer, which is what
// env3's Y served when its tool failed.
func TestM2KMSProbeShell(t *testing.T) {
	needTools(t, "python3", "sh", "tar", "head", "tail", "tr", "wc", "mv", "chmod")
	kit := filepath.Dir(k8sFile(t, "m2", "spb.py"))
	// The kit's own: the programs run PROBE_SH, which runs run.sh, which
	// keeps the tool's stderr.
	boot, runSH := spbProbePieces(t, kit)
	if !strings.HasSuffix(boot, "; sh /tmp/spb/run.sh") || strings.Contains(boot, "spb-kms-ecdh") {
		t.Errorf("PROBE_SH does not just run the tar's run.sh: %q", boot)
	}
	if !strings.Contains(runSH, "/tmp/spb/spb-kms-ecdh probe -job /tmp/spb/job.json >/tmp/spb/result 2>/tmp/spb/stderr") {
		t.Errorf("run.sh does not keep the tool's stderr:\n%s", runSH)
	}
	for _, c := range []struct {
		name string
		tool string // the stub tool's script; "" puts no tool in the tar
		// want is the served JSON line; wantErr, a prefix of its error.
		want, wantErr string
	}{
		{name: "a JSON line", tool: "echo '{\"ran_in\":\"sb-y\",\"pcr20_locked\":true}'",
			want: `{"ran_in":"sb-y","pcr20_locked":true}`},
		{name: "the tool fails", tool: "echo 'spb-kms-ecdh probe: the token: no token in /run/aerolvm/identity/token after 30s' >&2; exit 1",
			want: `{"error":"spb-kms-ecdh exited 1 with no JSON line: spb-kms-ecdh probe: the token: no token in /run/aerolvm/identity/token after 30s"}`},
		{name: "the tool prints nothing", tool: "exit 0",
			want: `{"error":"spb-kms-ecdh exited 0 with no JSON line: "}`},
		{name: "a JSON line, then the tool fails", tool: "echo '{\"ran_in\":\"sb-y\"}'; echo boom >&2; exit 2",
			want: `{"error":"spb-kms-ecdh exited 2 with no JSON line: boom"}`},
		{name: "quotes, backslashes and control bytes in stderr", tool: `printf 'a "quoted" \\back\tslash\001\n' >&2; exit 3`,
			want: `{"error":"spb-kms-ecdh exited 3 with no JSON line: a quoted backslash"}`},
		{name: "no tool in the tar", wantErr: "spb-kms-ecdh exited 127 with no JSON line: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			stub, dir := t.TempDir(), t.TempDir()
			mustWrite(t, filepath.Join(stub, "nc"), probeShellNC)
			if err := os.Chmod(filepath.Join(stub, "nc"), 0o755); err != nil {
				t.Fatal(err)
			}
			tool := ""
			if c.tool != "" {
				tool = filepath.Join(stub, "tool")
				mustWrite(t, tool, "#!/bin/sh\n"+c.tool+"\n")
			}
			// The tar the step sends (push_probe), and the program's part,
			// both for folder dir and a port of the test's own.
			render := exec.Command("python3", "-I", "-B", "-c", `import sys
sys.path.insert(0, sys.argv[1])
import spb_kms
_, _, d, tool, out = sys.argv
with open(out, "wb") as f:
    f.write(spb_kms.probe_tar(open(tool, "rb").read() if tool else None, {"ran_in": "sb-y"}, d, 18081))
sys.stdout.write(spb_kms.probe_boot(d, 18081))`, kit, dir, tool, filepath.Join(stub, "job.tar"))
			script, err := render.Output()
			if err != nil {
				t.Fatalf("probe_tar, probe_boot: %v", err)
			}

			sh := exec.Command("sh", "-c", string(script))
			sh.Env = append(os.Environ(), "PATH="+stub+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB="+stub)
			sh.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			if err := sh.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				_ = syscall.Kill(-sh.Process.Pid, syscall.SIGKILL)
				_ = sh.Wait()
			}()
			served := filepath.Join(stub, "served")
			deadline := time.Now().Add(30 * time.Second)
			for {
				if _, err := os.Stat(served); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("the probe's shell served nothing in 30 s")
				}
				time.Sleep(50 * time.Millisecond)
			}
			head, body, ok := strings.Cut(string(mustRead(t, served)), "\r\n\r\n")
			if !ok || !strings.HasPrefix(head, "HTTP/1.0 200 OK\r\nContent-Length: ") {
				t.Fatalf("not an HTTP answer: %q", head)
			}
			if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(head, "HTTP/1.0 200 OK\r\nContent-Length: "))); err != nil || n != len(body) {
				t.Fatalf("Content-Length %q for a %d-byte body", head, len(body))
			}
			line := strings.TrimSuffix(body, "\n")
			var v map[string]any
			if err := json.Unmarshal([]byte(line), &v); err != nil || strings.Count(body, "\n") != 1 {
				t.Fatalf("not one JSON line: %q (%v)", body, err)
			}
			if c.want != "" && line != c.want {
				t.Errorf("served %s\nwant   %s", line, c.want)
			}
			if e, _ := v["error"].(string); c.wantErr != "" && !strings.HasPrefix(e, c.wantErr) {
				t.Errorf("error %q, want it to start %q", e, c.wantErr)
			}
		})
	}
}

// spbProbePieces is the kit's PROBE_SH, the part of the probe the step's
// programs run, and the run.sh the step's tar carries.
func spbProbePieces(t *testing.T, kit string) (boot, runSH string) {
	t.Helper()
	out, err := exec.Command("python3", "-I", "-B", "-c", `import io, json, sys, tarfile
sys.path.insert(0, sys.argv[1])
import spb_kms
run = tarfile.open(fileobj=io.BytesIO(spb_kms.probe_tar(b"tool", {}))).extractfile("run.sh").read().decode()
json.dump([spb_kms.PROBE_SH, run], sys.stdout)`, kit).Output()
	if err != nil {
		t.Fatalf("PROBE_SH, run.sh: %v", err)
	}
	var got []string
	if err := json.Unmarshal(out, &got); err != nil || len(got) != 2 {
		t.Fatalf("PROBE_SH, run.sh: %q (%v)", out, err)
	}
	return got[0], got[1]
}

// TestM2KMSCommandsFitTheBootLine runs every command the sandboxd-kms step
// can put on a guest's boot line (spb_kms.kit_commands) through the
// server's own rule, models.FirecrackerCommandJSON, which refused run
// m3pr4-env4's E at 824 bytes. Each passes with the kit's margin to spare,
// the kit counts each size as the server does, and every command the step
// sends is one of them. check_commands, which spb.sh runs before any AWS
// call, refuses one over the margin.
func TestM2KMSCommandsFitTheBootLine(t *testing.T) {
	needTools(t, "python3")
	kit := filepath.Dir(k8sFile(t, "m2", "spb.py"))
	out, err := exec.Command("python3", "-I", "-B", "-c", `import json, sys
sys.path.insert(0, sys.argv[1])
import spb_kms
c = spb_kms.kit_commands()
json.dump({"max": spb_kms.MAX_COMMAND_JSON, "margin": spb_kms.COMMAND_MARGIN, "commands": c,
           "sizes": {k: spb_kms.command_json_bytes(v) for k, v in c.items()},
           "names": sorted(n for n, v in vars(spb_kms).items() if n.isupper() and any(v is a for a in c.values()))}, sys.stdout)`, kit).Output()
	if err != nil {
		t.Fatalf("kit_commands: %v", err)
	}
	var got struct {
		Max, Margin int
		Commands    map[string][]string
		Sizes       map[string]int
		Names       []string
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("kit_commands: %q (%v)", out, err)
	}
	if got.Max != models.MaxFirecrackerCommandJSONBytes || got.Margin < 100 {
		t.Errorf("MAX_COMMAND_JSON %d, COMMAND_MARGIN %d; want %d and at least 100", got.Max, got.Margin, models.MaxFirecrackerCommandJSONBytes)
	}
	for _, sb := range []string{"P", "E", "Y", "host-edited"} {
		if _, ok := got.Commands[sb]; !ok {
			t.Errorf("kit_commands has no %s: %v", sb, got.Commands)
		}
	}
	for sb, argv := range got.Commands {
		raw, err := models.FirecrackerCommandJSON(argv)
		switch {
		case err != nil:
			t.Errorf("%s: the server refuses its command: %v", sb, err)
		case len(raw) != got.Sizes[sb]:
			t.Errorf("%s: the kit counts %d bytes, the server %d", sb, got.Sizes[sb], len(raw))
		case len(raw) > models.MaxFirecrackerCommandJSONBytes-got.Margin:
			t.Errorf("%s: %d bytes as JSON, over %d less the kit's margin of %d", sb, len(raw), models.MaxFirecrackerCommandJSONBytes, got.Margin)
		default:
			t.Logf("%s: %d bytes as JSON", sb, len(raw))
		}
	}

	// Every command the step sends, by a create's container_command or a
	// manifest edit's command, is one of kit_commands, by name.
	src := string(mustRead(t, filepath.Join(kit, "spb_kms.py")))
	sent := regexp.MustCompile(`container_command\s*=\s*([^\s,)]+)|\["command"\]\s*=\s*([^\s,)]+)|["']container_command["']\s*:\s*([^\s,}]+)`).FindAllStringSubmatch(src, -1)
	if len(sent) < 4 {
		t.Fatalf("found %d commands the step sends, want P's, E's and Y's creates and the manifest edit", len(sent))
	}
	for _, m := range sent {
		name := m[1] + m[2] + m[3]
		if !slices.Contains(got.Names, name) {
			t.Errorf("the step sends command %s, which kit_commands does not check (it checks %v)", name, got.Names)
		}
	}

	// check_commands takes the margin's edge and refuses one byte past it.
	edge := models.MaxFirecrackerCommandJSONBytes - got.Margin
	for _, c := range []struct {
		size int
		code int
		says string
	}{{edge, 0, ": ok"}, {edge + 1, 1, ": TOO LONG"}, {824, 1, ": TOO LONG"}} {
		js, _ := json.Marshal([]string{"/bin/sh", "-c", strings.Repeat("x", c.size-len(`["/bin/sh","-c",""]`))})
		if len(js) != c.size {
			t.Fatalf("made a %d-byte command, want %d", len(js), c.size)
		}
		cmd := exec.Command("python3", "-I", "-B", "-c", `import json, sys
sys.path.insert(0, sys.argv[1])
import spb_kms
spb_kms.ENV_PROGRAM = json.loads(sys.argv[2])
sys.exit(spb_kms.check_commands(print))`, kit, string(js))
		said, err := cmd.Output()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if code != c.code || !strings.Contains(string(said), fmt.Sprintf("E %d, ", c.size)) || !strings.HasSuffix(strings.TrimSpace(string(said)), c.says) {
			t.Errorf("E at %d bytes: check_commands exit %d, said %q; want exit %d ending %q", c.size, code, said, c.code, c.says)
		}
	}
}
