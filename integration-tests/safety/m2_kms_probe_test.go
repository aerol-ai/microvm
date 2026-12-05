package safety

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// probeShellNC stands in for BusyBox nc in the probe's shell: its first
// call hands over the step's tar, its second keeps what the shell serves,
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

// TestM2KMSProbeShell runs the kit's probe shell (spb_kms.probe_sh) with a
// stub nc and a stub tool. It serves the tool's JSON line as it is. When
// the tool fails or prints no JSON line, it serves {"error": ...} with
// the exit code and the end of the tool's stderr, as valid JSON: never an
// empty answer, which is what env3's Y served when its tool failed.
func TestM2KMSProbeShell(t *testing.T) {
	needTools(t, "python3", "sh", "tar", "head", "tail", "tr", "wc", "mv")
	kit := filepath.Dir(k8sFile(t, "m2", "spb.py"))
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
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			files := map[string]string{"job.json": `{"ran_in":"sb-y"}`}
			if c.tool != "" {
				files["spb-kms-ecdh"] = "#!/bin/sh\n" + c.tool + "\n"
			}
			for name, body := range files {
				if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), ModTime: time.Now()}); err != nil {
					t.Fatal(err)
				}
				if _, err := tw.Write([]byte(body)); err != nil {
					t.Fatal(err)
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			mustWrite(t, filepath.Join(stub, "job.tar"), buf.String())

			render := exec.Command("python3", "-I", "-B", "-c",
				"import sys; sys.path.insert(0, sys.argv[1]); import spb_kms; sys.stdout.write(spb_kms.probe_sh(sys.argv[2], 18081))", kit, dir)
			script, err := render.Output()
			if err != nil {
				t.Fatalf("probe_sh: %v", err)
			}
			if !strings.Contains(spbProbeSH(t, kit), "2>/tmp/spb/stderr") {
				t.Fatal("PROBE_SH does not keep the tool's stderr")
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

// spbProbeSH is the kit's PROBE_SH, the shell the step's programs run.
func spbProbeSH(t *testing.T, kit string) string {
	t.Helper()
	out, err := exec.Command("python3", "-I", "-B", "-c",
		"import sys; sys.path.insert(0, sys.argv[1]); import spb_kms; sys.stdout.write(spb_kms.PROBE_SH)", kit).Output()
	if err != nil {
		t.Fatalf("PROBE_SH: %v", err)
	}
	return string(out)
}
