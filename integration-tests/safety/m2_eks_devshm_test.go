package safety

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The m2-eks kit checks each Firecracker guest's /dev/shm (kvm-devshm,
// nitro-devshm, conf-devshm): one /dev/shm line in /proc/mounts, a tmpfs
// with nosuid, nodev, noexec and size=65536k, a write there that reads
// back, and an mqueue mount on /dev/mqueue, as toolboxd-init.sh (#1661)
// and aerolvm-guest-init (#1664) mount them. These run the kit's real probe
// (an exec, for KVM and Nitro direct) and its real sealed program (python3,
// for confidential) against fake guests, and judge what they send.

// devshmGood is /proc/mounts as both inits leave it.
const devshmGood = "shm /dev/shm tmpfs rw,nosuid,nodev,noexec,relatime,size=65536k,mode=1777 0 0\n"
const devshmMqueue = "mqueue /dev/mqueue mqueue rw,nosuid,nodev,noexec,relatime 0 0\n"

// devshmCases is each guest, with what the verdict line must say after
// "<item> <what>: ".
var devshmCases = []struct {
	name, mounts string
	shmDir       bool // the guest's /dev/shm folder exists, so a write works
	want         string
}{
	{"as the inits mount it", "proc /proc proc rw 0 0\n" + devshmGood + devshmMqueue, true,
		"PASS %s %s: one /dev/shm, a tmpfs with nosuid,nodev,noexec,size=65536k; a write read back; mqueue on /dev/mqueue (shm:1:tmpfs:rw,nosuid,nodev,noexec,relatime,size=65536k,mode=1777:1:1)"},
	{"an older guest: no /dev/shm", "devtmpfs /dev devtmpfs rw,relatime 0 0\ntmp /tmp tmpfs rw,relatime 0 0\n", false,
		"FAIL %s %s: no /dev/shm in /proc/mounts; a write to /dev/shm did not read back; no mqueue mount on /dev/mqueue (shm:0:none:none:0:0)"},
	{"without noexec", "shm /dev/shm tmpfs rw,nosuid,nodev,relatime,size=65536k,mode=1777 0 0\n" + devshmMqueue, true,
		"FAIL %s %s: options rw,nosuid,nodev,relatime,size=65536k,mode=1777 lack noexec ("},
	{"without nosuid and nodev", "shm /dev/shm tmpfs rw,noexec,relatime,size=65536k 0 0\n" + devshmMqueue, true,
		"FAIL %s %s: options rw,noexec,relatime,size=65536k lack nosuid,nodev ("},
	{"another size", "shm /dev/shm tmpfs rw,nosuid,nodev,noexec,relatime,size=32768k,mode=1777 0 0\n" + devshmMqueue, true,
		"FAIL %s %s: options rw,nosuid,nodev,noexec,relatime,size=32768k,mode=1777 lack size=65536k ("},
	{"mounted twice", devshmGood + "none /dev/shm tmpfs rw,relatime 0 0\n" + devshmMqueue, true,
		"FAIL %s %s: 2 /dev/shm lines in /proc/mounts, want 1 ("},
	{"not a tmpfs", "shm /dev/shm ramfs rw,nosuid,nodev,noexec,relatime,size=65536k 0 0\n" + devshmMqueue, true,
		"FAIL %s %s: type ramfs, want tmpfs ("},
	{"a write does not read back", devshmGood + devshmMqueue, false,
		"FAIL %s %s: a write to /dev/shm did not read back ("},
	{"no /dev/mqueue", devshmGood, true,
		"FAIL %s %s: no mqueue mount on /dev/mqueue ("},
	{"/dev/mqueue not an mqueue mount", devshmGood + "none /dev/mqueue tmpfs rw,relatime 0 0\n", true,
		"FAIL %s %s: no mqueue mount on /dev/mqueue ("},
}

// devshmGuest is a fake guest's folder: its /proc/mounts as R/mounts, and
// its /dev/shm as R/shm when it has one.
func devshmGuest(t *testing.T, mounts string, shmDir bool) string {
	t.Helper()
	r := t.TempDir()
	mustWrite(t, filepath.Join(r, "mounts"), mounts)
	mustWrite(t, filepath.Join(r, "boot_id"), "0d8f6c55-1e0b-4b5e-9d3c-1f2e3a4b5c6d\n")
	if shmDir {
		if err := os.MkdirAll(filepath.Join(r, "shm"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// KVM and Nitro direct: f_devshm makes a VM and runs devshm_probe in it by
// an exec; here the exec runs the probe in a shell against the fake guest
// (its /proc/mounts and its /dev/shm write moved under R; the /dev/shm the
// probe looks for in the mounts is not moved). A VM that gives no answer
// is NOT-PROVEN, and every answer goes to the evidence.
func TestM2EKSDevShmByExec(t *testing.T) {
	for _, tc := range devshmCases {
		t.Run(tc.name, func(t *testing.T) {
			r := devshmGuest(t, tc.mounts, tc.shmDir)
			body := `R=` + shellQuote(r) + `
create() { echo sb1; }
api() { echo "API $*" >> "$sd/api.log"; echo 200; echo '{}'; }
sh_in() { local c="$2"; c="${c//\/proc\/mounts/$R/mounts}"; c="${c//\/dev\/shm\/m2e-probe/$R/shm/m2e-probe}"; sh -c "$c"; }
f_devshm kvm firecracker
result INFO ev "$(cat "$sd/evidence/devshm.txt")"
result INFO api "$(cat "$sd/api.log")"`
			got, out := m2eProof(t, body)
			if want := strings.Replace(strings.Replace(tc.want, "%s", "kvm-devshm", 1), "%s", "a firecracker VM sb1", 1); !strings.Contains(got, want) {
				t.Errorf("results:\n%s\nwant %q\n%s", got, want, out)
			}
			if !strings.Contains(got, "INFO ev kvm-devshm a firecracker VM sb1: shm:") {
				t.Errorf("the answer is not in the evidence: %q", got)
			}
			if !strings.Contains(got, "API DELETE /v1/sandboxes/sb1") {
				t.Errorf("the VM was not deleted: %q", got)
			}
			if _, err := os.Stat(filepath.Join(r, "shm", "m2e-probe")); err == nil {
				t.Error("the probe left its file in /dev/shm")
			}
		})
	}
	for _, tc := range []struct{ name, stub, want string }{
		{"the exec fails", `sh_in() { return 1; }`, "NOT-PROVEN nitro-devshm a firecracker-nitro VM sb1: the guest gave no answer"},
		{"the exec answers something else", `sh_in() { echo "sh: grep: not found"; }`, "NOT-PROVEN nitro-devshm a firecracker-nitro VM sb1: the guest gave no answer (sh: grep: not found)"},
		{"no VM made", `create() { :; }; sh_in() { return 1; }`, "NOT-PROVEN nitro-devshm a firecracker-nitro VM (none made): the guest gave no answer"},
		{"a dry run", `dry=1`, "PASS nitro-devshm a firecracker-nitro VM sb1: dry run (want one /dev/shm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, out := m2eProof(t, "create() { echo sb1; }\napi() { echo 200; echo '{}'; }\n"+tc.stub+"\nf_devshm nitro firecracker-nitro")
			if !strings.Contains(got, tc.want) {
				t.Errorf("results %q, want %q\n%s", got, tc.want, out)
			}
		})
	}
}

// Confidential: no exec runs in a sealed guest, so the program (conf_program,
// python3) sends its /dev/shm answer with its first PUT, and canary_put
// keeps it for conf-devshm. The real program runs here against the fake
// guest (its paths moved under R), PUTs to a local server, and what it sent
// goes through canary_put and devshm_result as the run's would.
func TestM2EKSDevShmBySealedProgram(t *testing.T) {
	needTools(t, "python3")
	prog, _ := m2eProof(t, `result INFO prog "$(conf_program | base64 | tr -d '\n')"`)
	b64 := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(prog), "INFO prog "))
	for _, tc := range devshmCases {
		t.Run(tc.name, func(t *testing.T) {
			r := devshmGuest(t, tc.mounts, tc.shmDir)
			got := runConfProgram(t, b64, r)
			fields := strings.Fields(got)
			if len(fields) != 4 || !strings.HasPrefix(fields[3], "shm:") {
				t.Fatalf("the program sent %q, want <sha> <boot> <marker> <shm>", got)
			}
			sum := sha256.Sum256([]byte("m2e-canary"))
			body := `aws() { printf '%s\n' ` + shellQuote(got) + `; }
r="$(canary_put bkt key ` + hex.EncodeToString(sum[:]) + ` "")"
result INFO put "$r"
devshm_result conf-devshm "$(cat "$sd/conf-shm.txt" 2>/dev/null || true)" "the sealed program in sb-e"`
			res, out := m2eProof(t, body)
			if !strings.Contains(res, "INFO put 0d8f6c55-1e0b-4b5e-9d3c-1f2e3a4b5c6d 0d8f6c55-1e0b-4b5e-9d3c-1f2e3a4b5c6d") {
				t.Errorf("canary_put did not give the boot and the marker: %q\n%s", res, out)
			}
			if want := strings.Replace(strings.Replace(tc.want, "%s", "conf-devshm", 1), "%s", "the sealed program in sb-e", 1); !strings.Contains(res, want) {
				t.Errorf("results:\n%s\nwant %q\n%s", res, want, out)
			}
		})
	}
}

// runConfProgram runs the sealed program (base64) against a fake guest
// folder r and returns what it PUT. Its paths are moved under r, each
// exactly once, so a program that stops reading one of them fails here.
func runConfProgram(t *testing.T, b64, r string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	p := string(raw)
	for from, to := range map[string]string{
		"'/proc/sys/kernel/random/boot_id'": "'" + r + "/boot_id'",
		"'/root/.m2e-first-boot'":           "'" + r + "/first'",
		"'/proc/mounts'":                    "'" + r + "/mounts'",
		"'/dev/shm/m'":                      "'" + r + "/shm/m'",
	} {
		if n := strings.Count(p, from); n != 1 {
			t.Fatalf("the program has %s %d times, want once:\n%s", from, n, p)
		}
		p = strings.ReplaceAll(p, from, to)
	}
	sent := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		if req.Method == http.MethodPut {
			select {
			case sent <- string(b):
			default:
			}
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	py := exec.CommandContext(ctx, "python3", "-I", "-c", p)
	py.Env = []string{"PATH=" + os.Getenv("PATH"), "M2E_CANARY=m2e-canary", "M2E_PUT=" + srv.URL + "/k"}
	py.Stdout, py.Stderr = io.Discard, io.Discard
	if err := py.Start(); err != nil {
		t.Fatal(err)
	}
	// The program sleeps once it has sent (it is the sandbox's main
	// process), so it is ended here.
	defer func() { _ = py.Process.Kill(); _ = py.Wait() }()
	select {
	case got := <-sent:
		return got
	case <-time.After(20 * time.Second):
		t.Fatal("the program sent nothing in 20 s")
	}
	return ""
}
