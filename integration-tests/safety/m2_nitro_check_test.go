package safety

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The Nitro live check in the SP-B kit (k8s/m2; plans/security-gaps-m1-m4.md
// §4.3 and §5.4): the kernel-direct, kernel-confidential, eif-attest and
// eif-negative steps boot AerolVM's own guest files on a Nitro machine, and
// the sandboxd step runs AerolVM's sandboxd there. These tests keep, off the
// machine: the guest files are checked against the commit's pins before
// anything is paid for and staged through S3 like the rest of the kit; each
// step's verdict passes only on what plan §5.4 asks for (a document that
// checks to AWS's root on the nonce sent, PCR0, PCR1, PCR2 and PCR6 equal
// to pcrs.json, the three negative legs); and only the steps asked for are
// judged. Offline: no AWS, no network.

// nitroGuestHarness runs the four guest steps (spb_guest.py) on this
// machine with a fake VM: a guest thread speaks aerolvm-guest-init's
// protocol (or nsm-attest's lines) over the step's own Unix socket, and the
// document is JSON instead of COSE (spb_attest.verify, which needs AWS's
// root over the network, is swapped for one that reads it). The case names
// what goes wrong.
const nitroGuestHarness = `
import base64, json, os, re, shutil, socket, sys, tempfile, threading, time, types
kit, work, case = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, kit)
import spb, spb_attest, spb_guest

RELEASE = "6.18.62"
IID = "i-0123456789abcdef0"
WANT = {"PCR0": "a" * 96, "PCR1": "b" * 96, "PCR2": "c" * 96, "PCR6": "d" * 96}
open(os.path.join(work, "nitro.env"), "w").write(
    "NITRO_KERNEL_RELEASE=%s\nNITRO_KERNEL_BUILD_USER=aerolvm\nNITRO_KERNEL_BUILD_HOST=aerolvm\n" % RELEASE)
json.dump(dict(WANT, HashAlgorithm="SHA384"), open(os.path.join(work, "pcrs.json"), "w"))
if case != "unverified":
    open(os.path.join(work, "verify.txt"), "w").write(
        "kernel: ...\nthe files match the pins\nimage: ...\nthe files match the pins: PCR0 %s\n" % WANT["PCR0"])
spb_guest.KERNEL_ENV = os.path.join(work, "nitro.env")
spb_guest.PCRS = os.path.join(work, "pcrs.json")
spb_guest.VERIFY = os.path.join(work, "verify.txt")
spb_guest.DOC_DIR = work
spb_guest.instance_id = lambda: IID
spb.RESULTS = os.path.join(work, "results.jsonl")


def fake_verify(b64):
    d = json.loads(base64.b64decode(b64))
    if d["debug"] and case != "debug-measured":
        pcrs = {str(n): "0" * 96 for n in range(9)}
    else:
        pcrs = {"0": WANT["PCR0"], "1": WANT["PCR1"], "2": WANT["PCR2"], "6": WANT["PCR6"],
                "3": "0" * 96, "4": spb_guest.measure(IID.encode()), "5": "0" * 96}
    if case == "pcr0" and not d["debug"]:
        pcrs["0"] = "e" * 96
    return {"ok": True, "chain_verified": 5, "cose_signature_verified": True, "digest": "SHA384",
            "timestamp": int(time.time() * 1000), "pcrs_full": pcrs,
            "nonce_hex": "00" * 32 if case == "nonce" else d["nonce"]}


spb_attest.verify = fake_verify
ROOTS = tempfile.mkdtemp(prefix="spbg", dir="/tmp")


def dial(vm):
    path = os.path.join(vm.root, "v.sock_5000")
    for _ in range(500):
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(path)
            return s
        except OSError:
            s.close()
            time.sleep(0.01)
    raise SystemExit("the parent never listened on " + path)


def read_line(s):
    buf = b""
    while not buf.endswith(b"\n"):
        c = s.recv(1)
        if not c:
            break
        buf += c
    return buf.decode().strip()


def init_guest(vm):
    # cmd/aerolvm-guest-init's side of the talk.
    s = dial(vm)
    s.sendall(("AEROLVM-GUEST-INIT %d %s\n" % (spb_guest.GUEST_INIT_PROTOCOL, RELEASE)).encode())
    nonce = read_line(s).split(" ", 1)[1]
    if vm.mode == "direct" and case != "direct-attests":
        answer = "ERR nsm: open /dev/nsm: no such file or directory"
    else:
        answer = "DOC " + base64.b64encode(json.dumps({"nonce": nonce, "debug": vm.debug}).encode()).decode()
    s.sendall((answer + "\n").encode())
    read_line(s)
    s.sendall(b"BYE\n")
    s.close()


def attest_guest(vm):
    # spb-attest-init.sh and nsm-attest's side.
    nonce = re.search(r"spb_nonce=([0-9a-f]+)", vm.boot_args).group(1)
    info = "release=%s\nversion=Linux version %s (aerolvm@aerolvm) (gcc) #1 SMP\nnsm=crw-------    1 root     root       10, 125 /dev/nsm" % (RELEASE, RELEASE)
    doc = base64.b64encode(json.dumps({"nonce": nonce.encode().hex(), "debug": False}).encode()).decode()
    s = dial(vm)
    s.sendall(("NSM-INFO %s\nNSM-DOC 812 %s\n" % (base64.b64encode(info.encode()).decode(), doc)).encode())
    s.close()


class FakeVM:
    def __init__(self, idx, mode="direct", vcpus=1, mem=512, dedicated=False, debug=False, kernel="bzImage",
                 rootfs="rootfs.ext4", initrd=None, boot_args=None, net=True, vsock=True, eif=False, **_):
        self.mode, self.debug, self.dedicated, self.eif, self.kernel = mode, debug, dedicated, eif, kernel
        self.boot_args = boot_args or ""
        self.root = tempfile.mkdtemp(dir=ROOTS)
        self.uid, self.gid = os.getuid(), os.getgid()
        self.error, self.t = None, {}

    def prepare(self):
        pass

    def start(self, wait_ready=True, ready_timeout=60):
        if self.dedicated and case != "overcommit-starts":
            self.error = 'PUT /actions -> 400 {"fault_message":"the EIF flags do not match"}'
            return False
        if self.eif:
            threading.Thread(target=init_guest, args=(self,), daemon=True).start()
        elif "spb-attest-init" in self.boot_args:
            threading.Thread(target=attest_guest, args=(self,), daemon=True).start()
        return True

    def adopt(self):
        pass

    def exec(self, command, timeout=60):
        out = {"uname -r": RELEASE, "head -1 /proc/version": "Linux version %s (aerolvm@aerolvm) (gcc) #1 SMP" % RELEASE}.get(command)
        if out is None and "/dev/nsm" in command:
            out = "present" if case == "nsm-in-direct" else "absent"
        if out is None and "wget" in command:
            out = "ok"
        return {"http": 200, "stdout": out or ""}

    def serial(self, n=40):
        return ["debug console line"]

    def destroy(self, quiet=False):
        pass


def boot_series(label, n, **kw):
    return {"label": label, "samples": n, "failures": 0, "errors": [], "total_ms": {"p50_ms": 680.0, "p90_ms": 710.0}}


k = types.SimpleNamespace(VM=FakeVM, boot_series=boot_series, record=spb.record, say=spb.say, BOOT_BASE=spb.BOOT_BASE)
for step in ("kernel-direct", "kernel-confidential", "eif-attest", "eif-negative"):
    spb_guest.STEPS[step](types.SimpleNamespace(samples=3), k)
spb.verdict(spb.RESULTS, set(spb_guest.STEPS))
shutil.rmtree(ROOTS)
`

// TestM2NitroGuestStepVerdicts runs the four guest steps against a fake VM
// and checks each verdict line. The good case passes them all; each other
// case breaks one thing plan §5.4 or §4.3 asks for, and exactly the step
// that checks it fails.
func TestM2NitroGuestStepVerdicts(t *testing.T) {
	needTools(t, "python3")
	steps := []string{"kernel-direct", "kernel-confidential", "eif-attest", "eif-negative"}
	for _, c := range []struct {
		name, fail string // fail: the steps that must fail, space-separated
	}{
		{"good", ""},
		{"unverified", "kernel-direct kernel-confidential eif-attest eif-negative"},
		{"pcr0", "eif-attest"},
		{"nonce", "kernel-confidential eif-attest"},
		{"debug-measured", "eif-negative"},
		{"direct-attests", "eif-negative"},
		{"overcommit-starts", "eif-negative"},
		{"nsm-in-direct", "kernel-direct"},
	} {
		t.Run(c.name, func(t *testing.T) {
			work := t.TempDir()
			script := filepath.Join(t.TempDir(), "harness.py")
			mustWrite(t, script, nitroGuestHarness)
			out, err := exec.Command("python3", "-I", script, filepath.Dir(k8sFile(t, "m2", "spb.py")), work, c.name).CombinedOutput()
			if err != nil {
				t.Fatalf("harness: %v\n%s", err, out)
			}
			text := string(out)
			for _, step := range steps {
				want := "PASS"
				if strings.Contains(" "+c.fail+" ", " "+step+" ") {
					want = "FAIL"
				}
				re := regexp.MustCompile(`(?m)^SPB VERDICT ` + regexp.QuoteMeta(step) + `: .* -> (PASS|FAIL)$`)
				m := re.FindStringSubmatch(text)
				if m == nil || m[1] != want {
					t.Errorf("%s: want %s\n%s", step, want, text)
				}
			}
			overall := "VERDICT SP-B: go"
			if c.fail != "" {
				overall = "VERDICT SP-B: NO GO"
			}
			// Only the asked steps are judged: no SP-B step 1-4 line.
			if !strings.Contains(text, overall) || strings.Contains(text, "VERDICT step1") {
				t.Errorf("want %q and no step1 line\n%s", overall, text)
			}
		})
	}
}

// m2GuestKit is a repo of a test's own: the M2 kit, and the two guest
// recipes with pins of made-up guest files, committed; and those files, as
// gh run download hands them over.
type m2GuestKit struct {
	m2, guest, kdir string
	pcrs            map[string]string
}

func m2GuestRepo(t *testing.T) m2GuestKit {
	t.Helper()
	root := t.TempDir()
	// The kit, and the two guest recipes with pins of the files below.
	kit := filepath.Dir(k8sFile(t, "m2", "spb.sh"))
	entries, err := os.ReadDir(kit)
	if err != nil {
		t.Fatal(err)
	}
	m2 := filepath.Join(root, "integration-tests", "k8s", "m2")
	mustMkdir(t, m2)
	for _, e := range entries {
		if !e.IsDir() {
			mustWrite(t, filepath.Join(m2, e.Name()), string(mustRead(t, filepath.Join(kit, e.Name()))))
		}
	}
	const cmdline = "console=ttyS0 panic=1 initcall_blacklist=i8042_init"
	kernel, config := []byte("the pinned kernel"), []byte("CONFIG_NSM=y\n")
	guest := t.TempDir()
	kdir, idir := filepath.Join(guest, "dist-nitro-guest-kernel"), filepath.Join(guest, "dist-nitro-guest-image")
	mustMkdir(t, kdir)
	mustWrite(t, filepath.Join(kdir, "nitro-guest-kernel_x86_64.bzImage"), string(kernel))
	mustWrite(t, filepath.Join(kdir, "nitro-guest-kernel_x86_64.config"), string(config))
	mustWrite(t, filepath.Join(kdir, "nitro-guest-kernel_x86_64.sha256"), fmt.Sprintf("%s  nitro-guest-kernel_x86_64.bzImage\n%s  nitro-guest-kernel_x86_64.config\n",
		sha256Hex(kernel), sha256Hex(config)))
	pcrs, initrdSHA, eifSHA := guestBuild{kernel: kernel, cmdline: []byte(cmdline), initrd: []byte("initrd"), flags: 0x0a40}.write(t, idir)
	for _, d := range []string{"guest-kernel", "guest-initrd"} {
		mustMkdir(t, filepath.Join(root, "packaging", d))
		mustWrite(t, filepath.Join(root, "packaging", d, "build.sh"), string(mustRead(t, filepath.Join(repoRoot(t), "packaging", d, "build.sh"))))
	}
	mustWrite(t, filepath.Join(root, "packaging", "guest-kernel", "nitro.env"), fmt.Sprintf("NITRO_KERNEL_SHA256_X86_64=%s\nNITRO_KERNEL_CONFIG_SHA256_X86_64=%s\n",
		sha256Hex(kernel), sha256Hex(config)))
	mustWrite(t, filepath.Join(root, "packaging", "guest-initrd", "nitro.env"), fmt.Sprintf("NITRO_GUEST_CMDLINE=%q\nNITRO_GUEST_EIF_FLAGS_HEX=0x0a40\n"+
		"NITRO_GUEST_INITRD_SHA256_X86_64=%s\nNITRO_GUEST_EIF_SHA256_X86_64=%s\n"+
		"NITRO_GUEST_PCR0_X86_64=%s\nNITRO_GUEST_PCR1_X86_64=%s\nNITRO_GUEST_PCR2_X86_64=%s\nNITRO_GUEST_PCR6_X86_64=%s\n",
		cmdline, initrdSHA, eifSHA, pcrs["PCR0"], pcrs["PCR1"], pcrs["PCR2"], pcrs["PCR6"]))
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@example.com",
			"-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	git("add", "-A")
	git("commit", "-q", "-m", "kit")
	return m2GuestKit{m2: m2, guest: guest, kdir: kdir, pcrs: pcrs}
}

// TestM2NitroCheckDryRunStagesTheGuestFiles: with M2_SPB_GUEST_DIR, spb.sh
// checks the guest files with the commit's own build.sh --verify and pins,
// stages them through S3 for this run only (deleted at the end, in the leak
// check's reach), and hands the machine their link and SHA-256. The kit
// runs here from a repo of the test's own, whose pins name made-up files.
func TestM2NitroCheckDryRunStagesTheGuestFiles(t *testing.T) {
	needTools(t, "python3", "git", "openssl", "od", "tar")
	g := m2GuestRepo(t)
	m2, guest, kdir, pcrs := g.m2, g.guest, g.kdir, g.pcrs

	state := t.TempDir()
	steps := "kernel-direct kernel-confidential eif-attest eif-negative sandboxd"
	out, code, calls := m2RunAt(t, filepath.Join(m2, "spb.sh"), []string{"M2_STATE=" + state, "M2_SPB_GUEST_DIR=" + guest, "M2_SPB_STEPS=" + steps},
		"--dry-run", "--run", "m2t-nitro")
	if code != 0 || calls != "" {
		t.Fatalf("spb.sh --dry-run: exit %d, aws calls %q\n%s", code, calls, out)
	}
	for _, w := range []string{
		"COST planned", "guest files: the files match the pins: PCR0 " + pcrs["PCR0"],
		"--key builds/spike-m2/m2t-nitro/guest.tgz", "s3://aerol-itest-artifacts-111122223333/builds/spike-m2/m2t-nitro/guest.tgz",
		"--prefix builds/spike-m2/m2t-nitro/",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q\n%s", w, out)
		}
	}
	// The cost comes before the guest check, and nothing reaches AWS before it.
	if strings.Index(out, "COST planned") > strings.Index(out, "guest files:") {
		t.Errorf("the guest check ran before the cost was printed\n%s", out)
	}
	sd := filepath.Join(state, "m2t-nitro")
	tgz := filepath.Join(sd, "guest.tgz")
	sum := sha256.Sum256(mustRead(t, tgz))
	userdata := string(mustRead(t, filepath.Join(sd, "userdata-spb.sh")))
	for _, w := range []string{
		"guest_url='https://aerol-itest-artifacts-111122223333.s3.amazonaws.com/builds/spike-m2/m2t-nitro/guest.tgz?",
		`fetch guest.tgz "$guest_url" '` + hex.EncodeToString(sum[:]) + `'`,
		steps,
	} {
		if !strings.Contains(userdata, w) {
			t.Errorf("user data lacks %q\n%s", w, userdata)
		}
	}
	list, err := exec.Command("tar", "-tzf", tgz).CombinedOutput()
	if err != nil {
		t.Fatalf("tar -tzf: %v\n%s", err, list)
	}
	for _, f := range []string{"kernel/nitro-guest-kernel_x86_64.bzImage", "kernel/nitro-guest-kernel_x86_64.config", "kernel/nitro-guest-kernel_x86_64.sha256",
		"image/nitro-guest_x86_64.eif", "image/nitro-guest_x86_64.pcrs.json", "image/nitro-guest_x86_64.sha256", "image/nitro-guest-initrd_x86_64.cpio.gz"} {
		if !strings.Contains(string(list), f) {
			t.Errorf("guest.tgz lacks %s:\n%s", f, list)
		}
	}

	// The same files with one byte changed are not the pinned ones: refused
	// after the cost, before any AWS call.
	mustWrite(t, filepath.Join(kdir, "nitro-guest-kernel_x86_64.config"), "CONFIG_NSM=n\n")
	out, code, calls = m2RunAt(t, filepath.Join(m2, "spb.sh"), []string{"M2_STATE=" + t.TempDir(), "M2_SPB_GUEST_DIR=" + guest, "M2_SPB_STEPS=eif-attest"},
		"--dry-run", "--run", "m2t-nitro2")
	if code != 2 || calls != "" || !strings.Contains(out, "are not the ones commit") || strings.Contains(out, "run_instances") {
		t.Fatalf("changed guest files: exit %d (want 2), aws calls %q\n%s", code, calls, out)
	}
}

// TestM2SPBKitShipsEveryModule: the machine runs only what spb.sh (or
// spb-move.sh) stages in the kit, so every spb_*.py module spb.py imports
// and the guest init spb-setup.sh installs must be in the kit's list.
// spb_move.py's steps run only on spb-move.sh's machines (spb.sh refuses
// them), so spb.sh's kit may leave it out; spb-move.sh's kit carries the
// run's kms.env and move.env too.
func TestM2SPBKitShipsEveryModule(t *testing.T) {
	mods, err := filepath.Glob(k8sFile(t, "m2", "spb_*.py"))
	if err != nil || len(mods) == 0 {
		t.Fatalf("no spb_*.py modules: %v", err)
	}
	for _, c := range []struct {
		script string
		skip   string
		extra  []string
	}{
		{script: "spb.sh", skip: "spb_move.py"},
		{script: "spb-move.sh", extra: []string{"kms.env", "move.env"}},
	} {
		src := string(mustRead(t, k8sFile(t, "m2", c.script)))
		m := regexp.MustCompile(`m2_stage_kit kit "\$here" ((?:[^\n]*\\\n)*[^\n]*)`).FindStringSubmatch(src)
		if m == nil {
			t.Fatalf("%s has no m2_stage_kit kit line", c.script)
		}
		staged := strings.Fields(strings.ReplaceAll(m[1], "\\\n", " "))
		// spb-setup.sh builds the sealed env spike's tool and init, and
		// the sealed env's seal tool, on every run (set -e), so both kits
		// carry kms-ecdh-spike.go, spb-ecdh-init.sh and envbox-seal.go.
		want := append([]string{"spb.py", "spb-run.sh", "spb-setup.sh", "spb-sandboxd.sh", "nsm-attest.go", "spb-attest-init.sh",
			"kms-ecdh-spike.go", "spb-ecdh-init.sh", "envbox-seal.go"}, c.extra...)
		for _, f := range mods {
			// spb_*_aws.py runs on the operator's machine (spb.sh), never on
			// the Nitro machine: it is not part of the kit.
			if strings.HasSuffix(f, "_aws.py") || filepath.Base(f) == c.skip {
				continue
			}
			want = append(want, filepath.Base(f))
		}
		for _, w := range want {
			if !slices.Contains(staged, w) {
				t.Errorf("%s's kit does not stage %s (staged: %v)", c.script, w, staged)
			}
		}
		for _, s := range staged {
			if strings.HasSuffix(s, "_aws.py") {
				t.Errorf("%s's kit stages %s, which holds the operator's AWS calls", c.script, s)
			}
		}
	}
}

// confidentialStandIn is sandboxd on a Nitro node in confidential mode, as
// far as the sandboxd-confidential step (spb_confidential.py) asks it
// things: each create (and start) writes the boot's attestation record
// where sandboxd keeps it, with a "document" the harness reads as JSON,
// and a guest_attestation line in its audit log (audit.jsonl in dir).
// fault names the one thing it gets wrong.
type confidentialStandIn struct {
	mu    sync.Mutex
	dir   string
	fault string
	next  int
	sb    map[string]*confidentialGuest
}

type confidentialGuest struct {
	digest, file, canary string
	boot                 int
}

// standInAgent is the agent digest the stand-in's guests measure.
const standInAgent = "sha256:3333333333333333333333333333333333333333333333333333333333333333"

var confidentialWant = map[string]string{"PCR0": strings.Repeat("a", 96), "PCR1": strings.Repeat("b", 96),
	"PCR2": strings.Repeat("c", 96), "PCR6": strings.Repeat("d", 96)}

const confidentialCmdline = "console=ttyS0 panic=1 initcall_blacklist=i8042_init ipv6.disable_ipv6=1"

func measureHex(text string) string {
	inner := sha512.Sum384([]byte(text))
	outer := sha512.Sum384(append(make([]byte, 48), inner[:]...))
	return hex.EncodeToString(outer[:])
}

// attest writes the record of a boot of sandbox id.
func (s *confidentialStandIn) attest(t *testing.T, id string, g *confidentialGuest) {
	if s.fault == "no-record" {
		return
	}
	digest, owner, agent := g.digest, "", standInAgent
	if s.fault == "owner" {
		owner = "someone-else"
	}
	if s.fault == "agent" {
		agent = "sha256:" + strings.Repeat("4", 64)
	}
	texts := map[string]string{
		"16": "aerolvm-image/3 disk=guest-verified digest=" + digest + " agent=" + agent + " cmd=image env=none",
		"17": "aerolvm-profile/1 name=open",
		"18": "aerolvm-sandbox/1 id=" + id + " owner=" + owner,
	}
	pcrs := map[string]string{"0": confidentialWant["PCR0"], "1": confidentialWant["PCR1"], "2": confidentialWant["PCR2"], "6": confidentialWant["PCR6"]}
	for n, text := range texts {
		pcrs[n] = measureHex(text)
	}
	nonce := fmt.Sprintf("%064x", s.next*100+g.boot)
	doc, _ := json.Marshal(map[string]any{"nonce": nonce, "pcrs": pcrs})
	rec, _ := json.Marshal(map[string]any{"sandbox_id": id, "nonce": nonce, "document": base64.StdEncoding.EncodeToString(doc), "texts": texts,
		"verified": s.fault != "unverified"})
	if err := os.MkdirAll(filepath.Join(s.dir, id), 0o755); err != nil {
		t.Error(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, id, "guest-attestation.json"), rec, 0o644); err != nil {
		t.Error(err)
	}
	result, reason := "success", "verified"
	if s.fault == "audit-refused" {
		result, reason = "failure", "pcr"
	}
	if s.fault == "no-audit" {
		return
	}
	line, _ := json.Marshal(map[string]any{"kind": "guest_attestation", "sandbox_id": id, "result": result, "reason": reason,
		"ref": "pcr0=" + pcrs["0"] + " nonce=" + nonce})
	f, err := os.OpenFile(filepath.Join(s.dir, "audit.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		t.Error(err)
		return
	}
	defer f.Close()
	// Another record kind and another sandbox's record first: the step
	// finds its own line among others.
	_, _ = f.WriteString(`{"kind":"egress","sandbox_id":"` + id + `"}` + "\n" + "not json\n")
	_, _ = f.Write(append(line, '\n'))
}

func (s *confidentialStandIn) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply := func(code int, v any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(v)
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.sb == nil {
			s.sb = map[string]*confidentialGuest{}
		}
		parts := strings.Split(r.URL.Path, "/")
		var g *confidentialGuest
		if len(parts) > 3 {
			g = s.sb[parts[3]]
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/runtimes":
			reply(200, map[string]any{"runtimes": []map[string]any{
				{"name": "firecracker", "backend": "kvm", "available": false},
				{"name": "firecracker-nitro", "backend": "nitro", "available": true}}})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes":
			list := []map[string]string{}
			for id := range s.sb {
				list = append(list, map[string]string{"id": id})
			}
			reply(200, list)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes" && body["env"] != nil && s.fault != "accepts-env":
			// A confidential node refuses env (M3 step 4). The faults: an
			// answer that echoes the value, or a value left in a file.
			msg := "refused for a confidential sandbox: env is not supported yet"
			env, _ := body["env"].(map[string]any)
			for _, v := range env {
				if s.fault == "echoes-env" {
					msg += fmt.Sprint(" ", v)
				}
				if s.fault == "env-trace" {
					_ = os.WriteFile(filepath.Join(s.dir, "leak.txt"), []byte(fmt.Sprint(v)), 0o644)
				}
			}
			reply(http.StatusConflict, map[string]any{"error": msg, "code": "confidential_refused"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes" && !strings.Contains(fmt.Sprint(body["image"]), "@") && s.fault != "tag-accepted":
			reply(http.StatusBadRequest, map[string]any{"error": "a confidential sandbox's image must be named by its digest"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes":
			s.next++
			id := fmt.Sprintf("sb-c%d", s.next)
			image, _ := body["image"].(string)
			_, digest, _ := strings.Cut(image, "@")
			s.sb[id] = &confidentialGuest{digest: digest}
			s.attest(t, id, s.sb[id])
			// The VM's disk on the machine: ciphertext, or (a fault) a
			// plain ext4 one.
			disk := bytes.Repeat([]byte{0x9c}, 4096)
			if s.fault == "plain-disk" {
				disk[1080], disk[1081] = 0x53, 0xef
			}
			_ = os.MkdirAll(filepath.Join(s.dir, id), 0o755)
			_ = os.WriteFile(filepath.Join(s.dir, id, "rootfs.ext4"), disk, 0o644)
			reply(http.StatusCreated, map[string]any{"id": id, "status": "started", "runtime": "firecracker-nitro"})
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
			case cmd == "cat /proc/cmdline":
				out = confidentialCmdline
				if s.fault == "boot-line" {
					out = "console=ttyS0 reboot=k panic=1 ip=172.16.0.2::172.16.0.1:255.255.255.252::eth0:off init=/usr/local/bin/toolboxd-init"
				}
			case strings.Contains(cmd, "/dev/nsm"):
				out = "present"
			case strings.HasPrefix(cmd, "ip -4"):
				out = "172.16.0.2/30"
			case strings.Contains(cmd, "> /root/spb-keep.txt"):
				g.file = "persist"
			case cmd == "cat /root/spb-keep.txt":
				out = g.file
			case cmd == "cat /proc/sys/kernel/random/boot_id":
				out = fmt.Sprintf("0b5e55ed-0000-4000-8000-%012x", g.boot)
				if s.fault == "boot-id-err" {
					// The same error text on each read: a kit that trusts
					// it sees the same boot across the refused stop.
					out, code = "cat: /proc/sys/kernel/random/boot_id: Input/output error", 1
				}
			case cmd == "echo still-here":
				out = "still-here"
			case cmd == "cat /proc/mounts":
				out = "proc /proc proc rw 0 0\n/dev/dm-0 / ext4 rw,relatime 0 0"
				if s.fault == "root-not-mapped" {
					out = "/dev/vda / ext4 rw 0 0"
				}
			case cmd == "cat /sys/block/dm-0/dm/name":
				out = "aerolvm-disk"
			case strings.Contains(cmd, "spb-disk-canary.txt"):
				g.canary = strings.Fields(cmd)[1]
				if s.fault == "canary-on-disk" {
					f, _ := os.OpenFile(filepath.Join(s.dir, parts[3], "rootfs.ext4"), os.O_WRONLY|os.O_APPEND, 0)
					_, _ = f.WriteString(g.canary)
					_ = f.Close()
				}
			}
			reply(200, map[string]any{"stdout": out, "exit_code": code})
		case strings.HasSuffix(r.URL.Path, "/stop") && s.fault != "stop-accepted":
			reply(http.StatusConflict, map[string]any{"error": "refused for a confidential sandbox: it cannot stop", "code": "confidential_refused"})
		case strings.HasSuffix(r.URL.Path, "/stop"):
			g.boot++
			s.attest(t, parts[3], g)
			reply(200, map[string]any{"status": "stopped"})
		case strings.HasSuffix(r.URL.Path, "/start"):
			g.boot++
			s.attest(t, parts[3], g)
			reply(200, map[string]any{"status": "started"})
		case r.Method == http.MethodDelete:
			delete(s.sb, parts[3])
			w.WriteHeader(http.StatusNoContent)
		default:
			reply(http.StatusNotFound, map[string]string{"error": r.Method + " " + r.URL.Path})
		}
	})
}

// confidentialHarness runs spb_confidential.run against the stand-in, with
// the document check (which needs AWS's root over the network) swapped for
// one that reads the stand-in's JSON, then the step's verdict.
const confidentialHarness = `
import base64, json, os, sys, time, types
kit, work = sys.argv[1], sys.argv[2]
sys.path.insert(0, kit)
import spb, spb_attest, spb_guest, spb_confidential
json.dump(dict(json.loads(os.environ["WANT"]), HashAlgorithm="SHA384", cmdline=os.environ["CMDLINE"]), open(os.path.join(work, "pcrs.json"), "w"))
open(os.path.join(work, "verify.txt"), "w").write("the files match the pins\nthe files match the pins: PCR0 x\n")
spb_guest.PCRS = os.path.join(work, "pcrs.json")
spb_guest.VERIFY = os.path.join(work, "verify.txt")
spb_guest.DOC_DIR = work
spb.RESULTS = os.path.join(work, "results.jsonl")

def fake_verify(b64):
    d = json.loads(base64.b64decode(b64))
    return {"ok": True, "chain_verified": 5, "cose_signature_verified": True, "digest": "SHA384",
            "timestamp": int(time.time() * 1000), "pcrs_full": d["pcrs"], "nonce_hex": d["nonce"]}

spb_attest.verify = fake_verify
spb_confidential.run(types.SimpleNamespace(samples=3), spb.record, spb.say)
spb.verdict(spb.RESULTS, {"sandboxd-confidential"})
`

// TestM2SandboxdConfidentialStepVerdict: the sandboxd-confidential step
// (plan §5.4, M3 step 2) passes only when every confidential sandbox made
// through sandboxd runs the EIF's own command line and its boot attested
// with the published PCRs and the PCR16-18 of what it is, a stop and
// start measured it again, and a create with env was refused (409
// confidential_refused, the value neither echoed nor left in a file).
// Each fault fails it.
func TestM2SandboxdConfidentialStepVerdict(t *testing.T) {
	needTools(t, "python3")
	const digest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	want, _ := json.Marshal(confidentialWant)
	for _, c := range []struct{ fault, verdict string }{
		{"", "PASS"},
		{"owner", "FAIL"},           // PCR18 names another owner
		{"agent", "FAIL"},           // PCR16 names another agent
		{"plain-disk", "FAIL"},      // the machine's disk file is plain ext4
		{"canary-on-disk", "FAIL"},  // a value written in the guest is on the disk file
		{"root-not-mapped", "FAIL"}, // the guest's root is not the dm-crypt mapping
		{"stop-accepted", "FAIL"},   // a confidential stop went through
		{"boot-id-err", "FAIL"},     // every boot ID read fails (exit 1) with the same error text
		{"tag-accepted", "FAIL"},    // a create by tag was not refused
		{"boot-line", "FAIL"},       // the guest booted a per-sandbox command line, not the EIF's
		{"no-record", "FAIL"},       // no boot attestation kept
		{"unverified", "FAIL"},      // sandboxd kept a record it had not verified
		{"no-audit", "FAIL"},        // no guest_attestation record in the audit log
		{"audit-refused", "FAIL"},   // the audit log says the document was refused
		{"accepts-env", "FAIL"},     // a create with env made a sandbox
		{"echoes-env", "FAIL"},      // the refusal echoed the env value
		{"env-trace", "FAIL"},       // the refused value was left in a file
	} {
		t.Run("fault "+c.fault, func(t *testing.T) {
			work := t.TempDir()
			stand := &confidentialStandIn{dir: filepath.Join(work, "jail"), fault: c.fault}
			srv := httptest.NewServer(stand.handler(t))
			defer srv.Close()
			pat := filepath.Join(work, "pat")
			mustWrite(t, pat, "standin\n")
			script := filepath.Join(t.TempDir(), "harness.py")
			mustWrite(t, script, confidentialHarness)
			run := exec.Command("python3", "-I", script, filepath.Dir(k8sFile(t, "m2", "spb.py")), work)
			run.Env = append(os.Environ(), "SPB_API="+srv.URL, "SPB_PAT_FILE="+pat,
				"SPB_SANDBOXD_PID_FILE="+filepath.Join(work, "no-pid"), "SPB_PINNED_IMAGE=alpine@"+digest,
				"SPB_ATTESTATION_PATH="+filepath.Join(stand.dir, "%s", "guest-attestation.json"),
				"SPB_AUDIT_PATH="+filepath.Join(stand.dir, "audit.jsonl"), "SPB_AUDIT_WAIT_S=0.2", "SPB_TRACE_PATHS="+stand.dir,
				"SPB_DISK_PATH="+filepath.Join(stand.dir, "%s", "rootfs.ext4"), "SPB_AGENT_SHA256="+standInAgent,
				"WANT="+string(want), "CMDLINE="+confidentialCmdline)
			out, err := run.CombinedOutput()
			if err != nil {
				t.Fatalf("harness: %v\n%s", err, out)
			}
			m := regexp.MustCompile(`(?m)^SPB VERDICT sandboxd-confidential: .* -> (PASS|FAIL)$`).FindStringSubmatch(string(out))
			if m == nil || m[1] != c.verdict {
				t.Fatalf("want %s\n%s", c.verdict, out)
			}
			// A failed boot ID read says so, not just "same boot False".
			if failed := strings.Contains(string(out), "same boot False (a boot ID read failed)"); failed != (c.fault == "boot-id-err") {
				t.Errorf("the failed boot ID read named: %v\n%s", failed, out)
			}
			if c.fault == "" && !strings.Contains(string(out), "PCR16 "+measureHex("aerolvm-image/3 disk=guest-verified digest=" + digest + " agent=" + standInAgent + " cmd=image env=none")[:24]) {
				t.Errorf("the verdict does not show the pinned image's PCR16\n%s", out)
			}
		})
	}
}

// traceHarness checks spb_confidential.holds, the search the env-refusal
// leg runs over sandboxd's files: it reads in chunks, so a value that
// straddles one or more chunk ends must still be found, and a near miss
// must not.
const traceHarness = `
import os, sys, tempfile
sys.path.insert(0, sys.argv[1])
import spb_confidential as c
d, needle = tempfile.mkdtemp(), b"spb-canary-0123456789abcdef"
for pad in range(40):
    p = os.path.join(d, "f%d" % pad)
    open(p, "wb").write(b"x" * pad + needle + b"y" * 3)
    for chunk in (5, 7, 64):
        assert c.holds(p, needle, chunk=chunk), (pad, chunk)
p = os.path.join(d, "near")
open(p, "wb").write(needle[:-1] + b"Q" + needle[1:])
assert not c.holds(p, needle, chunk=5)
assert c.traces(needle.decode(), d) and not c.traces("absent", d)
print("ok")
`

func TestM2TraceSearchFindsAValueAcrossChunks(t *testing.T) {
	needTools(t, "python3")
	script := filepath.Join(t.TempDir(), "trace.py")
	mustWrite(t, script, traceHarness)
	out, err := exec.Command("python3", "-I", script, filepath.Dir(k8sFile(t, "m2", "spb.py"))).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Fatalf("trace search: %v\n%s", err, out)
	}
}

// TestM2KitSpeaksTheInitsProtocol: the live kit's eif-attest step expects
// the hello of the init the commit builds; a new protocol in
// cmd/aerolvm-guest-init without the kit would fail the paid run.
func TestM2KitSpeaksTheInitsProtocol(t *testing.T) {
	init := goConsts(t, filepath.Join(repoRoot(t), "cmd", "aerolvm-guest-init", "protocol.go"))
	kit := string(mustRead(t, k8sFile(t, "m2", "spb_guest.py")))
	m := regexp.MustCompile(`(?m)^GUEST_INIT_PROTOCOL = ([0-9]+)$`).FindStringSubmatch(kit)
	if m == nil || init["protocolVersion"] == "" || m[1] != init["protocolVersion"] {
		t.Fatalf("spb_guest.py expects protocol %v, the init speaks %q", m, init["protocolVersion"])
	}
}
