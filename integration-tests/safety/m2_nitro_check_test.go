package safety

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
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
    s.sendall(("AEROLVM-GUEST-INIT 1 %s\n" % RELEASE).encode())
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

// TestM2NitroCheckDryRunStagesTheGuestFiles: with M2_SPB_GUEST_DIR, spb.sh
// checks the guest files with the commit's own build.sh --verify and pins,
// stages them through S3 for this run only (deleted at the end, in the leak
// check's reach), and hands the machine their link and SHA-256. The kit
// runs here from a repo of the test's own, whose pins name made-up files.
func TestM2NitroCheckDryRunStagesTheGuestFiles(t *testing.T) {
	needTools(t, "python3", "git", "openssl", "od", "tar")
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

// TestM2SPBKitShipsEveryModule: the machine runs only what spb.sh stages
// in the kit, so every spb_*.py module spb.py imports and the guest init
// spb-setup.sh installs must be in the kit's list.
func TestM2SPBKitShipsEveryModule(t *testing.T) {
	spb := string(mustRead(t, k8sFile(t, "m2", "spb.sh")))
	m := regexp.MustCompile(`m2_stage_kit kit "\$here" ((?:[^\n]*\\\n)*[^\n]*)`).FindStringSubmatch(spb)
	if m == nil {
		t.Fatal("spb.sh has no m2_stage_kit kit line")
	}
	staged := strings.Fields(strings.ReplaceAll(m[1], "\\\n", " "))
	mods, err := filepath.Glob(k8sFile(t, "m2", "spb_*.py"))
	if err != nil || len(mods) == 0 {
		t.Fatalf("no spb_*.py modules: %v", err)
	}
	want := []string{"spb.py", "spb-run.sh", "spb-setup.sh", "spb-sandboxd.sh", "nsm-attest.go", "spb-attest-init.sh"}
	for _, f := range mods {
		want = append(want, filepath.Base(f))
	}
	for _, w := range want {
		found := false
		for _, s := range staged {
			found = found || s == w
		}
		if !found {
			t.Errorf("the kit does not stage %s (staged: %v)", w, staged)
		}
	}
}
