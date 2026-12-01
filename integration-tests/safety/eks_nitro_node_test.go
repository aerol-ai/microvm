package safety

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// packaging/eks/nitro-node.sh is the first-boot user data of a Nitro worker
// machine (the EKS stack's Karpenter machines and the live harness's node
// group). Nothing runs it until a real machine boots, so these run it
// against a fake machine: a folder for /proc, /boot, /etc and /var, and
// stubs for uname, modprobe, dnf, grubby and systemctl that log their
// arguments. No root, no reboot.

var nitroNodeStubs = map[string]string{
	"uname":    `echo "$FAKE_KERNEL"`,
	"modprobe": `echo "modprobe $*" >>"$STUB_LOG"`,
	"dnf": `echo "dnf $*" >>"$STUB_LOG"
[ -z "${FAKE_DNF_FAIL:-}" ] || exit 1
: >"$AEROLVM_NITRO_ROOT/boot/vmlinuz-$FAKE_NEW_KERNEL"`,
	"grubby": `echo "grubby $*" >>"$STUB_LOG"
[ -z "${FAKE_GRUBBY_FAIL:-}" ] || exit 1`,
	"systemctl": `echo "systemctl $*" >>"$STUB_LOG"
[ -z "${FAKE_REBOOT_FAIL:-}" ] || exit 1`,
	"sleep": `echo "sleep $*" >>"$STUB_LOG"`,
	"sync":  `exit 0`,
}

type nitroNodeCase struct {
	name     string
	pool     string // what the stack writes in place of the marker
	kernel   string // uname -r
	cmdline  string
	memKiB   int
	rebooted bool              // the marker of an earlier reboot is there
	env      map[string]string // FAKE_* failures, FAKE_NEW_KERNEL
	calls    []string          // what the script asks the machine to do, in order
	say      string            // a line its log must have
}

const (
	eks136Kernel = "6.18.56-131.200.amzn2023.x86_64"
	oldKernel    = "6.1.158-180.294.amzn2023.x86_64"
	firstCmdline = "BOOT_IMAGE=(hd0,gpt1)/boot/vmlinuz-6.18 root=UUID=1 ro console=ttyS0"
	poolArg      = "--args=nitro_enclaves.mempool=6G@0"
)

func TestNitroNodeScript(t *testing.T) {
	reboot := []string{"systemctl reboot", "sleep 600"}
	setPool := "grubby --update-kernel=ALL " + poolArg
	for _, tc := range []nitroNodeCase{
		{name: "first boot on the EKS 1.36 image: pool, then one reboot", kernel: eks136Kernel,
			calls: append([]string{"modprobe br_netfilter", setPool}, reboot...),
			say:   "rebooting once to reserve the Nitro memory pool (6G@0)"},
		{name: "after the reboot: nothing to do", kernel: eks136Kernel, cmdline: firstCmdline + " nitro_enclaves.mempool=6G@0", rebooted: true,
			calls: []string{"modprobe br_netfilter"}, say: "ready: kernel " + eks136Kernel + ", Nitro memory pool 6G@0"},
		{name: "an older image: kernel6.18, made the default, then the pool", kernel: oldKernel,
			env: map[string]string{"FAKE_NEW_KERNEL": "6.18.62-127.179.amzn2023.x86_64"},
			calls: append([]string{"modprobe br_netfilter", "dnf -y -q install kernel6.18",
				"grubby --set-default /boot/vmlinuz-6.18.62-127.179.amzn2023.x86_64", setPool}, reboot...),
			say: "kernel 6.18.62-127.179.amzn2023.x86_64"},
		{name: "a kernel that is not Amazon Linux's has no Nitro Sandboxes driver", kernel: "6.18.60-mainline",
			env:   map[string]string{"FAKE_NEW_KERNEL": "6.18.62-127.179.amzn2023.x86_64"},
			calls: append([]string{"modprobe br_netfilter", "dnf -y -q install kernel6.18", "grubby --set-default /boot/vmlinuz-6.18.62-127.179.amzn2023.x86_64", setPool}, reboot...)},
		{name: "dnf cannot install the kernel: joins without Nitro, no reboot", kernel: oldKernel,
			env:   map[string]string{"FAKE_DNF_FAIL": "1", "FAKE_NEW_KERNEL": "x"},
			calls: []string{"modprobe br_netfilter", "dnf -y -q install kernel6.18"}, say: "dnf could not install kernel6.18"},
		{name: "the installed kernel is still too old: no reboot", kernel: oldKernel,
			env:   map[string]string{"FAKE_NEW_KERNEL": "6.18.40-100.1.amzn2023.x86_64"},
			calls: []string{"modprobe br_netfilter", "dnf -y -q install kernel6.18"}, say: "no kernel 6.18.51-120.162 or later in /boot"},
		{name: "rebooted once already and still no pool: never a second reboot", kernel: eks136Kernel, rebooted: true,
			calls: []string{"modprobe br_netfilter"}, say: "not rebooting again"},
		{name: "the marker was never replaced: no pool, no reboot", kernel: eks136Kernel, pool: "__AEROLVM_NITRO_MEMPOOL__",
			calls: []string{"modprobe br_netfilter"}, say: "is not <size>G@<node>"},
		{name: "a pool past three quarters of the machine: no pool, no reboot", kernel: eks136Kernel, pool: "13G@0",
			calls: []string{"modprobe br_netfilter"}, say: "a 13G@0 pool is more than three quarters"},
		{name: "a pool in MiB on two NUMA nodes", kernel: eks136Kernel, pool: "2048M@0,2048M@1",
			calls: append([]string{"modprobe br_netfilter", "grubby --update-kernel=ALL --args=nitro_enclaves.mempool=2048M@0,2048M@1"}, reboot...)},
		{name: "grubby fails: no reboot", kernel: eks136Kernel, env: map[string]string{"FAKE_GRUBBY_FAIL": "1"},
			calls: []string{"modprobe br_netfilter", setPool}, say: "grubby could not add"},
		{name: "the reboot is refused: no wait", kernel: eks136Kernel, env: map[string]string{"FAKE_REBOOT_FAIL": "1"},
			calls: []string{"modprobe br_netfilter", setPool, "systemctl reboot"}, say: "systemctl reboot failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log, out := runNitroNode(t, tc)
			if got := strings.Join(log, "\n"); got != strings.Join(tc.calls, "\n") {
				t.Errorf("the script did:\n%s\nwant:\n%s\nits log:\n%s", got, strings.Join(tc.calls, "\n"), out)
			}
			if tc.say != "" && !strings.Contains(out, tc.say) {
				t.Errorf("its log has no %q:\n%s", tc.say, out)
			}
			if strings.Contains(strings.Join(log, "\n"), "pcie_slots") || strings.Contains(out, "pcie_slots") {
				t.Error("the script touched the PCIe slots; sandboxd grows them")
			}
		})
	}
}

// runNitroNode runs the script once on a fresh fake machine and returns the
// calls it made and what it printed. Every run must load br_netfilter for
// later boots too, and end with status 0 (cloud-init goes on either way).
func runNitroNode(t *testing.T, tc nitroNodeCase) ([]string, string) {
	t.Helper()
	dir := t.TempDir()
	root, bin := filepath.Join(dir, "root"), filepath.Join(dir, "bin")
	for _, d := range []string{bin, "proc", "boot", "dev", "etc", "var/lib/aerolvm"} {
		if d != bin {
			d = filepath.Join(root, d)
		}
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range nitroNodeStubs {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmdline, mem, pool := tc.cmdline, tc.memKiB, tc.pool
	if cmdline == "" {
		cmdline = firstCmdline
	}
	if mem == 0 {
		mem = 15_990_000 // an m7i.xlarge's MemTotal
	}
	if pool == "" {
		pool = "6G@0"
	}
	files := map[string]string{
		"proc/cmdline": cmdline + "\n",
		"proc/meminfo": "MemTotal:       " + strconv.Itoa(mem) + " kB\nMemFree:        1000 kB\n",
	}
	if tc.rebooted {
		files["var/lib/aerolvm/nitro-rebooted"] = ""
	}
	for p, body := range files {
		if err := os.WriteFile(filepath.Join(root, p), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	script := strings.ReplaceAll(readRepoFile(t, "packaging", "eks", "nitro-node.sh"), "__AEROLVM_NITRO_MEMPOOL__", pool)
	path := filepath.Join(dir, "nitro-node.sh")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "calls.log")
	cmd := exec.Command("bash", path)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"AEROLVM_NITRO_ROOT="+root, "STUB_LOG="+logPath, "FAKE_KERNEL="+tc.kernel)
	for k, v := range tc.env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the script ended with %v (cloud-init would mark the boot failed):\n%s", err, out)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "etc", "modules-load.d", "br_netfilter.conf")); string(b) != "br_netfilter\n" {
		t.Errorf("br_netfilter is not loaded on later boots: %q", b)
	}
	if console, _ := os.ReadFile(filepath.Join(root, "dev", "console")); !strings.Contains(string(console), "aerolvm-nitro: ") && strings.Contains(string(out), "aerolvm-nitro: ") {
		t.Error("the script's lines do not reach the serial console")
	}
	raw, _ := os.ReadFile(logPath)
	var calls []string
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if l != "" {
			calls = append(calls, l)
		}
	}
	rebooted := strings.Contains(string(raw), "systemctl reboot")
	if _, err := os.Stat(filepath.Join(root, "var", "lib", "aerolvm", "nitro-rebooted")); (err == nil) != (rebooted || tc.rebooted) {
		t.Errorf("the reboot marker is there: %v; the script rebooted: %v", err == nil, rebooted)
	}
	return calls, string(out)
}

// The node script is valid bash, and shellcheck-clean when shellcheck is
// installed (as the installer is, TestEKSStackInstallerIsValidBash).
func TestNitroNodeScriptIsValidBash(t *testing.T) {
	path := filepath.Join(repoRoot(t), "packaging", "eks", "nitro-node.sh")
	if out, err := exec.Command("bash", "-n", path).CombinedOutput(); err != nil {
		t.Fatalf("bash -n: %v\n%s", err, out)
	}
	if _, err := exec.LookPath("shellcheck"); err != nil {
		t.Log("shellcheck is not installed; only bash -n ran")
		return
	}
	if out, err := exec.Command("shellcheck", "-s", "bash", path).CombinedOutput(); err != nil {
		t.Fatalf("shellcheck: %v\n%s", err, out)
	}
}
