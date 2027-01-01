package safety

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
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
	// grubby keeps the entries' added arguments in a file, and shows them
	// back with --info (unless FAKE_GRUBBY_NOOP: it says yes and does nothing).
	"grubby": `echo "grubby $*" >>"$STUB_LOG"
[ -z "${FAKE_GRUBBY_FAIL:-}" ] || exit 1
case "$1" in
  --update-kernel=ALL) [ -n "${FAKE_GRUBBY_NOOP:-}" ] || echo "${2#--args=}" >>"$AEROLVM_NITRO_ROOT/grubby-args" ;;
  --info=DEFAULT) printf 'index=0\nkernel="/boot/vmlinuz"\nargs="ro console=ttyS0 %s"\n' "$(tr '\n' ' ' <"$AEROLVM_NITRO_ROOT/grubby-args" 2>/dev/null)" ;;
esac`,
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
	readBack := "grubby --info=DEFAULT" // the entry that boots next, read back
	for _, tc := range []nitroNodeCase{
		{name: "first boot on the EKS 1.36 image: pool, then one reboot", kernel: eks136Kernel,
			calls: append([]string{"modprobe br_netfilter", setPool, readBack}, reboot...),
			say:   "rebooting once to reserve the Nitro memory pool (6G@0)"},
		{name: "after the reboot: nothing to do", kernel: eks136Kernel, cmdline: firstCmdline + " nitro_enclaves.mempool=6G@0", rebooted: true,
			calls: []string{"modprobe br_netfilter"}, say: "ready: kernel " + eks136Kernel + ", Nitro memory pool 6G@0"},
		{name: "an older image: kernel6.18, made the default, then the pool", kernel: oldKernel,
			env: map[string]string{"FAKE_NEW_KERNEL": "6.18.62-127.179.amzn2023.x86_64"},
			calls: append([]string{"modprobe br_netfilter", "dnf -y -q install kernel6.18",
				"grubby --set-default /boot/vmlinuz-6.18.62-127.179.amzn2023.x86_64", setPool, readBack}, reboot...),
			say: "kernel 6.18.62-127.179.amzn2023.x86_64"},
		{name: "a kernel that is not Amazon Linux's has no Nitro Sandboxes driver", kernel: "6.18.60-mainline",
			env:   map[string]string{"FAKE_NEW_KERNEL": "6.18.62-127.179.amzn2023.x86_64"},
			calls: append([]string{"modprobe br_netfilter", "dnf -y -q install kernel6.18", "grubby --set-default /boot/vmlinuz-6.18.62-127.179.amzn2023.x86_64", setPool, readBack}, reboot...)},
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
			calls: append([]string{"modprobe br_netfilter", "grubby --update-kernel=ALL --args=nitro_enclaves.mempool=2048M@0,2048M@1", readBack}, reboot...)},
		{name: "grubby fails: no reboot", kernel: eks136Kernel, env: map[string]string{"FAKE_GRUBBY_FAIL": "1"},
			calls: []string{"modprobe br_netfilter", setPool}, say: "grubby could not add"},
		{name: "first boot: the pool read back from the next boot's entry", kernel: eks136Kernel,
			calls: append([]string{"modprobe br_netfilter", setPool, readBack}, reboot...),
			say:   "the next boot's entry has nitro_enclaves.mempool=6G@0"},
		// grubby says yes but the entry does not show it: the per-boot check
		// will tell, so it still reboots, and says why it may not take.
		{name: "the entry does not show the pool: reboots anyway, and says so", kernel: eks136Kernel, env: map[string]string{"FAKE_GRUBBY_NOOP": "1"},
			calls: append([]string{"modprobe br_netfilter", setPool, readBack}, reboot...),
			say:   "grubby added nitro_enclaves.mempool=6G@0, but the next boot's entry does not show it"},
		{name: "the reboot is refused: no wait", kernel: eks136Kernel, env: map[string]string{"FAKE_REBOOT_FAIL": "1"},
			calls: []string{"modprobe br_netfilter", setPool, readBack, "systemctl reboot"}, say: "systemctl reboot failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log, out, _ := runNitroNode(t, tc)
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
func runNitroNode(t *testing.T, tc nitroNodeCase) ([]string, string, string) {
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
	// Its first line says it ran: a part cloud-init dropped leaves no such line.
	if !strings.Contains(string(out), "aerolvm-nitro: started on kernel "+tc.kernel+", pool "+pool) {
		t.Errorf("no started line:\n%s", out)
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
	// The per-boot check is written exactly when the script reboots.
	if _, err := os.Stat(filepath.Join(root, "var", "lib", "cloud", "scripts", "per-boot", "aerolvm-nitro-check.sh")); (err == nil) != rebooted {
		t.Errorf("the per-boot check is there: %v; the script rebooted: %v", err == nil, rebooted)
	}
	return calls, string(out), root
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

// After the reboot, cloud-init runs the per-boot check the first boot left:
// it says whether the kernel came up with the pool, on the console and in
// the journal, so a machine that joined without it shows why. cloud-init
// runs only the per-boot scripts it can execute (util.runparts skips the
// rest), so the check must be installed 0755: the copy below keeps the
// installed mode and runs as a program, not through bash.
func TestNitroNodePerBootCheck(t *testing.T) {
	_, _, root := runNitroNode(t, nitroNodeCase{name: "first boot", kernel: eks136Kernel})
	installed := filepath.Join(root, "var", "lib", "cloud", "scripts", "per-boot", "aerolvm-nitro-check.sh")
	raw, err := os.ReadFile(installed)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(installed)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o755 {
		t.Errorf("the per-boot check is installed %v, want -rwxr-xr-x: cloud-init skips a script it cannot execute", mode)
	}
	check := strings.NewReplacer("/proc/cmdline", root+"/proc/cmdline", "/dev/console", root+"/dev/console").Replace(string(raw))
	path := filepath.Join(t.TempDir(), "check.sh")
	if err := os.WriteFile(path, []byte(check), info.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "uname"), []byte("#!/usr/bin/env bash\necho "+eks136Kernel+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for cmdline, want := range map[string]string{
		firstCmdline + " nitro_enclaves.mempool=6G@0": "aerolvm-nitro: boot check: kernel " + eks136Kernel + " booted with nitro_enclaves.mempool=6G@0",
		firstCmdline: "aerolvm-nitro: boot check: kernel " + eks136Kernel + " booted WITHOUT nitro_enclaves.mempool=6G@0: no Nitro memory pool (cmdline: " + firstCmdline + ")",
	} {
		if err := os.WriteFile(filepath.Join(root, "proc", "cmdline"), []byte(cmdline+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(path)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Errorf("cmdline %q: %v\n%s\nwant %s", cmdline, err, out, want)
		}
		if console, _ := os.ReadFile(filepath.Join(root, "dev", "console")); !strings.Contains(string(console), want) {
			t.Errorf("the check's line did not reach the console: %q", console)
		}
	}
}

// Every node user data the repository holds is ASCII. cloud-init 22.2.2
// (the EKS AL2023 image's) cannot write a MIME part's non-ASCII text back
// out as it came. Python's email package turns the part into bytes with
// raw-unicode-escape, so a character from U+0080 to U+00FF (the section
// sign, U+00A7) becomes one byte that is not UTF-8:
// util.fully_decoded_payload makes it a surrogate escape, util.write_file
// cannot encode that, and the whole part is dropped and never runs. A
// character from U+0100 up (an em dash, U+2014) is written, but as the
// six characters \u2014. Live run m2e-1207a: the section sign in
// nitro-node.sh's comment left the Nitro machine with no memory pool and
// no reboot, while the KVM machines' ASCII part ran. So the rule is ASCII
// only, in every file the repository has that holds a shell-script part
// (Content-Type: text/x-shellscript: the stack, the kits' EC2NodeClasses,
// the harness's Terraform and drills, the docs' examples), and in
// nitro-node.sh, which the stack and Terraform put in one. A docs page is
// prose that may hold any character, so only its MIME parts are checked
// (mdxMIMEPartLines). Each file the scan finds is in test.yml's
// installer_harness filter, so a change to it alone (a docs-only PR) runs
// this test.
func TestNodeUserDataIsASCII(t *testing.T) {
	root := repoRoot(t)
	out, err := exec.Command("git", "-C", root, "ls-files", "-z").Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	marker := []byte("content-type: text/x-shellscript")
	files := []string{"packaging/eks/nitro-node.sh"}
	for _, f := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f)))
		if err != nil {
			continue // a link or a file the checkout does not have
		}
		if bytes.Contains(bytes.ToLower(raw), marker) {
			files = append(files, f)
		}
	}
	// The scan must find what it is for: the parts the live runs and the
	// stack send, and the two #1663 missed.
	for _, want := range []string{"packaging/eks/aerolvm-eks.yaml", "integration-tests/k8s/m2-eks/nodes-kvm.yaml",
		"integration-tests/k8s/m2-eks/nodes-nitro.yaml", "integration-tests/k8s/terraform/nitro.tf",
		"integration-tests/k8s/s5.sh", "integration-tests/k8s/drills-eks/karpenter.yaml"} {
		if !slices.Contains(files, want) {
			t.Errorf("the scan did not find %s (it holds a shell-script part)", want)
		}
	}
	filter := installerHarnessFilter(t)
	for _, f := range files {
		text := readRepoFile(t, strings.Split(f, "/")...)
		lines := mdxMIMEPartLines(text)
		if !strings.HasSuffix(f, ".mdx") {
			lines = nil
			for i, l := range strings.Split(text, "\n") {
				lines = append(lines, numberedLine{i + 1, l})
			}
		} else if len(lines) == 0 {
			t.Errorf("%s holds a shell-script part, but none was found to check", f)
		}
		for _, l := range lines {
			if r, bad := notUserDataASCII(l.text); bad {
				t.Errorf("%s:%d has %q, which cloud-init 22.2.2 drops or rewrites in a MIME part: %s", f, l.n, r, l.text)
			}
		}
		if !slices.ContainsFunc(filter, func(p string) bool { return pathFilterMatch(p, f) }) {
			t.Errorf("%s is not in test.yml's installer_harness filter: a change to it alone would not run this test", f)
		}
	}
}

type numberedLine struct {
	n    int
	text string
}

// mdxMIMEPartLines is each text/x-shellscript MIME part in a docs page:
// from its Content-Type line to the line before the boundary (from the
// multipart header's boundary="...") or the code fence that ends it.
func mdxMIMEPartLines(page string) []numberedLine {
	var out []numberedLine
	boundary, in := "", false
	for i, line := range strings.Split(page, "\n") {
		trim := strings.TrimSpace(line)
		if m := mimeBoundary.FindStringSubmatch(trim); m != nil {
			boundary = m[1]
		}
		switch {
		case !in && strings.HasPrefix(strings.ToLower(trim), "content-type: text/x-shellscript"):
			in = true
		case in && (strings.HasPrefix(trim, "```") || (boundary != "" && (trim == "--"+boundary || trim == "--"+boundary+"--"))):
			in = false
		}
		if in {
			out = append(out, numberedLine{i + 1, line})
		}
	}
	return out
}

var mimeBoundary = regexp.MustCompile(`(?i)boundary="([^"]+)"`)

// installerHarnessFilter is test.yml's installer_harness path filter: the
// changes that run integration-tests/safety.
func installerHarnessFilter(t *testing.T) []string {
	t.Helper()
	return testYMLFilter(t, "installer_harness")
}

// testYMLFilter is one of test.yml's path filters (dorny/paths-filter):
// its patterns, in order.
func testYMLFilter(t *testing.T, name string) []string {
	t.Helper()
	raw := readRepoFile(t, ".github", "workflows", "test.yml")
	m := regexp.MustCompile(`(?s)\n            ` + regexp.QuoteMeta(name) + `:\n(.*?)\n            [a-z_]+:\n`).FindStringSubmatch(raw)
	if m == nil {
		t.Fatalf("test.yml has no %s filter", name)
	}
	var out []string
	for _, l := range strings.Split(m[1], "\n") {
		if p, ok := strings.CutPrefix(strings.TrimSpace(l), "- "); ok {
			out = append(out, strings.Trim(p, `'"`))
		}
	}
	return out
}

// pathFilterMatch is the glob subset test.yml's filters use: a whole
// path, a folder with /** after it, a/**/b (any folders between, none
// included), or a path with * in one name (cmd/aerolvm/k8s_install*.go),
// which, as in picomatch, never crosses a /.
func pathFilterMatch(pattern, path string) bool {
	if before, after, ok := strings.Cut(pattern, "/**/"); ok {
		return strings.HasPrefix(path, before+"/") && (strings.TrimPrefix(path, before+"/") == after || strings.HasSuffix(path, "/"+after))
	}
	if folder, ok := strings.CutSuffix(pattern, "/**"); ok {
		return strings.HasPrefix(path, folder+"/")
	}
	if strings.Contains(pattern, "*") {
		ok, err := filepath.Match(pattern, path)
		return err == nil && ok
	}
	return pattern == path
}

// Only the MIME part of a docs page is user data: prose around it (an em
// dash in a sentence) is not checked, the part is, and it ends at its
// boundary or its code fence. The filter matcher reads test.yml's globs.
func TestMDXMIMEPartLines(t *testing.T) {
	page := "Prose \u2014 with a dash.\n\n```yaml\n  userData: |\n    MIME-Version: 1.0\n    Content-Type: multipart/mixed; boundary=\"//\"\n\n    --//\n" +
		"    Content-Type: text/x-shellscript; charset=\"us-ascii\"\n\n    #!/bin/bash\n    echo a \u00a7 b\n\n    --//--\n    after \u2014 the part\n```\n\n```text\nContent-Type: text/x-shellscript\necho \u2014 no boundary\n```\nMore \u00a7 prose.\n"
	var got []string
	for _, l := range mdxMIMEPartLines(page) {
		if _, bad := notUserDataASCII(l.text); bad {
			got = append(got, strconv.Itoa(l.n))
		}
	}
	if want := []string{"12", "20"}; !slices.Equal(got, want) {
		t.Errorf("non-ASCII part lines %v, want %v (the two parts, not the prose or the line after the boundary)", got, want)
	}
	for _, tc := range []struct {
		pattern, path string
		want          bool
	}{
		{"packaging/eks/**", "packaging/eks/nitro-node.sh", true},
		{"packaging/eks/**", "packaging/eksx/a", false},
		{"docs/src/content/docs/**/hardware-isolation-on-eks.mdx", "docs/src/content/docs/hardware-isolation-on-eks.mdx", true},
		{"docs/src/content/docs/**/hardware-isolation-on-eks.mdx", "docs/src/content/docs/a/b/hardware-isolation-on-eks.mdx", true},
		{"docs/src/content/docs/**/hardware-isolation-on-eks.mdx", "docs/src/content/docs/a/other.mdx", false},
		{"docs/src/content/docs/kubernetes/production.mdx", "docs/src/content/docs/kubernetes/production.mdx", true},
		{"docs/src/content/docs/kubernetes/production.mdx", "docs/src/content/docs/kubernetes/values.mdx", false},
		{"cmd/aerolvm/k8s_install*.go", "cmd/aerolvm/k8s_install.go", true},
		{"cmd/aerolvm/k8s_install*.go", "cmd/aerolvm/k8s_install_guard.go", true},
		{"cmd/aerolvm/k8s_install*.go", "cmd/aerolvm/k8s_installer/a.go", false},
		{"cmd/aerolvm/k8s_install*.go", "cmd/aerolvm/k8s_root.go", false},
	} {
		if got := pathFilterMatch(tc.pattern, tc.path); got != tc.want {
			t.Errorf("pathFilterMatch(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}

// notUserDataASCII is a line's first character that user data must not
// have: one outside printable ASCII other than a tab (a carriage return
// too: a CRLF file is not what the shell runs).
func notUserDataASCII(line string) (rune, bool) {
	for _, r := range line {
		if r > 0x7e || (r < 0x20 && r != '\t') {
			return r, true
		}
	}
	return 0, false
}

// The rule catches what cloud-init drops (U+00A7) and what it rewrites
// (U+2014), and passes plain ASCII with tabs.
func TestNotUserDataASCII(t *testing.T) {
	for line, want := range map[string]bool{
		"# plans section 4.3\tok": false,
		"# plans \u00a7 4.3":      true,
		"# a \u2014 b":            true,
		"# a\r":                   true,
		"echo \x7f":               true,
	} {
		if _, bad := notUserDataASCII(line); bad != want {
			t.Errorf("notUserDataASCII(%q) = %v, want %v", line, bad, want)
		}
	}
}
