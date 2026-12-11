package safety

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The guest kernel for Firecracker on AWS Nitro (packaging/guest-kernel,
// plans/security-gaps-m1-m4.md §4.3). AerolVM builds it from a pinned
// source with a pinned toolchain and config, and every build must give the
// same bytes: M3's measured boot publishes the kernel's measurements, which
// mean something only if anyone can rebuild the kernel and get the same
// file. These checks keep the parts that make that true: the pins, the
// fixed build stamps, the two builds and their comparison in
// guest-kernel.yml, and the release that ships the pinned files.

func readGuestKernelEnv(t *testing.T) map[string]string {
	t.Helper()
	f, err := os.Open(filepath.Join(repoRoot(t), "packaging", "guest-kernel", "nitro.env"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !regexp.MustCompile(`^NITRO_KERNEL_[A-Z0-9_]+$`).MatchString(k) {
			t.Fatalf("nitro.env: %q is not a NITRO_KERNEL_*=value line", line)
		}
		out[k] = strings.Trim(v, `"`)
	}
	return out
}

func sha256File(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// TestGuestKernelPins: every input of the build is pinned by something that
// cannot move (a SHA-256, a commit, an image digest, a dated snapshot, a
// fixed time), and the config pin is the checked-in config's own hash.
func TestGuestKernelPins(t *testing.T) {
	env := readGuestKernelEnv(t)
	for key, re := range map[string]string{
		"NITRO_KERNEL_TAG":                  `^kernel6\.18-6\.18\.[0-9]+-[0-9.]+\.amzn2023$`,
		"NITRO_KERNEL_COMMIT":               `^[0-9a-f]{40}$`,
		"NITRO_KERNEL_SOURCE_URL":           `^https://codeload\.github\.com/amazonlinux/linux/tar\.gz/refs/tags/`,
		"NITRO_KERNEL_SOURCE_SHA256":        `^[0-9a-f]{64}$`,
		"NITRO_KERNEL_RELEASE":              `^6\.18\.[0-9]+$`,
		"NITRO_KERNEL_BUILD_IMAGE":          `^debian:[a-z0-9.-]+@sha256:[0-9a-f]{64}$`,
		"NITRO_KERNEL_DEBIAN_SNAPSHOT":      `^[0-9]{8}T[0-9]{6}Z$`,
		"NITRO_KERNEL_PACKAGES":             `^[a-z0-9.+-]+( [a-z0-9.+-]+)*$`,
		"NITRO_KERNEL_SOURCE_DATE_EPOCH":    `^[1-9][0-9]{9}$`,
		"NITRO_KERNEL_BUILD_USER":           `^[a-z][a-z0-9-]*$`,
		"NITRO_KERNEL_BUILD_HOST":           `^[a-z][a-z0-9-]*$`,
		"NITRO_KERNEL_BUILD_VERSION":        `^[1-9][0-9]*$`,
		"NITRO_KERNEL_SHA256_X86_64":        `^[0-9a-f]{64}$`,
		"NITRO_KERNEL_CONFIG_SHA256_X86_64": `^[0-9a-f]{64}$`,
	} {
		if !regexp.MustCompile(re).MatchString(env[key]) {
			t.Errorf("nitro.env %s = %q, want %s", key, env[key], re)
		}
	}
	if !strings.HasSuffix(env["NITRO_KERNEL_SOURCE_URL"], "/"+env["NITRO_KERNEL_TAG"]) {
		t.Errorf("NITRO_KERNEL_SOURCE_URL %q is not the archive of NITRO_KERNEL_TAG %q", env["NITRO_KERNEL_SOURCE_URL"], env["NITRO_KERNEL_TAG"])
	}
	if !strings.Contains(env["NITRO_KERNEL_TAG"], "-"+env["NITRO_KERNEL_RELEASE"]+"-") {
		t.Errorf("NITRO_KERNEL_RELEASE %q is not the version in NITRO_KERNEL_TAG %q", env["NITRO_KERNEL_RELEASE"], env["NITRO_KERNEL_TAG"])
	}
	if strings.Trim(env["NITRO_KERNEL_SHA256_X86_64"], "0") == "" {
		t.Error("NITRO_KERNEL_SHA256_X86_64 is a placeholder: pin the SHA-256 the workflow's two builds gave")
	}
	config := filepath.Join(repoRoot(t), "packaging", "guest-kernel", "nitro-x86_64.config")
	if got := sha256File(t, config); got != env["NITRO_KERNEL_CONFIG_SHA256_X86_64"] {
		t.Errorf("nitro-x86_64.config has SHA-256 %s; nitro.env pins %s (the build ships this file as the config)", got, env["NITRO_KERNEL_CONFIG_SHA256_X86_64"])
	}
	// FIPS: this tree builds a FIPS crypto module into the kernel and HMACs
	// it with the openssl tool; without it the build stops half way.
	for _, pkg := range []string{"gcc", "make", "openssl"} {
		if !slices.Contains(strings.Fields(env["NITRO_KERNEL_PACKAGES"]), pkg) {
			t.Errorf("NITRO_KERNEL_PACKAGES lacks %s", pkg)
		}
	}
}

// TestGuestKernelConfig: the config boots a Nitro VM (EFI stub, ACPI, PCIe
// with hot-plug, the virtio-pci devices AerolVM attaches), attests in
// confidential mode (CONFIG_NSM), encrypts a confidential sandbox's disk
// (device mapper, dm-crypt, AES-XTS), and it turns on nothing that makes a
// build differ from the last (random signing keys, random layout seeds,
// the git state in the version).
func TestGuestKernelConfig(t *testing.T) {
	env := readGuestKernelEnv(t)
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "packaging", "guest-kernel", "nitro-x86_64.config"))
	if err != nil {
		t.Fatal(err)
	}
	config := string(raw)
	if want := "# Linux/x86_64 " + env["NITRO_KERNEL_RELEASE"] + " Kernel Configuration\n"; !strings.Contains(config, want) {
		t.Errorf("nitro-x86_64.config is not the olddefconfig output for %s (no %q)", env["NITRO_KERNEL_RELEASE"], want)
	}
	lines := map[string]bool{}
	for _, l := range strings.Split(config, "\n") {
		lines[l] = true
	}
	for _, want := range []string{
		"CONFIG_EFI=y", "CONFIG_EFI_STUB=y", "CONFIG_ACPI=y", "CONFIG_PCI=y", "CONFIG_PCI_MSI=y",
		"CONFIG_HOTPLUG_PCI=y", "CONFIG_HOTPLUG_PCI_PCIE=y", "CONFIG_VIRTIO_PCI=y",
		"CONFIG_VIRTIO_BLK=y", "CONFIG_VIRTIO_NET=y", "CONFIG_VSOCKETS=y", "CONFIG_VIRTIO_VSOCKETS=y",
		"CONFIG_NSM=y", "CONFIG_VMGENID=y", "CONFIG_HW_RANDOM_VIRTIO=y",
		"CONFIG_RANDSTRUCT_NONE=y", "# CONFIG_LOCALVERSION_AUTO is not set", "# CONFIG_MODULE_SIG is not set",
		// A confidential sandbox's disk: plain dm-crypt (aes-xts-plain64)
		// that the guest's init sets up itself, and ext4 on top of it
		// (plans/security-gaps-m1-m4.md §5.2 point 3).
		"CONFIG_BLK_DEV_DM=y", "CONFIG_DM_CRYPT=y", "CONFIG_CRYPTO_XTS=y", "CONFIG_CRYPTO_AES=y",
		"CONFIG_CRYPTO_AES_NI_INTEL=y", "CONFIG_EXT4_FS=y",
	} {
		if !lines[want] {
			t.Errorf("nitro-x86_64.config lacks %q", want)
		}
	}
	for _, bad := range []string{
		"CONFIG_MODULE_SIG=y", "CONFIG_MODULE_SIG_ALL=y", "CONFIG_GCC_PLUGIN_LATENT_ENTROPY=y",
		"CONFIG_RANDSTRUCT_FULL=y", "CONFIG_RANDSTRUCT_PERFORMANCE=y", "CONFIG_LOCALVERSION_AUTO=y",
		"CONFIG_IKHEADERS=y", "CONFIG_DEBUG_INFO_BTF=y",
	} {
		if lines[bad] {
			t.Errorf("nitro-x86_64.config has %q: two builds would differ, or the toolchain lacks its tools", bad)
		}
	}
}

// TestGuestKernelKeepsTheGuestsMemory: root in a confidential sandbox must
// not read memory the kernel does not hand it, such as what the guest's
// init held before it ran the sandbox. The measured command line zeroes
// each page as it is freed (TestGuestInitrdCmdline); this config must not
// undo that (page poisoning takes precedence over init_on_free) and must
// not offer a way around it: no /proc/kcore, /dev/mem kept off RAM, no
// kprobes or function tracing to attach BPF programs that read kernel
// memory, no crash kernel. The init sets four sysctls before anything else
// and stops the boot if one is missing (cmd/aerolvm-guest-init
// kernelLocks): the options that make them must stay, so a config change
// fails here, not in a live boot.
func TestGuestKernelKeepsTheGuestsMemory(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "packaging", "guest-kernel", "nitro-x86_64.config"))
	if err != nil {
		t.Fatal(err)
	}
	lines := map[string]bool{}
	for _, l := range strings.Split(string(raw), "\n") {
		lines[l] = true
	}
	for _, want := range []string{
		"# CONFIG_PROC_KCORE is not set", "CONFIG_STRICT_DEVMEM=y", "# CONFIG_PAGE_POISONING is not set",
		"# CONFIG_KPROBES is not set", "# CONFIG_FTRACE is not set", "# CONFIG_CRASH_DUMP is not set",
		"CONFIG_PROC_SYSCTL=y",
	} {
		if !lines[want] {
			t.Errorf("nitro-x86_64.config lacks %q", want)
		}
	}
	for _, bad := range []string{"CONFIG_PROC_KCORE=y", "CONFIG_DEVKMEM=y", "CONFIG_BPF_EVENTS=y", "CONFIG_INIT_ON_FREE_DEFAULT_ON=y"} {
		if lines[bad] {
			t.Errorf("nitro-x86_64.config has %q", bad)
		}
	}

	// The option that makes each sysctl the init sets. A sysctl the init
	// adds needs its option here.
	makes := map[string]string{
		"kernel/hotplug":             "CONFIG_UEVENT_HELPER=y",
		"kernel/modprobe":            "CONFIG_MODULES=y",
		"kernel/modules_disabled":    "CONFIG_MODULES=y",
		"kernel/kexec_load_disabled": "CONFIG_KEXEC_CORE=y",
	}
	boot := readRepoFile(t, "cmd", "aerolvm-guest-init", "boot.go")
	block := regexp.MustCompile(`(?s)var kernelLocks = \[\]struct\{ name, value string \}\{\n(.*?)\n\}`).FindStringSubmatch(boot)
	if block == nil {
		t.Fatal("cmd/aerolvm-guest-init/boot.go has no kernelLocks list")
	}
	names := regexp.MustCompile(`\{"([a-z_/]+)", "[^"]*"\}`).FindAllStringSubmatch(block[1], -1)
	var got []string
	for _, n := range names {
		got = append(got, n[1])
		option, ok := makes[n[1]]
		switch {
		case !ok:
			t.Errorf("the init sets %s: name the config option that makes it", n[1])
		case !lines[option]:
			t.Errorf("the init sets %s, but nitro-x86_64.config lacks %q, which makes it", n[1], option)
		}
	}
	if want := []string{"kernel/hotplug", "kernel/modprobe", "kernel/modules_disabled", "kernel/kexec_load_disabled"}; !slices.Equal(got, want) {
		t.Errorf("the init sets %v, want %v", got, want)
	}
}

// TestGuestKernelBuildScript: build.sh takes the source only with its pins,
// installs nothing but the pinned packages from the dated snapshot, fixes
// every stamp a kernel build writes, and stops when olddefconfig would
// change the config instead of building another kernel.
func TestGuestKernelBuildScript(t *testing.T) {
	path := filepath.Join(repoRoot(t), "packaging", "guest-kernel", "build.sh")
	if out, err := exec.Command("bash", "-n", path).CombinedOutput(); err != nil {
		t.Fatalf("bash -n build.sh: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	for _, want := range []string{
		`[[ "$got" == "$NITRO_KERNEL_SOURCE_SHA256" ]]`,
		`[[ "$commit" == "$NITRO_KERNEL_COMMIT" ]]`,
		`"URIs: $snap/debian/$NITRO_KERNEL_DEBIAN_SNAPSHOT"`,
		`"URIs: $snap/debian-security/$NITRO_KERNEL_DEBIAN_SNAPSHOT"`,
		`export SOURCE_DATE_EPOCH="$NITRO_KERNEL_SOURCE_DATE_EPOCH"`,
		`KBUILD_BUILD_TIMESTAMP="$(date -u -d "@$SOURCE_DATE_EPOCH")"`,
		`export KBUILD_BUILD_USER="$NITRO_KERNEL_BUILD_USER" KBUILD_BUILD_HOST="$NITRO_KERNEL_BUILD_HOST"`,
		`export KBUILD_BUILD_VERSION="$NITRO_KERNEL_BUILD_VERSION"`,
		`export DEBIAN_FRONTEND=noninteractive LC_ALL=C TZ=UTC`,
		`if ! cmp -s .config /recipe/nitro-x86_64.config; then`,
		`make ARCH=x86_64 -j"${JOBS:-$(nproc)}" bzImage`,
		`[[ "$release" == "$NITRO_KERNEL_RELEASE" ]]`,
		`"$NITRO_KERNEL_BUILD_IMAGE" bash /recipe/build.sh --inside "$mode"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("build.sh lacks %q", want)
		}
	}
	// One install, of the pinned list and nothing else.
	installs := regexp.MustCompile(`apt-get [^\n]*install`).FindAllString(script, -1)
	if len(installs) != 1 || !strings.Contains(script, `install -y -qq --no-install-recommends $NITRO_KERNEL_PACKAGES`) {
		t.Errorf("build.sh must install exactly $NITRO_KERNEL_PACKAGES, once; found %q", installs)
	}
	// The stamps are set before the first make.
	if strings.Index(script, "export SOURCE_DATE_EPOCH=") > strings.Index(script, "make -s ARCH=x86_64 olddefconfig") {
		t.Error("build.sh runs make before it fixes the build stamps")
	}
}

// TestGuestKernelVerify runs build.sh --verify, the check the workflow and
// the release rely on, against made-up builds and pins.
func TestGuestKernelVerify(t *testing.T) {
	const name = "nitro-guest-kernel_x86_64"
	sum := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return hex.EncodeToString(h[:])
	}
	src, err := os.ReadFile(filepath.Join(repoRoot(t), "packaging", "guest-kernel", "build.sh"))
	if err != nil {
		t.Fatal(err)
	}
	type build struct{ kernel, config, sums string }
	good := func(kernel, config string) build {
		return build{kernel, config, sum(kernel) + "  " + name + ".bzImage\n" + sum(config) + "  " + name + ".config\n"}
	}
	for _, tc := range []struct {
		name       string
		builds     []build
		pinKernel  string
		pinConfig  string
		wantOK     bool
		wantOutput string
	}{
		{name: "two builds, the same bytes, the pinned ones", builds: []build{good("K", "C"), good("K", "C")},
			pinKernel: sum("K"), pinConfig: sum("C"), wantOK: true, wantOutput: "all 2 builds are the same bytes"},
		{name: "one build (a release download), pinned", builds: []build{good("K", "C")},
			pinKernel: sum("K"), pinConfig: sum("C"), wantOK: true, wantOutput: "the files match the pins"},
		{name: "the builds differ", builds: []build{good("K", "C"), good("K2", "C")},
			pinKernel: sum("K"), pinConfig: sum("C"), wantOutput: "not reproducible"},
		{name: "the same bytes, not the pinned ones: prints the new pins", builds: []build{good("K", "C"), good("K", "C")},
			pinKernel: sum("old"), pinConfig: sum("C"), wantOutput: "NITRO_KERNEL_SHA256_X86_64=" + sum("K")},
		{name: "a config that is not the pinned one", builds: []build{good("K", "C")},
			pinKernel: sum("K"), pinConfig: sum("old"), wantOutput: "NITRO_KERNEL_CONFIG_SHA256_X86_64=" + sum("C")},
		{name: "a .sha256 file that does not match its files", builds: []build{{"K", "C", sum("X") + "  " + name + ".bzImage\n" + sum("C") + "  " + name + ".config\n"}},
			pinKernel: sum("K"), pinConfig: sum("C"), wantOutput: "does not match the files next to it"},
		{name: "a file missing", builds: []build{{"K", "", "x"}},
			pinKernel: sum("K"), pinConfig: sum("C"), wantOutput: "has no " + name + ".config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			recipe := filepath.Join(dir, "recipe")
			mustMkdir(t, recipe)
			mustWrite(t, filepath.Join(recipe, "build.sh"), string(src))
			mustWrite(t, filepath.Join(recipe, "nitro.env"),
				"NITRO_KERNEL_SHA256_X86_64="+tc.pinKernel+"\nNITRO_KERNEL_CONFIG_SHA256_X86_64="+tc.pinConfig+"\n")
			args := []string{filepath.Join(recipe, "build.sh"), "--verify"}
			for i, b := range tc.builds {
				d := filepath.Join(dir, "build-"+string(rune('1'+i)))
				mustMkdir(t, d)
				for file, content := range map[string]string{".bzImage": b.kernel, ".config": b.config, ".sha256": b.sums} {
					if content != "" {
						mustWrite(t, filepath.Join(d, name+file), content)
					}
				}
				args = append(args, d)
			}
			out, err := exec.Command("bash", args...).CombinedOutput()
			if ok := err == nil; ok != tc.wantOK {
				t.Fatalf("build.sh --verify ok=%v, want %v:\n%s", ok, tc.wantOK, out)
			}
			if !strings.Contains(string(out), tc.wantOutput) {
				t.Errorf("output lacks %q:\n%s", tc.wantOutput, out)
			}
		})
	}
}

type kernelWorkflow struct {
	On          map[string]any       `yaml:"on"`
	Permissions map[string]string    `yaml:"permissions"`
	Jobs        map[string]kernelJob `yaml:"jobs"`
}

type kernelJob struct {
	Uses        string            `yaml:"uses"`
	Needs       any               `yaml:"needs"`
	RunsOn      string            `yaml:"runs-on"`
	Permissions map[string]string `yaml:"permissions"`
	Strategy    struct {
		Matrix struct {
			Include []map[string]string `yaml:"include"`
		} `yaml:"matrix"`
	} `yaml:"strategy"`
	Steps []workflowStep `yaml:"steps"`
}

func readKernelWorkflow(t *testing.T, file string) kernelWorkflow {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", file))
	if err != nil {
		t.Fatal(err)
	}
	var wf kernelWorkflow
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}
	return wf
}

// TestGuestKernelWorkflow: two builds on two runners, a check that they
// match each other and the pins, and the files handed to the release. A
// pull request runs it only when it touches the kernel's files, so normal
// CI stays as fast as before.
func TestGuestKernelWorkflow(t *testing.T) {
	wf := readKernelWorkflow(t, "guest-kernel.yml")
	pr, _ := wf.On["pull_request"].(map[string]any)
	var paths []string
	for _, p := range pr["paths"].([]any) {
		paths = append(paths, p.(string))
	}
	// The kernel's files, and the measured guest's (guest_initrd_test.go),
	// which is built on the kernel in the same run.
	if want := []string{"packaging/guest-kernel/**", ".github/workflows/guest-kernel.yml",
		"packaging/guest-initrd/**", "cmd/aerolvm-guest-init/**"}; !slices.Equal(paths, want) {
		t.Errorf("guest-kernel.yml pull_request paths = %q, want %q (only the guest's own files)", paths, want)
	}
	if _, ok := wf.On["workflow_call"]; !ok {
		t.Error("guest-kernel.yml has no workflow_call: release.yml cannot run it")
	}
	if len(wf.Permissions) != 1 || wf.Permissions["contents"] != "read" {
		t.Errorf("guest-kernel.yml permissions = %v, want contents: read only", wf.Permissions)
	}

	build := wf.Jobs["build"]
	runners := map[string]bool{}
	for _, inc := range build.Strategy.Matrix.Include {
		runners[inc["runner"]] = true
	}
	if len(build.Strategy.Matrix.Include) != 2 || len(runners) != 2 {
		t.Errorf("build matrix = %v, want two builds on two different runners", build.Strategy.Matrix.Include)
	}
	if !slices.ContainsFunc(build.Steps, func(s workflowStep) bool {
		return strings.HasPrefix(s.Run, `packaging/guest-kernel/build.sh --out "$RUNNER_TEMP/kernel"`)
	}) {
		t.Error("the build job does not run packaging/guest-kernel/build.sh")
	}

	check := wf.Jobs["check"]
	if needs, _ := check.Needs.([]any); !slices.Contains(needs, any("build")) {
		t.Errorf("check needs %v, want build", check.Needs)
	}
	verify := slices.IndexFunc(check.Steps, func(s workflowStep) bool {
		return strings.Contains(s.Run, "packaging/guest-kernel/build.sh --verify builds/nitro-guest-kernel-build-1 builds/nitro-guest-kernel-build-2") &&
			strings.Contains(s.Run, `exit "$rc"`)
	})
	handOver := slices.IndexFunc(check.Steps, func(s workflowStep) bool {
		return s.With["name"] == "dist-nitro-guest-kernel" && s.With["path"] == "builds/nitro-guest-kernel-build-1/"
	})
	if verify < 0 || handOver < 0 || handOver < verify {
		t.Errorf("check must verify both builds (step %d) before it hands the files to the release (step %d)", verify, handOver)
	}

	pinned := regexp.MustCompile(`^[a-z0-9-]+/[a-z0-9-]+@[0-9a-f]{40}$`)
	for name, job := range wf.Jobs {
		for _, s := range job.Steps {
			if s.Uses != "" && !pinned.MatchString(s.Uses) {
				t.Errorf("job %s uses %q: actions must be pinned by commit", name, s.Uses)
			}
			if strings.HasPrefix(s.Uses, "actions/checkout@") && s.With["persist-credentials"] != "false" {
				t.Errorf("job %s checks out with credentials kept", name)
			}
		}
	}

	// The safety tests run when the kernel's files change.
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "test.yml"))
	if err != nil {
		t.Fatal(err)
	}
	harness := regexp.MustCompile(`(?s)\n            installer_harness:\n(.*?)\n            [a-z_]+:\n`).FindStringSubmatch(string(raw))
	if harness == nil {
		t.Fatal("test.yml has no installer_harness filter")
	}
	for _, want := range []string{"'packaging/guest-kernel/**'", "'.github/workflows/guest-kernel.yml'"} {
		if !strings.Contains(harness[1], want) {
			t.Errorf("test.yml's installer_harness filter lacks %s: this test would not run when it changes", want)
		}
	}
}

// TestReleaseShipsTheGuestKernel: every release builds the kernel from its
// tagged tree, and the release job waits for it and attaches what it hands
// over (every dist-* artifact), so checksums.txt, the provenance and the
// mirror (which copies every release file) cover the kernel too.
func TestReleaseShipsTheGuestKernel(t *testing.T) {
	wf := readKernelWorkflow(t, "release.yml")
	kernel, ok := wf.Jobs["guest-kernel"]
	if !ok || kernel.Uses != "./.github/workflows/guest-kernel.yml" {
		t.Fatalf("release.yml guest-kernel job = %+v, want uses: ./.github/workflows/guest-kernel.yml", kernel)
	}
	if len(kernel.Permissions) != 1 || kernel.Permissions["contents"] != "read" {
		t.Errorf("guest-kernel permissions = %v, want contents: read only", kernel.Permissions)
	}
	release := wf.Jobs["release"]
	needs, _ := release.Needs.([]any)
	if !slices.Contains(needs, any("guest-kernel")) {
		t.Errorf("the release job needs %v; it must wait for guest-kernel", release.Needs)
	}
	if !slices.ContainsFunc(release.Steps, func(s workflowStep) bool {
		return strings.HasPrefix(s.Uses, "actions/download-artifact@") && s.With["pattern"] == "dist-*" &&
			s.With["path"] == "dist/" && s.With["merge-multiple"] == "true"
	}) {
		t.Error("the release job does not download every dist-* artifact into dist/")
	}
	if !slices.ContainsFunc(wf.Jobs["mirror"].Steps, func(s workflowStep) bool {
		return s.Run == `gh release download "$VERSION" --dir dist`
	}) {
		t.Error("the mirror job no longer copies every release file")
	}
}

// TestAgentImageTakesThePinnedGuestKernel: the aerolvm image's Nitro set
// carries this build, never a downloaded one. The release hands the kernel
// to build-images.sh, which puts it in the build context (and refuses to
// push an image without it); the Dockerfile copies it only through the
// nitro.env SHA-256 check. The KVM kernel is untouched (R18): it is still
// Firecracker CI's vmlinux, in its own folder.
func TestAgentImageTakesThePinnedGuestKernel(t *testing.T) {
	read := func(parts ...string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(append([]string{repoRoot(t)}, parts...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	dockerfile := read("packaging", "images", "aerolvm.Dockerfile")
	for _, want := range []string{
		"ARG NITRO_KERNEL_SHA256_X86_64\n",
		"ARG NITRO_KERNEL_CONFIG_SHA256_X86_64\n",
		"COPY ${TARGETARCH}/nitro-guest-kerne[l]/ /nitro-guest-kernel/\n",
		`echo "${NITRO_KERNEL_SHA256_X86_64}  /nitro-guest-kernel/bzImage" | sha256sum -c --quiet -;`,
		`echo "${NITRO_KERNEL_CONFIG_SHA256_X86_64}  /nitro-guest-kernel/bzImage.config" | sha256sum -c --quiet -;`,
		"install -m 0644 /nitro-guest-kernel/bzImage /nitro-guest-kernel/bzImage.config /out/fc-nitro/\n",
		"COPY --from=fetch /out/fc-nitro/ /opt/aerolvm/firecracker-nitro/\n",
		// The KVM guest kernel is Firecracker CI's vmlinux, with each CPU
		// type's own pins (plans/firecracker-v1.18-kvm.md D3, D8).
		`amd64) arch=x86_64; v="$FIRECRACKER_VERSION_AMD64"; kci="$FIRECRACKER_KERNEL_CI_VERSION_AMD64"; kv="$FIRECRACKER_KERNEL_VERSION_AMD64";`,
		`arm64) arch=aarch64; v="$FIRECRACKER_VERSION_ARM64"; kci="$FIRECRACKER_KERNEL_CI_VERSION_ARM64"; kv="$FIRECRACKER_KERNEL_VERSION_ARM64";`,
		`kernel="https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/${kci}/${arch}/vmlinux-${kv}"`,
		"COPY --from=fetch /out/fc/vmlinux /out/fc/vmlinux.config /opt/aerolvm/firecracker/\n",
	} {
		if !strings.Contains(dockerfile, want) {
			t.Errorf("aerolvm.Dockerfile lacks %q", want)
		}
	}
	if n := strings.Count(dockerfile, "spec.ccfc.min"); n != 1 {
		t.Errorf("aerolvm.Dockerfile downloads from Firecracker's CI bucket %d times; only the KVM vmlinux may", n)
	}
	// The copy into /out/fc-nitro comes after the check, and the check
	// refuses an empty pin (sha256sum -c finds no checksum line).
	check := strings.Index(dockerfile, `echo "${NITRO_KERNEL_SHA256_X86_64}`)
	install := strings.Index(dockerfile, "install -m 0644 /nitro-guest-kernel/bzImage")
	if check < 0 || install < check {
		t.Error("aerolvm.Dockerfile installs the Nitro guest kernel before it checks it")
	}

	script := read("scripts", "build-images.sh")
	for _, want := range []string{
		`kernel="$dist/nitro-guest-kernel_x86_64"`,
		`install -m 0644 "$kernel.bzImage" "$ctx/$arch/nitro-guest-kernel/bzImage"`,
		`install -m 0644 "$kernel.config" "$ctx/$arch/nitro-guest-kernel/bzImage.config"`,
		`elif [[ "$arch" == amd64 && "$push" == 1 ]]; then`,
		`grep -E '^NITRO_KERNEL_(CONFIG_)?SHA256_X86_64=' "$root/packaging/guest-kernel/nitro.env"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("build-images.sh lacks %q", want)
		}
	}

	wf := readKernelWorkflow(t, "release.yml")
	images := wf.Jobs["images"]
	needs, _ := images.Needs.([]any)
	if !slices.Contains(needs, any("guest-kernel")) {
		t.Errorf("the images job needs %v; it must wait for guest-kernel", images.Needs)
	}
	download := slices.IndexFunc(images.Steps, func(s workflowStep) bool {
		return s.With["name"] == "dist-nitro-guest-kernel" && s.With["path"] == "dist"
	})
	build := slices.IndexFunc(images.Steps, func(s workflowStep) bool {
		return strings.Contains(s.Run, "scripts/build-images.sh --dist dist")
	})
	if download < 0 || build < download {
		t.Errorf("the images job must download dist-nitro-guest-kernel into dist (step %d) before build-images.sh (step %d)", download, build)
	}
}
