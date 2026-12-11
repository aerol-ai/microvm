package safety

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The Kubernetes images (plans/kubernetes-v2-architecture.md P1) download
// containerd, runc, gVisor and the CNI plugins at build time. A pin with a
// hash for one CPU type only would build amd64 and fail arm64 at release
// time, and an unpinned base image would change under a tag. These checks
// keep packaging/images/versions.env, the Dockerfiles' pinned bases, the
// build script and the release job in step.

func readVersionsEnv(t *testing.T, root string) map[string]string {
	t.Helper()
	f, err := os.Open(filepath.Join(root, "packaging", "images", "versions.env"))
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
		if !ok {
			t.Fatalf("versions.env: %q is not KEY=value", line)
		}
		out[k] = v
	}
	return out
}

func TestKubernetesImagePins(t *testing.T) {
	root := repoRoot(t)
	pins := readVersionsEnv(t, root)
	sha256Hex := regexp.MustCompile(`^[0-9a-f]{64}$`)
	sha512Hex := regexp.MustCompile(`^[0-9a-f]{128}$`)
	for _, c := range []struct{ name, hash string }{
		{"CONTAINERD", "SHA256"}, {"RUNC", "SHA256"}, {"CNI_PLUGINS", "SHA256"}, {"GVISOR", "SHA512"}, {"WORKERD", "SHA256"},
		{"FIRECRACKER", "SHA256"}, {"FIRECRACKER_KERNEL", "SHA256"}, {"MOUNTPOINT_S3", "SHA256"},
		{"FIRECRACKER_NITRO", "SHA256"},
	} {
		// One version for both CPU types, or one per CPU type (Firecracker
		// on the KVM backend: plans/firecracker-v1.18-kvm.md D8), never both.
		version := pins[c.name+"_VERSION"] + pins[c.name+"_RELEASE"]
		perArch := pins[c.name+"_VERSION_AMD64"] != "" || pins[c.name+"_VERSION_ARM64"] != ""
		switch {
		case perArch && (version != "" || pins[c.name+"_VERSION_AMD64"] == "" || pins[c.name+"_VERSION_ARM64"] == ""):
			t.Errorf("%s needs one version for both CPU types or one for each, not %q, %q and %q", c.name,
				version, pins[c.name+"_VERSION_AMD64"], pins[c.name+"_VERSION_ARM64"])
		case !perArch && version == "":
			t.Errorf("%s has no version", c.name)
		}
		for _, arch := range []string{"AMD64", "ARM64"} {
			key := c.name + "_" + c.hash + "_" + arch
			re := sha256Hex
			if c.hash == "SHA512" {
				re = sha512Hex
			}
			if !re.MatchString(pins[key]) {
				t.Errorf("%s = %q, want a %s hash", key, pins[key], strings.ToLower(c.hash))
			}
		}
	}
	// The Nitro guest kernel is AerolVM's own build, pinned in
	// packaging/guest-kernel/nitro.env (guest_kernel_test.go), not here.
	for key := range pins {
		if strings.HasPrefix(key, "FIRECRACKER_NITRO_KERNEL_") {
			t.Errorf("versions.env pins %s: the Nitro guest kernel's pin lives in packaging/guest-kernel/nitro.env", key)
		}
	}
	// build-images.sh passes these two nitro.env lines as build args too,
	// and the measured guest's EIF pin from packaging/guest-initrd.
	for key, value := range readGuestKernelEnv(t) {
		if key == "NITRO_KERNEL_SHA256_X86_64" || key == "NITRO_KERNEL_CONFIG_SHA256_X86_64" {
			pins[key] = value
		}
	}
	pins["NITRO_GUEST_EIF_SHA256_X86_64"] = readGuestInitrdEnv(t)["NITRO_GUEST_EIF_SHA256_X86_64"]
	argRE := regexp.MustCompile(`(?m)^ARG ([A-Z0-9_]+)`)
	fromRE := regexp.MustCompile(`(?m)^FROM (\S+)`)
	// The base sits in the FROM line itself, pinned by its multi-arch index
	// digest: Scorecard and Dependabot read FROM lines, and a FROM ${ARG}
	// hides the pin from both. One base keeps one digest in every file.
	pinnedRE := regexp.MustCompile(`^([a-z0-9./-]+:[A-Za-z0-9._-]+)@sha256:[0-9a-f]{64}$`)
	digestOf := map[string]string{}
	script, err := os.ReadFile(filepath.Join(root, "scripts", "build-images.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, image := range []string{"aerolvm", "aerolvm-runtime", "aerolvm-edge", "aerolvm-operator", "aerolvm-netprobe"} {
		if !strings.Contains(string(script), image) {
			t.Errorf("build-images.sh does not build %s", image)
		}
		file := strings.TrimPrefix(image, "aerolvm-") + ".Dockerfile"
		raw, err := os.ReadFile(filepath.Join(root, "packaging", "images", file))
		if err != nil {
			t.Fatalf("%s: %v", image, err)
		}
		for _, m := range argRE.FindAllStringSubmatch(string(raw), -1) {
			switch arg := m[1]; arg {
			case "TARGETARCH", "VERSION", "REVISION":
			default:
				if _, ok := pins[arg]; !ok {
					t.Errorf("%s: ARG %s is not pinned in versions.env (or the nitro.env pins build-images.sh passes)", file, arg)
				}
			}
		}
		for _, m := range fromRE.FindAllStringSubmatch(string(raw), -1) {
			pin := pinnedRE.FindStringSubmatch(m[1])
			if pin == nil {
				t.Errorf("%s: FROM %s is not an image:tag pinned by digest", file, m[1])
				continue
			}
			if prev, ok := digestOf[pin[1]]; ok && prev != m[1] {
				t.Errorf("%s: FROM %s, but another image builds on %s", file, m[1], prev)
			}
			digestOf[pin[1]] = m[1]
		}
	}
}

func TestReleaseWorkflowShipsKubernetesImages(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	wf := string(raw)
	for _, want := range []string{
		"-o dist/aerolvm-supervisor_${{ matrix.suffix }} ./cmd/aerolvm-supervisor",
		"-o dist/aerolvm-netprobe_${{ matrix.suffix }} ./cmd/aerolvm-netprobe",
		"scripts/build-images.sh --dist dist",
		"cosign sign --yes",
		"subject-name: ghcr.io/aerol-ai/aerolvm\n",
		"subject-name: ghcr.io/aerol-ai/aerolvm-runtime\n",
		"subject-name: ghcr.io/aerol-ai/aerolvm-edge\n",
		"subject-name: ghcr.io/aerol-ai/aerolvm-netprobe\n",
		"packages: write",
	} {
		if !strings.Contains(wf, want) {
			t.Errorf("release.yml lacks %q", want)
		}
	}
}

// Privilege mode split on Kubernetes (plans/security-gaps-m1-m4.md M1 PR
// 11): the agent image carries the root helper and its signature under the
// names the supervisor reads, the images job waits for the signature, and
// the runtime image carries every tool the helper runs as root, so the
// helper never runs a program from a folder the agent can write.
func TestImagesCarryTheRootHelperAndItsTools(t *testing.T) {
	root := repoRoot(t)
	read := func(parts ...string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(append([]string{root}, parts...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	images := job(read(".github", "workflows", "release.yml"), "images")
	for _, want := range []string{"needs: [build, sign-rootd, guest-kernel]\n", "pattern: dist-rootd-*\n"} {
		if !strings.Contains(images, want) {
			t.Errorf("release.yml's images job lacks %q", want)
		}
	}
	script := read("scripts", "build-images.sh")
	for _, want := range []string{
		`src="$dist/aerolvm-rootd_linux_${arch}"`,
		`"$ctx/$arch/rootd/aerolvm-rootd"`,
		`"$ctx/$arch/rootd/aerolvm-rootd.manifest"`,
		`"$ctx/$arch/rootd/aerolvm-rootd.sig"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("build-images.sh lacks %q", want)
		}
	}
	if !strings.Contains(read("packaging", "images", "aerolvm.Dockerfile"), "COPY ${TARGETARCH}/rootd/ /opt/aerolvm/rootd/\n") {
		t.Error("the agent image no longer carries the root helper in /opt/aerolvm/rootd")
	}
	runtime := read("packaging", "images", "runtime.Dockerfile")
	for _, want := range []string{
		"install -m 0755 cni/bridge cni/host-local /tools/cni/",
		"COPY --from=fetch /tools/cni/ /opt/aerolvm/cni/",
		"iproute2 iptables nftables fuse3 sshfs rclone nfs-common /tmp/mount-s3.deb",
	} {
		if !strings.Contains(runtime, want) {
			t.Errorf("runtime.Dockerfile lacks %q", want)
		}
	}
}

// The agent image and scripts/install.sh --with-isolate ship the same
// workerd release: a VM and a pod running one AerolVM version run one V8.
func TestWorkerdPinMatchesInstallScript(t *testing.T) {
	root := repoRoot(t)
	pins := readVersionsEnv(t, root)
	raw, err := os.ReadFile(filepath.Join(root, "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	for key, want := range map[string]string{
		"WORKERD_VERSION":            pins["WORKERD_VERSION"],
		"WORKERD_SHA256_LINUX_64":    pins["WORKERD_SHA256_AMD64"],
		"WORKERD_SHA256_LINUX_ARM64": pins["WORKERD_SHA256_ARM64"],
	} {
		m := regexp.MustCompile(`(?m)^` + key + `="([^"]*)"`).FindStringSubmatch(script)
		if m == nil || want == "" || m[1] != want {
			t.Errorf("install.sh %s = %v, versions.env has %q", key, m, want)
		}
	}
}

// Firecracker pools run the Firecracker, jailer and guest kernel that
// scripts/install.sh --with-firecracker installs on a VM, per CPU type
// (plans/firecracker-v1.18-kvm.md D8: amd64 and arm64 differ).
func TestFirecrackerPinsMatchInstallScript(t *testing.T) {
	root := repoRoot(t)
	pins := readVersionsEnv(t, root)
	raw, err := os.ReadFile(filepath.Join(root, "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	for key, want := range map[string]string{
		"FIRECRACKER_VERSION_X86_64":               pins["FIRECRACKER_VERSION_AMD64"],
		"FIRECRACKER_VERSION_AARCH64":              pins["FIRECRACKER_VERSION_ARM64"],
		"FIRECRACKER_KERNEL_CI_VERSION_X86_64":     pins["FIRECRACKER_KERNEL_CI_VERSION_AMD64"],
		"FIRECRACKER_KERNEL_CI_VERSION_AARCH64":    pins["FIRECRACKER_KERNEL_CI_VERSION_ARM64"],
		"FIRECRACKER_KERNEL_VERSION_X86_64":        pins["FIRECRACKER_KERNEL_VERSION_AMD64"],
		"FIRECRACKER_KERNEL_VERSION_AARCH64":       pins["FIRECRACKER_KERNEL_VERSION_ARM64"],
		"FIRECRACKER_SHA256_X86_64":                pins["FIRECRACKER_SHA256_AMD64"],
		"FIRECRACKER_SHA256_AARCH64":               pins["FIRECRACKER_SHA256_ARM64"],
		"FIRECRACKER_KERNEL_SHA256_X86_64":         pins["FIRECRACKER_KERNEL_SHA256_AMD64"],
		"FIRECRACKER_KERNEL_SHA256_AARCH64":        pins["FIRECRACKER_KERNEL_SHA256_ARM64"],
		"FIRECRACKER_KERNEL_CONFIG_SHA256_X86_64":  pins["FIRECRACKER_KERNEL_CONFIG_SHA256_AMD64"],
		"FIRECRACKER_KERNEL_CONFIG_SHA256_AARCH64": pins["FIRECRACKER_KERNEL_CONFIG_SHA256_ARM64"],
	} {
		m := regexp.MustCompile(`(?m)^` + key + `="([^"]*)"`).FindStringSubmatch(script)
		if m == nil || want == "" || m[1] != want {
			t.Errorf("install.sh %s = %v, versions.env has %q", key, m, want)
		}
	}
}
