package nodejoin

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/aerol-ai/microvm/pkg/runtimeoffer"
)

// The worker pod's preflight (plans/kubernetes-v2-architecture.md P10): an
// init container in every worker pod checks the machine the pod landed on,
// so a machine added later is checked too. A failure keeps the worker out
// of service, and the operator puts the reason on its AerolNode. Unlike the
// VM preflight these are hard requirements: sandboxd in a pod has no
// fallback for any of them.

// MinKernel is the oldest kernel a worker runs on: the oldest long-term
// kernel past 5.3, where pidfd_open arrived (pkg/mounts holds mount helpers
// by pidfd). Every node image we support is newer: Amazon Linux 2023 and
// Bottlerocket ship 6.1, Azure Linux 6.6, Ubuntu 22.04 5.15.
var MinKernel = [2]int{5, 10}

// Firecracker backends a worker pool's preflight checks for.
const (
	PodFirecrackerKVM   = "kvm"
	PodFirecrackerNitro = "nitro"
)

// PodPreflight runs the worker pod's checks. firecracker is the pool's
// Firecracker backend: "kvm" adds the kvm and nested virtualization
// checks, "nitro" the Nitro Enclaves checks, "" neither. get reads the
// settings the chart gives this container, the agent's own (SB_HOST_RUNTIMES
// and the runtime switches): with them the report ends with what the worker
// will offer. A pod from an older chart has none, and gets no offers line
// rather than a wrong one.
func PodPreflight(p Paths, firecracker string, get func(string) string) Report {
	var r Report
	r.add(checkCgroupRequired(p), checkKernel(p), checkBridgeNF(p))
	switch firecracker {
	case PodFirecrackerKVM:
		kvm := checkKVMSysfs(p)
		r.add(kvm, checkNestedVirt(p, kvm.Status == StatusOK))
	case PodFirecrackerNitro:
		r.add(checkNitroDevice(p), checkNitroPool(p), checkNitroKernel(p))
	}
	if get != nil && strings.TrimSpace(get(runtimeoffer.EnvHostRuntimes)) != "" {
		r.offer(runtimeoffer.FromEnv(get))
	}
	return r
}

// checkNestedVirt says whether this machine gets its /dev/kvm through nested
// virtualization: a VM (the CPU shows the hypervisor flag) whose host passes
// virtualization through, as EC2's m8i does with
// CpuOptions.NestedVirtualization=enabled. A metal machine has its own and
// needs none. It never fails: the kvm check before it decides; this says
// why a pool that has no /dev/kvm has none, and what to change.
func checkNestedVirt(p Paths, kvm bool) Check {
	c := Check{Name: "nested virt", Status: StatusOK}
	vm, known := hypervisorFlag(p.CPUInfo)
	const vmFix = "launch the machine with nested virtualization on (on EC2: CpuOptions.NestedVirtualization=enabled, on m8i, c8i, r8i, m7i, c7i or r7i), or use a metal machine"
	switch {
	case kvm && vm:
		c.Detail = "found: this machine is a VM (its CPU shows the hypervisor flag) and has /dev/kvm, so its host passes virtualization through"
	case kvm && known:
		c.Detail = "not needed: no hypervisor flag, so this is a metal machine and /dev/kvm is its own"
	case kvm:
		c.Detail = "/dev/kvm is present; cannot tell if this machine is a VM (no CPU flags in " + p.CPUInfo + ")"
	case vm:
		c.Status, c.Fix = StatusWarn, vmFix
		c.Detail = "not found: this machine is a VM (its CPU shows the hypervisor flag) without nested virtualization, so it has no /dev/kvm"
	case known:
		c.Status = StatusWarn
		c.Detail = "not found: no hypervisor flag (a metal machine), and no /dev/kvm: virtualization is off in its firmware, or the kvm module is not loaded"
		c.Fix = "turn on VT-x or AMD-V in the firmware, and load kvm_intel or kvm_amd"
	default:
		c.Status, c.Fix = StatusWarn, vmFix
		c.Detail = "no /dev/kvm, and cannot tell if this machine is a VM (no CPU flags in " + p.CPUInfo + ")"
	}
	return c
}

// hypervisorFlag reads an x86 flags line of cpuinfo: vm says the CPU shows
// the hypervisor flag, known that there was a flags line to read. Arm CPUs
// list no such flag, so there it is unknown, not "metal".
func hypervisorFlag(path string) (vm, known bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, false
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		key, flags, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(key) != "flags" {
			continue
		}
		// Every CPU repeats the same flags; the first line is enough.
		return slices.Contains(strings.Fields(flags), "hypervisor"), true
	}
	return false, false
}

// MinNitroKernel is the oldest parent kernel with the Nitro Sandboxes driver
// patches: Amazon Linux 2023's 6.18.51-120.162 (Firecracker's Nitro
// Sandboxes guide). Mainline Linux does not have them.
var MinNitroKernel = [5]int{6, 18, 51, 120, 162}

// checkNitroDevice fails on a machine launched without Nitro Enclaves, or
// whose driver reports no PCIe slots for sandboxes. Read from sysfs, as the
// kvm check is: the preflight container is not privileged. sandboxd init
// and join on a Nitro machine run it too (firecrackerDeviceChecks).
func checkNitroDevice(p Paths) Check {
	c := Check{Name: "nitro enclaves", Status: StatusOK}
	if _, err := os.Stat(p.NitroSysfs); err != nil {
		c.Status, c.Detail = StatusFail, "this machine has no Nitro Enclaves device ("+p.NitroSysfs+" is missing), and this node runs Firecracker on Nitro"
		c.Fix = "launch the node with Nitro Enclaves on (EC2 EnclaveOptions; on EKS, the Nitro node pool's launch template), or run Firecracker on kvm (SB_FIRECRACKER_BACKEND=kvm; on Kubernetes, worker.firecracker.backend: kvm)"
		return c
	}
	slots := readSysfsInt(filepath.Join(p.NitroSysfs, "pcie_slots_total"))
	if slots < 1 {
		c.Status, c.Detail = StatusFail, "the Nitro Enclaves driver reports no PCIe slots for sandboxes (an older driver)"
		c.Fix = "use the Amazon Linux 2023 kernel 6.18.51-120.162 or later"
		return c
	}
	c.Detail = fmt.Sprintf("Nitro Enclaves device present, %d PCIe slots", slots)
	return c
}

// checkNitroPool fails when no memory is set aside for Nitro VMs: every
// Nitro sandbox's memory comes from that pool.
func checkNitroPool(p Paths) Check {
	c := Check{Name: "nitro memory pool", Status: StatusOK}
	total := readSysfsInt(filepath.Join(p.NitroSysfs, "mem_pool", "total"))
	if total < 1 {
		c.Status, c.Detail = StatusFail, "no memory is reserved for Nitro VMs"
		c.Fix = "add nitro_enclaves.mempool=<size> (for example 6G@0) to the node's kernel command line and reboot it (the Nitro node pool's user data does this)"
		return c
	}
	c.Detail = fmt.Sprintf("%d MiB reserved for Nitro VMs", total>>20)
	return c
}

// checkNitroKernel fails on a kernel without the Nitro Sandboxes patches.
func checkNitroKernel(p Paths) Check {
	c := Check{Name: "nitro kernel", Status: StatusOK}
	raw, err := os.ReadFile(p.OSRelease)
	release := strings.TrimSpace(string(raw))
	want := fmt.Sprintf("%d.%d.%d-%d.%d", MinNitroKernel[0], MinNitroKernel[1], MinNitroKernel[2], MinNitroKernel[3], MinNitroKernel[4])
	if err != nil || !strings.Contains(release, ".amzn2023.") || !nitroKernelAtLeast(release, MinNitroKernel) {
		c.Status, c.Detail = StatusFail, fmt.Sprintf("kernel %q does not have the Nitro Sandboxes driver (Amazon Linux 2023 %s or later has it)", release, want)
		c.Fix = "use the Amazon Linux 2023 kernel-6.18 node image, " + want + " or later"
		return c
	}
	c.Detail = "kernel " + release
	return c
}

// nitroKernelAtLeast compares "6.18.62-127.179.amzn2023.x86_64" with min,
// number by number.
func nitroKernelAtLeast(release string, min [5]int) bool {
	head, _, _ := strings.Cut(release, ".amzn2023")
	fields := strings.FieldsFunc(head, func(r rune) bool { return r == '.' || r == '-' })
	if len(fields) != 5 {
		return false
	}
	for i, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil {
			return false
		}
		if n != min[i] {
			return n > min[i]
		}
	}
	return true
}

// readSysfsInt reads one non-negative number, or 0.
func readSysfsInt(path string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	// Atoi parses to int directly and refuses a value int cannot hold.
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// checkKVMSysfs fails on a machine without the kvm device. The preflight
// container is not privileged, so it has no /dev/kvm even on a machine that
// does; it reads the machine's sysfs instead, and asks for no host folder
// (the worker pod has none, EVIDENCE.md).
func checkKVMSysfs(p Paths) Check {
	c := Check{Name: "kvm", Status: StatusOK}
	if _, err := os.Stat(p.KVMSysfs); err != nil {
		c.Status, c.Detail = StatusFail, "this machine has no /dev/kvm ("+p.KVMSysfs+" is missing), and this worker pool runs Firecracker"
		c.Fix = "use a metal machine or one with nested virtualization on (on EKS: m7i, c7i, r7i, m8i, c8i or r8i); worker.firecracker is on for every pool, so every pool needs such machines, or turn it off"
		return c
	}
	c.Detail = "/dev/kvm is present (" + p.KVMSysfs + ")"
	return c
}

// checkCgroupRequired fails without cgroup v2: every sandbox runs in a
// child of the pod's own cgroup (C7), which needs the unified hierarchy.
func checkCgroupRequired(p Paths) Check {
	c := checkCgroup(p, false)
	if c.Status == StatusWarn {
		c.Status = StatusFail
		c.Fix = "use a node image with cgroup v2 (Amazon Linux 2023, Bottlerocket, Azure Linux, Ubuntu 22.04 or later)"
	}
	return c
}

func checkKernel(p Paths) Check {
	c := Check{Name: "kernel", Status: StatusOK}
	raw, err := os.ReadFile(p.OSRelease)
	if err != nil {
		c.Status, c.Detail = StatusFail, "cannot read the kernel version: "+err.Error()
		return c
	}
	release := strings.TrimSpace(string(raw))
	major, minor, ok := parseKernel(release)
	switch {
	case !ok:
		c.Status, c.Detail = StatusFail, fmt.Sprintf("cannot parse the kernel version %q", release)
	case major < MinKernel[0] || major == MinKernel[0] && minor < MinKernel[1]:
		c.Status, c.Detail = StatusFail, fmt.Sprintf("kernel %s is older than %d.%d", release, MinKernel[0], MinKernel[1])
		c.Fix = "use a newer node image"
	default:
		c.Detail = "kernel " + release
	}
	return c
}

// parseKernel reads "6.1.102-108.177.amzn2023.aarch64" as 6, 1.
func parseKernel(release string) (int, int, bool) {
	parts := strings.SplitN(release, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, false
	}
	digits := parts[1]
	if i := strings.IndexFunc(digits, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		digits = digits[:i]
	}
	minor, err := strconv.Atoi(digits)
	if err != nil {
		return 0, 0, false
	}
	return major, minor, true
}

// checkBridgeNF fails without br_netfilter. sandboxd refuses to start
// without it, rightly: traffic between sandboxes on one bridge would skip
// the firewall. A pod cannot load a kernel module, so the machine must
// (Phase 0 finding F2: stock EKS Amazon Linux 2023 does not).
func checkBridgeNF(p Paths) Check {
	c := Check{Name: "br_netfilter", Status: StatusOK, Detail: "loaded"}
	if _, err := os.Stat(p.BridgeNF); err != nil {
		c.Status, c.Detail = StatusFail, "the br_netfilter kernel module is not loaded ("+filepath.Base(p.BridgeNF)+" is missing)"
		c.Fix = "load it in the node image or its user data: modprobe br_netfilter, and list it in /etc/modules-load.d"
	}
	return c
}

// PrintPodSummary writes one line naming every failed check with its fix,
// or nothing when all passed. It is printed last, so it is the last line
// of the container's log, which the kubelet keeps as the termination
// message (FallbackToLogsOnError) and the operator shows on the AerolNode.
func (r Report) PrintPodSummary(w io.Writer) {
	var failed []string
	for _, c := range r.Checks {
		if c.Status != StatusFail {
			continue
		}
		s := c.Name + ": " + c.Detail
		if c.Fix != "" {
			s += " (fix: " + c.Fix + ")"
		}
		failed = append(failed, s)
	}
	if len(failed) > 0 {
		fmt.Fprintln(w, "preflight failed: "+strings.Join(failed, "; "))
	}
}
