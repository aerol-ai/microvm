package isolate

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// V8 on x86-64 Linux holds a memory protection key only when the CPU has
// them and the kernel turned them on (the pku and ospke flags in
// /proc/cpuinfo), and only on a kernel with the PKRU fix. Its platform
// (DefaultThreadIsolatedAllocator, src/libplatform/default-thread-isolated-
// allocator.cc) checks the kernel with KernelHasPkruFix before it calls
// pkey_alloc. Then V8's JIT makes code executable with pkey_mprotect, and
// V8 calls pkey_free as it exits. V8 on arm64 has no such code, and arm64
// lists neither flag.

// cpuinfoHasPKU reports whether a /proc/cpuinfo names both flags.
func cpuinfoHasPKU(cpuinfo string) bool {
	for _, line := range strings.Split(cpuinfo, "\n") {
		name, flags, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) != "flags" {
			continue
		}
		f := strings.Fields(flags)
		return slices.Contains(f, "pku") && slices.Contains(f, "ospke")
	}
	return false
}

// kernelHasPkruFix is V8's KernelHasPkruFix on a kernel release (uname -r):
// 5.13 or newer, or 5.4.182 and newer 5.4s, or 5.10.103 and newer 5.10s.
// Like V8, a release it cannot read as three numbers has no fix.
func kernelHasPkruFix(release string) bool {
	var kernel, major, minor int
	if n, _ := fmt.Sscanf(release, "%d.%d.%d", &kernel, &major, &minor); n != 3 {
		return false
	}
	return kernel > 5 || (kernel == 5 && major >= 13) ||
		(kernel == 5 && major == 4 && minor >= 182) ||
		(kernel == 5 && major == 10 && minor >= 103)
}

// TestV8PKUChecks (#2493): the jail tests expect V8 to hold a key only
// where V8 itself would take one.
func TestV8PKUChecks(t *testing.T) {
	for _, tc := range []struct {
		release string
		fix     bool
	}{
		{"7.0.0-1011-azure", true},
		{"6.8.0-1017-aws", true},
		{"6.10.14-linuxkit", true},
		{"5.15.0-1052-azure", true},
		{"5.13.0", true},
		{"5.12.19", false},
		{"5.10.103-1-default", true},
		{"5.10.102", false},
		{"5.4.182", true},
		{"5.4.181-generic", false},
		{"4.19.300", false},
		{"6.8", false},
		{"", false},
	} {
		if got := kernelHasPkruFix(tc.release); got != tc.fix {
			t.Errorf("kernelHasPkruFix(%q) = %v, want %v", tc.release, got, tc.fix)
		}
	}
	for _, tc := range []struct {
		cpuinfo string
		pku     bool
	}{
		{"processor\t: 0\nflags\t\t: fpu sse2 pku ospke avx512f\n", true},
		{"flags\t\t: fpu sse2 pku avx512f\n", false},
		{"flags\t\t: fpu sse2 avx2\n", false},
		{"Features\t: fp asimd aes pmull sha1 sha2 crc32 atomics\n", false},
		{"", false},
	} {
		if got := cpuinfoHasPKU(tc.cpuinfo); got != tc.pku {
			t.Errorf("cpuinfoHasPKU(%q) = %v, want %v", tc.cpuinfo, got, tc.pku)
		}
	}
}
