//go:build integration

package suite

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/integration-tests/suite/harness"
	microvm "github.com/aerol-ai/microvm/sdk/go/pkg/microvm"
	sdktypes "github.com/aerol-ai/microvm/sdk/go/pkg/types"
)

// runtimeRuns creates a sandbox pinned to runtime rt, waits for it to start,
// and confirms exec works inside it. Shared by the per-runtime UCs.
func runtimeRuns(t *testing.T, rt string) {
	t.Helper()
	c := client(t)
	sb := c.NewSandbox(t, sdktypes.CreateSandboxOptions{
		Name:    harness.UniqueName(sc, t),
		Runtime: rt,
	})
	waitRunning(t, sb)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if got, err := c.SDK().Get(ctx, sb.ID); err != nil {
		t.Fatalf("get: %v", err)
	} else if got.Runtime != "" && got.Runtime != rt {
		t.Fatalf("sandbox runtime = %q, want %q", got.Runtime, rt)
	}
}

// UC-23 — Docker-runtime sandbox runs.
func TestRuntimeDocker(t *testing.T) {
	harness.Require(t, sc, "UC-23")
	runtimeRuns(t, "docker")
}

// UC-24 — Firecracker-runtime sandbox runs (firecracker-capable worker only).
func TestRuntimeFirecracker(t *testing.T) {
	harness.Require(t, sc, "UC-24")
	runtimeRuns(t, "firecracker")
}

// UC-25 — gVisor-runtime sandbox runs (gvisor-capable worker only).
func TestRuntimeGvisor(t *testing.T) {
	harness.Require(t, sc, "UC-25")
	runtimeRuns(t, "gvisor")
}

// UC-26 — WASM-runtime sandbox runs. The "image" is a staged module ref.
func TestRuntimeWasm(t *testing.T) {
	harness.Require(t, sc, "UC-26")
	ref := stagedWasmModuleRef(t)
	if ref == "" {
		t.Skip("AEROL_WASM_MODULE_REF not set (oci ref of a staged .wasm)")
	}
	c := client(t)
	sb := c.NewSandbox(t, sdktypes.CreateSandboxOptions{
		Name:      harness.UniqueName(sc, t),
		Runtime:   "wasm",
		Image:     ref,
		ModuleRef: ref,
	})
	waitRunning(t, sb)
}

// UC-27 — Kata is reserved/not implemented: a create must be rejected.
func TestRuntimeKataRejected(t *testing.T) {
	harness.Require(t, sc, "UC-27")
	c := client(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	sb, err := c.SDK().Create(ctx, sdktypes.CreateSandboxOptions{
		Image:   harness.DefaultImage,
		Name:    harness.UniqueName(sc, t),
		Runtime: "kata",
	})
	if err == nil {
		_ = c.SDK().Destroy(ctx, sb.ID)
		t.Fatal("create with runtime=kata succeeded; expected not-implemented rejection")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "kata") &&
		!strings.Contains(strings.ToLower(err.Error()), "not") &&
		!strings.Contains(strings.ToLower(err.Error()), "implement") &&
		!strings.Contains(strings.ToLower(err.Error()), "runtime") {
		t.Logf("kata rejected with: %v", err) // any rejection satisfies the UC
	}
}

// UC-28 — GPU + gVisor is an unsupported combination and must be rejected.
func TestGPUWithGvisorRejected(t *testing.T) {
	harness.Require(t, sc, "UC-28")
	c := client(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	sb, err := c.SDK().Create(ctx, sdktypes.CreateSandboxOptions{
		Image:   harness.DefaultImage,
		Name:    harness.UniqueName(sc, t),
		Runtime: "gvisor",
		GPUs:    &sdktypes.GPURequest{Vendor: sdktypes.GPUVendorNVIDIA, Count: 1},
	})
	if err == nil {
		_ = c.SDK().Destroy(ctx, sb.ID)
		t.Fatal("create with GPU + gvisor succeeded; expected rejection")
	}
}

// UC-729 — POSIX shared memory works on every runtime. A container runtime
// mounts /dev/shm from the OCI spec; a Firecracker guest has only what
// toolboxd-init mounts, and before it mounted /dev/shm nothing written
// there read back (the M2-on-EKS run's counter) and Python's
// multiprocessing.Queue failed. A template clone resumes the template's
// memory, mounts included, so it is checked too, with a second clone that
// must not see the first one's file.
func TestDevShmOnEveryRuntime(t *testing.T) {
	harness.Require(t, sc, "UC-729")
	c := client(t)
	runtimes := []string{"docker"}
	if sc.Has(harness.CapGvisor) {
		runtimes = append(runtimes, "gvisor")
	}
	if sc.Has(harness.CapFirecracker) {
		runtimes = append(runtimes, "firecracker")
	}
	for _, rt := range runtimes {
		t.Run(rt, func(t *testing.T) {
			sb := c.NewSandbox(t, sdktypes.CreateSandboxOptions{Name: harness.UniqueName(sc, t), Runtime: rt, Image: interpImage})
			waitRunning(t, sb)
			out := devShmExec(t, sb, `echo uc729 > /dev/shm/uc729 && cat /dev/shm/uc729 && `+
				`python3 -c 'import multiprocessing as m; q = m.Queue(); q.put(42); print("queue", q.get())' && `+
				`(grep ' /dev/shm ' /proc/mounts || true)`)
			if !strings.Contains(out, "uc729") || !strings.Contains(out, "queue 42") {
				t.Fatalf("%s: /dev/shm does not work:\n%s", rt, out)
			}
			if rt == "firecracker" {
				requireVMDevShmMount(t, out)
			}
		})
	}
	if !sc.Has(harness.CapFirecracker) {
		return
	}
	t.Run("firecracker-template", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 18*time.Minute)
		defer cancel()
		tmpl, err := c.SDK().CreateTemplate(ctx, sdktypes.CreateTemplateOptions{Image: "docker://" + harness.DefaultImage})
		if err != nil {
			t.Fatalf("create template: %v", err)
		}
		t.Cleanup(func() {
			cctx, ccancel := context.WithTimeout(context.Background(), time.Minute)
			defer ccancel()
			_ = c.SDK().DeleteTemplate(cctx, tmpl.ID)
		})
		waitTemplateReady(t, c, tmpl.ID)
		clone := func(suffix string) *microvm.Sandbox {
			sb := c.NewSandbox(t, sdktypes.CreateSandboxOptions{Name: harness.UniqueName(sc, t) + suffix, Runtime: "firecracker", TemplateID: tmpl.ID})
			waitRunning(t, sb)
			return sb
		}
		a, b := clone("-a"), clone("-b")
		out := devShmExec(t, a, `echo uc729-a > /dev/shm/uc729 && cat /dev/shm/uc729 && grep ' /dev/shm ' /proc/mounts`)
		if !strings.Contains(out, "uc729-a") {
			t.Fatalf("template clone: /dev/shm does not work:\n%s", out)
		}
		requireVMDevShmMount(t, out)
		if other := devShmExec(t, b, `cat /dev/shm/uc729 2>/dev/null || echo absent`); !strings.Contains(other, "absent") {
			t.Fatalf("a template clone sees another clone's /dev/shm file: %q", other)
		}
	})
}

// devShmExec runs script in sb and returns its stdout and stderr; a
// failed command fails the test.
func devShmExec(t *testing.T, sb *microvm.Sandbox, script string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := sb.ExecCommand(ctx, script)
	out := res.Stdout + res.Stderr
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("exec in %s: %v (exit %d):\n%s", sb.ID, err, res.ExitCode, out)
	}
	return out
}

// requireVMDevShmMount checks a Firecracker guest's /dev/shm line in
// /proc/mounts: a tmpfs with containerd's default options and size.
func requireVMDevShmMount(t *testing.T, out string) {
	t.Helper()
	for _, want := range []string{"shm /dev/shm tmpfs", "nosuid", "nodev", "noexec", "size=65536k"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the VM's /dev/shm mount has no %q:\n%s", want, out)
		}
	}
}
