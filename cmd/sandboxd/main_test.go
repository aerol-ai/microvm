package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/egress/gatewayd"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	cntr "github.com/aerol-ai/microvm/internal/runtime/containerd"
	"github.com/aerol-ai/microvm/internal/runtime/firecracker"
	"github.com/aerol-ai/microvm/pkg/daemon"
	"github.com/aerol-ai/microvm/pkg/isolate"
)

func TestRunDelegatesToDaemonRun(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	called := false
	orig := runDaemon
	t.Cleanup(func() { runDaemon = orig })

	runDaemon = func(ctx context.Context, l *slog.Logger, factory daemon.ProviderFactory) error {
		called = true
		if ctx == nil || l == nil {
			t.Fatalf("expected non-nil ctx and logger")
		}
		// The shipped binary must hand daemon.Run no provider, so it uses
		// controlplane.Noop() and enterprise mode boots only with a witness
		// the operator configured (SB_AUDIT_WITNESS_BACKEND). A factory here
		// would carry a provider seam into every release.
		if factory != nil {
			t.Fatal("run passed a non-nil provider factory; the open-source daemon must use controlplane.Noop()")
		}
		return nil
	}

	if err := run(context.Background(), logger); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	if !called {
		t.Fatalf("expected runDaemon to be called")
	}
}

func TestRunReturnsDaemonError(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	orig := runDaemon
	t.Cleanup(func() { runDaemon = orig })

	runDaemon = func(context.Context, *slog.Logger, daemon.ProviderFactory) error {
		return errors.New("boom")
	}

	if err := run(context.Background(), logger); err == nil || err.Error() != "boom" {
		t.Fatalf("run() error = %v, want boom", err)
	}
}

func TestMainSuccess(t *testing.T) {
	origDaemon := runDaemon
	t.Cleanup(func() { runDaemon = origDaemon })
	runDaemon = func(context.Context, *slog.Logger, daemon.ProviderFactory) error {
		return nil
	}

	origExit := osExit
	t.Cleanup(func() { osExit = origExit })
	exited := false
	osExit = func(code int) {
		exited = true
	}

	main()

	if exited {
		t.Fatalf("expected main not to call osExit on success")
	}
}

func TestMainError(t *testing.T) {
	origDaemon := runDaemon
	t.Cleanup(func() { runDaemon = origDaemon })
	runDaemon = func(context.Context, *slog.Logger, daemon.ProviderFactory) error {
		return errors.New("boom")
	}

	origExit := osExit
	t.Cleanup(func() { osExit = origExit })
	exitCode := -1
	osExit = func(code int) {
		exitCode = code
	}

	main()

	if exitCode != 1 {
		t.Fatalf("expected main to call osExit(1) on error, got %d", exitCode)
	}
}

// TestMainExitsWithItsOwnStatusBelowTheActiveVersion: a server that refuses
// to start on a build below the cluster's active version exits 78, which
// the systemd units do not restart; any other error stays 1.
func TestMainExitsWithItsOwnStatusBelowTheActiveVersion(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{name: "below the active version", err: fmt.Errorf("start cluster mode: cluster.New: raft: %w", &cluster.BelowActiveVersionError{NodeID: "srv-1", BuildFV: 29, ActiveFV: 30}), want: 78},
		{name: "any other error", err: errors.New("start cluster mode: cluster.New: raft: bind: address already in use"), want: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			origDaemon := runDaemon
			t.Cleanup(func() { runDaemon = origDaemon })
			runDaemon = func(context.Context, *slog.Logger, daemon.ProviderFactory) error { return tc.err }
			origExit := osExit
			t.Cleanup(func() { osExit = origExit })
			exitCode := -1
			osExit = func(code int) { exitCode = code }

			main()

			if exitCode != tc.want {
				t.Fatalf("osExit(%d), want %d", exitCode, tc.want)
			}
		})
	}
}

// TestUnitsDoNotRestartBelowTheActiveVersion: every sandboxd unit we ship,
// and the healthcheck timer's script, know exitBelowActiveVersion. A unit
// that restarted it would start the same build every few seconds, only to
// have it refuse again.
func TestUnitsDoNotRestartBelowTheActiveVersion(t *testing.T) {
	stop := fmt.Sprintf("RestartPreventExitStatus=%d\n", exitBelowActiveVersion)
	for _, tc := range []struct {
		file string
		want map[string]int
	}{
		{file: "../../packaging/sandboxd.service", want: map[string]int{stop: 1}},
		// The single unit, the split unit, and the healthcheck's status.
		{file: "../../scripts/install.sh", want: map[string]int{stop: 2, fmt.Sprintf("REFUSED_EXIT_STATUS=%d\n", exitBelowActiveVersion): 1}},
	} {
		raw, err := os.ReadFile(tc.file)
		if err != nil {
			t.Fatal(err)
		}
		for line, n := range tc.want {
			if got := strings.Count(string(raw), "\n"+line); got != n {
				t.Errorf("%s has %d lines %q, want %d", tc.file, got, strings.TrimSpace(line), n)
			}
		}
	}
}

func TestMainWasmWorkerSuccess(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	os.Args = []string{"sandboxd", "--wasm-worker", "/tmp/wasm.sock"}

	origWorker := runWasmWorkerCLI
	t.Cleanup(func() { runWasmWorkerCLI = origWorker })
	called := false
	runWasmWorkerCLI = func(args []string) error {
		called = true
		if len(args) != 1 || args[0] != "/tmp/wasm.sock" {
			t.Fatalf("RunCLI args = %v", args)
		}
		return nil
	}

	origExit := osExit
	exited := false
	osExit = func(int) { exited = true }
	t.Cleanup(func() { osExit = origExit })

	main()

	if !called {
		t.Fatal("expected wasm worker CLI to run")
	}
	if exited {
		t.Fatal("expected main not to exit on wasm worker success")
	}
}

func TestMainWasmWorkerError(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	os.Args = []string{"sandboxd", "--wasm-worker", "/tmp/wasm.sock"}

	origWorker := runWasmWorkerCLI
	t.Cleanup(func() { runWasmWorkerCLI = origWorker })
	runWasmWorkerCLI = func([]string) error { return errors.New("worker boom") }

	origExit := osExit
	exitCode := -1
	osExit = func(code int) { exitCode = code }
	t.Cleanup(func() { osExit = origExit })

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	origStderr := os.Stderr
	os.Stderr = w
	t.Cleanup(func() { os.Stderr = origStderr })

	main()

	_ = w.Close()
	var stderr bytes.Buffer
	_, _ = io.Copy(&stderr, r)

	if exitCode != 1 {
		t.Fatalf("expected osExit(1), got %d", exitCode)
	}
	if !strings.Contains(stderr.String(), "worker boom") {
		t.Fatalf("stderr = %q, want worker boom", stderr.String())
	}
}

func TestMainWasmResidentHostSuccess(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	os.Args = []string{"sandboxd", "--wasm-resident-host", "/tmp/resident.sock"}

	origHost := runWasmResidentHostCLI
	t.Cleanup(func() { runWasmResidentHostCLI = origHost })
	called := false
	runWasmResidentHostCLI = func(args []string) error {
		called = true
		if len(args) != 1 || args[0] != "/tmp/resident.sock" {
			t.Fatalf("RunCLIResident args = %v", args)
		}
		return nil
	}

	origExit := osExit
	exited := false
	osExit = func(int) { exited = true }
	t.Cleanup(func() { osExit = origExit })

	main()

	if !called {
		t.Fatal("expected wasm resident host CLI to run")
	}
	if exited {
		t.Fatal("expected main not to exit on resident host success")
	}
}

func TestMainWasmResidentHostError(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	os.Args = []string{"sandboxd", "--wasm-resident-host", "/tmp/resident.sock"}

	origHost := runWasmResidentHostCLI
	t.Cleanup(func() { runWasmResidentHostCLI = origHost })
	runWasmResidentHostCLI = func([]string) error { return errors.New("resident boom") }

	origExit := osExit
	exitCode := -1
	osExit = func(code int) { exitCode = code }
	t.Cleanup(func() { osExit = origExit })

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	origStderr := os.Stderr
	os.Stderr = w
	t.Cleanup(func() { os.Stderr = origStderr })

	main()

	_ = w.Close()
	var stderr bytes.Buffer
	_, _ = io.Copy(&stderr, r)

	if exitCode != 1 {
		t.Fatalf("expected osExit(1), got %d", exitCode)
	}
	if !strings.Contains(stderr.String(), "resident boom") {
		t.Fatalf("stderr = %q, want resident boom", stderr.String())
	}
}

func TestMainIsolateJailShimDispatch(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	os.Args = []string{"sandboxd", isolate.JailShimFlag}

	origShim := runIsolateJailShim
	t.Cleanup(func() { runIsolateJailShim = origShim })
	called := false
	runIsolateJailShim = func(args []string) error {
		called = true
		if len(args) != 0 {
			t.Fatalf("shim args = %v, want none", args)
		}
		return nil
	}
	origExit := osExit
	exitCode := -1
	osExit = func(code int) { exitCode = code }
	t.Cleanup(func() { osExit = origExit })

	main()
	if !called || exitCode != -1 {
		t.Fatalf("shim called=%v exit=%d", called, exitCode)
	}
	// A shim failure exits 125 — distinct from workerd's own exit codes.
	runIsolateJailShim = func([]string) error { return errors.New("chroot: permission denied") }
	main()
	if exitCode != 125 {
		t.Fatalf("shim failure exit = %d, want 125", exitCode)
	}
}

// The build-context unpacker gets its own arguments and exits 1 on failure,
// with the cause on stderr for the parent to report.
func TestMainContextUnpackDispatch(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	os.Args = []string{"sandboxd", cntr.ContextUnpackFlag, "--max-entries", "1"}
	origUnpack := runContextUnpack
	t.Cleanup(func() { runContextUnpack = origUnpack })
	origExit := osExit
	t.Cleanup(func() { osExit = origExit })
	for _, tc := range []struct {
		err      error
		wantCode int
	}{{nil, -1}, {errors.New("unpack boom"), 1}} {
		var got []string
		runContextUnpack = func(args []string) error { got = args; return tc.err }
		code := -1
		osExit = func(c int) { code = c }
		main()
		if strings.Join(got, " ") != "--max-entries 1" || code != tc.wantCode {
			t.Fatalf("err=%v: args=%q exit=%d want %d", tc.err, got, code, tc.wantCode)
		}
	}
}

// The Firecracker snapshot I/O helper reads its jobs from stdin, writes its
// reply to stdout, and exits 1 when it cannot, with the cause on stderr.
func TestMainSnapshotIODispatch(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	os.Args = []string{"sandboxd", firecracker.SnapshotIOFlag}
	orig := runSnapshotIOHelper
	t.Cleanup(func() { runSnapshotIOHelper = orig })
	origExit := osExit
	t.Cleanup(func() { osExit = origExit })
	for _, tc := range []struct {
		err      error
		wantCode int
	}{{nil, -1}, {errors.New("helper boom"), 1}} {
		var in io.Reader
		var out io.Writer
		runSnapshotIOHelper = func(r io.Reader, w io.Writer) error { in, out = r, w; return tc.err }
		code := -1
		osExit = func(c int) { code = c }
		main()
		if in != os.Stdin || out != os.Stdout || code != tc.wantCode {
			t.Fatalf("err=%v: stdin=%v stdout=%v exit=%d want %d", tc.err, in == os.Stdin, out == os.Stdout, code, tc.wantCode)
		}
	}
}

func TestMainEgressGatewayDispatch(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	os.Args = []string{"sandboxd", gatewayd.Subcommand}
	origGW := runEgressGatewayCLI
	t.Cleanup(func() { runEgressGatewayCLI = origGW })
	origExit := osExit
	t.Cleanup(func() { osExit = origExit })
	for _, tc := range []struct {
		err      error
		wantCode int
	}{{nil, -1}, {errors.New("gw boom"), 1}} {
		called := false
		runEgressGatewayCLI = func(context.Context, *slog.Logger) error { called = true; return tc.err }
		code := -1
		osExit = func(c int) { code = c }
		main()
		if !called || code != tc.wantCode {
			t.Fatalf("err=%v: called=%v exit=%d want %d", tc.err, called, code, tc.wantCode)
		}
	}
}

func TestMainPKCS11Helper(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	os.Args = []string{"sandboxd", "--pkcs11-helper", "--socket", "/run/x/helper.sock"}
	orig := runPKCS11Helper
	t.Cleanup(func() { runPKCS11Helper = orig })
	origExit := osExit
	exitCode := -1
	osExit = func(code int) { exitCode = code }
	t.Cleanup(func() { osExit = origExit })

	var got []string
	runPKCS11Helper = func(args []string) error { got = args; return nil }
	main()
	if strings.Join(got, " ") != "--socket /run/x/helper.sock" || exitCode != -1 {
		t.Fatalf("helper args %v exit %d", got, exitCode)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	origStderr := os.Stderr
	os.Stderr = w
	t.Cleanup(func() { os.Stderr = origStderr })
	runPKCS11Helper = func([]string) error { return errors.New("no token") }
	main()
	_ = w.Close()
	var stderr bytes.Buffer
	_, _ = io.Copy(&stderr, r)
	if exitCode != 1 || !strings.Contains(stderr.String(), "no token") {
		t.Fatalf("helper failure: exit %d stderr %q", exitCode, stderr.String())
	}
}

// The trusted compile step dispatches to its CLI and exits 1 on failure.
func TestMainWasmPrecompile(t *testing.T) {
	origArgs := os.Args
	t.Cleanup(func() { os.Args = origArgs })
	origRun := runWasmPrecompileCLI
	t.Cleanup(func() { runWasmPrecompileCLI = origRun })
	origExit := osExit
	t.Cleanup(func() { osExit = origExit })
	for _, fail := range []bool{false, true} {
		os.Args = []string{"sandboxd", worker.PrecompileFlag, "/cache", "/m.wasm"}
		var got []string
		runWasmPrecompileCLI = func(args []string) error {
			got = args
			if fail {
				return errors.New("precompile boom")
			}
			return nil
		}
		code := -1
		osExit = func(c int) { code = c }
		main()
		if len(got) != 2 || got[0] != "/cache" || got[1] != "/m.wasm" {
			t.Fatalf("precompile args = %v", got)
		}
		if fail && code != 1 || !fail && code != -1 {
			t.Fatalf("fail=%v exit = %d", fail, code)
		}
	}
}
