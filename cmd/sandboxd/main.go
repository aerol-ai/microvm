package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/egress/gatewayd"
	"github.com/aerol-ai/microvm/internal/nodeupgrade"
	cntr "github.com/aerol-ai/microvm/internal/runtime/containerd"
	"github.com/aerol-ai/microvm/internal/runtime/firecracker"
	"github.com/aerol-ai/microvm/pkg/daemon"
	"github.com/aerol-ai/microvm/pkg/isolate"
	"github.com/aerol-ai/microvm/pkg/secrets/pkcs11"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

var (
	runDaemon              = daemon.Run
	runWasmWorkerCLI       = worker.RunCLI
	runWasmResidentHostCLI = worker.RunCLIResident
	runWasmPrecompileCLI   = worker.RunPrecompileCLI
	runIsolateJailShim     = isolate.RunJailShim
	runContextUnpack       = cntr.RunContextUnpack
	runSnapshotIOHelper    = firecracker.RunSnapshotIOHelper
	runEgressGatewayCLI    = gatewayd.RunCLI
	runPKCS11Helper        = pkcs11.RunHelper
	osExit                 = os.Exit
)

// run passes a nil provider factory, which is what makes this the open-source
// entrypoint (see the comment on main below). There is no hook to change it:
// enterprise mode gets its witness from SB_AUDIT_WITNESS_BACKEND, which
// pkg/daemon resolves, so the integration harness runs this exact binary too.
func run(ctx context.Context, logger *slog.Logger) error {
	return runDaemon(ctx, logger, nil)
}

// cmd/sandboxd is the open-source entrypoint. It passes a nil provider factory,
// so daemon.Run uses controlplane.Noop(): the daemon is PAT-only (user-token
// validation rejected, usage reporting discarded, no enforcement loop). The
// entire boot sequence lives in pkg/daemon.Run, which a managed build reuses by
// supplying a real provider factory.
func main() {
	// Checked first, and never falls through to run(): a version query on a
	// live node must not boot a second daemon on its state directory.
	if len(os.Args) >= 2 && isVersionArg(os.Args[1]) {
		if err := runVersionCLI(os.Args[2:], os.Stdout); err != nil {
			os.Stderr.WriteString("sandboxd version: " + err.Error() + "\n" + versionUsage)
			osExit(2)
		}
		return
	}

	// Node upgrader and host setup (plans/kubectl-style-cluster-ops.md
	// §6.3, §7). Like version, they never fall through to run(): each
	// stops, swaps or reconfigures the daemon from outside it.
	if len(os.Args) >= 2 && os.Args[1] == upgradeSubcommand {
		if code := runUpgradeCLI(os.Args[2:], os.Stdout, os.Stderr); code != 0 {
			osExit(code)
		}
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == hostSubcommand {
		if code := runHostCLI(os.Args[2:], os.Stdout, os.Stderr); code != 0 {
			osExit(code)
		}
		return
	}
	// Backup, restore and lost-quorum recovery (§3.1, Phase 5): the
	// node's day-2 tools. They read and write the state directory from
	// outside the daemon, so they never boot one.
	if len(os.Args) >= 2 && opsCommands[os.Args[1]] != nil {
		if code := opsCommands[os.Args[1]](os.Args[2:], os.Stdout, os.Stderr); code != 0 {
			osExit(code)
		}
		return
	}
	// One-line joins (§3.1, §4): init, join, preflight, adopt, reset and
	// join-command act on this node from outside the daemon, like upgrade.
	if len(os.Args) >= 2 && isNodeCommand(os.Args[1]) {
		if code := runNodeCLI(os.Args[1], os.Args[2:], os.Stdout, os.Stderr); code != 0 {
			osExit(code)
		}
		return
	}

	// The WASM spill root on a split Kubernetes worker (spill_root.go):
	// the chart's spill-root init container runs it before the pod's
	// other containers start.
	if len(os.Args) >= 2 && os.Args[1] == spillRootSubcommand {
		if code := runSpillRootCLI(os.Args[2:], os.Stdout, os.Stderr); code != 0 {
			osExit(code)
		}
		return
	}

	if len(os.Args) >= 2 && os.Args[1] == "--wasm-worker" {
		if err := runWasmWorkerCLI(os.Args[2:]); err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			osExit(1)
		}
		return
	}

	// A remote cell's gateway signing step (gateway_signer.go): it asks
	// the gateway's own daemon, so it never boots one.
	if len(os.Args) >= 2 && os.Args[1] == gatewaySignerSubcommand {
		if code := runGatewaySignerCLI(os.Args[2:], os.Stdout, os.Stderr); code != 0 {
			osExit(code)
		}
		return
	}
	// A remote cell node's identity floor reset (identity_floor.go): it
	// asks the node's own daemon, so it never boots one.
	if len(os.Args) >= 2 && os.Args[1] == identityFloorSubcommand {
		if code := runIdentityFloorCLI(os.Args[2:], os.Stdout, os.Stderr); code != 0 {
			osExit(code)
		}
		return
	}
	// A remote cell node's command-call gates (action_log_gate.go): it
	// asks the node's own daemon, so it never boots one.
	if len(os.Args) >= 2 && os.Args[1] == actionLogGateSubcommand {
		if code := runActionLogGateCLI(os.Args[2:], os.Stdout, os.Stderr); code != 0 {
			osExit(code)
		}
		return
	}

	// Server-key custody tool (plans/customer-key-custody.md §3). Runs
	// outside systemd and never opens the database.
	if len(os.Args) >= 2 && os.Args[1] == keySubcommand {
		if err := runKeyCLI(os.Args[2:], os.Stdout); err != nil {
			os.Stderr.WriteString("sandboxd key: " + err.Error() + "\n")
			osExit(1)
		}
		return
	}

	// PKCS#11 helper: the only process that loads the HSM vendor library
	// (plans/customer-key-custody.md §2, eng D5). Started and supervised by
	// sandboxd over a 0600 Unix socket, so a vendor crash or hang costs a
	// helper restart, never the daemon.
	if len(os.Args) >= 2 && os.Args[1] == pkcs11.HelperFlag {
		if err := runPKCS11Helper(os.Args[2:]); err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			osExit(1)
		}
		return
	}

	// Isolate jail shim: the daemon re-exec'd between fork and exec of a
	// workerd group process to chroot, drop privileges, set no_new_privs and
	// install seccomp — what os/exec cannot express (pkg/isolate/shim_linux.go).
	// Spawned only by a jailed isolate group; exits 125 on any failure so the
	// parent's "workerd exited during startup" has a cause beside it.
	if len(os.Args) >= 2 && os.Args[1] == isolate.JailShimFlag {
		if err := runIsolateJailShim(os.Args[2:]); err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			osExit(125)
		}
		return
	}

	// Trusted compile step: compiles an operator module into the shared WASM
	// compile cache that every owner's workers read (pkg/wasm/worker,
	// RunPrecompileCLI). Spawned by sandboxd only, with operator modules only.
	if len(os.Args) >= 2 && os.Args[1] == worker.PrecompileFlag {
		if err := runWasmPrecompileCLI(os.Args[2:]); err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			osExit(1)
		}
		return
	}

	// Build-context unpacker: the daemon re-exec'd as a uid with no rights to
	// unpack one image-build context tar from stdin into the folder on fd 3
	// (internal/runtime/containerd/buildkit_unpack_linux.go), so a bug in the
	// unpacking cannot write to the host as root.
	if len(os.Args) >= 2 && os.Args[1] == cntr.ContextUnpackFlag {
		if err := runContextUnpack(os.Args[2:]); err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			osExit(1)
		}
		return
	}

	// Firecracker snapshot I/O helper: the daemon re-exec'd straight into a
	// cgroup of its own to copy and hash a stop's, start's or template
	// build's files (SB_FIRECRACKER_SNAPSHOT_IO_CGROUP), so their page
	// cache is not charged to sandboxd's cgroup
	// (internal/runtime/firecracker/snapshot_io.go). Its jobs come on stdin.
	if len(os.Args) >= 2 && os.Args[1] == firecracker.SnapshotIOFlag {
		if err := runSnapshotIOHelper(os.Stdin, os.Stdout); err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			osExit(1)
		}
		return
	}

	// Resident-module host: one process compiles a module once and hosts many
	// isolated sandbox instances (plans/wasm-resident-module-host.md). Spawned
	// only when SB_WASM_RESIDENT_HOST_ENABLED routes a create here.
	if len(os.Args) >= 2 && os.Args[1] == "--wasm-resident-host" {
		if err := runWasmResidentHostCLI(os.Args[2:]); err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			osExit(1)
		}
		return
	}

	// At INFO until daemon.Run reads SB_LOG_LEVEL. The egress gateway below
	// never runs Run, so it stays at INFO: its debug lines name every
	// destination a sandbox dials, and they get their own review first.
	logger := daemon.NewLogger(os.Stdout)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// Egress gateway: its own long-lived process under its own systemd unit
	// (plans/egress-domain-filtering.md D9), so sandboxd restarts never
	// interrupt hostname-filtered egress. Same binary, new subcommand.
	if len(os.Args) >= 2 && os.Args[1] == gatewayd.Subcommand {
		if err := runEgressGatewayCLI(ctx, logger); err != nil {
			logger.Error("egress gateway exited with error", "error", err)
			osExit(1)
		}
		return
	}

	if err := run(ctx, logger); err != nil {
		logger.Error("sandboxd exited with error", "error", err)
		osExit(daemonExitCode(err))
	}
}

// exitBelowActiveVersion is the exit status of a server that refuses to
// start because its build is below the cluster's active version
// (cluster.ErrBelowActiveVersion). Starting the same build again cannot
// help, so the systemd units install.sh writes do not restart sandboxd
// after it (RestartPreventExitStatus), and the healthcheck timer leaves it
// stopped. 78 is EX_CONFIG: the install, not the daemon, is wrong. The
// node tools read it back from systemd (nodeupgrade.RefusedBelowActiveVersion)
// to say why sandboxd never answered.
const exitBelowActiveVersion = nodeupgrade.ExitBelowActiveVersion

// daemonExitCode is the exit status for an error the daemon returned.
func daemonExitCode(err error) int {
	if errors.Is(err, cluster.ErrBelowActiveVersion) {
		return exitBelowActiveVersion
	}
	return 1
}

// isDaemonArgv reports whether a sandboxd command line runs the daemon:
// main falls through to run() for any first argument none of its branches
// takes. nodeops.PodHost uses it to find a live daemon in a server pod
// (C22), so a daemon started with a flag still counts. A subcommand added
// to main but not here reads as the daemon, and the day-2 tools then refuse
// rather than race it; TestIsDaemonArgv lists every branch.
func isDaemonArgv(argv []string) bool {
	if len(argv) < 2 {
		return true
	}
	switch a := argv[1]; {
	case isVersionArg(a), isNodeCommand(a),
		a == upgradeSubcommand, a == hostSubcommand, a == keySubcommand,
		a == backupSubcommand, a == backupPushSubcommand, a == restoreSubcommand, a == recoverQuorumSubcommand,
		a == stateSummarySubcommand, a == sealedCheckSubcommand,
		a == gatewaySignerSubcommand, a == identityFloorSubcommand, a == actionLogGateSubcommand, a == spillRootSubcommand,
		a == "--wasm-worker", a == "--wasm-resident-host", a == worker.PrecompileFlag, a == pkcs11.HelperFlag,
		a == isolate.JailShimFlag, a == cntr.ContextUnpackFlag, a == gatewayd.Subcommand,
		a == firecracker.SnapshotIOFlag:
		return false
	}
	return true
}
