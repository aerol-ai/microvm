package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"filippo.io/age"

	"github.com/aerol-ai/microvm/internal/nodeops"
	"github.com/aerol-ai/microvm/internal/version"
	"github.com/aerol-ai/microvm/pkg/backupcrypt"
	"github.com/aerol-ai/microvm/pkg/restorewire"
)

// `sandboxd backup`, `restore` and `recover-quorum` are the node's day-2
// tools (plans/kubectl-style-cluster-ops.md §3.1, Phase 5): they replace
// scripts/sandboxd-backup.sh, sandboxd-restore.sh and
// raft-lost-quorum-recover.sh, which now only call them. The work lives in
// internal/nodeops; this file is the command line. Like upgrade, none of
// them falls through to the daemon boot.
const (
	backupSubcommand        = "backup"
	restoreSubcommand       = "restore"
	recoverQuorumSubcommand = "recover-quorum"
)

// Each usage starts with "usage: sandboxd <command>": the wrapper scripts
// look for that text in the installed binary before they run it, because a
// sandboxd from before the command would boot a second daemon instead.
const backupUsage = `usage: sandboxd backup --output <file.tar.gz> [--stop] [--with-node-tls]
                       [--config-dir <dir>] [--state-db <path>] [--raft-dir <dir>]
                       [--key-file <path>] [--key-ring <path>] [--wrapped-key <path>]

Writes this node's database, Raft data, config directory (/etc/sandboxd) and
server key to one gzipped tar, mode 0600. The database is copied with VACUUM
INTO, so a backup taken while sandboxd runs is consistent. With key custody
"wrapped" the archive carries the wrapped key and no plaintext key line;
otherwise it carries the plaintext key file and ring, so store it as a
secret. Every path defaults to what this node's env files say. Run as root.

  --output <file>     the archive to write (required); replaced in one rename
  --stop              stop sandboxd for the copy and start it again after, so
                      the Raft files are copied at rest
  --with-node-tls     also take this node's certificate and private key from
                      SB_CLUSTER_TLS_DIR (on Kubernetes, the node's cert
                      Secret), which a new cell started from this backup
                      needs; keep the archive encrypted
  --config-dir <dir>  the config directory to read and back up (default /etc/sandboxd)
  --state-db, --raft-dir, --key-file, --key-ring, --wrapped-key
                      override a source path

Exit status: 0 on success, 1 when the backup failed, 2 for a usage error.
`

const restoreUsage = `usage: sandboxd restore --input <file.tar.gz> --force [--target-root <dir>] [--start] [--sha256 <hex>]
                        [--identity <key>]... [--report-file <path>]
       sandboxd restore --bootstrap --input <file.tar.gz> --sha256 <hex> --cluster-id <id>
                        --node-id <id> [--advertise <host>] [--node-tls <dir>] [--target-root <dir>]
                        [--identity <key>]... [--report-file <path>]

Restores an archive from sandboxd backup (or sandboxd-backup.sh). The
database, its WAL, the Raft directory and the server-key files it replaces
are moved aside as <name>.pre-restore-<time>, never deleted; config files are
overwritten. The whole archive is checked before anything changes. Into /
it refuses while sandboxd runs. Run as root.

  --input <file>        the archive (required)
  --force               required: confirms this is the node to overwrite
  --target-root <dir>   restore under <dir> instead of / (default /)
  --start               start sandboxd afterwards and wait for /health; refused
                        in a Kubernetes pod, where leaving maintenance mode
                        starts it
  --health-timeout <d>  how long --start waits (default 2m)
  --identity <key>      a key that opens an encrypted backup (SB_BACKUP_RECIPIENTS):
                        an age key file from age-keygen (AGE-SECRET-KEY-PQ-1...
                        or AGE-SECRET-KEY-1...), or awskms:<key ARN> for the
                        operator's AWS KMS key, opened with this
                        machine's AWS credentials. Repeat it to try several.
                        A plain backup needs none; with a key, a plain file
                        is refused
  --sha256 <hex>        the archive's SHA-256: the copy must match it. A
                        decrypted copy of an encrypted backup (aerolvm backup
                        decrypt) restores only with it: the SHA-256 the
                        decrypt printed, also in <output>.sha256
  --report-file <path>  also write the run's last line to <path>: "sandboxd
                        restore: ok", the refusal or the error, at most 4096
                        bytes, even when the run fails (a pod's
                        /dev/termination-log)

With --bootstrap it starts a new cell from its server's backup, onto an
empty disk: it checks the archive, restores it, rewrites the address lines
for --advertise, and makes this server the only voter (peers.json), so the
cell starts with a new generation id. Every check runs before the first
write. Until it ends, sandboxd refuses to start on this disk.

  --sha256 <hex>        the archive's SHA-256 (required)
  --cluster-id <id>     the cell's cluster id, sha256:<hex> (required); a
                        backup of another cell is refused
  --node-id <id>        this server's ID (required); the backup must be its own
  --advertise <host>    this server's address in the new cell; required in a
                        pod the Kubernetes operator made, as
                        <node-id>.<cluster>-servers.<namespace>.svc
  --node-tls <dir>      the node's cert Secret (ca.crt, node.crt, node.key);
                        the backup's node-tls/ must hold the same files. A
                        backup with none (an online backup) takes the folder
                        if it is this node's certificate from the cell's CA,
                        on its key

Exit status: 0 on success, 1 when the restore failed, 2 for a usage error,
3 when --bootstrap refused the input: the last line is then
"sandboxd restore: refused (<Code>): <why>".
`

const recoverQuorumUsage = `usage: sandboxd recover-quorum [--node-id <id>] [--raft-address <host:port>] [--start]
                               [--force] [--no-backup] [--backup-output <file>]
       sandboxd recover-quorum --rejoin [--peers <host:port>[,...]] [--start]

Last resort for a cluster that lost most of its servers for good
(setup/runbooks/lost-quorum-recovery.md). On the one surviving server you
chose, with sandboxd stopped on every survivor, it backs the node up and
writes peers.json, which makes this server the only voter when sandboxd
starts. Entries only this server had become committed. Run as root.

  --node-id <id>          this node's ID (default SB_NODE_ID)
  --raft-address <addr>   the Raft address other servers dial (default
                          SB_RAFT_ADVERTISE_ADDR)
  --raft-dir <dir>        the Raft data directory (default SB_RAFT_DATA_DIR)
  --force                 overwrite an existing peers.json
  --no-backup             skip the backup taken first
  --backup-output <file>  where that backup goes (default
                          <state dir>/backups/pre-recover-quorum-<host>-<time>.tar.gz)
  --start                 start sandboxd and wait until the recovery is applied;
                          refused in a Kubernetes pod, where leaving maintenance
                          mode starts it
  --timeout <d>           how long --start waits (default 3m)
  --rejoin                on each other server, once the survivor leads: move
                          the stale Raft directory aside so the server rejoins
                          as a new voter
  --peers <addrs>         with --rejoin: the gossip address (host:port) of a
                          server of the cell that leads now; written into
                          cluster.env as SB_BOOTSTRAP_PEERS. Needed on the seed
                          (SB_CLUSTER_BOOTSTRAP=true), where it also turns the
                          seed flag off
  --config-dir <dir>      where sandboxd.env and cluster.env are (default /etc/sandboxd)

Exit status: 0 on success, 1 when it failed, 2 for a usage error.
`

// newOpsHost is the machine the commands act on; tests replace it. A
// Kubernetes server pod in maintenance mode has no systemd, so there the
// tools look for the daemon's process and leave stop and start to the
// operator (C22, nodeops.PodHost).
var newOpsHost = func() nodeops.Host { return opsHostFor(nodeops.InPod()) }

func opsHostFor(inPod bool) nodeops.Host {
	if inPod {
		h := nodeops.NewPodHost()
		h.IsDaemon = isDaemonArgv
		return h
	}
	return newUpgradeHost()
}

// opsFlags is a flag set that reads --help itself and keeps quiet.
func opsFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// parseOps parses args and reports the exit status for a help or usage
// error; ok means go on.
func parseOps(fs *flag.FlagSet, args []string, usage string, stdout, stderr io.Writer) (code int, ok bool) {
	code, ok, _ = parseOpsLine(fs, args, usage, stdout, stderr)
	return code, ok
}

// parseOpsLine is parseOps that also returns a usage error's first line,
// for a --report-file; it is "" for --help.
func parseOpsLine(fs *flag.FlagSet, args []string, usage string, stdout, stderr io.Writer) (code int, ok bool, line string) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return 0, false, ""
		}
		line = fmt.Sprintf("%s: %v", fs.Name(), err)
		fmt.Fprintf(stderr, "%s\n%s", line, usage)
		return 2, false, line
	}
	if fs.NArg() > 0 {
		line = fmt.Sprintf("%s: unexpected argument %q", fs.Name(), fs.Arg(0))
		fmt.Fprintf(stderr, "%s\n%s", line, usage)
		return 2, false, line
	}
	return 0, true, ""
}

// opsUsageReport ends a command that a usage error stopped: its report is
// that error's line. --help writes no report.
func opsUsageReport(rep *reportFile, args []string, code int, line string, stderr io.Writer, name string) int {
	if line == "" {
		return code
	}
	if rep.path == "" {
		rep.path = reportPathIn(args)
	}
	rep.line(line)
	return rep.finish(code, name, stderr)
}

// opsExit turns a command's error into its exit status.
func opsExit(name string, err error, usage string, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	if errors.Is(err, nodeops.ErrUsage) {
		fmt.Fprintf(stderr, "%s: %v\n%s", name, err, usage)
		return 2
	}
	fmt.Fprintf(stderr, "%s: %v\n", name, err)
	return 1
}

func runBackupCLI(args []string, stdout, stderr io.Writer) int {
	var o nodeops.BackupOptions
	fs := opsFlags("sandboxd backup")
	fs.StringVar(&o.Output, "output", "", "")
	fs.BoolVar(&o.Stop, "stop", false, "")
	fs.StringVar(&o.ConfigDir, "config-dir", "", "")
	fs.StringVar(&o.StateDB, "state-db", "", "")
	fs.StringVar(&o.RaftDir, "raft-dir", "", "")
	fs.StringVar(&o.KeyFile, "key-file", "", "")
	fs.StringVar(&o.KeyRing, "key-ring", "", "")
	fs.StringVar(&o.WrappedKey, "wrapped-key", "", "")
	fs.BoolVar(&o.WithNodeTLS, "with-node-tls", false, "")
	if code, ok := parseOps(fs, args, backupUsage, stdout, stderr); !ok {
		return code
	}
	o.Host, o.Out, o.Version = newOpsHost(), stdout, version.Version
	ctx, cancel := upgradeSignalContext()
	defer cancel()
	_, err := nodeops.Backup(ctx, o)
	return opsExit("sandboxd backup", err, backupUsage, stderr)
}

// exitRefused is `sandboxd restore --bootstrap` refusing its input: the
// operator reads the code from the last line (pkg/restorewire).
const exitRefused = restorewire.ExitRefused

func runRestoreCLI(args []string, stdout, stderr io.Writer) int {
	var o nodeops.RestoreOptions
	var b nodeops.BootstrapOptions
	var bootstrap bool
	var rep reportFile
	var identities stringList
	fs := opsFlags("sandboxd restore")
	fs.Var(&identities, "identity", "")
	fs.StringVar(&o.Input, "input", "", "")
	fs.StringVar(&o.TargetRoot, "target-root", "/", "")
	fs.BoolVar(&o.Force, "force", false, "")
	fs.BoolVar(&o.Start, "start", false, "")
	fs.DurationVar(&o.HealthTimeout, "health-timeout", 0, "")
	fs.BoolVar(&bootstrap, "bootstrap", false, "")
	fs.StringVar(&b.SHA256, "sha256", "", "")
	fs.StringVar(&b.ClusterID, "cluster-id", "", "")
	fs.StringVar(&b.NodeID, "node-id", "", "")
	fs.StringVar(&b.Advertise, "advertise", "", "")
	fs.StringVar(&b.NodeTLS, "node-tls", "", "")
	fs.StringVar(&rep.path, "report-file", "", "")
	if code, ok, line := parseOpsLine(fs, args, restoreUsage, stdout, stderr); !ok {
		return opsUsageReport(&rep, args, code, line, stderr, "sandboxd restore")
	}
	// The report is the run's last line: ok, the refusal, or the error.
	done := func(code int, err error) int {
		switch {
		case code == 0:
			fmt.Fprintln(stdout, restoreOK)
			rep.line(restoreOK)
		case err != nil:
			rep.line("sandboxd restore: " + err.Error())
		}
		return rep.finish(code, "sandboxd restore", stderr)
	}
	usage := func(msg string) int {
		fmt.Fprintf(stderr, "sandboxd restore: %s\n%s", msg, restoreUsage)
		return done(2, errors.New(msg))
	}
	ctx, cancel := upgradeSignalContext()
	defer cancel()
	ids, err := restoreIdentities(ctx, identities)
	if err != nil {
		return usage(err.Error())
	}
	o.Identities, b.Identities = ids, ids
	if !bootstrap {
		if b.ClusterID != "" || b.NodeID != "" || b.Advertise != "" || b.NodeTLS != "" {
			return usage("--cluster-id, --node-id, --advertise and --node-tls go with --bootstrap")
		}
		o.SHA256 = b.SHA256
		o.Host, o.Out, o.Err = newOpsHost(), stdout, stderr
		_, err = nodeops.Restore(ctx, o)
		return done(opsExit("sandboxd restore", err, restoreUsage, stderr), err)
	}
	if o.Start || o.HealthTimeout != 0 || o.Force {
		// A bootstrap's disk is new by its own check, and the pod's next
		// container starts sandboxd.
		return usage("--force, --start and --health-timeout do not go with --bootstrap")
	}
	b.Input, b.TargetRoot, b.Version = o.Input, o.TargetRoot, version.Version
	b.Host, b.Out, b.Err = newOpsHost(), stdout, stderr
	b.VerifyKey = func(_ context.Context, configDir string) error {
		return runKeyCLI([]string{"verify", "--env-file", filepath.Join(configDir, "sandboxd.env"),
			"--env-file", filepath.Join(configDir, "cluster.env")}, stdout)
	}
	_, err = nodeops.BootstrapFromBackup(ctx, b)
	var refused *nodeops.RefusalError
	if errors.As(err, &refused) {
		line := restorewire.Line(refused.Code, refused.Msg)
		fmt.Fprintln(stderr, line)
		rep.line(line)
		return rep.finish(exitRefused, "sandboxd restore", stderr)
	}
	return done(opsExit("sandboxd restore", err, restoreUsage, stderr), err)
}

// restoreOK is a restore's last line when it succeeds, and its report.
const restoreOK = "sandboxd restore: ok"

func runRecoverQuorumCLI(args []string, stdout, stderr io.Writer) int {
	var o nodeops.QuorumOptions
	fs := opsFlags("sandboxd recover-quorum")
	fs.StringVar(&o.ConfigDir, "config-dir", "", "")
	fs.StringVar(&o.RaftDir, "raft-dir", "", "")
	fs.StringVar(&o.NodeID, "node-id", "", "")
	fs.StringVar(&o.RaftAddress, "raft-address", "", "")
	fs.BoolVar(&o.Force, "force", false, "")
	fs.BoolVar(&o.Rejoin, "rejoin", false, "")
	fs.StringVar(&o.Peers, "peers", "", "")
	fs.BoolVar(&o.NoBackup, "no-backup", false, "")
	fs.StringVar(&o.BackupOutput, "backup-output", "", "")
	fs.BoolVar(&o.Start, "start", false, "")
	fs.DurationVar(&o.Timeout, "timeout", 0, "")
	if code, ok := parseOps(fs, args, recoverQuorumUsage, stdout, stderr); !ok {
		return code
	}
	o.Host, o.Out, o.Version = newOpsHost(), stdout, version.Version
	ctx, cancel := upgradeSignalContext()
	defer cancel()
	_, err := nodeops.RecoverQuorum(ctx, o)
	return opsExit("sandboxd recover-quorum", err, recoverQuorumUsage, stderr)
}

// opsCommands maps each subcommand to its runner, for main.
var opsCommands = map[string]func(args []string, stdout, stderr io.Writer) int{
	backupSubcommand:        runBackupCLI,
	backupPushSubcommand:    runBackupPushCLI,
	restoreSubcommand:       runRestoreCLI,
	recoverQuorumSubcommand: runRecoverQuorumCLI,
	stateSummarySubcommand:  runStateSummaryCLI,
	sealedCheckSubcommand:   runSealedCheckCLI,
}

// restoreIdentities reads each --identity (backupcrypt.ParseIdentity).
// A KMS key is only a name here: its AWS client is made at the first open.
func restoreIdentities(ctx context.Context, specs []string) ([]age.Identity, error) {
	var ids []age.Identity
	for _, s := range specs {
		got, err := backupcrypt.ParseIdentity(ctx, s)
		if err != nil {
			return nil, fmt.Errorf("--identity: %w", err)
		}
		ids = append(ids, got...)
	}
	return ids, nil
}
