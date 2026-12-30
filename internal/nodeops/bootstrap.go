package nodeops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/raftlogdir"
	"github.com/aerol-ai/microvm/pkg/backupcrypt"
	"github.com/aerol-ai/microvm/pkg/release"
	"github.com/aerol-ai/microvm/pkg/restorewire"
)

// BootstrapMarker is the file `sandboxd restore --bootstrap` keeps in the
// state folder while it works. sandboxd refuses to start while it is
// there (BootstrapInProgress), so it never starts on half a restore, and
// the next run knows the disk is its own unfinished work.
const BootstrapMarker = "restore-in-progress"

// The marker's lines after its time. The archive's SHA-256 tells a run
// again that it is the same run; the folder the Raft log moves into tells
// it which files there are its own (moveWAL).
const (
	markSHAKey = "sha256="
	markWALKey = "wal_dir="
)

// unfinished is what the marker of a run that did not finish says.
type unfinished struct{ sha, walDir string }

func readMarker(p string) (unfinished, error) {
	raw, err := readBounded(p, 4096)
	if err != nil {
		return unfinished{}, err
	}
	var m unfinished
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, markSHAKey); ok {
			m.sha = v
		} else if v, ok := strings.CutPrefix(line, markWALKey); ok {
			m.walDir = v
		}
	}
	return m, nil
}

// The refusal codes of BootstrapFromBackup. A refusal leaves the target as
// it was: every check runs before the first write. The operator reads the
// code from the restore pod's last line (RefusalError), so the names live
// in pkg/restorewire, the contract with it.
const (
	RefusedChecksum        = restorewire.Checksum
	RefusedTargetNotEmpty  = restorewire.TargetNotEmpty
	RefusedBadArchive      = restorewire.BadArchive
	RefusedNoClusterID     = restorewire.NoClusterID
	RefusedClusterID       = restorewire.ClusterID
	RefusedNodeID          = restorewire.NodeID
	RefusedNotAServer      = restorewire.NotAServer
	RefusedBackupTooNew    = restorewire.BackupTooNew
	RefusedNoNodeTLS       = restorewire.NoNodeTLS
	RefusedNodeTLSMismatch = restorewire.NodeTLSMismatch
	// RefusedLayout: this node's sandboxd opens its database or Raft log
	// somewhere else than the backup's node did (runningPlaces).
	RefusedLayout = restorewire.Layout
	// RefusedWALDirUnusable: this environment's SB_RAFT_WAL_DIR cannot take
	// the log: not an absolute path, in /var/lib/sandboxd or holding it, a
	// link, not a folder, or a folder whose parent is missing (the log
	// volume is not mounted here). The fix is the setting or the mount.
	RefusedWALDirUnusable = restorewire.WALDirUnusable
	// RefusedWALDirNotEmpty: that folder holds something this bootstrap did
	// not write. The fix is to empty it.
	RefusedWALDirNotEmpty = restorewire.WALDirNotEmpty
	// RefusedArchiveChanged: a run that did not finish on this disk restored
	// another archive, or its marker names none. The fix is that archive, or
	// a new disk.
	RefusedArchiveChanged = restorewire.ArchiveChanged
	// RefusedNoSpace: the target disk has no room for the one copy of the
	// archive the bootstrap reads (copyArchive), or then for the files it
	// restores (roomToRestore). The fix is room.
	RefusedNoSpace = restorewire.NoSpace
	// RefusedCopyNotPrivate: the folder for that copy is not this user's
	// alone (errNotPrivate), mostly a file system with no POSIX owners or
	// modes. The fix is a disk with a POSIX file system.
	RefusedCopyNotPrivate = restorewire.CopyNotPrivate
	// RefusedNoAdvertise: a run in a pod the Kubernetes operator made had
	// no --advertise (noAdvertiseInPod). The fix is the flag.
	RefusedNoAdvertise = restorewire.NoAdvertise
	// RefusedNoBackupKey: the archive is encrypted (#2667) and no identity
	// opens it. The fix is a recipient's key: --identity.
	RefusedNoBackupKey = restorewire.NoBackupKey
)

// refusalCodes are every code above, which the runbook lists with its fix
// (TestRunbookListsEveryRefusal).
var refusalCodes = restorewire.Codes

// RefusalError is a refusal with its code. Its message names the fix and
// never holds key bytes: the operator copies it into the AerolCluster's
// status, which more people read than the backup.
type RefusalError struct{ Code, Msg string }

func (e *RefusalError) Error() string { return e.Msg }

func refuse(code, format string, args ...any) error {
	return &RefusalError{Code: code, Msg: fmt.Sprintf(format, args...)}
}

// noAdvertiseInPod refuses a run with no --advertise in a pod the
// Kubernetes operator made. There the setup container writes a new
// /etc/sandboxd for each pod, so the restored env files never reach
// sandboxd, and peers.json is the one place the new address lands: without
// the flag it keeps the old cell's server 0 address. The leader skips
// itself when it reconciles voters, so that entry stays wrong until the
// first leadership move (#2202).
//
// The key is SB_UPGRADE_DRIVER=operator, which the operator sets on every
// pod it makes, the restore pod too. KUBERNETES_SERVICE_HOST is not: it is
// in every pod, and a run in a pod made by hand, or on a machine, keeps
// its env files and may keep the old address on purpose.
func noAdvertiseInPod(o BootstrapOptions) error {
	if o.Advertise != "" || strings.TrimSpace(o.getenv("SB_UPGRADE_DRIVER")) != config.UpgradeDriverOperator {
		return nil
	}
	return refuse(RefusedNoAdvertise, "this pod was made by the Kubernetes operator (SB_UPGRADE_DRIVER=%s), and its sandboxd reads the new address only from peers.json: give --advertise <node-id>.<cluster>-servers.<namespace>.svc, server 0's DNS name in the new cell", config.UpgradeDriverOperator)
}

// BootstrapOptions is one `sandboxd restore --bootstrap`: server 0 of a new
// cell starts from a backup of the cell's server 0 (plan Phase 7 item 6).
type BootstrapOptions struct {
	Input string
	// SHA256 is the archive's, as the fleet manager recorded it (hex). For
	// an encrypted archive it is the SHA-256 of the encrypted file.
	SHA256 string
	// Identities open an encrypted archive (RestoreOptions.Identities).
	Identities []age.Identity
	// ClusterID is the cell's ("sha256:<hex>", cluster.CACertHash). The
	// archive's must be the same: a wrong file never lands.
	ClusterID string
	// NodeID is this server's; the archive must be its backup.
	NodeID string
	// Advertise is this server's address in the new cell. The address
	// lines of the restored env files that named the old one are
	// rewritten to it; empty keeps them.
	Advertise string
	// NodeTLS, when set, is a folder holding the node's cert Secret as the
	// operator mounts it (ca.crt, node.crt, node.key). The archive's
	// node-tls/ must be the same files, so the Secret the operator writes
	// next is this backup's. An archive with no node-tls/ (every online
	// backup) has the folder checked on its own (checkNodeTLS).
	NodeTLS    string
	TargetRoot string
	// Version is this binary's: an archive from a newer one is refused.
	Version string
	// VerifyKey checks a wrapped server key against the key store
	// (`sandboxd key verify`), with the restored config folder. It runs
	// only when the archive's custody is wrapped.
	VerifyKey func(ctx context.Context, configDir string) error
	Host      Host
	Out       io.Writer
	Err       io.Writer

	now      func() time.Time
	liveRoot string
	// getenv is RestoreOptions.getenv: this process's environment, which on
	// a server pod is the one sandboxd starts with.
	getenv func(string) string
	// stop, when set, runs after each step with its name; an error ends
	// the run there, as a crash would (tests).
	stop func(step string) error
	// euid and chown are RestoreOptions': as root, the log's copy and its
	// record get the owner of what they replace.
	euid  func() int
	chown func(path string, uid, gid int) error
	// note, when set, sees each sync, rename and remove of the log's move,
	// in order: a test checks that nothing is relied on before it is on the
	// disk.
	note func(op, path string)
	// freeSpace is the bytes free for this user in the file system of dir
	// (statfs); tests replace it.
	freeSpace func(dir string) (uint64, error)
}

// BootstrapResult says what a bootstrap wrote.
type BootstrapResult struct {
	PeersFile   string
	RaftAddress string
	// Rehomed lists the env keys written again for Advertise, and
	// SB_BOOTSTRAP_PEERS when it was dropped.
	Rehomed []string
	// Forgot lists the gossip caches removed from the Raft folder.
	Forgot []string
	// RaftWALDir is the folder the log was moved to (SB_RAFT_WAL_DIR), ""
	// when it stayed in the Raft folder.
	RaftWALDir string
}

// oldGossipCaches are the files in the Raft folder where a server
// remembers other members' gossip addresses (internal/cluster
// gossipPeerCacheFile and gossipMemberCacheFile).
var oldGossipCaches = []string{"gossip-peers.json", "gossip-members.json"}

var sha256Hex = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// BootstrapFromBackup restores a server's backup onto an empty disk and
// makes it the only voter: `sandboxd restore` and `sandboxd recover-quorum`
// in one step, for a cell that starts again from its backup. In order:
//
//  0. no sandboxd running on this machine (step 8 needs it stopped too),
//  1. the archive copied once onto the target disk (copyArchive), and
//     the copy's SHA-256, 2. the copy: readable, a server's with its
//     database, this node's, this cell's, not newer than this binary, its
//     database and Raft log in places a restore writes (places), and its
//     node-tls/ the given Secret's, or that Secret this node's own
//     certificate from the cell's CA when the archive has none
//     (checkNodeTLS), 3. an empty target there (or this
//     command's own unfinished run, of this archive), and the folder this environment's
//     SB_RAFT_WAL_DIR names, if any, empty too (walMove.check), and room on
//     each disk for the files the restore writes (roomToRestore). None of
//     these writes but the copy, which goes when the run ends.
//  4. BootstrapMarker, 5. the restore, 5b. the log moved into
//     SB_RAFT_WAL_DIR (moveWAL), 6. the address lines, 7. a wrapped key
//     opened through the key store, 8. peers.json with this node alone,
//     and 9. the marker removed.
//
// The marker, the Raft folder and peers.json are where the restored node
// reads them: the backed-up node's own places, which on a Kubernetes server
// pod are /var/lib/sandboxd/db and /var/lib/sandboxd/db/raft.
//
// A run stopped after step 4 runs again from the top with the same inputs:
// the restore moves its own partial files aside, as any restore does. With
// another archive it is refused (RefusedArchiveChanged).
func BootstrapFromBackup(ctx context.Context, o BootstrapOptions) (BootstrapResult, error) {
	o.defaults()
	var res BootstrapResult
	switch {
	case o.Input == "":
		return res, usageErr("--input is required")
	case !sha256Hex.MatchString(o.SHA256):
		return res, usageErr("--sha256 must be the archive's SHA-256, 64 hex characters")
	case !strings.HasPrefix(o.ClusterID, "sha256:") || !sha256Hex.MatchString(strings.TrimPrefix(o.ClusterID, "sha256:")):
		return res, usageErr("--cluster-id must be sha256:<64 hex>, the cell's cluster id")
	case !nodeIDPattern.MatchString(o.NodeID):
		return res, usageErr("--node-id %q is not a node ID", o.NodeID)
	case o.Advertise != "" && !advertiseHost(o.Advertise):
		return res, usageErr("--advertise %q must be a host name or an IP address, with no port", o.Advertise)
	}
	if err := noAdvertiseInPod(o); err != nil {
		return res, err
	}
	root, err := filepath.Abs(o.TargetRoot)
	if err != nil {
		return res, err
	}
	lib := filepath.Join(root, filepath.FromSlash(archiveLib))

	// 0. Step 8 (RecoverQuorum) refuses while sandboxd runs on this
	// machine, whatever the target, so a run now would write everything
	// and then stop half done. It is refused here, before the copy, which
	// could also take a running node's disk to its last free byte. A plain
	// error, as the plain restore's (Restore): the operator's restore pod
	// never runs the daemon, so no code is needed for it.
	if o.Host != nil && o.Host.UnitActive(ctx, sandboxdUnit) {
		return res, fmt.Errorf("sandboxd is running on this machine; stop it first (%s): a bootstrap writes the Raft configuration that sandboxd reads when it starts", stopHint(o.Host))
	}

	// 1-3: read only, but for the archive's one copy, which goes when the
	// run ends, whatever the end (copyArchive). Everything below reads the
	// copy, never o.Input again: the SHA-256 checked is the SHA-256 of the
	// bytes scanned and restored.
	in, err := copyArchive(o.Input, lib, o.freeSpace)
	var full *errNoSpace
	var shared *errNotPrivate
	switch {
	case errors.As(err, &full):
		return res, refuse(RefusedNoSpace, "%v", full)
	case errors.As(err, &shared):
		return res, refuse(RefusedCopyNotPrivate, "%v", shared)
	case err != nil:
		return res, fmt.Errorf("backup archive: %w", err)
	}
	defer in.close()
	sum := in.sum
	if !strings.EqualFold(sum, o.SHA256) {
		return res, refuse(RefusedChecksum, "the archive's SHA-256 is %s, not %s: a damaged or wrong file; fetch the backup again", sum, strings.ToLower(o.SHA256))
	}
	if err := o.stop("copied"); err != nil {
		return res, err
	}
	// The cell the restore names is the only one a KMS stanza may be for:
	// anyone who may encrypt with the operator key for another cell, or
	// who holds a recipient's public key, can make a file that opens.
	backupcrypt.PinCell(o.Identities, o.ClusterID)
	plain, format, err := in.open(o.Identities)
	switch {
	case errors.Is(err, backupcrypt.ErrOtherCell):
		return res, refuse(RefusedClusterID, "%s: %v", filepath.Base(o.Input), err)
	case err != nil && format == backupcrypt.FormatAge:
		// The SHA-256 matched, so this is the backup the job wrote: what
		// is missing is a key that opens it, not another file.
		return res, refuse(RefusedNoBackupKey, "%s is encrypted, and it did not open: %v. Give the key of one of its recipients with --identity (an age key file, or awskms:<key ARN>)", filepath.Base(o.Input), err)
	case err != nil:
		return res, refuse(RefusedBadArchive, "%s is not a usable backup: %v", filepath.Base(o.Input), err)
	}
	idx, err := scanArchive(plain)
	if err == nil {
		err = checkEncryptedFor(idx, format, true)
	}
	if err != nil {
		return res, refuse(RefusedBadArchive, "%s is not a usable backup: %v", filepath.Base(o.Input), err)
	}
	a, err := o.checkArchive(idx, root == o.liveRoot)
	if err != nil {
		return res, err
	}
	// The marker goes in the database's folder, where sandboxd looks for it
	// (pkg/daemon reads the folder of SB_DB_PATH).
	state := filepath.Join(root, filepath.FromSlash(path.Dir(a.db)))
	raftDir := filepath.Join(root, filepath.FromSlash(a.raft))
	marker := filepath.Join(state, BootstrapMarker)
	var before unfinished
	if exists(marker) {
		// Another archive over the stopped run's partial files would work
		// (the restore sets them aside), but nothing would tell the operator
		// that two backups met on this disk. A marker that names no archive
		// proves nothing, so it is refused too: no release wrote one.
		if before, err = readMarker(marker); err != nil {
			return res, fmt.Errorf("read the marker of the run that did not finish: %w", err)
		}
		switch {
		case before.sha == "":
			return res, refuse(RefusedArchiveChanged, "%s names no archive, so the bootstrap that did not finish on this disk may have restored another one; this one's SHA-256 is %s: clear the half-done bootstrap first (runbook: Start over with another backup)", marker, sum)
		case before.sha != sum:
			return res, refuse(RefusedArchiveChanged, "the bootstrap that did not finish on this disk restored the archive with SHA-256 %s; this one's is %s: run again with that archive, or clear the half-done bootstrap first (runbook: Start over with another backup)", before.sha, sum)
		}
	} else if used := targetInUse(root, a); used != "" {
		return res, refuse(RefusedTargetNotEmpty, "%s exists: a bootstrap restores only onto an empty disk; use a new disk, or `sandboxd restore` to restore a node in place", used)
	}
	// The log's own volume, checked here too. The marker names it, so a
	// run after a crash knows which files there are its own (moveWAL).
	wal, err := o.walTarget(idx, a, root == o.liveRoot)
	if err != nil {
		return res, err
	}
	if wal.dir != "" {
		if err := wal.check(root, before.walDir == wal.dir); err != nil {
			return res, err
		}
	}
	// A copy the stopped run made where this run does not move the log is
	// never opened (raftlogdir.Resolve opens the recorded folder, or the
	// Raft folder's own), but it holds the cell's log, so the operator hears
	// of it whatever the reason: another SB_RAFT_WAL_DIR, or none.
	if before.walDir != "" && before.walDir != wal.target() {
		now := "SB_RAFT_WAL_DIR is now " + wal.target()
		if wal.target() == "" {
			now = "this run leaves the log in " + filepath.Join(raftDir, raftlogdir.DefaultName)
		}
		fmt.Fprintf(o.Err, "WARNING: the run that did not finish copied the Raft log into %s; %s, so that copy is not used: empty %s by hand\n", before.walDir, now, before.walDir)
	}
	// Room for what the restore writes, now: past the marker a full disk
	// stops the run half done, and a run again stops there again.
	if err := roomToRestore(root, idx.sizes, o.freeSpace); errors.As(err, &full) {
		return res, refuse(RefusedNoSpace, "%v", full)
	} else if err != nil {
		return res, err
	}
	if err := o.stop("checked"); err != nil {
		return res, err
	}

	// 4: from here on, sandboxd will not start until step 9. The marker's
	// folder is made as the restore makes the database's (openParent): in
	// privilege mode split, a folder below the data folder is 0700.
	mk := &restorer{o: &RestoreOptions{}, root: root, split: a.node.Split, agent: agentTrees(a.node)}
	dir, _, err := mk.openParent(a.db)
	if err != nil {
		return res, err
	}
	_ = unix.Close(dir)
	mark := o.now().UTC().Format(time.RFC3339) + "\n" + markSHAKey + sum + "\n"
	if wal.target() != "" {
		mark += markWALKey + wal.target() + "\n"
	}
	if err := writeFileAtomic(marker, []byte(mark), 0o600); err != nil {
		return res, err
	}
	if err := o.stop("marked"); err != nil {
		return res, err
	}

	// 5. The Raft configuration the restore reports on is the backup's,
	// which peers.json replaces below, so its report would mislead.
	if _, err := Restore(ctx, RestoreOptions{Input: o.Input, archive: in, Identities: o.Identities, SHA256: o.SHA256, TargetRoot: root, Force: true, Host: o.Host,
		Out: o.Out, Err: o.Err, now: o.now, liveRoot: o.liveRoot, getenv: o.getenv, noGenerationReport: true,
		walMoved: wal.target() != "", freeSpace: o.freeSpace}); err != nil {
		return res, err
	}
	if err := o.stop("restored"); err != nil {
		return res, err
	}

	// 5b. The marker stays through all of it: until the record is written,
	// the log has no name sandboxd would open.
	if wal.target() != "" {
		if err := o.moveWAL(root, raftDir, wal); err != nil {
			return res, fmt.Errorf("move the Raft log to SB_RAFT_WAL_DIR=%s: %w; run the restore again", wal.dir, err)
		}
		res.RaftWALDir = wal.dir
		fmt.Fprintf(o.Out, "moved the Raft log to %s (SB_RAFT_WAL_DIR) and recorded it in %s\n", wal.dir, filepath.Join(raftDir, raftlogdir.LocationFile))
	}

	// 6.
	configDir := filepath.Join(root, filepath.FromSlash(archiveConfig))
	res.RaftAddress, res.Rehomed, err = rehome(configDir, a.raftAddr, o.Advertise)
	if err != nil {
		return res, err
	}
	if len(res.Rehomed) > 0 {
		fmt.Fprintf(o.Out, "rehomed to %s: %s\n", o.Advertise, strings.Join(res.Rehomed, ", "))
	}
	// The gossip caches name the old cell's members by address. A drill
	// restores beside the live cell, in the same network and with the
	// same gossip key: from these files the new server would join the old
	// cell's gossip, and its leader would see the old servers. They are
	// caches (internal/cluster gossip_peer_cache.go), so dropping them
	// loses nothing the new cell needs.
	for _, f := range oldGossipCaches {
		p := filepath.Join(raftDir, f)
		if err := os.Remove(p); err == nil {
			res.Forgot = append(res.Forgot, f)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return res, fmt.Errorf("forget the old cell's gossip peers: %w", err)
		}
	}
	if len(res.Forgot) > 0 {
		fmt.Fprintf(o.Out, "forgot the old cell's gossip peers: %s\n", strings.Join(res.Forgot, ", "))
	}
	if err := o.stop("rehomed"); err != nil {
		return res, err
	}

	// 7.
	if exists(filepath.Join(lib, wrappedName)) && o.VerifyKey != nil {
		if err := o.VerifyKey(ctx, configDir); err != nil {
			return res, fmt.Errorf("the server key is wrapped, and the key store did not open it: %w; make the key store reachable from this pod, then run the restore again", err)
		}
	}
	if err := o.stop("verified"); err != nil {
		return res, err
	}

	// 8. recover-quorum's own backup is skipped: the disk held nothing.
	q, err := RecoverQuorum(ctx, QuorumOptions{ConfigDir: configDir, RaftDir: raftDir, NodeID: o.NodeID,
		RaftAddress: res.RaftAddress, Force: true, NoBackup: true, Host: o.Host, Out: io.Discard, now: o.now})
	if err != nil {
		return res, err
	}
	res.PeersFile = q.PeersFile
	fmt.Fprintf(o.Out, "wrote %s: %s at %s is the only voter; when sandboxd starts, the cell gets a new generation id\n", q.PeersFile, o.NodeID, res.RaftAddress)
	if err := o.stop("peers"); err != nil {
		return res, err
	}

	// 9.
	if err := os.Remove(marker); err != nil {
		return res, err
	}
	syncDir(state)
	return res, nil
}

func (o *BootstrapOptions) defaults() {
	if o.TargetRoot == "" {
		o.TargetRoot = "/"
	}
	if o.Out == nil {
		o.Out = io.Discard
	}
	if o.Err == nil {
		o.Err = io.Discard
	}
	if o.now == nil {
		o.now = time.Now
	}
	if o.stop == nil {
		o.stop = func(string) error { return nil }
	}
	if o.liveRoot == "" {
		o.liveRoot = "/"
	}
	if o.getenv == nil {
		o.getenv = os.Getenv
	}
	if o.euid == nil {
		o.euid = os.Geteuid
	}
	if o.note == nil {
		o.note = func(string, string) {}
	}
	if o.freeSpace == nil {
		o.freeSpace = freeBytes
	}
}

// archived is what step 2 learns from the backup: its node's settings, the
// Raft address its config gives the node (cluster.env over sandboxd.env, as
// sandboxd reads them), and where the restore puts the database and the
// Raft log (places).
type archived struct {
	node               Node
	raftAddr, db, raft string
}

// checkArchive is step 2: the archive is this cell's server 0, with its
// database, from a release this binary can run, with this node's cert
// Secret, and its files go where this node's sandboxd opens them. live is a
// bootstrap of this node itself (the target root is /).
func (o *BootstrapOptions) checkArchive(idx *archiveIndex, live bool) (archived, error) {
	var a archived
	env, err := idx.envValues()
	if err != nil {
		return a, refuse(RefusedBadArchive, "%v", err)
	}
	node := nodeFromEnv(DefaultConfigDir, env)
	if !holdsRaft(node.NodeRole) || !idx.hasTree(archiveRaft) {
		return a, refuse(RefusedNotAServer, "the backup is of a node with role %q and no Raft log: a cell starts again only from a server's backup", node.NodeRole)
	}
	if node.NodeID != o.NodeID {
		return a, refuse(RefusedNodeID, "the backup is of node %q, not %s: restore server 0's backup onto server 0", node.NodeID, o.NodeID)
	}
	// Checked here, not when the address lines are rewritten: by then the
	// files are on the disk, and the run could only fail the same way
	// again.
	if _, _, err := net.SplitHostPort(node.RaftAddress); err != nil {
		return a, refuse(RefusedBadArchive, "the backup's config has no usable SB_RAFT_ADVERTISE_ADDR (%q): the new voter needs its old address to move", node.RaftAddress)
	}
	id := idx.manifestValue("cluster_id")
	if id == "" {
		return a, refuse(RefusedNoClusterID, "the backup does not name its cluster (no cluster_id in MANIFEST.txt): take a new backup with this release")
	}
	if id != o.ClusterID {
		return a, refuse(RefusedClusterID, "the backup is of cluster %s, not %s: this is another cell's backup", id, o.ClusterID)
	}
	if v := idx.manifestValue("sandboxd_version"); v != "" && o.Version != "" {
		// A version either side cannot parse (a dev build) is not compared:
		// sandboxd's own start refuses a release below the cell's.
		if c, err := release.CompareVersions(v, o.Version); err == nil && c > 0 {
			return a, refuse(RefusedBackupTooNew, "the backup was taken by sandboxd %s, newer than this one (%s): restore it with %s or later", v, o.Version, v)
		}
	}
	if o.NodeTLS != "" {
		if err := o.checkNodeTLS(idx); err != nil {
			return a, err
		}
	}
	// Where the restore writes, checked here and not in step 5: by then the
	// marker is on the disk. A server's Raft log with no database is half a
	// server: the new cell would start with an empty store under a log that
	// names its records.
	if !idx.has(archiveDB) {
		return a, refuse(RefusedBadArchive, "the backup holds no database (%s): take a new backup of server 0", archiveDB)
	}
	a.db, a.raft, err = places(idx, node)
	if err != nil {
		return a, refuse(RefusedBadArchive, "%v", err)
	}
	// The restore in step 5 runs the same check; here it refuses before
	// the marker, with a code. A machine cell's backup into a server pod
	// is the case: the pod opens /var/lib/sandboxd/db/state.db.
	if live {
		if err := idx.runningPlaces(env, o.getenv, a.db, a.raft); err != nil {
			return a, refuse(RefusedLayout, "%v", err)
		}
	}
	a.node, a.raftAddr = node, node.RaftAddress
	return a, nil
}

// targetInUse names the first node file found under root, "" when there is
// none: a cluster.env, Raft state, or a database, at the default places and
// at the ones this backup's node reads (a Kubernetes server pod's are
// /var/lib/sandboxd/db/state.db and /var/lib/sandboxd/db/raft).
func targetInUse(root string, a archived) string {
	for _, p := range []string{
		filepath.Join(root, filepath.FromSlash(archiveConfig), "cluster.env"),
		filepath.Join(root, filepath.FromSlash(archiveDB)),
		filepath.Join(root, filepath.FromSlash(a.db)),
	} {
		if exists(p) {
			return p
		}
	}
	for _, d := range []string{archiveRaft, a.raft} {
		if raft := filepath.Join(root, filepath.FromSlash(d)); hasRaftState(raft) {
			return raft
		}
	}
	return ""
}

// advertiseHost reports a bare host: a DNS name or an IP address.
func advertiseHost(h string) bool {
	if net.ParseIP(h) != nil {
		return true
	}
	return !strings.ContainsAny(h, ":/@ \t") && len(h) <= 253
}

// rehomeKeys are the cluster.env lines `sandboxd init --advertise` derives
// from the address (nodejoin addressSettings).
var rehomeKeys = []string{"SB_RAFT_ADVERTISE_ADDR", "SB_GOSSIP_ADVERTISE_ADDR", "SB_API_ADVERTISE_URL",
	"SB_CLUSTER_INTERNAL_ADVERTISE", "SB_DATA_PLANE_ADVERTISE_HOST"}

// rehome rewrites, in the restored sandboxd.env and cluster.env, each
// address line whose host is the old Raft address's host to advertise,
// keeping its port and scheme; a line someone set to another host is left
// alone. Both files, because sandboxd reads both (cluster.env wins) and
// either may hold a line. It drops SB_BOOTSTRAP_PEERS: the servers it
// names are the old cell's, and a lone voter that also joins them is the
// split-brain case. It returns the Raft address the node has afterwards.
func rehome(configDir, oldRaft, advertise string) (string, []string, error) {
	oldHost, port, err := net.SplitHostPort(oldRaft)
	if err != nil {
		return "", nil, fmt.Errorf("SB_RAFT_ADVERTISE_ADDR %q: %w", oldRaft, err)
	}
	raftAddr := oldRaft
	if advertise != "" && advertise != oldHost {
		raftAddr = net.JoinHostPort(advertise, port)
	}
	var changed []string
	for _, name := range []string{"sandboxd.env", "cluster.env"} {
		c, err := rehomeFile(filepath.Join(configDir, name), oldHost, advertise)
		if err != nil {
			return "", nil, err
		}
		for _, k := range c {
			if !slices.Contains(changed, k) {
				changed = append(changed, k)
			}
		}
	}
	return raftAddr, changed, nil
}

// rehomeFile is rehome for one env file; a file the backup does not hold
// is skipped.
func rehomeFile(path, oldHost, advertise string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var b strings.Builder
	var changed []string
	for line := range strings.Lines(string(raw)) {
		k, v, ok := envKV(line)
		if ok && k == "SB_BOOTSTRAP_PEERS" {
			changed = append(changed, k)
			continue
		}
		if ok && advertise != "" && advertise != oldHost && slices.Contains(rehomeKeys, k) {
			if nv, moved := moveHost(v, oldHost, advertise); moved {
				b.WriteString(k + "=" + nv + "\n")
				changed = append(changed, k)
				continue
			}
		}
		b.WriteString(line)
		if !strings.HasSuffix(line, "\n") {
			b.WriteByte('\n')
		}
	}
	if len(changed) == 0 {
		return nil, nil
	}
	mode := fs.FileMode(0o600)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	return changed, writeFileAtomic(path, []byte(b.String()), mode)
}

// moveHost puts host in place of old in an address line's value: host:port,
// a URL, or a bare host.
func moveHost(v, old, host string) (string, bool) {
	if strings.Contains(v, "://") {
		u, err := url.Parse(v)
		if err != nil || u.Hostname() != old {
			return v, false
		}
		// The port is read before Host changes: after, it is gone.
		p := u.Port()
		u.Host = host
		if p != "" {
			u.Host = net.JoinHostPort(host, p)
		}
		return u.String(), true
	}
	if h, p, err := net.SplitHostPort(v); err == nil {
		if h != old {
			return v, false
		}
		return net.JoinHostPort(host, p), true
	}
	if v == old {
		return host, true
	}
	return v, false
}

// envKV splits one env line as systemd reads it (nodejoin envLine).
func envKV(line string) (string, string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", false
	}
	k, v, ok := strings.Cut(line, "=")
	k = strings.TrimSpace(strings.TrimPrefix(k, "export "))
	if !ok || k == "" {
		return "", "", false
	}
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		v = v[1 : len(v)-1]
	}
	return k, v, true
}

// BootstrapInProgress refuses a start while a `sandboxd restore --bootstrap`
// has not finished in stateDir: the node's files are half one backup.
func BootstrapInProgress(stateDir string) error {
	p := filepath.Join(stateDir, BootstrapMarker)
	if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		// No marker, or no state folder at all: opening the store says
		// what is wrong with the latter.
		return nil
	} else if err != nil {
		return fmt.Errorf("check %s: %w", p, err)
	}
	return fmt.Errorf("%s exists: a `sandboxd restore --bootstrap` did not finish on this disk; run it again with the same inputs, which starts it over (sandboxd will not start on half a restore)", p)
}
