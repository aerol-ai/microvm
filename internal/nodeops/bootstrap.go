package nodeops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/aerol-ai/microvm/pkg/release"
)

// BootstrapMarker is the file `sandboxd restore --bootstrap` keeps in the
// state folder while it works. sandboxd refuses to start while it is
// there (BootstrapInProgress), so it never starts on half a restore, and
// the next run knows the disk is its own unfinished work.
const BootstrapMarker = "restore-in-progress"

// The refusal codes of BootstrapFromBackup. A refusal leaves the target as
// it was: every check runs before the first write. The operator reads the
// code from the restore pod's last line (RefusalError), so these names are
// a contract with it.
const (
	RefusedChecksum        = "ChecksumMismatch"
	RefusedTargetNotEmpty  = "TargetNotEmpty"
	RefusedBadArchive      = "BadArchive"
	RefusedNoClusterID     = "NoClusterID"
	RefusedClusterID       = "ClusterIDMismatch"
	RefusedNodeID          = "NodeIDMismatch"
	RefusedNotAServer      = "NotAServer"
	RefusedBackupTooNew    = "BackupTooNew"
	RefusedNoNodeTLS       = "NoNodeTLS"
	RefusedNodeTLSMismatch = "NodeTLSMismatch"
)

// RefusalError is a refusal with its code. Its message names the fix and
// never holds key bytes: the operator copies it into the AerolCluster's
// status, which more people read than the backup.
type RefusalError struct{ Code, Msg string }

func (e *RefusalError) Error() string { return e.Msg }

func refuse(code, format string, args ...any) error {
	return &RefusalError{Code: code, Msg: fmt.Sprintf(format, args...)}
}

// BootstrapOptions is one `sandboxd restore --bootstrap`: server 0 of a new
// cell starts from a backup of the cell's server 0 (plan Phase 7 item 6).
type BootstrapOptions struct {
	Input string
	// SHA256 is the archive's, as the fleet manager recorded it (hex).
	SHA256 string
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
	// next is this backup's.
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
	// stop, when set, runs after each step with its name; an error ends
	// the run there, as a crash would (tests).
	stop func(step string) error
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
//  1. the archive's SHA-256, 2. an empty target (or this command's own
//     unfinished run), 3. the archive: readable, a server's, this node's,
//     this cell's, not newer than this binary, and its node-tls/ the
//     given Secret's. None of these writes.
//  4. BootstrapMarker, 5. the restore, 6. the address lines, 7. a wrapped
//     key opened through the key store, 8. peers.json with this node
//     alone, 9. the marker removed.
//
// A run stopped after step 4 runs again from the top with the same inputs:
// the restore moves its own partial files aside, as any restore does.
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
	root, err := filepath.Abs(o.TargetRoot)
	if err != nil {
		return res, err
	}
	state := filepath.Join(root, filepath.FromSlash(archiveLib))
	marker := filepath.Join(state, BootstrapMarker)

	// 1-3: read only.
	sum, err := fileSHA256(o.Input)
	if err != nil {
		return res, fmt.Errorf("backup archive: %w", err)
	}
	if !strings.EqualFold(sum, o.SHA256) {
		return res, refuse(RefusedChecksum, "the archive's SHA-256 is %s, not %s: a damaged or wrong file; fetch the backup again", sum, strings.ToLower(o.SHA256))
	}
	if !exists(marker) {
		if used := targetInUse(root); used != "" {
			return res, refuse(RefusedTargetNotEmpty, "%s exists: a bootstrap restores only onto an empty disk; use a new disk, or `sandboxd restore` to restore a node in place", used)
		}
	}
	idx, err := scanArchive(o.Input)
	if err != nil {
		return res, refuse(RefusedBadArchive, "%s is not a usable backup: %v", filepath.Base(o.Input), err)
	}
	oldRaft, err := o.checkArchive(idx)
	if err != nil {
		return res, err
	}
	if err := o.stop("checked"); err != nil {
		return res, err
	}

	// 4: from here on, sandboxd will not start until step 9.
	if err := os.MkdirAll(state, 0o755); err != nil {
		return res, err
	}
	if err := writeFileAtomic(marker, []byte(o.now().UTC().Format(time.RFC3339)+"\n"), 0o600); err != nil {
		return res, err
	}
	if err := o.stop("marked"); err != nil {
		return res, err
	}

	// 5. The Raft configuration the restore reports on is the backup's,
	// which peers.json replaces below, so its report would mislead.
	if _, err := Restore(ctx, RestoreOptions{Input: o.Input, TargetRoot: root, Force: true, Host: o.Host,
		Out: o.Out, Err: o.Err, now: o.now, liveRoot: o.liveRoot, noGenerationReport: true}); err != nil {
		return res, err
	}
	if err := o.stop("restored"); err != nil {
		return res, err
	}

	// 6.
	configDir := filepath.Join(root, filepath.FromSlash(archiveConfig))
	res.RaftAddress, res.Rehomed, err = rehome(configDir, oldRaft, o.Advertise)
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
		p := filepath.Join(state, "raft", f)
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
	if exists(filepath.Join(state, wrappedName)) && o.VerifyKey != nil {
		if err := o.VerifyKey(ctx, configDir); err != nil {
			return res, fmt.Errorf("the server key is wrapped, and the key store did not open it: %w; make the key store reachable from this pod, then run the restore again", err)
		}
	}
	if err := o.stop("verified"); err != nil {
		return res, err
	}

	// 8. recover-quorum's own backup is skipped: the disk held nothing.
	q, err := RecoverQuorum(ctx, QuorumOptions{ConfigDir: configDir, RaftDir: filepath.Join(state, "raft"), NodeID: o.NodeID,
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
}

// checkArchive is step 3: the archive is this cell's server 0, from a
// release this binary can run, with this node's cert Secret. It returns the
// Raft address the backup's config gives the node (cluster.env over
// sandboxd.env, as sandboxd reads them).
func (o *BootstrapOptions) checkArchive(idx *archiveIndex) (string, error) {
	node, err := idx.node()
	if err != nil {
		return "", refuse(RefusedBadArchive, "%v", err)
	}
	if !holdsRaft(node.NodeRole) || !idx.hasTree(archiveRaft) {
		return "", refuse(RefusedNotAServer, "the backup is of a node with role %q and no Raft log: a cell starts again only from a server's backup", node.NodeRole)
	}
	if node.NodeID != o.NodeID {
		return "", refuse(RefusedNodeID, "the backup is of node %q, not %s: restore server 0's backup onto server 0", node.NodeID, o.NodeID)
	}
	// Checked here, not when the address lines are rewritten: by then the
	// files are on the disk, and the run could only fail the same way
	// again.
	if _, _, err := net.SplitHostPort(node.RaftAddress); err != nil {
		return "", refuse(RefusedBadArchive, "the backup's config has no usable SB_RAFT_ADVERTISE_ADDR (%q): the new voter needs its old address to move", node.RaftAddress)
	}
	id := idx.manifestValue("cluster_id")
	if id == "" {
		return "", refuse(RefusedNoClusterID, "the backup does not name its cluster (no cluster_id in MANIFEST.txt): take a new backup with this release")
	}
	if id != o.ClusterID {
		return "", refuse(RefusedClusterID, "the backup is of cluster %s, not %s: this is another cell's backup", id, o.ClusterID)
	}
	if v := idx.manifestValue("sandboxd_version"); v != "" && o.Version != "" {
		// A version either side cannot parse (a dev build) is not compared:
		// sandboxd's own start refuses a release below the cell's.
		if c, err := release.CompareVersions(v, o.Version); err == nil && c > 0 {
			return "", refuse(RefusedBackupTooNew, "the backup was taken by sandboxd %s, newer than this one (%s): restore it with %s or later", v, o.Version, v)
		}
	}
	if o.NodeTLS == "" {
		return node.RaftAddress, nil
	}
	if len(idx.nodeTLS) == 0 {
		return "", refuse(RefusedNoNodeTLS, "the backup holds no node certificate (node-tls/): take it with `sandboxd backup --with-node-tls`")
	}
	if got := caHashPEM(idx.nodeTLS["ca.crt"]); got != o.ClusterID {
		return "", refuse(RefusedClusterID, "the backup's node-tls/ca.crt is of cluster %q, not %s", got, o.ClusterID)
	}
	for _, f := range nodeTLSFiles {
		want, err := readBounded(filepath.Join(o.NodeTLS, f), maxNodeTLSBytes)
		if err != nil {
			return "", refuse(RefusedNodeTLSMismatch, "the node certificate Secret has no readable %s: %v", f, err)
		}
		if !bytes.Equal(idx.nodeTLS[f], want) {
			return "", refuse(RefusedNodeTLSMismatch, "the node certificate Secret's %s is not the backup's node-tls/%s: make the Secret from this backup", f, f)
		}
	}
	return node.RaftAddress, nil
}

// targetInUse names the first node file found under root, "" when there is
// none: a cluster.env, Raft state, or a database.
func targetInUse(root string) string {
	for _, p := range []string{
		filepath.Join(root, filepath.FromSlash(archiveConfig), "cluster.env"),
		filepath.Join(root, filepath.FromSlash(archiveDB)),
	} {
		if exists(p) {
			return p
		}
	}
	if raft := filepath.Join(root, filepath.FromSlash(archiveRaft)); hasRaftState(raft) {
		return raft
	}
	return ""
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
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
