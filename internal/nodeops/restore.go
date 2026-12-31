package nodeops

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"

	"github.com/aerol-ai/microvm/internal/nodeupgrade"
	"github.com/aerol-ai/microvm/internal/raftlogdir"
	"github.com/aerol-ai/microvm/internal/rootfolder"
	"github.com/aerol-ai/microvm/pkg/backupcrypt"
)

// RestoreOptions is one `sandboxd restore`.
type RestoreOptions struct {
	Input string
	// TargetRoot is where the archive's tree lands; "/" (the default) is
	// the node itself.
	TargetRoot string
	// Force is the operator's acknowledgement that this is the node to
	// overwrite.
	Force bool
	// Identities open an encrypted archive (pkg/backupcrypt ParseIdentity:
	// an age key file, or a KMS key). A plain archive needs none.
	Identities []age.Identity
	// SHA256, when set, is the archive's SHA-256 (hex): the restore's copy
	// must match it. A decrypted copy of an encrypted backup restores
	// only with it (checkEncryptedFor).
	SHA256 string
	// Start starts sandboxd after a restore into / and waits for /health.
	Start         bool
	HealthTimeout time.Duration
	Host          Host
	Out           io.Writer
	// Err gets the warnings the script printed to stderr.
	Err io.Writer

	now  func() time.Time
	euid func() int
	// chown, when set, stands in for every owner change, with the path it
	// would change: an unprivileged test cannot give a file root's owner.
	chown func(path string, uid, gid int) error
	// chmod sets the config folder's mode (os.Chmod); tests make it fail
	// as a folder this user does not own would.
	chmod func(path string, mode fs.FileMode) error
	// getenv reads this process's environment (os.Getenv): on a restore
	// into the live root it is the environment sandboxd starts with
	// (runningPlaces).
	getenv     func(string) string
	healthPoll time.Duration
	// liveRoot is the root that is this node itself: "/". Tests point it
	// at a temporary directory.
	liveRoot string
	// noGenerationReport skips the report on the backup's Raft voters:
	// BootstrapFromBackup writes a peers.json that replaces them.
	noGenerationReport bool
	// walMoved: BootstrapFromBackup moves the log into SB_RAFT_WAL_DIR
	// itself (moveWAL), so the warning to do it by hand would mislead.
	walMoved bool
	// archive is BootstrapFromBackup's copy of Input, which it hashed:
	// the restore reads that, never Input, and makes no copy of its own.
	archive *archiveCopy
	// freeSpace is the bytes free for this user in the file system of dir
	// (statfs); tests replace it.
	freeSpace func(dir string) (uint64, error)
}

// RestoreResult lists what a restore moved aside.
type RestoreResult struct {
	MovedAside []string
	Version    string
}

const restoreStamp = "20060102T150405Z"

// Restore puts a backup archive back. It replaces the database and the Raft
// log, never merges into them: SQLite would replay a leftover state.db-wal
// from the database being replaced onto the restored one, and two Raft logs
// in one directory are not one log. A replacement node that already ran a
// fresh install has both. The server key goes with the database it seals,
// so the node comes back with the archive's key files and none of its own.
// Whatever is replaced is moved aside as <name>.pre-restore-<time>, never
// deleted. Files in the config directory are overwritten in place, as tar
// does.
//
// The whole archive is read and checked before anything on disk changes:
// a truncated or foreign archive is refused with the node untouched. If
// writing fails part way, what was moved aside is moved back. The archive
// checked is the archive restored: both read one copy (copyArchive), which
// needs room for the archive's size on the target disk.
func Restore(ctx context.Context, o RestoreOptions) (RestoreResult, error) {
	o.defaults()
	var res RestoreResult
	if o.Input == "" {
		return res, usageErr("--input is required")
	}
	if o.SHA256 != "" && !sha256Hex.MatchString(o.SHA256) {
		return res, usageErr("--sha256 must be the archive's SHA-256, 64 hex characters")
	}
	if !o.Force {
		return res, usageErr("refusing to restore without --force; stop sandboxd and confirm this is the intended target")
	}
	if o.archive == nil {
		st, err := os.Stat(o.Input)
		if err != nil || !st.Mode().IsRegular() {
			return res, fmt.Errorf("backup archive not found: %s", o.Input)
		}
	}
	root, err := filepath.Abs(o.TargetRoot)
	if err != nil {
		return res, err
	}
	live := root == o.liveRoot
	if o.Start && live {
		// Before the archive's copy and anything it replaces: in a pod,
		// --start would fail only once the node is restored
		// (refuseStartInPod). A restore elsewhere starts nothing.
		if err := refuseStartInPod(o.Host, "sandboxd restore"); err != nil {
			return res, err
		}
	}
	if live && o.Host.UnitActive(ctx, sandboxdUnit) {
		return res, fmt.Errorf("sandboxd is running; stop it first (%s): a restore under a running sandboxd mixes two databases", stopHint(o.Host))
	}
	in := o.archive
	if in == nil {
		if in, err = copyArchive(o.Input, filepath.Join(root, filepath.FromSlash(archiveLib)), o.freeSpace); err != nil {
			return res, fmt.Errorf("backup archive: %w", err)
		}
		defer in.close()
		if testHookRestore != nil {
			testHookRestore("copied", o.Input)
		}
	}
	if o.SHA256 != "" && !strings.EqualFold(in.sum, o.SHA256) {
		return res, fmt.Errorf("%s: the archive's SHA-256 is %s, not %s: a damaged or wrong file", o.Input, in.sum, strings.ToLower(o.SHA256))
	}
	plain, format, err := in.open(o.Identities)
	if err != nil {
		return res, fmt.Errorf("%s: %w", o.Input, err)
	}
	idx, err := scanArchive(plain)
	if err == nil {
		err = checkEncryptedFor(idx, format, o.SHA256 != "")
	}
	if err != nil {
		return res, fmt.Errorf("%s: %w", o.Input, err)
	}
	if to := idx.manifestValue(manifestEncryptedFor); to != "" && format == backupcrypt.FormatPlain {
		fmt.Fprintf(o.Out, "note: %s is a decrypted copy of a backup encrypted for %s, with the SHA-256 given\n", o.Input, to)
	}
	// In privilege mode split, on this node or on the one backed up,
	// sandboxd's user owns some of the folders the archive lands in
	// (agentTrees). This node's settings are read before the archive's
	// replace them.
	here, err := ReadNode(filepath.Join(root, filepath.FromSlash(archiveConfig)))
	if err != nil && !errors.Is(err, syscall.ENOTDIR) {
		// A file where the config folder goes has no settings; the
		// restore replaces it.
		return res, err
	}
	env, err := idx.envValues()
	if err != nil {
		return res, fmt.Errorf("%s: %w", o.Input, err)
	}
	backedUp := nodeFromEnv(DefaultConfigDir, env)
	db, raft, err := places(idx, backedUp)
	if err != nil {
		return res, fmt.Errorf("%s: %w", o.Input, err)
	}
	if live {
		if err := idx.runningPlaces(env, o.getenv, db, raft); err != nil {
			return res, fmt.Errorf("%s: %w", o.Input, err)
		}
	}
	// Before anything is written: a disk too small for what the restore
	// writes fails part way through, with the old files already set aside.
	if err := roomToRestore(root, idx.sizes, o.freeSpace); err != nil {
		return res, fmt.Errorf("%s: %w", o.Input, err)
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return res, err
	}

	r := &restorer{o: &o, root: root, stamp: o.now().UTC().Format(restoreStamp),
		split: here.Split || backedUp.Split, agent: agentTrees(here, backedUp), db: db, raft: raft}
	if idx.has(archiveDB) {
		r.setAside(r.db, r.db+"-wal", r.db+"-shm")
	}
	if idx.hasTree(archiveRaft) {
		r.setAside(r.raft)
	}
	key := func(name string) string { return archiveLib + "/" + name }
	for _, k := range []string{keyName, ringName, wrappedName} {
		if idx.has(key(k)) {
			r.setAside(key(k))
		}
	}
	if r.err == nil {
		if testHookRestore != nil {
			testHookRestore("scanned", o.Input)
		}
		// The scan read to the end, so a key that opened the archive then
		// opens it again.
		if plain, _, r.err = in.open(o.Identities); r.err == nil {
			r.err = r.extract(plain)
		}
	}
	if r.err != nil {
		r.putBack()
		return res, r.err
	}
	fmt.Fprintf(o.Out, "restored %s into %s\n", o.Input, root)

	// A node file the archive's custody has no use for goes too: sandboxd
	// refuses wrapped custody beside a plaintext key or ring, and a fresh
	// install's own key beside a restored ring or env key is the wrong key.
	if idx.has(key(wrappedName)) {
		r.setAside(key(keyName), key(ringName))
	} else {
		r.setAside(key(wrappedName))
		if !idx.has(key(ringName)) {
			r.setAside(key(ringName))
		}
		if !idx.has(key(keyName)) && exists(r.path(key(keyName))) {
			node, _ := ReadNode(r.path(archiveConfig))
			if idx.has(key(ringName)) || node.EnvKey {
				// The archive's ring or env key is the server key; this
				// one is not.
				r.setAside(key(keyName))
			} else {
				// An archive made before backups carried the key file: the
				// node's own key stays, and opens the restored data only
				// if it is the backed-up node's key (a restore in place).
				fmt.Fprintf(o.Err, "WARNING: the archive carries no server key; sandboxd will use %s, which must be the backed-up node's own key\n", r.path(key(keyName)))
			}
		}
	}
	if r.err != nil {
		return res, r.err
	}
	res.MovedAside = r.moved
	if testHookRestore != nil {
		testHookRestore("keys", r.path(archiveLib))
	}
	if idx.hasTree(archiveRaft) {
		// The Raft files came back from the backup: the next start decides
		// whether the cell's history went back (restore_generation.go). A
		// worker's backup holds no Raft files and asks nothing.
		voters, ok, err := r.restoreRequest()
		if err != nil {
			return res, fmt.Errorf("the restore is in place, but %s could not be written (%w): create that file before starting sandboxd, or the cell keeps its generation id",
				filepath.Join(r.path(r.raft), raftlogdir.RestoreRequestName), err)
		}
		if !o.noGenerationReport {
			restored, _ := ReadNode(r.path(archiveConfig))
			reportRestoredGeneration(o.Out, o.Err, voters, ok, restored, readEnvValue(r.path(archiveConfig), "SB_BOOTSTRAP_PEERS"))
		}
	}
	// The wrapped key and the ring were written 0600 (restorer.mode): a
	// chmod by name here would follow a link put in their place.
	if p := r.path(key(wrappedName)); exists(p) {
		// Custody "wrapped": sandboxd unwraps this at boot through the key
		// store, which must be reachable. A backup taken before a key
		// version was retired no longer opens once that version is gone.
		fmt.Fprintln(o.Out, "the server key is wrapped: run `sandboxd key verify` with the key store reachable before starting sandboxd")
	}
	if p := r.path(key(ringName)); exists(p) {
		fmt.Fprintf(o.Out, "the server key was rotated: the ring at %s holds it; keep it with SB_CREDENTIAL_KEY_RING_PATH unset or pointing there\n", p)
	}
	if node, err := ReadNode(r.path(archiveConfig)); err == nil && idx.hasTree(archiveRaft+"/"+raftlogdir.DefaultName) && !o.walMoved {
		// An archive holds the log at raft/raft-wal (Backup), and sandboxd
		// will not leave a log there behind for SB_RAFT_WAL_DIR. A pod's
		// own SB_RAFT_WAL_DIR (servers.logStorage) wins over the env file,
		// and its setup container writes it back into that file on each
		// start: there the line cannot be removed, so the log is moved. One
		// that names the default place moves nothing (raftlogdir.Resolve),
		// and a backup with no log there leaves nothing behind.
		wal := r.path(r.raft + "/" + raftlogdir.DefaultName)
		v := strings.TrimSpace(o.getenv("SB_RAFT_WAL_DIR"))
		switch {
		case live && v != "" && filepath.Clean(v) == "/"+r.raft+"/"+raftlogdir.DefaultName:
		case live && v != "":
			fmt.Fprintf(o.Err, "WARNING: the restored Raft log is in %s, but this environment sets SB_RAFT_WAL_DIR=%s, and sandboxd refuses to start until the log is there: before it starts, move the log into that folder and record it (setup/runbooks/backup-restore.md, \"A Raft log on its own volume\")\n", wal, v)
		case node.RaftWALDir != "":
			fmt.Fprintf(o.Err, "WARNING: the restored Raft log is in %s; sandboxd refuses to start while SB_RAFT_WAL_DIR=%s is set in %s: remove that line\n",
				wal, node.RaftWALDir, r.path(archiveConfig))
		}
	}
	if !(o.Start && live) {
		if live && inPodHost(o.Host) {
			fmt.Fprintln(o.Out, "verify ownership/modes, then "+podStartHint)
		} else {
			fmt.Fprintln(o.Out, "verify ownership/modes, then start sandboxd")
		}
		return res, nil
	}
	node, err := ReadNode(r.path(archiveConfig))
	if err != nil {
		return res, err
	}
	res.Version, err = startAndWait(ctx, o.Host, o.Out, node.HealthURL, o.HealthTimeout, o.healthPoll)
	return res, err
}

func (o *RestoreOptions) defaults() {
	if o.TargetRoot == "" {
		o.TargetRoot = "/"
	}
	if o.liveRoot == "" {
		o.liveRoot = "/"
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
	if o.euid == nil {
		o.euid = os.Geteuid
	}
	if o.chmod == nil {
		o.chmod = os.Chmod
	}
	if o.getenv == nil {
		o.getenv = os.Getenv
	}
	if o.freeSpace == nil {
		o.freeSpace = freeBytes
	}
	if o.HealthTimeout <= 0 {
		o.HealthTimeout = 2 * time.Minute
	}
	if o.healthPoll <= 0 {
		o.healthPoll = time.Second
	}
}

// startAndWait starts sandboxd and waits until its /health answers.
func startAndWait(ctx context.Context, h Host, out io.Writer, url string, timeout, poll time.Duration) (string, error) {
	fmt.Fprintln(out, "starting sandboxd")
	if err := h.StartUnit(ctx, sandboxdUnit); err != nil {
		return "", err
	}
	deadline := time.Now().Add(timeout)
	var last error
	for {
		v, err := h.HealthVersion(ctx, url)
		if err == nil {
			fmt.Fprintf(out, "sandboxd is up (%s)\n", v)
			return v, nil
		}
		last = err
		// A cluster server below the active version exits at once and
		// stays stopped, so say so now, not at the deadline. It stopped
		// before it wrote to Raft, so the recovery runs once a new enough
		// release is installed.
		if nodeupgrade.RefusedBelowActiveVersion(ctx, h, sandboxdUnit) {
			return "", fmt.Errorf("sandboxd refused to start (exit status %d): this server's release is below the cluster's active version. "+
				"It left its Raft files and peers.json as they were. journalctl -u sandboxd names the release to install; install it, then start sandboxd "+
				"(sandboxd did not answer %s: %w)",
				nodeupgrade.ExitBelowActiveVersion, url, last)
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("sandboxd did not answer %s within %s (last: %v); see journalctl -u sandboxd", url, timeout, last)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(poll):
		}
	}
}

// archiveIndex is what the first read of an archive found.
type archiveIndex struct {
	names map[string]bool
	// env holds the env files the archive carries (sandboxd.env and
	// cluster.env in the config folder), by name.
	env map[string][]byte
	// manifest is MANIFEST.txt; nodeTLS the node-tls/ files, by base name.
	manifest []byte
	nodeTLS  map[string][]byte
	// notFile holds the entries that are not regular files (folders, links):
	// the bootstrap moves a Raft log only when it is a folder of files
	// (walFiles).
	notFile map[string]bool
	// sizes holds each regular file's size, by name: what the restore
	// writes (roomToRestore). A hard link takes no room of its own.
	sizes map[string]int64
}

// manifestValue is the last value of key in MANIFEST.txt, "" when absent.
func (x *archiveIndex) manifestValue(key string) string {
	v := ""
	for _, line := range strings.Split(string(x.manifest), "\n") {
		if k, val, ok := strings.Cut(line, "="); ok && k == key {
			v = val
		}
	}
	return v
}

// maxEnvBytes bounds an env file read from an archive; sandboxd's are a
// few KiB.
const maxEnvBytes = 1 << 20

// envValues is the backed-up node's settings: the env files the archive
// carries, merged as ReadNode merges them on a node (cluster.env over
// sandboxd.env). nodeFromEnv makes them a Node.
func (x *archiveIndex) envValues() (map[string]string, error) {
	merged := map[string]string{}
	for _, name := range []string{"sandboxd.env", "cluster.env"} {
		raw, ok := x.env[name]
		if !ok {
			continue
		}
		vals, err := nodeupgrade.ParseEnv(raw)
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", archiveConfig, name, err)
		}
		for k, v := range vals {
			merged[k] = v
		}
	}
	return merged, nil
}

// runningPlaces refuses a restore into this node when the sandboxd that
// starts on it reads its database or Raft log from other places than the
// backup's (places). sandboxd's own environment wins over the env files:
// a Kubernetes pod sets SB_DB_PATH, and its start script applies the pod's
// environment after it reads sandboxd.env
// (charts/aerolvm/templates/_controlpod.tpl). A backup of another layout,
// a machine's /var/lib/sandboxd/state.db restored into a server pod that
// opens /var/lib/sandboxd/db/state.db, would land where this sandboxd never
// looks, and it would start on its old files with the restore reported
// done. The restore runs in that environment (kubectl exec into the pod),
// so its own is the one compared: the archive's env files (env, from
// envValues) with this process's SB_DB_PATH and SB_RAFT_DATA_DIR over them.
func (x *archiveIndex) runningPlaces(archived map[string]string, getenv func(string) string, db, raft string) error {
	env := maps.Clone(archived)
	set := false
	for _, k := range []string{"SB_DB_PATH", "SB_RAFT_DATA_DIR"} {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			env[k], set = v, true
		}
	}
	if !set {
		return nil
	}
	n := nodeFromEnv(DefaultConfigDir, env)
	other := func(what, opens, place string) error {
		return fmt.Errorf("this node's sandboxd opens its %s at %s (from SB_DB_PATH or SB_RAFT_DATA_DIR in this environment, which win over the env files), but the backup's %s goes to /%s: restored there, sandboxd would start on its old %s; restore a backup of a node with the same layout, or restore this one by hand",
			what, opens, what, place, what)
	}
	if x.has(archiveDB) && filepath.Clean(n.StateDB) != "/"+db {
		return other("database", n.StateDB, db)
	}
	if x.hasTree(archiveRaft) && filepath.Clean(n.RaftDir) != "/"+raft {
		return other("Raft log", n.RaftDir, raft)
	}
	return nil
}

func (x *archiveIndex) has(name string) bool { return x.names[name] }

// hasTree reports any entry at or below name: an archive that lists Raft
// files without their directory still replaces the Raft log, never merges
// into it.
func (x *archiveIndex) hasTree(name string) bool {
	for n := range x.names {
		if under(n, name) {
			return true
		}
	}
	return false
}

// scanArchive reads the whole archive once, checking every entry, so a bad
// archive is refused before anything changes. Reading to the end of the
// gzip stream checks its CRC. It reads the restore's copy (archiveCopy),
// as extract does.
func scanArchive(f io.Reader) (*archiveIndex, error) {
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("not a gzipped backup archive: %w", err)
	}
	idx := &archiveIndex{names: map[string]bool{}, env: map[string][]byte{}, nodeTLS: map[string][]byte{}, notFile: map[string]bool{},
		sizes: map[string]int64{}}
	links := map[string]bool{}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read archive: %w", err)
		}
		if h.Typeflag == tar.TypeXGlobalHeader || appleDouble(h.Name) {
			continue
		}
		name, err := entryName(h.Name)
		if err != nil {
			return nil, err
		}
		if err := allowed(name, h); err != nil {
			return nil, err
		}
		// Nothing may be written through a link the archive makes.
		for p := path.Dir(name); p != "."; p = path.Dir(p) {
			if links[p] {
				return nil, fmt.Errorf("%s is below the link %s", name, p)
			}
		}
		if h.Typeflag == tar.TypeSymlink {
			links[name] = true
		}
		if h.Typeflag == tar.TypeLink {
			target, err := entryName(h.Linkname)
			if err != nil || allowed(target, &tar.Header{Typeflag: tar.TypeReg}) != nil || !idx.names[target] {
				return nil, fmt.Errorf("%s links to %q, which is not an earlier file of the backup", name, h.Linkname)
			}
		}
		if path.Dir(name) == archiveConfig && (h.Typeflag == tar.TypeReg || h.Typeflag == tar.TypeRegA) { //nolint:staticcheck // old tars
			if base := path.Base(name); base == "sandboxd.env" || base == "cluster.env" {
				raw, err := io.ReadAll(io.LimitReader(tr, maxEnvBytes+1))
				if err != nil {
					return nil, fmt.Errorf("read archive: %w", err)
				}
				if len(raw) > maxEnvBytes {
					return nil, fmt.Errorf("archive entry %s is larger than %d bytes, which an env file never is", name, maxEnvBytes)
				}
				idx.env[base] = raw
			}
		}
		if isReg := h.Typeflag == tar.TypeReg || h.Typeflag == tar.TypeRegA; isReg && //nolint:staticcheck // old tars
			(name == manifestName || path.Dir(name) == archiveNodeTLS) {
			raw, err := io.ReadAll(io.LimitReader(tr, maxNodeTLSBytes+1))
			if err != nil {
				return nil, fmt.Errorf("read archive: %w", err)
			}
			if len(raw) > maxNodeTLSBytes {
				return nil, fmt.Errorf("archive entry %s is larger than %d bytes", name, maxNodeTLSBytes)
			}
			if name == manifestName {
				idx.manifest = raw
			} else {
				idx.nodeTLS[path.Base(name)] = raw
			}
		}
		idx.names[name] = true
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA { //nolint:staticcheck // old tars
			idx.notFile[name] = true
		} else {
			idx.sizes[name] = h.Size
		}
	}
	if _, err := io.Copy(io.Discard, gz); err != nil {
		return nil, fmt.Errorf("read archive: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return idx, nil
}

// appleDouble is a "._name" entry macOS tar adds for extended attributes,
// when an archive was repacked on a Mac. It is never node data.
func appleDouble(raw string) bool {
	return strings.HasPrefix(path.Base(strings.TrimSuffix(raw, "/")), "._")
}

// entryName is an archive name without "./" and a trailing slash. A name
// that climbs out of the target root is refused.
func entryName(raw string) (string, error) {
	n := strings.TrimPrefix(raw, "./")
	if strings.HasPrefix(n, "/") {
		return "", fmt.Errorf("archive entry %q is an absolute path", raw)
	}
	for _, part := range strings.Split(n, "/") {
		if part == ".." {
			return "", fmt.Errorf("archive entry %q leaves the target root", raw)
		}
	}
	n = path.Clean("/" + n)[1:]
	return n, nil
}

// allowed checks an entry against the backup layout. A backup carries
// nothing else, so anything else means this is not one.
func allowed(name string, h *tar.Header) error {
	isDir := h.Typeflag == tar.TypeDir
	isReg := h.Typeflag == tar.TypeReg || h.Typeflag == tar.TypeRegA //nolint:staticcheck // old tars
	switch h.Typeflag {
	case tar.TypeDir, tar.TypeReg, tar.TypeRegA, tar.TypeSymlink, tar.TypeLink: //nolint:staticcheck
	default:
		return fmt.Errorf("archive entry %s has type %q, which a backup never has", name, h.Typeflag)
	}
	switch name {
	case "", "etc", "var", "var/lib", archiveLib:
		if isDir {
			return nil
		}
	case manifestName, archiveDB, archiveLib + "/" + keyName, archiveLib + "/" + ringName, archiveLib + "/" + wrappedName,
		archiveNodeTLS + "/" + nodeTLSFiles[0], archiveNodeTLS + "/" + nodeTLSFiles[1], archiveNodeTLS + "/" + nodeTLSFiles[2]:
		if isReg {
			return nil
		}
	case archiveNodeTLS:
		if isDir {
			return nil
		}
	default:
		if under(name, archiveConfig) || under(name, archiveRaft) {
			return nil
		}
		return fmt.Errorf("archive entry %s is not part of a sandboxd backup", name)
	}
	return fmt.Errorf("archive entry %s has the wrong type for a sandboxd backup", name)
}

func under(name, tree string) bool { return name == tree || strings.HasPrefix(name, tree+"/") }

// restorer does the writes of one restore and keeps what to undo.
type restorer struct {
	o     *RestoreOptions
	root  string
	stamp string
	moved []string
	// undo is the moves to reverse, oldest first: a name and the name in
	// the same folder it was moved aside to.
	undo [][2]string
	err  error
	// split is set when this node or the backed-up one runs in privilege
	// mode split; agent is agentTrees.
	split bool
	agent []string
	// db and raft are where the archive's database and Raft tree land, as
	// names under root (places).
	db, raft string
}

// places is where the restore writes the archive's database and Raft log,
// as names under the target root: the backed-up node's SB_DB_PATH and Raft
// folder (SB_RAFT_DATA_DIR, else SB_DB_PATH's folder + /raft, as sandboxd
// resolves it), which the restored env files tell sandboxd to open. The
// archive keeps both under fixed names. A node whose files live elsewhere
// (a Kubernetes server pod opens /var/lib/sandboxd/db/state.db and
// /var/lib/sandboxd/db/raft) got them at the fixed names, and sandboxd
// opened another database or Raft log than the ones restored. Each place
// must be a clean absolute path in the data folder, not a server key
// file's, and the two apart: the archive must not choose where root
// writes. Anything else refuses the restore before anything changes,
// rather than writing the fixed name and leaving sandboxd mixed state
// again. What the archive does not hold keeps its fixed name, unused.
func places(idx *archiveIndex, n Node) (db, raft string, err error) {
	db, raft = archiveDB, archiveRaft
	hasDB, hasRaft := idx.has(archiveDB), idx.hasTree(archiveRaft)
	if hasDB {
		if db, err = libPlace("SB_DB_PATH", n.StateDB, "database"); err != nil {
			return "", "", err
		}
	}
	if hasRaft {
		if raft, err = libPlace("Raft folder", n.RaftDir, "Raft log"); err != nil {
			return "", "", err
		}
	}
	if hasDB && hasRaft && (under(db, raft) || under(raft, db)) {
		return "", "", fmt.Errorf("the backup's SB_DB_PATH %q and its Raft folder %q overlap: the database and the Raft log are restored to separate places; restore this backup by hand", n.StateDB, n.RaftDir)
	}
	return db, raft, nil
}

// libPlace is p as a name under the target root, if a restore may write
// there (places).
func libPlace(label, p, what string) (string, error) {
	lib := "/" + archiveLib
	bad := func(rule string, a ...any) (string, error) {
		return "", fmt.Errorf("the backup's %s %q %s: a restore writes the %s only to a clean absolute path in %s, and anywhere else sandboxd would open another %s than the one restored; restore this backup by hand",
			label, p, fmt.Sprintf(rule, a...), what, lib, what)
	}
	if !filepath.IsAbs(p) {
		return bad("is not an absolute path")
	}
	if c := filepath.Clean(p); c != p {
		return bad("is not a clean path (clean, it is %q)", c)
	}
	name := strings.TrimPrefix(filepath.ToSlash(p), "/")
	switch {
	case !under(name, archiveLib):
		return bad("is not in %s", lib)
	case name == archiveLib:
		return bad("is the data folder itself")
	}
	switch path.Base(name) {
	case keyName, ringName, wrappedName:
		if path.Dir(name) == archiveLib {
			return bad("is a server key file's name")
		}
	}
	return name, nil
}

// placed is the name an archive entry is written at: the database and the
// Raft tree go to the backed-up node's places (places).
func (r *restorer) placed(name string) string {
	switch {
	case name == archiveDB:
		return r.db
	case under(name, archiveRaft):
		return r.raft + strings.TrimPrefix(name, archiveRaft)
	}
	return name
}

func (r *restorer) path(name string) string { return filepath.Join(r.root, filepath.FromSlash(name)) }

// setAside moves each existing name to <name>.pre-restore-<stamp> in the
// folder that holds it, reached as every write is (walk): a link on the
// way stops the restore, and nothing is moved through it. The database and
// the Raft log may sit below the data folder's top (places), in folders
// sandboxd's user owns in privilege mode split.
func (r *restorer) setAside(names ...string) {
	for _, name := range names {
		if r.err != nil {
			return
		}
		dir, base, err := r.walk(name, false)
		if errors.Is(err, fs.ErrNotExist) {
			// A folder on the way is missing: nothing to move.
			continue
		}
		if err != nil {
			r.err = fmt.Errorf("move %s aside: %w", r.path(name), err)
			return
		}
		r.err = r.moveAside(dir, name, base)
		_ = unix.Close(dir)
	}
}

func (r *restorer) moveAside(dir int, name, base string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dir, base, &st, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
		return nil
	} else if err != nil {
		return err
	}
	aside := base + ".pre-restore-" + r.stamp
	for i := 1; unix.Fstatat(dir, aside, &st, unix.AT_SYMLINK_NOFOLLOW) == nil; i++ {
		aside = fmt.Sprintf("%s.pre-restore-%s.%d", base, r.stamp, i)
	}
	if err := unix.Renameat(dir, base, dir, aside); err != nil {
		return err
	}
	p := r.path(name)
	moved := filepath.Join(filepath.Dir(p), aside)
	r.undo = append(r.undo, [2]string{name, aside})
	r.moved = append(r.moved, moved)
	fmt.Fprintf(r.o.Out, "moved aside: %s -> %s\n", p, moved)
	return nil
}

// putBack reverses the moves after a failed write, in the folder that
// holds each name, reached again with no link followed: what the restore
// wrote there goes, and what was moved aside comes back. A link put on the
// way since is not followed; that move is left to the operator, as the
// message says.
func (r *restorer) putBack() {
	for i := len(r.undo) - 1; i >= 0; i-- {
		name, aside := r.undo[i][0], r.undo[i][1]
		orig := r.path(name)
		dir, base, err := r.walk(name, false)
		if err == nil {
			if err = removeAt(dir, base); err == nil {
				err = unix.Renameat(dir, aside, dir, base)
			}
			_ = unix.Close(dir)
		}
		if err != nil {
			fmt.Fprintf(r.o.Err, "could not put %s back as %s: %v\n", filepath.Join(filepath.Dir(orig), aside), orig, err)
			continue
		}
		fmt.Fprintf(r.o.Out, "put back: %s\n", orig)
	}
}

// removeAt removes base from dir and, for a folder, all it holds, each
// through the folder above it with no link followed: os.RemoveAll by path
// would follow a link put in a folder on the way.
func removeAt(dir int, base string) error {
	var st unix.Stat_t
	err := unix.Fstatat(dir, base, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return unix.Unlinkat(dir, base, 0)
	}
	fd, err := unix.Openat(dir, base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), base)
	names, err := f.Readdirnames(-1)
	for _, n := range names {
		if err != nil {
			break
		}
		err = removeAt(fd, n)
	}
	_ = f.Close()
	if err != nil {
		return err
	}
	return unix.Unlinkat(dir, base, unix.AT_REMOVEDIR)
}

func (r *restorer) extract(f io.Reader) error {
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeXGlobalHeader || appleDouble(h.Name) {
			continue
		}
		name, err := entryName(h.Name)
		if err != nil {
			return err
		}
		if err := r.entry(name, h, tr); err != nil {
			return fmt.Errorf("restore %s: %w", name, err)
		}
	}
}

// testHookRestore, when set, runs at points where a name the restore works
// on could be swapped: "write" with an entry's path, once the folder that
// holds it is open; "folder" with a folder entry's path, once the folder
// itself is open and before its mode is set; "temp" with a regular file's
// temporary name, once its content is written; "keys" with the data
// folder, after the archive is written; "copied" and "scanned" with the
// archive given, once it is copied and once it is checked, before it is
// written. Tests swap files there.
var testHookRestore func(stage, path string)

// Every entry below the config folder or the data folder is written
// through the folder that holds it, opened from the top of its tree one
// name at a time with no link followed (openParent), and changed through
// handles and names in that folder, never through a path: a link in the
// way, whenever it is put there, sends no write, mode or owner elsewhere.
// That matters in privilege mode split, where sandboxd's user owns the
// data folder and the certificate folders and can put a link anywhere in
// them; root's restore must not follow one.
func (r *restorer) entry(name string, h *tar.Header, body io.Reader) error {
	name = r.placed(name)
	dst := r.path(name)
	switch name {
	case manifestName:
		// The archive's description, not a node file.
		return nil
	case archiveNodeTLS, archiveNodeTLS + "/" + nodeTLSFiles[0], archiveNodeTLS + "/" + nodeTLSFiles[1], archiveNodeTLS + "/" + nodeTLSFiles[2]:
		// The node's cert Secret (BackupOptions.WithNodeTLS). Its one home
		// is that Secret, which the operator writes back; never the disk.
		return nil
	case "", "etc", "var", "var/lib", archiveLib:
		// Directories the node already has, or the scripts' mkdir -p
		// artefacts: made if missing, their owner and mode left alone.
		return os.MkdirAll(dst, 0o755)
	}
	if name == archiveConfig && h.Typeflag == tar.TypeDir {
		return r.configFolder(dst, h)
	}
	dir, base, err := r.openParent(name)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	if testHookRestore != nil {
		testHookRestore("write", dst)
	}
	switch h.Typeflag {
	case tar.TypeDir:
		return r.folder(dir, base, name, h)
	case tar.TypeSymlink:
		if err := r.clear(dir, base, dst); err != nil {
			return err
		}
		if err := unix.Symlinkat(h.Linkname, dir, base); err != nil {
			return err
		}
		if !r.owner(name) {
			return nil
		}
		if r.o.chown != nil {
			return r.o.chown(dst, h.Uid, h.Gid)
		}
		return unix.Fchownat(dir, base, h.Uid, h.Gid, unix.AT_SYMLINK_NOFOLLOW)
	case tar.TypeLink:
		return r.hardLink(dir, base, name, h)
	}
	return r.file(dir, base, name, h, body)
}

// configFolder is the config folder's own entry, handled as it always
// was: the folder and those above it are root's in both privilege modes,
// and an operator may have linked it to another disk, which stays a link.
func (r *restorer) configFolder(dst string, h *tar.Header) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	mode := fs.FileMode(h.Mode).Perm()
	// Stat, not Lstat: a config directory an operator linked to another
	// disk stays a link.
	if fi, err := os.Stat(dst); err != nil || !fi.IsDir() {
		if err := removeNonDir(dst); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(dst, mode); err != nil {
		return err
	}
	if err := r.o.chmod(dst, mode); err != nil {
		if r.o.euid() == 0 || !errors.Is(err, fs.ErrPermission) {
			return err
		}
		// Not root, and the folder is not ours: on Kubernetes it is the
		// mount point of the pod's volume (a subPath), which the restore
		// pod's user may write in but not chmod. Its mode is the pod's
		// business; the files in it still get the archive's modes.
		fmt.Fprintf(r.o.Out, "%s keeps its mode: %v (not root, and not this user's folder)\n", dst, err)
	}
	if r.o.euid() != 0 {
		return nil
	}
	if r.o.chown != nil {
		return r.o.chown(dst, h.Uid, h.Gid)
	}
	return os.Lchown(dst, h.Uid, h.Gid)
}

// walkFlags open a folder to work in, following no link.
const walkFlags = rootfolder.FolderFlags

// openParent opens the folder that holds name and returns it with name's
// last element. The top of name's tree (the config folder, or the data
// folder) is opened by its path: it and the folders above it are root's,
// and an operator may have linked it to another disk. Below it each folder
// is opened through the one above, with no link followed, and made there
// if missing (0755, as mkdir -p made them; 0700 in sandboxd's user's
// folders, see mode).
func (r *restorer) openParent(name string) (int, string, error) { return r.walk(name, true) }

// walk is openParent; with mk false it makes nothing, and a missing folder
// on the way is an error that is fs.ErrNotExist.
func (r *restorer) walk(name string, mk bool) (int, string, error) {
	top := archiveLib
	if under(name, archiveConfig) {
		top = archiveConfig
	}
	if name == top {
		top = path.Dir(name)
	}
	if mk {
		if err := os.MkdirAll(r.path(top), 0o755); err != nil {
			return -1, "", err
		}
	}
	fd, err := unix.Open(r.path(top), walkFlags&^unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, "", fmt.Errorf("open %s: %w", r.path(top), err)
	}
	at := top
	for _, part := range strings.Split(strings.TrimPrefix(path.Dir(name), top), "/") {
		if part == "" {
			continue
		}
		at += "/" + part
		next, err := unix.Openat(fd, part, walkFlags, 0)
		if mk && errors.Is(err, unix.ENOENT) {
			// EEXIST is fine: the open below judges what is there.
			if merr := unix.Mkdirat(fd, part, uint32(r.mode(at, &tar.Header{Typeflag: tar.TypeDir, Mode: 0o755}))); merr != nil && !errors.Is(merr, unix.EEXIST) {
				_ = unix.Close(fd)
				return -1, "", fmt.Errorf("make %s: %w", r.path(at), merr)
			}
			next, err = unix.Openat(fd, part, walkFlags, 0)
		}
		if err != nil {
			var st unix.Stat_t
			if unix.Fstatat(fd, part, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
				err = fmt.Errorf("%s is a link; refusing to reach %s through it", r.path(at), name)
			} else {
				err = fmt.Errorf("open %s: %w", r.path(at), err)
			}
			_ = unix.Close(fd)
			return -1, "", err
		}
		_ = unix.Close(fd)
		fd = next
	}
	return fd, path.Base(name), nil
}

// folder makes or keeps the folder base in dir, with the archive's mode
// and, as root, its owner (mode, owner), set through a handle on it.
func (r *restorer) folder(dir int, base, name string, h *tar.Header) error {
	dst := r.path(name)
	mode := r.mode(name, h)
	var st unix.Stat_t
	err := unix.Fstatat(dir, base, &st, unix.AT_SYMLINK_NOFOLLOW)
	switch {
	case errors.Is(err, unix.ENOENT):
	case err != nil:
		return err
	case st.Mode&unix.S_IFMT == unix.S_IFDIR:
	default:
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			// The mode and owner would land on the folder a link points
			// to, wherever that is. A link to anything else, or to
			// nothing, is replaced, as it always was.
			var to unix.Stat_t
			if unix.Fstatat(dir, base, &to, 0) == nil && to.Mode&unix.S_IFMT == unix.S_IFDIR {
				return fmt.Errorf("%s is a link where the backup has a folder; refusing to change the folder it points to: remove the link and restore again", dst)
			}
		}
		if err := unix.Unlinkat(dir, base, 0); err != nil {
			return err
		}
	}
	if err := unix.Mkdirat(dir, base, uint32(mode)); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	fd, err := unix.Openat(dir, base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s without following a link: %w", dst, err)
	}
	f := os.NewFile(uintptr(fd), dst)
	defer f.Close()
	if testHookRestore != nil {
		testHookRestore("folder", dst)
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	return r.fchown(f, name, h)
}

// file writes a regular file beside its place and renames it over it, so
// a link already there is replaced, never written through. Its mode,
// owner and time are set through the open file.
func (r *restorer) file(dir int, base, name string, h *tar.Header, body io.Reader) error {
	dst := r.path(name)
	var st unix.Stat_t
	if err := unix.Fstatat(dir, base, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR {
		return fmt.Errorf("%s is a directory", dst)
	}
	tmp, err := rootfolder.TmpName(base + ".restore")
	if err != nil {
		return err
	}
	fd, err := unix.Openat(dir, tmp, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), filepath.Join(filepath.Dir(dst), tmp))
	renamed := false
	defer func() {
		if !renamed {
			_ = unix.Unlinkat(dir, tmp, 0)
		}
	}()
	_, err = io.Copy(f, body)
	if err == nil && testHookRestore != nil {
		testHookRestore("temp", f.Name())
	}
	if err == nil {
		err = f.Chmod(r.mode(name, h))
	}
	if err == nil {
		err = r.fchown(f, name, h)
	}
	if err == nil {
		tv := unix.NsecToTimeval(h.ModTime.UnixNano())
		err = unix.Futimes(int(f.Fd()), []unix.Timeval{tv, tv})
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := unix.Renameat(dir, tmp, dir, base); err != nil {
		return err
	}
	renamed = true
	return nil
}

// hardLink links base in dir to an earlier file of the archive, reached
// as every entry is (openParent). In sandboxd's user's folders in
// privilege mode split it writes a copy instead: the root helper leaves a
// file with two names root's (handing it over could hand over a file root
// reaches by another name), and sandboxd could not open it.
func (r *restorer) hardLink(dir int, base, name string, h *tar.Header) error {
	target, _ := entryName(h.Linkname)
	target = r.placed(target)
	tdir, tbase, err := r.openParent(target)
	if err != nil {
		return err
	}
	defer unix.Close(tdir)
	if r.agentOwned(name) {
		fd, err := unix.Openat(tdir, tbase, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open %s without following a link: %w", r.path(target), err)
		}
		src := os.NewFile(uintptr(fd), r.path(target))
		defer src.Close()
		if st, err := src.Stat(); err != nil || !st.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file of the backup", r.path(target))
		}
		return r.file(dir, base, name, h, src)
	}
	if err := r.clear(dir, base, r.path(name)); err != nil {
		return err
	}
	return unix.Linkat(tdir, tbase, dir, base, 0)
}

// clear removes base from dir unless it is a folder, which is refused.
func (r *restorer) clear(dir int, base, dst string) error {
	var st unix.Stat_t
	err := unix.Fstatat(dir, base, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFDIR {
		return fmt.Errorf("%s is a directory", dst)
	}
	if err := unix.Unlinkat(dir, base, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

// mode is the mode an entry gets: the archive's, but for the server-key
// files sandboxd reads alone (0600) and, in privilege mode split, what
// lands in sandboxd's user's folders: there the archive's modes were that
// user's to choose, so group and others get nothing, as sandboxd makes
// its folders (0700).
func (r *restorer) mode(name string, h *tar.Header) fs.FileMode {
	switch name {
	case archiveLib + "/" + wrappedName, archiveLib + "/" + ringName:
		return 0o600
	}
	mode := fs.FileMode(h.Mode).Perm()
	if r.agentOwned(name) {
		mode &= 0o700
	}
	return mode
}

// owner reports whether name gets the archive's owner, as tar gives it
// as root. In privilege mode split what lands in sandboxd's user's
// folders stays root's: the archive's numbers are the backed-up node's,
// whose sandboxd user may have had another uid, one that may be someone
// else's here. `aerolvm-rootd agent-folders`, which runs before every
// sandboxd start, gives root's files there to this node's sandboxd user,
// following no link.
func (r *restorer) owner(name string) bool {
	return r.o.euid() == 0 && !r.agentOwned(name)
}

func (r *restorer) fchown(f *os.File, name string, h *tar.Header) error {
	if !r.owner(name) {
		return nil
	}
	if r.o.chown != nil {
		return r.o.chown(r.path(name), h.Uid, h.Gid)
	}
	return f.Chown(h.Uid, h.Gid)
}

// agentOwned reports whether name is in one of sandboxd's user's folders
// in privilege mode split.
func (r *restorer) agentOwned(name string) bool {
	if !r.split {
		return false
	}
	for _, t := range r.agent {
		if under(name, t) {
			return true
		}
	}
	return false
}

// agentTrees are the archive names of the folders sandboxd's user owns in
// privilege mode split that a restore writes into, from the settings of
// each node given: the data folder (the archive's var/lib/sandboxd) and
// the certificate folders in the config folder, as `aerolvm-rootd
// agent-folders` reads them (internal/rootd). The config folder itself is
// root's, and so are its other folders (secrets, the operator's
// dashboards).
func agentTrees(nodes ...Node) []string {
	trees := []string{archiveLib, archiveConfig + "/tls"}
	for _, n := range nodes {
		for _, dir := range []string{n.ClusterTLSDir, n.ClusterCADir} {
			if !filepath.IsAbs(dir) {
				continue
			}
			if rel, ok := strings.CutPrefix(filepath.Clean(dir), DefaultConfigDir+"/"); ok {
				trees = append(trees, archiveConfig+"/"+filepath.ToSlash(rel))
			}
		}
	}
	return trees
}

func removeNonDir(p string) error {
	fi, err := os.Lstat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return fmt.Errorf("%s is a directory", p)
	}
	return os.Remove(p)
}

// manifestEncryptedFor is the manifest line that names the recipients of
// an encrypted backup (Backup).
const manifestEncryptedFor = "encrypted_for"

// checkEncryptedFor holds an archive's format to its manifest. An age
// file whose manifest names no recipients (encrypted_for) was not written
// by a server: anyone with a recipient's public key can make one. A plain
// archive that names them is a copy someone decrypted (aerolvm backup
// decrypt). Anyone who can write the bucket could forge one of those too,
// so it restores only with the SHA-256 the decrypt printed (shaChecked:
// the copy matched --sha256).
func checkEncryptedFor(idx *archiveIndex, format string, shaChecked bool) error {
	to := idx.manifestValue(manifestEncryptedFor)
	switch {
	case format == backupcrypt.FormatAge && to == "":
		return fmt.Errorf("an encrypted archive whose manifest names no recipients (%s): not one a server wrote", manifestEncryptedFor)
	case format == backupcrypt.FormatPlain && to != "" && !shaChecked:
		return fmt.Errorf("%w: it is a decrypted copy of a backup encrypted for %s. Restore it with --sha256 and the SHA-256 that aerolvm backup decrypt printed (and wrote to <output>.sha256)", ErrDecryptedCopyNeedsSHA256, to)
	}
	return nil
}

// ErrDecryptedCopyNeedsSHA256: a decrypted copy given with no --sha256.
var ErrDecryptedCopyNeedsSHA256 = errors.New("a decrypted copy restores only with its SHA-256")
