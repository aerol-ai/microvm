package nodeops

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/nodeupgrade"
	"github.com/aerol-ai/microvm/internal/raftlogdir"
	"github.com/aerol-ai/microvm/pkg/backupcrypt"
)

// The archive layout. The names are fixed whatever the source paths were,
// as the scripts made them, and restore puts each back at the same place.
const (
	manifestName  = "MANIFEST.txt"
	archiveLib    = "var/lib/sandboxd"
	archiveDB     = archiveLib + "/state.db"
	archiveRaft   = archiveLib + "/raft"
	archiveConfig = "etc/sandboxd"
	keyName       = "credential_encryption.key"
	ringName      = keyName + ".ring"
	wrappedName   = keyName + ".wrapped"
)

// ErrUsage marks a bad command line (exit status 2), as the scripts had.
var ErrUsage = errors.New("usage")

// usageError is an ErrUsage that reads as its message alone.
type usageError string

func (e usageError) Error() string        { return string(e) }
func (e usageError) Is(target error) bool { return target == ErrUsage }

func usageErr(format string, args ...any) error {
	return usageError(fmt.Sprintf(format, args...))
}

// BackupOptions is one `sandboxd backup`. Empty source paths take the
// node's own, read from its env files (ReadNode).
type BackupOptions struct {
	Output     string
	ConfigDir  string
	StateDB    string
	RaftDir    string
	WrappedKey string
	KeyRing    string
	KeyFile    string
	// Stop stops sandboxd for the copy and starts it again afterwards, when
	// it was running. The database copy is consistent either way (VACUUM
	// INTO); the Raft files are only copied at rest with Stop, or with
	// RaftSnapshot.
	Stop bool
	// RaftSnapshot makes an online backup of a server: it writes a copy
	// of the running server's Raft state into the folder it is given (a
	// fresh Raft snapshot, the recovery files and the term:
	// internal/cluster BackupRun.BackupRaft), and the archive's raft/ is
	// that copy, not the live folder. Nothing stops. Only the running
	// sandboxd can make the copy, so only it sets this.
	RaftSnapshot func(ctx context.Context, dir string) (RaftSnapshotInfo, error)
	// Version is the running sandboxd's, for the manifest.
	Version string
	// WithNodeTLS adds this node's certificate folder (SB_CLUSTER_TLS_DIR:
	// ca.crt, node.crt and node.key) as node-tls/. On Kubernetes with an
	// external CA that folder is the node's cert Secret, outside etc, and
	// a restore of a new cell needs its key back (BootstrapFromBackup). It
	// puts a node private key in the archive, so it is asked for, never
	// the default.
	WithNodeTLS bool
	// Recipients, when set, encrypt the archive as it is written
	// (pkg/backupcrypt): the file on disk is an age file from its first
	// byte, so no plain copy of the archive, which holds the server's
	// keys, is ever on the disk. Any one recipient's key opens it.
	Recipients []backupcrypt.Recipient
	Host       Host
	Out        io.Writer

	now      func() time.Time
	hostname func() (string, error)
	// freeSpace is the bytes free for this user in the file system of dir
	// (statfs); tests replace it.
	freeSpace func(dir string) (uint64, error)
}

// BackupResult says what one backup wrote and how long it took.
type BackupResult struct {
	Output string
	Bytes  int64
	// DBBytes and DBTook are the database copy's size and its VACUUM INTO
	// time; zero when the node has no database.
	DBBytes int64
	DBTook  time.Duration
	Took    time.Duration
	Custody string
	// Format is the file's: backupcrypt.FormatPlain or FormatAge.
	Format string
	// Raft is the snapshot an online backup holds; zero otherwise.
	Raft RaftSnapshotInfo
}

// RaftSnapshotInfo is the Raft snapshot an online backup copied: the
// archive holds the history up to Index. RecoveryMissing counts the
// payloads the snapshot names that the copy lacks, because the server had
// lost them.
type RaftSnapshotInfo struct {
	Index, Term     uint64
	RecoveryMissing int
	// Summary is the copy's state summary (internal/cluster StateSummary):
	// key=value lines that start with "state.". The manifest carries them
	// as they are, so a drill can compare them with `sandboxd
	// state-summary` on the restored folder.
	Summary []string
}

// envKeyLine is a plaintext server key line in an env file; with wrapped
// custody none may leave the node in a backup.
var envKeyLine = regexp.MustCompile(`^[[:space:]]*SB_CREDENTIAL_ENCRYPTION_KEY[[:space:]]*=`)

// source is one thing the archive carries: a file or a tree.
type source struct {
	name string // archive name, without "./"
	path string // what is read
	// content is read from here instead of path when set (the database
	// copy); the header still describes path.
	content string
	tree    bool
	// skip is a file at the top of a tree the archive leaves out.
	skip string
}

// Backup writes the node's database, Raft data, config directory and server
// key to one gzipped tar, mode 0600, replaced in one rename. The database
// is copied with VACUUM INTO, so a backup taken while sandboxd runs is
// consistent and holds the writes still in the WAL.
func Backup(ctx context.Context, o BackupOptions) (res BackupResult, err error) {
	o.defaults()
	start := o.now()
	if o.Output == "" {
		return res, usageErr("--output is required")
	}
	if o.Stop && o.RaftSnapshot != nil {
		return res, usageErr("an online backup stops nothing: drop --stop")
	}
	node, err := ReadNode(o.ConfigDir)
	if err != nil {
		return res, err
	}
	o.ConfigDir = node.ConfigDir
	if o.WithNodeTLS && node.ClusterTLSDir == "" {
		return res, usageErr("--with-node-tls needs SB_CLUSTER_TLS_DIR: this node keeps its certificate in %s, which the backup carries anyway", node.ConfigDir)
	}
	fill(&o.StateDB, node.StateDB)
	fill(&o.RaftDir, node.RaftDir)
	fill(&o.KeyFile, node.KeyFile)
	fill(&o.KeyRing, node.KeyRing)
	fill(&o.WrappedKey, node.WrappedKey)
	out, err := filepath.Abs(o.Output)
	if err != nil {
		return res, err
	}
	// A log SB_RAFT_WAL_DIR put on a disk of its own goes into the archive
	// where it is by default, raft/raft-wal, and the record naming that disk
	// stays out: archive names are fixed (see archiveLib), so a restore lands
	// the default layout. In privilege mode split the record is written by
	// sandboxd's user, so the log's folder comes only from SB_RAFT_WAL_DIR
	// in the env files, and a record naming another is refused
	// (raftlogdir.Trusted). An online backup copies no log.
	var walDir string
	if o.RaftSnapshot == nil {
		if walDir, err = raftlogdir.Trusted(o.RaftDir, node.RaftWALDir, node.Split); err != nil {
			return res, err
		}
	}
	for _, dir := range []string{o.RaftDir, walDir, o.ConfigDir} {
		if dir != "" && within(out, dir) {
			return res, usageErr("--output %s is inside %s, which the backup copies", out, dir)
		}
	}

	if o.Stop && o.Host.UnitActive(ctx, sandboxdUnit) {
		fmt.Fprintln(o.Out, "stopping sandboxd for the backup")
		if err = o.Host.StopUnit(ctx, sandboxdUnit); err != nil {
			return res, err
		}
		defer func() {
			// Started again whatever happened: a failed backup must not
			// leave the node down.
			fmt.Fprintln(o.Out, "starting sandboxd again")
			if serr := o.Host.StartUnit(context.WithoutCancel(ctx), sandboxdUnit); serr != nil && err == nil {
				err = serr
			}
		}()
	}

	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
		return res, err
	}
	if o.RaftSnapshot != nil {
		if err := roomForOnlineBackup(filepath.Dir(out), o.StateDB, o.RaftDir, o.freeSpace); err != nil {
			return res, err
		}
	}
	work, err := os.MkdirTemp(filepath.Dir(out), ".sandboxd-backup-")
	if err != nil {
		return res, err
	}
	defer os.RemoveAll(work)

	host, _ := o.hostname()
	var m manifest
	m.add("created_utc", start.UTC().Format(time.RFC3339))
	m.add("hostname", host)
	m.add("state_db", o.StateDB)
	m.add("raft_dir", o.RaftDir)
	m.add("config_dir", o.ConfigDir)

	// An online backup's Raft copy is made before the database copy, so
	// the database is the newer of the two, by the seconds between them.
	// A backup without --stop is the other way round: it copies the
	// database first and reads the Raft files as it writes the archive.
	var raftCopy string
	if o.RaftSnapshot != nil {
		raftCopy = filepath.Join(work, "raft")
		if res.Raft, err = o.RaftSnapshot(ctx, raftCopy); err != nil {
			return res, err
		}
		fmt.Fprintf(o.Out, "copied the Raft state from a snapshot at index %d, term %d\n", res.Raft.Index, res.Raft.Term)
		if n := res.Raft.RecoveryMissing; n > 0 {
			fmt.Fprintf(o.Out, "warning: the snapshot names %d recovery payloads this server does not have; a cell restored from this backup cannot fail those sandboxes over\n", n)
		}
	}

	var srcs []source
	if exists(o.StateDB) {
		dbCopy := filepath.Join(work, "state.db")
		t0 := o.now()
		vacuum := nodeupgrade.VacuumInto
		if node.Split {
			vacuum = nodeupgrade.VacuumIntoNoFollow
		}
		if err := vacuum(ctx, o.StateDB, dbCopy); err != nil {
			return res, fmt.Errorf("copy %s: %w", o.StateDB, err)
		}
		res.DBTook = o.now().Sub(t0)
		res.DBBytes = fileSize(dbCopy)
		fmt.Fprintf(o.Out, "backed up %s (%s) with VACUUM INTO in %s\n", o.StateDB, humanBytes(res.DBBytes), res.DBTook.Round(time.Millisecond))
		srcs = append(srcs, source{name: archiveDB, path: o.StateDB, content: dbCopy})
		m.add("included", o.StateDB)
	} else {
		m.add("missing", o.StateDB)
	}
	if raftCopy != "" {
		m.add("included", o.RaftDir)
		srcs = append(srcs, source{name: archiveRaft, path: raftCopy, tree: true})
	} else {
		srcs = m.tree(srcs, archiveRaft, o.RaftDir, !node.Split)
	}
	if walDir != "" {
		if n := len(srcs); n > 0 && srcs[n-1].name == archiveRaft {
			srcs[n-1].skip = raftlogdir.LocationFile
		}
		m.add("raft_wal_dir", walDir)
		srcs = m.tree(srcs, archiveRaft+"/"+raftlogdir.DefaultName, walDir, !node.Split)
	}
	srcs = m.tree(srcs, archiveConfig, o.ConfigDir, true)
	if raftCopy == "" && exists(o.RaftDir) && !o.Stop && o.Host.UnitActive(ctx, sandboxdUnit) {
		fmt.Fprintf(o.Out, "note: %s is copied while sandboxd runs; pass --stop for a copy at rest\n", o.RaftDir)
	}

	// Key custody (plans/customer-key-custody.md §3, eng D24). With custody
	// "wrapped" the server key exists only wrapped by the key store: the
	// archive takes the wrapped file and no plaintext key line from the env
	// files, and a restore needs the key store reachable. With custody
	// "file" the database's sealed values open only with this node's key,
	// so a restore onto a fresh machine needs the key file and, after a
	// rotation, the ring. Both are plaintext: the archive is a secret.
	res.Custody = node.Custody
	if res.Custody == "" {
		res.Custody = "file"
	}
	m.add("key_custody", res.Custody)
	wrapped := res.Custody == "wrapped"
	if wrapped {
		srcs = m.file(srcs, archiveLib+"/"+wrappedName, o.WrappedKey, true)
	} else {
		srcs = m.file(srcs, archiveLib+"/"+keyName, o.KeyFile, false)
		srcs = m.file(srcs, archiveLib+"/"+ringName, o.KeyRing, false)
	}
	m.add("sandboxd_version", o.Version)
	// The cluster id names the cell this backup may start again
	// (BootstrapFromBackup). On Kubernetes the CA bundle it hashes is
	// mounted outside etc, so the archive would not hold it otherwise.
	cell := clusterIDOf(node)
	if cell != "" {
		m.add("cluster_id", cell)
	}
	if o.WithNodeTLS {
		if srcs, err = nodeTLSSources(srcs, &m, node.ClusterTLSDir, work); err != nil {
			return res, err
		}
	}
	if res.DBBytes > 0 {
		m.add("state_db_copy", "vacuum_into")
		m.add("state_db_bytes", fmt.Sprint(res.DBBytes))
		m.add("state_db_copy_ms", fmt.Sprint(res.DBTook.Milliseconds()))
	}
	if raftCopy != "" {
		// A reader can tell an online backup's raft/ from files copied at
		// rest: a snapshot and no log. A restore needs no line to use it.
		m.add("raft_copy", "snapshot")
		m.add("raft_snapshot_index", fmt.Sprint(res.Raft.Index))
		m.add("raft_snapshot_term", fmt.Sprint(res.Raft.Term))
		// Placements a restored cell cannot fail over: 0 on a healthy
		// server.
		m.add("raft_recovery_missing", fmt.Sprint(res.Raft.RecoveryMissing))
		for _, l := range res.Raft.Summary {
			k, v, ok := strings.Cut(l, "=")
			if !ok || !strings.HasPrefix(k, "state.") || strings.ContainsAny(l, "\r\n") {
				return res, fmt.Errorf("backup: the Raft copy's summary line %q is not a state.<key>=<value> line", l)
			}
			m.add(k, v)
		}
	}

	res.Format = backupcrypt.FormatPlain
	if len(o.Recipients) > 0 {
		// Inside the encryption, so a reader that opened the archive
		// knows whom it was for, and no one who can only write the S3
		// object's metadata can change that.
		m.add(manifestEncryptedFor, backupcrypt.Describe(o.Recipients))
		res.Format = backupcrypt.FormatAge
	}

	w := &archiveWriter{now: start, dirs: map[string]bool{}, stripEnvKey: wrapped, recipients: o.Recipients, ctx: ctx, cell: cell}
	if node.Split {
		w.agentData = filepath.Dir(o.StateDB)
	}
	n, err := w.write(out, m.bytes(), srcs)
	if err != nil {
		return res, err
	}
	res.Output, res.Bytes, res.Took = out, n, o.now().Sub(start)
	fmt.Fprintf(o.Out, "wrote %s (%s) in %s\n", out, humanBytes(n), res.Took.Round(time.Millisecond))
	return res, nil
}

func (o *BackupOptions) defaults() {
	if o.Out == nil {
		o.Out = io.Discard
	}
	if o.now == nil {
		o.now = time.Now
	}
	if o.hostname == nil {
		o.hostname = os.Hostname
	}
	if o.freeSpace == nil {
		o.freeSpace = freeBytes
	}
}

// The node-tls/ folder of an archive taken with WithNodeTLS: the files
// the operator mounts from the node's cert Secret (useNodeCert), under the
// names sandboxd reads.
const archiveNodeTLS = "node-tls"

var nodeTLSFiles = []string{"ca.crt", "node.crt", "node.key"}

// maxNodeTLSBytes bounds one node-tls file, read into memory on both
// sides; a PEM certificate chain or key is a few KiB.
const maxNodeTLSBytes = 64 << 10

// nodeTLSSources copies the node's certificate files into work and adds
// the copies. A Secret volume's files are links into a hidden folder the
// kubelet swaps on update: copying through the link takes one version of
// each, and the archive holds plain files.
func nodeTLSSources(srcs []source, m *manifest, dir, work string) ([]source, error) {
	for _, f := range nodeTLSFiles {
		p := filepath.Join(dir, f)
		raw, err := readBounded(p, maxNodeTLSBytes)
		if err != nil {
			return srcs, fmt.Errorf("--with-node-tls: %w", err)
		}
		cp := filepath.Join(work, "node-tls-"+f)
		if err := os.WriteFile(cp, raw, 0o600); err != nil {
			return srcs, err
		}
		m.add("included", p)
		srcs = append(srcs, source{name: archiveNodeTLS + "/" + f, path: cp, content: cp})
	}
	return srcs, nil
}

// readBounded reads a file of at most limit bytes.
func readBounded(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", p, limit)
	}
	return raw, nil
}

// clusterIDOf is the cluster id of the node's cell: the hash of the first
// certificate in its CA bundle (cluster.CACertHash, the same bundle the
// cluster loads: the TLS folder's ca.crt, else the CA folder's). "" when
// the node has no readable bundle (a single node).
func clusterIDOf(node Node) string {
	for _, dir := range []string{node.ClusterTLSDir, node.ClusterCADir} {
		if dir == "" {
			continue
		}
		raw, err := readBounded(filepath.Join(dir, "ca.crt"), maxNodeTLSBytes)
		if err != nil {
			continue
		}
		if id := caHashPEM(raw); id != "" {
			return id
		}
	}
	return ""
}

// caHashPEM is cluster.CACertHash of the first certificate in a PEM
// bundle: "sha256:<hex>" over its SubjectPublicKeyInfo. nodeops does not
// import internal/cluster (TestClusterIDMatchesTheCluster pins the two).
func caHashPEM(raw []byte) string {
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			return ""
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return ""
		}
		sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		return "sha256:" + hex.EncodeToString(sum[:])
	}
}

func fill(dst *string, def string) {
	if *dst == "" {
		*dst = def
	}
}

// manifest is MANIFEST.txt: key=value lines, in the scripts' order.
type manifest struct{ buf bytes.Buffer }

func (m *manifest) add(k, v string) { fmt.Fprintf(&m.buf, "%s=%s\n", k, v) }
func (m *manifest) bytes() []byte   { return m.buf.Bytes() }

func (m *manifest) tree(srcs []source, name, path string, follow bool) []source {
	if !exists(path) {
		m.add("missing", path)
		return srcs
	}
	m.add("included", path)
	// A tree reached through a symlink (/etc/sandboxd on another disk) is
	// backed up as what it points to; the link alone would restore empty.
	// In privilege mode split only the config folder, root's, is followed:
	// sandboxd's user owns the others' folder and may have left the link.
	if real, err := filepath.EvalSymlinks(path); err == nil && follow {
		path = real
	}
	return append(srcs, source{name: name, path: path, tree: true})
}

// file adds a single file. A key file the node does not have is not worth
// a "missing" line unless the custody needs it (the wrapped file).
func (m *manifest) file(srcs []source, name, path string, required bool) []source {
	if !exists(path) {
		if required {
			m.add("missing", path)
		}
		return srcs
	}
	m.add("included", path)
	return append(srcs, source{name: name, path: path})
}

// archiveWriter streams the sources into a tar.gz.
type archiveWriter struct {
	tw          *tar.Writer
	now         time.Time
	dirs        map[string]bool
	stripEnvKey bool
	// agentData, set in privilege mode split, is sandboxd's data folder:
	// every source is then read through an os.Root (splitSource).
	agentData string
	// recipients encrypt the stream between gzip and the file
	// (BackupOptions.Recipients).
	recipients []backupcrypt.Recipient
	// ctx bounds the KMS call of a KMS recipient, and cell (the cluster
	// id) binds its wrapped key to this cell.
	ctx  context.Context
	cell string
}

func (w *archiveWriter) write(out string, manifest []byte, srcs []source) (int64, error) {
	f, err := os.CreateTemp(filepath.Dir(out), "."+filepath.Base(out)+".tmp-")
	if err != nil {
		return 0, err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return 0, err
	}
	bw := bufio.NewWriterSize(f, 1<<20)
	var sink io.Writer = bw
	var enc io.WriteCloser
	if len(w.recipients) > 0 {
		if enc, err = backupcrypt.Encrypt(w.ctx, bw, w.recipients, w.cell); err != nil {
			_ = f.Close()
			return 0, err
		}
		sink = enc
	}
	gz := gzip.NewWriter(sink)
	w.tw = tar.NewWriter(gz)
	err = w.entries(manifest, srcs)
	if err == nil {
		err = w.tw.Close()
	}
	if err == nil {
		err = gz.Close()
	}
	if err == nil && enc != nil {
		// Writes the last chunk, which marks the end: a file cut short
		// fails to open.
		err = enc.Close()
	}
	if err == nil {
		err = bw.Flush()
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, err
	}
	if archiveWrittenHook != nil {
		archiveWrittenHook(tmp)
	}
	if err := os.Rename(tmp, out); err != nil {
		return 0, err
	}
	syncDir(filepath.Dir(out))
	return fileSize(out), nil
}

// archiveWrittenHook, when set, sees the archive's file once it is whole
// and synced, before its rename: the moment the staging folder holds the
// most (SetArchiveWrittenHookForTest).
var archiveWrittenHook func(tmp string)

// SetArchiveWrittenHookForTest sets the hook until reset runs, so a test in
// another package (internal/service) can look at the real staging folder
// while it is full.
func SetArchiveWrittenHookForTest(f func(tmp string)) (reset func()) {
	archiveWrittenHook = f
	return func() { archiveWrittenHook = nil }
}

func (w *archiveWriter) entries(manifest []byte, srcs []source) error {
	if err := w.dir(""); err != nil {
		return err
	}
	if err := w.tw.WriteHeader(&tar.Header{Name: "./" + manifestName, Typeflag: tar.TypeReg, Mode: 0o644,
		Size: int64(len(manifest)), ModTime: w.now}); err != nil {
		return err
	}
	if _, err := w.tw.Write(manifest); err != nil {
		return err
	}
	for _, s := range srcs {
		if err := w.parents(s.name); err != nil {
			return err
		}
		if w.agentData != "" {
			if err := w.splitSource(s); err != nil {
				return err
			}
			continue
		}
		if !s.tree {
			if err := w.entry(osView{}, s.name, s.path, s.content); err != nil {
				return err
			}
			continue
		}
		err := filepath.WalkDir(s.path, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				// A file Raft removed between the listing and the read.
				if errors.Is(err, fs.ErrNotExist) && path != s.path {
					return nil
				}
				return err
			}
			rel, err := filepath.Rel(s.path, path)
			if err != nil {
				return err
			}
			if s.skip != "" && rel == s.skip {
				return nil
			}
			name := s.name
			if rel != "." {
				name += "/" + filepath.ToSlash(rel)
			}
			return w.entry(osView{}, name, path, "")
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// parents writes the directories above name the archive has not had yet,
// as plain 0755 directories (the scripts made them with mkdir -p).
func (w *archiveWriter) parents(name string) error {
	parts := strings.Split(name, "/")
	for i := 1; i < len(parts); i++ {
		if err := w.dir(strings.Join(parts[:i], "/")); err != nil {
			return err
		}
	}
	return nil
}

func (w *archiveWriter) dir(name string) error {
	if w.dirs[name] {
		return nil
	}
	w.dirs[name] = true
	return w.tw.WriteHeader(&tar.Header{Name: dirName(name), Typeflag: tar.TypeDir, Mode: 0o755, ModTime: w.now})
}

func dirName(name string) string {
	if name == "" {
		return "./"
	}
	return "./" + name + "/"
}

// splitSource writes one source in privilege mode split. sandboxd's user
// owns the data folder and the certificate folders there, and could swap
// any name in them for a link, so each source is read through an os.Root
// opened on the data folder (or on the folder that holds the source, when
// it is elsewhere): Root refuses every path and link that leads out of the
// folder it was opened on, with no race between a look and a read. A link
// is still written as a link, as in single.
func (w *archiveWriter) splitSource(s source) error {
	if s.content != "" {
		// The database copy, made with nofollow; the header only names it.
		return w.entry(lstatView{}, s.name, s.path, s.content)
	}
	anchor := filepath.Dir(s.path)
	switch {
	case within(s.path, w.agentData):
		anchor = w.agentData
	case s.name == archiveConfig:
		// The config folder is root's (its link, if any, was followed).
		anchor = s.path
	}
	top, err := os.OpenRoot(anchor)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer top.Close()
	rel, err := filepath.Rel(anchor, s.path)
	if err != nil {
		return err
	}
	if !s.tree {
		return w.entry(rootView{top}, s.name, rel, "")
	}
	if fi, err := top.Lstat(rel); err != nil || !fi.IsDir() {
		// Gone, or a link: written as what it is, never walked.
		return w.entry(rootView{top}, s.name, rel, "")
	}
	tree, err := top.OpenRoot(rel)
	if err != nil {
		return err
	}
	defer tree.Close()
	return fs.WalkDir(tree.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && path != "." {
				return nil
			}
			return err
		}
		if s.skip != "" && path == filepath.ToSlash(s.skip) {
			return nil
		}
		name := s.name
		if path != "." {
			name += "/" + path
		}
		return w.entry(rootView{tree}, name, path, "")
	})
}

// testHookBeforeOpen, when set, runs between entry's look at a file and
// its open: tests swap the file there.
var testHookBeforeOpen func(name string)

// fileView is how entry reads a path: by name on the host (osView), or
// inside an os.Root (rootView), which keeps every step in its folder.
type fileView interface {
	Lstat(name string) (fs.FileInfo, error)
	Stat(name string) (fs.FileInfo, error)
	Readlink(name string) (string, error)
	Open(name string) (*os.File, error)
}

type osView struct{}

func (osView) Lstat(name string) (fs.FileInfo, error) { return os.Lstat(name) }
func (osView) Stat(name string) (fs.FileInfo, error)  { return os.Stat(name) }
func (osView) Readlink(name string) (string, error)   { return os.Readlink(name) }
func (osView) Open(name string) (*os.File, error)     { return os.Open(name) }

// lstatView is osView whose Stat follows no link.
type lstatView struct{ osView }

func (lstatView) Stat(name string) (fs.FileInfo, error) { return os.Lstat(name) }

type rootView struct{ r *os.Root }

func (v rootView) Lstat(name string) (fs.FileInfo, error) { return v.r.Lstat(name) }
func (v rootView) Stat(name string) (fs.FileInfo, error)  { return v.r.Lstat(name) }
func (v rootView) Readlink(name string) (string, error)   { return v.r.Readlink(name) }
func (v rootView) Open(name string) (*os.File, error)     { return v.r.Open(name) }

// entry writes one path as name, read through v. content, when set, is read
// in place of path (the database copy); the header keeps path's owner, mode
// and time.
func (w *archiveWriter) entry(v fileView, name, path, content string) error {
	stat := v.Lstat
	if content != "" {
		// The database copy stands in for path, whatever path is.
		stat = v.Stat
	}
	fi, err := stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	link := ""
	switch {
	case fi.Mode().IsDir(), fi.Mode().IsRegular():
	case fi.Mode()&fs.ModeSymlink != 0:
		if link, err = v.Readlink(path); err != nil {
			return err
		}
	default:
		// A socket or a device has no place in a backup; tar cannot carry
		// a socket at all.
		return nil
	}
	hdr, err := tar.FileInfoHeader(fi, link)
	if err != nil {
		return err
	}
	// Numeric owners only: a restore puts back the IDs, as tar does as root.
	hdr.Uname, hdr.Gname = "", ""
	if fi.IsDir() {
		hdr.Name = dirName(name)
		w.dirs[name] = true
		return w.tw.WriteHeader(hdr)
	}
	hdr.Name = "./" + name
	if !fi.Mode().IsRegular() {
		return w.tw.WriteHeader(hdr)
	}
	open, src := v.Open, path
	if content != "" {
		open, src = os.Open, content
	} else if testHookBeforeOpen != nil {
		testHookBeforeOpen(name)
	}
	f, err := open(src)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && content == "" {
			return nil
		}
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	// In privilege mode split the file read must be the one looked at.
	// os.Root keeps a swap between the two inside the folder, but a swap
	// for a link to another file there would put that file in the archive
	// under this one's name.
	if w.agentData != "" && content == "" && !os.SameFile(fi, st) {
		return fmt.Errorf("%s changed between the backup's look at it and its read; run the backup again", name)
	}
	hdr.Size = st.Size()
	var body io.Reader = f
	if w.stripEnvKey && isTopLevelEnv(name) {
		raw, err := io.ReadAll(f)
		if err != nil {
			return err
		}
		clean := stripEnvKeyLines(raw)
		hdr.Size = int64(len(clean))
		body = bytes.NewReader(clean)
	}
	if err := w.tw.WriteHeader(hdr); err != nil {
		return err
	}
	n, err := io.CopyN(w.tw, body, hdr.Size)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%s shrank from %d to %d bytes while it was copied; run the backup with --stop", path, hdr.Size, n)
		}
		return err
	}
	return nil
}

// isTopLevelEnv is an env file directly in the config directory, the ones
// the script scrubbed (etc/sandboxd/*.env).
func isTopLevelEnv(name string) bool {
	rest, ok := strings.CutPrefix(name, archiveConfig+"/")
	return ok && !strings.Contains(rest, "/") && strings.HasSuffix(rest, ".env")
}

func stripEnvKeyLines(raw []byte) []byte {
	var out bytes.Buffer
	for _, line := range bytes.SplitAfter(raw, []byte("\n")) {
		if envKeyLine.Match(line) {
			continue
		}
		out.Write(line)
	}
	return out.Bytes()
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func fileSize(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return st.Size()
}

// ErrBackupNoSpace: an online backup may not fit on the disk it is staged
// on. The check runs before anything is written there.
var ErrBackupNoSpace = errors.New("not enough free space for the backup")

// onlineBackupRecoveryDir is the recovery payloads' folder in the Raft
// folder (internal/cluster recoveryDirName), which an online backup copies.
const onlineBackupRecoveryDir = "recovery"

// roomForOnlineBackup refuses (ErrBackupNoSpace) an online backup that may
// not fit in dir's file system. The backup stages a copy of a fresh Raft
// snapshot, the recovery files and the database there, then writes the
// archive next to them, which holds them again (compressed, so it is no
// bigger). The newest snapshot on disk stands in for the fresh one, so it
// is an estimate. It matters more than for a stopped node: the server
// runs on, and the disk the backup fills is often the one its database
// and Raft log are written to.
func roomForOnlineBackup(dir, stateDB, raftDir string, freeSpace func(string) (uint64, error)) error {
	staged := newestSnapshotBytes(raftDir) + treeBytes(filepath.Join(raftDir, onlineBackupRecoveryDir)) +
		fileSize(stateDB) + fileSize(stateDB+"-wal")
	need := 2 * uint64(staged) //nolint:gosec // sizes are never negative
	free, err := freeSpace(dir)
	if err != nil {
		return fmt.Errorf("free space in %s: %w", dir, err)
	}
	if free < need {
		return fmt.Errorf("%w: %s has %d bytes free, and an online backup may need %d there (a copy of the Raft snapshot, the recovery files and the database, then the archive); free space on that disk", ErrBackupNoSpace, dir, free, need)
	}
	return nil
}

// newestSnapshotBytes is the size of the biggest state.bin in raftDir's
// snapshot store (raft keeps the last few), 0 when it has none.
func newestSnapshotBytes(raftDir string) int64 {
	files, _ := filepath.Glob(filepath.Join(raftDir, "snapshots", "*", "state.bin"))
	var most int64
	for _, f := range files {
		most = max(most, fileSize(f))
	}
	return most
}

// treeBytes is the size of the regular files directly in dir (the
// recovery folder is flat).
func treeBytes(dir string) int64 {
	entries, _ := os.ReadDir(dir)
	var n int64
	for _, e := range entries {
		if e.Type().IsRegular() {
			n += fileSize(filepath.Join(dir, e.Name()))
		}
	}
	return n
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// within reports whether path is dir or below it.
func within(path, dir string) bool {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(abs, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.2f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}
