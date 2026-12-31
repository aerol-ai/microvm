package nodeops

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/raftlogdir"
	"github.com/aerol-ai/microvm/pkg/backupcrypt"
)

// caPEM is a self-signed CA certificate, as the bank's root (or a cell's
// built-in CA) is.
func caPEM(t *testing.T, name string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

const oldClusterEnv = "SB_ENABLE_CLUSTER=true\n" +
	"SB_NODE_ID=cell-a-server-0\n" +
	"SB_API_ADVERTISE_URL=http://cell-a-server-0.cell-a.old.svc:8080\n" +
	"SB_DATA_PLANE_ADVERTISE_HOST=lb.example\n" +
	"SB_RAFT_ADVERTISE_ADDR=cell-a-server-0.cell-a.old.svc:7000\n" +
	"SB_GOSSIP_ADVERTISE_ADDR=cell-a-server-0.cell-a.old.svc:7001\n" +
	"# the old cell's peers\n" +
	"SB_BOOTSTRAP_PEERS=cell-a-server-1.cell-a.old.svc:7000\n" +
	"SB_CLUSTER_INTERNAL_ADVERTISE=\"https://cell-a-server-0.cell-a.old.svc:7002\"\n"

// cellBackup is server 0's backup, taken as `sandboxd backup` takes it on
// Kubernetes with an external CA: the cert Secret mounted outside etc.
type cellBackup struct {
	archive, sum, clusterID, tlsDir string
	// kit is the node's CA and certificate when cellOpts.realNodeTLS is set.
	kit *nodeTLSKit
}

type cellOpts struct {
	role        string // SB_NODE_ROLE; "" is a server
	noCA        bool   // a node with no CA bundle
	noNodeTLS   bool   // taken without --with-node-tls
	wrapped     bool
	version     string
	clusterEnv  string
	nodeKeyLink bool // node.key as a Secret volume has it: a link into ..data
	// peersFolder makes raft/gossip-peers.json a folder with a file in it,
	// which the bootstrap cannot remove.
	peersFolder bool
	// dbPath is the backed-up node's SB_DB_PATH; "" keeps the default. A
	// Kubernetes server pod's is podDB.
	dbPath string
	// wal gives the node a Raft log (raft/raft-wal, walFixture); walNested
	// adds a folder inside it, which no log has.
	wal, walNested bool
	// online takes the backup as the running server does: raft/ is the
	// copy onlineRaftCopy writes, not the live folder.
	online bool
	// realNodeTLS makes the node's certificate a real one, signed by its
	// CA, for the checks of a given certificate (checkGivenNodeTLS).
	realNodeTLS bool
	// recipients encrypt the backup (BackupOptions.Recipients).
	recipients []backupcrypt.Recipient
}

// walFixture is a raft-wal log: its meta file and two segments.
var walFixture = map[string]string{
	"wal-meta.db": "meta",
	"00000000000000000001-0000000000000001.wal": "segment one",
	"00000000000000000002-0000000000000101.wal": "segment two",
}

// podDB is a Kubernetes server pod's SB_DB_PATH
// (charts/aerolvm/templates/_controlpod.tpl); its Raft folder is
// /var/lib/sandboxd/db/raft.
const podDB = "/var/lib/sandboxd/db/state.db"

func newCellBackup(t *testing.T, c cellOpts) cellBackup {
	t.Helper()
	env := "SB_NODE_ID=cell-a-server-0\n"
	src := newDefaultNode(t, "")
	// The CA folder too is the fixture's own, never this machine's.
	env += "SB_CLUSTER_CA_DIR=" + filepath.Join(src.dir, "cluster-ca") + "\n"
	if c.dbPath != "" {
		// Only the archive's env names it; the backup reads this node's
		// files from the fixture's folder (node.backup).
		env += "SB_DB_PATH=" + c.dbPath + "\n"
	}
	write(t, filepath.Join(src.etc, "sandboxd.env"), read(t, filepath.Join(src.etc, "sandboxd.env"))+env)
	tls := filepath.Join(src.dir, "tls")
	var kit *nodeTLSKit
	if c.clusterEnv == "" {
		c.clusterEnv = oldClusterEnv
	}
	cenv := c.clusterEnv
	if c.role != "" {
		cenv += "SB_NODE_ROLE=" + c.role + "\n"
	}
	if !c.noCA {
		cenv += "SB_CLUSTER_TLS_DIR=" + tls + "\n"
		switch {
		case c.realNodeTLS:
			kit = newNodeTLSKit(t, "bank root")
			certPEM, keyPEM := kit.leaf(t, "cell-a-server-0", kit)
			write(t, filepath.Join(tls, "ca.crt"), string(kit.caPEM))
			write(t, filepath.Join(tls, "node.crt"), string(certPEM))
			write(t, filepath.Join(tls, "node.key"), string(keyPEM))
		case c.nodeKeyLink:
			write(t, filepath.Join(tls, "ca.crt"), string(caPEM(t, "bank root")))
			write(t, filepath.Join(tls, "node.crt"), "node-cert-pem\n")
			write(t, filepath.Join(tls, "..data", "node.key"), "node-key-pem\n")
			symlink(t, filepath.Join("..data", "node.key"), filepath.Join(tls, "node.key"))
		default:
			write(t, filepath.Join(tls, "ca.crt"), string(caPEM(t, "bank root")))
			write(t, filepath.Join(tls, "node.crt"), "node-cert-pem\n")
			write(t, filepath.Join(tls, "node.key"), "node-key-pem\n")
		}
	}
	if c.wrapped {
		cenv += "SB_CREDENTIAL_KEY_CUSTODY=wrapped\n"
	}
	write(t, filepath.Join(src.etc, "cluster.env"), cenv)
	makeDB(t, filepath.Join(src.lib, "state.db"), "sandbox-1", "sandbox-2")
	write(t, filepath.Join(src.lib, "raft", "raft-stable.bolt"), "stable")
	write(t, filepath.Join(src.lib, "raft", "snapshots", "1-2-3", "state.bin"), "snap")
	// The old cell's members, as a running server remembers them.
	if c.peersFolder {
		write(t, filepath.Join(src.lib, "raft", "gossip-peers.json", "x"), "x")
	} else {
		write(t, filepath.Join(src.lib, "raft", "gossip-peers.json"), `["10.0.0.6:7001"]`)
	}
	write(t, filepath.Join(src.lib, "raft", "gossip-members.json"), `["10.0.0.9:7001"]`)
	if c.wal || c.walNested {
		for name, body := range walFixture {
			write(t, filepath.Join(src.lib, "raft", "raft-wal", name), body)
		}
	}
	if c.walNested {
		write(t, filepath.Join(src.lib, "raft", "raft-wal", "old", "x.wal"), "x")
	}
	o := BackupOptions{WithNodeTLS: !c.noCA && !c.noNodeTLS, Version: c.version, Recipients: c.recipients}
	if c.online {
		o.RaftSnapshot = onlineRaftCopy
	}
	if o.Version == "" {
		o.Version = "v0.8.0"
	}
	if c.wrapped {
		o.WrappedKey = filepath.Join(src.lib, "wrapped")
		write(t, o.WrappedKey, `{"format":1}`)
	}
	archive := src.backup(t, o).Output
	sum, err := fileSHA256(archive)
	if err != nil {
		t.Fatal(err)
	}
	b := cellBackup{archive: archive, sum: sum, tlsDir: tls, kit: kit}
	if !c.noCA {
		b.clusterID = clusterIDOf(Node{ClusterTLSDir: tls})
	}
	return b
}

// secretDir is the node's cert Secret as the operator mounts it for the
// restore, made from the backup's own files.
func (b cellBackup) secretDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "restore-tls")
	for _, f := range nodeTLSFiles {
		raw, err := os.ReadFile(filepath.Join(b.tlsDir, f))
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, f), string(raw))
	}
	return dir
}

func (b cellBackup) opts(t *testing.T) BootstrapOptions {
	return BootstrapOptions{Input: b.archive, SHA256: b.sum, ClusterID: b.clusterID, NodeID: "cell-a-server-0",
		Advertise: "cell-a-server-0.cell-a.new.svc", NodeTLS: b.secretDir(t), Version: "v0.8.1"}
}

func fileSHA256(p string) (string, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

func bootstrap(t *testing.T, o BootstrapOptions) (BootstrapResult, string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	o.Out, o.Err = &out, &errOut
	if o.TargetRoot == "" {
		o.TargetRoot = t.TempDir()
	}
	if o.Host == nil {
		o.Host = &fakeHost{}
	}
	o.now = func() time.Time { return time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC) }
	if o.getenv == nil {
		// Not the test process's environment (runningPlaces).
		o.getenv = func(string) string { return "" }
	}
	res, err := BootstrapFromBackup(context.Background(), o)
	return res, out.String() + errOut.String(), err
}

// tree lists every file and folder under root with its content, so a
// refusal can be shown to have changed nothing.
func tree(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			out = append(out, rel+"/")
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out = append(out, rel+"="+string(raw))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

// A new cell's server 0 starts from server 0's backup: the files land, the
// address lines name the new cell, the old cell's peers are gone, this
// node is the only voter, and the node's key stays off the disk.
func TestBootstrapFromBackup(t *testing.T) {
	b := newCellBackup(t, cellOpts{nodeKeyLink: true})
	dst := t.TempDir()
	o := b.opts(t)
	o.TargetRoot = dst
	res, out, err := bootstrap(t, o)
	if err != nil {
		t.Fatalf("bootstrap: %v\n%s", err, out)
	}
	lib := filepath.Join(dst, "var", "lib", "sandboxd")
	if rows := dbRows(t, filepath.Join(lib, "state.db")); strings.Join(rows, ",") != "sandbox-1,sandbox-2" {
		t.Errorf("restored rows = %v", rows)
	}
	if !exists(filepath.Join(lib, "raft", raftlogdir.RestoreRequestName)) {
		t.Error("no restore request: the cell would keep its generation id")
	}
	var peers []peer
	if err := json.Unmarshal([]byte(read(t, res.PeersFile)), &peers); err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || peers[0].ID != "cell-a-server-0" || peers[0].Address != "cell-a-server-0.cell-a.new.svc:7000" || peers[0].Suffrage != "Voter" {
		t.Errorf("peers.json = %+v, want this node alone at its new address", peers)
	}
	env := read(t, filepath.Join(dst, "etc", "sandboxd", "cluster.env"))
	for _, want := range []string{
		"SB_RAFT_ADVERTISE_ADDR=cell-a-server-0.cell-a.new.svc:7000\n",
		"SB_GOSSIP_ADVERTISE_ADDR=cell-a-server-0.cell-a.new.svc:7001\n",
		"SB_API_ADVERTISE_URL=http://cell-a-server-0.cell-a.new.svc:8080\n",
		"SB_CLUSTER_INTERNAL_ADVERTISE=https://cell-a-server-0.cell-a.new.svc:7002\n",
		// Someone set this one to another host: left as it was.
		"SB_DATA_PLANE_ADVERTISE_HOST=lb.example\n",
		"SB_NODE_ID=cell-a-server-0\n",
		"# the old cell's peers\n",
	} {
		if !strings.Contains(env, want) {
			t.Errorf("cluster.env lacks %q:\n%s", want, env)
		}
	}
	if strings.Contains(env, "SB_BOOTSTRAP_PEERS") || strings.Contains(env, ".old.svc") {
		t.Errorf("cluster.env still names the old cell:\n%s", env)
	}
	if got := strings.Join(res.Rehomed, ","); got != "SB_API_ADVERTISE_URL,SB_RAFT_ADVERTISE_ADDR,SB_GOSSIP_ADVERTISE_ADDR,SB_BOOTSTRAP_PEERS,SB_CLUSTER_INTERNAL_ADVERTISE" {
		t.Errorf("rehomed = %s", got)
	}
	// From the old cell's gossip addresses, the new server would join the
	// old cell's gossip when both run in one network (a drill).
	if got := strings.Join(res.Forgot, ","); got != "gossip-peers.json,gossip-members.json" {
		t.Errorf("forgot = %s", got)
	}
	for _, f := range oldGossipCaches {
		if exists(filepath.Join(lib, "raft", f)) {
			t.Errorf("raft/%s survived: the server would dial the old cell", f)
		}
	}
	if exists(filepath.Join(lib, BootstrapMarker)) {
		t.Error("the in-progress marker is still there: sandboxd would not start")
	}
	if err := BootstrapInProgress(lib); err != nil {
		t.Error(err)
	}
	for _, f := range tree(t, dst) {
		if strings.Contains(f, "node-tls") || strings.Contains(f, "node-key-pem") {
			t.Errorf("the node's key reached the disk: %s", f)
		}
	}
	if !strings.Contains(out, "is the only voter") {
		t.Errorf("output:\n%s", out)
	}
	// The plain restore's report reads the backup's Raft configuration,
	// which peers.json replaces: any of its lines would mislead here.
	for _, report := range []string{"the restored Raft log has no snapshot", "the restored Raft configuration has", "this node is the only voter in the restored Raft configuration"} {
		if strings.Contains(out, report) {
			t.Errorf("the restore's generation report is in the output (%q):\n%s", report, out)
		}
	}
}

// A Kubernetes server pod opens /var/lib/sandboxd/db/state.db and
// /var/lib/sandboxd/db/raft, and its sandboxd looks for the marker in the
// database's folder. The bootstrap writes the marker, peers.json and the
// restore request there and forgets the gossip caches there; at
// /var/lib/sandboxd/raft the server would recover a folder it never reads
// and keep the old cell's peers. Run in the pod (the target root is /, its
// own SB_DB_PATH set), the same layout passes the layout check.
func TestBootstrapIntoAServerPod(t *testing.T) {
	b := newCellBackup(t, cellOpts{dbPath: podDB})
	dst := t.TempDir()
	o := b.opts(t)
	o.TargetRoot, o.liveRoot = dst, dst
	o.getenv = func(k string) string { return map[string]string{"SB_DB_PATH": podDB}[k] }
	var marked bool
	o.stop = func(step string) error {
		if step == "marked" {
			marked = BootstrapInProgress(filepath.Join(dst, "var", "lib", "sandboxd", "db")) != nil
		}
		return nil
	}
	res, out, err := bootstrap(t, o)
	if err != nil {
		t.Fatalf("bootstrap: %v\n%s", err, out)
	}
	if !marked {
		t.Error("while it worked, sandboxd's check of the database's folder found no marker")
	}
	db := filepath.Join(dst, "var", "lib", "sandboxd", "db")
	if rows := dbRows(t, filepath.Join(db, "state.db")); strings.Join(rows, ",") != "sandbox-1,sandbox-2" {
		t.Errorf("restored rows = %v", rows)
	}
	raft := filepath.Join(db, "raft")
	if res.PeersFile != filepath.Join(raft, "peers.json") {
		t.Errorf("peers.json at %s, want in %s", res.PeersFile, raft)
	}
	if !exists(filepath.Join(raft, raftlogdir.RestoreRequestName)) || !exists(filepath.Join(raft, "raft-stable.bolt")) {
		t.Errorf("the Raft log or its restore request is not in %s: %v", raft, tree(t, dst))
	}
	if got := strings.Join(res.Forgot, ","); got != "gossip-peers.json,gossip-members.json" {
		t.Errorf("forgot = %s", got)
	}
	for _, f := range oldGossipCaches {
		if exists(filepath.Join(raft, f)) {
			t.Errorf("db/raft/%s survived: the server would dial the old cell", f)
		}
	}
	for _, p := range []string{"state.db", "raft", BootstrapMarker, filepath.Join("db", BootstrapMarker)} {
		if exists(filepath.Join(dst, "var", "lib", "sandboxd", p)) {
			t.Errorf("/var/lib/sandboxd/%s is there after the bootstrap", p)
		}
	}
}

// Every refusal happens before the first write: the target is as it was
// (empty on a new disk), and the code names the cause.
func TestBootstrapRefusals(t *testing.T) {
	good := newCellBackup(t, cellOpts{})
	other := caPEM(t, "another bank")
	otherID := caHashPEM(other)
	noCA := newCellBackup(t, cellOpts{noCA: true})
	worker := newCellBackup(t, cellOpts{role: "worker"})
	noTLS := newCellBackup(t, cellOpts{noNodeTLS: true})

	// An archive whose node-tls/ca.crt is another cell's, though its
	// manifest names this one.
	mixed := filepath.Join(t.TempDir(), "mixed.tgz")
	writeTar(t, mixed,
		tarEntry{name: "./" + manifestName, body: "cluster_id=" + good.clusterID + "\nsandboxd_version=v0.8.0\n"},
		tarEntry{name: "./etc/sandboxd/"},
		tarEntry{name: "./etc/sandboxd/sandboxd.env", body: "SB_NODE_ID=cell-a-server-0\nSB_RAFT_ADVERTISE_ADDR=h:7000\n"},
		tarEntry{name: "./var/lib/sandboxd/raft/raft-stable.bolt", body: "stable"},
		tarEntry{name: "./node-tls/ca.crt", body: string(other)},
		tarEntry{name: "./node-tls/node.crt", body: "node-cert-pem\n"},
		tarEntry{name: "./node-tls/node.key", body: "node-key-pem\n"})
	mixedSum, _ := fileSHA256(mixed)
	noAddr := newCellBackup(t, cellOpts{clusterEnv: "SB_ENABLE_CLUSTER=true\n"})
	pod := newCellBackup(t, cellOpts{dbPath: podDB})
	asPod := func(o *BootstrapOptions) {
		o.Input, o.SHA256, o.ClusterID, o.NodeTLS = pod.archive, pod.sum, pod.clusterID, pod.secretDir(t)
	}
	unsafe := newCellBackup(t, cellOpts{dbPath: "/data/state.db"})
	// A server's Raft log with no database beside it.
	noDB := filepath.Join(t.TempDir(), "nodb.tgz")
	writeTar(t, noDB,
		tarEntry{name: "./" + manifestName, body: "cluster_id=" + good.clusterID + "\nsandboxd_version=v0.8.0\n"},
		tarEntry{name: "./etc/sandboxd/"},
		tarEntry{name: "./etc/sandboxd/sandboxd.env", body: "SB_NODE_ID=cell-a-server-0\nSB_RAFT_ADVERTISE_ADDR=h:7000\n"},
		tarEntry{name: "./var/lib/sandboxd/raft/raft-stable.bolt", body: "stable"})
	noDBSum, _ := fileSHA256(noDB)
	notGzip := filepath.Join(t.TempDir(), "x.tgz")
	write(t, notGzip, "not a backup")
	notGzipSum, _ := fileSHA256(notGzip)

	for _, tc := range []struct {
		name  string
		edit  func(o *BootstrapOptions, dst string)
		want  string
		empty bool   // the target starts empty
		msg   string // a part of the refusal's message, when set
	}{
		{name: "another file", want: RefusedChecksum, empty: true,
			edit: func(o *BootstrapOptions, _ string) { o.SHA256 = strings.Repeat("0", 64) }},
		{name: "a disk with a cell", want: RefusedTargetNotEmpty,
			edit: func(_ *BootstrapOptions, dst string) {
				write(t, filepath.Join(dst, "etc", "sandboxd", "cluster.env"), "SB_NODE_ID=x\n")
			}},
		{name: "a disk with a database", want: RefusedTargetNotEmpty,
			edit: func(_ *BootstrapOptions, dst string) {
				write(t, filepath.Join(dst, "var", "lib", "sandboxd", "state.db"), "db")
			}},
		{name: "a disk with Raft state", want: RefusedTargetNotEmpty,
			edit: func(_ *BootstrapOptions, dst string) {
				write(t, filepath.Join(dst, "var", "lib", "sandboxd", "raft", "raft-stable.bolt"), "s")
			}},
		{name: "not an archive", want: RefusedBadArchive, empty: true,
			edit: func(o *BootstrapOptions, _ string) { o.Input, o.SHA256 = notGzip, notGzipSum }},
		{name: "a backup that names no cluster", want: RefusedNoClusterID, empty: true,
			edit: func(o *BootstrapOptions, _ string) { o.Input, o.SHA256, o.NodeTLS = noCA.archive, noCA.sum, "" }},
		{name: "another cell's backup", want: RefusedClusterID, empty: true,
			edit: func(o *BootstrapOptions, _ string) { o.ClusterID = otherID }},
		// The manifest's cluster_id alone, with no Secret to compare.
		{name: "another cell's backup, no --node-tls", want: RefusedClusterID, empty: true, msg: "this is another cell's backup",
			edit: func(o *BootstrapOptions, _ string) { o.ClusterID, o.NodeTLS = otherID, "" }},
		{name: "node-tls of another cell", want: RefusedClusterID, empty: true,
			edit: func(o *BootstrapOptions, _ string) { o.Input, o.SHA256 = mixed, mixedSum }},
		{name: "another node's backup", want: RefusedNodeID, empty: true,
			edit: func(o *BootstrapOptions, _ string) { o.NodeID = "cell-a-server-1" }},
		{name: "a backup that names no Raft address", want: RefusedBadArchive, empty: true,
			edit: func(o *BootstrapOptions, _ string) {
				o.Input, o.SHA256, o.ClusterID = noAddr.archive, noAddr.sum, noAddr.clusterID
			}},
		{name: "a worker's backup", want: RefusedNotAServer, empty: true,
			edit: func(o *BootstrapOptions, _ string) { o.Input, o.SHA256 = worker.archive, worker.sum }},
		{name: "a backup from a newer release", want: RefusedBackupTooNew, empty: true,
			edit: func(o *BootstrapOptions, _ string) { o.Version = "v0.7.9" }},
		// With no node-tls/ in the backup, the Secret is checked on its own
		// (bootstrap_nodetls_test.go has every case).
		{name: "a backup without node-tls/, and another cell's Secret", want: RefusedClusterID, empty: true,
			msg: "the node certificate Secret's ca.crt is of cluster",
			edit: func(o *BootstrapOptions, _ string) {
				o.Input, o.SHA256, o.ClusterID = noTLS.archive, noTLS.sum, noTLS.clusterID
			}},
		{name: "a backup without node-tls/, and a Secret with no certificate", want: RefusedNodeTLSMismatch, empty: true,
			edit: func(o *BootstrapOptions, _ string) {
				o.Input, o.SHA256, o.ClusterID, o.NodeTLS = noTLS.archive, noTLS.sum, noTLS.clusterID, noTLS.secretDir(t)
			}},
		{name: "a Secret with another key", want: RefusedNodeTLSMismatch, empty: true,
			edit: func(o *BootstrapOptions, _ string) { write(t, filepath.Join(o.NodeTLS, "node.key"), "node-key-pem!\n") }},
		{name: "a Secret missing a file", want: RefusedNodeTLSMismatch, empty: true,
			edit: func(o *BootstrapOptions, _ string) {
				rename(t, filepath.Join(o.NodeTLS, "node.crt"), o.NodeTLS+"-moved")
			}},
		// The places the restore writes are checked before the marker: a
		// refusal in step 5 would leave the marker and carry no code.
		{name: "a backup with no database", want: RefusedBadArchive, empty: true, msg: "the backup holds no database",
			edit: func(o *BootstrapOptions, _ string) { o.Input, o.SHA256, o.NodeTLS = noDB, noDBSum, "" }},
		{name: "a backup whose database is outside /var/lib/sandboxd", want: RefusedBadArchive, empty: true, msg: `SB_DB_PATH "/data/state.db" is not in /var/lib/sandboxd`,
			edit: func(o *BootstrapOptions, _ string) {
				o.Input, o.SHA256, o.ClusterID, o.NodeTLS = unsafe.archive, unsafe.sum, unsafe.clusterID, unsafe.secretDir(t)
			}},
		{name: "a machine cell's backup into a server pod", want: RefusedLayout, empty: true, msg: "opens its database at " + podDB,
			edit: func(o *BootstrapOptions, dst string) {
				o.liveRoot = dst
				o.getenv = func(k string) string { return map[string]string{"SB_DB_PATH": podDB}[k] }
			}},
		{name: "a server pod's backup onto a machine whose sandboxd opens the default", want: RefusedLayout, empty: true, msg: "the backup's database goes to " + podDB,
			edit: func(o *BootstrapOptions, dst string) {
				asPod(o)
				o.liveRoot = dst
				o.getenv = func(k string) string {
					return map[string]string{"SB_DB_PATH": "/var/lib/sandboxd/state.db"}[k]
				}
			}},
		// #2202: in a pod the operator made, peers.json is the only place
		// the new address lands. Refused before anything is read.
		{name: "an operator's pod with no --advertise", want: RefusedNoAdvertise, empty: true, msg: "give --advertise <node-id>.<cluster>-servers.<namespace>.svc",
			edit: func(o *BootstrapOptions, _ string) {
				o.Advertise, o.SHA256 = "", strings.Repeat("0", 64) // the checksum would refuse next
				o.getenv = func(k string) string { return map[string]string{"SB_UPGRADE_DRIVER": " operator "}[k] }
			}},
		{name: "a pod disk with a database", want: RefusedTargetNotEmpty, msg: "db/state.db exists",
			edit: func(o *BootstrapOptions, dst string) {
				asPod(o)
				write(t, filepath.Join(dst, "var", "lib", "sandboxd", "db", "state.db"), "db")
			}},
		{name: "a pod disk with Raft state", want: RefusedTargetNotEmpty, msg: "db/raft exists",
			edit: func(o *BootstrapOptions, dst string) {
				asPod(o)
				write(t, filepath.Join(dst, "var", "lib", "sandboxd", "db", "raft", "raft-stable.bolt"), "s")
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			o := good.opts(t)
			o.TargetRoot = dst
			tc.edit(&o, dst)
			before := tree(t, dst)
			if tc.empty && len(before) != 1 {
				t.Fatalf("target not empty before: %v", before)
			}
			_, out, err := bootstrap(t, o)
			var refused *RefusalError
			if !errors.As(err, &refused) || refused.Code != tc.want {
				t.Fatalf("err = %v, want a refusal %s\n%s", err, tc.want, out)
			}
			if !strings.Contains(refused.Msg, tc.msg) {
				t.Errorf("refusal = %q, want it to say %q", refused.Msg, tc.msg)
			}
			if strings.Contains(refused.Msg, "node-key-pem") {
				t.Errorf("the refusal shows key bytes: %s", refused.Msg)
			}
			if after := tree(t, dst); strings.Join(after, "\n") != strings.Join(before, "\n") {
				t.Errorf("target changed:\nbefore %v\nafter  %v", before, after)
			}
		})
	}
}

// A running sandboxd on this machine stops a bootstrap before the copy,
// onto its own root or onto another disk: the last step (peers.json, by
// RecoverQuorum) needs it stopped, and a run that began would stop there
// half done. With it stopped, the same run finishes.
func TestBootstrapUnderARunningSandboxd(t *testing.T) {
	b := newCellBackup(t, cellOpts{})
	for _, tc := range []struct {
		name string
		live bool // the target is this machine's root
	}{
		{name: "onto this machine's root", live: true},
		{name: "onto another disk", live: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := b.opts(t)
			h := &fakeHost{active: true}
			o.TargetRoot, o.liveRoot, o.Host = t.TempDir(), t.TempDir(), h
			if tc.live {
				o.liveRoot = o.TargetRoot
			}
			// A copy before the check would refuse NoSpace instead.
			o.freeSpace = func(string) (uint64, error) { return 0, nil }
			_, out, err := bootstrap(t, o)
			var refused *RefusalError
			if err == nil || errors.As(err, &refused) || !strings.Contains(err.Error(), "sandboxd is running on this machine; stop it first (sudo systemctl stop sandboxd)") {
				t.Fatalf("err = %v, want the running sandboxd\n%s", err, out)
			}
			if got := tree(t, o.TargetRoot); len(got) != 1 {
				t.Fatalf("wrote %v under a running sandboxd", got)
			}
			h.active, o.freeSpace = false, nil
			if _, out, err := bootstrap(t, o); err != nil {
				t.Fatalf("with sandboxd stopped: %v\n%s", err, out)
			}
			if err := BootstrapInProgress(filepath.Join(o.TargetRoot, "var", "lib", "sandboxd")); err != nil {
				t.Fatalf("the bootstrap did not finish: %v", err)
			}
		})
	}
}

// --advertise stays optional off the operator's pods (#2202): on a machine,
// and in a pod made by hand, where KUBERNETES_SERVICE_HOST is set but the
// restored env files are what sandboxd reads.
func TestBootstrapAdvertiseOffTheOperator(t *testing.T) {
	good := newCellBackup(t, cellOpts{})
	for _, tc := range []struct {
		name      string
		advertise string
		env       map[string]string
		peer      string // the voter's address in peers.json
	}{
		{name: "a machine, no --advertise", peer: "cell-a-server-0.cell-a.old.svc:7000"},
		{name: "a pod made by hand, no --advertise", env: map[string]string{"KUBERNETES_SERVICE_HOST": "10.96.0.1", "KUBERNETES_SERVICE_PORT": "443"},
			peer: "cell-a-server-0.cell-a.old.svc:7000"},
		{name: "SB_UPGRADE_DRIVER empty", env: map[string]string{"SB_UPGRADE_DRIVER": ""}, peer: "cell-a-server-0.cell-a.old.svc:7000"},
		{name: "an operator's pod with --advertise", advertise: "cell-a-server-0.cell-a-servers.new.svc",
			env: map[string]string{"SB_UPGRADE_DRIVER": "operator"}, peer: "cell-a-server-0.cell-a-servers.new.svc:7000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := good.opts(t)
			o.Advertise = tc.advertise
			o.getenv = func(k string) string { return tc.env[k] }
			res, out, err := bootstrap(t, o)
			if err != nil {
				t.Fatalf("bootstrap: %v\n%s", err, out)
			}
			if res.RaftAddress != tc.peer {
				t.Errorf("Raft address = %q, want %q", res.RaftAddress, tc.peer)
			}
		})
	}
}

func TestBootstrapUsage(t *testing.T) {
	good := newCellBackup(t, cellOpts{})
	for _, tc := range []struct {
		name string
		edit func(o *BootstrapOptions)
	}{
		{"no input", func(o *BootstrapOptions) { o.Input = "" }},
		{"a short sha256", func(o *BootstrapOptions) { o.SHA256 = "abc" }},
		{"a cluster id without its prefix", func(o *BootstrapOptions) { o.ClusterID = strings.TrimPrefix(o.ClusterID, "sha256:") }},
		{"no node id", func(o *BootstrapOptions) { o.NodeID = "" }},
		{"an address with a port", func(o *BootstrapOptions) { o.Advertise = "host:7000" }},
		{"a URL", func(o *BootstrapOptions) { o.Advertise = "https://host" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := good.opts(t)
			tc.edit(&o)
			if _, _, err := bootstrap(t, o); !errors.Is(err, ErrUsage) {
				t.Fatalf("err = %v, want a usage error", err)
			}
		})
	}
	o := good.opts(t)
	o.Input = filepath.Join(t.TempDir(), "gone.tgz")
	if _, _, err := bootstrap(t, o); err == nil || errors.As(err, new(*RefusalError)) {
		t.Fatalf("a missing archive: err = %v, want a plain error", err)
	}
}

// A pod killed at any step runs the restore again with the same inputs and
// ends as one clean run does. Until then sandboxd refuses to start.
func TestBootstrapRunsAgainAfterACrash(t *testing.T) {
	b := newCellBackup(t, cellOpts{})
	clean := t.TempDir()
	o := b.opts(t)
	o.TargetRoot = clean
	if _, out, err := bootstrap(t, o); err != nil {
		t.Fatalf("clean run: %v\n%s", err, out)
	}
	want := settled(t, clean)
	crash := errors.New("killed")
	for _, step := range []string{"copied", "checked", "marked", "restored", "rehomed", "verified", "peers"} {
		t.Run(step, func(t *testing.T) {
			dst := t.TempDir()
			o := b.opts(t)
			o.TargetRoot = dst
			o.stop = func(s string) error {
				if s == step {
					return crash
				}
				return nil
			}
			if _, _, err := bootstrap(t, o); !errors.Is(err, crash) {
				t.Fatalf("err = %v, want the crash", err)
			}
			lib := filepath.Join(dst, "var", "lib", "sandboxd")
			if step == "copied" || step == "checked" {
				if got := tree(t, dst); len(got) != 1 {
					t.Fatalf("a crash before the marker wrote %v", got)
				}
			} else if err := BootstrapInProgress(lib); err == nil {
				t.Fatal("sandboxd would start on half a restore")
			}
			o.stop = nil
			if _, out, err := bootstrap(t, o); err != nil {
				t.Fatalf("second run: %v\n%s", err, out)
			}
			if got := settled(t, dst); strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("after a crash at %s:\n%s\nwant:\n%s", step, strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

// A run again is the stopped run only with its archive: another one, or a
// marker that names none, is refused before any write, with both SHA-256s
// named. The same archive, its SHA-256 given in capitals, still finishes.
func TestBootstrapRefusesAnotherArchive(t *testing.T) {
	b := newCellBackup(t, cellOpts{})
	other := b.repacked(t)
	if other.sum == b.sum {
		t.Fatal("the repacked archive has the first one's SHA-256")
	}
	for _, tc := range []struct {
		name   string
		b      cellBackup
		mark   string // the marker's body after the crash; "" keeps it
		upper  bool   // --sha256 in capitals
		want   string // "" is success
		msg    string
		folder bool // the marker is a folder: no code, a plain error
	}{
		{name: "another archive", b: other, want: RefusedArchiveChanged,
			msg: "restored the archive with SHA-256 " + b.sum + "; this one's is " + other.sum + ": run again with that archive, or clear the half-done bootstrap first"},
		{name: "a marker that names no archive", b: b, mark: "2026-12-25T10:00:00Z\n", want: RefusedArchiveChanged,
			msg: BootstrapMarker + " names no archive, so the bootstrap that did not finish on this disk may have restored another one; this one's SHA-256 is " + b.sum},
		{name: "a marker that names another archive", b: b, mark: "2026-12-25T10:00:00Z\n" + markSHAKey + other.sum + "\n", want: RefusedArchiveChanged,
			msg: "restored the archive with SHA-256 " + other.sum + "; this one's is " + b.sum},
		{name: "a marker it cannot read", b: b, folder: true, msg: "read the marker of the run that did not finish"},
		{name: "the same archive", b: b, upper: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			o := b.opts(t)
			o.TargetRoot = dst
			crash := errors.New("killed")
			o.stop = func(s string) error {
				if s == "restored" {
					return crash
				}
				return nil
			}
			if _, _, err := bootstrap(t, o); !errors.Is(err, crash) {
				t.Fatalf("err = %v, want the crash", err)
			}
			lib := filepath.Join(dst, "var", "lib", "sandboxd")
			marker := filepath.Join(lib, BootstrapMarker)
			if !strings.Contains(read(t, marker), markSHAKey+b.sum+"\n") {
				t.Fatalf("the marker does not name the archive:\n%s", read(t, marker))
			}
			switch {
			case tc.folder:
				if err := os.Remove(marker); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(marker, 0o700); err != nil {
					t.Fatal(err)
				}
			case tc.mark != "":
				write(t, marker, tc.mark)
			}
			before := tree(t, dst)
			o = tc.b.opts(t)
			o.TargetRoot = dst
			if tc.upper {
				o.SHA256 = strings.ToUpper(o.SHA256)
			}
			_, out, err := bootstrap(t, o)
			if tc.want == "" && tc.msg == "" {
				if err != nil {
					t.Fatalf("second run: %v\n%s", err, out)
				}
				if err := BootstrapInProgress(lib); err != nil {
					t.Error(err)
				}
				return
			}
			var refused *RefusalError
			switch {
			case tc.want == "" && (err == nil || errors.As(err, &refused) || !strings.Contains(err.Error(), tc.msg)):
				t.Fatalf("err = %v, want a plain error saying %q\n%s", err, tc.msg, out)
			case tc.want != "" && (!errors.As(err, &refused) || refused.Code != tc.want || !strings.Contains(refused.Msg, tc.msg)):
				t.Fatalf("err = %v, want %s saying %q\n%s", err, tc.want, tc.msg, out)
			}
			if after := tree(t, dst); strings.Join(after, "\n") != strings.Join(before, "\n") {
				t.Errorf("the refusal changed the disk:\n%s\nwas:\n%s", strings.Join(after, "\n"), strings.Join(before, "\n"))
			}
			if BootstrapInProgress(lib) == nil {
				t.Error("the marker is gone: sandboxd would start on half a restore")
			}
		})
	}
}

// repacked is the same backup in another archive, as another day's backup
// of a server that wrote nothing since looks: other bytes, other SHA-256.
func (b cellBackup) repacked(t *testing.T) cellBackup {
	t.Helper()
	f, err := os.Open(b.archive)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	zw.Comment = "another day"
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	b.archive = filepath.Join(t.TempDir(), "repacked.tar.gz")
	write(t, b.archive, buf.String())
	if b.sum, err = fileSHA256(b.archive); err != nil {
		t.Fatal(err)
	}
	return b
}

// settled is what a node starts from: the files sandboxd reads, without the
// restore's moved-aside copies (named by time) and the restore request's
// stamp.
func settled(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	for _, f := range tree(t, root) {
		if strings.Contains(f, ".pre-restore-") || strings.Contains(f, raftlogdir.RestoreRequestName) {
			continue
		}
		out = append(out, f)
	}
	return out
}

// With wrapped custody the key store must open the restored key before the
// node may start: a failure stops the run with the marker in place. On a
// server pod the key stays in /var/lib/sandboxd, and the marker is in the
// database's folder, /var/lib/sandboxd/db.
func TestBootstrapVerifiesAWrappedKey(t *testing.T) {
	for _, layout := range []struct{ name, dbPath, state string }{
		{"a machine", "", "var/lib/sandboxd"},
		{"a server pod", podDB, "var/lib/sandboxd/db"},
	} {
		b := newCellBackup(t, cellOpts{wrapped: true, dbPath: layout.dbPath})
		for _, tc := range []struct {
			name    string
			verify  error
			wantErr bool
		}{
			{"opens", nil, false},
			{"the key store is out of reach", errors.New("dial kms: timeout"), true},
		} {
			t.Run(layout.name+"/"+tc.name, func(t *testing.T) {
				dst := t.TempDir()
				o := b.opts(t)
				o.TargetRoot = dst
				var got string
				o.VerifyKey = func(_ context.Context, dir string) error { got = dir; return tc.verify }
				_, _, err := bootstrap(t, o)
				if (err != nil) != tc.wantErr {
					t.Fatalf("err = %v, want error %v", err, tc.wantErr)
				}
				if got != filepath.Join(dst, "etc", "sandboxd") {
					t.Errorf("verified with %q", got)
				}
				if inProgress := BootstrapInProgress(filepath.Join(dst, filepath.FromSlash(layout.state))) != nil; inProgress != tc.wantErr {
					t.Errorf("in progress = %v, want %v", inProgress, tc.wantErr)
				}
			})
		}
	}
	// A file-custody archive asks the key store nothing.
	plain := newCellBackup(t, cellOpts{})
	o := plain.opts(t)
	o.VerifyKey = func(context.Context, string) error { t.Error("verified a file-custody key"); return nil }
	if _, out, err := bootstrap(t, o); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// A gossip cache it cannot remove stops the run with the disk marked: the
// server must not start with the old cell's addresses.
func TestBootstrapStopsWhenAGossipCacheStays(t *testing.T) {
	b := newCellBackup(t, cellOpts{peersFolder: true})
	dst := t.TempDir()
	o := b.opts(t)
	o.TargetRoot = dst
	_, out, err := bootstrap(t, o)
	if err == nil || !strings.Contains(err.Error(), "forget the old cell's gossip peers") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if BootstrapInProgress(filepath.Join(dst, "var", "lib", "sandboxd")) == nil {
		t.Fatal("the disk is not marked")
	}
}

func TestRehome(t *testing.T) {
	const oldRaft = "cell-a-server-0.cell-a.old.svc:7000"
	for _, tc := range []struct {
		name, sandboxdEnv, clusterEnv, oldRaft, advertise string
		want                                              []string // lines the two files hold after
		wantRaft                                          string
		wantErr                                           bool
	}{
		{name: "no new address: only the old peers go", clusterEnv: oldClusterEnv, oldRaft: oldRaft,
			want:     []string{"SB_RAFT_ADVERTISE_ADDR=cell-a-server-0.cell-a.old.svc:7000"},
			wantRaft: oldRaft},
		{name: "the same address", clusterEnv: oldClusterEnv, oldRaft: oldRaft, advertise: "cell-a-server-0.cell-a.old.svc",
			want:     []string{"SB_API_ADVERTISE_URL=http://cell-a-server-0.cell-a.old.svc:8080"},
			wantRaft: oldRaft},
		{name: "an IP address", clusterEnv: "SB_RAFT_ADVERTISE_ADDR=10.0.0.5:7000\nSB_API_ADVERTISE_URL=http://10.0.0.5\nSB_DATA_PLANE_ADVERTISE_HOST=10.0.0.5\n",
			oldRaft: "10.0.0.5:7000", advertise: "10.0.0.9",
			want:     []string{"SB_API_ADVERTISE_URL=http://10.0.0.9", "SB_DATA_PLANE_ADVERTISE_HOST=10.0.0.9"},
			wantRaft: "10.0.0.9:7000"},
		// A node set up by hand keeps its addresses in sandboxd.env, and
		// has no cluster.env: the lines move where they are.
		{name: "addresses in sandboxd.env", sandboxdEnv: "SB_DB_PATH=/x\nSB_RAFT_ADVERTISE_ADDR=10.0.0.5:7000\nSB_BOOTSTRAP_PEERS=10.0.0.6:7000\n",
			oldRaft: "10.0.0.5:7000", advertise: "10.0.0.9",
			want:     []string{"SB_DB_PATH=/x", "SB_RAFT_ADVERTISE_ADDR=10.0.0.9:7000"},
			wantRaft: "10.0.0.9:7000"},
		{name: "an unreadable Raft address", clusterEnv: "SB_RAFT_ADVERTISE_ADDR=nohost\n", oldRaft: "nohost", advertise: "x", wantErr: true},
		{name: "an env file that is a folder", clusterEnv: "/", oldRaft: oldRaft, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range map[string]string{"sandboxd.env": tc.sandboxdEnv, "cluster.env": tc.clusterEnv} {
				switch body {
				case "":
				case "/":
					if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
						t.Fatal(err)
					}
				default:
					write(t, filepath.Join(dir, name), body)
				}
			}
			raft, _, err := rehome(dir, tc.oldRaft, tc.advertise)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v", err)
			}
			if tc.wantErr {
				return
			}
			if raft != tc.wantRaft {
				t.Errorf("raft address = %s, want %s", raft, tc.wantRaft)
			}
			var got string
			for _, name := range []string{"sandboxd.env", "cluster.env"} {
				if b, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
					got += string(b)
				}
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w+"\n") {
					t.Errorf("the env files lack %q:\n%s", w, got)
				}
			}
			if strings.Contains(got, "SB_BOOTSTRAP_PEERS") {
				t.Errorf("old peers kept:\n%s", got)
			}
		})
	}
	for _, tc := range []struct{ v, old, host, want string }{
		{"https://[fd00::1]:7002", "fd00::1", "h", "https://h:7002"},
		{"http://other:8080", "old", "h", "http://other:8080"},
		{"%zz://x", "old", "h", "%zz://x"},
		{"other:7000", "old", "h", "other:7000"},
		{"other", "old", "h", "other"},
	} {
		if got, _ := moveHost(tc.v, tc.old, tc.host); got != tc.want {
			t.Errorf("moveHost(%q) = %q, want %q", tc.v, got, tc.want)
		}
	}
}

// sandboxd will not start on a disk a bootstrap has not finished.
func TestBootstrapInProgress(t *testing.T) {
	dir := t.TempDir()
	if err := BootstrapInProgress(dir); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, BootstrapMarker), "2026-12-25T10:00:00Z\n")
	if err := BootstrapInProgress(dir); err == nil || !strings.Contains(err.Error(), "restore --bootstrap") {
		t.Fatalf("err = %v", err)
	}
	// A state folder that is a file holds no marker: opening the store
	// names that problem.
	file := filepath.Join(dir, "file")
	write(t, file, "x")
	if err := BootstrapInProgress(file); err != nil {
		t.Fatal(err)
	}
	// One it cannot look into is not a start.
	locked := filepath.Join(dir, "locked")
	write(t, filepath.Join(locked, "x"), "x")
	chmod(t, locked, 0)
	t.Cleanup(func() { chmod(t, locked, 0o755) })
	if os.Geteuid() != 0 {
		if err := BootstrapInProgress(locked); err == nil || !strings.Contains(err.Error(), "check ") {
			t.Fatalf("an unreadable state folder: err = %v", err)
		}
	}
}

// The cluster id a backup records is the cluster's own (cluster.CACertHash
// of the bundle's first certificate).
func TestClusterIDMatchesTheCluster(t *testing.T) {
	ca := caPEM(t, "root")
	block, _ := pem.Decode(ca)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte("x")})
	for _, tc := range []struct {
		name string
		pem  []byte
		want string
	}{
		{"one certificate", ca, cluster.CACertHash(cert)},
		{"a bundle: the first", append(append([]byte{}, ca...), caPEM(t, "second")...), cluster.CACertHash(cert)},
		{"another block first", append(append([]byte{}, key...), ca...), cluster.CACertHash(cert)},
		{"no PEM", []byte("junk"), ""},
		{"a broken certificate", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}), ""},
	} {
		if got := caHashPEM(tc.pem); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	// The TLS folder wins over the CA folder, as the cluster loads it.
	tlsDir, caDir := t.TempDir(), t.TempDir()
	write(t, filepath.Join(tlsDir, "ca.crt"), string(ca))
	write(t, filepath.Join(caDir, "ca.crt"), string(caPEM(t, "built-in")))
	if got := clusterIDOf(Node{ClusterTLSDir: tlsDir, ClusterCADir: caDir}); got != cluster.CACertHash(cert) {
		t.Errorf("clusterIDOf = %s", got)
	}
	if got := clusterIDOf(Node{ClusterCADir: tlsDir}); got != cluster.CACertHash(cert) {
		t.Errorf("clusterIDOf, CA folder only = %s", got)
	}
	if got := clusterIDOf(Node{ClusterTLSDir: t.TempDir()}); got != "" {
		t.Errorf("no bundle: %s", got)
	}
}

// --with-node-tls takes the cert Secret's files through their links, as a
// Secret volume holds them; without it the archive has no key. Either way
// the manifest names the cluster.
func TestBackupWithNodeTLS(t *testing.T) {
	b := newCellBackup(t, cellOpts{nodeKeyLink: true})
	files, hdrs := readArchive(t, b.archive)
	if files["node-tls/node.key"] != "node-key-pem\n" || files["node-tls/node.crt"] != "node-cert-pem\n" || caHashPEM([]byte(files["node-tls/ca.crt"])) != b.clusterID {
		t.Errorf("node-tls = %q %q", files["node-tls/node.key"], files["node-tls/node.crt"])
	}
	if h := hdrs["node-tls/node.key"]; h == nil || h.Mode&0o077 != 0 {
		t.Errorf("node.key header = %+v, want a 0600 file", h)
	}
	if !strings.Contains(files[manifestName], "cluster_id="+b.clusterID+"\n") {
		t.Errorf("manifest:\n%s", files[manifestName])
	}
	plain := newCellBackup(t, cellOpts{noNodeTLS: true})
	files, _ = readArchive(t, plain.archive)
	for name := range files {
		if strings.HasPrefix(name, "node-tls") {
			t.Errorf("a backup without --with-node-tls holds %s", name)
		}
	}
	if !strings.Contains(files[manifestName], "cluster_id=sha256:") {
		t.Errorf("manifest:\n%s", files[manifestName])
	}

	// No certificate folder of its own: a usage error. A missing file: an
	// error naming it.
	n := newNode(t, "SB_NODE_ID=a\n")
	_, err := Backup(context.Background(), BackupOptions{ConfigDir: n.etc, Output: filepath.Join(n.dir, "b.tgz"), WithNodeTLS: true, Host: &fakeHost{}})
	if !errors.Is(err, ErrUsage) {
		t.Fatalf("err = %v, want a usage error", err)
	}
	tls := filepath.Join(n.dir, "tls")
	write(t, filepath.Join(n.etc, "cluster.env"), "SB_CLUSTER_TLS_DIR="+tls+"\n")
	write(t, filepath.Join(tls, "ca.crt"), string(caPEM(t, "r")))
	_, err = Backup(context.Background(), BackupOptions{ConfigDir: n.etc, Output: filepath.Join(n.dir, "b.tgz"), WithNodeTLS: true, Host: &fakeHost{}})
	if err == nil || !strings.Contains(err.Error(), "node.crt") {
		t.Fatalf("err = %v, want one naming node.crt", err)
	}
	write(t, filepath.Join(tls, "node.crt"), strings.Repeat("x", maxNodeTLSBytes+1))
	write(t, filepath.Join(tls, "node.key"), "k")
	_, err = Backup(context.Background(), BackupOptions{ConfigDir: n.etc, Output: filepath.Join(n.dir, "b.tgz"), WithNodeTLS: true, Host: &fakeHost{}})
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("err = %v, want a size refusal", err)
	}
}

// A plain restore of an archive taken with --with-node-tls lands no key:
// the Secret is its one home.
func TestRestoreLeavesNodeTLSOut(t *testing.T) {
	b := newCellBackup(t, cellOpts{})
	dst := t.TempDir()
	if _, out, err := restore(t, RestoreOptions{Input: b.archive, TargetRoot: dst}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, f := range tree(t, dst) {
		if strings.Contains(f, "node-tls") || strings.Contains(f, "node-key-pem") {
			t.Errorf("restored %s", f)
		}
	}
}
