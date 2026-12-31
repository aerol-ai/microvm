package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/nodeops"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/secrets/pkcs11"
)

// bootstrapBackup is opsNode's server with a cert folder of its own (an
// external CA on Kubernetes), backed up with --with-node-tls: the archive,
// its SHA-256, the cluster id and the cert folder.
func bootstrapBackup(t *testing.T) (archive, sum, clusterID, tls string) {
	t.Helper()
	etc, _, _ := opsNode(t)
	return bootstrapBackupOf(t, etc)
}

func bootstrapBackupOf(t *testing.T, etc string) (archive, sum, clusterID, tls string) {
	t.Helper()
	tls = filepath.Join(t.TempDir(), "tls")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bank root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	files := map[string]string{
		filepath.Join(tls, "ca.crt"):      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		filepath.Join(tls, "node.crt"):    "node-cert\n",
		filepath.Join(tls, "node.key"):    "node-key\n",
		filepath.Join(etc, "cluster.env"): "SB_CLUSTER_TLS_DIR=" + tls + "\nSB_CLUSTER_CA_DIR=" + filepath.Join(tls, "none") + "\n",
	}
	for p, body := range files {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The backup's env names the default database path, as an installed
	// node's does: a restore writes the database and the Raft log only
	// under /var/lib/sandboxd. The flags point at this node's files.
	envFile := filepath.Join(etc, "sandboxd.env")
	raw, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	var env strings.Builder
	var db string
	for _, line := range strings.SplitAfter(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "SB_DB_PATH="); ok {
			db = strings.TrimSpace(v)
			continue
		}
		env.WriteString(line)
	}
	if err := os.WriteFile(envFile, []byte(env.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	archive = filepath.Join(t.TempDir(), "b.tgz")
	args := []string{"--config-dir", etc, "--output", archive, "--with-node-tls"}
	if db != "" {
		args = append(args, "--state-db", db, "--raft-dir", filepath.Join(filepath.Dir(db), "raft"))
	}
	var stderr bytes.Buffer
	if code := runBackupCLI(args, io.Discard, &stderr); code != 0 {
		t.Fatalf("backup exit %d: %s", code, stderr.String())
	}
	raw, err = os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(raw)
	return archive, hex.EncodeToString(s[:]), cluster.CACertHash(ca), tls
}

// `sandboxd restore --bootstrap` starts a new cell from server 0's backup;
// a refusal is exit status 3 with its code on the last line, which the
// operator reads from the pod.
func TestRestoreBootstrapCLI(t *testing.T) {
	archive, sum, id, tls := bootstrapBackup(t)
	root := t.TempDir()
	args := func(extra ...string) []string {
		return append([]string{"--bootstrap", "--input", archive, "--sha256", sum, "--cluster-id", id,
			"--node-id", "server-1", "--advertise", "server-1.new.svc", "--node-tls", tls, "--target-root", root}, extra...)
	}
	var stdout, stderr bytes.Buffer
	if code := runRestoreCLI(args(), &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, stderr.String(), stdout.String())
	}
	peers, err := os.ReadFile(filepath.Join(root, "var", "lib", "sandboxd", "raft", "peers.json"))
	if err != nil || !strings.Contains(string(peers), `"address": "server-1.new.svc:7000"`) {
		t.Fatalf("peers.json %q %v\n%s", peers, err, stdout.String())
	}

	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"another cell", []string{"--bootstrap", "--input", archive, "--sha256", sum, "--cluster-id", "sha256:" + strings.Repeat("0", 64),
			"--node-id", "server-1", "--target-root", t.TempDir()}, exitRefused, "sandboxd restore: refused (ClusterIDMismatch): "},
		{"a disk in use", args(), exitRefused, "sandboxd restore: refused (TargetNotEmpty): "},
		{"bootstrap flags alone", []string{"--input", archive, "--force", "--cluster-id", id}, 2, "go with --bootstrap"},
		{"--force with --bootstrap", append(args(), "--force"), 2, "do not go with --bootstrap"},
		{"--start with --bootstrap", append(args(), "--start"), 2, "do not go with --bootstrap"},
		{"a bad sha256", []string{"--bootstrap", "--input", archive, "--sha256", "x", "--cluster-id", id, "--node-id", "server-1"}, 2, "--sha256 must be"},
		{"a missing archive", []string{"--bootstrap", "--input", filepath.Join(t.TempDir(), "x"), "--sha256", sum, "--cluster-id", id, "--node-id", "server-1"}, 1, "backup archive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			code := runRestoreCLI(tc.args, io.Discard, &stderr)
			lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
			last := lines[len(lines)-1]
			if code != tc.code || !strings.Contains(stderr.String(), tc.want) || (tc.code == exitRefused && !strings.HasPrefix(last, tc.want)) {
				t.Errorf("exit %d, want %d with %q:\n%s", code, tc.code, tc.want, stderr.String())
			}
		})
	}
}

// With wrapped custody the restore asks the key store to open the restored
// key before it lets the node start; when it cannot, the run stops (exit
// 1) with the disk still marked, and a second run finishes it.
func TestRestoreBootstrapVerifiesTheWrappedKey(t *testing.T) {
	_, _, fake := keyEnv(t, nil)
	etc, lib, _ := opsNode(t)
	for _, k := range []string{"SB_NODE_ID", "SB_RAFT_ADVERTISE_ADDR", "SB_CLUSTER_TLS_DIR", "SB_CLUSTER_CA_DIR"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	env := filepath.Join(etc, "sandboxd.env")
	raw, err := os.ReadFile(env)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, []byte("SB_PAT_TOKEN=operator-pat\nSB_CREDENTIAL_KEY_CUSTODY=wrapped\nSB_SECRET_PROVIDER=awskms\nSB_SECRET_AWS_KMS_KEY_ID=alias/aerolvm\n"+
		"SB_CREDENTIAL_ENCRYPTION_KEY_WRAPPED_PATH="+filepath.Join(lib, "credential_encryption.key.wrapped")+"\n")...)
	if err := os.WriteFile(env, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runKey(t, "wrap", "--generate", "--env-file", env); err != nil {
		t.Fatalf("generate: %v\n%s", err, out)
	}
	archive, sum, id, tls := bootstrapBackupOf(t, etc)
	root := t.TempDir()
	args := []string{"--bootstrap", "--input", archive, "--sha256", sum, "--cluster-id", id, "--node-id", "server-1", "--node-tls", tls, "--target-root", root}

	orig := openKeyStore
	openKeyStore = func(context.Context, config.Config) (secrets.DataKeyWrapper, *pkcs11.Info, func(), error) {
		return nil, nil, nil, errors.New("dial kms: timeout")
	}
	var stdout, stderr bytes.Buffer
	if code := runRestoreCLI(args, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "the key store did not open it") {
		t.Fatalf("exit %d:\n%s", code, stderr.String())
	}
	state := filepath.Join(root, "var", "lib", "sandboxd")
	if err := nodeops.BootstrapInProgress(state); err == nil {
		t.Fatal("the disk is not marked: sandboxd would start on a key nobody opened")
	}

	openKeyStore = func(context.Context, config.Config) (secrets.DataKeyWrapper, *pkcs11.Info, func(), error) {
		return fake, nil, func() {}, nil
	}
	t.Cleanup(func() { openKeyStore = orig })
	stdout.Reset()
	if code := runRestoreCLI(args, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "unwraps through awskms") {
		t.Fatalf("exit %d:\n%s\n%s", code, stdout.String(), stderr.String())
	}
	if err := nodeops.BootstrapInProgress(state); err != nil {
		t.Fatal(err)
	}
}
