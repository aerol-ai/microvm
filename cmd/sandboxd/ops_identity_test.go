package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/aerol-ai/microvm/pkg/backupcrypt"
)

// sandboxd restore --identity opens a backup a server encrypted for its
// SB_BACKUP_RECIPIENTS (#2667). Without a key that opens it, the restore
// stops before it changes anything; a key that does not parse is a usage
// error.
func TestRestoreCLIEncryptedArchive(t *testing.T) {
	_, lib, _ := opsNode(t)
	plain := filepath.Join(t.TempDir(), "b.tgz")
	defaults := t.TempDir()
	if err := os.WriteFile(filepath.Join(defaults, "sandboxd.env"), []byte("SB_NODE_ID=server-1\nSB_RAFT_ADVERTISE_ADDR=10.0.0.5:7000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runBackupCLI([]string{"--config-dir", defaults, "--state-db", filepath.Join(lib, "state.db"), "--raft-dir", filepath.Join(lib, "raft"),
		"--key-file", filepath.Join(lib, "key"), "--output", plain}, &stdout, &stderr); code != 0 {
		t.Fatalf("backup exit %d: %s", code, stderr.String())
	}

	cust, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := backupcrypt.ParseRecipients("customer=" + cust.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(plain)
	if err != nil {
		t.Fatal(err)
	}
	var sealed bytes.Buffer
	w, err := backupcrypt.Encrypt(context.Background(), &sealed, rs, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	archive := filepath.Join(dir, "b.tgz.age")
	keyFile := filepath.Join(dir, "customer.key")
	if err := os.WriteFile(archive, sealed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte(cust.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	restored := func(root string) bool {
		_, err := os.Stat(filepath.Join(root, "var", "lib", "sandboxd", "raft", "raft-stable.bolt"))
		return err == nil
	}
	for _, tc := range []struct {
		name string
		args []string
		code int
		say  string
	}{
		{name: "no key", code: 1, say: "no key was given"},
		{name: "a key file that is not one", args: []string{"--identity", archive}, code: 2, say: "--identity: identity"},
		{name: "a missing key file", args: []string{"--identity", filepath.Join(dir, "none")}, code: 2, say: "--identity: identity"},
		{name: "a KMS alias", args: []string{"--identity", "awskms:arn:aws:kms:eu-west-1:111122223333:alias/backup"}, code: 2, say: "alias"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			var stderr bytes.Buffer
			args := append([]string{"--input", archive, "--target-root", root, "--force"}, tc.args...)
			if code := runRestoreCLI(args, &stdout, &stderr); code != tc.code || !strings.Contains(stderr.String(), tc.say) {
				t.Fatalf("exit %d, want %d saying %q:\n%s", code, tc.code, tc.say, stderr.String())
			}
			if restored(root) {
				t.Fatal("restored without a key that opens the backup")
			}
		})
	}
	root := t.TempDir()
	stderr.Reset()
	if code := runRestoreCLI([]string{"--input", archive, "--target-root", root, "--force", "--identity", keyFile}, &stdout, &stderr); code != 0 {
		t.Fatalf("restore exit %d: %s", code, stderr.String())
	}
	if !restored(root) {
		t.Fatal("the encrypted backup did not restore")
	}
}
