package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/nodeops"
	"github.com/aerol-ai/microvm/pkg/backupcrypt"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// A server with SB_BACKUP_RECIPIENTS encrypts its online backup as it
// writes it (#2667). The real staging folder, online-backup/ next to the
// database, is looked at when it holds the most: the Raft copy and the
// whole archive, just before its rename. No file there is a
// gzip stream then, so no plain archive was ever on the disk. What the
// route sends is the same encrypted file, and its SHA-256 is of those
// bytes.
func TestOnlineBackupEncryptsInTheStagingFolder(t *testing.T) {
	cust, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	rs, err := backupcrypt.ParseRecipients("customer=" + cust.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		recipients []backupcrypt.Recipient
		format     string
	}{
		{name: "encrypted", recipients: rs, format: backupcrypt.FormatAge},
		// The same check finds the plain archive when there are no
		// recipients: it can fail.
		{name: "plain", format: backupcrypt.FormatPlain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &backupCluster{Noop: cluster.NewNoop("server-0", "", "")}
			s, lib := onlineBackupService(t, c)
			s.cfg.BackupRecipients = tc.recipients
			staging := filepath.Join(lib, onlineBackupDirName)
			var gzipped []string
			seen := false
			reset := nodeops.SetArchiveWrittenHookForTest(func(tmp string) {
				seen = true
				if !strings.HasPrefix(tmp, staging+string(filepath.Separator)) {
					t.Errorf("the archive was written in %s, not the staging folder %s", tmp, staging)
				}
				gzipped = gzipFilesIn(t, staging)
			})
			defer reset()

			b, err := s.OnlineBackup(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			if !seen {
				t.Fatal("the archive was never written")
			}
			switch {
			case tc.format == backupcrypt.FormatAge && len(gzipped) != 0:
				t.Fatalf("plain archives in the staging folder: %v", gzipped)
			case tc.format == backupcrypt.FormatPlain && len(gzipped) != 1:
				t.Fatalf("the check found %v in the staging folder, want the plain archive", gzipped)
			}
			raw, err := io.ReadAll(b)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(raw)
			if b.SHA256 != hex.EncodeToString(sum[:]) || b.Format != tc.format {
				t.Fatalf("sha %s format %q; read %x, want %q", b.SHA256, b.Format, sum, tc.format)
			}
			if tc.format == backupcrypt.FormatPlain {
				if b.Recipients != "" || strings.HasSuffix(b.Name, ".age") {
					t.Fatalf("a plain backup named %q with recipients %q", b.Name, b.Recipients)
				}
				return
			}
			if !strings.HasSuffix(b.Name, ".tar.gz.age") || b.Recipients != backupcrypt.Describe(rs) {
				t.Fatalf("name %q recipients %q", b.Name, b.Recipients)
			}
			plain, _, err := backupcrypt.Open(bytes.NewReader(raw), []age.Identity{cust})
			if err != nil {
				t.Fatal(err)
			}
			pb, err := io.ReadAll(plain)
			if err != nil {
				t.Fatal(err)
			}
			files := archiveFiles(t, pb)
			if files["./var/lib/sandboxd/raft/snapshots/3-17-1/state.bin"] != "snapshot" {
				t.Fatalf("the opened archive lacks the Raft copy: %v", backupArchiveNames(files))
			}
			if m := files["./MANIFEST.txt"]; !strings.Contains(m, "encrypted_for="+b.Recipients+"\n") {
				t.Fatalf("manifest:\n%s", m)
			}
		})
	}
}

// Fail closed: with the operator's KMS key among the recipients, a backup
// that cannot wrap its key for it fails, leaves the staging folder empty,
// and frees the next backup. It never goes on plain or for the customer
// alone. Here the server has no cluster id to bind the key to; the KMS
// call failing is the same path (internal/nodeops
// TestEncryptedBackupFailsClosed).
func TestOnlineBackupFailsClosedWithoutTheOperatorKey(t *testing.T) {
	cust, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(backupcrypt.SetKMSForTest(secrets.NewFakeAWSKMSAPI()))
	rs, err := backupcrypt.ParseRecipients("customer=" + cust.Recipient().String() +
		",operator=awskms:arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab")
	if err != nil {
		t.Fatal(err)
	}
	c := &backupCluster{Noop: cluster.NewNoop("server-0", "", "")}
	s, lib := onlineBackupService(t, c)
	s.cfg.BackupRecipients = rs
	if _, err := s.OnlineBackup(context.Background()); err == nil || !strings.Contains(err.Error(), "no cluster id") {
		t.Fatalf("OnlineBackup = %v, want it to fail closed", err)
	}
	if left, _ := os.ReadDir(filepath.Join(lib, onlineBackupDirName)); len(left) != 0 {
		t.Fatalf("the staging folder holds %v", left)
	}
	if c.held {
		t.Fatal("a failed backup still holds the next one off")
	}
}

// gzipFilesIn lists the files under dir that start as a gzip stream.
func gzipFilesIn(t *testing.T, dir string) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		head := make([]byte, 2)
		if n, _ := io.ReadFull(f, head); n == 2 && head[0] == 0x1f && head[1] == 0x8b {
			found = append(found, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}
