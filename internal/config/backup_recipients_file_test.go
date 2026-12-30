package config

import (
	"path/filepath"
	"strings"
	"testing"
)

// SB_BACKUP_RECIPIENTS_FILE (#2667): the Kubernetes operator's live file.
// The env wins on a machine; both set stops the server, so which keys a
// backup is for never depends on read order.
func TestLoadBackupRecipientsFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "recipients")
	const kmsKey = "operator=awskms:arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	for _, tc := range []struct {
		name, env, file string
		err             string
	}{
		{name: "the file", file: file},
		{name: "the env", env: kmsKey},
		{name: "both", env: kmsKey, file: file, err: "SB_BACKUP_RECIPIENTS and SB_BACKUP_RECIPIENTS_FILE are both set"},
		{name: "a relative file", file: "recipients", err: "SB_BACKUP_RECIPIENTS_FILE must be an absolute path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_PAT_TOKEN", "operator-pat")
			t.Setenv("SB_BACKUP_RECIPIENTS", tc.env)
			t.Setenv("SB_BACKUP_RECIPIENTS_FILE", tc.file)
			cfg, err := Load()
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil || cfg.BackupRecipientsFile != tc.file {
				t.Fatalf("file %q, %v", cfg.BackupRecipientsFile, err)
			}
		})
	}
}
