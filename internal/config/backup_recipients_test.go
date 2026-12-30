package config

import (
	"strings"
	"testing"

	"filippo.io/age"
)

// SB_BACKUP_RECIPIENTS (#2667): a value that parses becomes the keys
// backups are encrypted for; one that does not stops Load, so the server
// never starts writing backups a recipient cannot open, or plain ones.
func TestLoadBackupRecipients(t *testing.T) {
	hybrid, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	classic, err := age.GenerateX25519Identity() //nolint:staticcheck // the classic kind is tested on purpose
	if err != nil {
		t.Fatal(err)
	}
	pq, ck := hybrid.Recipient().String(), classic.Recipient().String()
	const kmsKey = "awskms:arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	for _, tc := range []struct {
		name, value string
		names       []string
		err         string
	}{
		{name: "unset"},
		{name: "a post-quantum customer key and the operator's KMS key", value: "customer=" + pq + ",operator=" + kmsKey, names: []string{"customer", "operator"}},
		{name: "an X25519 customer key", value: "customer=" + ck, names: []string{"customer"}},
		{name: "post-quantum beside X25519", value: "customer=" + pq + ",old=" + ck, err: "SB_BACKUP_RECIPIENTS: recipient customer is post-quantum and recipient old is a classic X25519 key"},
		{name: "not an age key", value: "customer=age1typo", err: "SB_BACKUP_RECIPIENTS: recipient customer: not an age X25519 public key"},
		{name: "no name", value: ck, err: "SB_BACKUP_RECIPIENTS: \"" + ck + "\" is not name=recipient"},
		{name: "a KMS alias", value: "operator=awskms:arn:aws:kms:eu-west-1:111122223333:alias/backup", err: "SB_BACKUP_RECIPIENTS: recipient operator: "},
		{name: "a trailing comma", value: "customer=" + pq + ",", err: "SB_BACKUP_RECIPIENTS: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_PAT_TOKEN", "operator-pat")
			t.Setenv("SB_BACKUP_RECIPIENTS", tc.value)
			cfg, err := Load()
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg.BackupRecipients) != len(tc.names) {
				t.Fatalf("%d recipients, want %v", len(cfg.BackupRecipients), tc.names)
			}
			for i, n := range tc.names {
				if cfg.BackupRecipients[i].Name != n {
					t.Fatalf("recipient %d is %q, want %q", i, cfg.BackupRecipients[i].Name, n)
				}
			}
		})
	}
}
