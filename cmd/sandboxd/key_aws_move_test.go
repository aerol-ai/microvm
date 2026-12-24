package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/secrets/pkcs11"
)

// TestKeyRewrapMovesToAnotherAWSKey (#1994): outside Kubernetes the
// server-key file moves to another AWS KMS key with `sandboxd key rewrap`.
// Here the alias the node seals through is pointed at the new key; the old
// key, listed in SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS, opens the file for the
// rewrap, and `status` names the key the file is under before and after.
func TestKeyRewrapMovesToAnotherAWSKey(t *testing.T) {
	dir, env, _ := keyEnv(t, map[string]string{"SB_CREDENTIAL_KEY_CUSTODY": "wrapped"})
	wrapped := filepath.Join(dir, "credential_encryption.key.wrapped")
	api := secrets.NewFakeAWSKMSAPI()
	api.AddKey("key-a")
	api.AddKey("key-b")
	api.SetAlias("alias/aerolvm", "key-a")
	// The client the daemon builds from the node's settings, on the fake.
	openKeyStore = func(_ context.Context, cfg config.Config) (secrets.DataKeyWrapper, *pkcs11.Info, func(), error) {
		return secrets.NewAWSKMSWithClient(api, cfg.SecretAWSkmsKeyID, cfg.SecretAWSkmsDecryptKeyIDs...), nil, func() {}, nil
	}
	if _, err := runKey(t, "wrap", "--generate", "--env-file", env); err != nil {
		t.Fatal(err)
	}
	if out, err := runKey(t, "status", "--env-file", env); err != nil || !strings.Contains(out, "wrapped under: awskms:key-a") {
		t.Fatalf("status = %q %v", out, err)
	}

	// The alias now points at key-b. Until key-a is listed the node
	// cannot open its file.
	api.SetAlias("alias/aerolvm", "key-b")
	if _, err := runKey(t, "verify", "--env-file", env); err == nil || !strings.Contains(err.Error(), "SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS") {
		t.Fatalf("verify with key-a not listed = %v", err)
	}
	t.Setenv("SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS", "key-a")
	out, err := runKey(t, "rewrap", "--env-file", env)
	if err != nil || !strings.Contains(out, "rewrapped: "+wrapped+", awskms:key-a -> awskms:key-b") {
		t.Fatalf("rewrap = %q %v", out, err)
	}

	// key-a goes: the file opens with key-b alone.
	t.Setenv("SB_SECRET_AWS_KMS_DECRYPT_KEY_IDS", "")
	api.Disable("key-a", true)
	if out, err := runKey(t, "verify", "--env-file", env); err != nil {
		t.Fatalf("verify after the move = %q %v", out, err)
	}
	if out, err := runKey(t, "status", "--env-file", env); err != nil || !strings.Contains(out, "wrapped under: awskms:key-b") {
		t.Fatalf("status after the move = %q %v", out, err)
	}
}
