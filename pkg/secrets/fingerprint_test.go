package secrets

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/ringwire"
)

// TestRingFingerprintSurvivesRewrapAndRotation: the name the operator
// records for a remote cell's data ring (Phase 4a review P2-1) stays the
// same through everything that keeps the ring (a rewrap under a new key
// version, a rotation, a retire) and changes for a ring made again. The
// operator reads it with pkg/ringwire, without a key store; both must give
// the same answer.
func TestRingFingerprintSurvivesRewrapAndRotation(t *testing.T) {
	ctx := context.Background()
	kms, err := NewFakeKMS()
	if err != nil {
		t.Fatal(err)
	}
	v1 := &prefixed{tag: "vault:v1:", inner: kms}
	v2 := &vaultVersions{cur: "vault:v2:", inner: kms}
	key, _ := NewServerKey()
	f, err := WrapServerKey(ctx, v1, key, ProviderVault, "transit/data-ring")
	if err != nil {
		t.Fatal(err)
	}
	fp := f.Fingerprint()
	if fp != ringwire.PlainFingerprint(key) {
		t.Fatal("a wrapped ring and the same key in plaintext have different fingerprints")
	}
	same := func(step string, f WrappedKeyFile) {
		t.Helper()
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		id, err := ringwire.Parse(raw)
		if err != nil {
			t.Fatalf("%s: ringwire cannot read the file: %v", step, err)
		}
		if f.Fingerprint() != fp || id.Fingerprint != fp {
			t.Fatalf("%s: fingerprint %s (ringwire %s), want %s", step, f.Fingerprint(), id.Fingerprint, fp)
		}
		if id.Provider != ProviderVault || id.KeyRef != "transit/data-ring" {
			t.Fatalf("%s: wrapping key = %+v", step, id)
		}
	}
	same("wrapped", f)

	staged, err := NewRingEntry(ctx, NextRingID(f.Entries()), v1)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := StageRingKey(f.Entries(), staged)
	if err != nil {
		t.Fatal(err)
	}
	if ring, _, _, err = PromoteRingKey(ring); err != nil {
		t.Fatal(err)
	}
	if err := f.SetEntries(ring); err != nil {
		t.Fatal(err)
	}
	same("rotated", f)

	rewrapped, err := RewrapRing(ctx, v2, f)
	if err != nil {
		t.Fatal(err)
	}
	same("rewrapped", rewrapped)
	raw, _ := json.Marshal(rewrapped)
	if id, _ := ringwire.Parse(raw); strings.Join(id.Versions, ",") != "vault:v2" || id.WrappingKey() != "vault transit/data-ring [vault:v2]" {
		t.Fatalf("rewrapped versions = %+v", id)
	}

	ring, err = RetireRingKey(rewrapped.Entries(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := rewrapped.SetEntries(ring); err != nil {
		t.Fatal(err)
	}
	same("first key retired", rewrapped)

	other, _ := NewServerKey()
	g, err := WrapServerKey(ctx, v1, other, ProviderVault, "transit/data-ring")
	if err != nil {
		t.Fatal(err)
	}
	if g.Fingerprint() == fp {
		t.Fatal("a ring made again has the old ring's fingerprint")
	}
}

// vaultVersions is Vault Transit after a key rotation: it wraps under its
// newest version and unwraps any.
type vaultVersions struct {
	cur   string
	inner *FakeKMS
}

func (v *vaultVersions) Wrap(ctx context.Context, dek []byte, encCtx map[string]string) ([]byte, error) {
	w, err := v.inner.Wrap(ctx, dek, encCtx)
	return append([]byte(v.cur), w...), err
}

func (v *vaultVersions) Unwrap(ctx context.Context, w []byte, encCtx map[string]string) ([]byte, error) {
	ver := WrappedKeyVersion(w)
	return v.inner.Unwrap(ctx, w[len(ver)+1:], encCtx)
}

// TestCheckWrappedKeyFile: the check before a remote join spends its token
// (Phase 4a review P3-1) takes only what sandboxd will read at boot.
func TestCheckWrappedKeyFile(t *testing.T) {
	dir := t.TempDir()
	good := `{"format":1,"provider":"awskms","wrapped":"YQ==","check":"AAAAAAAAAAAAAAAAAAAAAA=="}`
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tc := range []struct {
		name, path, want string
	}{
		{"0600", write("a", good, 0o600), ""},
		{"0400", write("b", good, 0o400), ""},
		{"0700", write("c", good, 0o700), "mode 0700"},
		{"0644", write("d", good, 0o644), "mode 0644"},
		{"a directory", dir, "not a regular file"},
		{"empty", write("e", "", 0o600), "not valid JSON"},
		{"not a ring", write("f", `{"format":1}`, 0o600), "missing its wrapped key"},
		{"missing", filepath.Join(dir, "none"), "no such file"},
	} {
		_, err := CheckWrappedKeyFile(tc.path)
		if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}
