package secrets

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/ringwire"
)

// TestParseRefusesWhatSandboxdRefuses was the reviewer's probe (#1955
// review R2-P3-2), kept as a regression test: the operator records and
// ships a remote cell's data ring after ringwire.Parse, so Parse must
// refuse every ring sandboxd's ReadWrappedKeyFile refuses, or every node
// fails at boot on a ring the cell recorded as good. The two now share
// the parser; this holds them to it.
func TestParseRefusesWhatSandboxdRefuses(t *testing.T) {
	b64 := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 16)) }
	w := base64.StdEncoding.EncodeToString([]byte("ciphertext"))
	ring := func(top byte, entries string) []byte {
		return []byte(fmt.Sprintf(`{"format":2,"provider":"awskms","key_ref":"alias/k","wrapped":%q,"check":%q,"ring":[%s]}`, w, b64(top), entries))
	}
	e := func(id int, state string, check byte, wrapped bool) string {
		if !wrapped {
			return fmt.Sprintf(`{"id":%d,"state":%q,"check":%q}`, id, state, b64(check))
		}
		return fmt.Sprintf(`{"id":%d,"state":%q,"wrapped":%q,"check":%q}`, id, state, w, b64(check))
	}
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		raw  []byte
		ok   bool
	}{
		{"two current keys", ring(2, e(0, "current", 1, true)+","+e(1, "current", 2, true)), false},
		{"no current key", ring(2, e(0, "decrypt", 1, true)+","+e(1, "decrypt", 2, true)), false},
		{"unknown state", ring(2, e(0, "bogus", 1, true)+","+e(1, "current", 2, true)), false},
		{"decrypt key with no bytes", ring(2, e(0, "decrypt", 1, false)+","+e(1, "current", 2, true)), false},
		{"top level is not the current key", ring(9, e(0, "decrypt", 1, true)+","+e(1, "current", 2, true)), false},
		{"a retired key with bytes", ring(2, e(0, "retired", 1, true)+","+e(1, "current", 2, true)), false},
		{"an id twice", ring(2, e(1, "decrypt", 1, true)+","+e(1, "current", 2, true)), false},
		{"format 1 with a ring", []byte(fmt.Sprintf(`{"format":1,"wrapped":%q,"check":%q,"ring":[%s]}`, w, b64(1), e(0, "current", 1, true))), false},
		{"a good ring", ring(2, e(0, "retired", 1, false)+","+e(1, "current", 2, true)), true},
		{"a good key", []byte(fmt.Sprintf(`{"format":1,"provider":"awskms","wrapped":%q,"check":%q}`, w, b64(1))), true},
	} {
		path := filepath.Join(dir, "ring.json")
		if err := os.WriteFile(path, tc.raw, 0o600); err != nil {
			t.Fatal(err)
		}
		_, perr := ringwire.Parse(tc.raw)
		_, rerr := ReadWrappedKeyFile(path)
		if (perr == nil) != tc.ok || (rerr == nil) != tc.ok {
			t.Errorf("%s: ringwire.Parse %v, sandboxd %v; want both ok=%t", tc.name, perr, rerr, tc.ok)
		}
	}
}

// TestRingStepsFollow walks the ring through sandboxd's own rotation steps
// (stage, promote, retire, rewrap) and holds each to the state model the
// operator applies to a remote cell's data ring (ringwire.Follow, #1955
// review R2-P2-1): every real step goes through, and a copy from before
// any of them is refused, though it has the same fingerprint.
func TestRingStepsFollow(t *testing.T) {
	ctx := context.Background()
	kms, err := NewFakeKMS()
	if err != nil {
		t.Fatal(err)
	}
	key, _ := NewServerKey()
	f, err := WrapServerKey(ctx, kms, key, ProviderAWSKMS, "alias/data-ring")
	if err != nil {
		t.Fatal(err)
	}
	keys := func(f WrappedKeyFile) []ringwire.Key {
		t.Helper()
		raw, _ := json.Marshal(f)
		id, err := ringwire.Parse(raw)
		if err != nil || id.Fingerprint != f.Fingerprint() {
			t.Fatalf("parse: %v (%s vs %s)", err, id.Fingerprint, f.Fingerprint())
		}
		return id.Keys
	}
	var states []WrappedKeyFile
	record := keys(f)
	step := func(name string, next WrappedKeyFile) {
		t.Helper()
		_, rec, err := ringwire.Follow(record, keys(next))
		if err != nil {
			t.Fatalf("%s: a real step refused: %v", name, err)
		}
		states, record = append(states, f), rec
		f = next
	}
	staged, err := NewRingEntry(ctx, NextRingID(f.Entries()), kms)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := StageRingKey(f.Entries(), staged)
	if err != nil {
		t.Fatal(err)
	}
	next := f
	if err := next.SetEntries(ring); err != nil {
		t.Fatal(err)
	}
	step("stage", next)
	if ring, _, _, err = PromoteRingKey(ring); err != nil {
		t.Fatal(err)
	}
	next = f
	if err := next.SetEntries(ring); err != nil {
		t.Fatal(err)
	}
	step("promote", next)
	rewrapped, err := RewrapRing(ctx, kms, f)
	if err != nil {
		t.Fatal(err)
	}
	step("rewrap", rewrapped)
	if ring, err = RetireRingKey(f.Entries(), 0); err != nil {
		t.Fatal(err)
	}
	next = f
	if err := next.SetEntries(ring); err != nil {
		t.Fatal(err)
	}
	step("retire", next)
	// Every earlier copy is refused now: each still has key 0 live, and
	// the first two make it current again.
	for i, old := range states {
		if old.Fingerprint() != f.Fingerprint() {
			t.Fatalf("copy %d has another fingerprint", i)
		}
		if _, _, err := ringwire.Follow(record, keys(old)); !errors.Is(err, ringwire.ErrNotAStep) {
			t.Errorf("copy %d after the retire: %v", i, err)
		}
	}
	if len(states) != 4 {
		t.Fatalf("%d states", len(states))
	}
}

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
