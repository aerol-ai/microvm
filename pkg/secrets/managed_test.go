package secrets

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// managedRing is a ring wrapped by a Vault-like key store at version
// vault:v1, and the node's key store, which opens any version of it.
func managedRing(t *testing.T) (WrappedKeyFile, *vaultVersions, *FakeKMS) {
	t.Helper()
	kms, err := NewFakeKMS()
	if err != nil {
		t.Fatal(err)
	}
	key, _ := NewServerKey()
	f, err := WrapServerKey(context.Background(), &vaultVersions{cur: "vault:v1:", inner: kms}, key, ProviderVault, "transit/data-ring")
	if err != nil {
		t.Fatal(err)
	}
	return f, &vaultVersions{cur: "vault:v2:", inner: kms}, kms
}

// splitStore opens with one key store and wraps with another: a rewrap to
// a key the node's own store cannot open.
type splitStore struct{ open, wrap DataKeyWrapper }

func (s splitStore) Wrap(ctx context.Context, dek []byte, encCtx map[string]string) ([]byte, error) {
	return s.wrap.Wrap(ctx, dek, encCtx)
}

func (s splitStore) Unwrap(ctx context.Context, w []byte, encCtx map[string]string) ([]byte, error) {
	return s.open.Unwrap(ctx, w, encCtx)
}

// foreignWrapping is f's ring wrapped by a key store the node cannot use.
func foreignWrapping(t *testing.T, f WrappedKeyFile, node DataKeyWrapper) WrappedKeyFile {
	t.Helper()
	other, err := NewFakeKMS()
	if err != nil {
		t.Fatal(err)
	}
	g, err := RewrapRing(context.Background(), splitStore{open: node, wrap: &vaultVersions{cur: "vault:v9:", inner: other}}, f)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func writeRaw(t *testing.T, path string, f WrappedKeyFile) {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	// The operator's Secret, as the kubelet mounts it: group bits and all.
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func readJSON(t *testing.T, path string) []byte {
	t.Helper()
	f, err := ReadWrappedKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return mustJSON(f)
}

// TestOpenManagedRing: a node starts from the operator's file, else from
// the one before the last rewrap when it holds the same keys; with neither
// opening, it names the key each one needs and does not start (review
// P2-2, item 1). Without a current file it can read, it does not start
// from the previous one, which may be an older state (R3-P2-1).
func TestOpenManagedRing(t *testing.T) {
	ctx := context.Background()
	f, node, _ := managedRing(t)
	rewrapped, err := RewrapRing(ctx, node, f)
	if err != nil {
		t.Fatal(err)
	}
	foreign := foreignWrapping(t, f, node)
	for _, tc := range []struct {
		name      string
		src, prev *WrappedKeyFile
		want      *WrappedKeyFile
		err       []string
	}{
		{name: "the current file opens", src: &rewrapped, prev: &f, want: &rewrapped},
		{name: "only the previous one opens", src: &foreign, prev: &f, want: &f},
		{name: "no previous file", src: &rewrapped, want: &rewrapped},
		{name: "neither opens", src: &foreign, prev: &foreign, err: []string{"does not open from the operator's files", "vault transit/data-ring vault:v9", ".prev, wrapped under"}},
		{name: "the current file is broken", src: &WrappedKeyFile{Format: 9}, prev: &f, err: []string{"live/wrapped", "not a wrapped server-key ring"}},
		{name: "only the previous file", prev: &f, err: []string{"live/wrapped is missing", "may be an older state"}},
		{name: "no Secret mounted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			src, dst := filepath.Join(dir, "live", "wrapped"), filepath.Join(dir, "data-ring.wrapped")
			if err := os.MkdirAll(filepath.Dir(src), 0o755); err != nil {
				t.Fatal(err)
			}
			// setup's copy, from the Secret as it was at the pod's start.
			if err := WriteWrappedKeyFile(dst, f); err != nil {
				t.Fatal(err)
			}
			if tc.src != nil {
				writeRaw(t, src, *tc.src)
			}
			if tc.prev != nil {
				writeRaw(t, ManagedRingPrev(src), *tc.prev)
			}
			got, ok, err := OpenManagedRing(ctx, node, src, dst)
			switch {
			case tc.err != nil:
				for _, want := range tc.err {
					if err == nil || !strings.Contains(err.Error(), want) {
						t.Fatalf("err = %v, want %q", err, want)
					}
				}
				if !bytes.Equal(readJSON(t, dst), mustJSON(f)) {
					t.Fatal("a refused start changed the key file")
				}
			case tc.want == nil:
				if err != nil || ok {
					t.Fatalf("no Secret: ok %v err %v", ok, err)
				}
			default:
				if err != nil || !ok || !bytes.Equal(mustJSON(got), mustJSON(*tc.want)) {
					t.Fatalf("ok %v err %v", ok, err)
				}
				if !bytes.Equal(readJSON(t, dst), mustJSON(*tc.want)) {
					t.Fatal("the key file is not the wrapping that opened")
				}
				if st, _ := os.Stat(dst); st.Mode().Perm() != 0o600 {
					t.Fatalf("key file mode %v", st.Mode().Perm())
				}
			}
		})
	}
}

// TestAdoptManagedRing: the watch takes a new wrapping of the node's own
// ring, and nothing else.
func TestAdoptManagedRing(t *testing.T) {
	ctx := context.Background()
	f, node, _ := managedRing(t)
	rewrapped, err := RewrapRing(ctx, node, f)
	if err != nil {
		t.Fatal(err)
	}
	foreign := foreignWrapping(t, f, node)
	made, _, _ := managedRing(t)
	// A key rotation step: the same ring (fingerprint), another key staged.
	// The re-check that reads the key file next applies it.
	rotated := f
	e, err := NewRingEntry(ctx, NextRingID(f.Entries()), node)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := StageRingKey(f.Entries(), e)
	if err != nil {
		t.Fatal(err)
	}
	if err := rotated.SetEntries(ring); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		src     *WrappedKeyFile
		changed bool
		err     string
	}{
		{name: "a rewrap of the same ring", src: &rewrapped, changed: true},
		{name: "a key rotation step of the same ring", src: &rotated, changed: true},
		{name: "the same file", src: &f},
		{name: "no Secret mounted"},
		{name: "another ring", src: &made, err: "holds another ring"},
		{name: "a wrapping this node cannot open", src: &foreign, err: "does not open"},
		{name: "not a ring", src: &WrappedKeyFile{Format: 9}, err: "format 9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			src, dst := filepath.Join(dir, "wrapped"), filepath.Join(dir, "data-ring.wrapped")
			if err := WriteWrappedKeyFile(dst, f); err != nil {
				t.Fatal(err)
			}
			if tc.src != nil {
				writeRaw(t, src, *tc.src)
			}
			changed, err := AdoptManagedRing(ctx, node, src, dst)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if changed != tc.changed {
				t.Fatalf("changed = %v", changed)
			}
			want := f
			if tc.changed {
				want = *tc.src
			}
			if !bytes.Equal(readJSON(t, dst), mustJSON(want)) {
				t.Fatal("the key file is not what it should be")
			}
		})
	}
	// A key file this node cannot read is the error, not a silent skip.
	dir := t.TempDir()
	writeRaw(t, filepath.Join(dir, "wrapped"), rewrapped)
	if _, err := AdoptManagedRing(ctx, node, filepath.Join(dir, "wrapped"), filepath.Join(dir, "missing")); err == nil {
		t.Fatal("no key file to compare with, and no error")
	}
	// A source that is there but cannot be read: an error, the key file
	// untouched.
	bad := filepath.Join(dir, "a-folder")
	if err := os.Mkdir(bad, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := AdoptManagedRing(ctx, node, bad, filepath.Join(dir, "missing")); err == nil {
		t.Fatal("an unreadable source, and no error")
	}
}

// Files that are there but cannot be read: OpenManagedRing names each, a
// key file it cannot write stops the boot, and ReadWrappedKeyFile says
// what it could not read.
func TestManagedRingReadErrors(t *testing.T) {
	ctx := context.Background()
	f, node, _ := managedRing(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "wrapped")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenManagedRing(ctx, node, src, filepath.Join(dir, "data-ring.wrapped")); err == nil || !strings.Contains(err.Error(), src+":") {
		t.Fatalf("unreadable source = %v", err)
	}
	if _, err := ReadWrappedKeyFile(src); err == nil || !strings.Contains(err.Error(), "read wrapped server key") {
		t.Fatalf("a folder as the key file = %v", err)
	}
	ok := filepath.Join(dir, "ok")
	writeRaw(t, ok, f)
	// The key file's place is taken by a folder with something in it.
	dst := filepath.Join(dir, "taken")
	if err := os.MkdirAll(filepath.Join(dst, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenManagedRing(ctx, node, ok, dst); err == nil {
		t.Fatal("a key file that cannot be written, and the boot goes on")
	}
}

// TestRewrapKeepsTheFormat (review P2-2, item 5): a pod that still holds
// the wrapping it started with and a pod on the rewrapped file read the
// same format and open the same ring, so a mixed cell runs as one.
func TestRewrapKeepsTheFormat(t *testing.T) {
	ctx := context.Background()
	f, node, _ := managedRing(t)
	staged, err := NewRingEntry(ctx, NextRingID(f.Entries()), node)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := StageRingKey(f.Entries(), staged)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.SetEntries(ring); err != nil {
		t.Fatal(err)
	}
	rewrapped, err := RewrapRing(ctx, node, f)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalForTermination(rewrapped)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseWrappedKeyFile(raw, "termination message")
	if err != nil {
		t.Fatal(err)
	}
	if back.Format != f.Format || !sameRing(f, back) || back.Fingerprint() != f.Fingerprint() {
		t.Fatalf("format %d -> %d, same ring %v", f.Format, back.Format, sameRing(f, back))
	}
	old, err := UnwrapRing(ctx, node, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := UnwrapRing(ctx, node, back, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(old) != len(cur) {
		t.Fatalf("%d keys -> %d", len(old), len(cur))
	}
	for i := range old {
		if old[i].ID != cur[i].ID || !bytes.Equal(old[i].Key, cur[i].Key) {
			t.Fatalf("key %d differs after the rewrap", old[i].ID)
		}
	}
}

// sameRing: a and b hold the same keys (id and check) in the same states,
// wrapped the same way or not.
func sameRing(a, b WrappedKeyFile) bool {
	ea, eb := sortedEntries(a.Entries()), sortedEntries(b.Entries())
	if len(ea) != len(eb) {
		return false
	}
	for i := range ea {
		if ea[i].ID != eb[i].ID || ea[i].State != eb[i].State || !bytes.Equal(ea[i].Check, eb[i].Check) {
			return false
		}
	}
	return true
}

func TestSameRing(t *testing.T) {
	f, _, _ := managedRing(t)
	g, _, _ := managedRing(t)
	if !sameRing(f, f) || sameRing(f, g) {
		t.Fatal("sameRing")
	}
	h := f
	h.Format = WrappedKeyRingFormat
	h.Ring = append([]RingEntry(nil), f.Entries()...)
	h.Ring[0].State = RingStateRetired
	if sameRing(f, h) {
		t.Fatal("a ring with a key in another state is the same ring")
	}
	h.Ring = append(h.Ring, RingEntry{ID: 7, State: RingStateDecrypt, Check: make([]byte, 16)})
	if sameRing(f, h) {
		t.Fatal("a ring with another key is the same ring")
	}
	if WrappingWords(WrappedKeyFile{}) != "an unnamed key" || WrappingWords(f) != "vault transit/data-ring vault:v1" {
		t.Fatalf("WrappingWords = %q", WrappingWords(f))
	}
}

// TestRewrappedRingSize measures how big a wrapped data ring gets, for the
// rewrap Job's termination message (review P2-2, item 2). It builds the
// largest realistic wrapping: AWS KMS ciphertext for a 32-byte key (184
// bytes) under a full key ARN, with live keys (current, staged, previous)
// and the retired keys every rotation leaves behind (their check only).
func TestRewrappedRingSize(t *testing.T) {
	blob := func(n int) []byte {
		b := make([]byte, n)
		_, _ = rand.Read(b)
		return b
	}
	arn := "arn:aws:kms:eu-west-1:" + strings.Repeat("1", 12) + ":key/" + strings.Repeat("a", 8) + "-" + strings.Repeat("b", 4) + "-" + strings.Repeat("c", 4) + "-" + strings.Repeat("d", 4) + "-" + strings.Repeat("e", 12)
	ring := func(live, retired int) WrappedKeyFile {
		f := WrappedKeyFile{Format: WrappedKeyRingFormat, Provider: ProviderAWSKMS, KeyRef: arn}
		id := uint32(0)
		for range retired {
			f.Ring = append(f.Ring, RingEntry{ID: id, State: RingStateRetired, Check: blob(16)})
			id++
		}
		for i := range live {
			e := RingEntry{ID: id, State: RingStateDecrypt, Wrapped: blob(184), Check: blob(16)}
			if i == 0 {
				e.State = RingStateCurrent
				f.Wrapped, f.Check = e.Wrapped, e.Check
			}
			f.Ring = append(f.Ring, e)
			id++
		}
		return f
	}
	size := func(f WrappedKeyFile) int { return len(mustJSON(f)) }
	for _, live := range []int{1, 2, 3} {
		fits := 0
		for size(ring(live, fits+1)) <= TerminationMessageLimit {
			fits++
		}
		t.Logf("awskms, %d live keys: %d bytes with no retired keys; up to %d retired keys fit", live, size(ring(live, 0)), fits)
	}
	// The usual ring fits with room to spare.
	if n := size(ring(3, 12)); n > TerminationMessageLimit {
		t.Fatalf("3 live keys and 12 retired: %d bytes", n)
	}
	// A ring past the limit is refused with what to do, never cut.
	big := ring(3, 40)
	if _, err := MarshalForTermination(big); err == nil || !strings.Contains(err.Error(), "retire the ring's old keys") {
		t.Fatalf("an oversize ring: %v", err)
	}
}
