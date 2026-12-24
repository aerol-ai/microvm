package secrets

// Regression tests from the #1966 review round 3 probes (R3-P2-1, R3-P2-2,
// R3-P3-4): a node never starts from, or takes, an older state of its data
// ring, and the retire rule waits for the cluster secret rows too.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ringStates is a real rotation of one ring with sandboxd's own steps:
// pre (key 0 current), staged (key 1 decrypt), promoted (key 1 current).
func ringStates(t *testing.T, w DataKeyWrapper) (pre, staged, promoted WrappedKeyFile) {
	t.Helper()
	ctx := context.Background()
	key, _ := NewServerKey()
	pre, err := WrapServerKey(ctx, w, key, ProviderAWSKMS, "alias/data-ring")
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewRingEntry(ctx, NextRingID(pre.Entries()), w)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := StageRingKey(pre.Entries(), e)
	if err != nil {
		t.Fatal(err)
	}
	staged = pre
	if err := staged.SetEntries(ring); err != nil {
		t.Fatal(err)
	}
	if ring, _, _, err = PromoteRingKey(ring); err != nil {
		t.Fatal(err)
	}
	promoted = pre
	if err := promoted.SetEntries(ring); err != nil {
		t.Fatal(err)
	}
	return pre, staged, promoted
}

func holdsLiveKey(t *testing.T, path string, id uint32) bool {
	t.Helper()
	f, err := ReadWrappedKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range f.Entries() {
		if e.ID == id && e.State != RingStateRetired {
			return true
		}
	}
	return false
}

// failing fails its first n Unwrap calls with err (a throttle, a denial),
// then opens.
type failing struct {
	inner DataKeyWrapper
	err   error
	n     int32
}

func (f *failing) Wrap(ctx context.Context, dek []byte, encCtx map[string]string) ([]byte, error) {
	return f.inner.Wrap(ctx, dek, encCtx)
}

func (f *failing) Unwrap(ctx context.Context, w []byte, encCtx map[string]string) ([]byte, error) {
	if atomic.AddInt32(&f.n, -1) >= 0 {
		return nil, f.err
	}
	return f.inner.Unwrap(ctx, w, encCtx)
}

// TestOpenManagedRingNeverStartsFromAnOlderState (R3-P2-1): wrapped.prev
// is "the wrapping before the last rewrap", and a rotation step after a
// rewrap changes `wrapped` alone, so prev may be an older state. A start
// tries the current file again after an error that passes, uses prev only
// when it holds the same keys, and otherwise does not start: it never
// seals with a key that is not the current one.
func TestOpenManagedRingNeverStartsFromAnOlderState(t *testing.T) {
	saved := managedOpenRetries
	managedOpenRetries = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { managedOpenRetries = saved })
	ctx := context.Background()
	kms, err := NewFakeKMS()
	if err != nil {
		t.Fatal(err)
	}
	pre, _, promoted := ringStates(t, kms)
	rewrapped, err := RewrapRing(ctx, kms, promoted)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		w    DataKeyWrapper
		prev WrappedKeyFile
		want *WrappedKeyFile
		err  string
	}{
		{name: "one throttled call: the current file again", w: &failing{inner: kms, err: ErrProviderThrottled, n: 1}, prev: pre, want: &promoted},
		{name: "unavailable twice: the current file again", w: &failing{inner: kms, err: ErrProviderUnavailable, n: 2}, prev: pre, want: &promoted},
		{name: "throttled past every retry, prev older: no start", w: &failing{inner: kms, err: ErrProviderThrottled, n: 9}, prev: pre, err: "holds another state of the ring"},
		{name: "denied, prev older: no start", w: &failing{inner: kms, err: ErrProviderDenied, n: 1}, prev: pre, err: "it would seal with a key that is not the current one"},
		{name: "denied, prev the same keys: prev", w: &failing{inner: kms, err: ErrProviderDenied, n: 1}, prev: rewrapped, want: &rewrapped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			src, dst := filepath.Join(dir, "wrapped"), filepath.Join(dir, "data-ring.wrapped")
			writeRaw(t, src, promoted)
			writeRaw(t, ManagedRingPrev(src), tc.prev)
			if err := WriteWrappedKeyFile(dst, promoted); err != nil {
				t.Fatal(err)
			}
			f, ok, err := OpenManagedRing(ctx, tc.w, src, dst)
			if tc.err != "" {
				if err == nil || ok || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("ok %v err %v, want %q", ok, err, tc.err)
				}
				if !holdsLiveKey(t, dst, 1) {
					t.Fatal("a refused start changed the key file")
				}
				return
			}
			if err != nil || !ok || string(mustJSON(f)) != string(mustJSON(*tc.want)) {
				t.Fatalf("ok %v err %v: started from another file", ok, err)
			}
			if !holdsLiveKey(t, dst, 1) || len(f.Entries()) != len(promoted.Entries()) {
				t.Fatal("the node starts without the current key")
			}
		})
	}
}

// TestOpenManagedRingEdges: a previous file that does not read is named,
// not used; a start whose context ends while the key store is throttled
// stops waiting; a file ringwire does not read is never "no keys".
func TestOpenManagedRingEdges(t *testing.T) {
	saved := managedOpenRetries
	managedOpenRetries = []time.Duration{time.Hour}
	t.Cleanup(func() { managedOpenRetries = saved })
	kms, err := NewFakeKMS()
	if err != nil {
		t.Fatal(err)
	}
	_, _, promoted := ringStates(t, kms)
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "wrapped"), filepath.Join(dir, "data-ring.wrapped")
	writeRaw(t, src, promoted)
	if err := os.WriteFile(ManagedRingPrev(src), []byte("not a ring"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := OpenManagedRing(ctx, &failing{inner: kms, err: ErrProviderThrottled, n: 9}, src, dst)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), ManagedRingPrev(src)) {
			t.Fatalf("err = %v, want the previous file named", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a cancelled start kept waiting for the key store")
	}
	if ringKeysName(WrappedKeyFile{}) != "" || sameRingKeys(WrappedKeyFile{}, WrappedKeyFile{}) {
		t.Fatal("an empty file has a key set")
	}
	if followRing(WrappedKeyFile{}, promoted) == nil || followRing(promoted, WrappedKeyFile{}) == nil {
		t.Fatal("a file ringwire does not read was followed")
	}
}

// TestAdoptManagedRingRefusesAnOlderState (R3-P3-4): the watch takes the
// same or a later state of the node's ring, never an older one, as the
// operator's ringwire.Follow rule says.
func TestAdoptManagedRingRefusesAnOlderState(t *testing.T) {
	ctx := context.Background()
	kms, err := NewFakeKMS()
	if err != nil {
		t.Fatal(err)
	}
	pre, staged, promoted := ringStates(t, kms)
	for _, tc := range []struct {
		name      string
		have, src WrappedKeyFile
		taken     bool
	}{
		{name: "a revert to before the rotation", have: promoted, src: pre},
		{name: "back from promoted to staged", have: promoted, src: staged},
		{name: "a stage", have: pre, src: staged, taken: true},
		{name: "a promote", have: staged, src: promoted, taken: true},
		{name: "two steps at once", have: pre, src: promoted, taken: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			src, dst := filepath.Join(dir, "wrapped"), filepath.Join(dir, "data-ring.wrapped")
			if err := WriteWrappedKeyFile(dst, tc.have); err != nil {
				t.Fatal(err)
			}
			writeRaw(t, src, tc.src)
			changed, err := AdoptManagedRing(ctx, kms, src, dst)
			if tc.taken {
				if err != nil || !changed || string(readJSON(t, dst)) != string(mustJSON(tc.src)) {
					t.Fatalf("a later state was not taken: changed=%v err=%v", changed, err)
				}
				return
			}
			if changed || err == nil || !strings.Contains(err.Error(), "is not a later state") {
				t.Fatalf("an older state: changed=%v err=%v", changed, err)
			}
			if string(readJSON(t, dst)) != string(mustJSON(tc.have)) {
				t.Fatal("a refused copy changed the key file")
			}
		})
	}
}

// retiredV1 is Vault Transit with min_decryption_version = 2: v1 is
// retired.
type retiredV1 struct{ inner *FakeKMS }

func (r *retiredV1) Wrap(ctx context.Context, dek []byte, encCtx map[string]string) ([]byte, error) {
	w, err := r.inner.Wrap(ctx, dek, encCtx)
	return append([]byte("vault:v2:"), w...), err
}

func (r *retiredV1) Unwrap(ctx context.Context, w []byte, encCtx map[string]string) ([]byte, error) {
	switch WrappedKeyVersion(w) {
	case "vault:v1":
		return nil, ErrKeyVersionRetired
	case "vault:v2":
		return r.inner.Unwrap(ctx, w[len("vault:v2:"):], encCtx)
	}
	return nil, errors.New("unknown version")
}

// TestRetireWaitsForTheRowSweep (R3-P2-2): after a Vault rotate the Job
// rewraps the ring and every node takes it, but a cluster secret row wraps
// its own data key under the key store, under v1 still. It is RowStale, so
// aerolvm_key_rows_stale counts it and the retire rule (rows_stale = 0 on
// every gateway and worker) holds the retire. Retired early, the row does
// not open; after the sweep moves it, it opens with v1 retired.
func TestRetireWaitsForTheRowSweep(t *testing.T) {
	ctx := context.Background()
	fake, _ := NewFakeKMS()
	v1 := &prefixed{tag: "vault:v1:", inner: fake}
	both := &vaultVersions{cur: "vault:v2:", inner: fake}
	key, _ := NewServerKey()
	ring, err := WrapServerKey(ctx, v1, key, ProviderVault, "transit/data-ring")
	if err != nil {
		t.Fatal(err)
	}
	b := rewrapBinding("sb-1")
	row := sealWith(t, v1, b)
	nf, err := RewrapRing(ctx, both, ring)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "wrapped"), filepath.Join(dir, "data-ring.wrapped")
	if err := WriteWrappedKeyFile(dst, ring); err != nil {
		t.Fatal(err)
	}
	writeRaw(t, src, nf)
	if changed, err := AdoptManagedRing(ctx, both, src, dst); err != nil || !changed {
		t.Fatalf("adopt %v %v", changed, err)
	}
	retired := &retiredV1{inner: fake}
	if _, err := UnwrapRing(ctx, retired, readWrapped(t, dst), nil); err != nil {
		t.Fatalf("the node's ring needs v1 after the rewrap: %v", err)
	}
	open := func(sealed []byte) error {
		_, err := OpenRawEnvelopeExternalBound(sealed, b, func(w []byte) ([]byte, error) {
			return retired.Unwrap(ctx, w, EncryptionContextForBinding(b))
		})
		return err
	}
	if state, err := ClassifyRow(row, nil, ProviderVault, "vault:v2"); err != nil || state != RowStale {
		t.Fatalf("a row under v1 is %v (%v), want RowStale: aerolvm_key_rows_stale would not hold the retire", state, err)
	}
	if err := open(row); !errors.Is(err, ErrKeyVersionRetired) {
		t.Fatalf("a row under v1 with v1 retired: %v; this is why the retire waits for the sweep", err)
	}
	moved, err := RewrapEnvelope(ctx, row, nil, both)
	if err != nil {
		t.Fatal(err)
	}
	if state, err := ClassifyRow(moved, nil, ProviderVault, "vault:v2"); err != nil || state != RowCurrent {
		t.Fatalf("a swept row is %v (%v)", state, err)
	}
	if err := open(moved); err != nil {
		t.Fatalf("a swept row does not open with v1 retired: %v", err)
	}
}

// TestAWSRowsDoNotNameTheirKey (R3-P2-2, the AWS case): an AWS KMS row's
// wrapped key carries no key ID, so the sweep counts a row under another
// KMS key as current and never moves it, and the row opens only with the
// key it was sealed under. This is why the docs no longer offer a move to
// another AWS KMS key and say the old key must stay enabled.
func TestAWSRowsDoNotNameTheirKey(t *testing.T) {
	ctx := context.Background()
	oldKey, _ := NewFakeKMS()
	newKey, _ := NewFakeKMS()
	b := rewrapBinding("sb-2")
	row := sealWith(t, oldKey, b)
	if state, err := ClassifyRow(row, nil, ProviderAWSKMS, ""); err != nil || state != RowCurrent {
		t.Fatalf("an AWS row is %v (%v)", state, err)
	}
	if _, err := OpenRawEnvelopeExternalBound(row, b, func(w []byte) ([]byte, error) {
		return newKey.Unwrap(ctx, w, EncryptionContextForBinding(b))
	}); err == nil {
		t.Fatal("a row opened with a key it was not sealed under")
	}
	if _, err := OpenRawEnvelopeExternalBound(row, b, func(w []byte) ([]byte, error) {
		return oldKey.Unwrap(ctx, w, EncryptionContextForBinding(b))
	}); err != nil {
		t.Fatalf("the row does not open with its own key: %v", err)
	}
}

func readWrapped(t *testing.T, path string) WrappedKeyFile {
	t.Helper()
	f, err := ReadWrappedKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return f
}
