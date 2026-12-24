package service

import (
	"bytes"
	"context"
	"encoding/json"
	"expvar"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/aerol-ai/microvm/pkg/ringwire"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// awsMoveHarness is a node on AWS KMS with the fake: keys key-a, key-b and
// key-c, the server-key file under key-a, and n rows sealed through the
// provider (which names their key), one row sealed as a build from before
// the names did (no name), and one under key-c, a key the cell left long
// ago. use switches the node's key settings, as a restart with new ones
// does.
type awsMoveHarness struct {
	svc   *Service
	api   *secrets.FakeAWSKMSAPI
	refs  []string
	oldC  string
	plain map[string]string
}

func newAWSMoveHarness(t *testing.T, n int) *awsMoveHarness {
	t.Helper()
	svc, _, _, key, _ := revokeHarness(t)
	h := &awsMoveHarness{svc: svc, api: secrets.NewFakeAWSKMSAPI(), plain: map[string]string{}}
	for _, id := range []string{"key-a", "key-b", "key-c"} {
		h.api.AddKey(id)
	}
	ctx := context.Background()
	onA := h.use(t, "key-a")
	f, err := secrets.WrapServerKey(ctx, onA, key, secrets.ProviderAWSKMS, "key-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := secrets.WriteWrappedKeyFile(svc.cfg.CredentialKeyWrappedPath, f); err != nil {
		t.Fatal(err)
	}
	put := func(w secrets.DataKeyWrapper, i int) string {
		id := fmt.Sprintf("sb-aws-%03d", i)
		p, _, err := secrets.NewProvider(ctx, secrets.ProviderOptions{Name: secrets.ProviderAWSKMS, Cipher: svc.cipher, Store: newSecretBlobStore(svc.store), Prebuilt: w})
		if err != nil {
			t.Fatal(err)
		}
		hd, err := p.Put(secrets.ContextWithIncarnationID(ctx, "inc"), id, secrets.Secrets{Env: map[string]string{"K": id}}, []string{"node-a"})
		if err != nil {
			t.Fatal(err)
		}
		h.plain[hd.Ref] = id
		return hd.Ref
	}
	for i := 0; i < n; i++ {
		h.refs = append(h.refs, put(onA, i))
	}
	// A row as a build from before #1994 wrote it: the same, less the name.
	ref := put(onA, n)
	rec, err := svc.store.GetClusterSecret(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	var env map[string]json.RawMessage
	if err := json.Unmarshal(rec.SealedPayload, &env); err != nil {
		t.Fatal(err)
	}
	delete(env, "wrapped_under")
	unnamed, _ := json.Marshal(env)
	if ok, err := svc.store.RewrapClusterSecret(ctx, ref, rec.SealGeneration, rec.SealedPayload, unnamed); !ok || err != nil {
		t.Fatalf("store the unnamed row: %v %v", ok, err)
	}
	h.refs = append(h.refs, ref)
	h.oldC = put(h.use(t, "key-c"), n+1)
	h.refs = append(h.refs, h.oldC)
	h.use(t, "key-a")
	return h
}

// use gives the node keyID to seal with and decrypt to open with, through
// the same options the daemon builds (KeyStoreOptions), the fake standing
// in for AWS.
func (h *awsMoveHarness) use(t *testing.T, keyID string, decrypt ...string) secrets.DataKeyWrapper {
	t.Helper()
	h.svc.cfg.SecretProvider = secrets.ProviderAWSKMS
	h.svc.cfg.SecretAWSkmsKeyID = keyID
	h.svc.cfg.SecretAWSkmsDecryptKeyIDs = decrypt
	opts := KeyStoreOptions(h.svc.cfg, "node-a", nil)
	opts.Wrapper = secrets.NewAWSKMSWithClient(h.api, opts.AWSKMSKeyID, opts.AWSKMSDecryptKeyIDs...)
	w, err := secrets.NewWrapper(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	h.svc.SetKeyStoreWrapper(w)
	return w
}

// under is the key a row names, "" for none.
func (h *awsMoveHarness) under(t *testing.T, ref string) string {
	t.Helper()
	rec, err := h.svc.store.GetClusterSecret(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		WrappedUnder string `json:"wrapped_under"`
	}
	if err := json.Unmarshal(rec.SealedPayload, &env); err != nil {
		t.Fatal(err)
	}
	return env.WrappedUnder
}

func (h *awsMoveHarness) sweep(t *testing.T) int {
	t.Helper()
	stale, err := h.svc.SweepKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if keyRowsStale.Value() != int64(stale) {
		t.Fatalf("aerolvm_key_rows_stale = %d, the pass counted %d", keyRowsStale.Value(), stale)
	}
	return stale
}

func decryptable(backend string) *expvar.Map {
	m, _ := keyDecryptableMap.Get(backend).(*expvar.Map)
	return m
}

// TestSweepMovesRowsToAnotherAWSKey (#1994): a cell moves from AWS KMS key
// A to key B in the runbook's steps. The gauge counts every row not yet
// under B, including one the node cannot open (a key the cell never
// listed), and reads 0 only once every row and the server-key file are
// under B; then A can go.
func TestSweepMovesRowsToAnotherAWSKey(t *testing.T) {
	h := newAWSMoveHarness(t, keySweepPage+2)
	ctx := context.Background()
	rows := len(h.refs)

	// One key: AWS KMS rotates in place, nothing moves, no row is
	// rewritten, and the file is left alone. The row named for key-c does
	// not open with key-a alone: it counts as retired, which alerts.
	before := keyRowsRewrapped.Value()
	if stale := h.sweep(t); stale != 0 || keyRowsRewrapped.Value() != before || keyRowsRetired.Value() != 1 {
		t.Fatalf("one key: stale %d, rewrapped %d, retired %d", stale, keyRowsRewrapped.Value()-before, keyRowsRetired.Value())
	}

	// Step 1: every node lists B. The row from before the names moves
	// onto A, named; the row under key-c opens with neither key, so it
	// stays stale and is counted as retired: the gauge holds the move.
	h.use(t, "key-a", "key-b")
	if stale := h.sweep(t); stale != 1 || keyRowsRetired.Value() != 1 {
		t.Fatalf("step 1: stale %d, retired %d; want the key-c row in both", stale, keyRowsRetired.Value())
	}
	if d := decryptable(secrets.ProviderAWSKMS); d == nil || d.Get("awskms:key-a") == nil || d.Get("awskms:key-b") == nil {
		t.Fatalf("aerolvm_key_decryptable = %v", keyDecryptableMap.String())
	}
	if got := h.under(t, h.refs[rows-2]); got != "awskms:key-a" {
		t.Fatalf("the row from before the names is under %q after step 1", got)
	}

	// Step 2: B seals, and A and key-c only open. Every row and the file
	// are stale until the pass, and none after it.
	h.use(t, "key-b", "key-a", "key-c")
	before = keyRowsRewrapped.Value()
	if stale := h.sweep(t); stale != 0 || keyRowsRetired.Value() != 0 {
		t.Fatalf("step 2: stale %d, retired %d", stale, keyRowsRetired.Value())
	}
	if got := keyRowsRewrapped.Value() - before; got != int64(rows) {
		t.Fatalf("step 2 rewrapped %d rows, want %d", got, rows)
	}
	for _, ref := range h.refs {
		if got := h.under(t, ref); got != "awskms:key-b" {
			t.Fatalf("%s is under %q after the move", ref, got)
		}
	}
	f := keyFile(t, h.svc)
	if f.KeyVersion() != "awskms:key-b" || f.KeyRef != "key-b" || f.Provider != secrets.ProviderAWSKMS {
		t.Fatalf("the server-key file is %s %s under %q", f.Provider, f.KeyRef, f.KeyVersion())
	}
	if v := keyCurrentGauge.Get(secrets.ProviderAWSKMS); v == nil || v.String() != `{"awskms:key-b": 1}` {
		t.Fatalf("aerolvm_key_current = %v", v)
	}

	// Step 4: the old keys are no longer listed and are disabled. Every
	// row opens with B alone, and so does the file.
	h.api.Disable("key-a", true)
	h.api.Disable("key-c", true)
	onB := h.use(t, "key-b")
	p, _, err := secrets.NewProvider(ctx, secrets.ProviderOptions{Name: secrets.ProviderAWSKMS, Cipher: h.svc.cipher, Store: newSecretBlobStore(h.svc.store), Prebuilt: onB})
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range h.refs {
		rec, err := h.svc.store.GetClusterSecret(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		bag, err := p.Open(secrets.ContextWithIncarnationID(ctx, "inc"), rec.SandboxID, secrets.Handle{Ref: ref, Version: secrets.RefVersion, SealGeneration: rec.SealGeneration}, "node-a")
		if err != nil || bag.Env["K"] != h.plain[ref] {
			t.Fatalf("%s after the move: %v %v", ref, bag.Env, err)
		}
	}
	if _, err := secrets.UnwrapServerKey(ctx, onB, keyFile(t, h.svc)); err != nil {
		t.Fatalf("the server-key file after the move: %v", err)
	}
	if stale := h.sweep(t); stale != 0 || keyRowsRetired.Value() != 0 {
		t.Fatalf("after the move: stale %d, retired %d", stale, keyRowsRetired.Value())
	}
}

// The publish of the keys a node opens with, for AWS KMS: the current key
// and each listed key, and only the current one outside a move.
func TestPublishAWSKeyVersions(t *testing.T) {
	svc, _, _, _, _ := revokeHarness(t)
	svc.cfg.SecretProvider = secrets.ProviderAWSKMS
	svc.cfg.SecretAWSkmsDecryptKeyIDs = []string{"key-a", "arn:aws:kms:test-region:test-account:key/key-c", "alias/skipped"}
	svc.publishKeyVersions("awskms:key-b")
	d := decryptable(secrets.ProviderAWSKMS)
	if d == nil || d.Get("awskms:key-a") == nil || d.Get("awskms:key-b") == nil || d.Get("awskms:key-c") == nil || d.Get("alias/skipped") != nil {
		t.Fatalf("aerolvm_key_decryptable = %v", keyDecryptableMap.String())
	}
}

// TestManagedRingMovesToAnotherAWSKeyByTheJob: on Kubernetes the node's
// ring is the operator's copy, so the sweep only says it needs the rewrap
// Job, and the gauge holds the move until the Job's file arrives.
func TestManagedRingMovesToAnotherAWSKeyByTheJob(t *testing.T) {
	ctx := context.Background()
	h := newAWSMoveHarness(t, 1)
	src := filepath.Join(t.TempDir(), "wrapped")
	before := keyFile(t, h.svc)
	putSource(t, src, before)
	h.svc.cfg.CredentialKeyWrappedSource = src
	h.svc.noteDataRingWrapping()
	tag := h.svc.DataRingWrapping()

	onB := h.use(t, "key-b", "key-a", "key-c")
	if stale := h.sweep(t); stale != 1 || dataRingRewrapNeeded.Value() != 1 {
		t.Fatalf("before the Job: stale %d, rewrap needed %d", stale, dataRingRewrapNeeded.Value())
	}
	if f := keyFile(t, h.svc); !bytes.Equal(mustMarshal(t, f), mustMarshal(t, before)) {
		t.Fatal("the sweep rewrapped the operator's copy here")
	}

	// The Job: `sandboxd key rewrap --out` with the cell's new settings.
	job, err := secrets.RewrapRing(ctx, onB, before)
	if err != nil {
		t.Fatal(err)
	}
	job.Provider, job.KeyRef = secrets.ProviderAWSKMS, KeyStoreRef(h.svc.cfg)
	putSource(t, src, job)
	h.svc.RecheckServerKey(ctx)
	if f := keyFile(t, h.svc); f.KeyVersion() != "awskms:key-b" || dataRingCopyRefused.Value() != 0 {
		t.Fatalf("the watch did not take the Job's file: %q, refused %d", f.KeyVersion(), dataRingCopyRefused.Value())
	}
	if stale := h.sweep(t); stale != 0 || dataRingRewrapNeeded.Value() != 0 {
		t.Fatalf("after the Job: stale %d, rewrap needed %d", stale, dataRingRewrapNeeded.Value())
	}
	// The operator counts the nodes on the new wrapping by this.
	raw, _ := json.Marshal(job)
	id, _ := ringwire.Parse(raw)
	if got := h.svc.DataRingWrapping(); got == tag || got != id.Wrapping {
		t.Fatalf("/health wrapping = %q, want %q (was %q)", got, id.Wrapping, tag)
	}
}
