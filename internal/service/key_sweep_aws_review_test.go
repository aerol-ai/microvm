package service

import (
	"context"
	"errors"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

// Regression tests for the #2009 review (round 1): step 3 of an AWS KMS
// key move ("aerolvm_key_rows_stale is 0 on every member") must not read 0
// while a row on the node is still under the old key.

// aliasLagKMS is AWS KMS while an alias change still spreads (KMS is
// eventually consistent): DescribeKey already sees alias/cell on key-b,
// while an Encrypt through the alias still lands on key-a. onEncrypt, when
// set, runs once, at the first Encrypt.
type aliasLagKMS struct {
	*secrets.FakeAWSKMSAPI
	lag       bool
	onEncrypt func()
}

func (l *aliasLagKMS) Encrypt(ctx context.Context, in *kms.EncryptInput, o ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	if l.onEncrypt != nil {
		f := l.onEncrypt
		l.onEncrypt = nil
		f()
	}
	cp := *in
	if l.lag && aws.ToString(in.KeyId) == "alias/cell" {
		cp.KeyId = aws.String("key-a")
	}
	return l.FakeAWSKMSAPI.Encrypt(ctx, &cp, o...)
}

// useAlias seals through alias/cell, on key-b, listing key-a and key-c, in
// wrapped custody, through api.
func (h *awsMoveHarness) useAlias(t *testing.T, api *aliasLagKMS) {
	t.Helper()
	h.svc.cfg.CredentialKeyCustody = secrets.CustodyWrapped
	h.api.SetAlias("alias/cell", "key-b")
	h.svc.cfg.SecretProvider = secrets.ProviderAWSKMS
	h.svc.cfg.SecretAWSkmsKeyID = "alias/cell"
	h.svc.cfg.SecretAWSkmsDecryptKeyIDs = []string{"key-a", "key-b", "key-c"}
	opts := KeyStoreOptions(h.svc.cfg, "node-a", nil)
	opts.Wrapper = secrets.NewAWSKMSWithClient(api, opts.AWSKMSKeyID, opts.AWSKMSDecryptKeyIDs...)
	w, err := secrets.NewWrapper(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	h.svc.SetKeyStoreWrapper(w)
}

// P2-1: a pass that rewraps a row under another key than the one it moves
// to (the alias still spreading) does not count it as moved and does not
// store it; the server-key file likewise. The next pass, once KMS agrees,
// moves them all.
func TestProbe2009SweepCountsWrongKeyAsMoved(t *testing.T) {
	h := newAWSMoveHarness(t, 3)
	api := &aliasLagKMS{FakeAWSKMSAPI: h.api, lag: true}
	h.useAlias(t, api)
	before := keyRowsRewrapped.Value()
	stale := h.sweep(t)
	if want := len(h.refs) + 1; stale != want || keyRowsRewrapped.Value() != before {
		t.Fatalf("during the lag: stale %d (want every row and the file, %d), rewrapped %d", stale, want, keyRowsRewrapped.Value()-before)
	}
	for _, ref := range h.refs {
		if got := h.under(t, ref); got == "awskms:key-b" {
			t.Fatalf("%s is named for key-b while its key went to key-a", ref)
		}
	}
	if f := keyFile(t, h.svc); f.KeyVersion() != "awskms:key-a" {
		t.Fatalf("the server-key file was written under %q during the lag", f.KeyVersion())
	}
	if v := keyCurrentGauge.Get(secrets.ProviderAWSKMS); v == nil || v.String() != `{"awskms:key-b": 1}` {
		t.Fatalf("aerolvm_key_current = %v", v)
	}

	// The node's own seal during the lag lands under key-a too, through
	// the provider the daemon builds: the gauge goes up at once.
	ctx := context.Background()
	if err := h.svc.ConfigureSecretProvider(ctx); err != nil {
		t.Fatal(err)
	}
	hd, err := h.svc.secretProvider.Put(secrets.ContextWithIncarnationID(ctx, "inc"), "sb-own", secrets.Secrets{Env: map[string]string{"K": "own"}}, []string{"node-a"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := keyRowsStale.Value(), int64(stale+1); got != want {
		t.Fatalf("after the node's own seal under key-a: aerolvm_key_rows_stale = %d, want %d", got, want)
	}
	h.refs = append(h.refs, hd.Ref)

	api.lag = false
	if stale := h.sweep(t); stale != 0 {
		t.Fatalf("after the lag: stale %d", stale)
	}
	for _, ref := range h.refs {
		if got := h.under(t, ref); got != "awskms:key-b" {
			t.Fatalf("%s is under %q after the lag", ref, got)
		}
	}
	if f := keyFile(t, h.svc); f.KeyVersion() != "awskms:key-b" {
		t.Fatalf("the server-key file is under %q after the lag", f.KeyVersion())
	}
}

// captureBlobs is a peer's row store: it keeps the last row put, to be
// pushed to this node.
type captureBlobs struct{ last secrets.SecretBlob }

func (c *captureBlobs) Put(_ context.Context, rec secrets.SecretBlob) error {
	c.last = rec
	return nil
}
func (c *captureBlobs) Get(context.Context, string) (*secrets.SecretBlob, error) {
	return nil, secrets.ErrNotFound
}
func (c *captureBlobs) DeleteForSandbox(context.Context, string) error { return nil }
func (c *captureBlobs) NextSealGeneration(context.Context, string) (int64, error) {
	return 1, nil
}

// sealOnPeer seals a row for sandboxID on a peer that seals with sealKey
// (listing the others), and returns it as the peer pushes it.
func (h *awsMoveHarness) sealOnPeer(t *testing.T, sandboxID, sealKey string, decrypt ...string) secrets.SecretBlob {
	t.Helper()
	ctx := context.Background()
	peer := &captureBlobs{}
	p, _, err := secrets.NewProvider(ctx, secrets.ProviderOptions{Name: secrets.ProviderAWSKMS, Cipher: h.svc.cipher, Store: peer,
		Prebuilt: secrets.NewAWSKMSWithClient(h.api, sealKey, decrypt...)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Put(secrets.ContextWithIncarnationID(ctx, "inc"), sandboxID, secrets.Secrets{Env: map[string]string{"K": sandboxID}}, []string{"node-a"}); err != nil {
		t.Fatal(err)
	}
	return peer.last
}

// P2-2: step 2 of a move is node by node. This node (X) is on key-b and
// its pass read 0; a peer not yet restarted still seals with key-a, and its
// copy lands here after the pass. The gauge must leave 0 at once, so step
// 3 cannot pass while the row is here; the next pass moves it. A copy
// under key-b changes nothing.
func TestProbe2009RowFromAPeerAfterThePass(t *testing.T) {
	ctx := context.Background()
	h := newAWSMoveHarness(t, 2)
	h.svc.cluster = cluster.NewNoop("node-a", "http://a", "")
	h.use(t, "key-b", "key-a", "key-c")
	if stale := h.sweep(t); stale != 0 {
		t.Fatalf("X's pass: stale %d", stale)
	}
	late := h.sealOnPeer(t, "sb-late", "key-a", "key-b")
	if err := h.svc.UpsertClusterSecretBlob(ctx, late, "node-a"); err != nil {
		t.Fatal(err)
	}
	if got := keyRowsStale.Value(); got != 1 {
		t.Fatalf("after a peer's row under key-a: aerolvm_key_rows_stale = %d, want 1", got)
	}
	onB := h.sealOnPeer(t, "sb-on-b", "key-b", "key-a")
	if err := h.svc.UpsertClusterSecretBlob(ctx, onB, "node-a"); err != nil {
		t.Fatal(err)
	}
	if got := keyRowsStale.Value(); got != 1 {
		t.Fatalf("after a peer's row under key-b: aerolvm_key_rows_stale = %d, want still 1", got)
	}
	if stale := h.sweep(t); stale != 0 {
		t.Fatalf("the next pass: stale %d", stale)
	}
	if got := h.under(t, late.Ref); got != "awskms:key-b" {
		t.Fatalf("the late row is under %q after the next pass", got)
	}

	// The node's own seal goes through the same store: under the current
	// key it is not stale.
	if err := h.svc.ConfigureSecretProvider(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.secretProvider.Put(secrets.ContextWithIncarnationID(ctx, "inc"), "sb-own", secrets.Secrets{Env: map[string]string{"K": "own"}}, []string{"node-a"}); err != nil {
		t.Fatal(err)
	}
	if got := keyRowsStale.Value(); got != 0 {
		t.Fatalf("after the node's own seal: aerolvm_key_rows_stale = %d", got)
	}
}

// A row that lands while a pass runs, after the pass's listing went past
// its place: the count the pass publishes holds it.
func TestSweepCountsARowThatLandsDuringThePass(t *testing.T) {
	h := newAWSMoveHarness(t, 2)
	late := h.sealOnPeer(t, "sb-late", "key-a", "key-b")
	api := &aliasLagKMS{FakeAWSKMSAPI: h.api}
	h.useAlias(t, api)
	// The first rewrap of the pass is when the row lands; it is not in
	// the store, so the listing never meets it.
	api.onEncrypt = func() { h.svc.noteLandedSecretRow(late.SealedPayload) }
	if stale := h.sweep(t); stale != 1 {
		t.Fatalf("a row landed during the pass: stale %d, want 1", stale)
	}
	if stale := h.sweep(t); stale != 0 {
		t.Fatalf("the next pass: stale %d", stale)
	}
	// Before any pass read a version, nothing is counted.
	fresh := newAWSMoveHarness(t, 0)
	keyRowsStale.Set(0)
	fresh.svc.noteLandedSecretRow(late.SealedPayload)
	if got := keyRowsStale.Value(); got != 0 {
		t.Fatalf("no sweep target yet: aerolvm_key_rows_stale = %d", got)
	}
	var none *Service
	none.noteLandedSecretRow(late.SealedPayload)
}

// P3-1: a node that seals with key-b and does not list key-a, in file
// custody. Rows named for key-a do not open there; the pass counts them as
// retired, which alerts. With an alias as the sealing key the node cannot
// tell without a call, so it counts none.
func TestSweepCountsRowsUnderAnUnlistedKey(t *testing.T) {
	ctx := context.Background()
	h := newAWSMoveHarness(t, 2)
	onB := h.use(t, "key-b")
	if stale := h.sweep(t); stale != 0 || keyRowsRetired.Value() != 3 {
		t.Fatalf("sealing with key-b alone: stale %d, retired %d; want the two key-a rows and the key-c row", stale, keyRowsRetired.Value())
	}
	p, _, err := secrets.NewProvider(ctx, secrets.ProviderOptions{Name: secrets.ProviderAWSKMS, Cipher: h.svc.cipher, Store: newSecretBlobStore(h.svc.store), Prebuilt: onB})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := h.svc.store.GetClusterSecret(ctx, h.refs[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Open(secrets.ContextWithIncarnationID(ctx, "inc"), rec.SandboxID, secrets.Handle{Ref: rec.Ref, Version: secrets.RefVersion, SealGeneration: rec.SealGeneration}, "node-a"); !errors.Is(err, secrets.ErrKeyVersionRetired) {
		t.Fatalf("a row counted as retired opens: %v", err)
	}
	h.api.SetAlias("alias/cell", "key-b")
	h.use(t, "alias/cell")
	if stale := h.sweep(t); stale != 0 || keyRowsRetired.Value() != 0 {
		t.Fatalf("sealing through an alias: stale %d, retired %d", stale, keyRowsRetired.Value())
	}
}
