package service

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/aerol-ai/microvm/pkg/ringwire"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// managedHarness is sweepHarness on a remote node on Kubernetes: its key
// file is a copy of the operator's Secret, mounted at src.
func managedHarness(t *testing.T) (*Service, *transitLike, string) {
	t.Helper()
	svc, tl, _ := sweepHarness(t, 1)
	src := filepath.Join(t.TempDir(), "wrapped")
	f, err := secrets.ReadWrappedKeyFile(svc.cfg.CredentialKeyWrappedPath)
	if err != nil {
		t.Fatal(err)
	}
	putSource(t, src, f)
	svc.cfg.CredentialKeyWrappedSource = src
	return svc, tl, src
}

// putSource is the operator writing its Secret: the kubelet's mount, with
// group bits.
func putSource(t *testing.T, src string, f secrets.WrappedKeyFile) {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func keyFile(t *testing.T, svc *Service) secrets.WrappedKeyFile {
	t.Helper()
	f, err := secrets.ReadWrappedKeyFile(svc.cfg.CredentialKeyWrappedPath)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// TestManagedRingIsNotRewrappedHere (review P2-2, item 1): the sweep
// never rewraps the operator's copy. It says the copy needs a rewrap, and
// the node takes the operator's rewrap from the Secret (the watch).
func TestManagedRingIsNotRewrappedHere(t *testing.T) {
	ctx := context.Background()
	svc, tl, src := managedHarness(t)
	svc.noteDataRingWrapping()
	before := keyFile(t, svc)
	tag := svc.DataRingWrapping()
	if tag == "" {
		t.Fatal("no wrapping on /health for a managed ring")
	}

	tl.rotate(t)
	if _, err := svc.SweepKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if f := keyFile(t, svc); f.KeyVersion() != "vault:v1" || !bytes.Equal(mustMarshal(t, f), mustMarshal(t, before)) {
		t.Fatalf("the sweep rewrapped the operator's copy here: %q", f.KeyVersion())
	}
	if dataRingRewrapNeeded.Value() != 1 || keyRowsStale.Value() < 1 {
		t.Fatalf("rewrap needed = %d, stale = %d", dataRingRewrapNeeded.Value(), keyRowsStale.Value())
	}

	// The operator's Job rewrapped it; the watch takes it at the next
	// re-check, and the next sweep finds nothing to do.
	rewrapped, err := secrets.RewrapRing(ctx, tl, before)
	if err != nil {
		t.Fatal(err)
	}
	putSource(t, src, rewrapped)
	svc.RecheckServerKey(ctx)
	if f := keyFile(t, svc); f.KeyVersion() != "vault:v2" || dataRingCopyRefused.Value() != 0 {
		t.Fatalf("the watch did not take the rewrap: %q, refused %d", f.KeyVersion(), dataRingCopyRefused.Value())
	}
	raw, _ := json.Marshal(rewrapped)
	id, _ := ringwire.Parse(raw)
	if got := svc.DataRingWrapping(); got == tag || got != id.Wrapping {
		t.Fatalf("/health wrapping = %q, want %q (was %q)", got, id.Wrapping, tag)
	}
	if _, err := svc.SweepKeys(ctx); err != nil || dataRingRewrapNeeded.Value() != 0 {
		t.Fatalf("after the rewrap: rewrap needed = %d %v", dataRingRewrapNeeded.Value(), err)
	}

	// Another ring in the Secret: refused, said, and the node keeps its
	// own.
	other, err := secrets.WrapServerKey(ctx, tl, bytes.Repeat([]byte{9}, 32), "vault", "transit/k")
	if err != nil {
		t.Fatal(err)
	}
	putSource(t, src, other)
	svc.RecheckServerKey(ctx)
	if f := keyFile(t, svc); f.Fingerprint() != before.Fingerprint() || dataRingCopyRefused.Value() != 1 {
		t.Fatalf("another ring was taken, or not said: refused %d", dataRingCopyRefused.Value())
	}
	if svc.KeyRevoked() {
		t.Fatal("a refused copy counted toward a revoke")
	}
}

// A key rotation step written to the operator's Secret (the same ring, a
// key staged) reaches the running node at the next re-check, as a step in
// the key file does on a node outside Kubernetes: no page, no restart.
func TestManagedRingTakesARotationStep(t *testing.T) {
	ctx := context.Background()
	svc, tl, src := managedHarness(t)
	f := keyFile(t, svc)
	staged, err := secrets.NewRingEntry(ctx, secrets.NextRingID(f.Entries()), tl)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := secrets.StageRingKey(f.Entries(), staged)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.SetEntries(ring); err != nil {
		t.Fatal(err)
	}
	putSource(t, src, f)
	if got := svc.RecheckServerKey(ctx); got != recheckOK {
		t.Fatalf("re-check = %s", got)
	}
	if len(svc.cipher.KeyIDs()) != 2 || dataRingCopyRefused.Value() != 0 {
		t.Fatalf("after the step: ids %v, refused %d", svc.cipher.KeyIDs(), dataRingCopyRefused.Value())
	}
}

// A key file that cannot be read or parsed leaves /health without a
// wrapping, never a stale or made-up one.
func TestNoteDataRingWrappingSkipsABadFile(t *testing.T) {
	svc, _, _ := managedHarness(t)
	dir := t.TempDir()
	svc.cfg.CredentialKeyWrappedPath = filepath.Join(dir, "missing")
	svc.noteDataRingWrapping()
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc.cfg.CredentialKeyWrappedPath = bad
	svc.noteDataRingWrapping()
	if got := svc.DataRingWrapping(); got != "" {
		t.Fatalf("wrapping from a bad key file = %q", got)
	}
}

// A node the operator does not manage rewraps its own file, as before,
// and shows no wrapping on /health.
func TestUnmanagedRingKeepsItsRewrap(t *testing.T) {
	ctx := context.Background()
	svc, tl, _ := sweepHarness(t, 1)
	svc.noteDataRingWrapping()
	tl.rotate(t)
	if _, err := svc.SweepKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if f := keyFile(t, svc); f.KeyVersion() != "vault:v2" {
		t.Fatalf("an unmanaged node's file on %q", f.KeyVersion())
	}
	if svc.DataRingWrapping() != "" {
		t.Fatal("an unmanaged node shows a wrapping")
	}
	svc.adoptManagedRing(ctx) // a no-op without a source
}

func mustMarshal(t *testing.T, f secrets.WrappedKeyFile) []byte {
	t.Helper()
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
