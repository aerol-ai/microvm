package gatewaysigner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/internal/identity"
)

// HelmUnread keeps the stored state's shape, so a gateway of an older
// build reads it (review choice A, condition 1). An older build opens the
// Secret at StateVersion 4 and refuses any field it does not know. A
// floor with HelmUnread has the same four keys and a 32-byte helm_sha256,
// which Validate accepts, so the older build reads it and writes it back
// as it is. The older build never signs over it: no build before this one
// signs a Helm file (main and #2209 only check the hash's length), so the
// Helm file waits for a gateway of this build, which counts it as signed
// and does not sign it (AdoptHelmFile).
func TestHelmUnreadKeepsTheStateFormat(t *testing.T) {
	ring := dataRing(t)
	st := goodStateV2()
	st.Version = StateVersion
	st.Identity.HelmSHA256 = HelmUnread()
	sealed, _, err := Seal(ring, testWhere, st)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := Open(ring, testWhere, sealed)
	if err != nil || got.Identity == nil || !IsHelmUnread(got.Identity.HelmSHA256) {
		t.Fatalf("open: %+v, %v", got.Identity, err)
	}
	raw, err := json.Marshal(got.Identity)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	slices.Sort(names)
	if want := []string{"approval", "content_sha256", "helm_sha256", "version"}; !slices.Equal(names, want) {
		t.Fatalf("the floor's keys are %v, want %v: a new key would stop an older gateway reading the Secret", names, want)
	}
	if string(keys["helm_sha256"]) != `"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="` {
		t.Fatalf("helm_sha256 = %s, want 32 zero bytes", keys["helm_sha256"])
	}
}

// A zero hash never stands for a file (review choice A, condition 2): no
// file hashes to it, AdoptHelmFile refuses it as the file it counts, and
// a floor that holds it is not "the same Helm file" as any file read.
func TestHelmUnreadNeverMatchesAFile(t *testing.T) {
	for _, content := range [][]byte{nil, {}, {0}, make([]byte, sha256.Size), []byte("version: 1\n")} {
		sum := sha256.Sum256(content)
		if IsHelmUnread(sum[:]) || bytes.Equal(sum[:], HelmUnread()) {
			t.Fatalf("the file %q hashes to HelmUnread", content)
		}
	}
	for _, h := range [][]byte{HelmUnread()[:31], append(HelmUnread(), 0), bytes.Repeat([]byte{1}, sha256.Size)} {
		if IsHelmUnread(h) {
			t.Fatalf("IsHelmUnread(%x)", h)
		}
	}
	ring, f, clock := dataRing(t), emptySecret(), newClock()
	g := signerOn(t, f, ring, clock)
	ctx := context.Background()
	mustSync(t, g, 0, true)
	made, err := g.ApproveIdentity(ctx, IdentityApproval{Approval: fileApproval(identity.SignInFromHelm, 0, "", 1, "one"), HelmSHA256: HelmUnread()})
	if err != nil {
		t.Fatal(err)
	}
	w := f.writes()
	if adopted, err := g.AdoptHelmFile(ctx, made.Floor, HelmUnread()); !errors.Is(err, ErrInvalid) || adopted || f.writes() != w {
		t.Fatalf("adopt the marker itself: %v, %v", adopted, err)
	}
	if fl, _ := floorOf(t, f, ring); !IsHelmUnread(fl.HelmSHA256) {
		t.Fatalf("the floor's Helm hash changed to %x", fl.HelmSHA256)
	}
}
