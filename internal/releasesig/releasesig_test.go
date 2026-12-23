package releasesig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/rootswap"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func sign(t *testing.T, priv ed25519.PrivateKey, data []byte) []byte {
	t.Helper()
	sig, err := Sign(priv, data)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

const (
	sumA = "1111111111111111111111111111111111111111111111111111111111111111"
	sumB = "2222222222222222222222222222222222222222222222222222222222222222"
	digA = "sha256:" + sumA
)

func TestVerify(t *testing.T) {
	pub, priv := newKey(t)
	other, otherPriv := newKey(t)
	data := []byte("checked bytes\n")
	good := sign(t, priv, data)
	for _, tc := range []struct {
		name string
		keys []ed25519.PublicKey
		data []byte
		sig  []byte
		want error
	}{
		{"signed", []ed25519.PublicKey{pub}, data, good, nil},
		{"second key signed", []ed25519.PublicKey{other, pub}, data, good, nil},
		{"no key", nil, data, good, ErrNoKey},
		{"other key", []ed25519.PublicKey{other}, data, good, ErrBadSignature},
		{"other key's signature", []ed25519.PublicKey{pub}, data, sign(t, otherPriv, data), ErrBadSignature},
		{"changed bytes", []ed25519.PublicKey{pub}, []byte("checked bytes!\n"), good, ErrBadSignature},
		{"empty signature", []ed25519.PublicKey{pub}, data, nil, ErrBadSignature},
		{"not base64", []ed25519.PublicKey{pub}, data, []byte("!!!\n"), ErrBadSignature},
		{"short signature", []ed25519.PublicKey{pub}, data, []byte("c2hvcnQ=\n"), ErrBadSignature},
	} {
		if err := Verify(tc.keys, tc.data, tc.sig); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
			t.Errorf("%s: Verify = %v, want %v", tc.name, err, tc.want)
		}
	}
	if _, err := Sign(ed25519.PrivateKey("short"), data); err == nil {
		t.Fatal("Sign took a short key")
	}
}

func TestParsePrivateKey(t *testing.T) {
	_, priv := newKey(t)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	good := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	got, err := ParsePrivateKey(good)
	if err != nil || !bytes.Equal(got, priv) {
		t.Fatalf("ParsePrivateKey = %v", err)
	}
	ecDER, _ := x509.MarshalPKIXPublicKey(priv.Public())
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPKCS8, _ := x509.MarshalPKCS8PrivateKey(ec)
	for name, raw := range map[string][]byte{
		"no block":        []byte("hello"),
		"public key":      pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER}),
		"not PKCS#8":      pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("junk")}),
		"not ed25519 key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecPKCS8}),
	} {
		if _, err := ParsePrivateKey(raw); err == nil {
			t.Errorf("%s: ParsePrivateKey took it", name)
		}
	}
}

func TestChecksums(t *testing.T) {
	pub, priv := newKey(t)
	keys := []ed25519.PublicKey{pub}
	good := []byte(sumA + "  sandboxd_linux_amd64\n" + sumB + " *v0.7.15_sandboxd_linux_amd64\n\n")
	sums, err := VerifyChecksums(keys, good, sign(t, priv, good))
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"sandboxd_linux_amd64": sumA, "v0.7.15_sandboxd_linux_amd64": sumB}; !reflect.DeepEqual(sums, want) {
		t.Fatalf("sums = %v", sums)
	}
	if _, err := VerifyChecksums(keys, good, sign(t, priv, []byte("other"))); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("bad signature: %v", err)
	}
	big := bytes.Repeat([]byte("x"), MaxChecksumsSize+1)
	if _, err := VerifyChecksums(keys, big, sign(t, priv, big)); err == nil || !strings.Contains(err.Error(), "over") {
		t.Fatalf("over the bound: %v", err)
	}
	for _, tc := range []struct{ name, raw, want string }{
		{"empty", "\n\n", "is empty"},
		{"no name", sumA + "\n", "line 1"},
		{"short hash", "abc  sandboxd\n", "line 1"},
		{"upper-case hash", strings.Repeat("A", 64) + "  sandboxd\n", "line 1"},
		{"path", sumA + "  dir/sandboxd\n", "line 1"},
		{"backslash", sumA + `  a\b` + "\n", "line 1"},
		{"two hashes", sumA + "  x\n" + sumB + "  x\n", "twice"},
		{"json", `{"kind":"aerolvm-rootd"}` + "\n", "line 1"},
	} {
		if _, err := ParseChecksums([]byte(tc.raw)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: ParseChecksums = %v, want %q", tc.name, err, tc.want)
		}
	}
	if sums, err := ParseChecksums([]byte(sumA + "  x\n" + sumA + "  x\n")); err != nil || sums["x"] != sumA {
		t.Fatalf("one name twice with one hash: %v %v", sums, err)
	}
	if _, err := ParseChecksums([]byte(strings.Repeat("a", 70<<10))); err == nil {
		t.Fatal("a line over the scanner's buffer was read")
	}
}

func TestImages(t *testing.T) {
	pub, priv := newKey(t)
	keys := []ed25519.PublicKey{pub}
	l, err := NewImages("v0.7.15", map[string]string{"aerolvm": digA, "aerolvm-edge": "sha256:" + sumB})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := l.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"kind":"aerolvm-release-images","version":"v0.7.15","digests":{"aerolvm":"` + digA + `","aerolvm-edge":"sha256:` + sumB + `"}}` + "\n"
	if string(raw) != want {
		t.Fatalf("Marshal = %s", raw)
	}
	got, err := VerifyImages(keys, raw, sign(t, priv, raw), "v0.7.15")
	if err != nil || !reflect.DeepEqual(got, l) {
		t.Fatalf("VerifyImages = %+v, %v", got, err)
	}
	signed := func(s string) ([]byte, []byte) { return []byte(s), sign(t, priv, []byte(s)) }
	for _, tc := range []struct {
		name, raw, version, want string
	}{
		{"another release's list", want, "v0.7.16", "is v0.7.15's, not v0.7.16's"},
		{"unknown field", `{"kind":"aerolvm-release-images","version":"v0.7.15","digests":{"aerolvm":"` + digA + `"},"registry":"x"}`, "v0.7.15", "unknown field"},
		{"data after", want + "{}", "v0.7.15", "data after"},
		{"not json", "x", "v0.7.15", "invalid character"},
		{"rootd kind", `{"kind":"aerolvm-rootd","version":"v0.7.15","digests":{"aerolvm":"` + digA + `"}}`, "v0.7.15", "kind"},
		{"not a release tag", `{"kind":"aerolvm-release-images","version":"main","digests":{"aerolvm":"` + digA + `"}}`, "main", "not a release tag"},
		{"no image", `{"kind":"aerolvm-release-images","version":"v0.7.15","digests":{}}`, "v0.7.15", "names no image"},
		{"bad name", `{"kind":"aerolvm-release-images","version":"v0.7.15","digests":{"Aerolvm":"` + digA + `"}}`, "v0.7.15", "not an image name"},
		{"bad digest", `{"kind":"aerolvm-release-images","version":"v0.7.15","digests":{"aerolvm":"sha256:abc"}}`, "v0.7.15", "not sha256"},
	} {
		raw, sig := signed(tc.raw)
		if _, err := VerifyImages(keys, raw, sig, tc.version); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: VerifyImages = %v, want %q", tc.name, err, tc.want)
		}
	}
	if _, err := VerifyImages(keys, raw, sign(t, priv, []byte("x")), "v0.7.15"); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("bad signature: %v", err)
	}
	big := bytes.Repeat([]byte(" "), MaxImagesSize+1)
	if _, err := VerifyImages(keys, big, sign(t, priv, big), "v0.7.15"); err == nil || !strings.Contains(err.Error(), "over") {
		t.Fatalf("over the bound: %v", err)
	}
	if _, err := (Images{Kind: ImagesKind, Version: "v1.0.0"}).Marshal(); err == nil {
		t.Fatal("an empty list marshalled")
	}
}

// One key signs rootd manifests, checksums.txt and the image list: each
// check refuses the others' signed bytes, so no signed file passes for
// another kind.
func TestSignedFilesNeverPassForEachOther(t *testing.T) {
	pub, priv := newKey(t)
	keys := []ed25519.PublicKey{pub}
	m := rootswap.Manifest{Kind: rootswap.Kind, Version: "v0.7.15", API: 1, OS: "linux", Arch: "amd64", Size: 1, SHA256: sumA}
	manifest, manifestSig, err := rootswap.Sign(priv, m)
	if err != nil {
		t.Fatal(err)
	}
	checksums := []byte(sumA + "  sandboxd_linux_amd64\n")
	l, _ := NewImages("v0.7.15", map[string]string{"aerolvm": digA})
	images, _ := l.Marshal()
	for name, raw := range map[string][]byte{"rootd manifest": manifest, "image list": images} {
		if _, err := VerifyChecksums(keys, raw, sign(t, priv, raw)); err == nil {
			t.Errorf("a signed %s passed as checksums.txt", name)
		}
	}
	for name, raw := range map[string][]byte{"rootd manifest": manifest, "checksums.txt": checksums} {
		if _, err := VerifyImages(keys, raw, sign(t, priv, raw), "v0.7.15"); err == nil {
			t.Errorf("a signed %s passed as the image list", name)
		}
	}
	for name, raw := range map[string][]byte{"image list": images, "checksums.txt": checksums} {
		if _, err := rootswap.VerifyFor(keys, raw, sign(t, priv, raw), "linux", "amd64"); err == nil {
			t.Errorf("a signed %s passed as a rootd manifest", name)
		}
	}
	if _, err := rootswap.VerifyFor(keys, manifest, manifestSig, "linux", "amd64"); err != nil {
		t.Fatalf("the manifest itself: %v", err)
	}
}

// The keys are the root helper's, from its one file.
func TestReleaseKeysAreTheRootHelpers(t *testing.T) {
	got, err := ReleaseKeys()
	if err != nil {
		t.Fatal(err)
	}
	want, _ := rootswap.ReleaseKeys()
	if len(got) == 0 || !reflect.DeepEqual(got, want) {
		t.Fatalf("ReleaseKeys = %v, want rootswap's %v", got, want)
	}
}
