package envbox

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"strconv"
	"strings"
	"testing"
)

// vectors is testdata/vectors.json: computed apart from this package, in
// Python. The guest's init (cmd/aerolvm-guest-init envbox_test.go) and the
// five SDKs check the same file.
type vectors struct {
	EnvKeyPrivate string `json:"env_key_private_key"`
	EnvKeyPublic  string `json:"env_key_public_key"`
	Cases         []struct {
		Name         string            `json:"name"`
		EphPrivate   string            `json:"ephemeral_private_key"`
		Nonce        string            `json:"nonce"`
		KeyARN       string            `json:"key_arn"`
		Image        string            `json:"image"`
		Profile      string            `json:"profile"`
		Owner        string            `json:"owner"`
		Command      string            `json:"command"`
		Env          map[string]string `json:"env"`
		Plaintext    string            `json:"plaintext"`
		EphPublic    string            `json:"ephemeral_public_key"`
		Header       string            `json:"header"`
		SharedSecret string            `json:"shared_secret"`
		AESKey       string            `json:"aes_key"`
		Box          string            `json:"box"`
		Digest       string            `json:"digest"`
	} `json:"cases"`
	Refused []struct {
		Name string `json:"name"`
		Box  string `json:"box"`
	} `json:"refused"`
}

func readVectors(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// secretFor is Z for box as KMS DeriveSharedSecret gives it: the env
// key's private half with the box's one-time key.
func secretFor(t *testing.T, envKey *ecdh.PrivateKey, box []byte) []byte {
	t.Helper()
	h, err := ParseHeader(box)
	if err != nil {
		t.Fatal(err)
	}
	epk, err := ParsePublicKey(h.EphemeralKey)
	if err != nil {
		t.Fatal(err)
	}
	z, err := envKey.ECDH(epk)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func TestVectors(t *testing.T) {
	v := readVectors(t)
	envKey, err := ecdh.P256().NewPrivateKey(unhex(t, v.EnvKeyPrivate))
	if err != nil {
		t.Fatal(err)
	}
	pubDER := unb64(t, v.EnvKeyPublic)
	if der, _ := x509.MarshalPKIXPublicKey(envKey.PublicKey()); !bytes.Equal(der, pubDER) {
		t.Fatal("the env key's public half is not the vectors'")
	}
	pub, err := ParsePublicKey(pubDER)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) == 0 || len(v.Refused) == 0 {
		t.Fatal("the vectors hold no case")
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			plain, err := EncodeEnv(c.Env)
			if err != nil || string(plain) != c.Plaintext {
				t.Fatalf("EncodeEnv = %q, %v; the vector's is %q", plain, err, c.Plaintext)
			}
			eph, err := ecdh.P256().NewPrivateKey(unhex(t, c.EphPrivate))
			if err != nil {
				t.Fatal(err)
			}
			h := Header{KeyARN: c.KeyARN, Image: c.Image, Profile: c.Profile, Owner: c.Owner, Command: c.Command}
			box, err := seal(eph, unhex(t, c.Nonce), pub, h, plain)
			if err != nil {
				t.Fatal(err)
			}
			want := unb64(t, c.Box)
			if !bytes.Equal(box, want) {
				t.Fatalf("seal made another box:\n got %x\nwant %x", box, want)
			}
			if Digest(box) != c.Digest {
				t.Fatalf("Digest = %s, the vector's is %s", Digest(box), c.Digest)
			}
			got, err := ParseHeader(box)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Encode(), unb64(t, c.Header)) || !bytes.Equal(got.EphemeralKey, unb64(t, c.EphPublic)) {
				t.Fatal("the header is not the vector's")
			}
			z := secretFor(t, envKey, box)
			if hex.EncodeToString(z) != c.SharedSecret {
				t.Fatalf("Z = %x, the vector's is %s", z, c.SharedSecret)
			}
			key, err := Key(z, got.Encode())
			if err != nil || hex.EncodeToString(key) != c.AESKey {
				t.Fatalf("Key = %x, %v; the vector's is %s", key, err, c.AESKey)
			}
			oh, env, err := Open(box, z)
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(env, c.Env) || !bytes.Equal(oh.Encode(), got.Encode()) || oh.Owner != h.Owner || oh.Image != h.Image {
				t.Fatalf("Open = %+v %v; want %+v %v", oh, env, h, c.Env)
			}
		})
	}
	for _, r := range v.Refused {
		t.Run("refused/"+r.Name, func(t *testing.T) {
			box := unb64(t, r.Box)
			z := make([]byte, SecretSize)
			if h, err := ParseHeader(box); err == nil {
				epk, err := ParsePublicKey(h.EphemeralKey)
				if err != nil {
					t.Fatal(err)
				}
				if z, err = envKey.ECDH(epk); err != nil {
					t.Fatal(err)
				}
			}
			if _, env, err := Open(box, z); err == nil || env != nil || !errors.Is(err, ErrBox) {
				t.Fatalf("Open = %v, %v; want a refusal", env, err)
			}
		})
	}
}

func newEnvKey(t *testing.T) (*ecdh.PrivateKey, []byte) {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return k, der
}

const testImage = "sha256:036f7e8d5057764d9232a53b0014d766076eb9ecb8189d62679121b43b57f2ac"

func testHeader() Header {
	return Header{KeyARN: "arn:aws:kms:us-east-1:111122223333:key/k", Image: testImage, Profile: "sealed", Owner: "team:acme", Command: CommandImage}
}

func TestSealOpen(t *testing.T) {
	k, pub := newEnvKey(t)
	env := map[string]string{"API_TOKEN": "canary-envbox-roundtrip", "EMPTY": ""}
	box, err := Seal(rand.Reader, pub, testHeader(), env)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(box, []byte("canary-envbox-roundtrip")) {
		t.Fatal("the box holds the env in the clear")
	}
	h, got, err := Open(box, secretFor(t, k, box))
	if err != nil || !maps.Equal(got, env) || h.Owner != "team:acme" {
		t.Fatalf("Open = %+v %v %v", h, got, err)
	}
	again, err := Seal(rand.Reader, pub, testHeader(), env)
	if err != nil || bytes.Equal(again, box) {
		t.Fatal("two seals of one env made the same box: the one-time key or the nonce repeated")
	}
	// Another env key's Z opens nothing.
	other, _ := newEnvKey(t)
	if _, _, err := Open(box, secretFor(t, other, box)); err == nil {
		t.Fatal("a box opened with another key's secret")
	}
	if _, _, err := Open(box, []byte("short")); err == nil || !strings.Contains(err.Error(), "shared secret of 5 bytes") {
		t.Fatalf("a short secret: %v", err)
	}
}

// TestSealKeyIsNewEachTime: each Seal of one env, one header and one env
// key has a one-time key, an AES key, a nonce and a ciphertext no other
// seal has, so no AES key encrypts twice (the reason for the #nosec G407 in
// Seal).
func TestSealKeyIsNewEachTime(t *testing.T) {
	k, pub := newEnvKey(t)
	env := map[string]string{"API_TOKEN": "canary-envbox-fresh-key"}
	const seals = 64
	seen := map[string]map[string]bool{"one-time key": {}, "AES key": {}, "nonce": {}, "ciphertext": {}}
	for range seals {
		box, err := Seal(rand.Reader, pub, testHeader(), env)
		if err != nil {
			t.Fatal(err)
		}
		h, err := ParseHeader(box)
		if err != nil {
			t.Fatal(err)
		}
		header := h.Encode()
		if !bytes.HasPrefix(box, header) {
			t.Fatal("the box does not start with its header")
		}
		key, err := Key(secretFor(t, k, box), header)
		if err != nil {
			t.Fatal(err)
		}
		rest := box[len(header):]
		for name, v := range map[string][]byte{"one-time key": h.EphemeralKey, "AES key": key,
			"nonce": rest[:NonceSize], "ciphertext": rest[NonceSize:]} {
			if seen[name][string(v)] {
				t.Fatalf("two seals share a %s", name)
			}
			seen[name][string(v)] = true
		}
		if _, got, err := Open(box, secretFor(t, k, box)); err != nil || !maps.Equal(got, env) {
			t.Fatalf("Open = %v, %v", got, err)
		}
	}
	for name, s := range seen {
		if len(s) != seals {
			t.Errorf("%d different %ss in %d seals", len(s), name, seals)
		}
	}
}

func TestSealRefuses(t *testing.T) {
	_, pub := newEnvKey(t)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384DER, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	ok := map[string]string{"K": "v"}
	many := map[string]string{}
	for i := range MaxVars + 1 {
		many["K"+strconv.Itoa(i)] = "v"
	}
	big := map[string]string{"K": strings.Repeat("x", MaxBox)}
	header := func(f func(*Header)) Header { h := testHeader(); f(&h); return h }
	cases := []struct {
		name string
		key  []byte
		h    Header
		env  map[string]string
		want string
	}{
		{"the env key is not a key", []byte("nope"), testHeader(), ok, "the env key: not a SubjectPublicKeyInfo"},
		{"the env key is P-384", p384DER, testHeader(), ok, "the env key: not a P-256 key"},
		{"the header names a one-time key", pub, header(func(h *Header) { h.EphemeralKey = pub }), ok, "Seal makes the one-time key"},
		{"no env", pub, testHeader(), nil, "an env of 0 names"},
		{"too many names", pub, testHeader(), many, "an env of 1025 names"},
		{"a reserved name", pub, testHeader(), map[string]string{"Sb_X": "v"}, "AerolVM's own"},
		{"a name with '='", pub, testHeader(), map[string]string{"A=B": "v"}, "holds '='"},
		{"a NUL in a value", pub, testHeader(), map[string]string{"A": "a\x00"}, "NUL"},
		{"a value not UTF-8", pub, testHeader(), map[string]string{"A": "\xff"}, "not valid UTF-8"},
		{"a box too big", pub, testHeader(), big, "more than 65536"},
		{"no key ARN", pub, header(func(h *Header) { h.KeyARN = "" }), ok, "ARN is empty"},
		{"a key ARN with a space", pub, header(func(h *Header) { h.KeyARN = "arn x" }), ok, "not plain text"},
		{"an image by tag", pub, header(func(h *Header) { h.Image = "alpine:3" }), ok, "not named by its digest"},
		{"no profile", pub, header(func(h *Header) { h.Profile = "" }), ok, "not a profile name"},
		{"a profile too long", pub, header(func(h *Header) { h.Profile = strings.Repeat("a", 33) }), ok, "not a profile name"},
		{"an owner with a newline", pub, header(func(h *Header) { h.Owner = "a\nb" }), ok, "the owner is longer than 256 characters, or not printable"},
		{"an owner with a space", pub, header(func(h *Header) { h.Owner = "team: acme" }), ok, "owner"},
		{"an owner not ASCII", pub, header(func(h *Header) { h.Owner = "équipe" }), ok, "owner"},
		{"an owner too long", pub, header(func(h *Header) { h.Owner = strings.Repeat("o", 257) }), ok, "owner"},
		{"a command that is argv", pub, header(func(h *Header) { h.Command = "sh -c" }), ok, "neither"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			box, err := Seal(rand.Reader, c.key, c.h, c.env)
			if err == nil || !errors.Is(err, ErrBox) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Seal = %d bytes, %v; want %q", len(box), err, c.want)
			}
		})
	}
	// An operator's sandbox has no owner.
	for _, owner := range []string{"", "team:acme", strings.Repeat("o", 256)} {
		if _, err := Seal(rand.Reader, pub, header(func(h *Header) { h.Owner = owner }), ok); err != nil {
			t.Fatalf("owner %q: %v", owner, err)
		}
	}
}

func TestSealRandFails(t *testing.T) {
	_, pub := newEnvKey(t)
	if _, err := Seal(bytes.NewReader(nil), pub, testHeader(), map[string]string{"K": "v"}); err == nil {
		t.Fatal("Seal made a box with no nonce")
	}
}

func TestParsePublicKey(t *testing.T) {
	_, pub := newEnvKey(t)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaDER, _ := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	xDER, _ := x509.MarshalPKIXPublicKey(x.PublicKey())
	cases := []struct {
		name string
		der  []byte
		want string
	}{
		{"P-256", pub, ""},
		{"empty", nil, "not a SubjectPublicKeyInfo"},
		{"trailing bytes", append(bytes.Clone(pub), 0), "not a SubjectPublicKeyInfo"},
		{"RSA", rsaDER, "not a P-256 key"},
		{"X25519", xDER, "not a P-256 key"},
		// Go's parser takes this one, so only the canonical compare
		// refuses it: a second encoding of one key would be a second
		// header, and a second digest, for one box's key.
		{"a NULL after the curve", nullAfterCurve(pub), "not in its canonical encoding"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParsePublicKey(c.der)
			if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("ParsePublicKey = %v; want %q", err, c.want)
			}
		})
	}
}

func TestParseHeaderRefuses(t *testing.T) {
	k, pub := newEnvKey(t)
	box, err := Seal(rand.Reader, pub, testHeader(), map[string]string{"K": "v"})
	if err != nil {
		t.Fatal(err)
	}
	h, n, err := parseHeader(box)
	if err != nil || n != len(h.Encode()) {
		t.Fatalf("parseHeader = %d, %v", n, err)
	}
	cases := []struct {
		name string
		box  []byte
		want string
	}{
		{"empty", nil, "not a aerolvm-envbox/1 box"},
		{"too big", make([]byte, MaxBox+1), "more than 65536"},
		{"the version only", []byte(Version), "header is cut short"},
		{"a length past the end", append([]byte(Version), 0, 0, 0, 9, 'a'), "header is cut short"},
		{"the header only", box[:n], "the box is cut short"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := ParseHeader(c.box); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("ParseHeader = %v; want %q", err, c.want)
			}
			if _, _, err := Open(c.box, secretFor(t, k, box)); err == nil {
				t.Fatal("Open took it")
			}
		})
	}
}

func TestEncodeEnvIsPlain(t *testing.T) {
	got, err := EncodeEnv(map[string]string{"B": "<a&b>", "A": "é\n"})
	if err != nil || string(got) != `{"A":"é\n","B":"<a&b>"}` {
		t.Fatalf("EncodeEnv = %s, %v", got, err)
	}
}

func TestParseEnv(t *testing.T) {
	many := []string{}
	for i := range MaxVars + 1 {
		many = append(many, `"K`+strconv.Itoa(i)+`":"v"`)
	}
	cases := []struct {
		name, plain, want string
	}{
		{"one name", `{"K":"v"}`, ""},
		{"spaces around", " {\"K\" : \"v\"}\n", ""},
		{"not JSON", `K=v`, "not one JSON object"},
		{"cut short", `{"K":"v"`, "not one JSON object"},
		{"a name with no value", `{"K"}`, "not one JSON object"},
		{"a number for a name", `{1:"v"}`, "not one JSON object"},
		{"an object value", `{"K":{}}`, "not one JSON object"},
		{"a bool value", `{"K":true}`, "not one JSON object"},
		{"a second object", `{"K":"v"}{"L":"w"}`, "not one JSON object"},
		{"one name twice", `{"K":"v","K":"v"}`, "one name twice"},
		{"too many names", "{" + strings.Join(many, ",") + "}", "more than 1024 names"},
		{"empty", `{}`, "an empty env"},
		{"not UTF-8", "{\"K\":\"\xc3\"}", "not valid UTF-8"},
		{"a reserved name", `{"AEROLVM_X":"v"}`, "AerolVM's own"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			env, err := ParseEnv([]byte(c.plain))
			if c.want == "" {
				if err != nil || env["K"] != "v" {
					t.Fatalf("ParseEnv = %v, %v", env, err)
				}
				return
			}
			if err == nil || env != nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("ParseEnv = %v, %v; want %q", env, err, c.want)
			}
		})
	}
}

// The errors never quote the env: a value could be a secret.
func TestErrorsNameNoValue(t *testing.T) {
	_, pub := newEnvKey(t)
	const canary = "canary-envbox-in-an-error"
	for _, env := range []map[string]string{
		{canary + "=": "v"}, {"K": canary + "\x00"}, {"SB_" + canary: canary},
	} {
		if _, err := Seal(rand.Reader, pub, testHeader(), env); err == nil || strings.Contains(err.Error(), canary) {
			t.Fatalf("Seal error %v", err)
		}
	}
	if _, err := ParseEnv([]byte(`{"` + canary + `":"a","` + canary + `":"b"}`)); err == nil || strings.Contains(err.Error(), canary) {
		t.Fatalf("ParseEnv error %v", err)
	}
}

// nullAfterCurve re-encodes a canonical P-256 SubjectPublicKeyInfo with a
// NULL after the curve OID: the same key, in an encoding
// x509.ParsePKIXPublicKey still accepts.
func nullAfterCurve(spki []byte) []byte {
	// 30 59 | 30 13 <ecPublicKey OID> <P-256 OID> | 03 42 00 04 X Y
	algo := append([]byte{0x30, spki[3] + 2}, spki[4:4+int(spki[3])]...)
	algo = append(algo, 0x05, 0x00)
	body := append(algo, spki[4+int(spki[3]):]...)
	return append([]byte{0x30, byte(len(body))}, body...)
}
