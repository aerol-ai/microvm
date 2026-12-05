package envbox

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/confidential"
)

// The five SDKs seal env with their own code (sdk/*), and each must make
// the bytes Seal makes, so the guest opens what they send. testdata/
// vectors.json pins the format from outside Go. testdata/go_vectors.json
// is Go's own output, through seal with a fixed one-time key and nonce:
// the cases a second implementation gets wrong first (JSON escapes, the
// order of names that are not ASCII, lengths over one byte), and the envs
// and env keys Seal refuses. Each SDK's tests make these boxes byte for
// byte and refuse the same inputs.
//
// TestGoVectors checks that the file is what this package makes now.
// After a deliberate change to the vectors, rewrite it with:
//
//	go test ./pkg/envbox -run TestGoVectors -update-go-vectors
var updateGoVectors = flag.Bool("update-go-vectors", false, "rewrite testdata/go_vectors.json from seal")

const goVectorsPath = "testdata/go_vectors.json"

type goVectorCase struct {
	Name         string            `json:"name"`
	EphPrivate   string            `json:"ephemeral_private_key"`
	EphPublic    string            `json:"ephemeral_public_key"`
	Nonce        string            `json:"nonce"`
	KeyARN       string            `json:"key_arn"`
	Image        string            `json:"image"`
	Profile      string            `json:"profile"`
	Owner        string            `json:"owner"`
	Command      string            `json:"command"`
	Argv         []string          `json:"argv,omitempty"`
	Env          map[string]string `json:"env"`
	Plaintext    string            `json:"plaintext"`
	Header       string            `json:"header"`
	SharedSecret string            `json:"shared_secret"`
	AESKey       string            `json:"aes_key"`
	Box          string            `json:"box"`
	Digest       string            `json:"digest"`
}

type goVectorRefusedEnv struct {
	Name string            `json:"name"`
	Env  map[string]string `json:"env"`
	Want string            `json:"want"`
}

type goVectorRefusedKey struct {
	Name string `json:"name"`
	Key  string `json:"key"`
	// WantAny lists the refusals an SDK may give: each crypto library
	// parses a little differently, but every one must refuse.
	WantAny []string `json:"want_any"`
}

type goVectors struct {
	Comment       string               `json:"comment"`
	EnvKeyPrivate string               `json:"env_key_private_key"`
	EnvKeyPublic  string               `json:"env_key_public_key"`
	Cases         []goVectorCase       `json:"cases"`
	RefusedEnvs   []goVectorRefusedEnv `json:"refused_envs"`
	RefusedKeys   []goVectorRefusedKey `json:"refused_keys"`
}

// fixedScalar is a P-256 private key from a label: SHA-256 of it, which is
// below the group order for every label used here (NewPrivateKey checks).
func fixedScalar(t *testing.T, label string) *ecdh.PrivateKey {
	t.Helper()
	sum := sha256.Sum256([]byte("aerolvm-envbox go vector: " + label))
	k, err := ecdh.P256().NewPrivateKey(sum[:])
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	return k
}

// fixedP384 is a P-384 key from a label, so the refused keys are the same
// on every run.
func fixedP384(t *testing.T, label string) []byte {
	t.Helper()
	sum := sha512.Sum384([]byte("aerolvm-envbox go vector: " + label))
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), sum[:])
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// fixedRSAPublic is an RSA public key with a fixed modulus: the SPKI only
// has to parse as RSA.
func fixedRSAPublic(t *testing.T) []byte {
	t.Helper()
	n := new(big.Int)
	for i := range 8 {
		sum := sha256.Sum256([]byte(fmt.Sprintf("aerolvm-envbox go vector: rsa %d", i)))
		n.Lsh(n, 256).Or(n, new(big.Int).SetBytes(sum[:]))
	}
	n.SetBit(n, 2047, 1).SetBit(n, 0, 1)
	der, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: n, E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func buildGoVectors(t *testing.T) goVectors {
	t.Helper()
	v := readVectors(t)
	envKey, err := ecdh.P256().NewPrivateKey(unhex(t, v.EnvKeyPrivate))
	if err != nil {
		t.Fatal(err)
	}
	pubDER := unb64(t, v.EnvKeyPublic)
	pub, err := ParsePublicKey(pubDER)
	if err != nil {
		t.Fatal(err)
	}
	const arn = "arn:aws:kms:us-east-1:111122223333:key/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"
	const mrk = "arn:aws:kms:eu-west-1:111122223333:key/mrk-0123456789abcdef0123456789abcdef"
	longARN := "arn:aws:kms:us-east-1:111122223333:key/" + strings.Repeat("k", 1200-len("arn:aws:kms:us-east-1:111122223333:key/"))
	image := "sha256:" + strings.Repeat("ab", 32)
	many := map[string]string{"LONG": strings.Repeat("x", 1000)}
	for i := range 40 {
		many[fmt.Sprintf("VAR_%03d", i)] = fmt.Sprintf("value-%d", i*i)
	}
	type input struct {
		name, label, keyARN, owner string
		argv                       []string
		env                        map[string]string
	}
	inputs := []input{
		{
			name: "JSON escapes: control bytes, quotes, HTML, line and paragraph separators", label: "escapes",
			keyARN: arn, owner: "user:alice@example.com",
			argv: []string{"/bin/sh", "-c", `echo "$API_TOKEN" > /tmp/x && cat <&0`},
			env: map[string]string{
				"CTRL":   "\x01\x02\x08\x0c\x1b\x1f\x7f",
				"QUOTES": `"\/`,
				"HTML":   `<a href="x">&amp;</a>`,
				"SEP":    "a\u2028b\u2029c",
				"WS":     "\t\n\r ",
				"EMOJI":  "😀 日本 café",
				"EMPTY":  "",
			},
		},
		{
			name: "names sort by their UTF-8 bytes, not by UTF-16 code units", label: "order",
			keyARN: mrk, owner: "",
			env: map[string]string{
				"B": "1", "Z9": "2", "_x": "3", "a": "4", "é": "5", "Ａ": "6", "😀": "7", "sbx_lower": "8", "XSB_": "9",
			},
		},
		{
			name: "lengths over one byte: 41 names, a 1000-byte value, a 256-character owner", label: "long",
			keyARN: arn, owner: strings.Repeat("o", 256), env: many,
		},
		{
			// Node's hkdfSync refuses info over 1024 bytes, which is why the
			// TypeScript and Java SDKs build HKDF on HMAC: this case is the proof.
			name: "HKDF info over 1024 bytes: a 1200-character key ARN", label: "info",
			keyARN: longARN, owner: "team:acme", argv: []string{"/app/run"},
			env: map[string]string{"API_TOKEN": "t"},
		},
	}
	out := goVectors{
		Comment: "aerolvm-envbox/1 vectors made by pkg/envbox (go_vectors_test.go), through seal with the given one-time key and nonce. " +
			"The five SDKs make each case's box byte for byte, refuse each refused env and env key, and check command against argv with pkg/confidential's CommandText. " +
			"The env key is vectors.json's test key; the ARNs are examples.",
		EnvKeyPrivate: v.EnvKeyPrivate,
		EnvKeyPublic:  v.EnvKeyPublic,
	}
	for i, in := range inputs {
		eph := fixedScalar(t, in.label)
		nonce := make([]byte, NonceSize)
		for j := range nonce {
			nonce[j] = byte(0xa0 + 16*i + j)
		}
		h := Header{KeyARN: in.keyARN, Image: image, Profile: "sealed", Owner: in.owner, Command: confidential.CommandText(in.argv)}
		plain, err := EncodeEnv(in.env)
		if err != nil {
			t.Fatalf("%s: %v", in.name, err)
		}
		box, err := seal(eph, nonce, pub, h, plain)
		if err != nil {
			t.Fatalf("%s: %v", in.name, err)
		}
		parsed, err := ParseHeader(box)
		if err != nil {
			t.Fatal(err)
		}
		if in.label == "info" && len(Version)+len(parsed.Encode()) <= 1024 {
			t.Fatalf("%s: HKDF info is %d bytes, want over 1024", in.name, len(Version)+len(parsed.Encode()))
		}
		z := secretFor(t, envKey, box)
		key, err := Key(z, parsed.Encode())
		if err != nil {
			t.Fatal(err)
		}
		if _, env, err := Open(box, z); err != nil || len(env) != len(in.env) {
			t.Fatalf("%s: Open = %d names, %v", in.name, len(env), err)
		}
		out.Cases = append(out.Cases, goVectorCase{
			Name: in.name, EphPrivate: hex.EncodeToString(eph.Bytes()),
			EphPublic: base64.StdEncoding.EncodeToString(parsed.EphemeralKey), Nonce: hex.EncodeToString(nonce),
			KeyARN: h.KeyARN, Image: h.Image, Profile: h.Profile, Owner: h.Owner, Command: h.Command, Argv: in.argv,
			Env: in.env, Plaintext: string(plain), Header: base64.StdEncoding.EncodeToString(parsed.Encode()),
			SharedSecret: hex.EncodeToString(z), AESKey: hex.EncodeToString(key),
			Box: base64.StdEncoding.EncodeToString(box), Digest: Digest(box),
		})
	}
	for _, r := range []goVectorRefusedEnv{
		{"no names", map[string]string{}, "an env of 0 names"},
		{"an empty name", map[string]string{"": "v"}, "a name is empty"},
		{"a name with '='", map[string]string{"A=B": "v"}, "holds '='"},
		{"a NUL in a name", map[string]string{"A\x00": "v"}, "NUL"},
		{"a NUL in a value", map[string]string{"A": "a\x00b"}, "NUL"},
		{"an SB_ name", map[string]string{"SB_TOKEN": "v"}, "AerolVM's own"},
		{"an aerolvm_ name in lower case", map[string]string{"aerolvm_x": "v"}, "AerolVM's own"},
		{"a name that upper-cases to SB_ (long s)", map[string]string{"ſb_x": "v"}, "AerolVM's own"},
	} {
		if _, err := EncodeEnv(r.Env); err == nil || !strings.Contains(err.Error(), r.Want) {
			t.Fatalf("%s: EncodeEnv = %v, want %q", r.Name, err, r.Want)
		}
		out.RefusedEnvs = append(out.RefusedEnvs, r)
	}
	notSPKI := "not a SubjectPublicKeyInfo"
	notP256 := "not a P-256 key"
	notCanonical := "not in its canonical encoding"
	x := fixedScalar(t, "x25519")
	xk, err := ecdh.X25519().NewPrivateKey(x.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	xDER, err := x509.MarshalPKIXPublicKey(xk.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	compressed := append(bytes.Clone(pubDER[:26]), 0x02|pubDER[26+64]&1)
	compressed = append(compressed, pubDER[27:27+32]...)
	compressed[1], compressed[24] = byte(len(compressed)-2), byte(len(compressed)-25)
	// The env key with its y coordinate's last bit flipped, and with x
	// and y both zero: the right shape, but not points on P-256.
	offCurve := bytes.Clone(pubDER)
	offCurve[len(offCurve)-1] ^= 1
	zeroPoint := append(bytes.Clone(pubDER[:27]), make([]byte, 64)...)
	for _, r := range []goVectorRefusedKey{
		{"not DER", base64.StdEncoding.EncodeToString([]byte("not a key")), []string{notSPKI}},
		{"empty", "", []string{notSPKI}},
		{"P-384", base64.StdEncoding.EncodeToString(fixedP384(t, "p384")), []string{notP256}},
		{"RSA", base64.StdEncoding.EncodeToString(fixedRSAPublic(t)), []string{notP256, notSPKI}},
		{"X25519", base64.StdEncoding.EncodeToString(xDER), []string{notP256, notSPKI}},
		{"P-256 with a NULL after the curve", base64.StdEncoding.EncodeToString(nullAfterCurve(pubDER)), []string{notCanonical, notSPKI}},
		{"P-256 with a compressed point", base64.StdEncoding.EncodeToString(compressed), []string{notCanonical, notSPKI}},
		{"P-256 with a byte after it", base64.StdEncoding.EncodeToString(append(bytes.Clone(pubDER), 0)), []string{notCanonical, notSPKI}},
		// The JDK parses both of these without a word (EnvBox.java checks the
		// curve itself), and ECDH needs a point on the curve.
		{"P-256 with a point off the curve", base64.StdEncoding.EncodeToString(offCurve), []string{notSPKI, notP256}},
		{"P-256 with the point (0, 0)", base64.StdEncoding.EncodeToString(zeroPoint), []string{notSPKI, notP256}},
	} {
		key := unb64(t, r.Key)
		_, err := ParsePublicKey(key)
		if err == nil || !errors.Is(err, ErrBox) || !containsAny(err.Error(), r.WantAny) {
			t.Fatalf("%s: ParsePublicKey = %v, want one of %q", r.Name, err, r.WantAny)
		}
		out.RefusedKeys = append(out.RefusedKeys, r)
	}
	return out
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// TestGoVectors: testdata/go_vectors.json is what seal makes now, and each
// of its boxes opens with the env key to its env.
func TestGoVectors(t *testing.T) {
	v := buildGoVectors(t)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	if *updateGoVectors {
		if err := os.WriteFile(goVectorsPath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(goVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, buf.Bytes()) {
		t.Fatalf("%s is not what seal makes now; rewrite it with -update-go-vectors after a deliberate change", goVectorsPath)
	}
	// The cases differ from vectors.json's: other keys, nonces and envs.
	known := map[string]bool{}
	for _, c := range readVectors(t).Cases {
		known[c.Box] = true
	}
	for _, c := range v.Cases {
		if known[c.Box] {
			t.Fatalf("%s: the box is one of vectors.json's", c.Name)
		}
		if c.Command != confidential.CommandText(c.Argv) {
			t.Fatalf("%s: command %s is not argv's", c.Name, c.Command)
		}
	}
}
