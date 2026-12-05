package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/confidential"
	"github.com/aerol-ai/microvm/pkg/envbox"
)

// envboxVectors is pkg/envbox's testdata/vectors.json, computed apart from
// both copies of the format.
type envboxVectors struct {
	EnvKeyPrivate string `json:"env_key_private_key"`
	Cases         []struct {
		Name         string            `json:"name"`
		Image        string            `json:"image"`
		Profile      string            `json:"profile"`
		Owner        string            `json:"owner"`
		Command      string            `json:"command"`
		KeyARN       string            `json:"key_arn"`
		Env          map[string]string `json:"env"`
		SharedSecret string            `json:"shared_secret"`
		Box          string            `json:"box"`
		Digest       string            `json:"digest"`
	} `json:"cases"`
	Refused []struct {
		Name string `json:"name"`
		Box  string `json:"box"`
	} `json:"refused"`
}

// The init's opener opens every box of pkg/envbox's vectors to its env and
// refuses every refused box: the two copies of the format agree.
func TestEnvBoxVectors(t *testing.T) {
	raw, err := os.ReadFile("../../pkg/envbox/testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v envboxVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	d, _ := hex.DecodeString(v.EnvKeyPrivate)
	envKey, err := ecdh.P256().NewPrivateKey(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Cases {
		box, _ := base64.StdEncoding.DecodeString(c.Box)
		z, _ := hex.DecodeString(c.SharedSecret)
		h, _, err := parseEnvHeader(box)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if h.keyARN != c.KeyARN || h.image != c.Image || h.profile != c.Profile || h.owner != c.Owner || h.command != c.Command {
			t.Fatalf("%s: header %+v", c.Name, h)
		}
		plain, err := openEnvBox(box, z)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		var env map[string]string
		if err := json.Unmarshal(plain, &env); err != nil || !maps.Equal(env, c.Env) {
			t.Fatalf("%s: opened %s, %v", c.Name, plain, err)
		}
		if got := (bootConfig{SealedEnv: box}).envText(); got != c.Digest {
			t.Fatalf("%s: env= %s, the vector's digest is %s", c.Name, got, c.Digest)
		}
	}
	for _, r := range v.Refused {
		box, _ := base64.StdEncoding.DecodeString(r.Box)
		z := make([]byte, envSecret)
		if h, _, err := parseEnvHeader(box); err == nil {
			epk, err := envbox.ParsePublicKey(h.epk)
			if err != nil {
				t.Fatal(err)
			}
			z, _ = envKey.ECDH(epk)
		}
		if plain, err := openEnvBox(box, z); err == nil || plain != nil {
			t.Errorf("%s: opened %q", r.Name, plain)
		}
	}
}

// The boxes each SDK sent from its create path (pkg/envbox testdata/sdk,
// written by each SDK's tests) pass BOOT's check for the sandbox their
// create names and open with the init's own opener: the guest takes what
// all five SDKs make.
func TestEnvBoxSDKBoxes(t *testing.T) {
	raw, err := os.ReadFile("../../pkg/envbox/testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v envboxVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	d, _ := hex.DecodeString(v.EnvKeyPrivate)
	envKey, err := ecdh.P256().NewPrivateKey(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, sdk := range []string{"go", "typescript", "python", "rust", "java"} {
		raw, err := os.ReadFile(filepath.Join("../../pkg/envbox/testdata/sdk", sdk+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var f struct {
			Creates []struct {
				Name    string            `json:"name"`
				Owner   string            `json:"owner"`
				Env     map[string]string `json:"env"`
				Request struct {
					Image            string   `json:"image"`
					ContainerCommand []string `json:"container_command"`
					Confidential     struct {
						Profile   string `json:"profile"`
						SealedEnv []byte `json:"sealed_env"`
					} `json:"confidential"`
				} `json:"request"`
			} `json:"creates"`
		}
		if err := json.Unmarshal(raw, &f); err != nil || len(f.Creates) == 0 {
			t.Fatalf("%s: %d creates, %v", sdk, len(f.Creates), err)
		}
		for _, c := range f.Creates {
			box := c.Request.Confidential.SealedEnv
			cfg := bootConfig{
				Image: confidential.PulledDigest(c.Request.Image), Profile: c.Request.Confidential.Profile, Owner: c.Owner,
				Command: c.Request.ContainerCommand, KMS: &bootKMS{Region: "us-east-1"}, SealedEnv: box,
			}
			if err := cfg.checkSealedEnv(); err != nil {
				t.Fatalf("%s %s: BOOT refuses the box: %v", sdk, c.Name, err)
			}
			h, _, err := parseEnvHeader(box)
			if err != nil {
				t.Fatal(err)
			}
			epk, err := envbox.ParsePublicKey(h.epk)
			if err != nil {
				t.Fatal(err)
			}
			z, err := envKey.ECDH(epk)
			if err != nil {
				t.Fatal(err)
			}
			plain, err := openEnvBox(box, z)
			if err != nil {
				t.Fatalf("%s %s: %v", sdk, c.Name, err)
			}
			var env map[string]string
			if err := json.Unmarshal(plain, &env); err != nil || !maps.Equal(env, c.Env) {
				t.Fatalf("%s %s: opened %d names, want the %d the SDK sealed (%v)", sdk, c.Name, len(env), len(c.Env), err)
			}
		}
	}
}

// The init's checks of an env agree with pkg/envbox's, case by case.
func TestCheckEnvJSONAgreesWithEnvbox(t *testing.T) {
	for _, plain := range []string{
		`{"K":"v"}`, `{"K":"v","L":""}`, ` {"K" : "v"} `, `{}`, `[]`, `{"K":1}`, `{"K":"v","K":"v"}`, `{"K":"v"}x`,
		`{"K":"v"}{}`, `{"SB_X":"v"}`, `{"aerolvm_x":"v"}`, `{"A=B":"v"}`, `{"":"v"}`, `{"K":"\u0000"}`, "{\"K\":\"\xff\"}",
		`{"K":"v"`, `{"K"}`, `{"K":null}`, `{"K":{"a":"b"}}`, `"K"`, `{1:"v"}`, `{,}`,
	} {
		_, want := envbox.ParseEnv([]byte(plain))
		if got := checkEnvJSON([]byte(plain)); (got == nil) != (want == nil) {
			t.Errorf("%q: the init says %v, pkg/envbox %v", plain, got, want)
		}
	}
	var many strings.Builder
	many.WriteString("{")
	for i := range maxSealedEnvVars + 1 {
		if i > 0 {
			many.WriteString(",")
		}
		many.WriteString(`"K` + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + hex.EncodeToString([]byte{byte(i >> 8), byte(i)}) + `":"v"`)
	}
	many.WriteString("}")
	if err := checkEnvJSON([]byte(many.String())); err == nil || !strings.Contains(err.Error(), "more than 1024 names") {
		t.Fatalf("too many names: %v", err)
	}
}

// testEnvKey is the customer's env key for the tests: an ECC_NIST_P256
// key, in the disk key's region.
type testEnvKey struct {
	priv *ecdh.PrivateKey
	pub  []byte
	arn  string
}

func newTestEnvKey(t *testing.T) testEnvKey {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(k.PublicKey())
	return testEnvKey{priv: k, pub: der, arn: "arn:aws:kms:eu-west-1:111122223333:key/0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"}
}

// sealFor seals env as the SDK does for the sandbox goodConfig names with
// the sealed profile, edited by edit.
func (k testEnvKey) sealFor(t *testing.T, env map[string]string, edit func(*envbox.Header)) []byte {
	t.Helper()
	h := envbox.Header{KeyARN: k.arn, Image: fixtureImage, Profile: "sealed", Owner: "team:acme", Command: envbox.CommandImage}
	if edit != nil {
		edit(&h)
	}
	box, err := envbox.Seal(rand.Reader, k.pub, h, env)
	if err != nil {
		t.Fatal(err)
	}
	return box
}

// sealedConfig is goodConfig with KMS, the sealed profile and box.
func sealedConfig(box []byte) map[string]any {
	cfg := goodConfig()
	cfg["kms"], cfg["profile"], cfg["sealed_env"] = testKMS, "sealed", box
	return cfg
}

// BOOT takes a box only for the sandbox it measures, and only with KMS and
// the sealed profile: the guest refuses another owner's, image's,
// profile's or command's box before it measures anything.
func TestBootChecksTheSealedEnv(t *testing.T) {
	k := newTestEnvKey(t)
	env := map[string]string{"K": "v"}
	good := k.sealFor(t, env, nil)
	if _, err := parseBootConfig(bootArg(t, sealedConfig(good))); err != nil {
		t.Fatalf("a box for this sandbox: %v", err)
	}
	cmdBox := k.sealFor(t, env, func(h *envbox.Header) { h.Command = confidential.CommandText([]string{"sh"}) })
	withCmd := sealedConfig(cmdBox)
	withCmd["command"] = []string{"sh"}
	if _, err := parseBootConfig(bootArg(t, withCmd)); err != nil {
		t.Fatalf("a box for this sandbox's command: %v", err)
	}
	for _, tc := range []struct {
		name string
		cfg  map[string]any
		want string
	}{
		{"another owner's box", sealedConfig(k.sealFor(t, env, func(h *envbox.Header) { h.Owner = "team:other" })), "for another owner"},
		{"an operator's box in a team's sandbox", sealedConfig(k.sealFor(t, env, func(h *envbox.Header) { h.Owner = "" })), "for another owner"},
		{"another image's box", sealedConfig(k.sealFor(t, env, func(h *envbox.Header) { h.Image = "sha256:" + strings.Repeat("e", 64) })), "for another image"},
		{"another command's box", sealedConfig(cmdBox), "for another command"},
		{"an open profile's box", sealedConfig(k.sealFor(t, env, func(h *envbox.Header) { h.Profile = "open" })), "for another profile"},
		{"a key in another region", sealedConfig(k.sealFor(t, env, func(h *envbox.Header) {
			h.KeyARN = strings.Replace(k.arn, "eu-west-1", "us-east-1", 1)
		})), "in us-east-1, not in eu-west-1"},
		{"a key that is not a KMS key", sealedConfig(k.sealFor(t, env, func(h *envbox.Header) { h.KeyARN = "arn:aws:iam::111122223333:role/x" })), "not a KMS key ARN"},
		{"the open profile", func() map[string]any { c := sealedConfig(good); c["profile"] = "open"; return c }(), "needs the sealed profile"},
		{"no KMS", func() map[string]any { c := sealedConfig(good); delete(c, "kms"); return c }(), "without kms"},
		{"not a box", sealedConfig([]byte("aerolvm-envbox/1 garbage")), "header is cut short"},
		{"another format", sealedConfig(append([]byte("aerolvm-envbox/2"), good[16:]...)), "not an aerolvm-envbox/1 box"},
		{"too big", sealedConfig(append(bytes.Clone(good), make([]byte, maxSealedEnv)...)), "over 65536"},
		// Go's parser takes this encoding of the same key; only the
		// canonical compare refuses it.
		{"a one-time key in another encoding", sealedConfig(otherEncoding(t, good)), "not in its canonical encoding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseBootConfig(bootArg(t, tc.cfg)); err == nil || !strings.Contains(err.Error(), "sealed_env: ") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parseBootConfig = %v, want %q", err, tc.want)
			}
		})
	}
}

// PCR16's env= is the box's digest, as pkg/confidential (the server's
// record) names it; none keeps env=none.
func TestSealedEnvMeasure(t *testing.T) {
	k := newTestEnvKey(t)
	box := k.sealFor(t, map[string]string{"K": "v"}, nil)
	c := parsedConfig(t, sealedConfig(box))
	want := confidential.ImageText(fixtureImage, digestOf(fixtureAgent), confidential.CommandImage, envbox.Digest(box))
	if got := c.measurements()[0]; got != want {
		t.Fatalf("PCR16 text %q, want %q", got, want)
	}
	plain := parsedConfig(t, goodConfig())
	if got := plain.measurements()[0]; !strings.HasSuffix(got, " env=none") ||
		got != confidential.ImageText(fixtureImage, digestOf(fixtureAgent), confidential.CommandImage, confidential.EnvNone) {
		t.Fatalf("PCR16 with no sealed env %q", got)
	}
}

// sealedEnvGuest is a KMS guest booted with box, against a fake KMS that
// holds the env key.
func sealedEnvGuest(t *testing.T, k testEnvKey, box []byte, wrapped string) (*fakeSystem, bootConfig, booted, []byte, *fakeAWS) {
	t.Helper()
	f, cfg, b, sealed, aws := kmsGuestWith(t, wrapped, func(c map[string]any) {
		c["profile"], c["sealed_env"] = "sealed", box
	})
	aws.envKey, aws.envKeyARN = k.priv, k.arn
	return f, cfg, b, sealed, aws
}

// DISK opens the box with KMS after the disk key: DeriveSharedSecret with
// the env key, the SDK's one-time key and the guest's document as the
// Recipient. A cold start opens it again the same way.
func TestBuildDiskOpensTheSealedEnv(t *testing.T) {
	k := newTestEnvKey(t)
	env := map[string]string{"API_TOKEN": "canary-guest-sealed-env", "MODE": "prod"}
	box := k.sealFor(t, env, nil)
	for _, wrapped := range []string{"", base64.StdEncoding.EncodeToString([]byte("wrapped:sb-7Kq_x"))} {
		f, cfg, b, sealed, aws := sealedEnvGuest(t, k, box, wrapped)
		if wrapped != "" {
			f.drives["vdb"] = agentDrive(t, fixtureAgent)
		}
		agent, _, opened, err := buildDisk(f, cfg, b, sealed)
		if err != nil {
			t.Fatal(err)
		}
		_ = agent.Close()
		var got map[string]string
		if err := json.Unmarshal(opened, &got); err != nil || !maps.Equal(got, env) {
			t.Fatalf("opened %s, %v", opened, err)
		}
		if len(aws.kmsCalls) != 2 {
			t.Fatalf("%d KMS calls, want the disk key's and the env's", len(aws.kmsCalls))
		}
		call := aws.kmsCalls[1]
		h, _ := envbox.ParseHeader(box)
		rec, _ := call["Recipient"].(map[string]any)
		if call["KeyId"] != k.arn || call["KeyAgreementAlgorithm"] != "ECDH" || call["PublicKey"] != base64.StdEncoding.EncodeToString(h.EphemeralKey) ||
			rec["KeyEncryptionAlgorithm"] != kmsKeyAlgorithm || rec["AttestationDocument"] == nil {
			t.Fatalf("DeriveSharedSecret got %v", call)
		}
		if strings.Contains(f.log.String(), "canary-guest-sealed-env") {
			t.Fatal("the console shows the env")
		}
	}
}

// Every way the env's path can fail fails the DISK before the disk is
// touched, and no env comes back.
func TestBuildDiskSealedEnvRefuses(t *testing.T) {
	k := newTestEnvKey(t)
	other := newTestEnvKey(t)
	env := map[string]string{"K": "canary-guest-refused"}
	for _, tc := range []struct {
		name string
		box  []byte
		edit func(aws *fakeAWS)
		want string
	}{
		{"KMS refuses the derive", k.sealFor(t, env, nil), func(aws *fakeAWS) {
			// The key's policy names another guest: KMS says no.
			aws.envKeyARN = "arn:aws:kms:eu-west-1:111122223333:key/ffffffff-ffff-ffff-ffff-ffffffffffff"
		}, "the sealed env: KMS DeriveSharedSecret: "},
		{"KMS answers for another key", k.sealFor(t, env, nil), func(aws *fakeAWS) {
			aws.answerEnvKeyID = "arn:aws:kms:eu-west-1:111122223333:key/ffffffff-ffff-ffff-ffff-ffffffffffff"
		}, "not the env key"},
		{"a box sealed to another env key", other.sealFor(t, env, func(h *envbox.Header) { h.KeyARN = k.arn }), nil,
			"does not open with KMS's secret"},
		{"KMS's answer does not open", k.sealFor(t, env, nil), func(aws *fakeAWS) {
			// The disk key's call goes as usual; the env's answer names
			// the env key but holds no CMS the guest's key opens.
			aws.odd["kms"] = []func(http.ResponseWriter){nil, func(w http.ResponseWriter) {
				_ = json.NewEncoder(w).Encode(map[string]any{"KeyId": k.arn, "KeyAgreementAlgorithm": "ECDH", "CiphertextForRecipient": []byte{0, 0, 0}})
			}}
		}, "the sealed env: KMS's answer: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, cfg, b, sealed, aws := sealedEnvGuest(t, k, tc.box, "")
			if tc.edit != nil {
				tc.edit(aws)
			}
			agent, _, opened, err := buildDisk(f, cfg, b, sealed)
			if err == nil || !strings.Contains(err.Error(), tc.want) || agent != nil || opened != nil {
				t.Fatalf("buildDisk = %v, %q; want %q", err, opened, tc.want)
			}
			if f.crypted != "" || f.mkfsd != "" {
				t.Fatalf("the disk was touched: crypt %q, mkfs %q", f.crypted, f.mkfsd)
			}
			if strings.Contains(err.Error(), "canary-guest-refused") {
				t.Fatal("the error shows the env")
			}
		})
	}
}

// The whole boot: BOOT measures the box, DISK opens it, DONE starts the
// agent with the env in a memfd whose number it names. The env is in no
// file of the sandbox's disk, on no line to the host and not on the
// console.
func TestRunHandsTheAgentItsSealedEnv(t *testing.T) {
	const canary = "canary-guest-run-sealed-env"
	k := newTestEnvKey(t)
	box := k.sealFor(t, map[string]string{"API_TOKEN": canary}, nil)
	f, cfg, b, sealed, _ := sealedEnvGuest(t, k, box, "")
	g := &guest{sys: f, measured: true, measuring: true, measure: b, cfg: cfg}
	if got := g.answer("DISK " + base64.StdEncoding.EncodeToString(sealed)); !strings.HasPrefix(got, "READY ") {
		t.Fatalf("DISK = %q", got)
	}
	f.execErr = errors.New("exec")
	err := start(f, g.agent, g.cfg, g.env)
	if err == nil || !strings.Contains(err.Error(), "run /usr/local/bin/toolboxd: exec") {
		t.Fatalf("start = %v", err)
	}
	if string(f.envFiled) != `{"API_TOKEN":"`+canary+`"}` {
		t.Fatalf("the memfd holds %q", f.envFiled)
	}
	if last := f.execEnv[len(f.execEnv)-1]; last != sealedEnvFDEnv+"=3" {
		t.Fatalf("the agent's env ends with %q", last)
	}
	if strings.Contains(strings.Join(f.execEnv, "\n")+strings.Join(f.execd, "\n")+f.log.String(), canary) {
		t.Fatal("the env is in the agent's argv or environment, or on the console")
	}
	if len(g.env) != 0 && bytes.Contains(g.env, []byte(canary)) {
		t.Fatal("start left the opened env in the init's memory")
	}
	_ = filepath.WalkDir(newRoot, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if body, _ := os.ReadFile(path); bytes.Contains(body, []byte(canary)) {
				t.Errorf("%s holds the env", path)
			}
		}
		return nil
	})
}

// start never runs the program without the env BOOT measured, and a
// memfd that cannot be made stops the start.
func TestStartRefusesWithoutTheSealedEnv(t *testing.T) {
	agent := func(t *testing.T) *os.File {
		t.Helper()
		f, err := os.CreateTemp(t.TempDir(), "agent")
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	k := newTestEnvKey(t)
	cfg := parsedConfig(t, sealedConfig(k.sealFor(t, map[string]string{"K": "v"}, nil)))
	f := bootSystem(t)
	if err := start(f, agent(t), cfg, nil); err == nil || err.Error() != "the sealed env was not opened" || f.switched {
		t.Fatalf("start with no env = %v (switched %v)", err, f.switched)
	}
	f = bootSystem(t)
	f.envFileErr = errors.New("ENOMEM")
	if err := start(f, agent(t), cfg, []byte(`{"K":"v"}`)); err == nil || !strings.Contains(err.Error(), "hand the agent its sealed env: ENOMEM") || f.execd != nil || f.switched {
		t.Fatalf("start with no memfd = %v (switched %v)", err, f.switched)
	}
}

// Z from KMS is 32 bytes for a P-256 key; anything else opens nothing.
func TestOpenEnvBoxRefusesAShortSecret(t *testing.T) {
	k := newTestEnvKey(t)
	box := k.sealFor(t, map[string]string{"K": "v"}, nil)
	if _, err := openEnvBox(box, []byte("short")); err == nil || !strings.Contains(err.Error(), "shared secret of 5 bytes") {
		t.Fatalf("openEnvBox = %v", err)
	}
}

// otherEncoding rewrites box's one-time key with a NULL after the curve
// OID: the same P-256 key, in an encoding x509.ParsePKIXPublicKey takes.
// What the vectors do not reach: a header cut off inside a length, and
// one whose image is not a digest. The KMS step refuses a box it cannot
// read before it asks KMS anything (its session here has no client).
func TestParseEnvHeaderRefusesMore(t *testing.T) {
	k := newTestEnvKey(t)
	good := k.sealFor(t, map[string]string{"K": "v"}, nil)
	h, err := envbox.ParseHeader(good)
	if err != nil {
		t.Fatal(err)
	}
	rest := good[len(h.Encode()):]
	debug := h
	debug.Profile = "debug"
	h.Image = "registry.example/app:latest"
	for _, c := range []struct {
		name string
		box  []byte
		want string
	}{
		{"cut inside a length", []byte(envboxVersion + "\x00\x00"), "the sealed env's header is cut short"},
		{"an image that is not a digest", append(h.Encode(), rest...), "the sealed env's image is not a sha256 digest"},
		{"a profile the guest does not keep", append(debug.Encode(), rest...), "the sealed env's profile is not one this guest keeps"},
	} {
		if _, _, err := parseEnvHeader(c.box); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	if z, err := (&kmsSession{}).sealedEnv([]byte("not a box"), nil); err == nil || z != nil || !strings.Contains(err.Error(), "not an "+envboxVersion+" box") {
		t.Fatalf("sealedEnv = %v, %v", z, err)
	}
}

func otherEncoding(t *testing.T, box []byte) []byte {
	t.Helper()
	h, _, err := parseEnvHeader(box)
	if err != nil {
		t.Fatal(err)
	}
	spki := h.epk // 30 59 | 30 13 <ecPublicKey OID> <P-256 OID> | 03 42 00 04 X Y
	algo := append([]byte{0x30, spki[3] + 2}, spki[4:4+int(spki[3])]...)
	body := append(append(algo, 0x05, 0x00), spki[4+int(spki[3]):]...)
	other := append([]byte{0x30, byte(len(body))}, body...)
	field := func(v []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(v))), v...) }
	if !bytes.Contains(box, field(spki)) {
		t.Fatal("no one-time key field in the box")
	}
	return bytes.Replace(box, field(spki), field(other), 1)
}
