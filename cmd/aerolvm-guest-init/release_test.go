package main

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/attestbox"
)

// The init's opener opens the box pkg/attestbox's tests seal: the two
// copies of the format agree.
func TestOpenBoxVector(t *testing.T) {
	raw, err := os.ReadFile("../../pkg/attestbox/testdata/vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		KeyPEM string `json:"key_pem"`
		Box    string `json:"box"`
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(v.KeyPEM))
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	box, _ := base64.StdEncoding.DecodeString(v.Box)
	got, err := openBox(key.(*rsa.PrivateKey), box)
	if err != nil || string(got) != v.Secret {
		t.Fatalf("openBox = %q, %v", got, err)
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, tc := range map[string]struct {
		key  *rsa.PrivateKey
		box  []byte
		want string
	}{
		"another key": {other, box, "not for this guest's key"},
		"not a box":   {key.(*rsa.PrivateKey), []byte("XX"), "not a sealed box"},
		"cut short":   {key.(*rsa.PrivateKey), box[:200], "cut short"},
		"changed":     {key.(*rsa.PrivateKey), append(append([]byte(nil), box[:len(box)-1]...), box[len(box)-1]^1), "was changed"},
		"a short key": {key.(*rsa.PrivateKey), oaepBox(t, &key.(*rsa.PrivateKey).PublicKey, make([]byte, 16)), "wrong size"},
	} {
		if _, err := openBox(tc.key, tc.box); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

// oaepBox is a box whose wrapped AES key is the wrong size.
func oaepBox(t *testing.T, pub *rsa.PublicKey, key []byte) []byte {
	t.Helper()
	w, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	box := append([]byte("AB01"), byte(len(w)>>8), byte(len(w)))
	return append(append(box, w...), make([]byte, 40)...)
}

// kmsGuest is a guest booted with KMS settings against the fake STS and
// KMS: its key, the token a server sealed to it, and the fake.
func kmsGuest(t *testing.T, wrapped string) (*fakeSystem, bootConfig, booted, []byte, *fakeAWS) {
	t.Helper()
	return kmsGuestWith(t, wrapped, func(map[string]any) {})
}

// kmsGuestWith is kmsGuest with edit applied to its BOOT config.
func kmsGuestWith(t *testing.T, wrapped string, edit func(map[string]any)) (*fakeSystem, bootConfig, booted, []byte, *fakeAWS) {
	t.Helper()
	f := bootSystem(t)
	cfg := goodConfig()
	cfg["kms"] = testKMS
	if wrapped != "" {
		cfg["wrapped_key"] = wrapped
	}
	edit(cfg)
	c := parsedConfig(t, cfg)
	b, err := bootGuest(f, c)
	if err != nil {
		t.Fatal(err)
	}
	aws := newFakeAWS(t, "eu-west-1", testKMS["role_arn"], testKMS["key_arn"], func() *rsa.PublicKey { return &b.key.PublicKey })
	aws.token = "header.claims.signature"
	sealed, err := attestbox.Seal(rand.Reader, b.pub, []byte(aws.token))
	if err != nil {
		t.Fatal(err)
	}
	return f, c, b, sealed, aws
}

// A first boot with KMS: the token opens, STS assumes the measured role in
// the sandbox's name, KMS makes a 64-byte key for this sandbox's disk with
// the guest's document as the Recipient, and the guest gets the key and
// the CiphertextBlob the host keeps. A cold start sends that blob back and
// gets the same key; the drive then holds the agent only.
func TestBuildDiskWithKMS(t *testing.T) {
	f, cfg, b, sealed, aws := kmsGuest(t, "")
	agent, wrapped, _, err := buildDisk(f, cfg, b, sealed)
	if err != nil {
		t.Fatal(err)
	}
	_ = agent.Close()
	if string(wrapped) != "wrapped:sb-7Kq_x" || !bytes.Equal(f.cryptKey, aws.dataKey) || f.mkfsd != "dm-0" {
		t.Fatalf("wrapped %q, key %x, mkfs %q", wrapped, f.cryptKey, f.mkfsd)
	}
	if got := aws.stsCalls[0].Get("RoleSessionName"); got != "sb-7Kq_x" {
		t.Errorf("session %q", got)
	}
	call := aws.kmsCalls[0]
	rec := call["Recipient"].(map[string]any)
	doc, _ := base64.StdEncoding.DecodeString(rec["AttestationDocument"].(string))
	if !bytes.Equal(doc, f.nsmDoc) || !bytes.Equal(f.nsmPub, b.pub) {
		t.Error("KMS's Recipient is not the guest's document with its key")
	}
	if ec := call["EncryptionContext"].(map[string]any); ec["sandbox"] != "sb-7Kq_x" || ec["purpose"] != "disk" {
		t.Errorf("encryption context %v", ec)
	}

	// The cold start: the same disk key back from the blob, and only the
	// agent written again.
	f2, cfg2, b2, sealed2, aws2 := kmsGuest(t, base64.StdEncoding.EncodeToString(wrapped))
	f2.drives["vdb"] = agentDrive(t, fixtureAgent)
	agent, wrapped, _, err = buildDisk(f2, cfg2, b2, sealed2)
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := os.ReadFile(agent.Name()); !bytes.Equal(body, fixtureAgent) {
		t.Errorf("the agent written again holds %q", body)
	}
	_ = agent.Close()
	if wrapped != nil || f2.mkfsd != "" || !bytes.Equal(f2.cryptKey, aws2.dataKey) || f2.mounted != "dm-0" {
		t.Fatalf("cold start: wrapped %q, mkfs %q, key %x", wrapped, f2.mkfsd, f2.cryptKey)
	}
	if blob, _ := base64.StdEncoding.DecodeString(aws2.kmsCalls[0]["CiphertextBlob"].(string)); string(blob) != "wrapped:sb-7Kq_x" {
		t.Errorf("Decrypt got blob %q", blob)
	}
	if !strings.Contains(f2.log.String(), "opened again") {
		t.Errorf("console:\n%s", f2.log.String())
	}
}

// Each KMS try carries a document made for it: KMS takes a Recipient's
// document only while it is a few minutes old, and the tries can take
// longer than that. Here the first GenerateDataKey fails and is retried.
func TestBuildDiskWithKMSFreshDocumentPerTry(t *testing.T) {
	f, cfg, b, sealed, aws := kmsGuest(t, "")
	aws.fail["kms"] = []awsError{{status: 500, code: "KMSInternalException"}}
	// Every document this NSM gives is a second later than the last, so
	// two documents are never the same bytes.
	n := 0
	f.nsmFn = func(req []byte) ([]byte, error) {
		if v, _, err := cborDecode(req, 0); err == nil {
			if m, ok := v.(map[string]any); ok {
				if a, ok := m["Attestation"].(map[string]any); ok {
					if pub, _ := a["public_key"].([]byte); pub != nil {
						n++
						f.nsmPub, f.nsmDoc = pub, coseDoc(time.Now().Add(time.Duration(n)*time.Second), pub, f.lockedPCRs())
						return attestationAnswer(f.nsmDoc), nil
					}
				}
			}
		}
		return f.fakeNSM(req)
	}
	agent, wrapped, _, err := buildDisk(f, cfg, b, sealed)
	if err != nil {
		t.Fatal(err)
	}
	_ = agent.Close()
	if string(wrapped) != "wrapped:sb-7Kq_x" || len(aws.kmsCalls) != 2 {
		t.Fatalf("wrapped %q after %d KMS calls", wrapped, len(aws.kmsCalls))
	}
	doc := func(i int) string {
		return aws.kmsCalls[i]["Recipient"].(map[string]any)["AttestationDocument"].(string)
	}
	if doc(0) == doc(1) {
		t.Fatal("the retry sent the first try's document again")
	}
	if last, _ := base64.StdEncoding.DecodeString(doc(1)); !bytes.Equal(last, f.nsmDoc) {
		t.Error("the retry's document is not the newest the NSM made")
	}
}

// STS takes a session name of at most 64 characters. A sandbox ID up to
// that is the name; a longer one keeps its first 47 characters and a hash
// of the whole, so two long IDs still get two names.
func TestSTSSessionName(t *testing.T) {
	for _, id := range []string{"sb-7Kq_x", strings.Repeat("a", 64)} {
		if got := stsSessionName(id); got != id {
			t.Errorf("stsSessionName(%q) = %q", id, got)
		}
	}
	long, other := strings.Repeat("a", 100), strings.Repeat("a", 99)+"b"
	a, b := stsSessionName(long), stsSessionName(other)
	if len(a) != 64 || len(b) != 64 || a == b || !strings.HasPrefix(a, strings.Repeat("a", 47)+"-") {
		t.Fatalf("long IDs named %q and %q", a, b)
	}
	// A guest with a 128-character ID asks STS with the short name; the
	// encryption context still names the whole ID.
	id := strings.Repeat("s", 128)
	f, cfg, bt, sealed, aws := kmsGuestWith(t, "", func(c map[string]any) { c["sandbox_id"] = id })
	agent, _, _, err := buildDisk(f, cfg, bt, sealed)
	if err != nil {
		t.Fatal(err)
	}
	_ = agent.Close()
	if got := aws.stsCalls[0].Get("RoleSessionName"); got != stsSessionName(id) || len(got) > 64 {
		t.Errorf("session %q", got)
	}
	if ec := aws.kmsCalls[0]["EncryptionContext"].(map[string]any); ec["sandbox"] != id {
		t.Errorf("encryption context %v", ec)
	}
}

// Every way the KMS path can fail fails the DISK, and no key is used.
func TestBuildDiskWithKMSRefuses(t *testing.T) {
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	for _, tc := range []struct {
		name string
		edit func(f *fakeSystem, aws *fakeAWS, sealed *[]byte)
		want string
	}{
		{"a token sealed to another key", func(_ *fakeSystem, _ *fakeAWS, sealed *[]byte) {
			otherPub, _ := x509.MarshalPKIXPublicKey(&other.PublicKey)
			*sealed, _ = attestbox.Seal(rand.Reader, otherPub, []byte("x"))
		}, "the released token: the sealed box is not for this guest's key"},
		{"STS refuses the token", func(_ *fakeSystem, aws *fakeAWS, _ *[]byte) {
			aws.fail["sts"] = []awsError{{status: 403, code: "AccessDenied", message: "Not authorized"}}
		}, "STS AssumeRoleWithWebIdentity: HTTP 403 AccessDenied"},
		{"STS assumes another role", func(_ *fakeSystem, aws *fakeAWS, _ *[]byte) {
			aws.assumed = "arn:aws:sts::111122223333:assumed-role/other/sb-7Kq_x"
		}, "not the role"},
		{"the key policy refuses", func(_ *fakeSystem, aws *fakeAWS, _ *[]byte) {
			aws.fail["kms"] = []awsError{{status: 400, code: "AccessDeniedException", message: "not authorized for this attestation"}}
		}, "KMS GenerateDataKey: HTTP 400 AccessDeniedException"},
		{"KMS answers with another key", func(_ *fakeSystem, aws *fakeAWS, _ *[]byte) {
			aws.answerKeyID = "arn:aws:kms:eu-west-1:999999999999:key/1234abcd-12ab-34cd-56ef-1234567890ab"
		}, "KMS answered with key"},
		{"KMS answers for another guest's key", func(_ *fakeSystem, aws *fakeAWS, _ *[]byte) {
			aws.pub = func() *rsa.PublicKey { return &other.PublicKey }
		}, "KMS's answer: the CMS content key: not encrypted to this guest's key"},
		{"a disk key of the wrong size", func(_ *fakeSystem, aws *fakeAWS, _ *[]byte) { aws.dataKey = make([]byte, 32) }, "KMS gave a 32-byte key"},
		{"the NSM gives no document", func(f *fakeSystem, _ *fakeAWS, _ *[]byte) {
			f.nsmFn = nsmFail(f, "Attestation", nil, errorString("EIO"))
		}, "attest for KMS: nsm: EIO"},
		{"KMS gives no wrapped key", func(_ *fakeSystem, aws *fakeAWS, _ *[]byte) { aws.noBlob = true }, "no CiphertextBlob"},
		{"the NSM's answer is not one", func(f *fakeSystem, _ *fakeAWS, _ *[]byte) {
			f.nsmFn = nsmFail(f, "Attestation", []byte("not cbor"), nil)
		}, "attest for KMS"},
		{"the NSM's document is empty", func(f *fakeSystem, _ *fakeAWS, _ *[]byte) {
			f.nsmFn = nsmFail(f, "Attestation", attestationAnswer(nil), nil)
		}, "has no document"},
		{"the NSM's document has no time", func(f *fakeSystem, _ *fakeAWS, _ *[]byte) {
			f.nsmFn = nsmFail(f, "Attestation", attestationAnswer([]byte{0x84, 0x40, 0xA0, 0x41, 0xA0, 0x40}), nil)
		}, "the NSM's time: the document's timestamp: no timestamp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, cfg, b, sealed, aws := kmsGuest(t, "")
			tc.edit(f, aws, &sealed)
			agent, _, _, err := buildDisk(f, cfg, b, sealed)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("buildDisk = %v, want %q", err, tc.want)
			}
			if agent != nil || f.crypted != "" {
				t.Errorf("a failed KMS step went on: agent %v, disk %q", agent != nil, f.crypted)
			}
		})
	}
	t.Run("a wrapped key that is not base64", func(t *testing.T) {
		f, cfg, b, sealed, _ := kmsGuest(t, "")
		cfg.WrappedKey = "!!"
		if _, _, _, err := buildDisk(f, cfg, b, sealed); err == nil || !strings.Contains(err.Error(), "wrapped_key is not base64") {
			t.Fatalf("buildDisk = %v", err)
		}
	})
}

type errorString string

func (e errorString) Error() string { return string(e) }

// agentDrive is a cold start's drive: the agent alone.
func agentDrive(t *testing.T, agent []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	if err := w.WriteHeader(&tar.Header{Name: driveAgent, Typeflag: tar.TypeReg, Mode: 0o444, Size: int64(len(agent))}); err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(agent)
	_ = w.Close()
	return b.Bytes()
}

// A cold start's drive holds the agent and nothing else.
func TestInstallAgentOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		drive []byte
		want  string
	}{
		"the agent":      {agentDrive(t, []byte("agent")), ""},
		"an empty drive": {nil, "the drive ends early"},
		"another entry":  {driveOf(t, []driveEntry{{name: driveLayer, body: []byte("x")}}), "where the agent belongs"},
		"more after":     {driveOf(t, []driveEntry{{name: driveAgent, body: []byte("a")}, {name: driveAgent, body: []byte("b")}}), "after the agent"},
		"an empty agent": {driveOf(t, []driveEntry{{name: driveAgent, body: nil}}), "the agent is 0 bytes"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			root, _ := os.OpenRoot(dir)
			defer root.Close()
			res, err := installAgentOnly(bytes.NewReader(tc.drive), root)
			if tc.want == "" {
				if err != nil || res.agent != digestOf([]byte("agent")) {
					t.Fatalf("installAgentOnly = %+v, %v", res, err)
				}
				_ = res.agentFile.Close()
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || res.agentFile != nil {
				t.Fatalf("installAgentOnly = %v, want %q", err, tc.want)
			}
		})
	}
}

// The NSM's time is read from its document, whose payload is an
// indefinite-length map with integer keys, tagged or not.
func TestDocTimestamp(t *testing.T) {
	at := time.UnixMilli(1_800_000_000_123).UTC()
	doc := coseDoc(at, []byte("pub"), map[int][]byte{0: make([]byte, 48)})
	for name, d := range map[string][]byte{"untagged": doc, "tag 18": append([]byte{0xD2}, doc...)} {
		got, err := docTimestamp(d)
		if err != nil || !got.Equal(at) {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
	clock, err := nsmClock(doc)
	if err != nil || clock().Before(at) || clock().After(at.Add(time.Minute)) {
		t.Fatalf("nsmClock = %v, %v", clock(), err)
	}
	payloadDoc := func(payload []byte) []byte {
		d := cborBytes(cborBytes([]byte{0x84}, []byte{0xA0}), nil)
		d = append(d[:len(d)-1], 0xA0)
		d = cborBytes(d, payload)
		return cborBytes(d, nil)
	}
	for name, tc := range map[string]struct {
		doc  []byte
		want string
	}{
		"not CBOR":              {[]byte{0xFF}, "not a COSE_Sign1"},
		"three parts":           {[]byte{0x83, 0x40, 0xA0, 0x40}, "four parts"},
		"a payload not bytes":   {[]byte{0x84, 0x40, 0xA0, 0x01, 0x40}, "payload is not bytes"},
		"a payload not a map":   {payloadDoc([]byte{0x01}), "not a map"},
		"a text timestamp":      {payloadDoc(append(cborText([]byte{0xA1}, "timestamp"), cborText(nil, "now")...)), "not an unsigned integer"},
		"a zero timestamp":      {payloadDoc(append(cborText([]byte{0xA1}, "timestamp"), 0x00)), "a timestamp of 0"},
		"a cut map":             {payloadDoc([]byte{0xBF, 0x61, 'a'}), "cut short"},
		"no timestamp":          {payloadDoc([]byte{0xBF, 0x61, 'a', 0x01, 0xFF}), "no timestamp"},
		"a definite map":        {payloadDoc(append(cborText([]byte{0xA2, 0x61, 'a', 0xC2, 0x41, 0x01}, "timestamp"), 0x19, 0x01, 0x00)), ""},
		"a break where an item": {payloadDoc([]byte{0xBF, 0x61, 'a', 0xFF}), "a break where an item belongs"},
	} {
		_, err := docTimestamp(tc.doc)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

// cborSkip skips every kind of item, and bounds what it cannot.
func TestCBORSkip(t *testing.T) {
	for name, b := range map[string][]byte{
		"uint":            {0x18, 0x20},
		"negative":        {0x20},
		"bytes":           {0x42, 1, 2},
		"indefinite text": {0x7F, 0x61, 'a', 0x61, 'b', 0xFF},
		"array":           {0x82, 0x01, 0x02},
		"indefinite map":  {0xBF, 0x01, 0x02, 0xFF},
		"a tag":           {0xC1, 0x01},
		"simple":          {0xF5},
	} {
		rest, err := cborSkip(append(b, 0x07), 0)
		if err != nil || !bytes.Equal(rest, []byte{0x07}) {
			t.Errorf("%s: rest % x, %v", name, rest, err)
		}
		// No cut of a whole item is one.
		for n := range len(b) {
			if _, err := cborSkip(b[:n], 0); err == nil {
				t.Errorf("%s: a cut at %d was skipped", name, n)
			}
		}
	}
	if _, err := cborSkip([]byte{0xBF, 0x42, 0x01}, 0); err == nil {
		t.Error("an indefinite map with a cut item was skipped")
	}
	if _, _, err := cborHeadOf(nil); err == nil {
		t.Error("no bytes have a head")
	}
	for name, b := range map[string][]byte{
		"empty":           nil,
		"cut bytes":       {0x42, 1},
		"cut array":       {0x82, 0x01},
		"cut indefinite":  {0x9F, 0x01},
		"a bad length":    {0x1C},
		"a cut head":      {0x19, 0x01},
		"too long a list": {0x9B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
	} {
		if _, err := cborSkip(b, 0); err == nil {
			t.Errorf("%s: skipped", name)
		}
	}
	deep := bytes.Repeat([]byte{0x81}, cborMaxDepth+2)
	if _, err := cborSkip(append(deep, 0x01), 0); err == nil {
		t.Error("nesting past the bound was skipped")
	}
}

// cborMapUint reads a map the NSM wrote. With the key last, every cut
// that ends before the key's value does is refused, definite or
// indefinite. (Only the indefinite map's closing break may be missing:
// the value is read by then.)
func TestCBORMapUintCuts(t *testing.T) {
	entries := append(cborText(nil, "a"), 0x01)
	entries = append(cborText(entries, "timestamp"), 0x19, 0x01, 0x00)
	for name, m := range map[string][]byte{
		"definite":   append([]byte{0xA2}, entries...),
		"indefinite": append(append([]byte{0xBF}, entries...), 0xFF),
	} {
		if v, err := cborMapUint(m, "timestamp"); err != nil || v != 256 {
			t.Fatalf("%s: %d, %v", name, v, err)
		}
		for n := range len(m) - 1 {
			if v, err := cborMapUint(m[:n], "timestamp"); err == nil {
				t.Errorf("%s: a cut at %d read %d", name, n, v)
			}
		}
	}
	if _, err := cborMapUint([]byte{0xB8}, "timestamp"); err == nil {
		t.Error("a map with a cut head was read")
	}
}
