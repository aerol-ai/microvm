//go:build ignore

// Tests of spb-kms-ecdh (kms-ecdh-spike.go), offline. integration-tests/
// safety (TestM2ECDHSpikeTool) runs them in a module of their own, built
// the way spb-setup.sh builds the tool, with the init's aws_test.go and
// cms_test.go for their test CA and CMS builder. The guest's calls run
// against a fake NSM and a fake STS and KMS that computes Z as KMS does.
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// spikeNSM answers as the NSM does: ExtendPCR with SHA-384(old || data),
// refused once locked; LockPCR with its name; DescribePCR of PCR20 with
// its value and lock; Attestation with a document (the init's coseDoc)
// that lists only the locked PCRs, as the real one does ("map of all
// locked PCRs at the moment the attestation document was generated",
// aws-nitro-enclaves-nsm-api docs/attestation_process.md): PCR0-15, the
// Nitro System's, PCR16 once locked, and PCR20 only once locked.
type spikeNSM struct {
	pcr    []byte
	locked bool
	// pcr20 and locked20 are the hand-off PCR's state, as the init left
	// it for the program.
	pcr20    []byte
	locked20 bool
	fail     string // "extend": ExtendPCR fails; "describe": DescribePCR fails
	docs     int
}

func (n *spikeNSM) call(req []byte) ([]byte, error) {
	v, _, err := cborDecode(req, 0)
	if err != nil {
		return nil, err
	}
	m := v.(map[string]any)
	if e, ok := m["ExtendPCR"].(map[string]any); ok && e["index"].(uint64) == spikeProbePCR {
		if n.locked20 {
			return cborText([]byte{0xA1, 0x65, 'E', 'r', 'r', 'o', 'r'}, "ReadOnlyIndex"), nil
		}
		base := append([]byte(nil), n.pcr20...)
		if base == nil {
			base = make([]byte, 48) // never extended: zeros
		}
		sum := sha512.Sum384(append(base, e["data"].([]byte)...))
		n.pcr20 = sum[:]
		return cborBytes(cborText([]byte{0xA1, 0x69, 'E', 'x', 't', 'e', 'n', 'd', 'P', 'C', 'R', 0xA1}, "data"), sum[:]), nil
	}
	if d, ok := m["DescribePCR"].(map[string]any); ok {
		if n.fail == "describe" || d["index"].(uint64) != spikeProbePCR {
			return cborText([]byte{0xA1, 0x65, 'E', 'r', 'r', 'o', 'r'}, "InvalidIndex"), nil
		}
		lock := byte(0xF4)
		if n.locked20 {
			lock = 0xF5
		}
		r := cborText([]byte{0xA1, 0x6B, 'D', 'e', 's', 'c', 'r', 'i', 'b', 'e', 'P', 'C', 'R', 0xA2}, "lock")
		return cborBytes(cborText(append(r, lock), "data"), n.pcr20), nil
	}
	if e, ok := m["ExtendPCR"].(map[string]any); ok {
		if n.fail == "extend" || n.locked || e["index"].(uint64) != spikePCR {
			return cborText([]byte{0xA1, 0x65, 'E', 'r', 'r', 'o', 'r'}, "ReadOnlyIndex"), nil
		}
		if n.pcr == nil {
			n.pcr = make([]byte, 48)
		}
		sum := sha512.Sum384(append(append([]byte(nil), n.pcr...), e["data"].([]byte)...))
		n.pcr = sum[:]
		return cborBytes(cborText([]byte{0xA1, 0x69, 'E', 'x', 't', 'e', 'n', 'd', 'P', 'C', 'R', 0xA1}, "data"), sum[:]), nil
	}
	if _, ok := m["LockPCR"]; ok {
		n.locked = true
		return cborText(nil, "LockPCR"), nil
	}
	if a, ok := m["Attestation"].(map[string]any); ok {
		n.docs++
		pub, _ := a["public_key"].([]byte)
		pcrs := map[int][]byte{}
		for i := range 16 {
			pcrs[i] = make([]byte, 48)
		}
		if n.locked {
			pcrs[spikePCR] = n.pcr
		}
		if n.locked20 {
			pcrs[spikeProbePCR] = n.pcr20
		}
		doc := coseDoc(time.Now(), pub, pcrs)
		return cborBytes(cborText([]byte{0xA1, 0x6B, 'A', 't', 't', 'e', 's', 't', 'a', 't', 'i', 'o', 'n', 0xA1}, "document"), doc), nil
	}
	return nil, io.ErrUnexpectedEOF
}

// spikeKMSFake is STS and KMS: STS takes the token, KMS's
// DeriveSharedSecret computes Z = ECDH(its key, the caller's public key)
// and Decrypt opens the RSA ciphertext (or, on the disk key, a wrapped
// disk key for its sandbox's encryption context), each answered to the
// Recipient's key; a call with no Recipient is refused, as the key
// policy's Deny does, and so, with denyHandoff, is one whose document
// lists PCR20 (both key policies deny a document made after the
// hand-off, which is the one that lists PCR20).
type spikeKMSFake struct {
	t        *testing.T
	ecdhKey  *ecdh.PrivateKey
	rsaKey   *rsa.PrivateKey
	ecdhARN  string
	rsaARN   string
	token    string
	leak     bool // KMS puts the plain secret next to CiphertextForRecipient
	allowNil bool // KMS answers a call with no Recipient
	// denyHandoff: refuse a Recipient whose document lists PCR20.
	denyHandoff bool
	// diskARN, sandbox and wrapped: the disk key, and the one wrapped
	// disk key it opens (spikeDiskKey), for that sandbox's disk.
	diskARN, sandbox string
	wrapped          []byte
	mu               sync.Mutex
	calls            []string
}

// spikeDiskKey is the disk key the fake's wrapped key holds.
var spikeDiskKey = bytes.Repeat([]byte{0x33}, 32)

func (f *spikeKMSFake) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	deny := func() {
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"__type":"AccessDeniedException","message":"denied by the key policy"}`)
	}
	if strings.HasPrefix(r.Host, "sts.") {
		form, _ := url.ParseQuery(string(body))
		if form.Get("WebIdentityToken") != f.token {
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>no</Message></Error></ErrorResponse>`)
			return
		}
		io.WriteString(w, `<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIAFAKE</AccessKeyId>
<SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken></Credentials><AssumedRoleUser><Arn>arn:aws:sts::111122223333:assumed-role/aerol-itest-kms-r/`+
			form.Get("RoleSessionName")+`</Arn></AssumedRoleUser></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`)
		return
	}
	action := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")
	f.mu.Lock()
	f.calls = append(f.calls, action)
	f.mu.Unlock()
	var in struct {
		KeyID                 string `json:"KeyId"`
		KeyAgreementAlgorithm string
		PublicKey             []byte
		CiphertextBlob        []byte
		EncryptionAlgorithm   string
		EncryptionContext     map[string]string
		Recipient             *struct {
			AttestationDocument    []byte
			KeyEncryptionAlgorithm string
		}
	}
	if err := json.Unmarshal(body, &in); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if in.Recipient == nil && !f.allowNil {
		deny()
		return
	}
	if in.Recipient != nil && f.denyHandoff {
		pcrs, err := docPCRs(in.Recipient.AttestationDocument)
		if _, after := pcrs[spikeProbePCR]; err != nil || after {
			deny()
			return
		}
	}
	var secret []byte
	out := map[string]any{"KeyId": in.KeyID}
	switch action {
	case "DeriveSharedSecret":
		if in.KeyID != f.ecdhARN || in.KeyAgreementAlgorithm != "ECDH" {
			deny()
			return
		}
		parsed, err := x509.ParsePKIXPublicKey(in.PublicKey)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		pub, err := parsed.(*ecdsa.PublicKey).ECDH()
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		z, err := f.ecdhKey.ECDH(pub)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		secret = z
		out["KeyAgreementAlgorithm"], out["KeyOrigin"] = "ECDH", "AWS_KMS"
		if f.leak || in.Recipient == nil {
			out["SharedSecret"] = z
		}
	case "Decrypt":
		if f.diskARN != "" && in.KeyID == f.diskARN {
			if !bytes.Equal(in.CiphertextBlob, f.wrapped) || len(in.EncryptionContext) != 2 ||
				in.EncryptionContext["sandbox"] != f.sandbox || in.EncryptionContext["purpose"] != "disk" {
				deny()
				return
			}
			secret = spikeDiskKey
			break
		}
		if in.KeyID != f.rsaARN || in.EncryptionAlgorithm != "RSAES_OAEP_SHA_256" {
			deny()
			return
		}
		plain, err := rsa.DecryptOAEP(sha256.New(), nil, f.rsaKey, in.CiphertextBlob, nil)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		secret = plain
		out["EncryptionAlgorithm"] = "RSAES_OAEP_SHA_256"
		if f.leak {
			out["Plaintext"] = plain
		}
	default:
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if in.Recipient != nil {
		if in.Recipient.KeyEncryptionAlgorithm != kmsKeyAlgorithm {
			deny()
			return
		}
		der, err := docPublicKey(in.Recipient.AttestationDocument)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		out["CiphertextForRecipient"] = buildCMS(f.t, pub.(*rsa.PublicKey), secret, cmsOptions{ber: true})
	}
	_ = json.NewEncoder(w).Encode(out)
}

func newSpikeKMS(t *testing.T) *spikeKMSFake {
	t.Helper()
	ek, _ := ecdh.P256().GenerateKey(rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := &spikeKMSFake{t: t, ecdhKey: ek, rsaKey: rk, token: "the-token",
		ecdhARN: "arn:aws:kms:us-east-1:111122223333:key/ecdh", rsaARN: "arn:aws:kms:us-east-1:111122223333:key/rsa"}
	ca, caKey := testCA(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{testLeaf(t, ca, caKey, "sts.us-east-1.amazonaws.com", "kms.us-east-1.amazonaws.com")}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	oldRoots, oldDial := awsRoots, awsDial
	awsRoots = pool
	addr := srv.Listener.Addr().String()
	awsDial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	t.Cleanup(func() { awsRoots, awsDial = oldRoots, oldDial })
	return f
}

// spikeJobFor is the job the parent sends: the SDK's side made with
// spikeSDK against the fake's key, and a ciphertext of plain for its RSA
// key.
func spikeJobFor(t *testing.T, f *spikeKMSFake, plain []byte) (spikeJob, spikeSDKResult) {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(f.ecdhKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	sdk, err := spikeSDK(base64.StdEncoding.EncodeToString(spki), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var j spikeJob
	j.Region, j.RoleARN, j.Session, j.Token = "us-east-1", "arn:aws:iam::111122223333:role/aerol-itest-kms-r", "spike-1", f.token
	j.PCR16Text = "aerolvm-spike/1 kms-ecdh run=r"
	j.ECDH.KeyARN = f.ecdhARN
	j.ECDH.PublicKey, _ = base64.StdEncoding.DecodeString(sdk.PublicKey)
	j.RSA.KeyARN = f.rsaARN
	j.RSA.Ciphertext, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, &f.rsaKey.PublicKey, plain, nil)
	if err != nil {
		t.Fatal(err)
	}
	return j, sdk
}

func TestSpikeRun(t *testing.T) {
	plain := bytes.Repeat([]byte{0x42}, 32)
	plainSum := sha256.Sum256(plain)
	text := "aerolvm-spike/1 kms-ecdh run=r"
	inner := sha512.Sum384([]byte(text))
	pcr := sha512.Sum384(append(make([]byte, 48), inner[:]...))

	t.Run("good", func(t *testing.T) {
		f := newSpikeKMS(t)
		j, sdk := spikeJobFor(t, f, plain)
		nsm := &spikeNSM{}
		res := spikeRun(nsm.call, func(time.Duration) {}, j)
		if res.Error != "" || !res.STS.OK {
			t.Fatalf("%+v", res)
		}
		if res.PCR16 != hex.EncodeToString(pcr[:]) || !nsm.locked {
			t.Errorf("PCR16 %s locked %v, want %x", res.PCR16, nsm.locked, pcr)
		}
		if !res.ECDH.OK || res.ECDH.SHA256 != sdk.ZSHA256 || res.ECDH.Len != 32 || res.ECDH.SecretInAnswer || !res.ECDH.KeyIDMatches ||
			res.ECDH.Algorithm != "ECDH" || res.ECDH.KeyOrigin != "AWS_KMS" {
			t.Errorf("ECDH %+v, want Z's SHA-256 %s", res.ECDH, sdk.ZSHA256)
		}
		if res.Plain.OK || res.Plain.Code != "AccessDeniedException" {
			t.Errorf("no Recipient: %+v, want the key policy's refusal", res.Plain)
		}
		if !res.RSA.OK || res.RSA.SHA256 != hex.EncodeToString(plainSum[:]) || res.RSA.SecretInAnswer {
			t.Errorf("RSA %+v", res.RSA)
		}
		// One document for the clock and the parent, then one per KMS try
		// with a Recipient.
		if nsm.docs != 3 || res.Doc == "" {
			t.Errorf("%d documents, doc %q", nsm.docs, res.Doc[:min(len(res.Doc), 8)])
		}
		out, _ := json.Marshal(res)
		if bytes.Contains(out, []byte(f.token)) {
			t.Error("the token reached the result")
		}
	})
	t.Run("the plain secret in the answer, and no Recipient answered", func(t *testing.T) {
		f := newSpikeKMS(t)
		f.leak, f.allowNil = true, true
		j, _ := spikeJobFor(t, f, plain)
		res := spikeRun((&spikeNSM{}).call, func(time.Duration) {}, j)
		if !res.ECDH.SecretInAnswer || !res.RSA.SecretInAnswer || !res.Plain.OK || !res.Plain.SecretInAnswer {
			t.Errorf("%+v", res)
		}
	})
	t.Run("PCR16 cannot be extended", func(t *testing.T) {
		f := newSpikeKMS(t)
		j, _ := spikeJobFor(t, f, plain)
		res := spikeRun((&spikeNSM{fail: "extend"}).call, func(time.Duration) {}, j)
		if !strings.Contains(res.Error, "extend PCR16") || res.STS.OK || len(f.calls) != 0 {
			t.Errorf("%+v, calls %v", res, f.calls)
		}
	})
	t.Run("STS refuses", func(t *testing.T) {
		f := newSpikeKMS(t)
		j, _ := spikeJobFor(t, f, plain)
		j.Token = "another"
		res := spikeRun((&spikeNSM{}).call, func(time.Duration) {}, j)
		if res.STS.OK || res.STS.Code != "AccessDenied" || len(f.calls) != 0 {
			t.Errorf("%+v, calls %v", res, f.calls)
		}
	})
	t.Run("no PCR16 text", func(t *testing.T) {
		f := newSpikeKMS(t)
		j, _ := spikeJobFor(t, f, plain)
		j.PCR16Text = ""
		if res := spikeRun((&spikeNSM{}).call, func(time.Duration) {}, j); res.Error == "" {
			t.Errorf("%+v", res)
		}
	})
}

func TestSpikeSDK(t *testing.T) {
	k, _ := ecdh.P256().GenerateKey(rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(k.PublicKey())
	res, err := spikeSDK(base64.StdEncoding.EncodeToString(spki), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := base64.StdEncoding.DecodeString(res.PublicKey)
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := parsed.(*ecdsa.PublicKey).ECDH()
	if err != nil {
		t.Fatal(err)
	}
	z, _ := k.ECDH(pub)
	sum := sha256.Sum256(z)
	if res.ZSHA256 != hex.EncodeToString(sum[:]) || res.ZLen != 32 {
		t.Errorf("%+v, want Z's SHA-256 %x", res, sum)
	}
	if strings.Contains(res.PublicKey+res.ZSHA256, hex.EncodeToString(z)) {
		t.Error("Z itself in the result")
	}
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	rspki, _ := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	for _, bad := range []string{"%%%", base64.StdEncoding.EncodeToString([]byte("junk")), base64.StdEncoding.EncodeToString(rspki)} {
		if _, err := spikeSDK(bad, rand.Reader); err == nil {
			t.Errorf("spikeSDK(%q) took it", bad[:4])
		}
	}
}

// spikeHandoff is PCR20 after the init's hand-off: one extend with its
// text, from zeros.
func spikeHandoff() []byte {
	inner := sha512.Sum384([]byte("aerolvm-handoff/1 run"))
	sum := sha512.Sum384(append(make([]byte, 48), inner[:]...))
	return sum[:]
}

// spikeProbeJobFor is the job spb_kms.py sends a program: f's env key with
// the SDK's one-time key, and f's wrapped disk key for its sandbox.
func spikeProbeJobFor(t *testing.T, f *spikeKMSFake) (spikeProbeJob, spikeSDKResult) {
	t.Helper()
	j, sdk := spikeJobFor(t, f, []byte("unused"))
	f.diskARN, f.sandbox, f.wrapped = "arn:aws:kms:us-east-1:111122223333:key/disk", "sb-e", []byte("wrapped-for-sb-e")
	return spikeProbeJob{RanIn: "sb-e", Region: j.Region, EnvKeyARN: f.ecdhARN, PublicKey: j.ECDH.PublicKey,
		DiskKeyARN: f.diskARN, Wrapped: f.wrapped, Sandbox: f.sandbox}, sdk
}

// TestSpikeProbe: after the hand-off (PCR20 extended and locked), the
// probe's own documents list PCR20 and get neither the env key nor the
// disk key, and it says so: PCR20's value and lock, the refused extend,
// each refusal's code. A guest whose PCR20 is still open, extended or
// not, makes documents that leave it out, and gets both; the probe
// reports that too (by SHA-256 only): a guest or a key policy that let
// the sandbox's code in shows up as answered calls, not as a pass.
func TestSpikeProbe(t *testing.T) {
	after := spikeHandoff()
	diskSum := sha256.Sum256(spikeDiskKey)
	for _, c := range []struct {
		name          string
		pcr20         []byte
		locked        bool
		fail, token   string
		noDisk        bool
		wantPCR20     []byte
		extendRefused bool
		derive, disk  string // "denied", "answered" or "" (not asked)
		wantError     string
		wantCalls     []string
	}{
		{name: "after the hand-off", pcr20: after, locked: true, wantPCR20: after, extendRefused: true,
			derive: "denied", disk: "denied", wantCalls: []string{"DeriveSharedSecret", "Decrypt"}},
		{name: "PCR20 extended but left open: KMS answers", pcr20: after, wantPCR20: after,
			derive: "answered", disk: "answered", wantCalls: []string{"DeriveSharedSecret", "Decrypt"}},
		{name: "no hand-off at all: KMS answers", pcr20: make([]byte, 48), wantPCR20: make([]byte, 48),
			derive: "answered", disk: "answered", wantCalls: []string{"DeriveSharedSecret", "Decrypt"}},
		{name: "no disk key in the job", pcr20: after, locked: true, noDisk: true, wantPCR20: after, extendRefused: true,
			derive: "denied", wantCalls: []string{"DeriveSharedSecret"}},
		{name: "STS refuses the token", pcr20: after, locked: true, token: "another", wantPCR20: after, extendRefused: true},
		{name: "no DescribePCR", pcr20: after, locked: true, fail: "describe", wantError: "describe PCR20"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSpikeKMS(t)
			f.denyHandoff = true
			j, sdk := spikeProbeJobFor(t, f)
			if c.noDisk {
				j.DiskKeyARN = ""
			}
			nsm := &spikeNSM{pcr20: c.pcr20, locked20: c.locked, fail: c.fail}
			res := spikeProbe(nsm.call, func(time.Duration) {}, j, "arn:aws:iam::111122223333:role/aerol-itest-kms-r", cmp.Or(c.token, f.token))
			if res.RanIn != "sb-e" || !strings.Contains(res.Error, c.wantError) || (c.wantError == "") != (res.Error == "") {
				t.Fatalf("%+v, want error %q", res, c.wantError)
			}
			if c.wantPCR20 != nil && (res.PCR20 != hex.EncodeToString(c.wantPCR20) || res.Locked != c.locked || res.ExtendRefused != c.extendRefused) {
				t.Errorf("PCR20 %s locked %v extend refused %v, want %x %v %v", res.PCR20, res.Locked, res.ExtendRefused, c.wantPCR20, c.locked, c.extendRefused)
			}
			if c.token != "" && (res.STS.OK || res.STS.Code != "AccessDenied") {
				t.Errorf("STS %+v, want AccessDenied", res.STS)
			}
			if c.token == "" && c.wantError == "" && !res.STS.OK {
				t.Errorf("STS %+v", res.STS)
			}
			check := func(what, want string, got *spikeCall, sum string) {
				t.Helper()
				switch {
				case want == "" && got != nil && (got.OK || got.Code != ""):
					t.Errorf("%s asked: %+v", what, *got)
				case want == "denied" && (got == nil || got.OK || got.Code != "AccessDeniedException" || got.SHA256 != ""):
					t.Errorf("%s %+v, want AccessDeniedException", what, got)
				case want == "answered" && (got == nil || !got.OK || got.SHA256 != sum || got.SecretInAnswer):
					t.Errorf("%s %+v, want SHA-256 %s", what, got, sum)
				}
			}
			check("DeriveSharedSecret", c.derive, &res.Derive, sdk.ZSHA256)
			check("Decrypt", c.disk, res.Decrypt, hex.EncodeToString(diskSum[:]))
			if c.disk == "" && res.Decrypt != nil {
				t.Errorf("Decrypt asked: %+v", *res.Decrypt)
			}
			if strings.Join(f.calls, " ") != strings.Join(c.wantCalls, " ") {
				t.Errorf("KMS calls %v, want %v", f.calls, c.wantCalls)
			}
			out, _ := json.Marshal(res)
			for _, secret := range [][]byte{[]byte(f.token), spikeDiskKey, []byte(hex.EncodeToString(spikeDiskKey))} {
				if bytes.Contains(out, secret) {
					t.Errorf("a secret reached the result: %s", out)
				}
			}
		})
	}
}

// TestSpikeProbeMain: the probe takes the role and the token from the
// program's own environment (the names the init sets), the job from its
// file, and prints one JSON line; without them it stops and says why.
func TestSpikeProbeMain(t *testing.T) {
	f := newSpikeKMS(t)
	f.denyHandoff = true
	j, _ := spikeProbeJobFor(t, f)
	dir := t.TempDir()
	job, _ := json.Marshal(j)
	jobFile, tokenFile := dir+"/job.json", dir+"/token"
	if err := os.WriteFile(jobFile, job, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokenFile, []byte(f.token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/bad.json", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"AWS_ROLE_ARN": "arn:aws:iam::111122223333:role/aerol-itest-kms-r", "AWS_WEB_IDENTITY_TOKEN_FILE": tokenFile}
	after := spikeHandoff()
	for _, c := range []struct {
		name, job, unset, tokenFile, wantErr string
		// late: the token file appears after this many polls (the
		// sandbox's first token arrives after its program started).
		late int
	}{
		{name: "the program's own role and token", job: jobFile},
		{name: "the first token arrives after the program starts", job: jobFile, tokenFile: dir + "/late", late: 3},
		{name: "no job file", job: dir + "/none.json", wantErr: "the job"},
		{name: "a job that is not JSON", job: dir + "/bad.json", wantErr: "not JSON"},
		{name: "no role", job: jobFile, unset: "AWS_ROLE_ARN", wantErr: "not a KMS guest's program"},
		{name: "no token file named", job: jobFile, unset: "AWS_WEB_IDENTITY_TOKEN_FILE", wantErr: "not a KMS guest's program"},
		{name: "no token file", job: jobFile, tokenFile: dir + "/gone", wantErr: "the sandbox's first token has not arrived"},
		{name: "an empty token file", job: jobFile, tokenFile: dir + "/empty", wantErr: "the sandbox's first token has not arrived"},
		{name: "a token file that cannot be read", job: jobFile, tokenFile: dir, wantErr: "the token"},
	} {
		t.Run(c.name, func(t *testing.T) {
			getenv := func(k string) string {
				if k == c.unset {
					return ""
				}
				if k == "AWS_WEB_IDENTITY_TOKEN_FILE" && c.tokenFile != "" {
					return c.tokenFile
				}
				return env[k]
			}
			if c.name == "an empty token file" {
				if err := os.WriteFile(c.tokenFile, []byte("\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var out bytes.Buffer
			nsm := &spikeNSM{pcr20: after, locked20: true}
			polls := 0
			sleep := func(d time.Duration) {
				if d != spikeProbeTokenPoll {
					return
				}
				if polls++; c.late > 0 && polls == c.late {
					if err := os.WriteFile(c.tokenFile, []byte(f.token+"\n"), 0o600); err != nil {
						t.Error(err)
					}
				}
			}
			err := spikeProbeMain([]string{"-job", c.job}, nsm.call, sleep, getenv, &out)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) || out.Len() != 0 {
					t.Fatalf("err %v, output %q, want %q", err, out.String(), c.wantErr)
				}
				// A token that never comes is waited for, a bounded time.
				if strings.Contains(c.wantErr, "has not arrived") && polls != int(spikeProbeTokenWait/spikeProbeTokenPoll) {
					t.Errorf("%d polls, want %d", polls, spikeProbeTokenWait/spikeProbeTokenPoll)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var res spikeProbeResult
			if err := json.Unmarshal(out.Bytes(), &res); err != nil || strings.Count(out.String(), "\n") != 1 {
				t.Fatalf("not one JSON line: %q (%v)", out.String(), err)
			}
			if res.RanIn != "sb-e" || !res.STS.OK || res.Derive.Code != "AccessDeniedException" || res.Decrypt == nil ||
				res.Decrypt.Code != "AccessDeniedException" || res.PCR20 != hex.EncodeToString(after) {
				t.Errorf("%+v", res)
			}
			if want := int64(c.late) * spikeProbeTokenPoll.Milliseconds(); res.TokenWaitMS != want {
				t.Errorf("token_wait_ms %d, want %d", res.TokenWaitMS, want)
			}
			if strings.Contains(out.String(), f.token) {
				t.Error("the token reached the output")
			}
		})
	}
}
