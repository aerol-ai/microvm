//go:build ignore

// Tests of spb-kms-ecdh (kms-ecdh-spike.go), offline. integration-tests/
// safety (TestM2ECDHSpikeTool) runs them in a module of their own, built
// the way spb-setup.sh builds the tool, with the init's aws_test.go and
// cms_test.go for their test CA and CMS builder. The guest's calls run
// against a fake NSM and a fake STS and KMS that computes Z as KMS does.
package main

import (
	"bytes"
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
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// spikeNSM answers as the NSM does: ExtendPCR with SHA-384(old || data),
// refused once locked; LockPCR with its name; Attestation with a
// COSE_Sign1 whose payload holds the time and the public key.
type spikeNSM struct {
	pcr    []byte
	locked bool
	fail   string // "extend": ExtendPCR fails
	docs   int
}

func (n *spikeNSM) call(req []byte) ([]byte, error) {
	v, _, err := cborDecode(req, 0)
	if err != nil {
		return nil, err
	}
	m := v.(map[string]any)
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
		payload := cborText([]byte{0xA2}, "timestamp")
		payload = append(payload, 0x1B)
		payload = append(payload, big.NewInt(time.Now().UnixMilli()).FillBytes(make([]byte, 8))...)
		payload = cborBytes(cborText(payload, "public_key"), pub)
		// [protected (empty), unprotected (an empty map), payload, signature]
		doc := append([]byte{0x84, 0x40, 0xA0}, cborBytes(nil, payload)...)
		doc = cborBytes(doc, []byte("sig"))
		return cborBytes(cborText([]byte{0xA1, 0x6B, 'A', 't', 't', 'e', 's', 't', 'a', 't', 'i', 'o', 'n', 0xA1}, "document"), doc), nil
	}
	return nil, io.ErrUnexpectedEOF
}

// spikeKMSFake is STS and KMS: STS takes the token, KMS's
// DeriveSharedSecret computes Z = ECDH(its key, the caller's public key)
// and Decrypt opens the RSA ciphertext, each answered to the Recipient's
// key; a call with no Recipient is refused, as the key policy's Deny does.
type spikeKMSFake struct {
	t        *testing.T
	ecdhKey  *ecdh.PrivateKey
	rsaKey   *rsa.PrivateKey
	ecdhARN  string
	rsaARN   string
	token    string
	leak     bool // KMS puts the plain secret next to CiphertextForRecipient
	allowNil bool // KMS answers a call with no Recipient
	mu       sync.Mutex
	calls    []string
}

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
		doc, _, _ := cborDecode(in.Recipient.AttestationDocument, 0)
		payload, _, _ := cborDecode(doc.([]any)[2].([]byte), 0)
		der := payload.(map[string]any)["public_key"].([]byte)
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
