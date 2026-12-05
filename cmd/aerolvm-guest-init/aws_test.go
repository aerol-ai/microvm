package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// AWS's Signature Version 4 test suite's get-vanilla, and a KMS request
// the AWS SDK for Go v2 signs byte for byte the same way (its v4.Signer
// gave this signature for these inputs).
func TestSignV4(t *testing.T) {
	creds := awsCreds{accessKeyID: "AKIDEXAMPLE", secret: []byte("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")}
	g, _ := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	signV4(g, nil, creds, "us-east-1", "service", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	if got := g.Header.Get("Authorization"); got != "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "+
		"SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31" {
		t.Errorf("get-vanilla: %s", got)
	}
	payload := []byte(`{"KeyId":"arn:aws:kms:eu-west-1:111122223333:key/x","NumberOfBytes":64}`)
	r, _ := http.NewRequest(http.MethodPost, "https://kms.eu-west-1.amazonaws.com/", bytes.NewReader(payload))
	r.Header.Set("Content-Type", "application/x-amz-json-1.1")
	r.Header.Set("X-Amz-Target", "TrentService.GenerateDataKey")
	creds.sessionToken = "SESSION/TOKEN=="
	signV4(r, payload, creds, "eu-west-1", "kms", time.Date(2026, 12, 4, 10, 11, 12, 0, time.UTC))
	if got := r.Header.Get("Authorization"); got != "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261204/eu-west-1/kms/aws4_request, "+
		"SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token;x-amz-target, "+
		"Signature=8a733cd2f8ff5a03c490916ed5aa600bfc40450260d9b3785d4594f62cebc5e5" {
		t.Errorf("kms: %s", got)
	}
	if r.Header.Get("X-Amz-Security-Token") != "SESSION/TOKEN==" || r.Header.Get("X-Amz-Date") != "20261204T101112Z" {
		t.Errorf("headers %v", r.Header)
	}
	// No path signs as "/", as AWS reads it.
	bare, _ := http.NewRequest(http.MethodGet, "https://example.amazonaws.com", nil)
	creds.sessionToken = ""
	signV4(bare, nil, creds, "us-east-1", "service", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	if bare.Header.Get("Authorization") != g.Header.Get("Authorization") {
		t.Errorf("no path: %s", bare.Header.Get("Authorization"))
	}
}

func TestSameRole(t *testing.T) {
	for role, assumed := range map[string]string{
		"arn:aws:iam::111122223333:role/team-a":      "arn:aws:sts::111122223333:assumed-role/team-a/sb-1",
		"arn:aws:iam::111122223333:role/path/team-a": "arn:aws:sts::111122223333:assumed-role/team-a/sb-1",
	} {
		if err := sameRole(role, assumed); err != nil {
			t.Errorf("%s / %s: %v", role, assumed, err)
		}
	}
	for _, assumed := range []string{
		"arn:aws:sts::999999999999:assumed-role/team-a/sb-1",
		"arn:aws:sts::111122223333:assumed-role/team-b/sb-1",
		"arn:aws-cn:sts::111122223333:assumed-role/team-a/sb-1",
		"arn:aws:iam::111122223333:assumed-role/team-a/sb-1",
		"arn:aws:sts::111122223333:federated-user/x",
		"garbage",
	} {
		if err := sameRole("arn:aws:iam::111122223333:role/team-a", assumed); err == nil {
			t.Errorf("%s taken", assumed)
		}
	}
}

// fakeAWS is STS and KMS for one region, behind TLS for their real names
// with a test root, which the init trusts in place of Amazon's. KMS keeps
// one data key per CiphertextBlob and answers to the key in the
// attestation document the fake NSM made (pub).
type fakeAWS struct {
	t      *testing.T
	srv    *httptest.Server
	region string

	mu      sync.Mutex
	role    string // the role STS assumes
	token   string // the token STS takes
	assumed string // the ARN STS answers with; "" is role's
	keyARN  string
	// answerKeyID, when set, is the KeyId KMS answers with.
	answerKeyID string
	// noBlob: GenerateDataKey answers with no CiphertextBlob.
	noBlob   bool
	pub      func() *rsa.PublicKey
	dataKey  []byte
	stsCalls []url.Values
	kmsCalls []map[string]any
	// fail: the next answers of a call kind ("sts", "kms"): status and code.
	fail map[string][]awsError
	// odd: the next answers of a call kind, written as they are.
	odd map[string][]func(http.ResponseWriter)
	// envKey and envKeyARN are the customer's env key (DeriveSharedSecret);
	// answerEnvKeyID, when set, is the KeyId it answers with.
	envKey         *ecdh.PrivateKey
	envKeyARN      string
	answerEnvKeyID string
}

func newFakeAWS(t *testing.T, region, role, keyARN string, pub func() *rsa.PublicKey) *fakeAWS {
	t.Helper()
	f := &fakeAWS{t: t, region: region, role: role, keyARN: keyARN, pub: pub, dataKey: bytes.Repeat([]byte{0xD7}, 64), fail: map[string][]awsError{}, odd: map[string][]func(http.ResponseWriter){}}
	ca, caKey := testCA(t)
	leaf := testLeaf(t, ca, caKey, "sts."+region+".amazonaws.com", "kms."+region+".amazonaws.com")
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	oldRoots, oldDial := awsRoots, awsDial
	awsRoots = pool
	addr := f.srv.Listener.Addr().String()
	awsDial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	t.Cleanup(func() { awsRoots, awsDial = oldRoots, oldDial })
	return f
}

func (f *fakeAWS) nextFailure(kind string) *awsError {
	f.mu.Lock()
	defer f.mu.Unlock()
	if q := f.fail[kind]; len(q) > 0 {
		f.fail[kind] = q[1:]
		e := q[0]
		return &e
	}
	return nil
}

func (f *fakeAWS) nextOdd(kind string) func(http.ResponseWriter) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if q := f.odd[kind]; len(q) > 0 {
		f.odd[kind] = q[1:]
		return q[0]
	}
	return nil
}

// coseDoc is a document as the NSM writes one, as far as the init reads
// it: a COSE_Sign1 whose payload is an indefinite-length map, with pcrs
// (an indefinite-length map with integer keys) and the timestamp in
// milliseconds. pcrs holds the PCRs given, which for fakeNSM are the
// locked ones (lockedPCRs).
func coseDoc(at time.Time, pub []byte, pcrs map[int][]byte) []byte {
	payload := []byte{0xBF}
	payload = cborBytes(cborText(payload, "module_id"), []byte("i-test"))
	payload = cborText(payload, "pcrs")
	payload = append(payload, 0xBF)
	for _, i := range slices.Sorted(maps.Keys(pcrs)) {
		payload = cborBytes(cborHead(payload, 0, i), pcrs[i])
	}
	payload = append(payload, 0xFF)
	payload = cborText(payload, "timestamp")
	payload = cborHead(payload, 0, 0) // placeholder replaced below
	payload = payload[:len(payload)-1]
	ms := uint64(at.UnixMilli())
	payload = append(payload, 0x1B, byte(ms>>56), byte(ms>>48), byte(ms>>40), byte(ms>>32), byte(ms>>24), byte(ms>>16), byte(ms>>8), byte(ms))
	payload = cborBytes(cborText(payload, "public_key"), pub)
	payload = append(payload, 0xFF)
	doc := []byte{0x84}
	doc = cborBytes(doc, []byte{0xA1, 0x01, 0x38, 0x22})
	doc = append(doc, 0xA0)
	doc = cborBytes(doc, payload)
	return cborBytes(doc, make([]byte, 96))
}

// docField is where field name's value starts in the payload of a
// document coseDoc made. docField, docPCRs and docPublicKey are in this
// file because the ECDH spike's module takes it (TestM2ECDHSpikeTool),
// and the spike's fakes use them too.
func docField(doc []byte, name string) ([]byte, error) {
	v, _, err := cborDecode(doc, 0)
	arr, ok := v.([]any)
	if err != nil || !ok || len(arr) != 4 {
		return nil, fmt.Errorf("not a COSE_Sign1: %v", err)
	}
	payload, _ := arr[2].([]byte)
	if len(payload) == 0 || payload[0] != 0xBF {
		return nil, errors.New("the payload is not an indefinite map")
	}
	for b := payload[1:]; len(b) > 0 && b[0] != 0xFF; {
		k, rest, err := cborDecode(b, 0)
		if err != nil {
			return nil, err
		}
		if k == name {
			return rest, nil
		}
		if b, err = cborSkip(rest, 0); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("no %s", name)
}

// docPCRs reads the pcrs of a document coseDoc made, by index: what KMS
// reads the kms:RecipientAttestation:PCR keys from.
func docPCRs(doc []byte) (map[int][]byte, error) {
	rest, err := docField(doc, "pcrs")
	if err != nil {
		return nil, err
	}
	if len(rest) == 0 || rest[0] != 0xBF {
		return nil, errors.New("pcrs is not an indefinite map")
	}
	pcrs := map[int][]byte{}
	for rest = rest[1:]; len(rest) > 0 && rest[0] != 0xFF; {
		var i, value any
		if i, rest, err = cborDecode(rest, 0); err != nil {
			return nil, err
		}
		if value, rest, err = cborDecode(rest, 0); err != nil {
			return nil, err
		}
		pcrs[int(i.(uint64))] = value.([]byte)
	}
	return pcrs, nil
}

// docPublicKey is the public_key of a document coseDoc made: the key KMS
// encrypts its answer to.
func docPublicKey(doc []byte) ([]byte, error) {
	rest, err := docField(doc, "public_key")
	if err != nil {
		return nil, err
	}
	v, _, err := cborDecode(rest, 0)
	pub, ok := v.([]byte)
	if err != nil || !ok {
		return nil, fmt.Errorf("public_key is not bytes: %v", err)
	}
	return pub, nil
}

// initDoc is a document as the init makes one for KMS: PCR0-15 (the
// Nitro System's, locked from the start) and PCR16-19 (locked at BOOT),
// and no PCR20 (open until the hand-off).
func initDoc() []byte {
	pcrs := map[int][]byte{}
	for i := range 20 {
		pcrs[i] = make([]byte, 48)
	}
	return coseDoc(time.Now(), []byte("pub"), pcrs)
}

// keyPolicyRefuses is why the customer's key policies (docs
// confidential-sandboxes.mdx) refuse a Recipient, or "" when they answer
// it. The Allow pins PCR0, PCR17 and PCR19, so a document must list them;
// it asks for no PCR20, and a Deny refuses any document that lists PCR20,
// the hand-off. A document lists only the PCRs locked when it was made.
func keyPolicyRefuses(rec map[string]any) string {
	b64, _ := rec["AttestationDocument"].(string)
	doc, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(doc) == 0 {
		return "no attestation document"
	}
	pcrs, err := docPCRs(doc)
	if err != nil {
		return "an attestation document KMS cannot read: " + err.Error()
	}
	if _, after := pcrs[handoffPCR]; after {
		return "with an explicit deny in a resource-based policy (the document lists PCR20)"
	}
	if pcrs[0] == nil || pcrs[17] == nil || pcrs[19] == nil {
		return "because no resource-based policy allows it (the document does not list PCR0, PCR17 and PCR19)"
	}
	return ""
}

func (f *fakeAWS) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	kind, _, _ := strings.Cut(r.Host, ".")
	if odd := f.nextOdd(kind); odd != nil {
		odd(w)
		return
	}
	switch r.Host {
	case "sts." + f.region + ".amazonaws.com":
		form, _ := url.ParseQuery(string(body))
		f.mu.Lock()
		f.stsCalls = append(f.stsCalls, form)
		f.mu.Unlock()
		if e := f.nextFailure("sts"); e != nil {
			w.WriteHeader(e.status)
			fmt.Fprintf(w, `<ErrorResponse><Error><Code>%s</Code><Message>%s</Message></Error></ErrorResponse>`, e.code, e.message)
			return
		}
		if form.Get("Action") != "AssumeRoleWithWebIdentity" || form.Get("RoleArn") != f.role || form.Get("WebIdentityToken") != f.token ||
			form.Get("DurationSeconds") != "900" || form.Get("Version") != "2011-06-15" {
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>Not authorized</Message></Error></ErrorResponse>`)
			return
		}
		assumed := f.assumed
		if assumed == "" {
			parts := strings.SplitN(f.role, ":", 6)
			name := parts[5][strings.LastIndex(parts[5], "/")+1:]
			assumed = "arn:aws:sts::" + parts[4] + ":assumed-role/" + name + "/" + form.Get("RoleSessionName")
		}
		fmt.Fprintf(w, `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult>
<Credentials><AccessKeyId>ASIAFAKE</AccessKeyId><SecretAccessKey>fake-secret</SecretAccessKey><SessionToken>fake-session</SessionToken><Expiration>2030-01-01T00:00:00Z</Expiration></Credentials>
<AssumedRoleUser><Arn>%s</Arn><AssumedRoleId>AROA:x</AssumedRoleId></AssumedRoleUser></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`, assumed)
	case "kms." + f.region + ".amazonaws.com":
		var in map[string]any
		_ = json.Unmarshal(body, &in)
		f.mu.Lock()
		f.kmsCalls = append(f.kmsCalls, in)
		f.mu.Unlock()
		if e := f.nextFailure("kms"); e != nil {
			w.WriteHeader(e.status)
			fmt.Fprintf(w, `{"__type":%q,"message":%q}`, e.code, e.message)
			return
		}
		auth := r.Header.Get("Authorization")
		if !strings.Contains(auth, "Credential=ASIAFAKE/") || !strings.Contains(auth, "/"+f.region+"/kms/aws4_request") ||
			r.Header.Get("X-Amz-Security-Token") != "fake-session" || r.Header.Get("Content-Type") != "application/x-amz-json-1.1" {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"__type":"IncompleteSignatureException","message":"bad signature"}`)
			return
		}
		ec, _ := in["EncryptionContext"].(map[string]any)
		rec, _ := in["Recipient"].(map[string]any)
		if why := keyPolicyRefuses(rec); why != "" {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `{"__type":"AccessDeniedException","message":%q}`, "not authorized to perform this call "+why)
			return
		}
		if r.Header.Get("X-Amz-Target") == "TrentService.DeriveSharedSecret" {
			f.deriveSharedSecret(w, in, rec)
			return
		}
		if in["KeyId"] != f.keyARN || rec["KeyEncryptionAlgorithm"] != kmsKeyAlgorithm || rec["AttestationDocument"] == "" ||
			ec[diskContextPurpose] != diskPurpose || ec[diskContextSandbox] == nil {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"__type":"AccessDeniedException","message":"not allowed"}`)
			return
		}
		keyID := f.keyARN
		if f.answerKeyID != "" {
			keyID = f.answerKeyID
		}
		out := map[string]any{"KeyId": keyID, "CiphertextForRecipient": buildCMS(f.t, f.pub(), f.dataKey, cmsOptions{ber: true})}
		switch r.Header.Get("X-Amz-Target") {
		case "TrentService.GenerateDataKey":
			if in["NumberOfBytes"] != float64(64) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if !f.noBlob {
				out["CiphertextBlob"] = []byte("wrapped:" + fmt.Sprint(ec[diskContextSandbox]))
			}
		case "TrentService.Decrypt":
			if in["CiphertextBlob"] == nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// deriveSharedSecret is KMS DeriveSharedSecret with a Recipient: Z of the
// env key and the caller's public key, encrypted to the document's key. As
// the env key's policy, it answers no call without a document.
func (f *fakeAWS) deriveSharedSecret(w http.ResponseWriter, in, rec map[string]any) {
	pkB64, _ := in["PublicKey"].(string)
	pk, _ := base64.StdEncoding.DecodeString(pkB64)
	// The standard library, not pkg/envbox: spb-setup.sh builds the ECDH
	// spike from this file in a module of its own (TestM2ECDHSpikeTool).
	var epk *ecdh.PublicKey
	parsed, err := x509.ParsePKIXPublicKey(pk)
	if ec, ok := parsed.(*ecdsa.PublicKey); err == nil && ok {
		epk, err = ec.ECDH()
	} else if err == nil {
		err = errors.New("not an EC key")
	}
	if f.envKey == nil || in["KeyId"] != f.envKeyARN || in["KeyAgreementAlgorithm"] != "ECDH" || err != nil ||
		rec["KeyEncryptionAlgorithm"] != kmsKeyAlgorithm || rec["AttestationDocument"] == nil || rec["AttestationDocument"] == "" {
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"__type":"AccessDeniedException","message":"not allowed"}`)
		return
	}
	z, err := f.envKey.ECDH(epk)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	keyID := f.envKeyARN
	if f.answerEnvKeyID != "" {
		keyID = f.answerEnvKeyID
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"KeyId": keyID, "KeyAgreementAlgorithm": "ECDH",
		"CiphertextForRecipient": buildCMS(f.t, f.pub(), z, cmsOptions{ber: true})})
}

func testCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert, key
}

func testLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, names ...string) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// The client against the fake: STS swaps the token, KMS answers both
// calls, errors come back named, and a failure a wait may fix is retried.
func TestAWSClient(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	role := "arn:aws:iam::111122223333:role/team-a"
	keyARN := "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	f := newFakeAWS(t, "eu-west-1", role, keyARN, func() *rsa.PublicKey { return &key.PublicKey })
	f.token = "the.jwt.token"
	var slept []time.Duration
	c := newAWSClient("eu-west-1", time.Now, func(d time.Duration) { slept = append(slept, d) })
	creds, err := c.assumeRole(role, "sb-1", "the.jwt.token")
	if err != nil || creds.accessKeyID != "ASIAFAKE" || string(creds.secret) != "fake-secret" || creds.sessionToken != "fake-session" {
		t.Fatalf("assumeRole = %+v, %v", creds, err)
	}
	if got := f.stsCalls[0].Get("RoleSessionName"); got != "sb-1" {
		t.Errorf("session name %q", got)
	}
	in := map[string]any{"KeyId": keyARN, "NumberOfBytes": 64, "EncryptionContext": map[string]string{"sandbox": "sb-1", "purpose": "disk"},
		"Recipient": kmsRecipient{AttestationDocument: initDoc(), KeyEncryptionAlgorithm: kmsKeyAlgorithm}}
	ans, err := c.kms(creds, "GenerateDataKey", fixed(in))
	if err != nil || ans.KeyID != keyARN || string(ans.CiphertextBlob) != "wrapped:sb-1" {
		t.Fatalf("GenerateDataKey = %+v, %v", ans, err)
	}
	if plain, err := openCMS(key, ans.CiphertextForRecipient); err != nil || !bytes.Equal(plain, f.dataKey) {
		t.Fatalf("its CiphertextForRecipient opens to %x, %v", plain, err)
	}
	creds.wipe()
	if !bytes.Equal(creds.secret, make([]byte, len(creds.secret))) {
		t.Error("wipe left the secret")
	}

	// Throttling and AWS's own faults are retried; the rest are not.
	f.fail["kms"] = []awsError{{status: 400, code: "ThrottlingException", message: "slow down"}, {status: 500, code: "KMSInternalException"}}
	creds, _ = c.assumeRole(role, "sb-1", "the.jwt.token")
	if _, err := c.kms(creds, "GenerateDataKey", fixed(in)); err != nil || len(slept) != 2 {
		t.Fatalf("after two retryable failures: %v, slept %v", err, slept)
	}
	f.fail["kms"] = []awsError{{status: 400, code: "AccessDeniedException", message: "not allowed by the key policy"}}
	if _, err := c.kms(creds, "Decrypt", fixed(in)); err == nil || !strings.Contains(err.Error(), "KMS Decrypt: HTTP 400 AccessDeniedException: not allowed by the key policy") {
		t.Fatalf("KMS denied = %v", err)
	}
	f.fail["sts"] = []awsError{{status: 403, code: "AccessDenied", message: "Not authorized to perform sts:AssumeRoleWithWebIdentity"}}
	if _, err := c.assumeRole(role, "sb-1", "the.jwt.token"); err == nil || !strings.Contains(err.Error(), "HTTP 403 AccessDenied") ||
		strings.Contains(err.Error(), "the.jwt.token") {
		t.Fatalf("STS denied = %v", err)
	}
	// Another role assumed than the one asked for.
	f.assumed = "arn:aws:sts::111122223333:assumed-role/other/sb-1"
	if _, err := c.assumeRole(role, "sb-1", "the.jwt.token"); err == nil || !strings.Contains(err.Error(), "not the role") {
		t.Fatalf("another role = %v", err)
	}
	f.assumed = ""
	// A server that is not the pinned roots' is refused at TLS.
	awsRoots = x509.NewCertPool()
	slept = nil
	untrusting := newAWSClient("eu-west-1", time.Now, func(d time.Duration) { slept = append(slept, d) })
	_, err = untrusting.assumeRole(role, "sb-1", "the.jwt.token")
	if err == nil || len(slept) != awsTries-1 {
		t.Fatalf("an untrusted server = %v (slept %v)", err, slept)
	}
	var ae *awsError
	if errors.As(err, &ae) {
		t.Fatal("a TLS failure read as an AWS answer")
	}
}

// Answers AWS should never give are refused, and none of them is taken
// for credentials or a key. A body cut short is retried, as a network
// fault is.
func TestAWSClientOddAnswers(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	role := "arn:aws:iam::111122223333:role/team-a"
	keyARN := "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	f := newFakeAWS(t, "eu-west-1", role, keyARN, func() *rsa.PublicKey { return &key.PublicKey })
	f.token = "the.jwt.token"
	var slept []time.Duration
	c := newAWSClient("eu-west-1", time.Now, func(d time.Duration) { slept = append(slept, d) })
	creds, err := c.assumeRole(role, "sb-1", "the.jwt.token")
	if err != nil {
		t.Fatal(err)
	}
	in := map[string]any{"KeyId": keyARN, "NumberOfBytes": 64, "EncryptionContext": map[string]string{"sandbox": "sb-1", "purpose": "disk"},
		"Recipient": kmsRecipient{AttestationDocument: initDoc(), KeyEncryptionAlgorithm: kmsKeyAlgorithm}}
	write := func(body string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) { io.WriteString(w, body) }
	}
	f.odd["sts"] = []func(http.ResponseWriter){write(`<AssumeRoleWithWebIdentityResponse></AssumeRoleWithWebIdentityResponse>`)}
	if _, err := c.assumeRole(role, "sb-1", "the.jwt.token"); err == nil || !strings.Contains(err.Error(), "no credentials") {
		t.Fatalf("STS with no credentials = %v", err)
	}
	for name, tc := range map[string]struct {
		odd  func(http.ResponseWriter)
		want string
	}{
		"not JSON":  {write("not json"), "not JSON"},
		"too large": {write(strings.Repeat("x", awsMaxAnswer+1)), "over"},
	} {
		// Every try gets it: an answer over the bound is retried.
		f.odd["kms"] = slices.Repeat([]func(http.ResponseWriter){tc.odd}, awsTries)
		if _, err := c.kms(creds, "GenerateDataKey", fixed(in)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	slept = nil
	f.odd["kms"] = []func(http.ResponseWriter){func(w http.ResponseWriter) {
		w.Header().Set("Content-Length", "100")
		io.WriteString(w, `{"KeyId":`)
	}}
	if ans, err := c.kms(creds, "GenerateDataKey", fixed(in)); err != nil || ans.KeyID != keyARN || len(slept) != 1 {
		t.Fatalf("after a cut answer: %+v, %v, slept %v", ans, err, slept)
	}
	// A request that cannot be made is not tried again: nothing reached
	// AWS, and a wait changes nothing.
	slept = nil
	if _, err := c.kms(creds, "Decrypt", fixed(map[string]any{"x": func() {}})); err == nil || len(slept) != 0 {
		t.Errorf("an input JSON cannot hold: %v, slept %v", err, slept)
	}
	if _, err := c.kms(creds, "Decrypt", func() (any, error) { return nil, errors.New("no document") }); err == nil ||
		!strings.Contains(err.Error(), "KMS Decrypt: no document") || len(slept) != 0 {
		t.Errorf("an input that could not be made: %v, slept %v", err, slept)
	}
	var bslept []time.Duration
	bad := newAWSClient("eu west-1", time.Now, func(d time.Duration) { bslept = append(bslept, d) })
	if _, err := bad.kms(creds, "Decrypt", fixed(in)); err == nil || !strings.Contains(err.Error(), "KMS Decrypt") || len(bslept) != 0 {
		t.Errorf("a region that is no host name = %v, slept %v", err, bslept)
	}
}

// fixed is a KMS input that is the same on every try.
func fixed(v any) func() (any, error) { return func() (any, error) { return v, nil } }
