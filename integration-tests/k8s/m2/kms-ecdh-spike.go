//go:build ignore

// spb-kms-ecdh is the kms-ecdh-spike step's tool (spb_ecdh.py; M3 sealed
// env, PR 0). It answers two questions on a real Nitro guest before the
// sealed env work builds on them:
//
//  1. Does KMS DeriveSharedSecret take a Recipient (the guest's attestation
//     document) and answer with CiphertextForRecipient, which the guest
//     opens with its own key, giving the same Z the SDK computes as
//     ECDH(its one-time private key, the KMS key's public key)?
//  2. For the record: does KMS Decrypt take EncryptionAlgorithm
//     RSAES_OAEP_SHA_256 with a Recipient on an RSA_3072 key (the fallback)?
//
// The sandboxd-kms step (spb_kms.py) uses its probe command too: the
// sandbox's own code, after the hand-off, asking KMS for the env key and
// the disk key.
//
// It is never part of AerolVM. spb-setup.sh builds it on the Nitro machine
// in a module of its own, from this file (its "ignore" build tag dropped)
// and a copy of cmd/aerolvm-guest-init's files without their main.go. So
// its NSM calls, its STS and KMS client (SigV4, TLS to the pinned Amazon
// roots, the NSM's clock) and its CMS opener are the measured init's own
// code. The init imports the standard library only, and so does this. The
// production init does not change.
//
//	spb-kms-ecdh issuer -issuer URL -sandbox ID -out DIR
//	    a signing key of the step's own: DIR/jwks.json (its public half, to
//	    publish at the run's issuer) and DIR/token (mode 0600): an OIDC
//	    token in the shape sandboxd releases to a confidential guest (sub
//	    operator:role:kms, aud sts.amazonaws.com, the sandbox session tag),
//	    which the run's role takes. It prints nothing secret.
//	spb-kms-ecdh sdk -public-key B64
//	    the SDK's side: a one-time P-256 key and Z = ECDH(it, the KMS key's
//	    public key, SubjectPublicKeyInfo DER in base64). It prints the
//	    one-time public key and SHA-256(Z), never Z.
//	spb-kms-ecdh guest
//	    inside the guest (spb-ecdh-init.sh): it dials the parent on vsock
//	    port 5000, reads one job line (JSON), does the calls below and
//	    answers with one result line (JSON). It sends no secret back: Z and
//	    the RSA plaintext only as SHA-256.
//	spb-kms-ecdh probe -job FILE
//	    the sandboxd-kms step's hand-off probe (spb_kms.py part h): run by
//	    a confidential sandbox's own program, after the init's hand-off,
//	    with the program's own role and token (AWS_ROLE_ARN,
//	    AWS_WEB_IDENTITY_TOKEN_FILE). It reads PCR20 and tries to extend
//	    it once more, then asks KMS with a Recipient document of its own
//	    for what the init asks before the hand-off: DeriveSharedSecret on
//	    the env key with a box's one-time key and, when the job names the
//	    disk key, Decrypt of a wrapped disk key. Its documents list PCR20,
//	    locked at the hand-off, and both key policies deny a document that
//	    lists PCR20, so each must be refused. It prints one JSON line, with
//	    no secret: an answered call only as SHA-256.
//
// The guest's calls, in order: PCR16 extended with the job's text and
// locked (the run's key policies pin it: this guest is not the release's
// image, so its PCR0 is not known before the run); a new RSA key, whose
// public half every attestation document then carries; STS
// AssumeRoleWithWebIdentity with the token; DeriveSharedSecret with a
// Recipient; DeriveSharedSecret without one (the key policy must refuse
// it, or the plain Z would come back); and Decrypt of the RSA key's
// ciphertext with a Recipient.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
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
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const (
	// spikePCR is the PCR the job's text goes into: the first sandbox PCR,
	// as the init's PCR16.
	spikePCR = 16
	// spikeRoleTag and spikeAudience are what the run's role trusts
	// (spb_kms_aws.py trust_policy).
	spikeRoleTag  = "kms"
	spikeAudience = "sts.amazonaws.com"
	spikeSubject  = "operator:role:" + spikeRoleTag
	// spikeTokenLife is the token's life: the guest swaps it at STS within
	// a minute or two of its making.
	spikeTokenLife = 15 * time.Minute
	// spikeMaxJob bounds the job line.
	spikeMaxJob = 256 << 10
	// spikeDials is how many times the guest dials the parent.
	spikeDials = 60
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: spb-kms-ecdh issuer|sdk|guest|probe ...")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "issuer":
		err = spikeIssuerMain(os.Args[2:], os.Stdout)
	case "sdk":
		err = spikeSDKMain(os.Args[2:], os.Stdout)
	case "guest":
		err = spikeGuestMain(newSystem())
	case "probe":
		s := newSystem()
		err = spikeProbeMain(os.Args[2:], s.nsm, s.sleep, os.Getenv, os.Stdout)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "spb-kms-ecdh %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// spikeIssuerMain writes the JWKS and the token (above).
func spikeIssuerMain(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("issuer", flag.ContinueOnError)
	issuer := fs.String("issuer", "", "the run's issuer URL")
	sandbox := fs.String("sandbox", "", "the sandbox ID the token's session tag names")
	dir := fs.String("out", "", "where jwks.json and token go")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *issuer == "" || *sandbox == "" || *dir == "" {
		return errors.New("-issuer, -sandbox and -out are required")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	jwks, token, kid, err := spikeIssue(key, *issuer, *sandbox, time.Now(), rand.Reader)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*dir, "jwks.json"), jwks, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*dir, "token"), []byte(token), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(out, "kid=%s\n", kid)
	return nil
}

// spikeIssue makes the JWKS of key and a token it signs (RS256), with the
// claims cloudidentity.Signer.Issue writes for a confidential guest's
// sandbox of the operator namespace with role tag kms.
func spikeIssue(key *rsa.PrivateKey, issuer, sandbox string, now time.Time, rnd io.Reader) (jwks []byte, token, kid string, err error) {
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, "", "", err
	}
	sum := sha256.Sum256(spki)
	kid = b64url(sum[:16])
	jwks, err = json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
		"n": b64url(key.N.Bytes()), "e": b64url(big.NewInt(int64(key.E)).Bytes()),
	}}})
	if err != nil {
		return nil, "", "", err
	}
	var jti [16]byte
	if _, err := io.ReadFull(rnd, jti[:]); err != nil {
		return nil, "", "", err
	}
	head, err := json.Marshal(map[string]string{"alg": "RS256", "kid": kid, "typ": "JWT"})
	if err != nil {
		return nil, "", "", err
	}
	claims, err := json.Marshal(map[string]any{
		"iss": issuer, "sub": spikeSubject, "aud": spikeAudience,
		"iat": now.Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(spikeTokenLife).Unix(),
		"jti": hex.EncodeToString(jti[:]), "sandbox": sandbox, "role": spikeRoleTag,
		"https://aws.amazon.com/tags": map[string]any{"principal_tags": map[string][]string{"sandbox": {sandbox}}},
	})
	if err != nil {
		return nil, "", "", err
	}
	signing := b64url(head) + "." + b64url(claims)
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rnd, key, crypto.SHA256, digest[:])
	if err != nil {
		return nil, "", "", err
	}
	return jwks, signing + "." + b64url(sig), kid, nil
}

// spikeSDKMain is the SDK's side (above).
func spikeSDKMain(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sdk", flag.ContinueOnError)
	pubB64 := fs.String("public-key", "", "the KMS key's public key: SubjectPublicKeyInfo DER, base64")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res, err := spikeSDK(*pubB64, rand.Reader)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(res)
}

type spikeSDKResult struct {
	PublicKey string `json:"public_key"`
	ZSHA256   string `json:"z_sha256"`
	ZLen      int    `json:"z_len"`
}

func spikeSDK(pubB64 string, rnd io.Reader) (spikeSDKResult, error) {
	der, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return spikeSDKResult{}, fmt.Errorf("-public-key is not base64: %w", err)
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return spikeSDKResult{}, fmt.Errorf("-public-key: %w", err)
	}
	ec, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return spikeSDKResult{}, fmt.Errorf("-public-key is a %T, not an EC key", parsed)
	}
	kmsPub, err := ec.ECDH()
	if err != nil || kmsPub.Curve() != ecdh.P256() {
		return spikeSDKResult{}, fmt.Errorf("-public-key is not a P-256 key: %v", err)
	}
	priv, err := ecdh.P256().GenerateKey(rnd)
	if err != nil {
		return spikeSDKResult{}, err
	}
	z, err := priv.ECDH(kmsPub)
	if err != nil {
		return spikeSDKResult{}, err
	}
	defer clear(z)
	spki, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		return spikeSDKResult{}, err
	}
	sum := sha256.Sum256(z)
	return spikeSDKResult{PublicKey: base64.StdEncoding.EncodeToString(spki), ZSHA256: hex.EncodeToString(sum[:]), ZLen: len(z)}, nil
}

// spikeJob is what the parent sends the guest.
type spikeJob struct {
	Region    string `json:"region"`
	RoleARN   string `json:"role_arn"`
	Session   string `json:"session"`
	Token     string `json:"token"`
	PCR16Text string `json:"pcr16_text"`
	// Nonce goes in the first document, the one the parent checks.
	Nonce []byte `json:"nonce"`
	ECDH  struct {
		KeyARN string `json:"key_arn"`
		// PublicKey is the SDK's one-time public key (SubjectPublicKeyInfo).
		PublicKey []byte `json:"public_key"`
	} `json:"ecdh"`
	RSA struct {
		KeyARN     string `json:"key_arn"`
		Ciphertext []byte `json:"ciphertext"`
	} `json:"rsa"`
}

// spikeCall is one KMS call's outcome.
type spikeCall struct {
	OK    bool    `json:"ok"`
	Code  string  `json:"code,omitempty"`
	Error string  `json:"error,omitempty"`
	MS    float64 `json:"ms"`
	// KeyIDMatches: KMS answered for the key asked.
	KeyIDMatches bool `json:"key_id_matches,omitempty"`
	// SecretInAnswer: the answer carried the plain secret (SharedSecret or
	// Plaintext) next to CiphertextForRecipient. With a Recipient it must
	// not.
	SecretInAnswer bool   `json:"secret_in_answer,omitempty"`
	Algorithm      string `json:"algorithm,omitempty"`
	KeyOrigin      string `json:"key_origin,omitempty"`
	// SHA256 and Len are the opened secret's: Z, or the RSA plaintext.
	SHA256 string `json:"sha256,omitempty"`
	Len    int    `json:"len,omitempty"`
}

// spikeResult is what the guest answers.
type spikeResult struct {
	PCR16 string `json:"pcr16,omitempty"`
	// Doc is the NSM's answer with a document on the job's nonce and the
	// guest's public key, for the parent to check (it holds no secret).
	Doc   string    `json:"doc,omitempty"`
	Error string    `json:"error,omitempty"`
	STS   spikeCall `json:"sts"`
	ECDH  spikeCall `json:"ecdh"`
	Plain spikeCall `json:"ecdh_no_recipient"`
	RSA   spikeCall `json:"rsa"`
	Spent float64   `json:"total_ms"`
}

func spikeGuestMain(s system) error {
	var c conn
	var err error
	for i := 0; i < spikeDials; i++ {
		if c, err = s.dial(); err == nil {
			break
		}
		s.sleep(time.Second)
	}
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	line, err := bufio.NewReaderSize(io.LimitReader(c, spikeMaxJob), 64<<10).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("the job: %w", err)
	}
	var j spikeJob
	if err := json.Unmarshal(line, &j); err != nil {
		return fmt.Errorf("the job is not JSON: %w", err)
	}
	clear(line)
	res := spikeRun(s.nsm, s.sleep, j)
	out, err := json.Marshal(res)
	if err != nil {
		return err
	}
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	_, err = c.Write(append(out, '\n'))
	return err
}

// spikeRun does the guest's calls (above). A step that fails ends the run
// with what it got so far; each KMS leg records its own failure.
func spikeRun(nsm func([]byte) ([]byte, error), sleep func(time.Duration), j spikeJob) (res spikeResult) {
	t0 := time.Now()
	defer func() { res.Spent = ms(time.Since(t0)) }()
	pcr, err := spikeMeasure(nsm, j.PCR16Text)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.PCR16 = hex.EncodeToString(pcr)
	key, pub, err := newReleaseKey()
	if err != nil {
		res.Error = "the guest's key: " + err.Error()
		return res
	}
	answer, doc, err := attestDocument(nsm, j.Nonce, pub)
	if err != nil {
		res.Error = "attest: " + err.Error()
		return res
	}
	res.Doc = base64.StdEncoding.EncodeToString(answer)
	clock, err := nsmClock(doc)
	if err != nil {
		res.Error = "the NSM's time: " + err.Error()
		return res
	}
	c := newAWSClient(j.Region, clock, sleep)
	t := time.Now()
	creds, err := c.assumeRole(j.RoleARN, j.Session, j.Token)
	res.STS = spikeCall{OK: err == nil, MS: ms(time.Since(t))}
	if err != nil {
		res.STS.Code, res.STS.Error = codeOf(err), err.Error()
		return res
	}
	defer creds.wipe()
	recipient := func() (*kmsRecipient, error) {
		_, d, err := attestDocument(nsm, nil, pub)
		if err != nil {
			return nil, fmt.Errorf("attest for KMS: %w", err)
		}
		return &kmsRecipient{AttestationDocument: d, KeyEncryptionAlgorithm: kmsKeyAlgorithm}, nil
	}
	type derive struct {
		KeyID                 string        `json:"KeyId"`
		KeyAgreementAlgorithm string        `json:"KeyAgreementAlgorithm"`
		PublicKey             []byte        `json:"PublicKey"`
		Recipient             *kmsRecipient `json:"Recipient,omitempty"`
	}
	res.ECDH = spikeKMS(c, creds, key, "DeriveSharedSecret", j.ECDH.KeyARN, func() (any, error) {
		r, err := recipient()
		return derive{j.ECDH.KeyARN, "ECDH", j.ECDH.PublicKey, r}, err
	})
	res.Plain = spikeKMS(c, creds, nil, "DeriveSharedSecret", j.ECDH.KeyARN, func() (any, error) {
		return derive{j.ECDH.KeyARN, "ECDH", j.ECDH.PublicKey, nil}, nil
	})
	res.RSA = spikeKMS(c, creds, key, "Decrypt", j.RSA.KeyARN, func() (any, error) {
		r, err := recipient()
		return struct {
			CiphertextBlob      []byte        `json:"CiphertextBlob"`
			KeyID               string        `json:"KeyId"`
			EncryptionAlgorithm string        `json:"EncryptionAlgorithm"`
			Recipient           *kmsRecipient `json:"Recipient"`
		}{j.RSA.Ciphertext, j.RSA.KeyARN, kmsKeyAlgorithm, r}, err
	})
	return res
}

// spikeProbePCR is the hand-off PCR (pkg/confidential HandoffPCR): the
// init leaves it open through its KMS calls, so its documents leave it
// out, and extends it once, and locks it, just before the sandbox's agent
// and program start, so every later document lists it.
const spikeProbePCR = 20

// spikeProbeJob is what spb_kms.py hands a sandbox's own program with the
// probe (part h): the calls to try, after the hand-off, as the init makes
// them before it.
type spikeProbeJob struct {
	// RanIn is the sandbox the job was sent to, echoed in the result so
	// the step reads its own probe's answer.
	RanIn  string `json:"ran_in"`
	Region string `json:"region"`
	// EnvKeyARN and PublicKey: DeriveSharedSecret on the env key with a
	// box's one-time public key (SubjectPublicKeyInfo DER), as the init
	// opens a sealed env.
	EnvKeyARN string `json:"env_key_arn"`
	PublicKey []byte `json:"public_key"`
	// DiskKeyARN, Wrapped and Sandbox: Decrypt of a stopped sandbox's
	// wrapped disk key with its encryption context, as the init's cold
	// start asks. No DiskKeyARN: no Decrypt.
	DiskKeyARN string `json:"disk_key_arn,omitempty"`
	Wrapped    []byte `json:"wrapped_key,omitempty"`
	Sandbox    string `json:"sandbox,omitempty"`
}

// spikeProbeResult is what the probe prints: PCR20 as its documents show
// it, and each call's outcome. No secret: an answered call records only
// the SHA-256 of what KMS gave.
type spikeProbeResult struct {
	RanIn  string `json:"ran_in"`
	PCR20  string `json:"pcr20,omitempty"`
	Locked bool   `json:"pcr20_locked"`
	// ExtendRefused: the NSM refused one more extend of PCR20.
	ExtendRefused bool `json:"pcr20_extend_refused"`
	// TokenWaitMS is how long the probe waited for the sandbox's first
	// token (spikeProbeTokenWait).
	TokenWaitMS int64      `json:"token_wait_ms"`
	Error       string     `json:"error,omitempty"`
	STS         spikeCall  `json:"sts"`
	Derive      spikeCall  `json:"derive"`
	Decrypt     *spikeCall `json:"decrypt,omitempty"`
}

// spikeProbeMain runs the probe inside a sandbox's own program: the role
// and the token are the program's own (AWS_ROLE_ARN and
// AWS_WEB_IDENTITY_TOKEN_FILE, which the init hands every program of a
// KMS guest), the job is -job's file.
func spikeProbeMain(args []string, nsm func([]byte) ([]byte, error), sleep func(time.Duration), getenv func(string) string, out io.Writer) error {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	path := fs.String("job", "", "the job's file (JSON)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	raw, err := os.ReadFile(*path)
	if err != nil {
		return fmt.Errorf("the job: %w", err)
	}
	var j spikeProbeJob
	if err := json.Unmarshal(raw, &j); err != nil {
		return fmt.Errorf("the job is not JSON: %w", err)
	}
	role, file := getenv("AWS_ROLE_ARN"), getenv("AWS_WEB_IDENTITY_TOKEN_FILE")
	if role == "" || file == "" {
		return errors.New("no AWS_ROLE_ARN or AWS_WEB_IDENTITY_TOKEN_FILE: not a KMS guest's program")
	}
	token, waited, err := spikeWaitToken(file, sleep)
	if err != nil {
		return fmt.Errorf("the token: %w", err)
	}
	res := spikeProbe(nsm, sleep, j, role, string(bytes.TrimSpace(token)))
	clear(token)
	res.TokenWaitMS = waited.Milliseconds()
	return json.NewEncoder(out).Encode(res)
}

// spikeProbeTokenWait bounds the probe's wait for the sandbox's first
// token. sandboxd delivers it after the create has answered, off the
// response path (internal/service identity_push.go, pushIdentityTokenSoon;
// for a confidential sandbox a full release, confidential_refresh.go), so a
// program that starts at once can look before the file exists. The step
// reads the probe's answer for PROBE_WAIT_S (60 s): this stays well under.
const (
	spikeProbeTokenWait = 30 * time.Second
	spikeProbeTokenPoll = 250 * time.Millisecond
)

// spikeWaitToken reads the token file once it holds a token, looking every
// spikeProbeTokenPoll for at most spikeProbeTokenWait, and says how long it
// waited. A file that cannot be read for another reason fails at once.
func spikeWaitToken(file string, sleep func(time.Duration)) ([]byte, time.Duration, error) {
	var waited time.Duration
	for {
		token, err := os.ReadFile(file)
		if err == nil && len(bytes.TrimSpace(token)) > 0 {
			return token, waited, nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, waited, err
		}
		if waited >= spikeProbeTokenWait {
			return nil, waited, fmt.Errorf("no token in %s after %s: the sandbox's first token has not arrived", file, waited)
		}
		sleep(spikeProbeTokenPoll)
		waited += spikeProbeTokenPoll
	}
}

// spikeProbe reads PCR20, tries to extend it once more, and then makes
// the job's KMS calls with a Recipient document of its own, through the
// init's own client. After the hand-off each must be refused: PCR20 is
// locked, so the documents list it, and both key policies deny a
// document that lists PCR20.
func spikeProbe(nsm func([]byte) ([]byte, error), sleep func(time.Duration), j spikeProbeJob, role, token string) (res spikeProbeResult) {
	res.RanIn = j.RanIn
	raw, err := nsm(describePCRRequest(spikeProbePCR))
	var fields map[string]any
	if err == nil {
		fields, err = nsmAnswer(raw, "DescribePCR")
	}
	if err != nil {
		res.Error = fmt.Sprintf("describe PCR%d: %v", spikeProbePCR, err)
		return res
	}
	value, _ := fields["data"].([]byte)
	res.PCR20, res.Locked = hex.EncodeToString(value), fields["lock"] == true
	sum := sha512.Sum384([]byte("aerolvm-probe/1 after the hand-off"))
	raw, err = nsm(extendPCRRequest(spikeProbePCR, sum[:]))
	if err == nil {
		_, err = nsmAnswer(raw, "ExtendPCR")
	}
	res.ExtendRefused = err != nil
	key, pub, err := newReleaseKey()
	if err != nil {
		res.Error = "the probe's key: " + err.Error()
		return res
	}
	_, doc, err := attestDocument(nsm, nil, pub)
	if err != nil {
		res.Error = "attest: " + err.Error()
		return res
	}
	clock, err := nsmClock(doc)
	if err != nil {
		res.Error = "the NSM's time: " + err.Error()
		return res
	}
	c := newAWSClient(j.Region, clock, sleep)
	t := time.Now()
	creds, err := c.assumeRole(role, "spb-probe", token)
	res.STS = spikeCall{OK: err == nil, MS: ms(time.Since(t))}
	if err != nil {
		res.STS.Code, res.STS.Error = codeOf(err), err.Error()
		return res
	}
	defer creds.wipe()
	recipient := func() (*kmsRecipient, error) {
		_, d, err := attestDocument(nsm, nil, pub)
		if err != nil {
			return nil, fmt.Errorf("attest for KMS: %w", err)
		}
		return &kmsRecipient{AttestationDocument: d, KeyEncryptionAlgorithm: kmsKeyAlgorithm}, nil
	}
	res.Derive = spikeKMS(c, creds, key, "DeriveSharedSecret", j.EnvKeyARN, func() (any, error) {
		r, err := recipient()
		return struct {
			KeyID                 string        `json:"KeyId"`
			KeyAgreementAlgorithm string        `json:"KeyAgreementAlgorithm"`
			PublicKey             []byte        `json:"PublicKey"`
			Recipient             *kmsRecipient `json:"Recipient"`
		}{j.EnvKeyARN, "ECDH", j.PublicKey, r}, err
	})
	if j.DiskKeyARN != "" {
		ec := map[string]string{diskContextSandbox: j.Sandbox, diskContextPurpose: diskPurpose}
		call := spikeKMS(c, creds, key, "Decrypt", j.DiskKeyARN, func() (any, error) {
			r, err := recipient()
			return struct {
				CiphertextBlob    []byte            `json:"CiphertextBlob"`
				KeyID             string            `json:"KeyId"`
				EncryptionContext map[string]string `json:"EncryptionContext"`
				Recipient         *kmsRecipient     `json:"Recipient"`
			}{j.Wrapped, j.DiskKeyARN, ec, r}, err
		})
		res.Decrypt = &call
	}
	return res
}

// describePCRRequest is {"DescribePCR": {"index": <index>}}: the NSM
// answers with the PCR's value and whether it is locked.
func describePCRRequest(index int) []byte {
	r := []byte{0xA1}
	r = cborText(r, "DescribePCR")
	r = append(r, 0xA1)
	r = cborText(r, "index")
	return cborHead(r, 0, index)
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func codeOf(err error) string {
	var ae *awsError
	if errors.As(err, &ae) {
		return ae.code
	}
	return ""
}

// spikeMeasure extends PCR16 with SHA-384(text) and locks it, as the init
// measures (boot.go bootGuest), and returns the PCR's value.
func spikeMeasure(nsm func([]byte) ([]byte, error), text string) ([]byte, error) {
	if text == "" {
		return nil, errors.New("the job names no PCR16 text")
	}
	sum := sha512.Sum384([]byte(text))
	raw, err := nsm(extendPCRRequest(spikePCR, sum[:]))
	if err != nil {
		return nil, fmt.Errorf("extend PCR%d: nsm: %w", spikePCR, err)
	}
	fields, err := nsmAnswer(raw, "ExtendPCR")
	if err != nil {
		return nil, fmt.Errorf("extend PCR%d: %w", spikePCR, err)
	}
	value, ok := fields["data"].([]byte)
	if !ok || len(value) != sha512.Size384 {
		return nil, fmt.Errorf("extend PCR%d: no 48-byte value", spikePCR)
	}
	raw, err = nsm(lockPCRRequest(spikePCR))
	if err == nil {
		_, err = nsmAnswer(raw, "LockPCR")
	}
	if err != nil {
		return nil, fmt.Errorf("lock PCR%d: %w", spikePCR, err)
	}
	return value, nil
}

// spikeKMS makes one KMS call the way the init's kms does (its client,
// SigV4 and retries), reading the whole answer: the init's kmsAnswer has
// no field for the plain secret, which this call must check is absent.
// With key, it opens CiphertextForRecipient and records the secret's
// SHA-256 and length; the secret itself is wiped.
func spikeKMS(c *awsClient, creds awsCreds, key *rsa.PrivateKey, action, keyARN string, in func() (any, error)) spikeCall {
	t := time.Now()
	raw, err := c.do(func(ctx context.Context) (*http.Request, error) {
		v, err := in()
		if err != nil {
			return nil, err
		}
		payload, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+c.kmsHost()+"/", bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-amz-json-1.1")
		req.Header.Set("X-Amz-Target", "TrentService."+action)
		signV4(req, payload, creds, c.region, "kms", c.clock())
		return req, nil
	}, kmsError)
	out := spikeCall{MS: ms(time.Since(t))}
	if err != nil {
		out.Code, out.Error = codeOf(err), err.Error()
		return out
	}
	defer clear(raw)
	var ans struct {
		KeyID                  string `json:"KeyId"`
		SharedSecret           []byte `json:"SharedSecret"`
		Plaintext              []byte `json:"Plaintext"`
		CiphertextForRecipient []byte `json:"CiphertextForRecipient"`
		KeyAgreementAlgorithm  string `json:"KeyAgreementAlgorithm"`
		EncryptionAlgorithm    string `json:"EncryptionAlgorithm"`
		KeyOrigin              string `json:"KeyOrigin"`
	}
	if err := json.Unmarshal(raw, &ans); err != nil {
		out.Error = "the answer is not JSON"
		return out
	}
	defer clear(ans.SharedSecret)
	defer clear(ans.Plaintext)
	out.KeyIDMatches = ans.KeyID == keyARN
	out.SecretInAnswer = len(ans.SharedSecret) > 0 || len(ans.Plaintext) > 0
	out.Algorithm = ans.KeyAgreementAlgorithm + ans.EncryptionAlgorithm
	out.KeyOrigin = ans.KeyOrigin
	if key == nil {
		// A call with no Recipient that KMS answered: the plain secret
		// came back to the caller. Recorded, never kept.
		out.OK = true
		return out
	}
	if len(ans.CiphertextForRecipient) == 0 {
		out.Error = "no CiphertextForRecipient in the answer"
		return out
	}
	secret, err := openCMS(key, ans.CiphertextForRecipient)
	if err != nil {
		out.Error = "CiphertextForRecipient: " + err.Error()
		return out
	}
	defer clear(secret)
	sum := sha256.Sum256(secret)
	out.OK, out.SHA256, out.Len = true, hex.EncodeToString(sum[:]), len(secret)
	return out
}
