package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// The sealed env (M3 option A, ECDH form; plans/security-gaps-m1-m4.md
// §5.2 point 4). The SDK seals the create's env to the customer's env key,
// an ECC_NIST_P256 KMS key for key agreement, with a one-time key pair of
// its own; BOOT carries the box (sealed_env). The guest:
//
//	BOOT  checks the box's header against what it measures (the image,
//	      the profile, the owner, the command) and measures the box's
//	      digest into PCR16 (env=). The server's record names that digest,
//	      so a box swapped, added or dropped on the way gets the guest no
//	      token, and so no disk key either.
//	DISK  after the disk key, asks KMS DeriveSharedSecret with the env key,
//	      the SDK's one-time public key and its own attestation document as
//	      the Recipient: KMS answers with the shared secret Z encrypted to
//	      the guest's key, which only this guest opens. The env key's
//	      policy, like the disk key's, names the guest's PCR0, PCR17 and
//	      PCR19. Z opens the box; a box that does not open, or whose env is
//	      not a whole and valid one, ends the boot.
//	start hands the env to the agent in a sealed memfd (envFile): never in
//	      a file, on the disk or on a drive.
//
// This is pkg/envbox's format; the init keeps its own copy, as it imports
// the standard library only. envbox_test.go opens pkg/envbox's vectors
// (testdata/vectors.json) and refuses its refused boxes, and
// integration-tests/safety keeps the constants equal.
const (
	// envboxVersion starts a box's header (pkg/envbox Version).
	envboxVersion = "aerolvm-envbox/1"
	// maxSealedEnv bounds a box (pkg/envbox MaxBox).
	maxSealedEnv = 64 << 10
	// maxSealedEnvVars bounds the names in one env (pkg/envbox MaxVars).
	maxSealedEnvVars = 1024
	// envNoneMeasure is PCR16's env= for no sealed env
	// (pkg/confidential EnvNone).
	envNoneMeasure = "none"
	// sealedEnvFDEnv names the agent's sealed env: the number of the
	// memfd that holds it, set by the init only (reservedEnv), read once
	// by the agent (cmd/toolboxd sealed_env.go).
	sealedEnvFDEnv = "SB_TOOLBOX_SEALED_ENV_FD"
	// kmsKeyAgreement is DeriveSharedSecret's algorithm.
	kmsKeyAgreement = "ECDH"

	envboxFields = 6
	envNonceSize = 12
	envSecret    = 32
	envTagSize   = 16
)

// envHeader is a box's header: the env key, the SDK's one-time public key
// (a P-256 SubjectPublicKeyInfo, as KMS takes it) and the sandbox it is
// for.
type envHeader struct {
	keyARN  string
	epk     []byte
	image   string
	profile string
	owner   string
	command string
}

// parseEnvHeader reads the header at the start of box and returns it and
// its length. Every field must be whole; check compares the fields with
// BOOT.
func parseEnvHeader(box []byte) (envHeader, int, error) {
	if len(box) > maxSealedEnv {
		return envHeader{}, 0, fmt.Errorf("a sealed env of %d bytes, over %d", len(box), maxSealedEnv)
	}
	if !bytes.HasPrefix(box, []byte(envboxVersion)) {
		return envHeader{}, 0, fmt.Errorf("not an %s box", envboxVersion)
	}
	at := len(envboxVersion)
	var f [envboxFields]string
	for i := range f {
		if len(box)-at < 4 {
			return envHeader{}, 0, errors.New("the sealed env's header is cut short")
		}
		n := binary.BigEndian.Uint32(box[at:])
		at += 4
		if uint64(n) > uint64(len(box)-at) {
			return envHeader{}, 0, errors.New("the sealed env's header is cut short")
		}
		f[i] = string(box[at : at+int(n)])
		at += int(n)
	}
	h := envHeader{keyARN: f[0], epk: []byte(f[1]), image: f[2], profile: f[3], owner: f[4], command: f[5]}
	switch {
	case !kmsKeyARNRE.MatchString(h.keyARN):
		return envHeader{}, 0, errors.New("the sealed env's key is not a KMS key ARN")
	case !digestRE.MatchString(h.image):
		return envHeader{}, 0, errors.New("the sealed env's image is not a sha256 digest")
	case !profiles[h.profile]:
		return envHeader{}, 0, errors.New("the sealed env's profile is not one this guest keeps")
	case len(h.owner) > maxOwner || !ownerRE.MatchString(h.owner):
		return envHeader{}, 0, errors.New("the sealed env's owner is not an owner BOOT takes")
	case h.command != commandImage && !digestRE.MatchString(h.command):
		return envHeader{}, 0, errors.New("the sealed env's command is neither image nor a sha256 digest")
	}
	if err := checkOneTimeKey(h.epk); err != nil {
		return envHeader{}, 0, err
	}
	if len(box)-at < envNonceSize+envTagSize+len("{}") {
		return envHeader{}, 0, errors.New("the sealed env is cut short")
	}
	return h, at, nil
}

// checkOneTimeKey takes a P-256 public key in its one canonical
// SubjectPublicKeyInfo encoding (pkg/envbox ParsePublicKey).
func checkOneTimeKey(spki []byte) error {
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return errors.New("the sealed env's one-time key is not a SubjectPublicKeyInfo")
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return errors.New("the sealed env's one-time key is not a P-256 key")
	}
	key, err := ec.ECDH()
	if err != nil {
		return errors.New("the sealed env's one-time key is not a P-256 key")
	}
	if der, err := x509.MarshalPKIXPublicKey(key); err != nil || !bytes.Equal(der, spki) {
		return errors.New("the sealed env's one-time key is not in its canonical encoding")
	}
	return nil
}

// checkSealedEnv takes only a box for the sandbox BOOT measures: its
// image, profile, owner and command, and an env key in the region of
// PCR19's (the guest asks the one regional KMS). The profile must be
// sealed: with open, the host's exec reaches the program and its env.
func (c bootConfig) checkSealedEnv() error {
	if len(c.SealedEnv) == 0 {
		return nil
	}
	if c.KMS == nil {
		return errors.New("sealed_env without kms: only KMS opens a sealed env")
	}
	if c.Profile != "sealed" {
		return fmt.Errorf("sealed_env with profile %q: a sealed env needs the sealed profile, which keeps the host's exec out", c.Profile)
	}
	h, _, err := parseEnvHeader(c.SealedEnv)
	if err != nil {
		return err
	}
	m := kmsKeyARNRE.FindStringSubmatch(h.keyARN)
	switch {
	case m[1] != c.KMS.Region:
		return fmt.Errorf("the sealed env's key is in %s, not in %s with the disk key", m[1], c.KMS.Region)
	case h.image != c.Image:
		return errors.New("the sealed env is for another image")
	case h.profile != c.Profile:
		return errors.New("the sealed env is for another profile")
	case h.owner != c.Owner:
		return errors.New("the sealed env is for another owner")
	case h.command != commandText(c.Command):
		return errors.New("the sealed env is for another command")
	}
	return nil
}

// envText is PCR16's env=: none, or the box's sha256.
func (c bootConfig) envText() string {
	if len(c.SealedEnv) == 0 {
		return envNoneMeasure
	}
	sum := sha256.Sum256(c.SealedEnv)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// openEnvBox opens box with Z and returns the env as checked JSON (one
// object of names to strings): the whole env or an error.
func openEnvBox(box, z []byte) ([]byte, error) {
	_, n, err := parseEnvHeader(box)
	if err != nil {
		return nil, err
	}
	if len(z) != envSecret {
		return nil, fmt.Errorf("a shared secret of %d bytes, not %d", len(z), envSecret)
	}
	key, err := hkdf.Key(sha256.New, z, nil, envboxVersion+string(box[:n]), 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, box[n:n+envNonceSize], box[n+envNonceSize:], box[:n])
	if err != nil {
		return nil, errors.New("the sealed env does not open with KMS's secret, or it was changed")
	}
	if err := checkEnvJSON(plain); err != nil {
		clear(plain)
		return nil, err
	}
	return plain, nil
}

// checkEnvJSON takes one JSON object of 1 to maxSealedEnvVars names, each
// once, each a string a process environment carries, no name AerolVM
// keeps for itself (reservedEnv), in valid UTF-8, and nothing after it
// (pkg/envbox ParseEnv). Its texts name no name and no value.
func checkEnvJSON(plain []byte) error {
	bad := errors.New("the sealed env is not one JSON object of names to strings")
	if !utf8.Valid(plain) {
		return errors.New("the sealed env is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(plain))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return bad
	}
	seen := map[string]bool{}
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return bad
		}
		val, err := dec.Token()
		if err != nil {
			return bad
		}
		k, _ := name.(string)
		v, ok := val.(string)
		switch {
		case !ok:
			return bad
		case seen[k]:
			return errors.New("the sealed env names one name twice")
		case k == "" || strings.ContainsAny(k, "=\x00") || strings.IndexByte(v, 0) >= 0:
			return errors.New("the sealed env has an empty name, a name with '=' or a NUL byte")
		case reservedEnv(k):
			return errors.New("the sealed env sets a name AerolVM keeps for itself (SB_, AEROLVM_)")
		case len(seen) == maxSealedEnvVars:
			return fmt.Errorf("the sealed env has more than %d names", maxSealedEnvVars)
		}
		seen[k] = true
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return bad
	}
	if _, err := dec.Token(); err != io.EOF {
		return bad
	}
	if len(seen) == 0 {
		return errors.New("the sealed env is empty")
	}
	return nil
}

// sealedEnv opens BOOT's box with KMS: DeriveSharedSecret with the env
// key and the box's one-time key, the guest's document as the Recipient,
// so KMS answers with Z encrypted to the guest's key (key).
func (k *kmsSession) sealedEnv(box []byte, key *rsa.PrivateKey) ([]byte, error) {
	h, _, err := parseEnvHeader(box)
	if err != nil {
		return nil, err
	}
	ans, err := k.c.kms(k.creds, "DeriveSharedSecret", func() (any, error) {
		r, err := k.recipient()
		return struct {
			KeyID                 string       `json:"KeyId"`
			KeyAgreementAlgorithm string       `json:"KeyAgreementAlgorithm"`
			PublicKey             []byte       `json:"PublicKey"`
			Recipient             kmsRecipient `json:"Recipient"`
		}{h.keyARN, kmsKeyAgreement, h.epk, r}, err
	})
	if err != nil {
		return nil, err
	}
	if ans.KeyID != h.keyARN {
		return nil, fmt.Errorf("KMS answered with key %q, not the env key %q", ans.KeyID, h.keyARN)
	}
	z, err := openCMS(key, ans.CiphertextForRecipient)
	if err != nil {
		return nil, fmt.Errorf("KMS's answer: %w", err)
	}
	defer clear(z)
	return openEnvBox(box, z)
}
