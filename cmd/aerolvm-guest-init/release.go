package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"time"
	"unsafe"
)

// The disk key from KMS (plans/security-gaps-m1-m4.md §5.2 points 3 and 4;
// eng review D7, D12, D13, D19). A guest whose BOOT names KMS settings
// (measured into PCR19) makes an RSA key at BOOT, and from then on every
// attestation document it gives carries the key's public half. The host
// takes one to a server, which checks it (D12) and answers with the
// sandbox's OIDC token sealed to that key (pkg/attestbox's box; openBox is
// its opener, as the init imports nothing outside the standard library).
// The guest opens the box, assumes the role PCR19 names with the token,
// and asks the key PCR19 names for its disk key with a Recipient (its own
// attestation document), so KMS answers encrypted to the guest's key:
//
//	first boot  GenerateDataKey: 64 bytes, the encryption context
//	            sandbox=<id>, purpose=disk; the host keeps the
//	            CiphertextBlob (READY) next to the disk
//	cold start  Decrypt of that CiphertextBlob, with the same context
//
// The customer's key policy lets the team role use the key only with an
// attestation document whose PCR0, PCR17 and PCR19 are the ones it pins,
// and only for the sandbox its session tag names (D13), so a guest of
// another sandbox, image or profile gets nothing. With a sealed env, the
// same session then asks the customer's env key for the env's shared
// secret (envbox.go): one more KMS call, on every boot.

const (
	// releaseKeyBits is the guest's key: KMS's smallest Recipient key,
	// the fastest to make.
	releaseKeyBits = 2048
	// kmsKeyAlgorithm is the only one KMS takes for a Recipient.
	kmsKeyAlgorithm = "RSAES_OAEP_SHA_256"
	// The disk key's encryption context: the customer's key policy can
	// match the sandbox against the session tag.
	diskContextSandbox = "sandbox"
	diskContextPurpose = "purpose"
	diskPurpose        = "disk"
)

// newReleaseKey makes the guest's key: the private half never leaves this
// process, the public half (SubjectPublicKeyInfo, DER) goes in documents.
func newReleaseKey() (*rsa.PrivateKey, []byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, releaseKeyBits)
	if err != nil {
		return nil, nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	return key, spki, nil
}

// wipeKey zeroes key, the guest's own (newReleaseKey), once DISK has made
// its last KMS call: the numbers in its fields, and those in the copy
// crypto/rsa keeps inside it for its own math, which no exported field
// reaches, so a reflection walk does (wipeNumbers). The key is useless
// after. Go may still hold copies it made while the key was in use (a
// decryption's temporaries, freed but not cleared). Those die with the
// init's memory when it execs the agent: the guest kernel zeroes each page
// as it is freed (init_on_free=1 on the measured command line), and has no
// way left to read memory it does not hand out (no /proc/kcore, no module,
// no other kernel: lockKernel). Before that, none of the sandbox's code
// runs (start). This only leaves less behind sooner.
func wipeKey(key *rsa.PrivateKey) {
	if key == nil {
		return
	}
	wipeNumbers(reflect.ValueOf(key), map[uintptr]bool{})
}

// wipeNumbers zeroes every slice of unsigned integers reachable from v, to
// its capacity: a big.Int's words, a bigmod.Nat's limbs, a byte slice.
// Fields reflection may only read (unexported ones) are written through
// their address.
func wipeNumbers(v reflect.Value, seen map[uintptr]bool) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() || seen[v.Pointer()] {
			return
		}
		seen[v.Pointer()] = true
		wipeNumbers(v.Elem(), seen)
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Field(i)
			wipeNumbers(reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem(), seen)
		}
	case reflect.Slice:
		switch v.Type().Elem().Kind() {
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
			v.Slice(0, v.Cap()).Clear()
			return
		}
		for i := range v.Len() {
			wipeNumbers(v.Index(i), seen)
		}
	case reflect.Array:
		for i := range v.Len() {
			wipeNumbers(v.Index(i), seen)
		}
	}
}

// attestDocument asks the NSM for a document on nonce with pub and returns
// the NSM's whole answer and the document in it.
func attestDocument(nsm func([]byte) ([]byte, error), nonce, pub []byte) (answer, doc []byte, err error) {
	answer, err = nsm(attestationRequest(nonce, pub))
	if err != nil {
		return nil, nil, fmt.Errorf("nsm: %w", err)
	}
	fields, err := nsmAnswer(answer, "Attestation")
	if err != nil {
		return nil, nil, err
	}
	doc, ok := fields["document"].([]byte)
	if !ok || len(doc) == 0 {
		return nil, nil, errors.New("the NSM's Attestation answer has no document")
	}
	return answer, doc, nil
}

// openBox opens a box sealed to the guest's key: pkg/attestbox's format,
// "AB01" | uint16 length of W | W (the AES key, RSA-OAEP SHA-256) |
// 12-byte nonce | AES-256-GCM, with what comes before the nonce as the
// GCM's additional data. release_test.go opens pkg/attestbox's vector.
func openBox(priv *rsa.PrivateKey, box []byte) ([]byte, error) {
	const magic = "AB01"
	if len(box) < len(magic)+2 || string(box[:len(magic)]) != magic {
		return nil, errors.New("not a sealed box")
	}
	n := int(binary.BigEndian.Uint16(box[len(magic):]))
	head := len(magic) + 2 + n
	if len(box) < head+12+16 {
		return nil, errors.New("a sealed box cut short")
	}
	key, err := rsa.DecryptOAEP(sha256.New(), nil, priv, box[len(magic)+2:head], nil)
	if err != nil {
		return nil, errors.New("the sealed box is not for this guest's key")
	}
	defer clear(key)
	if len(key) != 32 {
		return nil, errors.New("a sealed box with a key of the wrong size")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	secret, err := gcm.Open(nil, box[head:head+12], box[head+12:], box[:head])
	if err != nil {
		return nil, errors.New("the sealed box was changed")
	}
	return secret, nil
}

// nsmClock is a clock that starts at the NSM's time, taken from a
// document's timestamp, and runs on the guest's monotonic clock: TLS and
// SigV4 need the time, and the host could set the VM's wall clock.
func nsmClock(doc []byte) (func() time.Time, error) {
	t0, err := docTimestamp(doc)
	if err != nil {
		return nil, err
	}
	started := time.Now()
	return func() time.Time { return t0.Add(time.Since(started)) }, nil
}

// kmsSession is one DISK's access to KMS: the client, the team role's
// credentials, and a Recipient made fresh for each try.
type kmsSession struct {
	c         *awsClient
	creds     awsCreds
	recipient func() (kmsRecipient, error)
}

// kmsRelease gets the disk key for cfg's guest from KMS (above), with the
// token the server sealed to key (pub its public half), and with a sealed
// env opens it too (envbox.go). It returns the key, on a first boot the
// CiphertextBlob the host keeps, and the env.
func kmsRelease(s system, cfg bootConfig, key *rsa.PrivateKey, pub, sealed []byte) (diskKey, wrapped, env []byte, err error) {
	token, err := openBox(key, sealed)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the released token: %w", err)
	}
	defer clear(token)
	// A first document gives the NSM's time; each KMS try makes its own.
	_, doc, err := attestDocument(s.nsm, nil, pub)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("attest for KMS: %w", err)
	}
	clock, err := nsmClock(doc)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the NSM's time: %w", err)
	}
	c := newAWSClient(cfg.KMS.Region, clock, s.sleep)
	creds, err := c.assumeRole(cfg.KMS.RoleARN, stsSessionName(cfg.SandboxID), string(token))
	if err != nil {
		return nil, nil, nil, err
	}
	defer creds.wipe()
	// Each KMS try carries a document made for it: KMS takes a Recipient's
	// document only while it is a few minutes old, and STS's tries, then
	// this call's, can take longer than that (awsTries).
	k := &kmsSession{c: c, creds: creds, recipient: func() (kmsRecipient, error) {
		_, doc, err := attestDocument(s.nsm, nil, pub)
		if err != nil {
			return kmsRecipient{}, fmt.Errorf("attest for KMS: %w", err)
		}
		return kmsRecipient{AttestationDocument: doc, KeyEncryptionAlgorithm: kmsKeyAlgorithm}, nil
	}}
	if diskKey, wrapped, err = k.diskKey(cfg, key); err != nil {
		return nil, nil, nil, err
	}
	if len(cfg.SealedEnv) != 0 {
		if env, err = k.sealedEnv(cfg.SealedEnv, key); err != nil {
			clear(diskKey)
			return nil, nil, nil, fmt.Errorf("the sealed env: %w", err)
		}
	}
	return diskKey, wrapped, env, nil
}

// diskKey asks the disk key (PCR19's) for this sandbox's: on a first boot
// GenerateDataKey, on a cold start Decrypt of the blob BOOT carries.
func (k *kmsSession) diskKey(cfg bootConfig, key *rsa.PrivateKey) (diskKey, wrapped []byte, err error) {
	c, creds, recipient := k.c, k.creds, k.recipient
	ec := map[string]string{diskContextSandbox: cfg.SandboxID, diskContextPurpose: diskPurpose}
	var ans kmsAnswer
	if cfg.WrappedKey == "" {
		ans, err = c.kms(creds, "GenerateDataKey", func() (any, error) {
			r, err := recipient()
			return struct {
				KeyID             string            `json:"KeyId"`
				NumberOfBytes     int               `json:"NumberOfBytes"`
				EncryptionContext map[string]string `json:"EncryptionContext"`
				Recipient         kmsRecipient      `json:"Recipient"`
			}{cfg.KMS.KeyARN, cryptKeyBytes, ec, r}, err
		})
		if err == nil && len(ans.CiphertextBlob) == 0 {
			err = errors.New("KMS GenerateDataKey: no CiphertextBlob")
		}
		wrapped = ans.CiphertextBlob
	} else {
		blob, derr := base64.StdEncoding.DecodeString(cfg.WrappedKey)
		if derr != nil {
			return nil, nil, errors.New("wrapped_key is not base64")
		}
		ans, err = c.kms(creds, "Decrypt", func() (any, error) {
			r, err := recipient()
			return struct {
				CiphertextBlob    []byte            `json:"CiphertextBlob"`
				KeyID             string            `json:"KeyId"`
				EncryptionContext map[string]string `json:"EncryptionContext"`
				Recipient         kmsRecipient      `json:"Recipient"`
			}{blob, cfg.KMS.KeyARN, ec, r}, err
		})
	}
	if err != nil {
		return nil, nil, err
	}
	if ans.KeyID != cfg.KMS.KeyARN {
		return nil, nil, fmt.Errorf("KMS answered with key %q, not %q", ans.KeyID, cfg.KMS.KeyARN)
	}
	diskKey, err = openCMS(key, ans.CiphertextForRecipient)
	if err != nil {
		return nil, nil, fmt.Errorf("KMS's answer: %w", err)
	}
	if len(diskKey) != cryptKeyBytes {
		clear(diskKey)
		return nil, nil, fmt.Errorf("KMS gave a %d-byte key, want %d", len(diskKey), cryptKeyBytes)
	}
	return diskKey, wrapped, nil
}
