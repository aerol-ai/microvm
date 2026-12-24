package secrets

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"io"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// FakeAWSKMSAPI is an offline AWS KMS with several keys, for tests that move
// a cell from one key to another (#1994) without a call to AWS. It answers
// as AWS KMS does where AWSKMS depends on it: Encrypt names the key ARN it
// used, an alias resolves to its key, Decrypt told to use a key the
// ciphertext is not under fails with IncorrectKeyException, and a disabled
// key fails with DisabledException. Build an AWSKMS on it with
// NewAWSKMSWithClient.
type FakeAWSKMSAPI struct {
	mu       sync.Mutex
	keys     map[string]cipher.AEAD // by key ARN
	aliases  map[string]string      // alias name → key ARN
	disabled map[string]bool
	pending  map[string]bool // pending deletion
	// Decrypts counts Decrypt calls, failed ones included.
	Decrypts int
}

// fakeKMSBlob starts a FakeAWSKMSAPI ciphertext, followed by the ARN of the
// key it is under: a real KMS ciphertext carries its key too.
const fakeKMSBlob = "fake-kms:"

// NewFakeAWSKMSAPI returns a FakeAWSKMSAPI with no keys.
func NewFakeAWSKMSAPI() *FakeAWSKMSAPI {
	return &FakeAWSKMSAPI{keys: map[string]cipher.AEAD{}, aliases: map[string]string{}, disabled: map[string]bool{}, pending: map[string]bool{}}
}

// FakeAWSKeyARN is the ARN FakeAWSKMSAPI gives the key id.
func FakeAWSKeyARN(id string) string { return "arn:aws:kms:test-region:test-account:key/" + id }

// AddKey makes a key with id id, a fresh random key, and returns its ARN.
func (f *FakeAWSKMSAPI) AddKey(id string) string {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		panic(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys[FakeAWSKeyARN(id)] = gcm
	return FakeAWSKeyARN(id)
}

// SetAlias points alias ("alias/name") at the key id.
func (f *FakeAWSKMSAPI) SetAlias(alias, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.aliases[alias] = FakeAWSKeyARN(id)
}

// Disable disables the key id, or enables it again.
func (f *FakeAWSKMSAPI) Disable(id string, disabled bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disabled[FakeAWSKeyARN(id)] = disabled
}

// PendDeletion schedules the key id for deletion, or cancels that. As in
// AWS KMS, a key pending deletion refuses Encrypt and Decrypt with
// KMSInvalidStateException, and DescribeKey says PendingDeletion.
func (f *FakeAWSKMSAPI) PendDeletion(id string, pending bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pending[FakeAWSKeyARN(id)] = pending
}

// lookup is the ARN of the key keyID names: a key id, a key ARN, an alias
// name or an alias ARN. Called with mu held.
func (f *FakeAWSKMSAPI) lookup(keyID *string) (string, error) {
	id := aws.ToString(keyID)
	if i := strings.Index(id, ":alias/"); i >= 0 {
		id = id[i+1:]
	}
	arn := id
	switch {
	case strings.HasPrefix(id, "alias/"):
		arn = f.aliases[id]
	case !strings.HasPrefix(id, "arn:"):
		arn = FakeAWSKeyARN(id)
	}
	if _, ok := f.keys[arn]; !ok {
		return "", &types.NotFoundException{Message: aws.String("fake kms: no key " + aws.ToString(keyID))}
	}
	return arn, nil
}

// usable refuses a disabled key and one pending deletion. Called with mu
// held.
func (f *FakeAWSKMSAPI) usable(arn string) error {
	if f.disabled[arn] {
		return &types.DisabledException{Message: aws.String("fake kms: key disabled")}
	}
	if f.pending[arn] {
		return &types.KMSInvalidStateException{Message: aws.String("fake kms: key pending deletion")}
	}
	return nil
}

// Encrypt implements kmsAPI.
func (f *FakeAWSKMSAPI) Encrypt(_ context.Context, in *kms.EncryptInput, _ ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	arn, err := f.lookup(in.KeyId)
	if err == nil {
		err = f.usable(arn)
	}
	if err != nil {
		return nil, err
	}
	gcm := f.keys[arn]
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	blob := append([]byte(fakeKMSBlob+arn+"\x00"), nonce...)
	blob = gcm.Seal(blob, nonce, in.Plaintext, EncryptionContextAAD(in.EncryptionContext))
	return &kms.EncryptOutput{CiphertextBlob: blob, KeyId: aws.String(arn)}, nil
}

// Decrypt implements kmsAPI.
func (f *FakeAWSKMSAPI) Decrypt(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Decrypts++
	invalid := &types.InvalidCiphertextException{Message: aws.String("fake kms: not a ciphertext of this key store")}
	rest, ok := bytes.CutPrefix(in.CiphertextBlob, []byte(fakeKMSBlob))
	end := bytes.IndexByte(rest, 0)
	if !ok || end < 0 {
		return nil, invalid
	}
	under := string(rest[:end])
	gcm, ok := f.keys[under]
	if !ok {
		return nil, invalid
	}
	if in.KeyId != nil {
		arn, err := f.lookup(in.KeyId)
		if err != nil {
			return nil, err
		}
		if arn != under {
			return nil, &types.IncorrectKeyException{Message: aws.String("fake kms: the ciphertext is under another key")}
		}
	}
	if err := f.usable(under); err != nil {
		return nil, err
	}
	body := rest[end+1:]
	if len(body) < gcm.NonceSize() {
		return nil, invalid
	}
	plain, err := gcm.Open(nil, body[:gcm.NonceSize()], body[gcm.NonceSize():], EncryptionContextAAD(in.EncryptionContext))
	if err != nil {
		return nil, invalid
	}
	return &kms.DecryptOutput{Plaintext: plain, KeyId: aws.String(under)}, nil
}

// DescribeKey implements kmsAPI. It answers for a disabled key too.
func (f *FakeAWSKMSAPI) DescribeKey(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	arn, err := f.lookup(in.KeyId)
	if err != nil {
		return nil, err
	}
	state := types.KeyStateEnabled
	if f.disabled[arn] {
		state = types.KeyStateDisabled
	}
	if f.pending[arn] {
		state = types.KeyStatePendingDeletion
	}
	return &kms.DescribeKeyOutput{KeyMetadata: &types.KeyMetadata{Arn: aws.String(arn), KeyId: aws.String(arn[strings.LastIndex(arn, "/")+1:]), KeyState: state}}, nil
}
