package backupcrypt

import (
	"bytes"
	"reflect"
	"slices"
	"testing"

	"filippo.io/age"
)

// The KMS contract (#2744). The servers call kms:Encrypt, and whoever
// opens a backup calls kms:Decrypt. Nothing else is called. Each call
// carries an encryption context of exactly three keys: aerolvm-purpose,
// aerolvm-cell and aerolvm-archive. An operator's key policy may allow
// only these calls, and only with this context (the docs' key policy
// conditions on kms:EncryptionContext:aerolvm-purpose). One more call or
// one more context key could then fail every backup of every cell under
// that policy, or every restore, with nothing in this package's own tests
// to say so. So any change to either is a change to that contract, and
// must change this test, the docs' key policy and the release notes with
// it.

// kmsContextKeys are the encryption context's keys, and its only ones.
var kmsContextKeys = []string{"aerolvm-archive", "aerolvm-cell", "aerolvm-purpose"}

func TestKMSCallContract(t *testing.T) {
	// The client this package can reach: KMSAPI holds Encrypt and Decrypt
	// alone, so the real AWS client is never asked anything else.
	api := reflect.TypeFor[KMSAPI]()
	var methods []string
	for i := range api.NumMethod() {
		methods = append(methods, api.Method(i).Name)
	}
	if !slices.Equal(methods, []string{"Decrypt", "Encrypt"}) {
		t.Fatalf("KMSAPI has %v; the KMS contract is Encrypt and Decrypt only", methods)
	}

	// A backup for the KMS key, written and opened: one Encrypt, one
	// Decrypt, and no other call.
	k, arn := newTestKMS(t)
	plain := gzipped(t, bytes.Repeat([]byte("state "), 1000))
	sealed := seal(t, parse(t, "operator=awskms:"+arn), cellA, plain)
	r, _, err := Open(bytes.NewReader(sealed), []age.Identity{kmsIdentity(t, arn)})
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, r); !bytes.Equal(got, plain) {
		t.Fatal("the backup did not open to the bytes that went in")
	}
	if e, d, o := k.encrypts.Load(), k.decrypts.Load(), k.others.Load(); e != 1 || d != 1 || o != 0 {
		t.Fatalf("KMS calls: %d Encrypt, %d Decrypt, %d other; want 1, 1 and 0", e, d, o)
	}

	enc := k.last.EncryptionContext
	if len(enc) != len(kmsContextKeys) || !slices.Equal(sortedKeys(enc), kmsContextKeys) {
		t.Fatalf("Encrypt's encryption context has %d keys %v; want exactly %v", len(enc), sortedKeys(enc), kmsContextKeys)
	}
	dec := k.lastDecrypt.Load()
	if dec == nil {
		t.Fatal("no Decrypt was seen")
	}
	if len(dec.EncryptionContext) != len(kmsContextKeys) || !slices.Equal(sortedKeys(dec.EncryptionContext), kmsContextKeys) {
		t.Fatalf("Decrypt's encryption context has %d keys %v; want exactly %v", len(dec.EncryptionContext), sortedKeys(dec.EncryptionContext), kmsContextKeys)
	}
	if !reflect.DeepEqual(enc, dec.EncryptionContext) {
		t.Fatalf("Decrypt's context %v is not Encrypt's %v", dec.EncryptionContext, enc)
	}
	if enc["aerolvm-purpose"] != "backup-file-key" || enc["aerolvm-cell"] != cellA || len(enc["aerolvm-archive"]) != 32 {
		t.Fatalf("Encrypt's context values: %v", enc)
	}
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
