package backupcrypt

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"filippo.io/age"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/aerol-ai/microvm/pkg/backupwire"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

const (
	testKeyID  = "1234abcd-12ab-34cd-56ef-1234567890ab"
	otherKeyID = "5678abcd-12ab-34cd-56ef-1234567890ab"
	cellA      = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cellB      = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// testKMS is the repo's offline KMS (it checks the key and the encryption
// context as AWS does), with call counts and an Encrypt that can fail.
// It counts any call but Encrypt and Decrypt as other: the KMS contract
// (TestKMSCallContract) allows none.
type testKMS struct {
	*secrets.FakeAWSKMSAPI
	encErr      error
	encrypts    atomic.Int32
	decrypts    atomic.Int32
	others      atomic.Int32
	last        *kms.EncryptInput
	lastDecrypt atomic.Pointer[kms.DecryptInput]
}

func (k *testKMS) Encrypt(ctx context.Context, in *kms.EncryptInput, o ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	k.encrypts.Add(1)
	k.last = in
	if k.encErr != nil {
		return nil, k.encErr
	}
	asked := *in
	asked.KeyId = fakeKeyID(in.KeyId)
	return k.FakeAWSKMSAPI.Encrypt(ctx, &asked, o...)
}

func (k *testKMS) Decrypt(ctx context.Context, in *kms.DecryptInput, o ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	k.decrypts.Add(1)
	k.lastDecrypt.Store(in)
	asked := *in
	asked.KeyId = fakeKeyID(in.KeyId)
	return k.FakeAWSKMSAPI.Decrypt(ctx, &asked, o...)
}

// DescribeKey is the one other call the offline KMS answers. Without this
// method the embedded fake would answer it unseen: code that reaches the
// client through a wider interface than KMSAPI could call it, and the
// contract test would pass. So it is counted, then answered.
func (k *testKMS) DescribeKey(ctx context.Context, in *kms.DescribeKeyInput, o ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	k.others.Add(1)
	return k.FakeAWSKMSAPI.DescribeKey(ctx, in, o...)
}

// fakeKeyID is the key id at the end of a key ARN: the offline KMS names
// its keys with an ARN of its own (secrets.FakeAWSKeyARN), and takes the
// bare id for it.
func fakeKeyID(arn *string) *string {
	s := aws.ToString(arn)
	if i := strings.LastIndex(s, ":key/"); i >= 0 {
		s = s[i+len(":key/"):]
	}
	return aws.String(s)
}

// newTestKMS is an offline KMS with the keys testKeyID and otherKeyID,
// used by every KMS key made until the test ends. It returns the first
// key's ARN, as an operator names it.
func newTestKMS(t testing.TB) (*testKMS, string) {
	t.Helper()
	k := &testKMS{FakeAWSKMSAPI: secrets.NewFakeAWSKMSAPI()}
	k.AddKey(testKeyID)
	k.AddKey(otherKeyID)
	t.Cleanup(SetKMSForTest(k))
	return k, "arn:aws:kms:eu-west-1:111122223333:key/" + testKeyID
}

func newHybrid(t testing.TB) *age.HybridIdentity {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func newX25519(t testing.TB) *age.X25519Identity {
	t.Helper()
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // the classic kind is tested on purpose
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func gzipped(t testing.TB, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func seal(t testing.TB, rs []Recipient, cell string, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := Encrypt(context.Background(), &buf, rs, cell)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func parse(t testing.TB, s string) []Recipient {
	t.Helper()
	rs, err := ParseRecipients(s)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func kmsIdentity(t testing.TB, arn string) *KMSIdentity {
	t.Helper()
	id, err := NewKMSIdentity(context.Background(), arn)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func readAll(t *testing.T, r io.Reader) []byte {
	t.Helper()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// stanzaTypes lists the stanza types of an age header.
func stanzaTypes(sealed []byte) []string {
	hdr := sealed[:bytes.Index(sealed, []byte("\n---"))]
	var out []string
	for _, l := range strings.Split(string(hdr), "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "->" {
			out = append(out, f[1])
		}
	}
	return out
}

// Either recipient's key opens the archive alone, for both kinds of
// customer key, and for an operator-only cell. The KMS stanza takes the
// post-quantum label beside a post-quantum key or alone, and none beside
// X25519: age writes the file only when the labels agree.
func TestEachRecipientOpensAlone(t *testing.T) {
	k, arn := newTestKMS(t)
	hybrid, classic := newHybrid(t), newX25519(t)
	plain := gzipped(t, bytes.Repeat([]byte("state "), 50000)) // several 64 KiB chunks
	for _, tc := range []struct {
		name    string
		value   string
		opens   map[string]age.Identity
		stanzas string
	}{
		{name: "post-quantum customer", value: "customer=" + hybrid.Recipient().String() + ",operator=awskms:" + arn,
			opens: map[string]age.Identity{"customer": hybrid}, stanzas: "mlkem768x25519," + KMSStanzaType},
		{name: "X25519 customer", value: "customer=" + classic.Recipient().String() + ",operator=awskms:" + arn,
			opens: map[string]age.Identity{"customer": classic}, stanzas: "X25519," + KMSStanzaType},
		{name: "operator only", value: "operator=awskms:" + arn, opens: map[string]age.Identity{}, stanzas: KMSStanzaType},
		{name: "customer only", value: "customer=" + hybrid.Recipient().String(), opens: map[string]age.Identity{"customer": hybrid}, stanzas: "mlkem768x25519"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs := parse(t, tc.value)
			sealed := seal(t, rs, cellA, plain)
			if !bytes.HasPrefix(sealed, []byte(ageMagic)) || bytes.Contains(sealed, plain[:64]) {
				t.Fatal("not an age file, or it holds the plain bytes")
			}
			if got := strings.Join(stanzaTypes(sealed), ","); got != tc.stanzas {
				t.Fatalf("stanzas %s, want %s", got, tc.stanzas)
			}
			if strings.Contains(tc.value, "awskms:") {
				tc.opens["operator"] = kmsIdentity(t, arn)
			}
			for who, id := range tc.opens {
				r, format, err := Open(bytes.NewReader(sealed), []age.Identity{id})
				if err != nil || format != FormatAge {
					t.Fatalf("%s: %q, %v", who, format, err)
				}
				if got := readAll(t, r); !bytes.Equal(got, plain) {
					t.Fatalf("%s opened %d bytes that are not the %d that went in", who, len(got), len(plain))
				}
			}
		})
	}
	// What the server asked KMS: the key by its ARN, with the context and
	// no other key in it (TestKMSCallContract).
	if *k.last.KeyId != arn || len(k.last.EncryptionContext) != 3 || k.last.EncryptionContext["aerolvm-cell"] != cellA || len(k.last.EncryptionContext["aerolvm-archive"]) != 32 ||
		k.last.EncryptionContext["aerolvm-purpose"] != "backup-file-key" || len(k.last.Plaintext) != fileKeySize {
		t.Fatalf("KMS Encrypt with %s, context %v", *k.last.KeyId, k.last.EncryptionContext)
	}
}

// A wrapped file key opens only in its own archive of its own cell: KMS
// checks the context, and a stanza lifted whole into another archive
// gives a file key that archive's header refuses.
func TestWrappedKeyIsBoundToItsArchive(t *testing.T) {
	_, arn := newTestKMS(t)
	rs := parse(t, "operator=awskms:"+arn)
	kr, err := newKMSRecipient(context.Background(), rs[0].kms, cellA, true)
	if err != nil {
		t.Fatal(err)
	}
	stanzas, err := kr.Wrap(bytes.Repeat([]byte{7}, fileKeySize))
	if err != nil {
		t.Fatal(err)
	}
	g := stanzas[0]
	id := kmsIdentity(t, arn)
	if key, err := id.Unwrap([]*age.Stanza{g}); err != nil || !bytes.Equal(key, bytes.Repeat([]byte{7}, fileKeySize)) {
		t.Fatalf("the stanza as written: %x, %v", key, err)
	}
	moved := *g
	moved.Args = []string{g.Args[0], cellB, g.Args[2]}
	if _, err := id.Unwrap([]*age.Stanza{&moved}); err == nil || !strings.Contains(err.Error(), "KMS Decrypt") {
		t.Fatalf("a wrapped key moved to another cell: %v", err)
	}
	moved.Args = []string{g.Args[0], cellA, strings.Repeat("0", 32)}
	if _, err := id.Unwrap([]*age.Stanza{&moved}); err == nil || !strings.Contains(err.Error(), "KMS Decrypt") {
		t.Fatalf("a wrapped key moved to another archive id: %v", err)
	}
	lifted := seal(t, []Recipient{{Name: "operator", r: replay{g}}}, cellA, gzipped(t, []byte("another archive")))
	if _, _, err := Open(bytes.NewReader(lifted), []age.Identity{id}); err == nil || errors.Is(err, ErrWrongIdentity) {
		t.Fatalf("an archive with a lifted wrapped key: %v", err)
	}
}

// replay is a recipient that writes a stanza taken from another archive.
type replay struct{ s *age.Stanza }

func (r replay) Wrap([]byte) ([]*age.Stanza, error) { return []*age.Stanza{r.s}, nil }

// A plain archive, as every backup was before #2667, opens with no key.
func TestOpenPlainArchive(t *testing.T) {
	plain := gzipped(t, []byte("MANIFEST"))
	r, format, err := Open(bytes.NewReader(plain), nil)
	if err != nil || format != FormatPlain {
		t.Fatalf("Open = %q, %v; want %q", format, err, FormatPlain)
	}
	if got := readAll(t, r); !bytes.Equal(got, plain) {
		t.Fatal("a plain archive came out changed")
	}
}

func TestOpenRefuses(t *testing.T) {
	k, arn := newTestKMS(t)
	cust := newHybrid(t)
	sealed := seal(t, parse(t, "customer="+cust.Recipient().String()+",operator=awskms:"+arn), cellA, gzipped(t, []byte("x")))
	otherARN := strings.Replace(arn, testKeyID, otherKeyID, 1)
	for _, tc := range []struct {
		name    string
		in      []byte
		ids     []age.Identity
		want    error
		text    string
		disable bool
		decrypt int32
	}{
		{name: "no key", in: sealed, want: ErrNoIdentity},
		{name: "another post-quantum key", in: sealed, ids: []age.Identity{newHybrid(t)}, want: ErrWrongIdentity},
		{name: "a KMS key the archive does not name", in: sealed, ids: []age.Identity{kmsIdentity(t, otherARN)}, want: ErrWrongIdentity},
		{name: "KMS refuses", in: sealed, ids: []age.Identity{kmsIdentity(t, arn)}, text: "KMS Decrypt with " + arn, disable: true, decrypt: 1},
		{name: "random bytes", in: []byte("PK\x03\x04 not a backup"), ids: []age.Identity{cust}, want: ErrNotBackup},
		{name: "empty", in: nil, want: ErrNotBackup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k.Disable(testKeyID, tc.disable)
			before := k.decrypts.Load()
			_, _, err := Open(bytes.NewReader(tc.in), tc.ids)
			switch {
			case err == nil:
				t.Fatal("opened")
			case tc.want != nil && !errors.Is(err, tc.want):
				t.Fatalf("err = %v, want %v", err, tc.want)
			case tc.text != "" && !strings.Contains(err.Error(), tc.text):
				t.Fatalf("err = %v, want it to say %q", err, tc.text)
			}
			if n := k.decrypts.Load() - before; n != tc.decrypt {
				t.Fatalf("KMS Decrypt %d times, want %d", n, tc.decrypt)
			}
		})
	}
}

// Fail closed: a KMS Encrypt that fails, a node with no cluster id, or no
// AWS config fails the backup. It never goes on plain, or for the customer
// alone.
func TestEncryptFailsClosed(t *testing.T) {
	k, arn := newTestKMS(t)
	cust := newHybrid(t)
	rs := parse(t, "customer="+cust.Recipient().String()+",operator=awskms:"+arn)
	k.encErr = errors.New("AccessDeniedException")
	if _, err := Encrypt(context.Background(), io.Discard, rs, cellA); err == nil || !strings.Contains(err.Error(), "AccessDeniedException") {
		t.Fatalf("KMS Encrypt failed: %v", err)
	}
	k.encErr = nil
	if _, err := Encrypt(context.Background(), io.Discard, rs, ""); err == nil || !strings.Contains(err.Error(), "no cluster id") {
		t.Fatalf("no cluster id: %v", err)
	}
	if _, err := Encrypt(context.Background(), io.Discard, nil, cellA); err == nil {
		t.Fatal("no recipients")
	}
	if _, err := Encrypt(context.Background(), io.Discard, []Recipient{{Name: "made-by-hand"}}, cellA); err == nil || !strings.Contains(err.Error(), "has no key") {
		t.Fatalf("a Recipient with no key: %v", err)
	}
	load := loadAWSConfig
	t.Cleanup(func() { loadAWSConfig = load })
	loadAWSConfig = func(context.Context, string) (aws.Config, error) { return aws.Config{}, errors.New("no config") }
	rs = parse(t, "operator=awskms:"+arn) // a new key: its client is made now
	if _, err := Encrypt(context.Background(), io.Discard, rs, cellA); err == nil || !strings.Contains(err.Error(), "no config") {
		t.Fatalf("no AWS config: %v", err)
	}
	s := &age.Stanza{Type: KMSStanzaType, Args: []string{testKeyID, cellA, strings.Repeat("a", 32)}, Body: []byte("x")}
	if _, err := kmsIdentity(t, arn).Unwrap([]*age.Stanza{s}); err == nil || !strings.Contains(err.Error(), "no config") {
		t.Fatalf("opening with no AWS config: %v", err)
	}
	// A load that failed is tried again at the next backup.
	loadAWSConfig = load
	if _, err := Encrypt(context.Background(), io.Discard, rs, cellA); err != nil {
		t.Fatalf("the next backup, with the AWS config back: %v", err)
	}
}

// KMS answers that do not fit are refused.
func TestKMSAnswersOutOfShape(t *testing.T) {
	const arn = "arn:aws:kms:eu-west-1:111122223333:key/" + testKeyID
	t.Cleanup(SetKMSForTest(oddKMS{}))
	if _, err := Encrypt(context.Background(), io.Discard, parse(t, "operator=awskms:"+arn), cellA); err == nil || !strings.Contains(err.Error(), "0-byte ciphertext") {
		t.Fatalf("an empty ciphertext: %v", err)
	}
	s := &age.Stanza{Type: KMSStanzaType, Args: []string{testKeyID, cellA, strings.Repeat("a", 32)}, Body: []byte("x")}
	if _, err := kmsIdentity(t, arn).Unwrap([]*age.Stanza{s}); !errors.Is(err, errBadStanza) {
		t.Fatalf("a 3-byte file key: %v", err)
	}
}

// oddKMS answers with an empty ciphertext and a short plaintext.
type oddKMS struct{}

func (oddKMS) Encrypt(context.Context, *kms.EncryptInput, ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	return &kms.EncryptOutput{}, nil
}

func (oddKMS) Decrypt(context.Context, *kms.DecryptInput, ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	return &kms.DecryptOutput{Plaintext: []byte("abc")}, nil
}

// A cut or changed archive never yields other bytes: the header fails to
// open, or the read fails before the end.
func TestCutOrChangedArchive(t *testing.T) {
	cust := newHybrid(t)
	plain := gzipped(t, bytes.Repeat([]byte("raft "), 40000))
	sealed := seal(t, parse(t, "customer="+cust.Recipient().String()), cellA, plain)
	hdrEnd := bytes.Index(sealed, []byte("\n---")) + 1
	open := func(b []byte) error {
		r, _, err := Open(bytes.NewReader(b), []age.Identity{cust})
		if err != nil {
			return err
		}
		got, err := io.ReadAll(r)
		if err == nil && !bytes.Equal(got, plain) {
			t.Fatal("a damaged archive opened to other bytes with no error")
		}
		return err
	}
	for name, b := range map[string][]byte{
		"cut in the header":     sealed[:hdrEnd/2],
		"cut after the header":  sealed[:hdrEnd+10],
		"cut in the payload":    sealed[:len(sealed)/2],
		"last byte missing":     sealed[:len(sealed)-1],
		"one byte extra":        append(append([]byte{}, sealed...), 0),
		"payload byte changed":  flip(sealed, len(sealed)-100),
		"header MAC changed":    flip(sealed, hdrEnd+8),
		"a stanza body changed": flip(sealed, hdrEnd-60),
	} {
		t.Run(name, func(t *testing.T) {
			if err := open(b); err == nil {
				t.Fatal("a damaged archive opened")
			}
		})
	}
}

func flip(b []byte, i int) []byte {
	c := append([]byte{}, b...)
	c[i] ^= 0x01
	return c
}

// Every check of a KMS stanza comes before the call: a malformed stanza
// that names the key costs no KMS call and is an error, not a skip.
func TestKMSStanzaChecks(t *testing.T) {
	k, arn := newTestKMS(t)
	rs := parse(t, "operator=awskms:"+arn)
	kr, err := newKMSRecipient(context.Background(), rs[0].kms, cellA, true)
	if err != nil {
		t.Fatal(err)
	}
	good, labels, err := kr.WrapWithLabels(make([]byte, fileKeySize))
	if err != nil {
		t.Fatal(err)
	}
	g := *good[0]
	if g.Type != KMSStanzaType || len(g.Args) != 3 || g.Args[0] != testKeyID || g.Args[1] != cellA || !archiveShape.MatchString(g.Args[2]) || len(labels) != 1 {
		t.Fatalf("stanza %s %v, labels %v: not the documented layout", g.Type, g.Args, labels)
	}
	with := func(f func(s *age.Stanza)) *age.Stanza {
		s := g
		s.Args = append([]string{}, g.Args...)
		s.Body = append([]byte{}, g.Body...)
		f(&s)
		return &s
	}
	for _, tc := range []struct {
		name  string
		s     *age.Stanza
		skip  bool // not this key's stanza: ErrIncorrectIdentity, no call
		calls int32
		err   string
	}{
		{name: "another type", s: with(func(s *age.Stanza) { s.Type = "X25519" }), skip: true},
		{name: "another key id", s: with(func(s *age.Stanza) { s.Args[0] = otherKeyID }), skip: true},
		{name: "no args", s: with(func(s *age.Stanza) { s.Args = nil }), skip: true},
		{name: "no archive id", s: with(func(s *age.Stanza) { s.Args = s.Args[:2] }), err: "malformed"},
		{name: "an extra arg", s: with(func(s *age.Stanza) { s.Args = append(s.Args, "x") }), err: "malformed"},
		{name: "a cell that is not a cluster id", s: with(func(s *age.Stanza) { s.Args[1] = "cell-a" }), err: "malformed"},
		{name: "an archive id that is not hex", s: with(func(s *age.Stanza) { s.Args[2] = strings.Repeat("z", 32) }), err: "malformed"},
		{name: "an archive id cut", s: with(func(s *age.Stanza) { s.Args[2] = s.Args[2][:31] }), err: "malformed"},
		{name: "body empty", s: with(func(s *age.Stanza) { s.Body = nil }), err: "malformed"},
		{name: "body too long", s: with(func(s *age.Stanza) { s.Body = make([]byte, maxWrappedKey+1) }), err: "malformed"},
		{name: "body changed", s: with(func(s *age.Stanza) { s.Body[len(s.Body)-1] ^= 1 }), calls: 1, err: "KMS Decrypt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := k.decrypts.Load()
			_, err := kmsIdentity(t, arn).Unwrap([]*age.Stanza{tc.s})
			if err == nil {
				t.Fatal("unwrapped")
			}
			if got := errors.Is(err, age.ErrIncorrectIdentity); got != tc.skip {
				t.Fatalf("err = %v; ErrIncorrectIdentity %v, want %v", err, got, tc.skip)
			}
			if tc.err != "" && !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("err = %v, want it to say %q", err, tc.err)
			}
			if n := k.decrypts.Load() - before; n != tc.calls {
				t.Fatalf("KMS Decrypt %d times, want %d", n, tc.calls)
			}
		})
	}
}

func TestParseRecipients(t *testing.T) {
	hybrid, classic := newHybrid(t).Recipient().String(), newX25519(t).Recipient().String()
	const arn = "arn:aws:kms:eu-west-1:111122223333:key/" + testKeyID
	others := make([]string, 5)
	for i := range others {
		others[i] = string(rune('a'+i)) + "=" + newHybrid(t).Recipient().String()
	}
	for _, tc := range []struct {
		name, in string
		n        int
		err      string
	}{
		{name: "unset", in: "  "},
		{name: "post-quantum customer and operator", in: "customer=" + hybrid + ",operator=awskms:" + arn, n: 2},
		{name: "X25519 customer and operator", in: "customer=" + classic + ",operator=awskms:" + arn, n: 2},
		{name: "spaces", in: " customer = " + hybrid + " , operator = awskms:" + arn + " ", n: 2},
		{name: "operator alone", in: "operator=awskms:" + arn, n: 1},
		{name: "four", in: strings.Join(others[:4], ","), n: 4},
		{name: "five", in: strings.Join(others, ","), err: "at most 4"},
		{name: "post-quantum beside X25519", in: "customer=" + hybrid + ",old=" + classic, err: "recipient customer is post-quantum and recipient old is a classic X25519 key"},
		{name: "no name", in: hybrid, err: "name=recipient"},
		{name: "upper-case name", in: "Customer=" + hybrid, err: "name=recipient"},
		{name: "empty entry", in: "customer=" + hybrid + ",", err: "name=recipient"},
		{name: "name twice", in: "a=" + hybrid + ",a=awskms:" + arn, err: "named twice"},
		{name: "key twice", in: "a=" + hybrid + ",b=" + hybrid, err: "same key"},
		{name: "bad post-quantum key", in: "customer=age1pq1notakey", err: "not an age post-quantum public key"},
		{name: "bad X25519 key", in: "customer=age1notakey", err: "not an age X25519"},
		{name: "a secret key", in: "customer=" + newHybrid(t).String(), err: "not an age public key"},
		{name: "unknown kind", in: "customer=ssh-ed25519 AAAA", err: "not an age public key"},
		{name: "kms alias", in: "operator=awskms:arn:aws:kms:eu-west-1:111122223333:alias/backup", err: "alias"},
		{name: "not kms", in: "operator=awskms:arn:aws:s3:eu-west-1:111122223333:key/" + testKeyID, err: "not a KMS key ARN"},
		{name: "kms short", in: "operator=awskms:arn:aws", err: "not a KMS key ARN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rs, err := ParseRecipients(tc.in)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want it to say %q", err, tc.err)
				}
				if len(err.Error()) > 400 {
					t.Fatalf("a %d-character error: a key is quoted whole", len(err.Error()))
				}
				return
			}
			if err != nil || len(rs) != tc.n {
				t.Fatalf("got %d recipients, %v; want %d", len(rs), err, tc.n)
			}
		})
	}
	rs := parse(t, "customer="+hybrid+",operator=awskms:"+arn)
	hr, err := age.ParseHybridRecipient(hybrid)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := Describe(rs), "customer="+Fingerprint(hr)+",operator=awskms:"+arn; got != want || !rs[0].PostQuantum || len(Fingerprint(hr)) != len("age1pq-sha256:")+32 {
		t.Fatalf("Describe = %q, want %q", got, want)
	}
}

func TestParseIdentity(t *testing.T) {
	_, arn := newTestKMS(t)
	hybrid, classic := newHybrid(t), newX25519(t)
	dir := t.TempDir()
	write := func(name, s string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for name, tc := range map[string]struct{ secret, value string }{
		"post-quantum": {secret: hybrid.String(), value: "customer=" + hybrid.Recipient().String()},
		"X25519":       {secret: classic.String(), value: "customer=" + classic.Recipient().String()},
	} {
		t.Run(name, func(t *testing.T) {
			keyFile := write(name+".key", "# created by age-keygen\n"+tc.secret+"\n")
			ids, err := ParseIdentity(context.Background(), keyFile)
			if err != nil {
				t.Fatal(err)
			}
			sealed := seal(t, parse(t, tc.value), cellA, gzipped(t, []byte("x")))
			if _, _, err := Open(bytes.NewReader(sealed), ids); err != nil {
				t.Fatalf("the customer's key file: %v", err)
			}
		})
	}
	secret := "AGE-SECRET-KEY-PQ-1NOTAREALKEY"
	for _, tc := range []struct{ name, spec, err string }{
		{name: "missing file", spec: filepath.Join(dir, "none"), err: "no such file"},
		{name: "not a key file", spec: write("bad.txt", secret+"\n"), err: "not a file of age secret keys"},
		{name: "too big", spec: write("big.txt", strings.Repeat("#\n", maxIdentityFile)), err: "over"},
		{name: "kms alias", spec: "awskms:arn:aws:kms:eu-west-1:111122223333:alias/backup", err: "alias"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseIdentity(context.Background(), tc.spec)
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("err = %v, want it to say %q", err, tc.err)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatal("the error quotes the key file")
			}
		})
	}
	ids, err := ParseIdentity(context.Background(), "awskms:"+arn)
	if err != nil {
		t.Fatal(err)
	}
	sealed := seal(t, parse(t, "operator=awskms:"+arn), cellA, gzipped(t, []byte("x")))
	if _, _, err := Open(bytes.NewReader(sealed), ids); err != nil {
		t.Fatalf("the operator's KMS key: %v", err)
	}
}

// A server whose recipients name a KMS key must have AWS credentials at
// start; with customer keys only it needs none, and nothing is loaded.
func TestCheckAWS(t *testing.T) {
	const arn = "arn:aws:kms:eu-west-1:111122223333:key/" + testKeyID
	load := loadAWSConfig
	t.Cleanup(func() { loadAWSConfig = load })
	t.Cleanup(SetCheckAWSWindowForTest(60 * time.Millisecond))
	loaded := 0
	var creds aws.CredentialsProvider = credentials.NewStaticCredentialsProvider("AKIDEXAMPLE", "secret", "")
	var loadErr error
	loadAWSConfig = func(_ context.Context, region string) (aws.Config, error) {
		loaded++
		if region != "eu-west-1" {
			t.Errorf("region %q, want the ARN's", region)
		}
		return aws.Config{Credentials: creds}, loadErr
	}
	if err := CheckAWS(context.Background(), parse(t, "customer="+newHybrid(t).Recipient().String())); err != nil || loaded != 0 {
		t.Fatalf("customer keys only: %v, %d loads", err, loaded)
	}
	op := parse(t, "customer="+newHybrid(t).Recipient().String()+",operator=awskms:"+arn)
	if err := CheckAWS(context.Background(), op); err != nil {
		t.Fatalf("with credentials: %v", err)
	}
	// The Pod Identity agent answers late: the check tries again.
	tries := 0
	creds = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		if tries++; tries < 3 {
			return aws.Credentials{}, errors.New("connection refused")
		}
		return aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret"}, nil
	})
	if err := CheckAWS(context.Background(), op); err != nil || tries != 3 {
		t.Fatalf("credentials on the third try: %v after %d tries", err, tries)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	creds = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return aws.Credentials{}, errors.New("down") })
	if err := CheckAWS(ctx, op); err == nil {
		t.Fatal("a cancelled start waited on")
	}
	for _, tc := range []struct {
		name string
		set  func()
	}{
		{name: "no credentials", set: func() {
			creds = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{}, errors.New("no EC2 IMDS role found")
			})
		}},
		{name: "no provider", set: func() { creds = nil }},
		{name: "no AWS config", set: func() { loadErr = errors.New("bad shared config") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.set()
			err := CheckAWS(context.Background(), op)
			if err == nil || !strings.Contains(err.Error(), "recipient operator is the AWS KMS key "+arn+", and this server has no AWS credentials") {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

// The default AWS config loads for the key's region with no credentials
// anywhere; a call would fail later, CheckAWS earlier.
func TestDefaultAWSConfig(t *testing.T) {
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_PROFILE", "")
	cfg, err := loadAWSConfig(context.Background(), "eu-west-1")
	if err != nil || cfg.Region != "eu-west-1" || newKMSAPI(cfg) == nil {
		t.Fatalf("config %q, %v", cfg.Region, err)
	}
}

// The route's wire names the formats this package writes (pkg/backupwire
// does not import this package, so the operator does not take age).
func TestFormatsMatchTheWire(t *testing.T) {
	if FormatPlain != backupwire.FormatPlain || FormatAge != backupwire.FormatEncrypted {
		t.Fatalf("formats %q %q, wire %q %q", FormatPlain, FormatAge, backupwire.FormatPlain, backupwire.FormatEncrypted)
	}
}

// A read that fails is reported as such, not as a file that is no backup.
func TestOpenReadError(t *testing.T) {
	_, _, err := Open(iotest.ErrReader(errors.New("disk gone")), nil)
	if err == nil || errors.Is(err, ErrNotBackup) || !strings.Contains(err.Error(), "disk gone") {
		t.Fatalf("err = %v", err)
	}
}
