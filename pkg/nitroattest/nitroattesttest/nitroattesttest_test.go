package nitroattesttest_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/nitroattest"
	nat "github.com/aerol-ai/microvm/pkg/nitroattest/nitroattesttest"
)

// A document the test CA signs passes the real checker when the checker
// pins the test root, and only then.
func TestSignedDocumentVerifies(t *testing.T) {
	at := time.Date(2026, 12, 2, 8, 30, 0, 0, time.UTC)
	ca := nat.NewCA(t, at.Add(-time.Hour), at.Add(time.Hour))
	pcr0 := bytes.Repeat([]byte{0xa8}, 48)
	doc := ca.Sign(t, nat.Doc{
		Timestamp: at, PCRs: map[int][]byte{0: pcr0, 16: bytes.Repeat([]byte{0x16}, 48)},
		Nonce: []byte("n"), PublicKey: []byte("pk"), UserData: []byte("ud"),
	})
	want := nitroattest.Want{
		Nonce: []byte("n"), PCRs: map[int][]byte{0: pcr0},
		NotBefore: at.Add(-time.Minute), NotAfter: at.Add(time.Minute),
		RootSHA256: ca.RootSHA256(),
	}
	d, err := nitroattest.Verify(doc, want)
	if err != nil {
		t.Fatalf("Verify = %v", err)
	}
	if d.ModuleID != "i-test-enc0" || d.Digest != "SHA384" || string(d.PublicKey) != "pk" || string(d.UserData) != "ud" {
		t.Fatalf("document %+v", d)
	}
	want.RootSHA256 = ""
	if _, err := nitroattest.Verify(doc, want); nitroattest.CheckOf(err) != nitroattest.CheckRoot {
		t.Fatalf("a test document passed against AWS's root: %v", err)
	}
	got, err := nitroattest.FromNSMAnswer(nat.NSMAnswer(doc))
	if err != nil || !bytes.Equal(got, doc) {
		t.Fatalf("FromNSMAnswer(NSMAnswer) = %v", err)
	}
	if _, err := nitroattest.FromNSMAnswer(nat.NSMError("InvalidArgument")); nitroattest.CheckOf(err) != nitroattest.CheckNSMError {
		t.Fatalf("FromNSMAnswer(NSMError) = %v", err)
	}
	if ca.InterCert(t).Subject.CommonName != "zonal.test.nitro-enclaves" {
		t.Fatal("InterCert is not the intermediate")
	}
}

func TestEncode(t *testing.T) {
	for _, tc := range []struct {
		v    any
		want []byte
	}{
		{nil, []byte{0xf6}},
		{true, []byte{0xf5}},
		{false, []byte{0xf4}},
		{-35, []byte{0x38, 0x22}},
		{7, []byte{0x07}},
		{uint64(256), []byte{0x19, 0x01, 0x00}},
		{uint64(1 << 16), []byte{0x1a, 0, 1, 0, 0}},
		{uint64(1 << 32), []byte{0x1b, 0, 0, 0, 1, 0, 0, 0, 0}},
		{[]byte{1}, []byte{0x41, 0x01}},
		{"a", []byte{0x61, 'a'}},
		{[]any{uint64(1)}, []byte{0x81, 0x01}},
		{nat.Map{{"k", nil}}, []byte{0xa1, 0x61, 'k', 0xf6}},
		{nat.Tag{Number: 18, Value: []any{}}, []byte{0xd2, 0x80}},
		{nat.Raw{0xbf, 0xff}, []byte{0xbf, 0xff}},
	} {
		if got := nat.Encode(tc.v); !bytes.Equal(got, tc.want) {
			t.Errorf("Encode(%#v) = % x, want % x", tc.v, got, tc.want)
		}
	}
	defer func() {
		if recover() == nil {
			t.Fatal("Encode of an unknown type did not panic")
		}
	}()
	nat.Encode(1.5)
}
