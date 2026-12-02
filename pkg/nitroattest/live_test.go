package nitroattest

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"
)

// The documents in testdata are real: what /dev/nsm answered in two
// confidential Nitro Sandboxes on an m7i.xlarge on 2026-12-02 (the live
// check m3-eif-1202, plans/security-gaps-m1-m4.md §5.4), base64 as the
// guest init sent them (the NSM's answer, around the document):
//
//   - confidential-sandbox.nsm.b64: sandbox sb-35463c6a0e685da9's boot
//     through sandboxd, booting the measured guest pinned in
//     packaging/guest-initrd/nitro.env at the time (PCR0 a8b211b8…), with
//     alpine pinned by digest, no owner (an operator's create);
//   - debug-mode.nsm.b64: the same guest started with debug_mode: true,
//     whose PCR0, PCR1 and PCR2 are all zeros.
//
// They are checked here exactly as a confidential boot checks them, with
// AWS's real root, at their own timestamps, so these tests need no
// network and never expire.

// liveDoc is a testdata document: the document out of the NSM's answer.
func liveDoc(t testing.TB, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := FromNSMAnswer(answer)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// measured is a PCR extended once with text from zero: SHA-384(48 zero
// bytes || SHA-384(text)), the measured guest's recipe for PCR16-18.
func measured(text string) []byte {
	inner := sha512.Sum384([]byte(text))
	outer := sha512.Sum384(append(make([]byte, 48), inner[:]...))
	return outer[:]
}

// The live sandbox's boot: what sandboxd sent and expected.
const (
	liveNonce = "00d953672de4583abf9911a6c34652124d80d519ee0b22f1aee1385158b03281"
	liveMilli = 1796200195814 // the document's timestamp, 2026-12-02T08:29:55.814Z
	livePCR0  = "a8b211b849ecacd47cd478ef174115e1bba8ec9571a11d8f9efaf9703221302e8b1b599a20d03008bb054af88e920cdf"
	livePCR1  = "1ee1b214b5217f777215f16454044d37d772e232a1c79d6d0ec4fa19078b555b4c2fbca19e1e9f03110747963aa1a106"
	livePCR2  = "21b9efbc184807662e966d34f390821309eeac6802309798826296bf3e8bec7c10edb30948c90ba67310f7b964fc500a"
	livePCR6  = "7b73c50d3025c4c24ed75a9fe087d226e83324e2d9b1a858e449ca7d04fde8fcac6b8b8c71b7d3d9a8a860c07aaf4f0a"
)

func liveWant(t *testing.T) Want {
	t.Helper()
	at := time.UnixMilli(liveMilli)
	return Want{
		Nonce: mustHex(t, liveNonce),
		PCRs: map[int][]byte{
			0:  mustHex(t, livePCR0),
			1:  mustHex(t, livePCR1),
			2:  mustHex(t, livePCR2),
			6:  mustHex(t, livePCR6),
			16: measured("aerolvm-image/1 disk=host-built digest=sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"),
			17: measured("aerolvm-profile/1 name=open"),
			18: measured("aerolvm-sandbox/1 id=sb-35463c6a0e685da9 owner="),
		},
		// The request went out a moment before and the answer came 4 ms
		// after, as on the machine.
		NotBefore: at.Add(-50 * time.Millisecond).Add(-MaxClockSkew),
		NotAfter:  at.Add(4 * time.Millisecond).Add(MaxClockSkew),
	}
}

// A real confidential sandbox's document passes every check against AWS's
// real root: the pinned fingerprint is the one AWS's documents chain to.
func TestVerifyLiveDocument(t *testing.T) {
	d, err := Verify(liveDoc(t, "confidential-sandbox.nsm.b64"), liveWant(t))
	if err != nil {
		t.Fatalf("Verify = %v", err)
	}
	if d.ModuleID != "i-0464de6155b5e6c54-enc01a235dfe25d02a8" || d.Digest != "SHA384" || d.Timestamp.UnixMilli() != liveMilli ||
		d.PCR(0) != livePCR0 || len(d.CABundle) != 4 || hex.EncodeToString(d.Nonce) != liveNonce {
		t.Fatalf("document %+v", d)
	}
	if d.PCR(18) != hex.EncodeToString(measured("aerolvm-sandbox/1 id=sb-35463c6a0e685da9 owner=")) {
		t.Fatalf("PCR18 = %s", d.PCR(18))
	}
	if d.PublicKey != nil || d.UserData != nil {
		t.Fatalf("the request carried no public key or user data: %x %x", d.PublicKey, d.UserData)
	}
}

// Each way a real document can fail its caller's expectations, and a
// tampered one.
func TestVerifyLiveDocumentRefusals(t *testing.T) {
	doc := liveDoc(t, "confidential-sandbox.nsm.b64")
	for _, tc := range []struct {
		name  string
		doc   func([]byte) []byte
		want  func(*Want)
		check Check
	}{
		{name: "another nonce", want: func(w *Want) { w.Nonce = bytes.Repeat([]byte{1}, 32) }, check: CheckNonce},
		{name: "made before the request", want: func(w *Want) {
			w.NotBefore = time.UnixMilli(liveMilli).Add(time.Second)
			w.NotAfter = w.NotBefore.Add(time.Minute)
		}, check: CheckTimestamp},
		{name: "made after the answer (played back later)", want: func(w *Want) {
			w.NotAfter = time.UnixMilli(liveMilli).Add(-time.Millisecond)
			w.NotBefore = w.NotAfter.Add(-time.Minute)
		}, check: CheckTimestamp},
		{name: "another sandbox's PCR18", want: func(w *Want) {
			w.PCRs[18] = measured("aerolvm-sandbox/1 id=sb-other owner=")
		}, check: CheckPCR},
		{name: "another image's PCR16", want: func(w *Want) {
			w.PCRs[16] = measured("aerolvm-image/1 disk=host-built digest=none")
		}, check: CheckPCR},
		{name: "another guest's PCR0", want: func(w *Want) { w.PCRs[0] = bytes.Repeat([]byte{7}, 48) }, check: CheckPCR},
		{name: "a PCR the document does not have", want: func(w *Want) { w.PCRs[20] = bytes.Repeat([]byte{7}, 48) }, check: CheckPCR},
		{name: "another root", want: func(w *Want) { w.RootSHA256 = strings.Repeat("ab", 32) }, check: CheckRoot},
		{name: "a byte of the payload changed", doc: func(d []byte) []byte {
			i := bytes.Index(d, []byte("i-0464de6155b5e6c54-enc"))
			d[i] = 'j'
			return d
		}, check: CheckSignature},
		{name: "a byte of the signature changed", doc: func(d []byte) []byte {
			d[len(d)-1] ^= 1
			return d
		}, check: CheckSignature},
		{name: "cut short", doc: func(d []byte) []byte { return d[:len(d)-10] }, check: CheckMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, w := append([]byte(nil), doc...), liveWant(t)
			if tc.doc != nil {
				d = tc.doc(d)
			}
			if tc.want != nil {
				tc.want(&w)
			}
			got, err := Verify(d, w)
			if CheckOf(err) != tc.check {
				t.Fatalf("Verify = %v, want check %q", err, tc.check)
			}
			// Past the payload, the document comes back as read.
			if tc.check != CheckMalformed && (got == nil || got.ModuleID == "") {
				t.Fatalf("no document with the refusal: %+v", got)
			}
		})
	}
}

// A real debug-mode document is signed and chained like any other, with
// PCR0-2 of all zeros: refused for that, even with its own nonce and time.
func TestVerifyLiveDebugModeDocument(t *testing.T) {
	doc := liveDoc(t, "debug-mode.nsm.b64")
	at := time.UnixMilli(1796199961232)
	_, err := Verify(doc, Want{
		Nonce:     mustHex(t, "8da513eb6bd5714b5e9935c80a4f871a6cfb2095f8bb7371b4a77ff4b9bd0727"),
		PCRs:      map[int][]byte{0: mustHex(t, livePCR0)},
		NotBefore: at.Add(-MaxClockSkew), NotAfter: at.Add(MaxClockSkew),
	})
	if CheckOf(err) != CheckDebugMode {
		t.Fatalf("Verify = %v, want %q", err, CheckDebugMode)
	}
}

// BenchmarkVerifyLiveDocument is the check's cost on a confidential boot:
// one real document, four certificates and the signature, all P-384.
func BenchmarkVerifyLiveDocument(b *testing.B) {
	doc := liveDoc(b, "confidential-sandbox.nsm.b64")
	at := time.UnixMilli(liveMilli)
	want := Want{
		Nonce:     hexOrPanic(liveNonce),
		PCRs:      map[int][]byte{0: hexOrPanic(livePCR0)},
		NotBefore: at.Add(-MaxClockSkew), NotAfter: at.Add(MaxClockSkew),
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Verify(doc, want); err != nil {
			b.Fatal(err)
		}
	}
}

func hexOrPanic(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
