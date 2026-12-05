package envbox

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"
)

// FuzzParseHeader feeds arbitrary bytes to ParseHeader. Cluster placement
// reads the header of a create's sealed env for the env key it names
// (models.CreateSandboxRequest.SealedEnvKeyARN), on every server and also
// inside the FSM's apply, from bytes an owner wrote. So no input may
// panic, every refusal is an ErrBox, and a header it takes is one check
// takes and that encodes back to the box's first bytes.
func FuzzParseHeader(f *testing.F) {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(k.PublicKey())
	if err != nil {
		f.Fatal(err)
	}
	box, err := Seal(rand.Reader, pub, testHeader(), map[string]string{"K": "v"})
	if err != nil {
		f.Fatal(err)
	}
	h, n, err := parseHeader(box)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(box)
	f.Add(box[:n])
	f.Add(h.Encode())
	f.Add([]byte{})
	f.Add([]byte(Version))
	f.Add(append([]byte(Version), 0, 0, 0, 9, 'a'))
	f.Add(append([]byte(Version), 0xff, 0xff, 0xff, 0xff))
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := ParseHeader(b)
		if err != nil {
			if !errors.Is(err, ErrBox) {
				t.Fatalf("ParseHeader = %v, not an ErrBox", err)
			}
			return
		}
		if err := h.check(true); err != nil {
			t.Fatalf("ParseHeader took a header check refuses: %v", err)
		}
		if !bytes.HasPrefix(b, h.Encode()) {
			t.Fatal("the header taken does not encode back to the box's first bytes")
		}
	})
}
