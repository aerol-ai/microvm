package testport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

func TestTCPPipeCarriesBothWaysUntilTheDeadline(t *testing.T) {
	a, b := TCPPipe(t, 300*time.Millisecond)
	for _, tc := range []struct {
		name     string
		from, to io.ReadWriter
	}{
		{"dialed end to accepted end", a, b},
		{"accepted end to dialed end", b, a},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.from.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 4)
			if _, err := io.ReadFull(tc.to, got); err != nil || string(got) != "ping" {
				t.Fatalf("read %q, %v", got, err)
			}
		})
	}
	// Nothing more is sent: the read ends at the deadline, not never.
	if _, err := a.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read with nothing sent = %v, want the deadline", err)
	}
}

// fatalTB records Fatal and stops the caller, as testing does, but without
// failing the real test.
type fatalTB struct {
	testing.TB
	fatal []any
}

type stopped struct{}

func (f *fatalTB) Fatal(args ...any) {
	f.fatal = args
	panic(stopped{})
}

// A dial that cannot finish in d fails the test, at once, instead of
// leaving it waiting on the accept.
func TestTCPPipeFailsTheTestWhenTheDialFails(t *testing.T) {
	f := &fatalTB{TB: t}
	func() {
		defer func() {
			if r := recover(); r != nil {
				if _, ok := r.(stopped); !ok {
					panic(r)
				}
			}
		}()
		_, _ = TCPPipe(f, time.Nanosecond)
		t.Fatal("TCPPipe returned ends from a dial with a 1 ns timeout")
	}()
	if len(f.fatal) != 1 {
		t.Fatalf("Fatal(%v), want the dial's error", f.fatal)
	}
	if err, ok := f.fatal[0].(error); !ok || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("Fatal(%v), want the dial's timeout", f.fatal[0])
	}
}

// The case TCPPipe exists for: the client refuses the server's certificate
// partway through the server's flight. Both handshakes must end, with the
// client's refusal, rather than block writing.
func TestTCPPipeEndsAHandshakeRefusedMidFlight(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "self-signed"},
		DNSNames:     []string{"self-signed.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	a, b := TCPPipe(t, 10*time.Second)
	srvErr := make(chan error, 1)
	go func() {
		srvErr <- tls.Server(b, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}).Handshake()
	}()
	// No roots trust the self-signed certificate: the client refuses it.
	err = tls.Client(a, &tls.Config{ServerName: "self-signed.test", RootCAs: x509.NewCertPool()}).Handshake()
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("client handshake = %v, want a certificate refusal", err)
	}
	if err := <-srvErr; err == nil {
		t.Fatal("the server's handshake ended without the client's refusal")
	}
}
