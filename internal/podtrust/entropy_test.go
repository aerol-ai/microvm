package podtrust

import (
	"errors"
	"strings"
	"testing"

	"crypto/x509"
)

// errEntropy refuses every read.
type errEntropy struct{}

func (errEntropy) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

// limitedEntropy serves n reads of more than one byte, then fails. A
// one-byte read is Go's MaybeReadByte hedge and must not spend the budget.
type limitedEntropy struct{ n int }

func (e *limitedEntropy) Read(p []byte) (int, error) {
	if len(p) <= 1 {
		for i := range p {
			p[i] = 1
		}
		return len(p), nil
	}
	if e.n <= 0 {
		return 0, errors.New("no entropy")
	}
	e.n--
	for i := range p {
		p[i] = 1
	}
	return len(p), nil
}

func TestEphemeralCertEntropyFailures(t *testing.T) {
	// Go 1.26 ignores the reader passed to GenerateKey and Sign unless this
	// is set. With it, a failed read is the key, the serial, or the signature.
	t.Setenv("GODEBUG", "cryptocustomrand=1")
	old := randReader
	t.Cleanup(func() { randReader = old })
	pool := x509.NewCertPool()

	randReader = errEntropy{}
	if _, err := ServerConfig(pool, "worker-0"); err == nil || !strings.Contains(err.Error(), "podtrust: key:") {
		t.Fatalf("key failure = %v", err)
	}

	randReader = &limitedEntropy{n: 1}
	if _, err := ServerConfig(pool, "worker-0"); err == nil || !strings.Contains(err.Error(), "podtrust: serial:") {
		t.Fatalf("serial failure = %v", err)
	}

	randReader = &limitedEntropy{n: 2}
	if _, err := ServerConfig(pool, "worker-0"); err == nil || !strings.Contains(err.Error(), "podtrust: certificate:") {
		t.Fatalf("certificate failure = %v", err)
	}
}
