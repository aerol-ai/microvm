package podtrust

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// caCopy is a CA on key, ending at notAfter: the same name and key id
// each time, so two copies are one CA renewed.
func caCopy(t *testing.T, key *ecdsa.PrivateKey, serial int64, notAfter time.Time, isCA bool) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "cell root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		IsCA: isCA, BasicConstraintsValid: true, MaxPathLen: 1,
		KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{4, 2},
	}
	if !isCA {
		tmpl.MaxPathLen = -1
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// writeCA writes the CA file with a time ahead of the last write, so the
// next Pool sees the change.
func writeCA(t *testing.T, path string, raw []byte, step int) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(time.Duration(step) * time.Second)
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
}

// The worker CA file is read again when it changes: a renewal of the
// loaded CA is taken; another CA, or one that is no renewal, is not.
func TestCAFileReloads(t *testing.T) {
	key := ecKey(t)
	path := filepath.Join(t.TempDir(), WorkerCAFile)
	old := caCopy(t, key, 1, time.Now().Add(time.Hour), true)
	writeCA(t, path, old, 1)
	f, err := NewCAFile(path, old)
	if err != nil {
		t.Fatal(err)
	}
	boot := f.Pool()
	if f.Pool() != boot {
		t.Fatal("an unchanged file keeps the pool")
	}
	// A read is not a change: the mark holds no access time.
	before, _ := statMark(path)
	if _, err := os.ReadFile(path); err != nil {
		t.Fatal(err)
	}
	if after, _ := statMark(path); after != before {
		t.Fatalf("a read moved the mark: %s → %s", before, after)
	}
	// Another key: refused, and not tried again until the file changes:
	// the refused file's mark is kept, so the next Pool is a stat only.
	writeCA(t, path, caCopy(t, ecKey(t), 2, time.Now().Add(100*time.Hour), true), 2)
	if f.Pool() != boot {
		t.Fatal("a CA on another key was taken")
	}
	if now, _ := statMark(path); f.mark != now {
		t.Fatalf("a refused file is read again at every Pool: mark %q, file %q", f.mark, now)
	}
	// The same bytes again after a refusal: nothing to take.
	writeCA(t, path, old, 3)
	if f.Pool() != boot {
		t.Fatal("the loaded bytes again changed the pool")
	}
	renewed := caCopy(t, key, 3, time.Now().Add(100*time.Hour), true)
	writeCA(t, path, renewed, 4)
	if f.Pool() == boot {
		t.Fatal("the renewed CA was not taken")
	}
	taken := f.Pool()
	writeCA(t, path, []byte("junk"), 5)
	if f.Pool() != taken {
		t.Fatal("a file that is not a CA bundle was taken")
	}
	// The file gone: the pool in force stays.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if f.Pool() != taken {
		t.Fatal("a missing file changed the pool")
	}
}

// A refused file is read again at the same mark only after caFileRetry:
// a renewed copy that starts a little ahead of this clock is refused at
// first and taken once its start has come, with no change to the file.
func TestCAFileRetriesARefusedFile(t *testing.T) {
	key := ecKey(t)
	path := filepath.Join(t.TempDir(), WorkerCAFile)
	old := caCopy(t, key, 1, time.Now().Add(time.Hour), true)
	writeCA(t, path, old, 1)
	f, err := NewCAFile(path, old)
	if err != nil {
		t.Fatal(err)
	}
	boot := f.Pool()
	start := time.Now().Add(10 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "cell root"},
		NotBefore: start, NotAfter: start.Add(100 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1,
		KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{4, 2},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	writeCA(t, path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 2)
	if f.Pool() != boot {
		t.Fatal("a copy ten minutes ahead was taken")
	}
	refused := f.refusedAt
	if refused.IsZero() {
		t.Fatal("the refusal was not kept")
	}
	// Within caFileRetry: not read again (the refusal's time stays).
	f.now = func() time.Time { return refused.Add(caFileRetry / 2) }
	if f.Pool() != boot || !f.refusedAt.Equal(refused) {
		t.Fatal("a refused file was read again before caFileRetry")
	}
	// Past it, and past the copy's start: read again and taken.
	f.now = func() time.Time { return start.Add(time.Minute) }
	if f.Pool() == boot || !f.refusedAt.IsZero() {
		t.Fatal("the copy was not taken once its start had come")
	}
}

// A file whose first content is not a CA bundle, or no path, is trusted
// as given and never read again; a file with no certificate is refused.
func TestNewCAFile(t *testing.T) {
	if _, err := NewCAFile("x", []byte("junk")); err == nil {
		t.Fatal("no certificate: want an error")
	}
	key := ecKey(t)
	leafBundle := caCopy(t, key, 1, time.Now().Add(time.Hour), false)
	path := filepath.Join(t.TempDir(), WorkerCAFile)
	writeCA(t, path, leafBundle, 1)
	f, err := NewCAFile(path, leafBundle)
	if err != nil || f.reloads {
		t.Fatalf("a bundle that is not all CAs: %v, reloads %v", err, f.reloads)
	}
	if f, err := NewCAFile("", caCopy(t, key, 2, time.Now().Add(time.Hour), true)); err != nil || f.reloads {
		t.Fatalf("no path: %v, reloads %v", err, f.reloads)
	}
}

// The adopt listener's config takes the file's pool at each handshake.
func TestServerConfigFile(t *testing.T) {
	if _, err := ServerConfigFile(nil, "w-1"); err == nil {
		t.Fatal("no file: want an error")
	}
	key := ecKey(t)
	path := filepath.Join(t.TempDir(), WorkerCAFile)
	old := caCopy(t, key, 1, time.Now().Add(time.Hour), true)
	writeCA(t, path, old, 1)
	f, err := NewCAFile(path, old)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ServerConfigFile(f, " "); err == nil {
		t.Fatal("no worker: want an error")
	}
	cfg, err := ServerConfigFile(f, "w-1")
	if err != nil {
		t.Fatal(err)
	}
	boot := f.Pool()
	writeCA(t, path, caCopy(t, key, 2, time.Now().Add(100*time.Hour), true), 2)
	got, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatal(err)
	}
	if got.ClientCAs == boot || got.ClientCAs != f.Pool() || got.GetConfigForClient != nil || got.VerifyConnection == nil {
		t.Fatal("the handshake config must carry the renewed pool and keep the worker check")
	}
}
