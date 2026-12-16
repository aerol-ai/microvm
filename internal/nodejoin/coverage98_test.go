package nodejoin

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
)

func TestUnreachableErrorUnwraps(t *testing.T) {
	inner := errors.New("dial tcp: refused")
	e := &unreachableError{url: "https://10.0.0.5:7003", err: inner}
	if !errors.Is(e, inner) {
		t.Fatal("Unwrap did not expose the dial error")
	}
}

// Off a systemd host, systemctl is missing or refuses the unit. The
// wrappers must surface that instead of reporting a restart that never
// happened.
func TestSystemHostSystemctlFailsClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h := SystemHost{}
	for _, call := range []func(context.Context) error{h.DaemonReload, h.RestartSandboxd, h.StopSandboxd} {
		if err := call(ctx); err == nil {
			t.Fatal("systemctl reported success; a unit this machine does not run must fail")
		}
	}
}

func TestJournalCannotWriteUnderAnUnwritableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores the directory mode")
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })
	var j fileJournal
	if err := j.write(filepath.Join(parent, "sub", "f"), []byte("x"), 0o600); err == nil {
		t.Fatal("wrote a file under a directory the process cannot create in")
	}
	if err := j.mergeEnv(filepath.Join(parent, "env", "e"), "", envSet{}); err == nil {
		t.Fatal("merged an env file under a directory the process cannot create in")
	}
}

// Rollback of a name that is not a file (a non-empty directory, or a file
// whose parent was never created) has to be reported, not dropped: the
// operator is told which paths were left behind.
func TestJournalRollbackReportsWhatItCannotRestore(t *testing.T) {
	dir := t.TempDir()
	stuck := filepath.Join(dir, "stuck")
	if err := os.Mkdir(stuck, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stuck, "child"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	j := fileJournal{entries: []journalEntry{{path: stuck}}}
	if failed := j.rollback(); len(failed) != 1 || failed[0] != stuck {
		t.Fatalf("rollback of a non-empty directory = %v", failed)
	}
	missing := filepath.Join(dir, "gone", "f")
	j = fileJournal{entries: []journalEntry{{path: missing, existed: true, old: []byte("z"), mode: 0o600}}}
	if failed := j.rollback(); len(failed) != 1 || failed[0] != missing {
		t.Fatalf("rollback of a file with no parent = %v", failed)
	}
}

func TestParseKeyAcceptsOpenSSLForms(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})
	if _, err := parseKey(rsaPEM); err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})
	if _, err := parseKey(ecPEM); err != nil {
		t.Fatal(err)
	}
	bad := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not pkcs8")})
	if _, err := parseKey(bad); err == nil {
		t.Fatal("garbage PKCS#8 parsed")
	}
	if _, err := parseKey([]byte("no pem here")); err == nil {
		t.Fatal("text with no key parsed")
	}
}

func TestLoadNodeKeyUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-0 file")
	}
	dir := t.TempDir()
	path := nodeKeyFile(dir)
	if err := os.WriteFile(path, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadNodeKey(dir); err == nil {
		t.Fatal("an unreadable node.key loaded")
	}
}

func TestCheckNodeCertRefusals(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := selfSigned(t, caKey, "ca", true, "")
	leaf := selfSigned(t, caKey, "node", false, "")
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	if _, err := checkNodeCert([]byte("not a cert"), ca, "node-a", caKey); err == nil {
		t.Fatal("a non-certificate was accepted")
	}
	// The leaf is signed by itself, not by ca, so it does not chain.
	lone := selfSigned(t, other, "lone", false, "")
	lonePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: lone.Raw})
	if _, err := checkNodeCert(lonePEM, ca, "node-a", other); err == nil {
		t.Fatal("a cert that does not chain was accepted")
	}
	// Chains (the test CA signed it) but carries no node id.
	signed := signCert(t, ca, caKey, other, "")
	signedPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signed.Raw})
	if _, err := checkNodeCert(signedPEM, ca, "node-a", other); err == nil {
		t.Fatal("a cert with no node id was accepted")
	}
	named := signCert(t, ca, caKey, other, "node-a")
	namedPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: named.Raw})
	if _, err := checkNodeCert(namedPEM, ca, "node-a", caKey); err == nil {
		t.Fatal("a cert for another key was accepted")
	}
	if _, err := checkNodeCert(namedPEM, ca, "node-a", other); err != nil {
		t.Fatalf("a cert for this node and key: %v", err)
	}
	_ = leafPEM
}

func TestLocalAPIIgnoresAnEmptyBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	l := &localAPI{base: srv.URL, client: srv.Client()}
	// A call that does not decode a body (reset, delete) must not try to
	// unmarshal the empty answer.
	if err := l.do(context.Background(), http.MethodPost, "/v1/reset", nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestTokenMakerUnreadableEnv(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-0 file")
	}
	p := testPaths(t)
	if err := os.Chmod(p.EnvFile, 0); err != nil {
		t.Fatal(err)
	}
	m := &TokenMaker{Paths: p, Host: newFakeHost(), Printer: Printer{}}
	if _, err := m.Run(context.Background(), TokenOptions{Role: "server"}); err == nil {
		t.Fatal("join-command read an unreadable sandboxd.env")
	}
}

func TestPrintSummaryArticle(t *testing.T) {
	var buf bytes.Buffer
	in := &Initer{Printer: Printer{Out: &buf}}
	exp := time.Now().Add(time.Hour).UTC()
	in.printSummary(InitResult{
		NodeID: "node-a", ClusterID: "cid",
		JoinTokens: []cluster.JoinTokenCreated{
			{Role: cluster.JoinRoleIngress, ExpiresAt: &exp, Warning: "dns"},
			{Role: cluster.JoinRoleWorker},
		},
	}, "https://example.invalid/install")
	out := buf.String()
	if !strings.Contains(out, "an ingress") || !strings.Contains(out, "a worker") || !strings.Contains(out, "warning: dns") {
		t.Fatalf("summary:\n%s", out)
	}
}

func TestPodPreflightParsers(t *testing.T) {
	if nitroKernelAtLeast("6.18", MinNitroKernel) {
		t.Fatal("a release with fewer than five numbers compared")
	}
	if nitroKernelAtLeast("a.b.c-d.e", MinNitroKernel) {
		t.Fatal("a non-numeric release compared")
	}
	if readSysfsInt(filepath.Join(t.TempDir(), "missing")) != 0 {
		t.Fatal("a missing sysfs file read as a number")
	}
	dir := t.TempDir()
	neg := filepath.Join(dir, "neg")
	if err := os.WriteFile(neg, []byte("-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if readSysfsInt(neg) != 0 {
		t.Fatal("a negative sysfs value was kept")
	}
	if _, _, ok := parseKernel("nope"); ok {
		t.Fatal("an unparsable kernel version parsed")
	}
}

func selfSigned(t *testing.T, key *ecdsa.PrivateKey, cn string, isCA bool, nodeID string) *x509.Certificate {
	t.Helper()
	return signCert(t, nil, key, key, nodeID)
}

func signCert(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, subjectKey *ecdsa.PrivateKey, nodeID string) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "aerol"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  parent == nil,
	}
	if nodeID != "" {
		u, err := url.Parse("node:" + nodeID)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.URIs = []*url.URL{u}
	}
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, subjectKey.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
