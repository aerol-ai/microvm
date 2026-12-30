package nodeops

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// nodeTLSKit is a cell's external CA, as a bank's issuer signs with it.
type nodeTLSKit struct {
	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey
	caPEM []byte
}

func newNodeTLSKit(t *testing.T, name string) *nodeTLSKit {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &nodeTLSKit{ca: ca, caKey: key, caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// leaf is node's certificate, as the operator's Certificate asks for it
// (URI SANs node:<id> and aerolvm-role:server), signed by signer's CA, and
// its key, as cert-manager writes it (PKCS#8).
func (k *nodeTLSKit) leaf(t *testing.T, node string, signer *nodeTLSKit) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: node},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{{Scheme: "node", Opaque: node}, {Scheme: "aerolvm-role", Opaque: "server"}}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer.ca, &key.PublicKey, signer.caKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
}

// An external-CA cell's online backup (the stack's scheduled S3 backups)
// holds no node-tls/: the running server never takes the node's key
// (internal/service OnlineBackup). Its restore gets server 0's certificate
// from the operator's nodeCertSecret (--node-tls), which is checked on its
// own, and the cell starts again. Before this, the restore refused it
// with NoNodeTLS, so no such backup could start a new cell.
func TestBootstrapFromAnOnlineBackupWithTheNodeCertSecret(t *testing.T) {
	b := newCellBackup(t, cellOpts{dbPath: podDB, online: true, noNodeTLS: true, realNodeTLS: true})
	dst := t.TempDir()
	o := walRun(t, b, dst)
	res, out, err := bootstrap(t, o)
	if err != nil {
		t.Fatalf("bootstrap: %v\n%s", err, out)
	}
	_, raft, _ := podPlaces(dst)
	if !exists(filepath.Join(raft, peersFile)) || res.RaftAddress == "" {
		t.Fatalf("no peers.json: %+v\n%s", res, out)
	}
	// The Secret's files never reach the disk: it is their only place.
	for _, f := range tree(t, dst) {
		if strings.Contains(f, "PRIVATE KEY") || strings.Contains(f, "node.key") || strings.Contains(f, "node.crt") {
			t.Errorf("a node certificate file on the disk: %.80s", f)
		}
	}
	if strings.Contains(out, "PRIVATE KEY") {
		t.Errorf("output shows key bytes:\n%s", out)
	}
}

// With no node-tls/ to compare, the given folder is checked on its own,
// before anything is written: server 0's certificate, from the cell's CA
// (the first in ca.crt is clusterID), on its key. A folder that gives no
// certificate is NoNodeTLS: nothing gives server 0 one.
func TestBootstrapChecksAGivenNodeCertOnItsOwn(t *testing.T) {
	b := newCellBackup(t, cellOpts{dbPath: podDB, online: true, noNodeTLS: true, realNodeTLS: true})
	other := newNodeTLSKit(t, "another bank")
	server1, server1Key := b.kit.leaf(t, "cell-a-server-1", b.kit)
	stranger, strangerKey := b.kit.leaf(t, "cell-a-server-0", other)
	_, otherKey := b.kit.leaf(t, "cell-a-server-0", b.kit)
	// A bundle with another CA first: sandboxd takes the cell's ID from the
	// first, so only the first counts.
	bundleOtherFirst := append(append([]byte{}, other.caPEM...), b.kit.caPEM...)
	for _, tc := range []struct {
		name string
		edit func(t *testing.T, dir string)
		want string
		msg  string
	}{
		{name: "an empty folder", want: RefusedNoNodeTLS, msg: "nothing gives cell-a-server-0 its certificate",
			edit: func(t *testing.T, dir string) {
				for _, f := range nodeTLSFiles {
					rename(t, filepath.Join(dir, f), filepath.Join(t.TempDir(), f))
				}
			}},
		{name: "no key", want: RefusedNoNodeTLS, msg: "no readable node.key",
			edit: func(t *testing.T, dir string) {
				rename(t, filepath.Join(dir, "node.key"), filepath.Join(t.TempDir(), "k"))
			}},
		{name: "another cell's CA", want: RefusedClusterID, msg: "is of cluster",
			edit: func(t *testing.T, dir string) { write(t, filepath.Join(dir, "ca.crt"), string(other.caPEM)) }},
		{name: "another CA first in ca.crt", want: RefusedClusterID, msg: "is of cluster",
			edit: func(t *testing.T, dir string) { write(t, filepath.Join(dir, "ca.crt"), string(bundleOtherFirst)) }},
		{name: "a ca.crt with no certificate", want: RefusedClusterID, msg: "is of cluster",
			edit: func(t *testing.T, dir string) { write(t, filepath.Join(dir, "ca.crt"), "junk\n") }},
		{name: "another node's certificate", want: RefusedNodeTLSMismatch, msg: "is not cell-a-server-0's",
			edit: func(t *testing.T, dir string) {
				write(t, filepath.Join(dir, "node.crt"), string(server1))
				write(t, filepath.Join(dir, "node.key"), string(server1Key))
			}},
		{name: "signed by another CA", want: RefusedNodeTLSMismatch, msg: "not signed by the CA first in ca.crt",
			edit: func(t *testing.T, dir string) {
				write(t, filepath.Join(dir, "node.crt"), string(stranger))
				write(t, filepath.Join(dir, "node.key"), string(strangerKey))
			}},
		{name: "another key", want: RefusedNodeTLSMismatch, msg: "node.key is not the key of node.crt",
			edit: func(t *testing.T, dir string) { write(t, filepath.Join(dir, "node.key"), string(otherKey)) }},
		{name: "not a certificate", want: RefusedNodeTLSMismatch, msg: "node.key is not the key of node.crt",
			edit: func(t *testing.T, dir string) { write(t, filepath.Join(dir, "node.crt"), "node-cert-pem\n") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			o := walRun(t, b, dst)
			tc.edit(t, o.NodeTLS)
			before := tree(t, dst)
			_, out, err := bootstrap(t, o)
			var refused *RefusalError
			if !errors.As(err, &refused) || refused.Code != tc.want {
				t.Fatalf("err = %v, want a refusal %s\n%s", err, tc.want, out)
			}
			if !strings.Contains(refused.Msg, tc.msg) {
				t.Errorf("refusal = %q, want it to say %q", refused.Msg, tc.msg)
			}
			if strings.Contains(refused.Msg+out, "PRIVATE KEY") || strings.Contains(refused.Msg+out, "BEGIN") {
				t.Errorf("the refusal shows PEM bytes: %s", refused.Msg)
			}
			if after := tree(t, dst); strings.Join(after, "\n") != strings.Join(before, "\n") {
				t.Errorf("target changed:\nbefore %v\nafter  %v", before, after)
			}
		})
	}
}

// A backup with node-tls/ is still compared byte for byte with the given
// folder, as before: a certificate that would pass on its own but is not
// the backup's is refused.
func TestBootstrapStillComparesABackupsNodeTLS(t *testing.T) {
	b := newCellBackup(t, cellOpts{dbPath: podDB, online: true, realNodeTLS: true})
	dst := t.TempDir()
	o := walRun(t, b, dst)
	if _, out, err := bootstrap(t, o); err != nil {
		t.Fatalf("the backup's own Secret: %v\n%s", err, out)
	}
	// Signed again for the same node, on a new key: a good certificate, not
	// the backup's.
	again, againKey := b.kit.leaf(t, "cell-a-server-0", b.kit)
	dst = t.TempDir()
	o = walRun(t, b, dst)
	write(t, filepath.Join(o.NodeTLS, "node.crt"), string(again))
	write(t, filepath.Join(o.NodeTLS, "node.key"), string(againKey))
	_, out, err := bootstrap(t, o)
	var refused *RefusalError
	if !errors.As(err, &refused) || refused.Code != RefusedNodeTLSMismatch || !strings.Contains(refused.Msg, "is not the backup's node-tls/") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dst, "var", "lib", "sandboxd", "db", "state.db")); !os.IsNotExist(err) {
		t.Fatalf("written before the refusal: %v", err)
	}
}

// intermediate is a CA that k's CA signed, as a bank's issuing CA under its
// root.
func (k *nodeTLSKit) intermediate(t *testing.T) *nodeTLSKit {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "issuing CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, k.ca, &key.PublicKey, k.caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &nodeTLSKit{ca: ca, caKey: key, caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// Server 0's certificate from an issuing CA under the cell's root: the
// chain is in node.crt, or in ca.crt after the root. Both restore.
func TestBootstrapTakesAGivenNodeCertThroughAnIssuingCA(t *testing.T) {
	b := newCellBackup(t, cellOpts{dbPath: podDB, online: true, noNodeTLS: true, realNodeTLS: true})
	issuing := b.kit.intermediate(t)
	leaf, key := b.kit.leaf(t, "cell-a-server-0", issuing)
	for _, tc := range []struct {
		name           string
		caCrt, nodeCrt []byte
	}{
		{name: "the chain in node.crt", caCrt: b.kit.caPEM, nodeCrt: append(append([]byte{}, leaf...), issuing.caPEM...)},
		{name: "the issuing CA in ca.crt", caCrt: append(append([]byte{}, b.kit.caPEM...), issuing.caPEM...), nodeCrt: leaf},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			o := walRun(t, b, dst)
			write(t, filepath.Join(o.NodeTLS, "ca.crt"), string(tc.caCrt))
			write(t, filepath.Join(o.NodeTLS, "node.crt"), string(tc.nodeCrt))
			write(t, filepath.Join(o.NodeTLS, "node.key"), string(key))
			if _, out, err := bootstrap(t, o); err != nil {
				t.Fatalf("bootstrap: %v\n%s", err, out)
			}
		})
	}
	// Without the issuing CA anywhere, the leaf does not chain to the root.
	dst := t.TempDir()
	o := walRun(t, b, dst)
	write(t, filepath.Join(o.NodeTLS, "node.crt"), string(leaf))
	write(t, filepath.Join(o.NodeTLS, "node.key"), string(key))
	_, out, err := bootstrap(t, o)
	var refused *RefusalError
	if !errors.As(err, &refused) || refused.Code != RefusedNodeTLSMismatch || !strings.Contains(refused.Msg, "not signed by the CA first in ca.crt") {
		t.Fatalf("err = %v\n%s", err, out)
	}
}

// forgeLeaf is a certificate for a new key with common name cn and a
// node:<id> URI for each of nodes, that names parent as its issuer and
// that signer signs. signer need not be parent's key: a forger's is not.
func forgeLeaf(t *testing.T, cn string, nodes []string, parent *x509.Certificate, signer *ecdsa.PrivateKey) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uris := []*url.URL{{Scheme: "aerolvm-role", Opaque: "server"}}
	for _, n := range nodes {
		uris = append(uris, &url.URL{Scheme: "node", Opaque: n})
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), URIs: uris}
	// Only parent's name and key id: x509 refuses a parent whose key is
	// not the signer's.
	issuer := &x509.Certificate{RawSubject: parent.RawSubject, SubjectKeyId: parent.SubjectKeyId}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
}

// Secrets a forger could make, each with a ca.crt whose first CA has the
// cell's key, so the cluster check passes and the certificate's own
// checks must refuse it. Only the first CA in ca.crt is a root; every
// link is found by its signature, not its issuer's name; and the node is
// named by its whole node:<id> URI, never by its common name.
func TestBootstrapRefusesAForgedNodeCert(t *testing.T) {
	b := newCellBackup(t, cellOpts{dbPath: podDB, online: true, noNodeTLS: true, realNodeTLS: true})
	attacker := newNodeTLSKit(t, "attacker")
	issuing := b.kit.intermediate(t)
	byAttacker, byAttackerKey := attacker.leaf(t, "cell-a-server-0", attacker)
	// A root with the cell CA's name and public key, so its key hash is
	// the cluster's ID, that the attacker signed.
	fakeTmpl := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: b.kit.ca.Subject,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	fakeDER, err := x509.CreateCertificate(rand.Reader, fakeTmpl, attacker.ca, &b.kit.caKey.PublicKey, attacker.caKey)
	if err != nil {
		t.Fatal(err)
	}
	fakeRoot := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fakeDER})
	namesIssuing, namesIssuingKey := forgeLeaf(t, "cell-a-server-0", []string{"cell-a-server-0"}, issuing.ca, attacker.caKey)
	namesRoot, namesRootKey := forgeLeaf(t, "cell-a-server-0", []string{"cell-a-server-0"}, b.kit.ca, attacker.caKey)
	server00, server00Key := forgeLeaf(t, "cell-a-server-00", []string{"cell-a-server-00"}, b.kit.ca, b.kit.caKey)
	cnOnly, cnOnlyKey := forgeLeaf(t, "cell-a-server-0", []string{"cell-a-server-1"}, b.kit.ca, b.kit.caKey)
	cat := func(pems ...[]byte) []byte { return slices.Concat(pems...) }
	notSigned, notNamed := "not signed by the CA first in ca.crt", "is not cell-a-server-0's"
	for _, tc := range []struct {
		name                string
		caCrt, nodeCrt, key []byte
		msg                 string
	}{
		{name: "an attacker's CA second in ca.crt, and a leaf it signs",
			caCrt: cat(b.kit.caPEM, attacker.caPEM), nodeCrt: byAttacker, key: byAttackerKey, msg: notSigned},
		{name: "an attacker's CA second in ca.crt and in node.crt",
			caCrt: cat(b.kit.caPEM, attacker.caPEM), nodeCrt: cat(byAttacker, attacker.caPEM), key: byAttackerKey, msg: notSigned},
		{name: "a root with the cell CA's key that the attacker signed",
			caCrt: fakeRoot, nodeCrt: cat(byAttacker, attacker.caPEM), key: byAttackerKey, msg: notSigned},
		{name: "a leaf that names the issuing CA, signed by another key",
			caCrt: b.kit.caPEM, nodeCrt: cat(namesIssuing, issuing.caPEM), key: namesIssuingKey, msg: notSigned},
		{name: "a leaf that names the cell's CA, signed by another key, with that CA in node.crt",
			caCrt: b.kit.caPEM, nodeCrt: cat(namesRoot, b.kit.caPEM), key: namesRootKey, msg: notSigned},
		{name: "a certificate for cell-a-server-00",
			caCrt: b.kit.caPEM, nodeCrt: server00, key: server00Key, msg: notNamed},
		{name: "the node's name as the common name, another node's URI",
			caCrt: b.kit.caPEM, nodeCrt: cnOnly, key: cnOnlyKey, msg: notNamed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			o := walRun(t, b, dst)
			write(t, filepath.Join(o.NodeTLS, "ca.crt"), string(tc.caCrt))
			write(t, filepath.Join(o.NodeTLS, "node.crt"), string(tc.nodeCrt))
			write(t, filepath.Join(o.NodeTLS, "node.key"), string(tc.key))
			_, out, err := bootstrap(t, o)
			var refused *RefusalError
			if !errors.As(err, &refused) || refused.Code != RefusedNodeTLSMismatch || !strings.Contains(refused.Msg, tc.msg) {
				t.Fatalf("err = %v, want a refusal %s that says %q\n%s", err, RefusedNodeTLSMismatch, tc.msg, out)
			}
			if strings.Contains(refused.Msg+out, "BEGIN") {
				t.Errorf("the refusal shows PEM bytes: %s", refused.Msg)
			}
		})
	}
}

// A node is named by its whole node:<id> URI: a prefix or the common name
// is another node's certificate.
func TestNamesNode(t *testing.T) {
	cert := func(cn string, uris ...string) *x509.Certificate {
		c := &x509.Certificate{Subject: pkix.Name{CommonName: cn}}
		for _, u := range uris {
			p, err := url.Parse(u)
			if err != nil {
				t.Fatal(err)
			}
			c.URIs = append(c.URIs, p)
		}
		return c
	}
	for _, tc := range []struct {
		name string
		cert *x509.Certificate
		node string
		want bool
	}{
		{"its own URI, after another", cert("x", "aerolvm-role:server", "node:cell-a-server-0"), "cell-a-server-0", true},
		{"server-00 for server-0", cert("cell-a-server-00", "node:cell-a-server-00"), "cell-a-server-0", false},
		{"server-10 for server-1", cert("cell-a-server-10", "node:cell-a-server-10"), "cell-a-server-1", false},
		{"server-1 for server-10", cert("cell-a-server-1", "node:cell-a-server-1"), "cell-a-server-10", false},
		{"the common name, another node's URI", cert("cell-a-server-0", "node:cell-a-server-1"), "cell-a-server-0", false},
		{"the common name, no URI", cert("cell-a-server-0"), "cell-a-server-0", false},
	} {
		if got := namesNode(tc.cert, tc.node); got != tc.want {
			t.Errorf("%s: namesNode = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Under GODEBUG x509keypairleaf=0 tls.X509KeyPair leaves pair.Leaf nil.
// The check parses the certificate itself, and still checks it.
func TestBootstrapChecksANodeCertWithNoParsedLeaf(t *testing.T) {
	t.Setenv("GODEBUG", "x509keypairleaf=0")
	b := newCellBackup(t, cellOpts{dbPath: podDB, online: true, noNodeTLS: true, realNodeTLS: true})
	server1, server1Key := b.kit.leaf(t, "cell-a-server-1", b.kit)
	for _, tc := range []struct {
		name string
		edit func(t *testing.T, dir string)
		want string
	}{
		{name: "server 0's certificate", edit: func(*testing.T, string) {}},
		{name: "another node's certificate", want: RefusedNodeTLSMismatch, edit: func(t *testing.T, dir string) {
			write(t, filepath.Join(dir, "node.crt"), string(server1))
			write(t, filepath.Join(dir, "node.key"), string(server1Key))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := t.TempDir()
			o := walRun(t, b, dst)
			tc.edit(t, o.NodeTLS)
			crt, err := os.ReadFile(filepath.Join(o.NodeTLS, "node.crt"))
			if err != nil {
				t.Fatal(err)
			}
			key, err := os.ReadFile(filepath.Join(o.NodeTLS, "node.key"))
			if err != nil {
				t.Fatal(err)
			}
			if pair, err := tls.X509KeyPair(crt, key); err != nil || pair.Leaf != nil {
				t.Fatalf("GODEBUG x509keypairleaf=0 did not apply: a leaf %v, err %v", pair.Leaf != nil, err)
			}
			_, out, err := bootstrap(t, o)
			var refused *RefusalError
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("bootstrap: %v\n%s", err, out)
			case tc.want != "" && (!errors.As(err, &refused) || refused.Code != tc.want):
				t.Fatalf("err = %v, want a refusal %s\n%s", err, tc.want, out)
			}
		})
	}
}

func TestKeyPairLeaf(t *testing.T) {
	kit := newNodeTLSKit(t, "cell")
	crt, key := kit.leaf(t, "cell-a-server-0", kit)
	pair, err := tls.X509KeyPair(crt, key)
	if err != nil {
		t.Fatal(err)
	}
	pair.Leaf = nil
	if leaf, err := keyPairLeaf(pair); err != nil || !namesNode(leaf, "cell-a-server-0") {
		t.Fatalf("keyPairLeaf with no Leaf = %v, %v", leaf, err)
	}
	if _, err := keyPairLeaf(tls.Certificate{}); err == nil {
		t.Fatal("keyPairLeaf of no certificate: no error")
	}
	if _, err := keyPairLeaf(tls.Certificate{Certificate: [][]byte{[]byte("junk")}}); err == nil {
		t.Fatal("keyPairLeaf of junk: no error")
	}
}
