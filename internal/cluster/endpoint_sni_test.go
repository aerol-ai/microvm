package cluster

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/testport"
)

func TestSNIHost(t *testing.T) {
	for _, tc := range []struct{ addr, want string }{
		{"cell-a.link.example:443", "cell-a.link.example"},
		{"cell-a.link.example", "cell-a.link.example"},
		{"cell-a.link.example.:443", "cell-a.link.example"},
		{"localhost:7003", "localhost"},
		{"10.0.0.7:7443", ""},
		{"10.0.0.7", ""},
		{"[fd00::7]:7443", ""},
		{"[fd00::7]", ""},
		{"fd00::7", ""},
		{"aerolvm-cluster-node:7002", ""},
		{"AEROLVM-CLUSTER-NODE", ""},
		{":7443", ""},
		{"", ""},
	} {
		if got := sniHost(tc.addr); got != tc.want {
			t.Errorf("sniHost(%q) = %q, want %q", tc.addr, got, tc.want)
		}
	}
}

// sniLeaf is a leaf ca signs with these DNS names and uses, and the chain
// up to the root; with no ca, a leaf that signs itself.
func sniLeaf(t *testing.T, ca *pinCA, dns []string, use ...x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(pinSerial.Add(1)), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: use, DNSNames: dns,
	}
	if ca == nil {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: append([][]byte{der}, ca.chain()...), PrivateKey: key}
}

// sniHandshake runs one handshake: client against a server that shows
// pair. It returns the SNI the server saw. It runs over testport.TCPPipe,
// not net.Pipe: a client that refuses the certificate mid-flight hung the
// pipe now and then (see TCPPipe).
func sniHandshake(t *testing.T, client *tls.Config, pair tls.Certificate) (string, error) {
	t.Helper()
	a, b := testport.TCPPipe(t, 10*time.Second)
	var seen string
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer b.Close()
		_ = tls.Server(b, &tls.Config{
			Certificates: []tls.Certificate{pair},
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				seen = hello.ServerName
				return nil, nil
			},
		}).Handshake()
	}()
	err := tls.Client(a, client).Handshake()
	_ = a.Close()
	<-done
	return seen, err
}

// TestEndpointSNI: a dial to a host name sends that name and still checks
// the peer as a cluster node: the cluster CA, the cluster name, the time,
// the server use, then the config's own checks with the chains. A dial to
// an IP sends the cluster name, as before.
func TestEndpointSNI(t *testing.T) {
	w, other := newPinWorld(t), newPinWorld(t)
	roots := x509.NewCertPool()
	roots.AddCert(w.root.cert)
	node := w.aerol.leaf(t, "orch-1", JoinRoleServer)
	errBase := errors.New("the base check refused")
	errPeer := errors.New("the base peer check refused")
	const name = "cell-a.link.example"

	for _, tc := range []struct {
		name    string
		addr    string
		pair    tls.Certificate
		set     func(*tls.Config)
		baseErr error
		// peerErr is what the config's own VerifyPeerCertificate answers.
		peerErr error
		wantSNI string
		// wantErr matches the handshake's error (errors.As or errors.Is);
		// nil for a handshake that goes through.
		wantErr func(error) bool
	}{
		{name: "a name", addr: name + ":443", pair: node, wantSNI: name},
		{name: "a name with a final dot", addr: name + ".:443", pair: node, wantSNI: name},
		{name: "a bare name", addr: name, pair: node, wantSNI: name},
		{name: "an IPv4 address", addr: "10.0.0.7:7443", pair: node, wantSNI: clusterServerName},
		{name: "an IPv6 address", addr: "[fd00::7]:7443", pair: node, wantSNI: clusterServerName},
		{name: "the cluster name", addr: clusterServerName + ":7002", pair: node, wantSNI: clusterServerName},
		{name: "a name, the cert names only that name", addr: name + ":443",
			pair: sniLeaf(t, w.aerol, []string{name}, x509.ExtKeyUsageServerAuth), wantSNI: name,
			wantErr: func(err error) bool { var h x509.HostnameError; return errors.As(err, &h) }},
		{name: "a name, a cert naming another host", addr: name + ":443",
			pair: sniLeaf(t, w.aerol, []string{"cell-b.link.example"}, x509.ExtKeyUsageServerAuth), wantSNI: name,
			wantErr: func(err error) bool { var h x509.HostnameError; return errors.As(err, &h) }},
		{name: "a name, a self-signed cert naming the cluster", addr: name + ":443",
			pair: sniLeaf(t, nil, []string{clusterServerName}, x509.ExtKeyUsageServerAuth), wantSNI: name,
			wantErr: func(err error) bool { var u x509.UnknownAuthorityError; return errors.As(err, &u) }},
		{name: "a name, another cell's CA", addr: name + ":443",
			pair: other.aerol.leaf(t, "orch-x", JoinRoleServer), wantSNI: name,
			wantErr: func(err error) bool { var u x509.UnknownAuthorityError; return errors.As(err, &u) }},
		{name: "a name, past the cert's end", addr: name + ":443", pair: node, wantSNI: name,
			set: func(c *tls.Config) { c.Time = func() time.Time { return time.Now().Add(48 * time.Hour) } },
			wantErr: func(err error) bool {
				var e x509.CertificateInvalidError
				return errors.As(err, &e) && e.Reason == x509.Expired
			}},
		{name: "a name, a client-only cert", addr: name + ":443",
			pair: sniLeaf(t, w.aerol, []string{clusterServerName}, x509.ExtKeyUsageClientAuth), wantSNI: name,
			wantErr: func(err error) bool {
				var e x509.CertificateInvalidError
				return errors.As(err, &e) && e.Reason == x509.IncompatibleUsage
			}},
		{name: "a name, no cluster CA", addr: name + ":443", pair: node, wantSNI: name,
			set:     func(c *tls.Config) { c.RootCAs = nil },
			wantErr: func(err error) bool { return errors.Is(err, errNoClusterRoots) }},
		{name: "a name, the config's own check refuses", addr: name + ":443", pair: node, wantSNI: name,
			baseErr: errBase, wantErr: func(err error) bool { return errors.Is(err, errBase) }},
		{name: "an IP, the config's own check refuses", addr: "10.0.0.7:7443", pair: node, wantSNI: clusterServerName,
			baseErr: errBase, wantErr: func(err error) bool { return errors.Is(err, errBase) }},
		// EndpointSNI clears the config's VerifyPeerCertificate and calls it
		// itself, so its answer must still end the dial.
		{name: "a name, the config's own peer check refuses", addr: name + ":443", pair: node, wantSNI: name,
			peerErr: errPeer, wantErr: func(err error) bool { return errors.Is(err, errPeer) }},
		{name: "an IP, the config's own peer check refuses", addr: "10.0.0.7:7443", pair: node, wantSNI: clusterServerName,
			peerErr: errPeer, wantErr: func(err error) bool { return errors.Is(err, errPeer) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var baseChains, peerChains [][]*x509.Certificate
			var peerRaw int
			cfg := &tls.Config{
				RootCAs: roots, MinVersion: tls.VersionTLS12,
				VerifyPeerCertificate: func(raw [][]byte, chains [][]*x509.Certificate) error {
					peerRaw, peerChains = len(raw), chains
					return tc.peerErr
				},
				VerifyConnection: func(cs tls.ConnectionState) error {
					baseChains = cs.VerifiedChains
					return tc.baseErr
				},
			}
			if tc.set != nil {
				tc.set(cfg)
			}
			dial := EndpointSNI(cfg, tc.addr)
			if cfg.ServerName != "" || cfg.InsecureSkipVerify {
				t.Fatal("EndpointSNI changed the config it was given")
			}
			sni, err := sniHandshake(t, dial, tc.pair)
			if sni != tc.wantSNI {
				t.Errorf("SNI = %q, want %q", sni, tc.wantSNI)
			}
			if tc.wantErr != nil {
				if err == nil || !tc.wantErr(err) {
					t.Fatalf("handshake = %v, want a refusal", err)
				}
				if tc.baseErr == nil && baseChains != nil {
					t.Error("the config's own check ran after a refusal")
				}
				if tc.baseErr != nil && len(baseChains) == 0 {
					t.Error("the config's own check saw no chains")
				}
				if tc.peerErr == nil && tc.baseErr == nil && peerChains != nil {
					t.Error("the config's own peer check ran after a refusal")
				}
				if tc.peerErr != nil && (len(peerChains) == 0 || peerRaw != len(node.Certificate)) {
					t.Errorf("the config's own peer check saw %d chains and %d certificates", len(peerChains), peerRaw)
				}
				return
			}
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			// The config's own checks saw the chain to the cluster root.
			for what, chains := range map[string][][]*x509.Certificate{"VerifyConnection": baseChains, "VerifyPeerCertificate": peerChains} {
				if len(chains) != 1 || len(chains[0]) != 3 || !chains[0][2].Equal(w.root.cert) {
					t.Fatalf("%s saw chains %v, want leaf, sub-CA, root", what, chains)
				}
			}
			if peerRaw != len(node.Certificate) {
				t.Errorf("VerifyPeerCertificate saw %d certificates, want %d", peerRaw, len(node.Certificate))
			}
		})
	}
}

// TestCheckAsClusterNodeDirect: refusals a handshake does not reach,
// because crypto/tls refuses an empty Certificate message first. A direct
// call must still refuse, and must never index an empty list.
func TestCheckAsClusterNodeDirect(t *testing.T) {
	w := newPinWorld(t)
	roots := x509.NewCertPool()
	roots.AddCert(w.root.cert)
	for _, tc := range []struct {
		name  string
		certs []*x509.Certificate
		roots *x509.CertPool
		want  func(error) bool
	}{
		{"no certificate", nil, roots, func(err error) bool {
			return err != nil && !errors.Is(err, errNoClusterRoots) && strings.Contains(err.Error(), "showed no certificate")
		}},
		{"an empty certificate list", []*x509.Certificate{}, roots, func(err error) bool {
			return err != nil && strings.Contains(err.Error(), "showed no certificate")
		}},
		{"no cluster CA, before the certificates", nil, nil, func(err error) bool { return errors.Is(err, errNoClusterRoots) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chains, err := checkAsClusterNode(tc.certs, tc.roots, nil)
			if !tc.want(err) || chains != nil {
				t.Fatalf("checkAsClusterNode = %v, %v; want a refusal", chains, err)
			}
		})
	}
}
