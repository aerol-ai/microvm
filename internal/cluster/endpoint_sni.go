package cluster

// Per-cell SNI (BYOC Phase 5, the regional link endpoint).
//
// Every node certificate names one shared host, clusterServerName, and a
// dial checks the peer against that name whatever address it used. Until
// now the dial also sent that name as SNI. A TLS passthrough router that
// fronts the link and join endpoints of many cells picks the cell by SNI,
// and it saw the same name from every cell. So a dial to a host name now
// sends that name as SNI, and still checks the peer's certificate against
// clusterServerName and the given cluster CA, then the config's own checks
// (the role pins) as before. A dial to an IP sends the old name: an IP may
// not go in SNI, and a router that picks by name never sees such a dial.
//
// crypto/tls checks the certificate against the name it sends, and no node
// certificate names a cell's host. So the stdlib's own check is off for a
// dial by name, and checkAsClusterNode makes the same check for
// clusterServerName, first thing in VerifyConnection. The handshake's own
// proof that the peer holds the certificate's key is not affected.
//
// The servers do not read SNI: each serves its one node certificate. So a
// gateway of this build reaches a node of an older one, and the other way
// round.

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

// errNoClusterRoots refuses a dial by name with no cluster CA: x509 would
// fall back to the system's roots, and a public CA never vouches for a node.
var errNoClusterRoots = errors.New("cluster tls: no cluster CA to check the peer against")

// sniHost is the host name a dial to addr (host:port, or a bare host)
// sends as SNI, or "" to send clusterServerName as before: for an IP, an
// empty host, or the cluster name itself.
func sniHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if host == "" || strings.EqualFold(host, clusterServerName) {
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	return host
}

// EndpointSNI is cfg for a dial to addr. For a host name it sends that
// name as SNI and checks the peer's certificate as crypto/tls would for
// clusterServerName, against cfg.RootCAs, before cfg's own VerifyPeerCertificate
// and VerifyConnection, which see the chains it found. For an IP it only
// names clusterServerName, the old behavior. cfg is not changed.
func EndpointSNI(cfg *tls.Config, addr string) *tls.Config {
	out := cfg.Clone()
	host := sniHost(addr)
	if host == "" {
		out.ServerName = clusterServerName
		return out
	}
	out.ServerName = host
	// checkAsClusterNode below is the certificate check for this dial.
	out.InsecureSkipVerify = true // #nosec G402 -- VerifyConnection checks the chain to cfg.RootCAs for clusterServerName
	roots, now := cfg.RootCAs, cfg.Time
	peerCheck, verify := cfg.VerifyPeerCertificate, cfg.VerifyConnection
	// crypto/tls calls VerifyPeerCertificate with no chains when its own
	// check is off, so cfg's runs inside VerifyConnection, with them.
	out.VerifyPeerCertificate = nil
	out.VerifyConnection = func(cs tls.ConnectionState) error {
		chains, err := checkAsClusterNode(cs.PeerCertificates, roots, now)
		if err != nil {
			return err
		}
		cs.VerifiedChains = chains
		if peerCheck != nil {
			raw := make([][]byte, len(cs.PeerCertificates))
			for i, c := range cs.PeerCertificates {
				raw[i] = c.Raw
			}
			if err := peerCheck(raw, chains); err != nil {
				return err
			}
		}
		if verify != nil {
			return verify(cs)
		}
		return nil
	}
	return out
}

// checkAsClusterNode is crypto/tls's own client check of a server's
// certificate, for clusterServerName: the chain to roots through the
// certificates the peer sent, the time, and the server use.
func checkAsClusterNode(certs []*x509.Certificate, roots *x509.CertPool, now func() time.Time) ([][]*x509.Certificate, error) {
	if roots == nil {
		return nil, errNoClusterRoots
	}
	if len(certs) == 0 {
		return nil, errors.New("cluster tls: the peer showed no certificate")
	}
	opts := x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool(), DNSName: clusterServerName, CurrentTime: time.Now()}
	if now != nil {
		opts.CurrentTime = now()
	}
	for _, c := range certs[1:] {
		opts.Intermediates.AddCert(c)
	}
	chains, err := certs[0].Verify(opts)
	if err != nil {
		return nil, &tls.CertificateVerificationError{UnverifiedCertificates: certs, Err: err}
	}
	return chains, nil
}
