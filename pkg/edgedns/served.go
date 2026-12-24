package edgedns

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"time"
)

// servedCertTimeout bounds ServedCert's dial and handshake.
const servedCertTimeout = 5 * time.Second

// ServedCert reads the leaf certificate the TLS server at addr serves for
// sni: what a client asking for sni gets, which is not always what a
// Secret or a file holds (a reload the server refused leaves the old one
// served). It only reads: it sends no request and trusts nothing it is
// given, so the caller decides what the certificate means. sandboxd's
// certificate watch and `aerolvm k8s verify` use it (review of #1940,
// P2-1).
func ServedCert(ctx context.Context, addr, sni string) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, servedCertTimeout)
	defer cancel()
	d := tls.Dialer{
		NetDialer: &net.Dialer{},
		Config: &tls.Config{
			ServerName: sni,
			MinVersion: tls.VersionTLS12,
			// #nosec G402 -- only reads the served certificate, to report
			// its expiry and names; no request is sent on the connection.
			InsecureSkipVerify: true,
		},
	}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// Never empty after a handshake: with no session cache it is a full
	// one, and Go's client refuses a server that sends no certificate.
	return conn.(*tls.Conn).ConnectionState().PeerCertificates[0], nil
}
