// Package proxydial opens a data plane's outbound connections to Aerol's
// side (the cluster link, #2128) straight to the address, or through the
// HTTP CONNECT proxy the environment names for it (HTTPS_PROXY, honoring
// NO_PROXY), as many regulated networks allow outbound traffic only
// through such a proxy.
//
//	gateway ──TCP──► proxy ──"CONNECT host:443"──► 200 ──► tunnel to host:443
//	gateway ◄════════ mutual TLS, end to end, inside the tunnel ════════► node
//
// The proxy sees only the host name and port. One that inspects TLS shows
// a certificate of its own, which the link refuses by design: Via tells a
// caller its connection went through a proxy, so its handshake error can
// name the host to exempt from inspection.
package proxydial

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"
)

// Dialer dials addr directly, or through the proxy Proxy names for an
// https request to it.
type Dialer struct {
	// Dial opens a TCP connection: to the address, or to the proxy. nil is
	// a net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Proxy picks the proxy for an https request to the address, or none
	// (nil). nil is http.ProxyFromEnvironment: HTTPS_PROXY and NO_PROXY,
	// read once per process, and never for localhost or a loopback
	// address.
	Proxy func(*http.Request) (*url.URL, error)
}

// ProxyFor returns the proxy d dials addr through, or nil for a direct
// dial.
func (d Dialer) ProxyFor(addr string) (*url.URL, error) {
	proxy := d.Proxy
	if proxy == nil {
		proxy = http.ProxyFromEnvironment
	}
	return proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: addr}})
}

// DialContext opens a connection to addr: through a CONNECT tunnel when
// ProxyFor names a proxy, else directly. A connection through a proxy is
// a *Conn.
func (d Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dial := d.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	pu, err := d.ProxyFor(addr)
	if err != nil {
		return nil, fmt.Errorf("the proxy for %s: %w", addr, err)
	}
	if pu == nil {
		return dial(ctx, network, addr)
	}
	return Connect(ctx, dial, pu, addr)
}

// Conn is a connection through a proxy's CONNECT tunnel.
type Conn struct {
	net.Conn
	// Proxy is the proxy's Name.
	Proxy string
}

// Via returns the proxy c went through, or "" for a direct connection.
func Via(c net.Conn) string {
	if pc, ok := c.(*Conn); ok {
		return pc.Proxy
	}
	return ""
}

// Name is a proxy's scheme and host, never its user name or password.
func Name(pu *url.URL) string {
	return pu.Scheme + "://" + pu.Host
}

// httpsProxyRoots checks an https proxy's certificate; nil is the system
// roots. Tests swap it.
var httpsProxyRoots *x509.CertPool

// ErrScheme is a proxy whose scheme is neither http nor https.
var ErrScheme = errors.New("only an http or https proxy opens a CONNECT tunnel")

// Connect dials the proxy pu with dial and asks it for a tunnel to target
// (host:port). An https proxy is spoken to over TLS, checked against the
// system roots. A user and password in pu go as Basic proxy credentials.
// The CONNECT exchange is bounded by ctx: its deadline, and its end.
func Connect(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), pu *url.URL, target string) (net.Conn, error) {
	name := Name(pu)
	var defPort string
	switch pu.Scheme {
	case "http":
		defPort = "80"
	case "https":
		defPort = "443"
	default:
		return nil, fmt.Errorf("proxy %s: %w", name, ErrScheme)
	}
	conn, err := dial(ctx, "tcp", net.JoinHostPort(pu.Hostname(), cmp.Or(pu.Port(), defPort)))
	if err != nil {
		return nil, fmt.Errorf("proxy %s does not answer: %w", name, err)
	}
	// ctx ending stops the exchange at once; the deadline bounds it too.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if pu.Scheme == "https" {
		tc := tls.Client(conn, &tls.Config{ServerName: pu.Hostname(), RootCAs: httpsProxyRoots, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("TLS to proxy %s: %w", name, err)
		}
		conn = tc
	}
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if pu.User != nil {
		pass, _ := pu.User.Password()
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(pu.User.Username()+":"+pass)) + "\r\n"
	}
	if _, err := conn.Write([]byte(req + "\r\n")); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy %s: CONNECT %s: %w", name, target, err)
	}
	// The reader may hold bytes past the answer only if the far end spoke
	// first. TLS's server does not speak until the client has, so nothing
	// past the answer is lost when the reader goes (as in net/http's own
	// CONNECT).
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy %s: no answer to CONNECT %s: %w", name, target, err)
	}
	if resp.StatusCode != http.StatusOK {
		// No read of a refusal's body: one with no length would hold the
		// dial until the deadline.
		_ = conn.Close()
		return nil, fmt.Errorf("proxy %s answers CONNECT %s with %s", name, target, resp.Status)
	}
	_ = resp.Body.Close() // a 200 to CONNECT has no body
	// Off the clock for the caller's own use. A ctx that ended in the
	// meantime may already have cut the deadline: then the tunnel goes.
	if !stop() {
		_ = conn.Close()
		return nil, cmp.Or(ctx.Err(), context.Canceled)
	}
	_ = conn.SetDeadline(time.Time{})
	return &Conn{Conn: conn, Proxy: name}, nil
}
