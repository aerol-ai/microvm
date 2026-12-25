package nodejoin

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The outbound dials of a data plane in a customer's own cluster (plans/
// managed-sandbox-plane.md Phase 6 item 5): its gateways dial the cell's
// link endpoints out on TCP 443, its nodes join at the join URL, and the
// operator calls the API URL. A probe pod placed like them runs `sandboxd
// preflight --dial` before the install, so a blocked port, a network where
// only a proxy gets out, or a proxy that inspects TLS is a named row with
// its fix, not a gateway that never links.
//
// A dial goes DNS, then TCP, then a TLS handshake. Before the install a
// link or join endpoint has no certificate under the cell's CA yet: the
// cell's nodes get theirs only once the customer's issuer signs its sub-CA
// (ER20). So the caller says what to check the certificate against: a CA
// bundle, the system roots, or nothing (Insecure), when it can only say
// who answered.

// DialTimeout bounds each stage of one dial (DNS, TCP, TLS, and the proxy
// check), so a dropped packet costs a few seconds, not the kernel's
// two-minute connect timeout.
const DialTimeout = 5 * time.Second

// Where a failed dial stopped (Check.Stage). A TLS failure with no Peer
// had no TLS answer at all; one with a Peer had a certificate that did not
// check.
const (
	DialStageAddress = "address"
	DialStageDNS     = "dns"
	DialStageTCP     = "tcp"
	DialStageTLS     = "tls"
)

// Dialer is what a dial preflight does outside this process. A zero field
// uses the real one: the system resolver, a plain TCP dial, and the proxy
// the environment names (HTTPS_PROXY, NO_PROXY).
type Dialer struct {
	Resolve func(ctx context.Context, host string) ([]string, error)
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	Proxy   func(*http.Request) (*url.URL, error)
}

// DialOptions says what to dial and how to check its certificate.
type DialOptions struct {
	// Targets are host:port addresses, checked in parallel and reported
	// in this order.
	Targets []string
	// ServerName is the TLS server name asked for and checked; "" is each
	// target's host. A cell's link and join listeners answer to
	// aerolvm-cluster-node (internal/cluster/tls.go).
	ServerName string
	// Roots is the CA bundle the certificate must chain to; nil is the
	// system roots.
	Roots *x509.CertPool
	// Insecure skips the chain check: the dial reports who answered.
	Insecure bool
	// Timeout bounds each stage; 0 is DialTimeout.
	Timeout time.Duration
}

// DialPreflight dials each target and returns one check per target, named
// "dial <target>".
func DialPreflight(ctx context.Context, d Dialer, o DialOptions) Report {
	d = d.withDefaults()
	o.Timeout = cmp.Or(o.Timeout, DialTimeout)
	checks := make([]Check, len(o.Targets))
	var wg sync.WaitGroup
	for i, target := range o.Targets {
		wg.Go(func() { checks[i] = d.dial(ctx, target, o) })
	}
	wg.Wait()
	var r Report
	r.add(checks...)
	return r
}

func (d Dialer) withDefaults() Dialer {
	if d.Resolve == nil {
		d.Resolve = net.DefaultResolver.LookupHost
	}
	if d.Dial == nil {
		d.Dial = (&net.Dialer{}).DialContext
	}
	if d.Proxy == nil {
		d.Proxy = http.ProxyFromEnvironment
	}
	return d
}

func (d Dialer) dial(ctx context.Context, target string, o DialOptions) Check {
	c := Check{Name: "dial " + target, Status: StatusFail}
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || port == "" {
		c.Stage, c.Detail = DialStageAddress, fmt.Sprintf("%q is not host:port", target)
		c.Fix = "give the address as host:port, such as link.example.com:443"
		return c
	}
	blocked := "allow TCP " + port + " out to " + host + " from this node (a security group, a firewall, or a NetworkPolicy egress rule)"
	if net.ParseIP(host) == nil {
		rctx, cancel := context.WithTimeout(ctx, o.Timeout)
		_, err := d.Resolve(rctx, host)
		cancel()
		if err != nil {
			c.Stage, c.Detail = DialStageDNS, "cannot resolve "+host+": "+err.Error()
			c.Fix = "fix DNS for " + host + " on this node (in a pod: CoreDNS and the resolver it forwards to)"
			d.onlyProxy(ctx, target, o.Timeout, &c)
			return c
		}
	}
	tctx, cancel := context.WithTimeout(ctx, o.Timeout)
	conn, err := d.Dial(tctx, "tcp", target)
	cancel()
	if err != nil {
		var ne net.Error
		switch {
		case errors.Is(err, syscall.ECONNREFUSED):
			c.Detail = target + " refused the connection: a firewall refuses it, or nothing listens there"
		case errors.As(err, &ne) && ne.Timeout(), errors.Is(err, context.DeadlineExceeded):
			c.Detail = fmt.Sprintf("no answer from %s in %s: something on the way drops the traffic", target, o.Timeout)
		default:
			c.Detail = "cannot connect to " + target + ": " + err.Error()
		}
		c.Stage, c.Fix = DialStageTCP, blocked
		d.onlyProxy(ctx, target, o.Timeout, &c)
		return c
	}
	defer conn.Close()
	c.Addr = conn.RemoteAddr().String()
	return tlsCheck(ctx, conn, target, host, o, c)
}

// tlsCheck runs the handshake on an open connection. The server's
// certificate is kept from inside the handshake (VerifyConnection runs
// before this end sends its own certificate), so a cell that then refuses
// a client with no certificate still shows who answered.
func tlsCheck(ctx context.Context, conn net.Conn, target, host string, o DialOptions, c Check) Check {
	name := cmp.Or(o.ServerName, host)
	var peer []*x509.Certificate
	cfg := &tls.Config{
		ServerName: name,
		MinVersion: tls.VersionTLS12,
		// The chain is checked below, against Roots, once the handshake
		// has shown it: a failed check is a finding to report, and no
		// byte is sent on this connection after the handshake.
		InsecureSkipVerify: true, // #nosec G402 -- verified by hand below, against Roots
		VerifyConnection: func(cs tls.ConnectionState) error {
			peer = cs.PeerCertificates
			return nil
		},
	}
	hctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	tc := tls.Client(conn, cfg)
	herr := tc.HandshakeContext(hctx)
	if len(peer) == 0 {
		msg := "no TLS answer"
		if herr != nil {
			msg = herr.Error()
		}
		c.Stage, c.Detail = DialStageTLS, "TCP to "+target+" connects, but TLS fails before a certificate: "+msg+". Something in the path ends TLS, or the service there does not speak it"
		c.Fix = "check that this is the address you were given, and that no proxy or load balancer on the way ends or blocks TLS to it"
		return c
	}
	c.Peer = peerOf(peer[0])
	who := "a certificate for " + c.Peer.Name + ", issued by " + c.Peer.Issuer
	if o.Insecure {
		c.Status, c.Detail = StatusOK, "TCP and TLS: "+who+" (not checked against a CA)"
		return c
	}
	against := "the system roots"
	if o.Roots != nil {
		against = "the CA bundle given"
	}
	inter := x509.NewCertPool()
	for _, cert := range peer[1:] {
		inter.AddCert(cert)
	}
	if _, err := peer[0].Verify(x509.VerifyOptions{Roots: o.Roots, Intermediates: inter, DNSName: name}); err != nil {
		c.Stage, c.Detail = DialStageTLS, fmt.Sprintf("TCP connects, but the certificate shown is %s, which does not check against %s for %s: %v. A proxy that inspects TLS shows a certificate of its own", who, against, name, err)
		c.Fix = "exempt " + host + " from TLS inspection: AerolVM checks this certificate end to end"
		return c
	}
	c.Status, c.Detail = StatusOK, "TCP and TLS: "+who+", which checks against "+against
	return c
}

// peerOf names a certificate by its first DNS name (or common name), its
// issuer and its key.
func peerOf(cert *x509.Certificate) *PeerCert {
	name := cert.Subject.CommonName
	if len(cert.DNSNames) > 0 {
		name = cert.DNSNames[0]
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return &PeerCert{
		Name:       cmp.Or(name, "no name"),
		Issuer:     cmp.Or(cert.Issuer.CommonName, strings.Join(cert.Issuer.Organization, ", "), "an unnamed issuer"),
		IssuerDN:   cert.Issuer.String(),
		IssuerOrg:  cert.Issuer.Organization,
		SPKISHA256: hex.EncodeToString(sum[:]),
	}
}

// onlyProxy adds to a failed dial whether the proxy this node's
// environment names for the target gets through where a direct dial did
// not. AerolVM's nodes dial direct TCP (the link is mTLS end to end, and
// a link through an HTTP CONNECT proxy is not built), so that is still a
// failure, with its own fix: an operator who sees "blocked" would open
// the firewall, and one who sees "only the proxy" knows the network has a
// way out that AerolVM does not take.
func (d Dialer) onlyProxy(ctx context.Context, target string, timeout time.Duration, c *Check) {
	pu, err := d.Proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: target}})
	if err != nil || pu == nil {
		return
	}
	proxyName := pu.Scheme + "://" + pu.Host // never the user and password
	switch why := d.viaProxy(ctx, pu, target, timeout); why {
	case "":
		c.Detail += "; through the proxy " + proxyName + " it gets through, but AerolVM dials direct TCP, not through a proxy"
		host, port, _ := net.SplitHostPort(target)
		c.Fix = "allow direct TCP " + port + " out to " + host + " from this node: the proxy " + proxyName + " is not used"
		if c.Stage == DialStageDNS {
			// Only the proxy resolved the name: the node needs both.
			c.Fix = "make " + host + " resolve on this node, and allow direct TCP " + port + " out to it: the proxy " + proxyName + " is not used"
		}
	default:
		c.Detail += "; the proxy " + proxyName + " does not get through either: " + why
	}
}

// viaProxy asks the proxy for a tunnel to target and returns "" when it
// opens one, or why not.
func (d Dialer) viaProxy(ctx context.Context, pu *url.URL, target string, timeout time.Duration) string {
	var defPort string
	switch pu.Scheme {
	case "http":
		defPort = "80"
	case "https":
		defPort = "443"
	default:
		return "a " + pu.Scheme + " proxy is not checked"
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := d.Dial(pctx, "tcp", net.JoinHostPort(pu.Hostname(), cmp.Or(pu.Port(), defPort)))
	if err != nil {
		return "it does not answer: " + err.Error()
	}
	defer conn.Close()
	if pu.Scheme == "https" {
		tc := tls.Client(conn, &tls.Config{ServerName: pu.Hostname(), MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(pctx); err != nil {
			return "TLS to it fails: " + err.Error()
		}
		conn = tc
	}
	deadline, _ := pctx.Deadline()
	_ = conn.SetDeadline(deadline)
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if pu.User != nil {
		pass, _ := pu.User.Password()
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(pu.User.Username()+":"+pass)) + "\r\n"
	}
	if _, err := conn.Write([]byte(req + "\r\n")); err != nil {
		return "writing to it fails: " + err.Error()
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		return "no answer to CONNECT: " + err.Error()
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "it answers CONNECT with " + resp.Status
	}
	return ""
}

// ReadCABundle reads a PEM file of CA certificates for DialOptions.Roots.
func ReadCABundle(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("%s holds no PEM certificate", path)
	}
	return pool, nil
}
