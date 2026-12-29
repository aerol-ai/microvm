package nodejoin

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// dialCA is a CA for the dial tests: its certificate and key.
type dialCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// newDialCA makes a root (parent nil) or a CA under parent.
func newDialCA(t *testing.T, cn string, parent *dialCA) *dialCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true}
	signer, signKey := tpl, key
	if parent != nil {
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &dialCA{cert: cert, key: key}
}

// leaf signs a server certificate for names; chain is sent after it.
func (ca *dialCA) leaf(t *testing.T, names []string, chain ...*x509.Certificate) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	out := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	for _, c := range chain {
		out.Certificate = append(out.Certificate, c.Raw)
	}
	return out
}

func (ca *dialCA) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

// serve accepts on loopback until the test ends and hands each connection
// to handle.
func serve(t *testing.T, ln net.Listener, handle func(net.Conn)) string {
	t.Helper()
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { defer conn.Close(); handle(conn) })
		}
	})
	return ln.Addr().String()
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// fakeProxy answers every CONNECT with status (or closes without a word
// when status is 0) and keeps the Proxy-Authorization it was sent. A 200
// opens the tunnel: to 127.0.0.1 on the port asked, whatever the host, so
// a name this machine cannot resolve still gets through, as the proxy
// resolves it.
func fakeProxy(t *testing.T, status int) (addr string, auth func() string) {
	t.Helper()
	var mu sync.Mutex
	var got string
	addr = serve(t, listen(t), func(c net.Conn) {
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil || status == 0 {
			return
		}
		mu.Lock()
		got = req.Header.Get("Proxy-Authorization")
		mu.Unlock()
		if status != http.StatusOK {
			resp := &http.Response{StatusCode: status, ProtoMajor: 1, ProtoMinor: 1}
			_ = resp.Write(c)
			return
		}
		_, port, _ := net.SplitHostPort(req.Host)
		up, err := net.Dial("tcp", "127.0.0.1:"+port)
		if err != nil {
			_ = (&http.Response{StatusCode: http.StatusBadGateway, ProtoMajor: 1, ProtoMinor: 1}).Write(c)
			return
		}
		defer up.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { _, _ = io.Copy(up, br) }()
		_, _ = io.Copy(c, up)
	})
	return addr, func() string { mu.Lock(); defer mu.Unlock(); return got }
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// The dial preflight (plan Phase 6 item 5): DNS, then TCP, then TLS, one
// row per address, each failure with its own fix; and when a proxy gets
// through where a direct dial does not, it says so (direct 443 for v1).
func TestDialPreflight(t *testing.T) {
	root := newDialCA(t, "customer root", nil)
	sub := newDialCA(t, "cell sub-CA", root)
	inspector := newDialCA(t, "Corp TLS Inspection", nil)
	cellCert := sub.leaf(t, []string{"aerolvm-cluster-node"}, sub.cert)
	// A cell's listener: it shows its chain, then wants a client
	// certificate the dial never has.
	cellLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cellCert}, ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	cell := serve(t, cellLn, func(c net.Conn) { _ = c.(*tls.Conn).Handshake() })
	_, cellPort, _ := net.SplitHostPort(cell)
	// A TLS 1.2 cell refuses the missing client certificate inside the
	// handshake, where the client sees the error.
	cell12Ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cellCert}, ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	cell12 := serve(t, cell12Ln, func(c net.Conn) { _ = c.(*tls.Conn).Handshake() })
	plain := serve(t, listen(t), func(c net.Conn) { _, _ = c.Write([]byte("SSH-2.0-not-tls\r\n")) })
	refusedLn := listen(t)
	refused := refusedLn.Addr().String()
	_ = refusedLn.Close()
	okProxy, okAuth := fakeProxy(t, http.StatusOK)
	denyProxy, _ := fakeProxy(t, http.StatusForbidden)
	muteProxy, _ := fakeProxy(t, 0)

	// link.test resolves; every dial lands on loopback, on the port asked.
	resolve := func(_ context.Context, host string) ([]string, error) {
		if host == "link.test" {
			return []string{"127.0.0.1"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	loopback := func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(addr)
		return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+port)
	}
	// blocked refuses link.test, as a firewall that answers with a reset.
	blocked := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "link.test:") {
			return (&net.Dialer{}).DialContext(ctx, network, refused)
		}
		return loopback(ctx, network, addr)
	}
	proxyAt := func(raw string) func(*http.Request) (*url.URL, error) {
		return func(*http.Request) (*url.URL, error) { return url.Parse(raw) }
	}
	noProxy := func(*http.Request) (*url.URL, error) { return nil, nil }
	link := "link.test:" + cellPort

	cases := []struct {
		name     string
		target   string
		d        Dialer
		o        DialOptions
		want     CheckStatus
		detail   []string // each in the detail
		fix      string   // in the fix
		notIn    string   // nowhere in detail or fix
		wantAuth string   // the Proxy-Authorization the proxy got
	}{
		{name: "the cell's chain checks against the customer root", target: link, d: Dialer{Resolve: resolve, Dial: loopback},
			o: DialOptions{ServerName: "aerolvm-cluster-node", Roots: root.pool()}, want: StatusOK,
			detail: []string{"TCP and TLS: a certificate for aerolvm-cluster-node, issued by cell sub-CA", "checks against the CA bundle given"}},
		{name: "a TLS 1.2 cell refuses the dial's missing certificate: still a pass", target: "link.test:" + strings.Split(cell12, ":")[1], d: Dialer{Resolve: resolve, Dial: loopback},
			o: DialOptions{ServerName: "aerolvm-cluster-node", Roots: root.pool()}, want: StatusOK, detail: []string{"issued by cell sub-CA"}},
		{name: "a proxy that inspects TLS", target: link, d: Dialer{Resolve: resolve, Dial: loopback},
			o: DialOptions{ServerName: "aerolvm-cluster-node", Roots: inspector.pool()}, want: StatusFail,
			detail: []string{"does not check against the CA bundle given for aerolvm-cluster-node", "A proxy that inspects TLS"}, fix: "exempt link.test from TLS inspection"},
		{name: "a private CA against the system roots", target: link, d: Dialer{Resolve: resolve, Dial: loopback},
			o: DialOptions{ServerName: "aerolvm-cluster-node"}, want: StatusFail, detail: []string{"does not check against the system roots"}},
		{name: "the wrong server name", target: link, d: Dialer{Resolve: resolve, Dial: loopback},
			o: DialOptions{Roots: root.pool()}, want: StatusFail, detail: []string{"for link.test"}},
		{name: "insecure says who answered", target: link, d: Dialer{Resolve: resolve, Dial: loopback},
			o: DialOptions{Insecure: true}, want: StatusOK, detail: []string{"issued by cell sub-CA (not checked against a CA)"}},
		{name: "not TLS on the other end", target: plain, d: Dialer{Dial: loopback},
			o: DialOptions{Insecure: true}, want: StatusFail, detail: []string{"TCP to " + plain + " connects, but TLS fails before a certificate"}, fix: "no proxy or load balancer"},
		{name: "no DNS answer", target: "nowhere.test:443", d: Dialer{Resolve: resolve, Dial: loopback, Proxy: noProxy},
			want: StatusFail, detail: []string{"cannot resolve nowhere.test", "no such host"}, fix: "fix DNS for nowhere.test"},
		{name: "a firewall that refuses", target: refused, d: Dialer{Dial: loopback, Proxy: noProxy},
			want: StatusFail, detail: []string{refused + " refused the connection"}, fix: "allow TCP " + strings.Split(refused, ":")[1] + " out to 127.0.0.1"},
		{name: "a firewall that drops", target: "link.test:443", d: Dialer{Resolve: resolve, Proxy: noProxy,
			Dial: func(context.Context, string, string) (net.Conn, error) { return nil, timeoutErr{} }},
			o: DialOptions{Timeout: time.Second}, want: StatusFail, detail: []string{"no answer from link.test:443 in 1s: something on the way drops the traffic"}, fix: "allow TCP 443 out to link.test"},
		{name: "a dial that ends its context", target: "link.test:443", d: Dialer{Resolve: resolve, Proxy: noProxy,
			Dial: func(context.Context, string, string) (net.Conn, error) { return nil, context.DeadlineExceeded }},
			want: StatusFail, detail: []string{"no answer from link.test:443"}},
		{name: "another dial error", target: "link.test:443", d: Dialer{Resolve: resolve, Proxy: noProxy,
			Dial: func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("network is unreachable")
			}},
			want: StatusFail, detail: []string{"cannot connect to link.test:443: network is unreachable"}},
		{name: "no port", target: "link.test", d: Dialer{}, want: StatusFail, detail: []string{`"link.test" is not host:port`}},
		// With a proxy named, the dial goes through its tunnel, as the link
		// and a remote join do: blocked refuses every direct dial to
		// link.test, so a pass went through the proxy.
		{name: "through the proxy, the cell's chain checks", target: link, d: Dialer{Resolve: resolve, Dial: blocked, Proxy: proxyAt("http://user:s3cret@" + okProxy)},
			o: DialOptions{ServerName: "aerolvm-cluster-node", Roots: root.pool()}, want: StatusOK,
			detail: []string{"through the proxy http://" + okProxy + ": TCP and TLS: a certificate for aerolvm-cluster-node, issued by cell sub-CA"},
			notIn:  "s3cret", wantAuth: "Basic dXNlcjpzM2NyZXQ="},
		{name: "through the proxy, a name only the proxy resolves", target: "nowhere.test:" + cellPort, d: Dialer{Resolve: resolve, Dial: blocked, Proxy: proxyAt("http://" + okProxy)},
			o: DialOptions{ServerName: "aerolvm-cluster-node", Roots: root.pool()}, want: StatusOK, detail: []string{"through the proxy http://" + okProxy + ": TCP and TLS"}},
		{name: "a proxy that inspects TLS, in its tunnel", target: link, d: Dialer{Resolve: resolve, Dial: blocked, Proxy: proxyAt("http://" + okProxy)},
			o: DialOptions{ServerName: "aerolvm-cluster-node", Roots: inspector.pool()}, want: StatusFail,
			detail: []string{"through the proxy http://" + okProxy + ": TCP connects, but the certificate shown", "A proxy that inspects TLS"}, fix: "exempt link.test from TLS inspection"},
		{name: "the proxy refuses the tunnel", target: "link.test:443", d: Dialer{Resolve: resolve, Dial: blocked, Proxy: proxyAt("http://user:s3cret@" + denyProxy)},
			want: StatusFail, detail: []string{"through http://" + denyProxy + " (HTTPS_PROXY)", "answers CONNECT link.test:443 with 403 Forbidden"},
			fix: "let the proxy http://" + denyProxy + " open a tunnel (CONNECT) to link.test on port 443, or name link.test in NO_PROXY", notIn: "s3cret"},
		{name: "the proxy hangs up", target: "link.test:443", d: Dialer{Resolve: resolve, Dial: blocked, Proxy: proxyAt("http://user:s3cret@" + muteProxy)},
			want: StatusFail, detail: []string{"no answer to CONNECT link.test:443"}, fix: "open a tunnel (CONNECT)", notIn: "s3cret"},
		{name: "the proxy is not there", target: "link.test:443", d: Dialer{Resolve: resolve, Dial: blocked, Proxy: proxyAt("http://user:s3cret@" + refused)},
			want: StatusFail, detail: []string{"proxy http://" + refused + " does not answer"}, notIn: "s3cret"},
		{name: "an https proxy whose TLS fails", target: "link.test:443", d: Dialer{Resolve: resolve, Dial: blocked, Proxy: proxyAt("https://user:s3cret@" + plain)},
			want: StatusFail, detail: []string{"TLS to proxy https://" + plain}, notIn: "s3cret"},
		{name: "a socks proxy", target: "link.test:443", d: Dialer{Resolve: resolve, Dial: blocked, Proxy: proxyAt("socks5://user:s3cret@" + okProxy)},
			want: StatusFail, detail: []string{"only an http or https proxy opens a CONNECT tunnel"}, fix: "set HTTPS_PROXY to an http:// or https:// proxy", notIn: "s3cret"},
		{name: "a proxy setting that does not parse", target: "link.test:443", d: Dialer{Resolve: resolve, Dial: blocked,
			Proxy: func(*http.Request) (*url.URL, error) { return nil, errors.New("bad proxy") }},
			want: StatusFail, detail: []string{"the proxy setting for link.test:443 does not parse: bad proxy"}, fix: "set HTTPS_PROXY to the proxy's URL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := tc.o
			o.Targets = []string{tc.target}
			r := DialPreflight(context.Background(), tc.d, o)
			if len(r.Checks) != 1 || r.Checks[0].Name != "dial "+tc.target {
				t.Fatalf("checks = %+v", r.Checks)
			}
			c := r.Checks[0]
			if c.Status != tc.want {
				t.Fatalf("status %s, want %s: %s (fix: %s)", c.Status, tc.want, c.Detail, c.Fix)
			}
			for _, d := range tc.detail {
				if !strings.Contains(c.Detail, d) {
					t.Errorf("detail %q lacks %q", c.Detail, d)
				}
			}
			if !strings.Contains(c.Fix, tc.fix) {
				t.Errorf("fix %q lacks %q", c.Fix, tc.fix)
			}
			if tc.want == StatusFail && c.Fix == "" && tc.fix != "" {
				t.Error("a failure with no fix")
			}
			if tc.notIn != "" && (strings.Contains(c.Detail, tc.notIn) || strings.Contains(c.Fix, tc.notIn)) {
				t.Errorf("%q shows %q: %s / %s", tc.name, tc.notIn, c.Detail, c.Fix)
			}
			if tc.wantAuth != "" && okAuth() != tc.wantAuth {
				t.Errorf("the proxy got Proxy-Authorization %q, want %q", okAuth(), tc.wantAuth)
			}
		})
	}

	// Several addresses: dialed at once, reported in the order given.
	r := DialPreflight(context.Background(), Dialer{Resolve: resolve, Dial: loopback, Proxy: noProxy},
		DialOptions{Targets: []string{refused, link, "nowhere.test:443"}, ServerName: "aerolvm-cluster-node", Roots: root.pool()})
	var got []string
	for _, c := range r.Checks {
		got = append(got, c.Name+"="+string(c.Status))
	}
	want := "dial " + refused + "=fail,dial " + link + "=ok,dial nowhere.test:443=fail"
	if strings.Join(got, ",") != want || r.OK() {
		t.Fatalf("order = %v, want %s", got, want)
	}
	// Who answered, for a caller to compare across addresses: the cell's
	// own key, and nothing for a dial that never reached TLS.
	leaf, err := x509.ParseCertificate(cellCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if p := r.Checks[1].Peer; p == nil || p.Name != "aerolvm-cluster-node" || p.Issuer != "cell sub-CA" || p.SPKISHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("peer = %+v, want the cell's leaf", p)
	}
	if r.Checks[0].Peer != nil || r.Checks[2].Peer != nil {
		t.Fatal("a dial that never reached TLS names a peer")
	}
	// The address the TCP dial reached, and none for a dial that reached
	// none.
	if host, _, err := net.SplitHostPort(r.Checks[1].Addr); err != nil || host != "127.0.0.1" || r.Checks[0].Addr != "" || r.Checks[2].Addr != "" {
		t.Fatalf("addrs = %q %q %q", r.Checks[0].Addr, r.Checks[1].Addr, r.Checks[2].Addr)
	}
	if p := r.Checks[1].Peer; p.IssuerDN != "CN=cell sub-CA" || len(p.IssuerOrg) != 0 {
		t.Fatalf("peer issuer = %q %v", p.IssuerDN, p.IssuerOrg)
	}

	// Where each failed dial stopped, for a caller that weighs a closed
	// port and a missing TLS answer differently; nothing on a pass.
	stages := []struct {
		target string
		o      DialOptions
		stage  string
		peer   bool
	}{
		{target: "link.test", stage: DialStageAddress},
		{target: "nowhere.test:443", stage: DialStageDNS},
		{target: refused, stage: DialStageTCP},
		{target: plain, o: DialOptions{Insecure: true}, stage: DialStageTLS},
		{target: link, o: DialOptions{ServerName: "aerolvm-cluster-node", Roots: inspector.pool()}, stage: DialStageTLS, peer: true},
		{target: link, o: DialOptions{ServerName: "aerolvm-cluster-node", Roots: root.pool()}, peer: true},
	}
	for _, s := range stages {
		s.o.Targets = []string{s.target}
		c := DialPreflight(context.Background(), Dialer{Resolve: resolve, Dial: loopback, Proxy: noProxy}, s.o).Checks[0]
		if c.Stage != s.stage || (c.Peer != nil) != s.peer {
			t.Errorf("%s: stage %q peer %v, want %q %v (%s)", s.target, c.Stage, c.Peer != nil, s.stage, s.peer, c.Detail)
		}
		if reached := s.stage == "" || s.stage == DialStageTLS; (c.Addr != "") != reached {
			t.Errorf("%s: addr %q, TCP reached %v", s.target, c.Addr, reached)
		}
	}
	// Through a proxy: a tunnel it will not open stops at the proxy, and
	// the address reached is the proxy's, which this node's egress rules
	// must allow.
	for _, s := range []struct {
		name  string
		proxy string
		o     DialOptions
		stage string
		addr  string
	}{
		{name: "a refused tunnel", proxy: denyProxy, stage: DialStageProxy},
		{name: "a setting that does not parse", proxy: "%", stage: DialStageProxy},
		{name: "a TLS answer that does not check", proxy: okProxy, o: DialOptions{ServerName: "aerolvm-cluster-node", Roots: inspector.pool()}, stage: DialStageTLS, addr: okProxy},
		{name: "a pass", proxy: okProxy, o: DialOptions{ServerName: "aerolvm-cluster-node", Roots: root.pool()}, addr: okProxy},
	} {
		s.o.Targets = []string{link}
		d := Dialer{Resolve: resolve, Dial: blocked, Proxy: func(*http.Request) (*url.URL, error) { return url.Parse("http://" + s.proxy) }}
		c := DialPreflight(context.Background(), d, s.o).Checks[0]
		if c.Stage != s.stage || c.Addr != s.addr {
			t.Errorf("through the proxy, %s: stage %q addr %q, want %q %q (%s)", s.name, c.Stage, c.Addr, s.stage, s.addr, c.Detail)
		}
	}

	// The real resolver and dialer, on this machine only: localhost and
	// an IP literal.
	r = DialPreflight(context.Background(), Dialer{}, DialOptions{Targets: []string{"localhost:" + cellPort, cell}, Insecure: true})
	if !r.OK() || r.Checks[1].Addr != cell {
		t.Fatalf("the real dialer to loopback = %+v", r.Checks)
	}
}

func TestPeerOf(t *testing.T) {
	cases := []struct {
		cert x509.Certificate
		want string
	}{
		{x509.Certificate{DNSNames: []string{"a.test", "b.test"}, Subject: pkix.Name{CommonName: "cn"}, Issuer: pkix.Name{CommonName: "Root"}}, "a certificate for a.test, issued by Root"},
		{x509.Certificate{Subject: pkix.Name{CommonName: "cn"}, Issuer: pkix.Name{Organization: []string{"Org A", "Org B"}}}, "a certificate for cn, issued by Org A, Org B"},
		{x509.Certificate{}, "a certificate for no name, issued by an unnamed issuer"},
	}
	for _, tc := range cases {
		p := peerOf(&tc.cert)
		if got := "a certificate for " + p.Name + ", issued by " + p.Issuer; got != tc.want || len(p.SPKISHA256) != 64 || p.IssuerDN != tc.cert.Issuer.String() || strings.Join(p.IssuerOrg, ",") != strings.Join(tc.cert.Issuer.Organization, ",") {
			t.Errorf("peerOf = %q %q, want %q", got, p.SPKISHA256, tc.want)
		}
	}
}

func TestReadCABundle(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "ca.crt")
	ca := newDialCA(t, "root", nil)
	if err := os.WriteFile(good, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if pool, err := ReadCABundle(good); err != nil || pool == nil {
		t.Fatalf("a good bundle = %v", err)
	}
	junk := filepath.Join(dir, "junk")
	if err := os.WriteFile(junk, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCABundle(junk); err == nil || !strings.Contains(err.Error(), "holds no PEM certificate") {
		t.Fatalf("a junk bundle = %v", err)
	}
	if _, err := ReadCABundle(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing bundle = %v", err)
	}
}
