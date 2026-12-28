package cluster

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"expvar"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
)

// linkTestTLS mints one CA and a leaf per node with DNS:node:<id> and, when
// the role is not empty, DNS:role:<role>, and loads each as ClusterTLS.
func linkTestTLS(t *testing.T, roles map[string]string) map[string]*ClusterTLS {
	t.Helper()
	out := map[string]*ClusterTLS{}
	for id, dir := range linkTestTLSDirs(t, roles) {
		ct, err := loadClusterTLS(dir)
		if err != nil {
			t.Fatalf("load %s: %v", id, err)
		}
		out[id] = ct
	}
	return out
}

// linkTestTLSDirs is linkTestTLS as SB_CLUSTER_TLS_DIR directories, for
// tests that start a real Cluster or Agent.
func linkTestTLSDirs(t *testing.T, roles map[string]string) map[string]string {
	t.Helper()
	dirs, _ := linkTestTLSDirsCA(t, roles)
	return dirs
}

// linkTestCA is the CA linkTestTLSDirsCA signs with, so a test can renew a
// node's certificate (linkTestCA.renew).
type linkTestCA struct {
	cert   *x509.Certificate
	key    *rsa.PrivateKey
	serial int64
}

// renew writes a new node certificate for id into dir, for key, the way a
// renewal replaces node.crt and node.key: each file by a rename, so the
// node's next handshake reloads them (certificateForHandshake).
func (ca *linkTestCA) renew(t *testing.T, dir, id, role string, key *rsa.PrivateKey) {
	t.Helper()
	ca.serial++
	names := []string{clusterServerName, "node:" + id}
	if role != "" {
		names = append(names, "role:"+role)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(ca.serial), Subject: pkix.Name{CommonName: id},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:    names,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		tlsNodeKeyFile:  pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
		tlsNodeCertFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	} {
		tmp := filepath.Join(dir, name+".new")
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}

// linkTestTLSDirsCA is linkTestTLSDirs, and the CA that signed the certs.
func linkTestTLSDirsCA(t *testing.T, roles map[string]string) (map[string]string, *linkTestCA) {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{"AerolVM Link Test CA"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	out := map[string]string{}
	serial := int64(100)
	for id, role := range roles {
		serial++
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		names := []string{clusterServerName, "node:" + id}
		if role != "" {
			names = append(names, "role:"+role)
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: id},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			DNSNames:    names,
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		for name, data := range map[string][]byte{
			tlsCAFile:       caPEM,
			tlsNodeCertFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			tlsNodeKeyFile:  pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
		} {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		out[id] = dir
	}
	return out, &linkTestCA{cert: caCert, key: caKey, serial: 1000}
}

// echoHandler accepts every stream and echoes it back, prefixed with the
// peer id and argument, so a test can see who opened it.
func echoHandler(ctx context.Context, peerID, arg string) (func(net.Conn), error) {
	return func(c net.Conn) {
		_, _ = io.WriteString(c, peerID+"|"+arg+"|")
		_, _ = io.Copy(c, c)
	}, nil
}

func startLinkServer(t *testing.T, ct *ClusterTLS, cfg LinkServerConfig) (*LinkServer, string) {
	t.Helper()
	cfg.TLS = ct
	s, err := NewLinkServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, addr.String()
}

func startLinkClient(t *testing.T, ct *ClusterTLS, cfg LinkClientConfig) *LinkClient {
	t.Helper()
	cfg.TLS = ct
	c, err := NewLinkClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.Start()
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func linkWait(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// roundTrip writes msg on c and reads back want bytes.
func roundTrip(t *testing.T, c net.Conn, msg string, n int) (string, error) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, msg); err != nil {
		return "", err
	}
	buf := make([]byte, n)
	_, err := io.ReadFull(c, buf)
	return string(buf), err
}

func TestLinkStreamsBothWays(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{
		Handlers: map[string]LinkStreamHandler{LinkStreamCall: echoHandler},
	})
	cli := startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{
		Endpoints: []string{addr},
		Handlers:  map[string]LinkStreamHandler{LinkStreamRelay: echoHandler},
	})
	linkWait(t, "gateway linked", func() bool { return srv.IsLinked("gw-1") && len(cli.Linked()) == 1 })
	if got := cli.Linked(); !slices.Equal(got, []string{"orch-1"}) {
		t.Fatalf("gateway linked to %v, want [orch-1]", got)
	}

	// The orchestrator reaches through the gateway (relay).
	conn, err := srv.Open(context.Background(), "gw-1", LinkStreamRelay, "worker-7")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	got, err := roundTrip(t, conn, "ping", len("orch-1|worker-7|ping"))
	if err != nil || got != "orch-1|worker-7|ping" {
		t.Fatalf("relay round trip = %q, %v", got, err)
	}

	// The gateway reaches the orchestrator (call), with no argument.
	conn2, err := cli.Open(context.Background(), "orch-1", LinkStreamCall, "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	got, err = roundTrip(t, conn2, "pong", len("gw-1||pong"))
	if err != nil || got != "gw-1||pong" {
		t.Fatalf("call round trip = %q, %v", got, err)
	}

	// Streams run in parallel on one session.
	var wg sync.WaitGroup
	var failures atomic.Int32
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := srv.Open(context.Background(), "gw-1", LinkStreamRelay, "w")
			if err != nil {
				failures.Add(1)
				return
			}
			defer c.Close()
			msg := strings.Repeat("x", i+1)
			if got, err := roundTrip(t, c, msg, len("orch-1|w|")+len(msg)); err != nil || got != "orch-1|w|"+msg {
				failures.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := failures.Load(); n != 0 {
		t.Fatalf("%d parallel streams failed", n)
	}
}

func TestLinkServerRefusesAllButGateways(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{
		"orch-1":   JoinRoleServer,
		"orch-2":   JoinRoleServer,
		"worker-1": JoinRoleWorker,
		"old-1":    "",
		"gw-bad":   JoinRoleIngress,
	})
	srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{
		Authorize: func(nodeID string, _ *x509.Certificate) error {
			if nodeID == "gw-bad" {
				return ErrPeerDeleted
			}
			return nil
		},
		Handlers: map[string]LinkStreamHandler{LinkStreamCall: echoHandler},
	})
	for _, id := range []string{"orch-2", "worker-1", "old-1", "gw-bad"} {
		t.Run(id, func(t *testing.T) {
			// Dial by hand: the client side would accept this server, and
			// the refusal must come from the server.
			raw, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			conn := tls.Client(raw, tlsByID[id].clientConfig())
			if err := conn.Handshake(); err != nil {
				return // refused in the handshake is a refusal too
			}
			mux, err := yamux.Client(conn, linkMuxConfig(nil))
			if err != nil {
				t.Fatal(err)
			}
			defer mux.Close()
			sess := &linkSession{peerID: "orch-1", mux: mux}
			c, err := sess.open(context.Background(), LinkStreamCall, "")
			if err == nil {
				_, err = roundTrip(t, c, "x", 1)
			}
			if err == nil {
				t.Fatalf("%s got a working stream; want the session refused", id)
			}
			if srv.IsLinked(id) {
				t.Fatalf("%s is linked", id)
			}
		})
	}
	if got := srv.Linked(); len(got) != 0 {
		t.Fatalf("linked = %v, want none", got)
	}
}

func TestLinkClientRefusesNonOrchestrator(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"gw-1": JoinRoleIngress, "gw-2": JoinRoleIngress, "worker-1": JoinRoleWorker})
	for _, imposter := range []string{"gw-2", "worker-1"} {
		t.Run(imposter, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				tc := tls.Server(conn, tlsByID[imposter].serverConfig())
				_ = tc.Handshake()
				time.Sleep(time.Second)
				_ = tc.Close()
			}()
			c, err := NewLinkClient(LinkClientConfig{TLS: tlsByID["gw-1"], Endpoints: []string{ln.Addr().String()}})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if _, err := c.dial(context.Background(), ln.Addr().String(), linkTarget{}); err == nil || !strings.Contains(err.Error(), "presents role") {
				t.Fatalf("dial to a %s = %v, want a role refusal", imposter, err)
			}
			if len(c.Linked()) != 0 {
				t.Fatal("linked to an imposter")
			}
		})
	}
}

func TestLinkStreamRefusals(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{})
	// The cap is on the accepting end: here the gateway, which serves
	// the streams the orchestrator opens.
	startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{
		Endpoints:  []string{addr},
		MaxStreams: 1,
		Handlers: map[string]LinkStreamHandler{
			LinkStreamRelay: func(_ context.Context, _ string, arg string) (func(net.Conn), error) {
				if arg == "dead-worker" {
					return nil, errors.New("worker dead-worker is not alive\nsecond line")
				}
				return func(c net.Conn) { started <- struct{}{}; <-release }, nil
			},
		},
	})
	linkWait(t, "gateway linked", func() bool { return srv.IsLinked("gw-1") })

	refusal := func(kind, arg string) string {
		t.Helper()
		c, err := srv.Open(context.Background(), "gw-1", kind, arg)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, err = c.Read(make([]byte, 1))
		var refused *LinkRefusedError
		if !errors.As(err, &refused) {
			t.Fatalf("%s %s: read = %v, want a refusal", kind, arg, err)
		}
		return refused.Reason
	}

	// A refused stream gives its one slot back just after its reason is
	// sent, so the next stream can still meet the cap and hear "busy".
	// Where the test wants another reason, it asks again.
	notBusy := func(kind, arg string) string {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			got := refusal(kind, arg)
			if !strings.HasPrefix(got, "busy") || time.Now().After(deadline) {
				return got
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	if got := notBusy("bogus", ""); !strings.Contains(got, "unknown stream kind bogus") {
		t.Fatalf("unknown kind reason = %q", got)
	}
	if got := notBusy(LinkStreamRelay, "dead-worker"); got != "worker dead-worker is not alive second line" {
		t.Fatalf("handler reason = %q, want it on one line", got)
	}

	// The one slot is taken by a held stream; the next is refused as
	// busy. The held stream is confirmed (asked again while the last
	// refusal still holds the slot), so it holds the slot for sure.
	var held net.Conn
	for deadline := time.Now().Add(5 * time.Second); held == nil; {
		c, err := srv.Open(context.Background(), "gw-1", LinkStreamRelay, "w")
		if err != nil {
			t.Fatal(err)
		}
		if err := c.(*linkStreamConn).confirm(context.Background()); err != nil {
			_ = c.Close()
			if time.Now().After(deadline) {
				t.Fatalf("held stream: %v", err)
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		held = c
	}
	defer held.Close()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("held stream never reached its handler")
	}
	if got := refusal(LinkStreamRelay, "w2"); !strings.HasPrefix(got, "busy") {
		t.Fatalf("over the stream cap: reason = %q, want busy", got)
	}
	close(release)

	if _, err := srv.Open(context.Background(), "gw-nope", LinkStreamRelay, "w"); !errors.Is(err, ErrLinkNotLinked) {
		t.Fatalf("open to an unlinked gateway = %v, want ErrLinkNotLinked", err)
	}
	if _, err := srv.Open(context.Background(), "gw-1", "bad kind", ""); err == nil {
		t.Fatal("a kind with a space was sent")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := srv.Open(ctx, "gw-1", LinkStreamRelay, "w"); !errors.Is(err, context.Canceled) {
		t.Fatalf("open with a done context = %v", err)
	}
}

func TestLinkNewerSessionReplacesOlder(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{})
	hold := func(ctx context.Context, d time.Duration) error { <-ctx.Done(); return ctx.Err() }
	first := startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{
		Endpoints: []string{addr}, Handlers: map[string]LinkStreamHandler{LinkStreamRelay: echoHandler}, sleep: hold,
	})
	linkWait(t, "first session", func() bool { return len(first.Linked()) == 1 && srv.IsLinked("gw-1") })
	second := startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{
		Endpoints: []string{addr}, Handlers: map[string]LinkStreamHandler{LinkStreamRelay: echoHandler}, sleep: hold,
	})
	linkWait(t, "second session", func() bool { return len(second.Linked()) == 1 })
	// The server closed the first session when the second came in; the
	// first client holds its redial, so it stays down.
	linkWait(t, "first session closed", func() bool { return len(first.Linked()) == 0 })
	if got := srv.Linked(); !slices.Equal(got, []string{"gw-1"}) {
		t.Fatalf("linked = %v, want one session for gw-1", got)
	}
	c, err := srv.Open(context.Background(), "gw-1", LinkStreamRelay, "w")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got, err := roundTrip(t, c, "a", len("orch-1|w|a")); err != nil || got != "orch-1|w|a" {
		t.Fatalf("stream on the newer session = %q, %v", got, err)
	}
}

func TestLinkClientRedialsAfterOrchestratorRestart(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{})
	var mu sync.Mutex
	var delays []time.Duration
	cli := startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{
		Endpoints: []string{addr},
		sleep: func(ctx context.Context, d time.Duration) error {
			mu.Lock()
			delays = append(delays, d)
			mu.Unlock()
			return sleepCtx(ctx, 10*time.Millisecond)
		},
		jitter: func(n int64) int64 { return n - 1 },
	})
	linkWait(t, "linked", func() bool { return len(cli.Linked()) == 1 })
	before := linkRedials.Value()

	_ = srv.Close()
	linkWait(t, "unlinked", func() bool { return len(cli.Linked()) == 0 })
	srv2, err := NewLinkServer(LinkServerConfig{TLS: tlsByID["orch-1"]})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv2.Close() })
	var ln net.Listener
	linkWait(t, "rebind", func() bool {
		ln, err = net.Listen("tcp", addr)
		return err == nil
	})
	srv2.Serve(ln)
	linkWait(t, "relinked", func() bool { return len(cli.Linked()) == 1 && srv2.IsLinked("gw-1") })
	if linkRedials.Value() <= before {
		t.Fatal("no redial counted")
	}
	mu.Lock()
	defer mu.Unlock()
	// The first wait after the drop is the 0-3 s spread; the next ones
	// are full jitter on a doubling ceiling.
	if delays[0] != linkFirstRedialSpread-1 {
		t.Fatalf("first redial wait = %v, want the 0-3 s spread", delays[0])
	}
	for i, d := range delays[1:] {
		if want := linkRedialDelay(i+1, func(n int64) int64 { return n - 1 }); d != want {
			t.Fatalf("redial %d wait = %v, want %v", i+1, d, want)
		}
	}
}

func TestLinkRedialDelay(t *testing.T) {
	ceiling := func(n int64) int64 { return n }
	cases := []struct {
		attempt int
		want    time.Duration
	}{
		{-1, 3 * time.Second},
		{0, 3 * time.Second},
		{1, 2 * time.Second},
		{2, 4 * time.Second},
		{5, 32 * time.Second},
		{6, 60 * time.Second},
		{7, 60 * time.Second},
		{100, 60 * time.Second},
	}
	for _, tc := range cases {
		if got := linkRedialDelay(tc.attempt, ceiling); got != tc.want {
			t.Errorf("attempt %d: ceiling %v, want %v", tc.attempt, got, tc.want)
		}
	}
	// Full jitter: the real draw stays under the ceiling.
	for range 100 {
		if d := linkRedialDelay(3, func(n int64) int64 { return n / 2 }); d != 4*time.Second {
			t.Fatalf("jitter not applied: %v", d)
		}
	}
}

func TestLinkHeaders(t *testing.T) {
	good := []struct {
		kind, arg, line string
	}{
		{"relay", "worker-1", "AEROLVM-LINK/1 relay worker-1"},
		{"call", "", "AEROLVM-LINK/1 call"},
	}
	for _, g := range good {
		line, err := formatLinkHeader(g.kind, g.arg)
		if err != nil || line != g.line+"\n" {
			t.Fatalf("format(%q, %q) = %q, %v", g.kind, g.arg, line, err)
		}
		h, err := parseLinkHeader(g.line)
		if err != nil || h.kind != g.kind || h.arg != g.arg {
			t.Fatalf("parse(%q) = %+v, %v", g.line, h, err)
		}
	}
	for _, bad := range []string{
		"",
		"AEROLVM-LINK/1",
		"AEROLVM-LINK/2 relay w",
		"HTTP/1.1 relay w",
		"AEROLVM-LINK/1 relay w extra",
		"AEROLVM-LINK/1  w",
		"AEROLVM-LINK/1 relay ",
		"AEROLVM-LINK/1 re\x7flay w",
	} {
		if _, err := parseLinkHeader(bad); err == nil {
			t.Errorf("parse(%q) accepted", bad)
		}
	}
	for _, bad := range [][2]string{{"", ""}, {"re lay", ""}, {"relay", "a b"}, {"relay", strings.Repeat("a", 254)}, {"relay", "a\nb"}} {
		if _, err := formatLinkHeader(bad[0], bad[1]); err == nil {
			t.Errorf("format(%q, %q) accepted", bad[0], bad[1])
		}
	}

	line, err := readLinkLine(strings.NewReader("AEROLVM-LINK/1 call\nPAYLOAD"))
	if err != nil || line != "AEROLVM-LINK/1 call" {
		t.Fatalf("readLinkLine = %q, %v", line, err)
	}
	if _, err := readLinkLine(strings.NewReader(strings.Repeat("a", linkMaxHeaderLine+1) + "\n")); err == nil {
		t.Fatal("an over-long line was read")
	}
	if _, err := readLinkLine(strings.NewReader("no newline")); !errors.Is(err, io.EOF) {
		t.Fatalf("a line cut short = %v, want EOF", err)
	}

	if got := linkReason(errors.New("a\r\nb")); got != "a  b" {
		t.Fatalf("reason = %q", got)
	}
	if got := linkReason(nil); got != "refused" {
		t.Fatalf("nil reason = %q", got)
	}
	if got := linkReason(errors.New(strings.Repeat("x", 2*linkMaxHeaderLine))); len(got) != linkMaxHeaderLine-4 {
		t.Fatalf("long reason not cut: %d bytes", len(got))
	}
	if got := linkReason(errors.New("")); got != "refused" {
		t.Fatalf("empty reason = %q", got)
	}
}

func TestLinkStreamConnStatus(t *testing.T) {
	for _, tc := range []struct {
		status  string
		wantErr string
	}{
		{"OK\nbody", ""},
		{"NO not today\n", "stream refused: not today"},
		{"MAYBE\n", "bad stream status"},
		{"", "read stream status"},
	} {
		a, b := net.Pipe()
		go func() {
			_, _ = io.WriteString(b, tc.status)
			_ = b.Close()
		}()
		c := &linkStreamConn{Conn: a}
		buf := make([]byte, 4)
		n, err := io.ReadFull(c, buf)
		if tc.wantErr == "" {
			if err != nil || string(buf[:n]) != "body" {
				t.Fatalf("status %q: read %q, %v", tc.status, buf[:n], err)
			}
		} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Fatalf("status %q: err = %v, want %q", tc.status, err, tc.wantErr)
		}
		_ = a.Close()
	}
}

func TestLinkConfigValidation(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"gw-1": JoinRoleIngress})
	if _, err := NewLinkServer(LinkServerConfig{}); err == nil {
		t.Fatal("server without TLS accepted")
	}
	if _, err := NewLinkClient(LinkClientConfig{Endpoints: []string{"a:1"}}); err == nil {
		t.Fatal("client without TLS accepted")
	}
	if _, err := NewLinkClient(LinkClientConfig{TLS: tlsByID["gw-1"]}); err == nil {
		t.Fatal("client without endpoints accepted")
	}
	if _, err := NewLinkClient(LinkClientConfig{TLS: tlsByID["gw-1"], Endpoints: []string{"no-port"}}); err == nil {
		t.Fatal("endpoint without a port accepted")
	}
	s, err := NewLinkServer(LinkServerConfig{TLS: tlsByID["gw-1"]})
	if err != nil {
		t.Fatal(err)
	}
	if s.cfg.MaxStreams != DefaultLinkMaxStreams {
		t.Fatalf("default stream cap = %d", s.cfg.MaxStreams)
	}
	if _, err := s.Listen("256.0.0.1:0"); err == nil {
		t.Fatal("listen on a bad address succeeded")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLinkCloseEndsSessions(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "orch-2": JoinRoleServer, "gw-1": JoinRoleIngress})
	srv1, addr1 := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{})
	srv2, addr2 := startLinkServer(t, tlsByID["orch-2"], LinkServerConfig{})
	cli, err := NewLinkClient(LinkClientConfig{TLS: tlsByID["gw-1"], Endpoints: []string{addr1, addr2}})
	if err != nil {
		t.Fatal(err)
	}
	cli.Start()
	linkWait(t, "two sessions", func() bool { return len(cli.Linked()) == 2 && srv1.IsLinked("gw-1") && srv2.IsLinked("gw-1") })
	got := cli.Linked()
	slices.Sort(got)
	if !slices.Equal(got, []string{"orch-1", "orch-2"}) {
		t.Fatalf("linked = %v", got)
	}
	done := make(chan struct{})
	go func() { _ = cli.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return")
	}
	linkWait(t, "servers see the gateway leave", func() bool { return !srv1.IsLinked("gw-1") && !srv2.IsLinked("gw-1") })
	if _, err := cli.Open(context.Background(), "orch-1", LinkStreamCall, ""); !errors.Is(err, ErrLinkNotLinked) {
		t.Fatalf("open after close = %v", err)
	}
}

func TestLinkBadPeers(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{Logger: logger})

	// Plain bytes instead of TLS: refused in the handshake.
	refusals := func() int64 {
		if v, ok := linkSessionRefusals.Get("handshake").(*expvar.Int); ok {
			return v.Value()
		}
		return 0
	}
	before := refusals()
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(raw, "GET / HTTP/1.1\r\n\r\n")
	_, _ = io.ReadAll(raw)
	_ = raw.Close()
	linkWait(t, "handshake refusal counted", func() bool { return refusals() > before })

	// A gateway session that sends a garbage stream header: the stream
	// is refused, the session stays.
	cli := startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{Endpoints: []string{addr}, Logger: logger})
	// Each end registers the session after its own handshake, so the
	// server can list it before the gateway does: wait for both ends.
	var sess *linkSession
	linkWait(t, "linked", func() bool {
		var ok bool
		sess, ok = cli.reg.get("orch-1")
		return ok && srv.IsLinked("gw-1")
	})
	stream, err := sess.mux.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(stream, "HELLO there\n")
	line, err := readLinkLine(stream)
	if err != nil || !strings.HasPrefix(line, "NO ") {
		t.Fatalf("garbage header answered %q, %v", line, err)
	}
	_ = stream.Close()
	if !srv.IsLinked("gw-1") {
		t.Fatal("a bad stream ended the session")
	}

	// A dial to an address nobody listens on fails and is retried.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	_ = ln.Close()
	c, err := NewLinkClient(LinkClientConfig{TLS: tlsByID["gw-1"], Endpoints: []string{dead}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.dial(context.Background(), dead, linkTarget{}); err == nil {
		t.Fatal("dial to a closed port succeeded")
	}
}

func TestLinkSleepCtx(t *testing.T) {
	if err := sleepCtx(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	if err := sleepCtx(context.Background(), time.Millisecond); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepCtx(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("sleep on a done context = %v", err)
	}
	if err := sleepCtx(ctx, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("zero sleep on a done context = %v", err)
	}
}

// linkSpreader is a TCP forwarder that sends each new connection to the
// next backend in turn: one load-balanced endpoint in front of every
// orchestrator node of a cell.
func linkSpreader(t *testing.T, backends []string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var n atomic.Int64
	go func() {
		for {
			down, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", backends[int(n.Add(1)-1)%len(backends)])
			if err != nil {
				_ = down.Close()
				continue
			}
			go func() { _, _ = io.Copy(up, down); _ = up.Close() }()
			go func() { _, _ = io.Copy(down, up); _ = down.Close() }()
		}
	}()
	return ln.Addr().String()
}

func linkRefusals(reason string) int64 {
	if v, ok := linkSessionRefusals.Get(reason).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

// A gateway given one endpoint that fronts three orchestrator nodes holds
// a session to each of them, not just the one the first dial reached
// (the BYOC lab found the cell split: two servers never heard a gateway).
// No aimed dial cuts a session a node already holds, and a node whose
// session ends is reached again through the same endpoint.
func TestLinkClientReachesEveryNodeBehindOneEndpoint(t *testing.T) {
	ids := []string{"orch-1", "orch-2", "orch-3"}
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "orch-2": JoinRoleServer, "orch-3": JoinRoleServer, "gw-1": JoinRoleIngress})
	cell := LinkInfo{}
	for _, id := range ids {
		cell.Servers = append(cell.Servers, LinkMember{NodeID: id, Role: JoinRoleServer})
	}
	srvs := map[string]*LinkServer{}
	var addrs []string
	for _, id := range ids {
		answer := cell
		answer.NodeID = id
		srv, addr := startLinkServer(t, tlsByID[id], LinkServerConfig{Handlers: map[string]LinkStreamHandler{
			LinkStreamSync: linkSyncHandler(func(string, LinkReport) {}, func() LinkInfo { return answer }),
		}})
		srvs[id], addrs = srv, append(addrs, addr)
	}
	front := linkSpreader(t, addrs)
	cli := startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{Endpoints: []string{front}})
	everyNode := func() bool {
		if len(cli.Linked()) != len(ids) {
			return false
		}
		for _, srv := range srvs {
			if !srv.IsLinked("gw-1") {
				return false
			}
		}
		return true
	}
	linkWait(t, "a session to every node", everyNode)
	held := map[string]*linkSession{}
	for id, srv := range srvs {
		held[id], _ = srv.reg.get("gw-1")
	}
	// The loops have nothing left to aim at: they wait, and no dial
	// replaces a held session.
	time.Sleep(3 * linkAimSpread)
	for id, srv := range srvs {
		if cur, _ := srv.reg.get("gw-1"); cur != held[id] || cur.mux.IsClosed() {
			t.Fatalf("%s's session was replaced while every node was held", id)
		}
	}

	// orch-2's session ends: a loop aims there again and gets it back
	// through the shared endpoint; the other two are untouched.
	_ = held["orch-2"].mux.Close()
	linkWait(t, "orch-2 back", func() bool {
		cur, ok := srvs["orch-2"].reg.get("gw-1")
		return ok && cur != held["orch-2"] && everyNode()
	})
	for _, id := range []string{"orch-1", "orch-3"} {
		if cur, _ := srvs[id].reg.get("gw-1"); cur != held[id] || cur.mux.IsClosed() {
			t.Fatalf("%s's session was cut while orch-2 was redialed", id)
		}
	}
}

// A dial aimed at another node is refused at the ClientHello, so the
// session the gateway already holds there stands; a dial aimed at the
// node itself is taken. A node that does not check aims is caught by the
// gateway, which never uses the session.
func TestLinkAimedDials(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{})
	startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{Endpoints: []string{addr}})
	linkWait(t, "linked", func() bool { return srv.IsLinked("gw-1") })
	held, _ := srv.reg.get("gw-1")

	probe, err := NewLinkClient(LinkClientConfig{TLS: tlsByID["gw-1"], Endpoints: []string{addr}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = probe.Close() })
	before, missesBefore := linkRefusals("aimed_elsewhere"), linkAimMisses.Value()
	if _, err := probe.dial(context.Background(), addr, linkTarget{id: "orch-2"}); !errors.Is(err, errLinkAimMissed) {
		t.Fatalf("dial aimed at orch-2 through orch-1 = %v, want a miss", err)
	}
	linkWait(t, "the refusal counted", func() bool { return linkRefusals("aimed_elsewhere") == before+1 })
	if cur, _ := srv.reg.get("gw-1"); cur != held || held.mux.IsClosed() {
		t.Fatal("a missed aim cut the gateway's session")
	}
	if linkAimMisses.Value() != missesBefore {
		t.Fatal("dial counted a miss; the loop counts them")
	}
	sess, err := probe.dial(context.Background(), addr, linkTarget{id: "orch-1"})
	if err != nil || sess.peerID != "orch-1" || sess.endpoint != addr {
		t.Fatalf("dial aimed at orch-1 = %+v, %v", sess, err)
	}

	// A plain cluster TLS server (no aim check) answers as orch-1.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsByID["orch-1"].serverConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); _, _ = io.Copy(io.Discard, c) }()
		}
	}()
	if _, err := probe.dial(context.Background(), ln.Addr().String(), linkTarget{id: "orch-2"}); !errors.Is(err, errLinkAimMissed) || !strings.Contains(err.Error(), `reached "orch-1"`) {
		t.Fatalf("aimed dial to a server that ignores aims = %v", err)
	}
}

func TestLinkAimALPN(t *testing.T) {
	for _, id := range []string{"orch-1", "aerolvm-server-0", "n\x00odd"} {
		got, ok := linkAimOf([]string{"h2", linkAimALPN(id)})
		if !ok || got != id {
			t.Errorf("round trip %q = %q, %v", id, got, ok)
		}
	}
	if linkAimALPN("") != "" || linkAimALPN(strings.Repeat("x", 120)) != "" {
		t.Error("an empty or too long id got an aim")
	}
	if got, ok := linkAimOf([]string{linkAimALPNPrefix + "zz"}); !ok || got != "" {
		t.Errorf("malformed aim = %q, %v; want a refusal", got, ok)
	}
	if _, ok := linkAimOf([]string{"h2", "http/1.1"}); ok {
		t.Error("an unaimed hello read as aimed")
	}
}

// The bookkeeping behind the cover loops: a loop past the count retires,
// a loop with nothing to aim at waits, and two loops never aim at the
// same node.
func TestLinkClientCoverBookkeeping(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"gw-1": JoinRoleIngress})
	c, err := NewLinkClient(LinkClientConfig{TLS: tlsByID["gw-1"], Endpoints: []string{"127.0.0.1:1"}})
	if err != nil {
		t.Fatal(err)
	}
	if c.endpointAt(0) != "" {
		t.Fatal("an endpoint before Start")
	}
	// No answer yet: a loop dials unaimed, then back to its last node.
	if target, ok := c.aim(linkTarget{}); !ok || target != (linkTarget{}) {
		t.Fatalf("first aim = %+v, %v", target, ok)
	}
	if target, ok := c.aim(linkTarget{id: "orch-2"}); !ok || target != (linkTarget{id: "orch-2"}) {
		t.Fatalf("aim before an answer = %+v, %v", target, ok)
	}
	c.infos.put(LinkInfo{NodeID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1"}, {NodeID: "orch-2"}}}, time.Now())
	if target, ok := c.aim(linkTarget{id: "orch-2"}); !ok || target != (linkTarget{id: "orch-2"}) {
		t.Fatalf("aim back at the last node = %+v, %v", target, ok)
	}
	if target, ok := c.aim(linkTarget{}); !ok || target != (linkTarget{id: "orch-1"}) {
		t.Fatalf("second loop = %+v, %v; want the other node", target, ok)
	}
	if target, ok := c.aim(linkTarget{}); ok {
		t.Fatalf("a third loop aimed at %+v while both nodes are aimed at", target)
	}
	c.release(linkTarget{id: "orch-1"})
	c.release(linkTarget{})
	if target, ok := c.aim(linkTarget{id: "gone"}); !ok || target != (linkTarget{id: "orch-1"}) {
		t.Fatalf("after a release = %+v, %v", target, ok)
	}

	c.mu.Lock()
	c.coverWant, c.coverRunning = 2, map[int]bool{0: true, 1: true}
	c.mu.Unlock()
	if c.retireCover(1) {
		t.Fatal("a needed cover loop retired")
	}
	c.mu.Lock()
	c.coverWant = 1
	c.mu.Unlock()
	if !c.retireCover(1) || c.coverRunning[1] || !c.coverRunning[0] {
		t.Fatalf("cover 1 past the count: running %v", c.coverRunning)
	}

	start := time.Now()
	if !c.idle(context.Background()) || time.Since(start) < linkIdleRecheck {
		t.Fatal("idle returned early")
	}
	_ = c.Close()
	if c.idle(c.ctx) {
		t.Fatal("idle after Close")
	}
	if !c.retireCover(0) {
		t.Fatal("a cover loop outlived Close")
	}
	c.mu.Lock()
	c.reconcileCoversLocked()
	running := len(c.coverRunning)
	c.mu.Unlock()
	if running != 0 {
		t.Fatalf("covers started after Close: %d", running)
	}
}
