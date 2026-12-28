package cluster

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestLinkRekeyMoveFitsTheGrace: every lane has moved to the new key well
// before the old one stops being accepted.
func TestLinkRekeyMoveFitsTheGrace(t *testing.T) {
	if got := defaultLinkOwnKeyCheck + defaultLinkRekeyMoveSpread + defaultLinkRekeyProven; got > rekeyGrace/2 {
		t.Fatalf("a lane may move %v after a renewal; the old key is accepted for %v", got, rekeyGrace)
	}
}

// TestLinkRekeyMayMove: one lane goes first, never the gateway's only
// session; the others wait until a session on the new key has stayed open
// rekeyProven.
func TestLinkRekeyMayMove(t *testing.T) {
	c := &LinkClient{reg: newLinkRegistry(), cfg: LinkClientConfig{rekeyProven: time.Hour}}
	a := linkPipeSession(t, "orch-1", 0)
	a.ownKey = "old"
	c.reg.put(a)
	if c.mayMove(a, "new") {
		t.Fatal("the gateway's only session went first")
	}
	b := linkPipeSession(t, "orch-2", 0)
	b.ownKey = "old"
	c.reg.put(b)
	if !c.mayMove(a, "new") {
		t.Fatal("no lane may go first")
	}
	if c.mayMove(b, "new") {
		t.Fatal("a second lane went before a session showed the cell takes the key")
	}
	// The first lane's redial, on the new key.
	n := linkPipeSession(t, "orch-1", 0)
	n.ownKey = "new"
	c.reg.put(n)
	if c.mayMove(b, "new") {
		t.Fatal("followed a session on the new key before it stayed open rekeyProven")
	}
	n.started = time.Now().Add(-time.Hour)
	if !c.mayMove(b, "new") {
		t.Fatal("did not follow a session that has stayed open on the new key")
	}
	// A closed session shows nothing.
	_ = n.mux.Close()
	if c.mayMove(b, "new") {
		t.Fatal("followed a closed session")
	}
	// A later key has its own first lane (with another session open).
	if c.mayMove(b, "newer") {
		t.Fatal("the gateway's only open session went first")
	}
	c.reg.put(linkPipeSession(t, "orch-3", 0))
	if !c.mayMove(b, "newer") {
		t.Fatal("a later key found its first lane taken")
	}
}

func readLinkTestKey(t *testing.T, dir string) *rsa.PrivateKey {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, tlsNodeKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("node.key holds no PEM block")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// TestLinkLanesMoveToANewKey is the regression test for #1946 item 4: after
// a renewal that changes a gateway's key, each of its lanes reopens with the
// new key, each after a delay of its own, so the lanes do not all stay on
// the old key until the grace ends them together. A renewal that keeps the
// key moves nothing, and a key the cell refuses costs only the lane that
// tried it first.
func TestLinkLanesMoveToANewKey(t *testing.T) {
	dirs, ca := linkTestTLSDirsCA(t, map[string]string{"orch-1": JoinRoleServer, "gw-1": JoinRoleIngress})
	tlsByID := map[string]*ClusterTLS{}
	for id, dir := range dirs {
		ct, err := loadClusterTLS(dir)
		if err != nil {
			t.Fatal(err)
		}
		tlsByID[id] = ct
	}
	// refused is a key the orchestrator node does not take, as for a key
	// changed outside the cell's renewal.
	var refused atomic.Value
	refused.Store("")
	answer := LinkInfo{NodeID: "orch-1", Servers: []LinkMember{{NodeID: "orch-1", Role: JoinRoleServer}}, Lanes: 2}
	srv, addr := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{
		Lanes: 2,
		Authorize: func(_ string, leaf *x509.Certificate) error {
			if CertKeyHash(leaf) == refused.Load().(string) {
				return errors.New("key not admitted")
			}
			return nil
		},
		Handlers: map[string]LinkStreamHandler{
			LinkStreamCall: echoHandler,
			LinkStreamSync: linkSyncHandler(func(string, LinkReport) {}, func() LinkInfo { return answer }),
		},
	})
	const spread = 400 * time.Millisecond
	var draws atomic.Int64
	startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{
		Endpoints:       []string{addr},
		ownKeyCheck:     10 * time.Millisecond,
		rekeyMoveSpread: spread,
		rekeyProven:     500 * time.Millisecond,
		// Each lane draws its own delay over the spread. The redial's
		// spread is cut short so the test does not wait on it.
		jitter: func(n int64) int64 {
			if n == int64(spread) {
				draws.Add(1)
			}
			return n / 8
		},
	})
	linkWait(t, "two lanes", func() bool { return linkLaneCount(srv.reg, "gw-1") == 2 })
	keysOf := func() map[string]int {
		out := map[string]int{}
		for _, sess := range linkLanesOf(srv.reg, "gw-1") {
			// A lane is empty (nil) for the moment it redials.
			if sess != nil {
				out[CertKeyHash(sess.leaf)]++
			}
		}
		return out
	}
	waitKeys := func(what, hash string, want int) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for keysOf()[hash] != want {
			if time.Now().After(deadline) {
				t.Fatalf("%s: lanes %v after 20 s; want %d on %.12s", what, keysOf(), want, hash)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	oldKey := readLinkTestKey(t, dirs["gw-1"])
	oldHash, err := PublicKeyHash(&oldKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := keysOf(); got[oldHash] != 2 {
		t.Fatalf("lanes before the renewal: %v, want both on the old key", got)
	}
	before := linkLanesOf(srv.reg, "gw-1")
	moves := linkRekeyMoves.Value()

	// A renewal that keeps the key: the lanes stay as they are.
	ca.renew(t, dirs["gw-1"], "gw-1", JoinRoleIngress, oldKey)
	time.Sleep(30 * 10 * time.Millisecond)
	after := linkLanesOf(srv.reg, "gw-1")
	if len(after) != 2 || after[0] != before[0] || after[1] != before[1] || linkRekeyMoves.Value() != moves {
		t.Fatalf("a renewal with the same key moved lanes (%d moves)", linkRekeyMoves.Value()-moves)
	}

	// A new key the cell refuses: the lane that goes first is refused on
	// its redial, and the other stays on the old key.
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	newHash, err := PublicKeyHash(&newKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	refused.Store(newHash)
	refusals := expvarMapInt(linkSessionRefusals, "authorize")
	ca.renew(t, dirs["gw-1"], "gw-1", JoinRoleIngress, newKey)
	linkWait(t, "the first lane to move", func() bool { return linkRekeyMoves.Value()-moves == 1 })
	linkWait(t, "its redial refused", func() bool { return expvarMapInt(linkSessionRefusals, "authorize") > refusals })
	// Many rounds of the other lane's check (10 ms) and delay (50 ms).
	time.Sleep(time.Second)
	if got := linkRekeyMoves.Value() - moves; got != 1 {
		t.Fatalf("lanes moved to a key the cell refuses: %d, want only the first", got)
	}
	if got := keysOf(); got[oldHash] != 1 || got[newHash] != 0 {
		t.Fatalf("lanes with a refused key: %v; want one left on the old key", got)
	}

	// The cell takes the key: the first lane's redial gets in, and the
	// other lane follows once it has stayed open.
	refused.Store("")
	waitKeys("after the cell took the new key", newHash, 2)
	if got := linkRekeyMoves.Value() - moves; got != 2 {
		t.Fatalf("lane moves counted %d, want 2", got)
	}
	if got := draws.Load(); got < 2 {
		t.Fatalf("delays drawn over the spread: %d, want one per lane at least", got)
	}
}

// TestLinkMoveOffOldKeyEdges covers the paths around a lane's move: the
// key read from a certificate (with or without its parsed leaf), a
// gateway with no certificate to read, a session with no key, a ctx that
// ends in the lane's delay, and the move itself with a logger.
func TestLinkMoveOffOldKeyEdges(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gw-1"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	want, err := PublicKeyHash(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		cert *tls.Certificate
		want string
	}{
		{"no certificate", nil, ""},
		{"no DER", &tls.Certificate{}, ""},
		{"DER that does not parse", &tls.Certificate{Certificate: [][]byte{{1, 2, 3}}}, ""},
		{"DER only", &tls.Certificate{Certificate: [][]byte{der}}, want},
		{"parsed leaf", &tls.Certificate{Certificate: [][]byte{der}, Leaf: leaf}, want},
	} {
		if got := tlsCertKeyHash(tc.cert); got != tc.want {
			t.Errorf("%s: key %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := (&LinkClient{}).currentOwnKey(); got != "" {
		t.Fatalf("a gateway with no certificate read key %q", got)
	}

	ends := func(what string, f func()) {
		t.Helper()
		done := make(chan struct{})
		go func() { f(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: moveOffOldKey did not return", what)
		}
	}
	var logs bytes.Buffer
	drew := make(chan struct{}, 1)
	c := &LinkClient{reg: newLinkRegistry(), cfg: LinkClientConfig{
		TLS:             &ClusterTLS{nodeCert: tls.Certificate{Certificate: [][]byte{der}}},
		Logger:          slog.New(slog.NewTextHandler(&logs, nil)),
		ownKeyCheck:     time.Millisecond,
		rekeyMoveSpread: time.Hour,
		rekeyProven:     time.Hour,
		jitter: func(n int64) int64 {
			select {
			case drew <- struct{}{}:
			default:
			}
			return n
		},
	}}
	keyless := linkPipeSession(t, "orch-1", 0)
	ends("a session with no key", func() { c.moveOffOldKey(context.Background(), keyless) })
	if keyless.mux.IsClosed() {
		t.Fatal("a session with no key was moved")
	}

	old := linkPipeSession(t, "orch-1", 0)
	old.ownKey = "old"
	c.reg.put(old)
	c.reg.put(linkPipeSession(t, "orch-2", 0))
	moves := linkRekeyMoves.Value()
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { c.moveOffOldKey(ctx, old); close(ended) }()
	select {
	case <-drew: // the lane is in its delay now
	case <-time.After(10 * time.Second):
		t.Fatal("the lane drew no delay after its key changed")
	}
	cancel()
	ends("a ctx that ends in the delay", func() { <-ended })
	if old.mux.IsClosed() || linkRekeyMoves.Value() != moves {
		t.Fatal("a lane whose ctx ended in its delay was moved")
	}

	c.cfg.rekeyMoveSpread = 0
	ends("a lane on the old key", func() { c.moveOffOldKey(context.Background(), old) })
	if !old.mux.IsClosed() || linkRekeyMoves.Value() != moves+1 {
		t.Fatalf("the lane on the old key: closed %v, moves %d", old.mux.IsClosed(), linkRekeyMoves.Value()-moves)
	}
	if !strings.Contains(logs.String(), "reopening a lane with this node's new key") {
		t.Fatalf("the move was not logged: %q", logs.String())
	}
}
