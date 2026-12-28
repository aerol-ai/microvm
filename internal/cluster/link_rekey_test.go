package cluster

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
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
