package cluster

// A gateway's lanes move to its new key one at a time (#1946 item 4).
//
// A renewal that changes a node's key leaves the old key accepted for
// rekeyGrace (fsm_join.go). A lane a gateway opened with the old
// certificate stays up until an orchestrator node's sweep refuses it
// (LinkServer.recheckSessions), and every lane of a gateway was opened
// before the renewal, so all of them ended together when the grace ran out:
// the gateway lost its whole link for the length of a redial. Now each lane
// compares the key it was opened with against the key this gateway would
// present on a new handshake. Once they differ, the lane ends after a delay
// of its own, drawn over the spread, and its loop redials it with the new
// certificate while the gateway's other lanes carry the traffic. A renewal
// that keeps the key moves nothing.
//
// One lane goes first. The others follow only once a session on the new key
// has stayed open a while, which shows the cell takes the key. The cell's
// own renewal records the new key before the node writes it
// (Cluster.RenewNodeCert), so it always does. A key changed any other way
// (by hand, or an external CA set to make new keys, which the operator
// does not do) may be refused: then it costs the lane that went first, and
// the others stay on the old key as before. A gateway's only session never
// goes first, so a gateway with one session moves nothing it could lose.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"expvar"
	"time"
)

const (
	// defaultLinkOwnKeyCheck is how often a lane compares its key with the
	// current one. The read stats node.crt and node.key and parses them
	// only when they changed (certificateForHandshake).
	defaultLinkOwnKeyCheck = 30 * time.Second
	// defaultLinkRekeyMoveSpread spreads the lanes' moves. Check plus
	// spread stays well inside rekeyGrace, so every lane has moved before
	// the old key stops being accepted (TestLinkRekeyMoveFitsTheGrace).
	defaultLinkRekeyMoveSpread = 5 * time.Minute
	// defaultLinkRekeyProven is how long a session on the new key stays
	// open before the other lanes follow it. An orchestrator node refuses
	// a key it does not take right after the handshake (checkGateway).
	defaultLinkRekeyProven = linkStableSession
)

// linkRekeyMoves counts lanes a gateway ended to reopen them with its new
// key.
var linkRekeyMoves = expvar.NewInt("aerolvm_cluster_link_rekey_moves_total")

// tlsCertKeyHash is CertKeyHash for a certificate a handshake presents; ""
// when it has none.
func tlsCertKeyHash(cert *tls.Certificate) string {
	if cert == nil || len(cert.Certificate) == 0 {
		return ""
	}
	leaf := cert.Leaf
	if leaf == nil {
		parsed, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return ""
		}
		leaf = parsed
	}
	return CertKeyHash(leaf)
}

// currentOwnKey is the key this gateway presents on its next handshake; ""
// when its certificate cannot be read, which moves nothing.
func (c *LinkClient) currentOwnKey() string {
	cert, err := c.cfg.TLS.certificateForHandshake()
	if err != nil {
		return ""
	}
	return tlsCertKeyHash(cert)
}

// moveOffOldKey ends sess once this gateway's key is no longer the one sess
// was opened with, after its own delay over the spread, when mayMove lets
// it. It returns when sess ends, for whatever reason, or ctx does.
func (c *LinkClient) moveOffOldKey(ctx context.Context, sess *linkSession) {
	if sess.ownKey == "" {
		return
	}
	tick := time.NewTicker(c.cfg.ownKeyCheck)
	defer tick.Stop()
	wait := func(ch <-chan time.Time) bool {
		select {
		case <-ctx.Done():
			return false
		case <-sess.mux.CloseChan():
			return false
		case <-ch:
			return true
		}
	}
	for wait(tick.C) {
		cur := c.currentOwnKey()
		if cur == "" || cur == sess.ownKey {
			continue
		}
		delay := time.NewTimer(time.Duration(c.cfg.jitter(int64(c.cfg.rekeyMoveSpread))))
		ok := wait(delay.C)
		delay.Stop()
		if !ok {
			return
		}
		// Not yet: another lane went first and has not shown that the
		// cell takes the key. The next round draws a new delay, so the
		// lanes spread again once it has.
		if c.currentOwnKey() != cur || !c.mayMove(sess, cur) {
			continue
		}
		linkRekeyMoves.Add(1)
		if c.cfg.Logger != nil {
			c.cfg.Logger.Info("cluster link: reopening a lane with this node's new key", "orchestrator", sess.peerID, "lane", sess.lane)
		}
		_ = sess.mux.Close()
		return
	}
}

// mayMove reports whether sess may end now to reopen with key: once a
// session on key has stayed open rekeyProven, or as the first to try key.
// The first must leave another open session behind.
func (c *LinkClient) mayMove(sess *linkSession, key string) bool {
	proven, others := c.reg.onKey(sess, key, c.cfg.rekeyProven)
	if proven {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rekeyFirst == key || !others {
		return false
	}
	c.rekeyFirst = key
	return true
}

// onKey reports whether an open session presented key and has stayed open
// at least proven, and whether one other than self is open.
func (r *linkRegistry) onKey(self *linkSession, key string, proven time.Duration) (bool, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	others := false
	for _, lanes := range r.sessions {
		for _, s := range lanes {
			if s == nil || s.mux.IsClosed() {
				continue
			}
			if s.ownKey == key && time.Since(s.started) >= proven {
				return true, true
			}
			if s != self {
				others = true
			}
		}
	}
	return false, others
}
