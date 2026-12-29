package cluster

// The link's round trip (#2050, plans/managed-sandbox-plane.md Phase 7
// item 8). A slow link that stays up showed in no metric: the cell link
// gauge says up, and nothing redials. A gateway now keeps the time each of
// its keepalive pings takes, and exports the slowest last ping of its
// sessions to each orchestrator node:
//
//	aerolvm_cluster_link_rtt_seconds{key="<orchestrator node id>"}
//
// The pings are the keepalive's own. yamux's keepalive throws the round
// trip away, so a gateway's session runs this one instead, at the same
// interval: the link carries no more pings than before, and a ping that
// fails still ends the session. The orchestrator's end keeps yamux's.
// A key goes away when the gateway holds no session to that node, so a
// dead link reads as no value, not as a fast one. One key per server keeps
// the label count at the cell's server count.

import (
	"errors"
	"expvar"
	"log/slog"
	"time"

	"github.com/hashicorp/yamux"
)

var linkRTT = expvar.NewMap("aerolvm_cluster_link_rtt_seconds")

// linkClientMuxConfig is a gateway session's yamux config: linkMuxConfig
// without yamux's keepalive, which keepAlive takes the place of. With both,
// the link would carry two pings a second.
func linkClientMuxConfig(logger *slog.Logger) *yamux.Config {
	cfg := linkMuxConfig(logger)
	cfg.EnableKeepAlive = false
	return cfg
}

// keepAlive pings sess every keepAlive interval, as yamux's keepalive
// does, and keeps each round trip. It returns when sess ends; a ping that
// fails ends it.
func (c *LinkClient) keepAlive(sess *linkSession) {
	for {
		t := time.NewTimer(c.cfg.keepAlive)
		select {
		case <-sess.mux.CloseChan():
			t.Stop()
			return
		case <-t.C:
		}
		rtt, err := sess.mux.Ping()
		if err != nil {
			if !errors.Is(err, yamux.ErrSessionShutdown) {
				if c.cfg.Logger != nil {
					c.cfg.Logger.Warn("cluster link: keepalive failed; ending the session", "orchestrator", sess.peerID, "lane", sess.lane, "error", err)
				}
				_ = sess.mux.Close()
			}
			return
		}
		// 1 ns at least, so a measured round trip is never "none yet".
		sess.rtt.Store(max(int64(rtt), 1))
		c.publishRTT(sess.peerID)
	}
}

// publishRTT sets peer's round trip to the slowest last ping of its open
// sessions, so one lane stuck behind loss shows; with none measured, the
// key goes away. Each call reads the registry afresh, under rttMu, so a
// late call cannot put back a key for a node with no session.
func (c *LinkClient) publishRTT(peer string) {
	c.rttMu.Lock()
	defer c.rttMu.Unlock()
	worst, ok := c.reg.slowestRTT(peer)
	if !ok {
		linkRTT.Delete(peer)
		return
	}
	v := new(expvar.Float)
	v.Set(worst.Seconds())
	linkRTT.Set(peer, v)
}

// slowestRTT is the slowest last round trip of peer's open sessions, and
// whether any has one.
func (r *linkRegistry) slowestRTT(peer string) (time.Duration, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var worst time.Duration
	ok := false
	for _, s := range r.sessions[peer] {
		if s == nil || s.mux.IsClosed() {
			continue
		}
		if d := time.Duration(s.rtt.Load()); d > 0 {
			worst, ok = max(worst, d), true
		}
	}
	return worst, ok
}
