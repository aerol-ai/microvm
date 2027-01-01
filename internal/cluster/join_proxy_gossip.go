package cluster

import (
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/joinproxy"
)

// A server says in gossip ("jp", pkg/gossipwire) which join listener it
// runs behind trusted proxies (#2785): joinproxy.Token of its ranges and
// mode. The members API carries it, and the Kubernetes operator asks the
// link routers to send the PROXY header only once every server reports
// one (status.joinProxy). So the routers never send the header to a
// server whose build cannot take it, whatever its pod's settings say.
//
// It goes into the first record this server gossips (joinProxyToken), not
// after the listener starts: between the two, a server just restarted
// would read as one that takes no header, and the operator would take
// the routers' header away in the middle of a restart. It is cleared if
// the listener then fails to start, and otherwise never changes while
// the server runs: the settings are read only at start. It is "" with no
// trusted range, so such a server's record is byte for byte what it was.

// joinProxyToken is the "jp" of a node with cfg: "" unless it is a server
// (a mixed node included) that opens the join listener with trusted
// proxies (config keeps the ranges only then).
func joinProxyToken(cfg config.Config) string {
	if !cfg.IsServer() || cfg.ClusterJoinListenAddr == "" {
		return ""
	}
	return joinproxy.Token(cfg.ClusterJoinTrustedProxies, cfg.ClusterJoinProxyHeader == config.JoinProxyHeaderOptional)
}

// joinProxyAnnounceTimeout bounds how long the "jp" update waits to go
// out. A timeout loses nothing: the record is already changed, and the
// next push-pull carries it.
const joinProxyAnnounceTimeout = time.Second

// publishJoinProxy sets "jp" and sends the record, on its own goroutine,
// so it never holds up the daemon's start.
func (c *Cluster) publishJoinProxy(token string) {
	g := c.gossip
	if g.setJoinProxy(token) {
		go func() { _ = g.announce(joinProxyAnnounceTimeout) }()
	}
}

// setJoinProxy sets "jp" in this node's record and reports whether it
// changed. It does not send it: announce does.
func (g *gossipNode) setJoinProxy(token string) bool {
	if g == nil || g.delegate == nil {
		return false
	}
	g.delegate.mu.Lock()
	changed := g.delegate.joinProxy != token
	g.delegate.joinProxy = token
	g.delegate.mu.Unlock()
	if changed {
		g.delegate.refreshMeta()
	}
	return changed
}
