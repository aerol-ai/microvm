package cluster

import (
	"expvar"
	"sync/atomic"
	"time"
)

// Who holds the cluster CA key (#2473). Every join and every certificate
// renewal is signed with it, by a server that holds it. A server that
// joined with a token got it in the join answer (D5), and `sandboxd adopt`
// fetches it from another server. A server that joined the old CSR way
// (cluster-join.sh with cluster-sign-node.sh) never got it. So on such a
// cluster the seed can be the only holder, and if the seed's machine is
// lost no node can join or renew; once the 90-day certificates run out,
// Raft stops. Each server says whether it holds the key, in two places:
//
//	aerolvm_cluster_ca_key_held  1 or 0, for SandboxdClusterCAKeyOnTooFewServers
//	gossip "ck"                  for `aerolvm describe node`
//
// Both read the signer this server loaded: from its CA store at start
// (startJoinService, a read it already made) or from adopt (ensureCAKey).
// So a scrape does no I/O, and the two never disagree. A ca.key deleted
// while sandboxd runs still counts until the next start: the server can
// still sign with the key it loaded until then.
//
// Only a server that signs with the cluster's own CA says anything. A
// gateway or worker never holds the key, and in external-CA mode no node
// does (the bank's issuer signs), so the gauge is absent there and the
// alert cannot fire. With cluster mode off there is no Cluster, so the
// gauge is absent too.

// caKeyHeldSource is the server the gauge reads: the last one in this
// process to load or install its CA (one per process in production).
var caKeyHeldSource atomic.Pointer[Cluster]

func init() {
	// A nil value is "null", which both exporters skip (pkg/api
	// prometheus.go, internal/observability expvar.go): no series at all
	// on a node that has nothing to say.
	expvar.Publish("aerolvm_cluster_ca_key_held", expvar.Func(func() any { return caKeyHeldGauge(caKeyHeldSource.Load()) }))
}

// caKeyHeldGauge is the gauge's value for c: 1, 0, or nil for no series.
func caKeyHeldGauge(c *Cluster) any {
	held := c.caKeyHeldNow()
	switch {
	case held == nil:
		return nil
	case *held:
		return 1
	}
	return 0
}

// caKeyHeldNow says whether this server holds a CA signer, or nil in
// external-CA mode, where no node does. A Cluster is always a server
// (New refuses other roles).
func (c *Cluster) caKeyHeldNow() *bool {
	if c == nil || c.cfg.ClusterExternalCA {
		return nil
	}
	held := c.ca.get() != nil
	return &held
}

// caKeyAnnounceTimeout bounds how long the "ck" update waits to go out.
// A timeout loses nothing: the record is already changed here, and the
// next push-pull carries it.
const caKeyAnnounceTimeout = time.Second

// publishCAKeyHeld points the gauge at this server and gossips "ck" after
// the CA store is loaded or a key is installed. The record changes here, in
// order under caKeyMu, so two calls never leave the older answer behind.
// The send runs on its own goroutine: it never holds up the daemon's start
// or an adopt call.
func (c *Cluster) publishCAKeyHeld() {
	c.caKeyMu.Lock()
	held := c.caKeyHeldNow()
	if held == nil {
		c.caKeyMu.Unlock()
		return
	}
	caKeyHeldSource.Store(c)
	g := c.gossip
	changed := g.setCAKeyHeld(held)
	c.caKeyMu.Unlock()
	if changed {
		// g, read once here: the send goes through the node whose record
		// just changed, never through a later read of the field.
		go func() { _ = g.announce(caKeyAnnounceTimeout) }()
	}
}

// unpublishCAKeyHeld drops the gauge's series when this server closes, if
// it is still the one the gauge reads.
func (c *Cluster) unpublishCAKeyHeld() {
	caKeyHeldSource.CompareAndSwap(c, nil)
}

// setCAKeyHeld sets "ck" in this node's record and reports whether it
// changed. It does not send it: announce does.
func (g *gossipNode) setCAKeyHeld(held *bool) bool {
	if g == nil || g.delegate == nil {
		return false
	}
	var next *bool
	if held != nil {
		v := *held
		next = &v
	}
	g.delegate.mu.Lock()
	prev := g.delegate.caKeyHeld
	changed := (prev == nil) != (next == nil) || (prev != nil && *prev != *next)
	g.delegate.caKeyHeld = next
	g.delegate.mu.Unlock()
	if changed {
		g.delegate.refreshMeta()
	}
	return changed
}

// announce sends this node's current record to its peers, waiting at most
// timeout. It reads the record when it runs, so a late send carries the
// newest one.
func (g *gossipNode) announce(timeout time.Duration) error {
	if g == nil || g.ml == nil {
		return nil
	}
	return g.ml.UpdateNode(timeout)
}
