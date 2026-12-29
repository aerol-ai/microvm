package cluster

// Reverse dial over the link (BYOC Phase 1 item 2).
//
// The orchestrator reaches a data-plane node by opening a "relay <node id>"
// stream on a gateway's link session. The gateway dials the node inside the
// data plane and splices the bytes. The orchestrator's node-pinned mTLS
// client runs over the stream end to end, so no handler changes and the
// gateway cannot read the call or pose as the node.
//
//	orchestrator                     gateway gw-1                worker w-7
//	ClientForPeer("w-7")
//	  DialContext ── relay w-7 ──►   lookup w-7 in its gossip:
//	                                 alive? worker? port 7002?
//	                                 dial w-7:7002 ───────────►  internal mTLS
//	  TLS (node:w-7) ◄════════ spliced bytes ═════════════════►  listener
//
// The relay limit (ER11, D31): the orchestrator sends only a node id. The
// gateway looks it up in its own data-plane gossip and dials only a worker
// it sees alive, at that worker's internal address, on the internal port.
// It refuses an unknown id, another gateway, a dead worker, any other port
// and any raw address, and counts each refusal. A relay to the gateway's
// own id reaches the gateway's own internal listener.

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/aerol-ai/microvm/internal/config"
)

var (
	linkRelayRefusals = expvar.NewMap("aerolvm_cluster_link_relay_refusals_total")
	linkRelayDials    = expvar.NewMap("aerolvm_cluster_link_relay_dials_total")
)

// Relay refusal reasons, the keys of linkRelayRefusals.
const (
	linkRelayUnknown = "unknown"
	linkRelayRole    = "role"
	linkRelayDead    = "dead"
	linkRelayAddress = "address"
	linkRelayPort    = "port"
	linkRelayDial    = "dial"
)

// linkRelayRefusalReasons is every key of linkRelayRefusals.
var linkRelayRefusalReasons = []string{linkRelayUnknown, linkRelayRole, linkRelayDead, linkRelayAddress, linkRelayPort, linkRelayDial}

func init() {
	// Every series exists from the start, at 0 (#2074). A key first made
	// by a refusal would be born at 1, and increase() sees no rise in a
	// series that starts there, so a gateway's first refusal would not
	// count toward SandboxdLinkRelayRefused (role, address and port).
	for _, reason := range linkRelayRefusalReasons {
		linkRelayRefusals.Add(reason, 0)
	}
}

// linkRelayError is a refusal with its counted reason.
type linkRelayError struct {
	reason string
	err    error
}

func (e *linkRelayError) Error() string { return e.err.Error() }
func (e *linkRelayError) Unwrap() error { return e.err }

// linkRelayPolicy is the gateway's half: which node a relay may reach.
type linkRelayPolicy struct {
	selfID string
	// selfAddr is this gateway's own internal listener (host:port), the
	// target of a relay to the gateway's own id.
	selfAddr string
	// port is the only port a relay may reach on a worker.
	port string
	// lookup reads this gateway's own data-plane gossip.
	lookup func(id string) (Member, bool)
	dial   func(ctx context.Context, network, addr string) (net.Conn, error)
}

// newLinkRelayPolicy builds the gateway's relay policy. internalListen is
// the data plane's internal listener address (SB_CLUSTER_INTERNAL_LISTEN);
// its port is the one port a relay may reach.
func newLinkRelayPolicy(selfID, internalListen string, lookup func(string) (Member, bool)) (*linkRelayPolicy, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(internalListen))
	if err != nil || port == "" || port == "0" {
		return nil, fmt.Errorf("cluster link: relay needs the internal listener's port, got %q", internalListen)
	}
	// A relay to the gateway's own id dials its own listener: loopback
	// when it listens on every address, else the address it binds. With
	// SB_CLUSTER_INTERNAL_LISTEN on one IP, loopback found nothing there.
	self := "127.0.0.1"
	if ip, err := netip.ParseAddr(host); host != "" && (err != nil || !ip.IsUnspecified()) {
		self = host
	}
	return &linkRelayPolicy{
		selfID:   selfID,
		selfAddr: net.JoinHostPort(self, port),
		port:     port,
		lookup:   lookup,
		dial:     newInternalDialer().DialContext,
	}, nil
}

// target is where a relay for nodeID may go, or why it may not.
func (p *linkRelayPolicy) target(nodeID string) (string, error) {
	if nodeID == "" {
		return "", &linkRelayError{linkRelayUnknown, errors.New("relay names no node")}
	}
	if nodeID == p.selfID {
		return p.selfAddr, nil
	}
	m, err := dataPlaneWorker(p.lookup, nodeID)
	if err != nil {
		return "", err
	}
	u, _ := url.Parse(strings.TrimSpace(m.InternalURL))
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if port != p.port {
		return "", &linkRelayError{linkRelayPort, fmt.Errorf("worker %s listens on port %s; a relay reaches only port %s", nodeID, port, p.port)}
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

// dataPlaneWorker is nodeID's entry in this node's own data-plane gossip
// (lookup), if it is a worker seen alive at a usable internal address that
// is not a link address. It is the one rule a relay and a remote-mode
// node's own calls (remote_forward.go) keep: the orchestrator may name a
// node, never where the bytes go. Any other node is refused, with the
// reason counted by the caller.
func dataPlaneWorker(lookup func(string) (Member, bool), nodeID string) (Member, error) {
	m, ok := lookup(nodeID)
	if !ok || nodeID == "" {
		return Member{}, &linkRelayError{linkRelayUnknown, fmt.Errorf("node %s is not in this node's data plane", nodeID)}
	}
	if strings.TrimSpace(m.Role) != config.NodeRoleWorker {
		return Member{}, &linkRelayError{linkRelayRole, fmt.Errorf("node %s has role %q; only a worker is reached", nodeID, m.Role)}
	}
	if !m.Alive {
		return Member{}, &linkRelayError{linkRelayDead, fmt.Errorf("worker %s is not alive", nodeID)}
	}
	// A link address in this network's own gossip is a misconfigured
	// worker: dialing it would go back over the link, to the cell.
	if validatePeerInternalURL(m.InternalURL) != nil || isLinkInternalURL(strings.TrimSpace(m.InternalURL)) {
		return Member{}, &linkRelayError{linkRelayAddress, fmt.Errorf("worker %s has no usable internal address", nodeID)}
	}
	return m, nil
}

// handler serves relay streams on the gateway.
func (p *linkRelayPolicy) handler() LinkStreamHandler {
	return func(ctx context.Context, _ string, nodeID string) (func(net.Conn), error) {
		addr, err := p.target(nodeID)
		if err != nil {
			var re *linkRelayError
			if errors.As(err, &re) {
				linkRelayRefusals.Add(re.reason, 1)
			}
			return nil, err
		}
		dialCtx, cancel := context.WithTimeout(ctx, internalDialTimeout)
		defer cancel()
		up, err := p.dial(dialCtx, "tcp", addr)
		if err != nil {
			linkRelayRefusals.Add(linkRelayDial, 1)
			return nil, fmt.Errorf("dial node %s: %w", nodeID, err)
		}
		return func(down net.Conn) { linkSplice(down, up) }, nil
	}
}

// linkSplice copies both ways until either side ends, then closes both.
// The bytes are TLS end to end, so a half-close buys nothing.
func linkSplice(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyOne := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		done <- struct{}{}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

// linkOpener is the orchestrator end of the link that the relay dialer
// needs (LinkServer).
type linkOpener interface {
	Open(ctx context.Context, gatewayID, kind, arg string) (net.Conn, error)
	IsLinked(gatewayID string) bool
	Linked() []string
}

// linkRelayDialer is the orchestrator's half: it opens a relay stream on
// a gateway that will reach the node.
type linkRelayDialer struct {
	link linkOpener
	// shuffle orders the gateways tried for a worker; swapped by tests.
	shuffle func([]string)

	// hint names the gateway that last reported a node (the witness), tried
	// first when no relay to it has worked yet; nil for none.
	hint func(nodeID string) string

	mu sync.Mutex
	// via is the gateway that last relayed each node, tried first next
	// time, and how a gateway's drop finds the clients to drop with it.
	via map[string]string
}

func newLinkRelayDialer(link linkOpener) *linkRelayDialer {
	return &linkRelayDialer{
		link: link,
		shuffle: func(s []string) {
			rand.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
		},
		via: map[string]string{},
	}
}

// dialNode opens a confirmed relay stream to nodeID. A linked gateway is
// reached on its own session. A worker is tried through the gateway that
// relayed it last (or, before any relay, the one that last reported it),
// then the other linked gateways in random order; a gateway that does not
// see it alive refuses and the next is tried.
func (d *linkRelayDialer) dialNode(ctx context.Context, nodeID string) (net.Conn, error) {
	var order []string
	if d.link.IsLinked(nodeID) {
		order = []string{nodeID}
	} else {
		others := slices.DeleteFunc(d.link.Linked(), func(gw string) bool { return gw == nodeID })
		d.shuffle(others)
		d.mu.Lock()
		last := d.via[nodeID]
		d.mu.Unlock()
		if last == "" && d.hint != nil {
			last = d.hint(nodeID)
		}
		if i := slices.Index(others, last); i > 0 {
			others[0], others[i] = others[i], others[0]
		}
		order = others
	}
	if len(order) == 0 {
		return nil, fmt.Errorf("%w: no gateway is linked to reach %s", ErrLinkNotLinked, nodeID)
	}
	var errs []error
	for _, gw := range order {
		conn, err := d.link.Open(ctx, gw, LinkStreamRelay, nodeID)
		if err == nil {
			sc, ok := conn.(*linkStreamConn)
			if ok {
				err = sc.confirm(ctx)
			}
			if err == nil {
				d.mu.Lock()
				d.via[nodeID] = gw
				d.mu.Unlock()
				linkRelayDials.Add("ok", 1)
				return conn, nil
			}
			_ = conn.Close()
		}
		linkRelayDials.Add("refused", 1)
		errs = append(errs, fmt.Errorf("via %s: %w", gw, err))
		if ctx.Err() != nil {
			break
		}
	}
	if ctx.Err() == nil {
		// No gateway reaches it: the route is stale (the worker left).
		d.forget(nodeID)
	}
	return nil, fmt.Errorf("cluster link: no gateway could reach %s: %w", nodeID, errors.Join(errs...))
}

// forget drops nodeID's route. via only shrank when a gateway went, so
// every worker an autoscaler ever replaced kept an entry (BYOC M1 review,
// core P3 7); now a node's route goes when it is deleted
// (Cluster.dropLinkPeer) or no gateway reaches it.
func (d *linkRelayDialer) forget(nodeID string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	delete(d.via, nodeID)
	d.mu.Unlock()
}

// gatewayGone forgets the routes through gw and returns the nodes that
// used it, so their cached clients (with keep-alive connections on the
// dead session) can be dropped.
func (d *linkRelayDialer) gatewayGone(gw string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	nodes := []string{gw}
	for node, via := range d.via {
		if via == gw {
			delete(d.via, node)
			if node != gw {
				nodes = append(nodes, node)
			}
		}
	}
	return nodes
}
