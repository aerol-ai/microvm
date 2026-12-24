package cluster

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/hashicorp/raft"
)

// tlsStreamLayer is the raft.StreamLayer that wraps the raw TCP transport in
// mTLS. It satisfies both raft.StreamLayer (Accept/Close/Addr/Dial) and
// net.Listener — same surface, different package.
//
// We cannot use raft.NewTCPTransport here because that helper builds its own
// listener and gives us no seam to add TLS. Instead we listen + dial ourselves
// and hand the resulting StreamLayer to raft.NewNetworkTransport.
type tlsStreamLayer struct {
	listener  net.Listener
	advertise net.Addr
	tlsConfig *tls.Config // client config — the listener already wraps server-side
	// ct tracks both ends' connections for the role pins (ca_pins.go), so a
	// pins change closes a Raft stream to a server it refuses. nil: plain
	// crypto/tls.
	ct *ClusterTLS
	// peers is the Raft peer rule (raft_peer.go), run on every accepted
	// and dialed connection after the chain check. nil: the chain check
	// alone (a bare stream layer in a test).
	peers *raftPeerPolicy
}

// Dial opens an outbound TLS connection to addr. The peer must present a cert
// chained to the cluster CA (the *tls.Config carries RootCAs); failures here
// surface to raft as "could not contact peer", which it retries.
func (s *tlsStreamLayer) Dial(addr raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	// The peer rule binds the answer to the server this address is, so the
	// config is per dial. Raft pools its connections, so this is per new
	// connection, not per RPC.
	return s.ct.dial(dialer, "tcp", string(addr), s.peers.wrap(s.tlsConfig, string(addr)))
}

func (s *tlsStreamLayer) Accept() (net.Conn, error) { return s.listener.Accept() }
func (s *tlsStreamLayer) Close() error              { return s.listener.Close() }
func (s *tlsStreamLayer) Addr() net.Addr            { return s.advertise }

// newTLSStreamLayer binds a TLS listener on bindAddr (server-side mTLS via
// serverCfg) and returns a StreamLayer suitable for
// raft.NewNetworkTransportWithConfig.
func newTLSStreamLayer(bindAddr string, advertise net.Addr, serverCfg, clientCfg *tls.Config) (*tlsStreamLayer, error) {
	return newRaftStreamLayer(nil, bindAddr, advertise, serverCfg, clientCfg, nil)
}

// newRaftStreamLayer is newTLSStreamLayer whose connections ct tracks (nil:
// none), with the Raft peer rule on both ends (nil: none). Only the Raft
// transport gets the rule: the internal HTTPS listener and the link share
// serverConfig and serve workers and gateways.
func newRaftStreamLayer(ct *ClusterTLS, bindAddr string, advertise net.Addr, serverCfg, clientCfg *tls.Config, peers *raftPeerPolicy) (*tlsStreamLayer, error) {
	if serverCfg == nil || clientCfg == nil {
		return nil, errors.New("cluster raft tls: server and client TLS configs are required")
	}
	ln, err := ct.listen("tcp", bindAddr, peers.wrap(serverCfg, ""))
	if err != nil {
		return nil, fmt.Errorf("cluster raft tls: listen on %q: %w", bindAddr, err)
	}
	// Port zero asks the kernel to select a free port atomically. Preserve the
	// configured advertise IP, but publish the actual bound port to Raft so a
	// bootstrapped node never records an unusable address ending in ":0".
	if tcpAdvertise, ok := advertise.(*net.TCPAddr); ok && tcpAdvertise.Port == 0 {
		bound, ok := ln.Addr().(*net.TCPAddr)
		if !ok || bound.Port == 0 {
			_ = ln.Close()
			return nil, fmt.Errorf("cluster raft tls: dynamic bind on %q returned invalid address %q", bindAddr, ln.Addr())
		}
		resolved := *tcpAdvertise
		resolved.Port = bound.Port
		advertise = &resolved
	}
	return &tlsStreamLayer{
		listener:  ln,
		advertise: advertise,
		tlsConfig: clientCfg,
		ct:        ct,
		peers:     peers,
	}, nil
}
