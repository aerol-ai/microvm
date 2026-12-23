package edgedns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
)

// NewResolver is a resolver that asks servers instead of the machine's own
// DNS: for a DNS firewall or a split-horizon zone, the check then sees the
// public records. Each server is "host" (port 53), "host:port", or
// "tcp://host:port" to ask over TCP only (through a tunnel such as
// kubectl port-forward, which carries TCP alone). A query that gets no
// answer is retried on the next server. No servers is the machine's own.
func NewResolver(servers []string) (Resolver, error) {
	if len(servers) == 0 {
		return net.DefaultResolver, nil
	}
	type server struct{ network, addr string }
	var list []server
	for _, s := range servers {
		s = strings.TrimSpace(s)
		network := ""
		if rest, ok := strings.CutPrefix(s, "tcp://"); ok {
			network, s = "tcp", rest
		}
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			host, port = strings.Trim(s, "[]"), "53"
		}
		if _, err := netip.ParseAddr(host); err != nil && !validHost(host) {
			return nil, fmt.Errorf("DNS server %q: not an address, a host name or host:port", s)
		}
		list = append(list, server{network, net.JoinHostPort(host, port)})
	}
	var next atomic.Uint32
	d := &net.Dialer{}
	return &net.Resolver{
		PreferGo: true,
		// The Go resolver dials once per query try, and tries again on no
		// answer: each dial takes the next server.
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			s := list[int(next.Add(1)-1)%len(list)]
			if s.network != "" {
				network = s.network
			}
			return d.DialContext(ctx, network, s.addr)
		},
	}, nil
}

// validHost reports a plausible DNS host name: letters, digits, dots and
// dashes.
func validHost(h string) bool {
	if h == "" {
		return false
	}
	for _, c := range h {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}
