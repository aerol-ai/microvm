package edgedns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// NewResolver is a resolver that asks servers instead of the machine's own
// DNS: for a DNS firewall or a split-horizon zone, the check then sees the
// public records. Each server is "host" (port 53), "host:port", or
// "tcp://host:port" to ask over TCP only (through a tunnel such as
// kubectl port-forward, which carries TCP alone). A lookup that gets no
// answer is asked again of the next server. No servers is the machine's
// own.
func NewResolver(servers []string) (Resolver, error) {
	if len(servers) == 0 {
		return net.DefaultResolver, nil
	}
	list := &serverList{}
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
		list.servers = append(list.servers, oneServer(network, net.JoinHostPort(host, port)))
	}
	return list, nil
}

// oneServer is a Go resolver that sends every query to addr, over network
// when it is set ("tcp"), else over what the resolver picks (UDP first).
func oneServer(network, addr string) *net.Resolver {
	d := &net.Dialer{}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, picked, _ string) (net.Conn, error) {
			if network != "" {
				picked = network
			}
			return d.DialContext(ctx, picked, addr)
		},
	}
}

// serverList asks its servers one after another, a whole lookup at a time.
// It does not share one Go resolver across the servers: that resolver
// sends a lookup's A and AAAA queries at once and retries each a number
// of times taken from the host's resolv.conf, so with a dead first server
// both tries of one query could land on it while the other query took the
// live one, and the lookup failed about half the time (on a host with one
// nameserver).
type serverList struct{ servers []*net.Resolver }

func (l *serverList) LookupHost(ctx context.Context, host string) ([]string, error) {
	return askInTurn(ctx, l.servers, func(ctx context.Context, r *net.Resolver) ([]string, error) {
		return r.LookupHost(ctx, host)
	})
}

func (l *serverList) LookupCNAME(ctx context.Context, host string) (string, error) {
	return askInTurn(ctx, l.servers, func(ctx context.Context, r *net.Resolver) (string, error) {
		return r.LookupCNAME(ctx, host)
	})
}

// askInTurn returns the first server's answer, and moves to the next server
// only when one gives none: a name it says does not exist is an answer.
// Each server gets an even share of the time left, so one that never
// replies cannot use up the caller's whole deadline.
func askInTurn[T any](ctx context.Context, servers []*net.Resolver, lookup func(context.Context, *net.Resolver) (T, error)) (T, error) {
	var v T
	var err error
	for i, r := range servers {
		sctx, cancel := ctx, context.CancelFunc(func() {})
		if deadline, ok := ctx.Deadline(); ok {
			sctx, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(servers)-i))
		}
		v, err = lookup(sctx, r)
		cancel()
		if err == nil || notFound(err) {
			return v, err
		}
	}
	return v, err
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
