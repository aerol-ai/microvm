package edgedns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

// NewResolver is a resolver that asks servers instead of the machine's own
// DNS: for a DNS firewall or a split-horizon zone, the check then sees the
// public records. Each server is "host" (port 53), "host:port", or
// "tcp://host:port" to ask over TCP only (through a tunnel such as
// kubectl port-forward, which carries TCP alone). A lookup that gets no
// answer is asked again of the next server, and a server that let a query
// time out is asked last after that. No servers is the machine's own.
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
		addr := net.JoinHostPort(host, port)
		list.servers = append(list.servers, &server{addr: addr, r: oneServer(network, addr)})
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
type serverList struct{ servers []*server }

// server is one DNS server: the address it is asked at, which errors
// name, and the resolver that asks it.
type server struct {
	addr string
	r    *net.Resolver
	// silent: its last query timed out with no reply. Later lookups ask it
	// after the servers that reply. A check makes 4 to 6 lookups under one
	// deadline, and a silent first server took its share of each, half
	// the time left every time, until a live server 120 ms away no longer
	// had the time to answer (review of #1940, P3-R2-2). A server that
	// replies, even with an error, keeps its place: the zone's own name
	// servers refuse the load balancer's name (another zone) at once, and
	// must still be asked first for the zone's names, where a recursive
	// resolver may hold a cached "no such name".
	silent atomic.Bool
}

func (l *serverList) LookupHost(ctx context.Context, host string) ([]string, error) {
	return askInTurn(ctx, l, func(ctx context.Context, r *net.Resolver) ([]string, error) {
		return r.LookupHost(ctx, host)
	})
}

func (l *serverList) LookupCNAME(ctx context.Context, host string) (string, error) {
	return askInTurn(ctx, l, func(ctx context.Context, r *net.Resolver) (string, error) {
		return r.LookupCNAME(ctx, host)
	})
}

// askInTurn returns the first server's answer, and moves to the next server
// only when one gives none: a name it says does not exist is an answer.
// The servers go in the order given, those whose last query timed out
// last. Each server gets an even share of the time left, so one that never
// replies cannot use up the caller's whole deadline.
func askInTurn[T any](ctx context.Context, l *serverList, lookup func(context.Context, *net.Resolver) (T, error)) (T, error) {
	silent := make([]bool, len(l.servers))
	for i, s := range l.servers {
		silent[i] = s.silent.Load()
	}
	order := make([]*server, 0, len(l.servers))
	for _, last := range []bool{false, true} {
		for i, s := range l.servers {
			if silent[i] == last {
				order = append(order, s)
			}
		}
	}
	var v T
	var err error
	for i, s := range order {
		sctx, cancel := ctx, context.CancelFunc(func() {})
		if deadline, ok := ctx.Deadline(); ok {
			sctx, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(order)-i))
		}
		v, err = lookup(sctx, s.r)
		cancel()
		err = askedOf(err, s.addr)
		s.silent.Store(timedOut(err))
		if err == nil || notFound(err) {
			return v, err
		}
	}
	return v, err
}

// timedOut reports a lookup that got no reply in its time.
func timedOut(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsTimeout
}

// askedOf names addr, the server that was asked, in a DNS error. Go's
// resolver names the first server in the host's resolv.conf, which this
// resolver never dials: a condition that said "on <cluster DNS>" while
// edge.dnsCheck.nameservers was asked sent people to the wrong server
// (review of #1940, P3-R2-5). A copy, since the resolver may hand the same
// error to every lookup of that name it was running at once. net.Resolver
// returns the *net.DNSError itself, not inside another error.
func askedOf(err error, addr string) error {
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) {
		return err
	}
	named := *dnsErr
	named.Server = addr
	return &named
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
