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
// time out is asked last after that (askInTurn has the details). No
// servers is the machine's own.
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
		list.servers = append(list.servers, &server{addr: addr, rank: len(list.servers), r: oneServer(network, addr)})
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
// name, its place in the order given, and the resolver that asks it.
type server struct {
	addr string
	rank int
	r    *net.Resolver
	// timeouts is how many of its queries in a row timed out with no
	// reply. A server with any is silent: later lookups ask it after the
	// servers that reply. A check makes 4 to 6 lookups under one
	// deadline, and a silent first server took its share of each, half
	// the time left every time, until a live server 120 ms away no longer
	// had the time to answer (review of #1940, P3-R2-2). A server that
	// replies, even with an error, keeps its place: the zone's own name
	// servers refuse the load balancer's name (another zone) at once, and
	// must still be asked first for the zone's names, where a recursive
	// resolver may hold a cached "no such name".
	//
	// One timeout may be a blip, and a silent server listed first may be
	// the zone's own, which knows a record a later resolver still caches
	// as missing. So a "no such name" from a later server is final only
	// after each silent server listed before it has timed out twice
	// (askInTurn; review of #1940, P3-R3-1).
	timeouts atomic.Int32
}

// deadAfter is how many timeouts in a row end a silent server's second
// chance: a server that let two queries in a row time out is down, not
// blipping, and asking it again would only take time from the check.
const deadAfter = 2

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
// The servers go in the order given, the silent ones (whose last query
// timed out) last. Each server gets an even share of the time left, so one
// that never replies cannot use up the caller's whole deadline.
//
// A "no such name" is final at once, unless a silent server was listed
// before the server that gave it. That silent server is then asked too,
// with at most half the time left, unless it has timed out twice in a row:
// one timeout may be a short blip on the zone's own server, while the
// later server is a resolver that still caches "no such name" for a record
// just fixed (review of #1940, P3-R3-1). Its answer wins; when it gives
// none, the "no such name" stands.
func askInTurn[T any](ctx context.Context, l *serverList, lookup func(context.Context, *net.Resolver) (T, error)) (T, error) {
	type turn struct {
		s        *server
		timeouts int32
	}
	order := make([]turn, 0, len(l.servers))
	for _, silent := range []bool{false, true} {
		for _, s := range l.servers {
			if n := s.timeouts.Load(); (n > 0) == silent {
				order = append(order, turn{s, n})
			}
		}
	}
	// held is a "no such name" not yet final, and the rank of the server
	// that gave it; -1 when there is none.
	var held T
	var heldErr error
	heldRank := -1
	recheck := func(t turn) bool { return t.s.rank < heldRank && t.timeouts < deadAfter }
	var v T
	var err error
	for i, t := range order {
		if heldRank >= 0 && !recheck(t) {
			continue
		}
		// Without a held answer, this server and those after it share the
		// time left. With one, the servers still to recheck share half of
		// it at most, and the rest stays for the caller's next lookup.
		share := len(order) - i
		if heldRank >= 0 {
			share = 1
			for _, rest := range order[i:] {
				if recheck(rest) {
					share++
				}
			}
		}
		sctx, cancel := ctx, context.CancelFunc(func() {})
		if deadline, ok := ctx.Deadline(); ok {
			sctx, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(share))
		}
		v, err = lookup(sctx, t.s.r)
		cancel()
		err = askedOf(err, t.s.addr)
		if timedOut(err) {
			t.s.timeouts.Add(1)
		} else {
			t.s.timeouts.Store(0)
		}
		switch {
		case err == nil:
			return v, nil
		case notFound(err):
			held, heldErr, heldRank = v, err, t.s.rank
		}
	}
	if heldRank >= 0 {
		return held, heldErr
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
