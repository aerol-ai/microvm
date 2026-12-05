package proxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
)

// serveHTTP handles a redirected :80 connection. Every request on a
// keep-alive connection is checked on its own Host, so switching Host on the
// second request is caught (§5.5), and against the sandbox's policy as it is
// now, so a live update (§5.8) or a block reaches the next request too.
func (p *Proxy) serveHTTP(c net.Conn, src egress.Source, dst netip.AddrPort) {
	p.serveHTTPLoop(c, bufio.NewReader(c), src, dst, httpMode{})
}

// httpMode is how serveHTTPLoop reads its requests. The zero value is a
// redirected :80 connection; an explicit proxy's connection (pod mode,
// explicit.go) sets the rest.
type httpMode struct {
	// first is a request the caller has read already: an explicit proxy
	// reads one to tell CONNECT from a plain request.
	first *http.Request
	// target names a request's destination. nil is the redirected rule:
	// the Host header, on port 80.
	target func(*http.Request) (host string, port uint16, ok bool)
	// explicit is a connection the sandbox opened to this proxy by name.
	// A redirected connection never meets an address an allow CIDR covers
	// (nft accepts that flow before the redirect), so a name no rule allows
	// is refused there. An explicit proxy sees every flow, so such a name
	// is dialed with the guard deciding by address, as nft would have. The
	// headers meant for this proxy are dropped before the request goes on.
	explicit bool
}

func (p *Proxy) serveHTTPLoop(c net.Conn, br *bufio.Reader, src egress.Source, dst netip.AddrPort, mode httpMode) {
	id, pol := src.Spec.ID, src.Policy
	peer := peerAddr(c)
	target := mode.target
	if target == nil {
		target = func(req *http.Request) (string, uint16, bool) {
			h, ok := requestHost(req, dst)
			return h, 80, ok
		}
	}
	var tracked *egress.TrackedConn
	defer func() {
		if tracked != nil {
			_ = tracked.Close()
		} else {
			_ = c.Close()
		}
	}()

	// Requests on one connection are sequential, so the transport's dial
	// hook reads the current request's name and match result.
	var curName string
	// curPort is the port of the request being served (80 until one names
	// another), so a refusal before the next request is decided names the
	// port the connection was using.
	curPort := uint16(80)
	var curAllowed, curProxied bool
	var is func(string) bool // the connection's executable, traced on first need (P3-3)
	up := p.upstream()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if curProxied && addr == up.Addr() {
				// The operator's own proxy: not a sandbox destination, so
				// the sandbox dial guard (which would refuse its private
				// address) does not apply.
				d := net.Dialer{Timeout: p.cfg.DialTimeout}
				uc, err := d.DialContext(ctx, network, addr)
				if err != nil {
					return nil, fmt.Errorf("%w: %v", egresspolicy.ErrUpstreamProxy, err)
				}
				// No sandbox destination to record, but the sandbox is
				// checked again now that the dial is done.
				if err := p.admitDialed(uc, netip.AddrPort{}, tracked, admission{ip: peer, id: id, host: curName, port: curPort, pol: pol, rules: src.Rules, nameAllowed: curAllowed}); err != nil {
					return nil, err
				}
				return uc, nil
			}
			uc, dst, err := p.dialGuarded(ctx, pol, curName, curAllowed, network, addr)
			if err != nil {
				return nil, err
			}
			// Recorded on the tracked downstream (so a reloaded guard
			// revokes the exchange), checked against the current guard, and
			// the sandbox checked again.
			if err := p.admitDialed(uc, dst, tracked, admission{ip: peer, id: id, host: curName, port: curPort, pol: pol, rules: src.Rules, nameAllowed: curAllowed}); err != nil {
				return nil, err
			}
			return uc, nil
		},
		Proxy: func(*http.Request) (*url.URL, error) {
			if !curProxied {
				return nil, nil
			}
			return &url.URL{Scheme: "http", Host: up.Addr()}, nil
		},
		ProxyConnectHeader:    up.ProxyHeader(),
		MaxIdleConnsPerHost:   1,
		ResponseHeaderTimeout: 5 * time.Minute,
		DisableCompression:    true,
	}
	defer tr.CloseIdleConnections()

	first := mode.first
	for {
		req := first
		first = nil
		if req == nil {
			_ = c.SetReadDeadline(time.Now().Add(p.cfg.IdleTimeout))
			var err error
			if req, err = http.ReadRequest(br); err != nil {
				return
			}
			_ = c.SetReadDeadline(time.Time{})
		}
		cur, ok := p.src.Source(peer)
		switch {
		case !ok || cur.Spec.ID != id:
			p.observe(Decision{SandboxID: id, Port: curPort, Reason: ReasonUnknownSource, Mode: src.Mode})
			return
		case cur.Blocked != 0:
			p.observe(Decision{SandboxID: id, Port: curPort, Reason: ReasonBlocked, Mode: cur.Mode})
			return
		}
		src, pol = cur, cur.Policy
		if req.Method == http.MethodConnect {
			p.observe(Decision{SandboxID: id, Port: curPort, Reason: ReasonBadRequest, Mode: src.Mode})
			msg := "aerolvm egress policy: CONNECT is not supported on port 80"
			if mode.explicit {
				msg = "aerolvm egress policy: CONNECT must be the first request on a connection"
			}
			writeHTTPError(c, http.StatusBadRequest, msg)
			return
		}
		host, port, ok := target(req)
		if !ok {
			p.observe(Decision{SandboxID: id, Port: curPort, Reason: ReasonBadRequest, Mode: src.Mode})
			msg := "aerolvm egress policy: request has no usable Host"
			if mode.explicit && mode.target != nil {
				msg = "aerolvm egress policy: send an absolute http:// URL to this proxy, or CONNECT for https"
			}
			writeHTTPError(c, http.StatusBadRequest, msg)
			return
		}
		allowed, rule := true, ""
		ip, err := netip.ParseAddr(host)
		isIP := err == nil
		if isIP {
			allowed, rule = pol.MatchIP(ip, port)
		} else {
			allowed, rule = pol.MatchHostPort(host, port)
		}
		if !allowed && src.Mode == egress.ModeAllowlist && !(mode.explicit && !isIP && len(pol.AllowCIDRs()) > 0) {
			p.observe(Decision{SandboxID: id, Host: host, Port: port, Reason: ReasonHostNotAllowed, Mode: src.Mode})
			writeHTTPError(c, http.StatusForbidden, egresspolicy.DenyMessage(host, rule))
			return
		}
		rules, reason, ok := p.admit(src, src.Rules, c, dst, host, port, &is)
		if !ok {
			p.observe(Decision{SandboxID: id, Host: host, Port: port, Reason: reason, Mode: src.Mode})
			writeHTTPError(c, http.StatusForbidden, fmt.Sprintf("aerolvm egress policy: this program may not reach %s (network_egress_rules binaries)", host))
			return
		}
		if rules.Has(host, port) {
			r, reason, ok := checkRules(rules, host, port, req)
			if !ok {
				p.observe(Decision{SandboxID: id, Host: host, Port: port, Reason: reason, Mode: src.Mode})
				writeHTTPError(c, http.StatusForbidden, ruleDenyMessage(req, host, reason))
				return
			}
			rule = r.Name()
		}
		// Only an explicit allow rule skips the policy at dial time (allow
		// wins, D4); a default-accept verdict leaves deny CIDRs in force.
		curName, curPort, curAllowed = host, port, allowed && rule != ""
		curProxied = up != nil && !up.Bypass(host)
		if tracked == nil {
			tracked = p.src.Track(id, host, port, c)
		}
		p.observe(Decision{SandboxID: id, Host: host, Port: port, Allowed: true, Rule: rule, Mode: src.Mode})

		target := net.JoinHostPort(host, strconv.Itoa(int(port)))
		if mode.explicit {
			// The proxy's own headers stop here, and the URL names the
			// host (RFC 9112 §3.2.2): a Host header naming another is
			// not what was decided.
			req.Header.Del("Proxy-Connection")
			req.Header.Del("Proxy-Authorization")
			if mode.target != nil {
				req.Host = req.URL.Host
			}
		}
		if isUpgrade(req) {
			// After a validated Upgrade (websocket) the exchange is no longer
			// HTTP request/response: dial once, forward the request, then
			// splice raw bytes both ways.
			p.upgrade(c, br, req, admission{ip: peer, id: id, host: host, port: port, pol: pol, rules: src.Rules, nameAllowed: curAllowed}, target, curProxied)
			return
		}
		req.URL.Scheme = "http"
		req.URL.Host = target
		req.RequestURI = ""
		if curProxied {
			// Absolute form through the upstream carries its credentials
			// per request.
			for k, v := range up.ProxyHeader() {
				req.Header[k] = v
			}
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			reason := ReasonDialFailed
			status := http.StatusBadGateway
			switch {
			case egresspolicyRefused(err):
				reason, status = ReasonBlockedIP, http.StatusForbidden
			case errors.Is(err, egresspolicy.ErrUpstreamProxy):
				reason = ReasonUpstreamProxy
			}
			p.observe(Decision{SandboxID: id, Host: host, Port: port, Reason: reason, Mode: src.Mode})
			writeHTTPError(c, status, fmt.Sprintf("aerolvm egress policy: %s: %s", host, reason))
			return
		}
		werr := resp.Write(c)
		_ = resp.Body.Close()
		if werr != nil || req.Close || resp.Close {
			return
		}
	}
}

// checkRules holds one request to a ruled host's rules (P3-1). It returns
// the allowing rule, or the denial reason.
func checkRules(rs *egresspolicy.Rules, host string, port uint16, req *http.Request) (rule *egresspolicy.Rule, reason string, ok bool) {
	path, ok := egresspolicy.CanonicalRequestPath(req.URL.EscapedPath())
	if !ok {
		return nil, ReasonPathNotCanonical, false
	}
	d := rs.Decide(host, port, req.Method, path)
	if !d.Allowed {
		return nil, ReasonRuleDenied, false
	}
	return d.Rule, "", true
}

// ruleDenyMessage explains a rule denial in the 403 body (CEO D4).
func ruleDenyMessage(req *http.Request, host, reason string) string {
	if reason == ReasonPathNotCanonical {
		return fmt.Sprintf("aerolvm egress policy: %s: path %q has dot segments, empty segments or encoded slashes, which network_egress_rules refuse", host, req.URL.EscapedPath())
	}
	return fmt.Sprintf("aerolvm egress policy: %s %s on %s is not allowed by network_egress_rules", req.Method, req.URL.EscapedPath(), host)
}

func (p *Proxy) upgrade(c net.Conn, br *bufio.Reader, req *http.Request, a admission, target string, proxied bool) {
	host := a.host
	ctx, cancel := context.WithTimeout(context.Background(), p.cfg.DialTimeout)
	var up net.Conn
	var upDst netip.AddrPort
	var err error
	// The chain is read once: a reload may have removed it since the request
	// was routed, and then the guarded direct dial applies.
	if chain := p.upstream(); proxied && chain != nil {
		up, err = chain.DialConnect(ctx, target)
	} else {
		up, upDst, err = p.dialGuarded(ctx, a.pol, host, a.nameAllowed, "tcp", target)
	}
	cancel()
	if err != nil {
		writeHTTPError(c, http.StatusBadGateway, fmt.Sprintf("aerolvm egress policy: %s: %s", host, ReasonDialFailed))
		return
	}
	if err := req.Write(up); err != nil {
		_ = up.Close()
		return
	}
	p.splice(c, up, br, a, upDst)
}

// requestHost returns the request's host without port. The port, if any,
// must be 80: a redirected :80 connection can't legitimately name another.
func requestHost(req *http.Request, dst netip.AddrPort) (string, bool) {
	h := req.Host
	if h == "" {
		h = req.URL.Host
	}
	if h == "" {
		return dst.Addr().String(), dst.IsValid()
	}
	if host, port, err := net.SplitHostPort(h); err == nil {
		if port != "80" {
			return "", false
		}
		h = host
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	h = strings.Trim(h, "[]")
	return h, h != ""
}

func isUpgrade(req *http.Request) bool {
	for _, v := range req.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return req.Header.Get("Upgrade") != ""
			}
		}
	}
	return false
}

func writeHTTPError(c net.Conn, status int, body string) {
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	resp := &http.Response{
		StatusCode:    status,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Connection": {"close"}},
		Body:          io.NopCloser(strings.NewReader(body + "\n")),
		ContentLength: int64(len(body) + 1),
		Close:         true,
	}
	// One write. http.Response.Write writes the answer in many small pieces
	// (the status line, each part of each header, the body), and with
	// TCP_NODELAY each piece is a segment. Past the first window the rest
	// waits for acks, and a close that resets the connection (input left
	// unread) drops it: the client saw half an answer. As one write the
	// whole answer goes out at once.
	var b bytes.Buffer
	_ = resp.Write(&b)
	_, _ = c.Write(b.Bytes())
}
