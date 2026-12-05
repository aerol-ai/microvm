package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
)

// The explicit proxy: pod mode (plans/security-gaps-m1-m4.md §6.3). There a
// sandbox is a Kubernetes pod and no firewall redirects its traffic. toolboxd
// sets HTTP_PROXY and HTTPS_PROXY to this listener instead, and the sandbox
// namespace's NetworkPolicy lets a sandbox pod reach nothing else, so a
// program that ignores the proxy env gets nowhere (fail closed). Each
// connection is the sandbox at its source address, as on the redirected
// listeners, and is decided on the same policy:
//
//   - CONNECT host:443 is decided on the host, and then the TLS hello must
//     name that same host, so the policy, the hello and the dial agree (a
//     hello for another name is refused, as on the redirected :443 path);
//   - CONNECT host:80 carries plain HTTP: each request is decided on its own
//     Host, as on the redirected :80 path;
//   - CONNECT host:port for any other port is decided on host:port (a bare
//     host rule admits 80 and 443 only) and then spliced raw;
//   - CONNECT ip:port is decided on the policy's CIDRs;
//   - a plain request names an absolute http:// URL and is decided on its
//     host and port, request by request.
//
// A name no rule allows is still dialed when the policy has allow CIDRs: the
// dial guard then admits only an address one of them covers. That is what
// nft does for a redirected sandbox, whose flow to an allowed CIDR never
// reaches the proxy at all.
//
// TLS inspection and per-binary rules cannot be held here (the gateway has
// neither the sandbox's trust store nor its processes): a destination one
// of them covers is refused, as is a method or path rule anywhere but plain
// HTTP, where each request is read. sandboxd refuses inspection and
// per-binary rules for pod mode anyway; this is the gateway's own belt.

// ServeExplicit accepts connections that sandboxes opened to this proxy by
// name, until ln closes.
func (p *Proxy) ServeExplicit(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		go p.handleExplicit(c)
	}
}

func (p *Proxy) handleExplicit(c net.Conn) {
	src, ok := p.src.Source(peerAddr(c))
	if !ok {
		p.observe(Decision{Reason: ReasonUnknownSource})
		p.refuseUnread(c, "aerolvm egress policy: this address is not a sandbox this gateway serves")
		return
	}
	id := src.Spec.ID
	if src.Blocked != 0 {
		p.observe(Decision{SandboxID: id, Reason: ReasonBlocked, Mode: src.Mode})
		p.refuseUnread(c, "aerolvm egress policy: egress is blocked for this sandbox")
		return
	}
	release, ok := p.limit.TryAcquire(id, nil, nil)
	if !ok {
		p.observe(Decision{SandboxID: id, Reason: ReasonConnCap, Mode: src.Mode})
		select {
		case p.overCap <- struct{}{}:
			writeHTTPError(c, http.StatusTooManyRequests, "aerolvm egress policy: connection cap reached for this sandbox")
			<-p.overCap
		default:
		}
		_ = c.Close()
		return
	}
	defer release()
	p.mu.Lock()
	p.active++
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.active--
		p.mu.Unlock()
	}()
	// Sized for a TLS hello too: a CONNECT's hello is read from it.
	br := egresspolicy.NewHelloReader(c)
	_ = c.SetReadDeadline(time.Now().Add(p.cfg.HelloTimeout))
	req, err := http.ReadRequest(br)
	if err != nil {
		if !errors.Is(err, io.EOF) {
			p.observe(Decision{SandboxID: id, Reason: ReasonBadRequest, Mode: src.Mode})
			writeHTTPError(c, http.StatusBadRequest, "aerolvm egress policy: not an HTTP proxy request")
		}
		_ = c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	if req.Method == http.MethodConnect {
		p.serveConnect(c, br, src, req)
		return
	}
	p.serveHTTPLoop(c, br, src, netip.AddrPort{}, httpMode{first: req, target: absoluteTarget, explicit: true})
}

// maxRefusedInput bounds what refuseUnread reads and drops from a client
// it has refused: a request head, with room to spare.
const maxRefusedInput = 64 << 10

// refuseUnread answers 403 on a connection the proxy refuses before reading
// its request (a source that is not, or no longer, an attached sandbox; a
// blocked one), so the client gets the whole answer. Closing a socket whose
// input (the client's request) is unread makes Linux send a reset, which
// drops whatever of the answer has not gone out yet. writeHTTPError sends
// the answer in one write, so it has normally gone out before the close.
// The drain makes it certain where it can: the answer ends with a FIN, and
// the client's input is read and dropped until the client closes, or for
// refuseDrainTime and maxRefusedInput at most.
//
// This runs before the connection caps, which do not count it, so the drain
// has its own: refuseDrainSlots connections at a time. A refusal that finds
// every slot taken closes at once, keeping only the one-write answer.
func (p *Proxy) refuseUnread(c net.Conn, msg string) {
	writeHTTPError(c, http.StatusForbidden, msg)
	select {
	case p.refuseDrain <- struct{}{}:
		defer func() { <-p.refuseDrain }()
	default:
		_ = c.Close()
		return
	}
	if hc, ok := c.(interface{ CloseWrite() error }); ok {
		_ = hc.CloseWrite()
	}
	_ = c.SetReadDeadline(time.Now().Add(min(p.cfg.HelloTimeout, refuseDrainTime)))
	_, _ = io.CopyN(io.Discard, c, maxRefusedInput)
	_ = c.Close()
}

// absoluteTarget is a plain proxy request's destination: the host and port
// of its absolute http:// URL. A request in any other form is not one a
// forward proxy can serve (https:// goes through CONNECT).
func absoluteTarget(req *http.Request) (string, uint16, bool) {
	if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "http") || req.URL.Host == "" {
		return "", 0, false
	}
	port := uint16(80)
	if ps := req.URL.Port(); ps != "" {
		n, err := strconv.ParseUint(ps, 10, 16)
		if err != nil || n == 0 {
			return "", 0, false
		}
		port = uint16(n)
	}
	host := strings.TrimSuffix(strings.ToLower(req.URL.Hostname()), ".")
	return host, port, host != ""
}

// connectTarget reads a CONNECT's authority: host and port, both required.
func connectTarget(req *http.Request) (string, uint16, bool) {
	h, ps, err := net.SplitHostPort(req.Host)
	if err != nil {
		return "", 0, false
	}
	n, err := strconv.ParseUint(ps, 10, 16)
	if err != nil || n == 0 {
		return "", 0, false
	}
	h = strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
	if h == "" {
		return "", 0, false
	}
	return h, uint16(n), true
}

// connectEstablished is a CONNECT's success answer.
const connectEstablished = "HTTP/1.1 200 Connection established\r\n\r\n"

// serveConnect decides and serves one CONNECT.
func (p *Proxy) serveConnect(c net.Conn, br *bufio.Reader, src egress.Source, req *http.Request) {
	id, pol := src.Spec.ID, src.Policy
	host, port, ok := connectTarget(req)
	if !ok {
		p.observe(Decision{SandboxID: id, Reason: ReasonBadRequest, Mode: src.Mode})
		writeHTTPError(c, http.StatusBadRequest, "aerolvm egress policy: CONNECT needs host:port")
		_ = c.Close()
		return
	}
	refuse := func(status int, reason, msg string) {
		p.observe(Decision{SandboxID: id, Host: host, Port: port, Reason: reason, Mode: src.Mode})
		writeHTTPError(c, status, msg)
		_ = c.Close()
	}
	ip, err := netip.ParseAddr(host)
	isIP := err == nil
	var allowed bool
	var rule string
	if isIP {
		allowed, rule = pol.MatchIP(ip, port)
	} else {
		allowed, rule = pol.MatchHostPort(host, port)
	}
	// byAddress: no rule allows the name, but an allow CIDR may cover the
	// address it resolves to; the dial guard decides by address then.
	byAddress := false
	if !allowed {
		if isIP || len(pol.AllowCIDRs()) == 0 {
			refuse(http.StatusForbidden, ReasonHostNotAllowed, egresspolicy.DenyMessage(net.JoinHostPort(host, strconv.Itoa(int(port))), rule))
			return
		}
		byAddress = true
	}
	if src.Rules.NeedsBinary(host, port) {
		refuse(http.StatusForbidden, ReasonBinaryUnknown, fmt.Sprintf("aerolvm egress policy: %s: per-binary rules cannot be held in pod mode", host))
		return
	}
	// Method and path rules are held request by request on plain HTTP
	// (the :80 tunnel below); anywhere else the requests are out of sight.
	if src.Rules.Has(host, port) && (port != 80 || isIP) {
		refuse(http.StatusForbidden, ReasonRuleDenied, fmt.Sprintf("aerolvm egress policy: %s: method and path rules cannot be held on this port in pod mode", host))
		return
	}
	// Only an explicit allow rule skips the policy at dial time (allow
	// wins, D4); a default-accept verdict leaves deny CIDRs in force.
	nameAllowed := allowed && rule != ""
	switch {
	case port == 80 && !isIP:
		// Plain HTTP in the tunnel: each request on its own Host, as a
		// redirected :80 connection is.
		if _, err := io.WriteString(c, connectEstablished); err != nil {
			_ = c.Close()
			return
		}
		p.serveHTTPLoop(c, br, src, netip.AddrPort{}, httpMode{explicit: true})
	case port == 443 && !isIP && !byAddress:
		p.connectTLS(c, br, src, host, rule, nameAllowed)
	default:
		p.connectRaw(c, br, src, host, port, rule, nameAllowed)
	}
}

// connectTLS serves CONNECT host:443 once the policy allowed host: the hello
// the client then sends must name host, and the proxy dials host itself.
func (p *Proxy) connectTLS(c net.Conn, br *bufio.Reader, src egress.Source, host, rule string, nameAllowed bool) {
	id := src.Spec.ID
	deny := func(reason string) {
		p.observe(Decision{SandboxID: id, Host: host, Port: 443, Reason: reason, Mode: src.Mode})
		writeTLSAlert(c)
		_ = c.Close()
	}
	if _, err := io.WriteString(c, connectEstablished); err != nil {
		_ = c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(p.cfg.HelloTimeout))
	hello, err := egresspolicy.PeekClientHello(br)
	_ = c.SetReadDeadline(time.Time{})
	switch {
	case err != nil:
		deny(ReasonNoSNI)
		return
	case strings.TrimSuffix(strings.ToLower(hello.ServerName), ".") != host:
		// The policy allowed host; a hello for another name would reach a
		// server the policy never saw (one shared CDN address serves many).
		deny(ReasonSNINotAllowed)
		return
	}
	target := net.JoinHostPort(host, "443")
	ctx, cancel := context.WithTimeout(context.Background(), p.cfg.DialTimeout)
	var up net.Conn
	var upDst netip.AddrPort
	if chain := p.upstream(); !chain.Bypass(host) {
		up, err = chain.DialConnect(ctx, target)
	} else {
		up, upDst, err = p.dialGuarded(ctx, src.Policy, host, nameAllowed, "tcp", target)
	}
	cancel()
	if err != nil {
		deny(dialReason(err))
		return
	}
	p.observe(Decision{SandboxID: id, Host: host, Port: 443, Allowed: true, Rule: rule, Mode: src.Mode})
	p.splice(c, up, br, admission{ip: src.Spec.IP, id: id, host: host, port: 443, pol: src.Policy, rules: src.Rules, nameAllowed: nameAllowed}, upDst)
}

// connectRaw serves a CONNECT to any other port, or to an address: dialed
// through the guard, then spliced. The 200 goes only once the dial worked,
// so a refused or failed one is an HTTP answer the client can read.
func (p *Proxy) connectRaw(c net.Conn, br *bufio.Reader, src egress.Source, host string, port uint16, rule string, nameAllowed bool) {
	id := src.Spec.ID
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	ctx, cancel := context.WithTimeout(context.Background(), p.cfg.DialTimeout)
	up, upDst, err := p.dialGuarded(ctx, src.Policy, host, nameAllowed, "tcp", target)
	cancel()
	if err != nil {
		reason := dialReason(err)
		status := http.StatusBadGateway
		if reason == ReasonBlockedIP {
			status = http.StatusForbidden
		}
		p.observe(Decision{SandboxID: id, Host: host, Port: port, Reason: reason, Mode: src.Mode})
		writeHTTPError(c, status, fmt.Sprintf("aerolvm egress policy: %s: %s", target, reason))
		_ = c.Close()
		return
	}
	if _, err := io.WriteString(c, connectEstablished); err != nil {
		_ = up.Close()
		_ = c.Close()
		return
	}
	p.observe(Decision{SandboxID: id, Host: host, Port: port, Allowed: true, Rule: rule, Mode: src.Mode})
	p.splice(c, up, br, admission{ip: src.Spec.IP, id: id, host: host, port: port, pol: src.Policy, rules: src.Rules, nameAllowed: nameAllowed}, upDst)
}

// dialReason names a failed upstream dial for the audit record.
func dialReason(err error) string {
	switch {
	case egresspolicyRefused(err):
		return ReasonBlockedIP
	case errors.Is(err, egresspolicy.ErrUpstreamProxy):
		return ReasonUpstreamProxy
	}
	return ReasonDialFailed
}
