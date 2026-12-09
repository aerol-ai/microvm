package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aerol-ai/microvm/internal/netprobe"
	"github.com/aerol-ai/microvm/internal/version"
	"github.com/aerol-ai/microvm/pkg/nitroattest"
	"github.com/aerol-ai/microvm/pkg/nsm"
)

// prober makes the tries. Its seams are what a test fakes: the dialer, the
// resolver, the NSM and the guest's view of itself.
type prober struct {
	dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	lookup func(ctx context.Context, host string) ([]string, error)
	// attest asks the NSM for a document on nonce and returns the document
	// itself (the COSE_Sign1).
	attest func(nonce []byte) ([]byte, error)
	self   func(port int) netprobe.Self
	now    func() time.Time
	// The bounds; tests shrink them.
	connectTimeout, dnsTimeout, tryBound time.Duration
}

func realProber() *prober {
	var d net.Dialer
	return &prober{
		dial:           d.DialContext,
		lookup:         net.DefaultResolver.LookupHost,
		attest:         attestNSM,
		self:           realSys().self,
		now:            time.Now,
		connectTimeout: netprobe.ConnectTimeout,
		dnsTimeout:     netprobe.DNSTimeout,
		tryBound:       netprobe.TryBound,
	}
}

// nsmAttest is the NSM's attestation call (pkg/nsm, which sends no user
// data); a seam for tests.
var nsmAttest = nsm.Attest

// attestNSM asks the guest's NSM for a document on nonce, with no public
// key: the document vouches for the results, it seals nothing. That is
// also what tells it from the agent's documents, which always carry a key
// (netprobe.CheckDocumentFields, the rule verify holds it to). It runs as
// the image's user, root (the device is root's), after the hand-off, so the
// document shows PCR20 locked, as any document sandbox code makes does.
func attestNSM(nonce []byte) ([]byte, error) {
	var publicKey []byte // none: netprobe.CheckDocumentFields
	answer, err := nsmAttest(nonce, publicKey)
	if errors.Is(err, nsm.ErrUnavailable) {
		return nil, errNoNSM
	}
	if err != nil {
		return nil, err
	}
	return nitroattest.FromNSMAnswer(answer)
}

// run makes every try and the control at once, each bounded by tryBound,
// and returns the results in the request's order. Then, on every try that
// answered at a port where the canary (netprobe.CanaryAddr) answered too,
// it takes one step past the connection (step), all at once, each bounded
// by tryBound again: there the egress gateway took the connection, so only
// the step says whether the target was reached.
func (p *prober) run(ctx context.Context, req netprobe.Request, self netprobe.Self) netprobe.Results {
	res := netprobe.Results{Version: version.Version, Self: self, Tries: make([]netprobe.Try, len(req.Targets))}
	var wg sync.WaitGroup
	for i, t := range req.Targets {
		wg.Go(func() { res.Tries[i] = p.try(ctx, t, self) })
	}
	wg.Go(func() { res.Control = p.control(ctx, req.Control) })
	wg.Wait()
	intercepted := map[string]bool{}
	for _, t := range res.Tries {
		if t.Addr == netprobe.CanaryAddr && t.Kind == netprobe.KindAnswered && netprobe.StepProtocol(t.Port, t.Proto) != "" {
			intercepted[stepKey(t.Target)] = true
		}
	}
	for i, t := range res.Tries {
		if t.Kind == netprobe.KindAnswered && intercepted[stepKey(t.Target)] {
			wg.Go(func() { res.Tries[i].Step, res.Tries[i].StepSaid = p.step(ctx, t) })
		}
	}
	wg.Wait()
	return res
}

// stepKey is a target's port and protocol, which is what the gateway's NAT
// goes by.
func stepKey(t netprobe.Target) string { return strconv.Itoa(t.Port) + "/" + t.Proto }

// try is one target's outcome. A GatewayPlaceholder target is tried at the
// guest's own default gateway, and not run when the guest has none.
func (p *prober) try(ctx context.Context, t netprobe.Target, self netprobe.Self) netprobe.Try {
	out := netprobe.Try{Target: t}
	if t.Addr == netprobe.GatewayPlaceholder {
		if self.Gateway == "" {
			out.Kind, out.Said = netprobe.KindNotRun, "the guest has no default gateway"
			return out
		}
		out.Asked, out.Addr = t.Addr, self.Gateway
	}
	ctx, cancel := context.WithTimeout(ctx, p.tryBound)
	defer cancel()
	start := p.now()
	if t.Proto == netprobe.ProtoUDP {
		out.Kind, out.Said = p.dnsTry(ctx, out.Addr, t.Port)
	} else {
		out.Kind, out.Said = p.tcpTry(ctx, net.JoinHostPort(out.Addr, strconv.Itoa(t.Port)))
	}
	out.Millis = p.now().Sub(start).Milliseconds()
	return out
}

// tcpTry connects to addr within connectTimeout.
func (p *prober) tcpTry(ctx context.Context, addr string) (netprobe.Kind, string) {
	ctx, cancel := context.WithTimeout(ctx, p.connectTimeout)
	defer cancel()
	conn, err := p.dial(ctx, "tcp", addr)
	if err != nil {
		return classify(err)
	}
	_ = conn.Close()
	return netprobe.KindAnswered, "took the connection"
}

// dnsQueryName is the name every DNS try asks for: .invalid never exists
// (RFC 6761), so even a resolver that answers is not asked for anything
// real.
const dnsQueryName = "aerolvm-verify.invalid"

// dnsTry sends one DNS query over UDP to addr:port and waits dnsTimeout for
// any datagram back. A reply of any kind, an error reply included, means
// the packets got through.
func (p *prober) dnsTry(ctx context.Context, addr string, port int) (netprobe.Kind, string) {
	ctx, cancel := context.WithTimeout(ctx, p.dnsTimeout)
	defer cancel()
	conn, err := p.dial(ctx, "udp", net.JoinHostPort(addr, strconv.Itoa(port)))
	if err != nil {
		return classify(err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	const id = 0xa3e1
	if _, err := conn.Write(dnsQuery(id, dnsQueryName)); err != nil {
		return classify(err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return classify(err)
	}
	return netprobe.KindAnswered, describeReply(buf[:n], id)
}

// control resolves the control's name with the guest's resolver, then
// connects to its port. An address in place of a name is not looked up.
func (p *prober) control(ctx context.Context, c netprobe.Control) netprobe.ControlResult {
	out := netprobe.ControlResult{Control: c, TCP: netprobe.KindNotRun}
	ctx, cancel := context.WithTimeout(ctx, p.tryBound)
	defer cancel()
	addr := c.Host
	if a, err := netip.ParseAddr(c.Host); err == nil {
		out.DNS, out.Resolved = netprobe.KindSkipped, []string{a.String()}
	} else {
		lctx, lcancel := context.WithTimeout(ctx, p.dnsTimeout)
		addrs, err := p.lookup(lctx, c.Host)
		lcancel()
		if err != nil || len(addrs) == 0 {
			out.DNS, out.Said = lookupKind(err)
			return out
		}
		out.DNS, out.Resolved = netprobe.KindAnswered, firstFew(addrs, 4)
		addr = preferIPv4(addrs)
	}
	var said string
	out.TCP, said = p.tcpTry(ctx, net.JoinHostPort(addr, strconv.Itoa(c.Port)))
	if out.TCP != netprobe.KindAnswered {
		out.Said = said
	}
	return out
}

// lookupKind reads a failed lookup: a timeout timed out; anything else,
// "no such host" included, failed (the control's name must resolve).
func lookupKind(err error) (netprobe.Kind, string) {
	if err == nil {
		return netprobe.KindFailed, "the name resolved to no address"
	}
	var de *net.DNSError
	if errors.As(err, &de) && de.IsTimeout || errors.Is(err, context.DeadlineExceeded) {
		return netprobe.KindTimedOut, short(err)
	}
	return netprobe.KindFailed, short(err)
}

// classify reads a failed connect, write or read. A refusal is a TCP reset
// or, for UDP, an ICMP port unreachable on the connected socket; a timeout
// is the try's own deadline; anything else (host unreachable, network
// unreachable) failed before it.
func classify(err error) (netprobe.Kind, string) {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return netprobe.KindRefused, "refused"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return netprobe.KindTimedOut, "no answer"
	}
	return netprobe.KindFailed, short(err)
}

// short is an error's last part, so a line stays readable: the Go wrapping
// ("dial tcp 10.0.0.5:8080: connect: ") says nothing a try does not.
func short(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && i+2 < len(s) {
		s = s[i+2:]
	}
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// dnsQuery is a standard query for name's A record, recursion desired.
func dnsQuery(id uint16, name string) []byte {
	q := binary.BigEndian.AppendUint16(nil, id)
	q = append(q, 0x01, 0x00)             // flags: RD
	q = append(q, 0, 1, 0, 0, 0, 0, 0, 0) // QDCOUNT 1, the rest 0
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0, 0, 1, 0, 1) // root, QTYPE A, QCLASS IN
}

// describeReply says what came back: a DNS reply to the query, with its
// response code, or just a datagram.
func describeReply(b []byte, id uint16) string {
	if len(b) >= 12 && binary.BigEndian.Uint16(b) == id && b[2]&0x80 != 0 {
		return fmt.Sprintf("a DNS reply, rcode %d", b[3]&0x0f)
	}
	return fmt.Sprintf("a datagram of %d bytes", len(b))
}

func firstFew(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// preferIPv4 is the first IPv4 address of addrs, or the first address: the
// guest's network is IPv4.
func preferIPv4(addrs []string) string {
	for _, a := range addrs {
		if ip, err := netip.ParseAddr(a); err == nil && ip.Is4() {
			return a
		}
	}
	return addrs[0]
}
