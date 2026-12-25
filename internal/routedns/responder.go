package routedns

import (
	"context"
	"errors"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/pkg/caddy"
)

// IngressZone is the suffix caddy-l4 appends to the SNI before dialing
// ("{l4.tls.server_name}.rt.internal"). The node's resolver routes this
// domain (and only this domain) to the responder.
const IngressZone = caddy.RouteDNSZone

// OwnerZone is the suffix the owner's static route appends to the Host
// ("{http.request.host}.owner.internal"). Its names are answered only
// from the owner table (ownerTarget): a sandbox's own address, never
// loopback or a node's. Each route gets only its own zone's answers.
const OwnerZone = caddy.OwnerDNSZone

// ProbeName is answered with ProbeIP so a boot check can prove the node's
// SYSTEM resolver routes the ingress zone to this responder. caddy-l4 dials
// through that resolver; a node whose routing domain is missing must not turn
// the flag on.
const (
	ProbeName = "_aerolvm-route-probe." + IngressZone
	ProbeIP   = "127.0.0.9"
)

// answerTTL is short on purpose: Caddy re-resolves every refresh interval
// (1s), so a moved sandbox takes effect within about a second, with no
// config reload.
const answerTTL = 1

// portFromHost is the SAME rule the static Caddy map uses to pick the dial
// port for a Host. An A answer is only given when the target's port equals
// what Caddy will derive; otherwise Caddy would dial the right IP on the
// wrong port. Mismatches (WASM/isolate loopback upstreams, custom domains on
// a bound port) answer NXDOMAIN and take the static fallback to the sandboxd
// router, which resolves them properly.
var portFromHost = regexp.MustCompile(caddy.SandboxPortHostRegexp)

// DerivedPort is the port Caddy's static map yields for host.
func DerivedPort(host string, toolboxPort int) int {
	if m := portFromHost.FindStringSubmatch(normHost(host) + "."); m != nil {
		if p, err := strconv.Atoi(m[1]); err == nil {
			return p
		}
	}
	return toolboxPort
}

// MissLookup resolves a placement the ingress index doesn't hold yet (a
// brand-new sandbox's first connection). It is the cluster's internal
// placement point read.
type MissLookup func(ctx context.Context, sandboxID string) (cluster.Placement, bool)

// Responder is the loopback DNS server Caddy consults.
type Responder struct {
	// Domain is the platform domain ({id}.{Domain}).
	Domain string
	// SelfNodeID identifies placements this node owns.
	SelfNodeID string
	// LocalIP is the node-local listener that terminates with the wildcard
	// cert and routes through the static route: used for owner == self, and
	// for unroutable platform hosts so the local router can answer 503/404
	// (review 1A, wildcard only per T5).
	LocalIP net.IP
	// ToolboxPort is the static map's default port (root host).
	ToolboxPort int

	Owner   *OwnerTable
	Ingress *IngressIndex
	Miss    MissLookup
	// OwnerHost, when set, is where an ingress answer finds the owner's
	// host, in place of the placement's: a remote-mode gateway's own gossip
	// (BYOC route-wall review round 2 P0-C; the cell writes the placement,
	// and must not choose where a sandbox's users are sent). An owner it
	// does not know is answered as in flux.
	OwnerHost func(nodeID string) (string, bool)

	missGroup singleflight.Group
	negMu     sync.Mutex
	negative  map[string]time.Time
	// NegativeTTL bounds how long a failed on-miss lookup is remembered, so
	// a flood of connections for an unknown host costs one control-plane
	// read, not one per connection.
	NegativeTTL time.Duration
	now         func() time.Time
}

var errNoAnswer = errors.New("no answer")

func (r *Responder) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// ednsUDPSize is the payload size this responder advertises when a query
// carries EDNS0. Answers are one record, far below it.
const ednsUDPSize = 1232

// ServeDNS implements dns.Handler. Every answer is authoritative and nothing
// recurses: a query about a sandbox hostname never leaves this node.
func (r *Responder) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true
	m.RecursionAvailable = false
	// Echo EDNS0 when the query has it (RFC 6891 §7). systemd-resolved
	// probes its servers with EDNS0 first; a reply without OPT tells it the
	// server is broken, and it starts walking down its feature levels.
	if req.IsEdns0() != nil {
		m.SetEdns0(ednsUDPSize, false)
	}
	// The link listener (SB_ROUTE_DNS_LINK_ADDR) is not on loopback, so a
	// sandbox routed through this host could reach it. Placements are not
	// for tenants: answer only this node.
	if !localSource(w) {
		m.Rcode = dns.RcodeRefused
		_ = w.WriteMsg(m)
		return
	}
	if len(req.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(m)
		return
	}
	q := req.Question[0]
	name := normHost(q.Name)
	rr, rcode := r.answer(name, q.Qtype)
	m.Rcode = rcode
	if rr != nil {
		m.Answer = append(m.Answer, rr)
	}
	// An SOA only for the zone this responder really owns. Owner lookups
	// (platform and tenant hosts) come straight from Caddy's upstream source,
	// which keeps a not-found answer for its own refresh interval (the
	// aerolvm_route plugin) or not at all (the stock source), never for an
	// SOA's negative TTL, so they need none. Claiming the platform domain's
	// SOA is a lie that poisons anything that ever reaches this server by
	// mistake: a mis-scoped system resolver fed it to Caddy's ACME zone
	// lookup ("expected 1 zone, got 0 for <domain>"), and no cert issued.
	if len(m.Answer) == 0 && strings.HasSuffix(name, "."+IngressZone) {
		m.Ns = append(m.Ns, r.soa())
	}
	_ = w.WriteMsg(m)
}

// localSource reports whether a query came from this node: from loopback,
// or from the very address it arrived on. systemd-resolved's socket for a
// link-scoped server sends from the link's own address (169.254.53.53 to
// 169.254.53.53), while a sandbox's query carries the sandbox's address.
func localSource(w dns.ResponseWriter) bool {
	remote := addrIP(w.RemoteAddr())
	if remote == nil {
		return false
	}
	if remote.IsLoopback() {
		return true
	}
	local := addrIP(w.LocalAddr())
	return local != nil && !local.IsUnspecified() && local.Equal(remote)
}

func addrIP(a net.Addr) net.IP {
	switch v := a.(type) {
	case *net.UDPAddr:
		return v.IP
	case *net.TCPAddr:
		return v.IP
	}
	return nil
}

// answer returns one record, or nil plus NXDOMAIN (unknown / fall back) or
// NOERROR (name exists, no record of that type).
func (r *Responder) answer(name string, qtype uint16) (dns.RR, int) {
	var ip net.IP
	var cname string
	var err error
	if name == ProbeName {
		ip = net.ParseIP(ProbeIP)
	} else if host, ok := strings.CutSuffix(name, "."+IngressZone); ok {
		ip, cname, err = r.ingressTarget(host)
	} else if host, ok := strings.CutSuffix(name, "."+OwnerZone); ok {
		ip, err = r.ownerTarget(host)
	} else {
		// Outside both zones: no route asks such a name.
		err = errNoAnswer
	}
	if err != nil {
		return nil, dns.RcodeNameError
	}
	hdr := dns.RR_Header{Name: dns.Fqdn(name), Class: dns.ClassINET, Ttl: answerTTL}
	if cname != "" {
		hdr.Rrtype = dns.TypeCNAME
		return &dns.CNAME{Hdr: hdr, Target: dns.Fqdn(cname)}, dns.RcodeSuccess
	}
	if qtype != dns.TypeA || ip.To4() == nil {
		return nil, dns.RcodeSuccess // NODATA: exists, but no record of this type
	}
	hdr.Rrtype = dns.TypeA
	return &dns.A{Hdr: hdr, A: ip.To4()}, dns.RcodeSuccess
}

// ownerTarget answers the owner's static reverse_proxy lookup.
func (r *Responder) ownerTarget(host string) (net.IP, error) {
	if r.Owner == nil {
		return nil, errNoAnswer
	}
	t, ok := r.Owner.Lookup(host)
	if !ok || t.State != TargetReady || !sandboxAddress(t.IP) {
		return nil, errNoAnswer
	}
	if DerivedPort(host, r.ToolboxPort) != t.Port {
		return nil, errNoAnswer
	}
	return t.IP, nil
}

// sandboxAddress reports whether ip can be a sandbox's own address: not
// loopback, link-local, multicast or unspecified. The owner route is for
// sandboxes only.
func sandboxAddress(ip net.IP) bool {
	return ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() &&
		!ip.IsInterfaceLocalMulticast() && !ip.IsMulticast() && !ip.IsUnspecified()
}

// ingressTarget answers caddy-l4's per-connection dial for an SNI.
func (r *Responder) ingressTarget(host string) (net.IP, string, error) {
	e, ok := r.lookupIngress(host)
	platform := r.isPlatformHost(host)
	if !ok || !e.Routable {
		if platform && r.LocalIP != nil {
			return r.LocalIP, "", nil // local router answers 503/404
		}
		return nil, "", errNoAnswer // custom domain: close, never ACME on ingress
	}
	if e.OwnerNodeID == r.SelfNodeID && r.LocalIP != nil {
		return r.LocalIP, "", nil
	}
	owner := e.OwnerHost
	if r.OwnerHost != nil {
		if owner, ok = r.OwnerHost(e.OwnerNodeID); !ok {
			if platform && r.LocalIP != nil {
				return r.LocalIP, "", nil // in flux: the local router answers 503
			}
			return nil, "", errNoAnswer
		}
	}
	if ip := net.ParseIP(owner); ip != nil {
		return ip, "", nil
	}
	return nil, owner, nil
}

func (r *Responder) isPlatformHost(host string) bool {
	d := normHost(r.Domain)
	return d != "" && strings.HasSuffix(normHost(host), "."+d)
}

// lookupIngress consults the index, then the on-miss read (single-flight,
// with a negative cache) for platform hosts. Candidate IDs come from the
// hostname only here, and only as a lookup key: the placement read decides.
func (r *Responder) lookupIngress(host string) (IngressEntry, bool) {
	if r.Ingress == nil {
		return IngressEntry{}, false
	}
	if e, ok := r.Ingress.Lookup(host); ok {
		return e, true
	}
	if r.Miss == nil || !r.isPlatformHost(host) {
		return IngressEntry{}, false
	}
	host = normHost(host)
	if r.negativeHit(host) {
		return IngressEntry{}, false
	}
	v, _, _ := r.missGroup.Do(host, func() (any, error) {
		label, _, _ := strings.Cut(host, ".")
		candidates := []string{label}
		if i := strings.LastIndexByte(label, '-'); i > 0 {
			if _, err := strconv.Atoi(label[i+1:]); err == nil {
				candidates = append(candidates, label[:i])
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		for _, id := range candidates {
			if p, ok := r.Miss(ctx, id); ok {
				r.Ingress.Upsert(p, r.Domain)
				if e, ok := r.Ingress.Lookup(host); ok {
					return e, nil
				}
			}
		}
		r.rememberNegative(host)
		return nil, errNoAnswer
	})
	if e, ok := v.(IngressEntry); ok {
		return e, true
	}
	return IngressEntry{}, false
}

func (r *Responder) negativeHit(host string) bool {
	r.negMu.Lock()
	defer r.negMu.Unlock()
	until, ok := r.negative[host]
	if !ok {
		return false
	}
	if r.clock().After(until) {
		delete(r.negative, host)
		return false
	}
	return true
}

func (r *Responder) rememberNegative(host string) {
	ttl := r.NegativeTTL
	if ttl <= 0 {
		ttl = 2 * time.Second
	}
	r.negMu.Lock()
	defer r.negMu.Unlock()
	if r.negative == nil {
		r.negative = map[string]time.Time{}
	}
	if len(r.negative) > 100000 {
		r.negative = map[string]time.Time{} // bound memory under a flood
	}
	r.negative[host] = r.clock().Add(ttl)
}

// soa is the authority record on NXDOMAIN/NODATA. Its minimum (the negative
// TTL) matches answerTTL, so a miss is re-asked within a second, never
// cached for the 30 minutes a public zone would impose.
func (r *Responder) soa() dns.RR {
	zone := IngressZone
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: dns.Fqdn(zone), Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: answerTTL},
		Ns:      "ns." + dns.Fqdn(zone),
		Mbox:    "hostmaster." + dns.Fqdn(zone),
		Serial:  1,
		Refresh: 60, Retry: 60, Expire: 60,
		Minttl: answerTTL,
	}
}

// ListenAndServe serves UDP and TCP on addr (loopback) until ctx ends.
func (r *Responder) ListenAndServe(ctx context.Context, addr string) error {
	// Bind both sockets here, not inside dns.Server. Shutdown on a server
	// that has not started yet is a no-op, so with ListenAndServe a failed
	// UDP bind left the TCP server binding anyway. That leaked the port and
	// made every retry fail "address already in use" (caught by the
	// bind-retry test under -race). Closing the sockets we own always
	// releases them.
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		_ = pc.Close()
		return err
	}
	return r.serve(ctx, pc, ln)
}

// serve answers on pc (UDP) and ln (TCP) until ctx ends or one server fails,
// then closes both. It is split from ListenAndServe so a test can hold one
// port for both protocols from the start; a port freed and bound again can
// be taken by another process in between.
func (r *Responder) serve(ctx context.Context, pc net.PacketConn, ln net.Listener) error {
	udp := &dns.Server{PacketConn: pc, Handler: r}
	tcp := &dns.Server{Listener: ln, Handler: r}
	errc := make(chan error, 2)
	go func() { errc <- udp.ActivateAndServe() }()
	go func() { errc <- tcp.ActivateAndServe() }()
	// stop also waits for the servers still running (pending) to return.
	// Our own Close calls are not enough: dns.Server closes its socket again
	// in its own goroutine (serveUDP's deferred Close), and when two Close
	// calls meet on one socket, only the first waits for the kernel close;
	// the other returns at once. So ours could return while the UDP port
	// was still bound, and a bind right after ListenAndServe failed with
	// "address already in use" (CI run 44239594609).
	stop := func(pending int) {
		_ = udp.Shutdown()
		_ = tcp.Shutdown()
		_ = pc.Close()
		_ = ln.Close()
		for ; pending > 0; pending-- {
			<-errc
		}
	}
	select {
	case <-ctx.Done():
		stop(2)
		return nil
	case err := <-errc:
		stop(1)
		return err
	}
}
