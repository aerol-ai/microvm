package caddymod

// layer4.handlers.aerolvm_limit caps how many connections one source may
// hold open at once, and how many all sources together may. It is for the
// BYOC link endpoint's routers: one data plane must not use up the links
// the others need. caddy-l4 has no such limit; its throttle handler limits
// bytes a second, not connections.
//
// What a connection counts against (its key):
//
//	from a trusted proxy,         has the AWS VPC         ─► vpce:<endpoint id>
//	a PROXY v2 header that        endpoint TLV
//	                              names a client IP       ─► ip:<header source>
//	from a trusted proxy, no header, a LOCAL header,      ─► closed
//	or a header with no client IP
//	from any other peer (any header is ignored)           ─► ip:<TCP peer>
//	a PROXY v1 (text) header, from any peer               ─► closed
//
// Through PrivateLink every source address is a private address in the
// customer's VPC, and two customers can share one, so a PrivateLink flow is
// keyed on its endpoint id instead: the NLB puts it in the PROXY v2 header
// as TLV type 0xEA, subtype 0x01. A header is believed only when the TCP
// peer, the address before the header was read, is in trusted_proxies (the
// NLB's subnets). From anyone else a header, and its TLVs, are something
// the sender typed, so the connection counts against its TCP peer.
//
// From a trusted proxy the TCP peer is the proxy (an NLB node), not the
// client. So a connection from one that names no client is closed rather
// than keyed on the node: keyed so, every such connection through one node
// would count as one source that is no client. The NLB sends LOCAL only on
// its health checks, and those never pass this handler (see below).
//
// The NLB sends only v2. caddy-l4's proxy_protocol handler takes v1 too and
// has no setting to refuse it, so this handler closes a connection with a
// v1 header. A v1 header is a line of text with no TLVs; on a link router
// it means the header did not come from the NLB.
//
// Over a limit the connection is closed at once and counted. The handler
// returns no error for it: caddy-l4 logs every handler error at ERROR, and
// a flood must not become a log flood. The counters are expvar's
// "aerolvm_l4_limit" (Caddy's admin API serves them at /debug/vars). They
// count reasons, never keys, so a million sources make no more series than
// one.
//
// The counts live in a zone that outlives a config reload. Route changes
// reload Caddy's whole config while links stay open on the old handler; if
// the counts started from zero with each reload, every route change would
// lift the limit for a while. Handlers naming the same zone share counts.
//
// Placement: right after proxy_protocol, before the handlers that hold the
// connection (the SNI subroute and its proxy). A slot is held until the
// rest of the chain returns, so the chain after it must be the one that
// carries the connection to its end.
//
// Health checks must never pass this handler. Give them a listener of
// their own (the link routers answer the NLB's checks on a separate HTTP
// port). Otherwise a flood that fills the zone also fails the health
// checks, and overload turns into routers replaced and links cut.

import (
	"expvar"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/mholt/caddy-l4/layer4"
	"github.com/mholt/caddy-l4/modules/l4proxyprotocol"
	"github.com/pires/go-proxyproto"
)

func init() {
	caddy.RegisterModule(L4Limit{})
}

const (
	// LimitName is the handler's name in a layer4 route.
	LimitName = "aerolvm_limit"
	// LimitModuleID is its Caddy module id.
	LimitModuleID = "layer4.handlers." + LimitName
	// defaultLimitZone is the zone of a handler that names none.
	defaultLimitZone = "default"

	// The AWS PROXY v2 TLV that carries a VPC endpoint id: type 0xEA
	// (PP2_TYPE_AWS), whose value starts with subtype 0x01.
	tlvTypeAWS        = 0xEA
	tlvSubtypeAWSVPCE = 0x01
)

// The reasons, as expvar keys. Keys are never part of a name.
const (
	statAccepted      = "accepted"          // let through
	statOpen          = "open"              // let through and not yet ended
	statClosedPerKey  = "closed_per_key"    // closed: its key was at per_key
	statClosedTotal   = "closed_total"      // closed: the zone was at total
	statKeyedEndpoint = "keyed_endpoint"    // keyed on a VPC endpoint id
	statUntrusted     = "untrusted_header"  // a header from outside trusted_proxies
	statBadTLV        = "bad_tlv"           // a malformed TLV section or endpoint id
	statRefusedV1     = "refused_v1"        // closed: a PROXY v1 header
	statNoClient      = "refused_no_client" // closed: from a trusted proxy, names no client
)

// limitStats are the handler's counters, for every zone in the process.
var limitStats = expvar.NewMap("aerolvm_l4_limit")

// limitZones holds the zones across config reloads; a zone goes when the
// last handler naming it is cleaned up.
var limitZones = caddy.NewUsagePool()

// L4Limit is the handler. PerKey and Total are required.
type L4Limit struct {
	// Zone names the counts this handler shares. Default "default".
	Zone string `json:"zone,omitempty"`
	// PerKey is the most connections one key may hold open.
	PerKey int `json:"per_key,omitempty"`
	// Total is the most connections the zone may hold open.
	Total int `json:"total,omitempty"`
	// TrustedProxies are the addresses (CIDRs or single IPs) whose PROXY
	// headers are believed: the NLB's subnets. Empty believes none, so
	// every connection counts against its TCP peer.
	TrustedProxies []string `json:"trusted_proxies,omitempty"`

	trusted []netip.Prefix
	zone    *limitZone
}

// CaddyModule returns the Caddy module information.
func (L4Limit) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: LimitModuleID, New: func() caddy.Module { return new(L4Limit) }}
}

// Provision checks the config and joins the zone.
func (h *L4Limit) Provision(caddy.Context) error {
	if h.PerKey < 1 || h.Total < 1 {
		return fmt.Errorf("%s: per_key and total must be at least 1 (per_key %d, total %d)", LimitModuleID, h.PerKey, h.Total)
	}
	if h.PerKey > h.Total {
		return fmt.Errorf("%s: per_key %d is above total %d", LimitModuleID, h.PerKey, h.Total)
	}
	h.trusted = h.trusted[:0]
	for _, s := range h.TrustedProxies {
		p, err := parsePrefix(s)
		if err != nil {
			return fmt.Errorf("%s: trusted_proxies: %w", LimitModuleID, err)
		}
		h.trusted = append(h.trusted, p)
	}
	if h.Zone == "" {
		h.Zone = defaultLimitZone
	}
	z, _, err := limitZones.LoadOrNew(h.Zone, func() (caddy.Destructor, error) {
		return &limitZone{open: map[string]int{}}, nil
	})
	if err != nil {
		return err
	}
	h.zone = z.(*limitZone)
	return nil
}

// Cleanup lets go of the zone. Connections still open keep their own
// pointer to it, so they still give their slots back.
func (h *L4Limit) Cleanup() error {
	if h.zone == nil {
		return nil
	}
	_, err := limitZones.Delete(h.Zone)
	return err
}

// Handle counts the connection against its key and the zone, then passes
// it on, or closes it when either is full.
func (h *L4Limit) Handle(cx *layer4.Connection, next layer4.Handler) error {
	key := h.key(cx)
	if key == "" {
		return nil // refused and counted by connKey; closed with no ERROR line
	}
	if reason := h.zone.acquire(key, h.PerKey, h.Total); reason != "" {
		limitStats.Add(reason, 1)
		return nil // the server closes it; no error, so no ERROR log line
	}
	limitStats.Add(statAccepted, 1)
	limitStats.Add(statOpen, 1)
	defer func() {
		h.zone.release(key)
		limitStats.Add(statOpen, -1)
	}()
	return next.Handle(cx)
}

// key finds the connection's PROXY header, if the proxy_protocol handler
// read one, and keys the connection (see the file comment).
func (h *L4Limit) key(cx *layer4.Connection) string {
	pc, ok := l4proxyprotocol.GetConn(cx).(*proxyproto.Conn)
	if !ok {
		peer := cx.RemoteAddr()
		return connKey(peer, nil, h.trustedPeer(peer))
	}
	peer := pc.Raw().RemoteAddr()
	return connKey(peer, pc.ProxyHeader(), h.trustedPeer(peer))
}

// trustedPeer reports whether a TCP peer is in trusted_proxies.
func (h *L4Limit) trustedPeer(peer net.Addr) bool {
	ap, ok := tcpAddrPort(peer)
	if !ok {
		return false
	}
	for _, p := range h.trusted {
		if p.Contains(ap.Addr()) {
			return true
		}
	}
	return false
}

// connKey keys a connection from its TCP peer and its PROXY header (nil
// for none). trusted says the peer is a trusted proxy. "" means close the
// connection: it carried a PROXY v1 header, or it came from a trusted
// proxy and names no client.
func connKey(peer net.Addr, hdr *proxyproto.Header, trusted bool) string {
	if hdr != nil && hdr.Version != 2 {
		limitStats.Add(statRefusedV1, 1)
		return ""
	}
	if !trusted {
		if hdr != nil {
			limitStats.Add(statUntrusted, 1)
		}
		return addrKey(peer)
	}
	if hdr == nil || !hdr.Command.IsProxy() {
		// No header, or LOCAL (the proxy's own connection): the peer is
		// the proxy, and there is no client to key on.
		limitStats.Add(statNoClient, 1)
		return ""
	}
	tlvs, err := hdr.TLVs()
	if err != nil {
		limitStats.Add(statBadTLV, 1)
	} else if id, found := endpointID(tlvs); id != "" {
		limitStats.Add(statKeyedEndpoint, 1)
		return "vpce:" + id
	} else if found {
		limitStats.Add(statBadTLV, 1)
	}
	if _, ok := tcpAddrPort(hdr.SourceAddr); !ok {
		// A unix-socket or unspecified source: no client IP to key on.
		limitStats.Add(statNoClient, 1)
		return ""
	}
	return addrKey(hdr.SourceAddr)
}

// endpointID returns the VPC endpoint id in the first AWS VPC endpoint
// TLV. found says there was such a TLV; id is "" when its value is not an
// endpoint id, which keeps a key short and in a known form whatever the
// header held. go-proxyproto's tlvparse takes any length of letters,
// digits and dashes.
func endpointID(tlvs []proxyproto.TLV) (id string, found bool) {
	for _, t := range tlvs {
		if t.Type != tlvTypeAWS || len(t.Value) == 0 || t.Value[0] != tlvSubtypeAWSVPCE {
			continue
		}
		v := string(t.Value[1:])
		if !isEndpointID(v) {
			return "", true
		}
		return v, true
	}
	return "", false
}

// isEndpointID reports whether s reads as an AWS VPC endpoint id:
// "vpce-" and 8 or 17 lower-case hex digits.
func isEndpointID(s string) bool {
	hex, ok := strings.CutPrefix(s, "vpce-")
	if !ok || (len(hex) != 8 && len(hex) != 17) {
		return false
	}
	for _, c := range []byte(hex) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// addrKey keys an address by its IP: "ip:<ip>", or "addr:<address>" for
// one with no IP (a pipe, a unix socket).
func addrKey(a net.Addr) string {
	if ap, ok := tcpAddrPort(a); ok {
		return "ip:" + ap.Addr().String()
	}
	if a == nil {
		return "addr:none"
	}
	return "addr:" + a.String()
}

// tcpAddrPort reads a TCP or UDP address, IPv4 unmapped.
func tcpAddrPort(a net.Addr) (netip.AddrPort, bool) {
	var ap netip.AddrPort
	switch t := a.(type) {
	case *net.TCPAddr:
		ap = t.AddrPort()
	case *net.UDPAddr:
		ap = t.AddrPort()
	default:
		return ap, false
	}
	if !ap.Addr().IsValid() {
		return ap, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port()), true
}

// parsePrefix reads a CIDR, or a single IP as its own prefix. Peers are
// compared unmapped, so an IPv4-mapped IPv6 prefix would never match one;
// it is refused rather than left to match nothing.
func parsePrefix(s string) (netip.Prefix, error) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return p, err
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return p, err
		}
		if a.Zone() != "" { // PrefixFrom would drop it unseen
			return p, fmt.Errorf("%q: write an IPv4 range in IPv4 form, and no zone", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		return p, fmt.Errorf("%q: write an IPv4 range in IPv4 form, and no zone", s)
	}
	return p.Masked(), nil
}

// limitZone is the counts one zone shares across handlers and reloads.
type limitZone struct {
	mu    sync.Mutex
	open  map[string]int // key -> open connections; no entry at zero
	total int
}

// Destruct is for caddy.UsagePool; a zone holds nothing to free.
func (*limitZone) Destruct() error { return nil }

// acquire takes a slot for key, or returns why it cannot.
func (z *limitZone) acquire(key string, perKey, total int) string {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.total >= total {
		return statClosedTotal
	}
	if z.open[key] >= perKey {
		return statClosedPerKey
	}
	z.open[key]++
	z.total++
	return ""
}

// release gives back key's slot. A key at zero has no entry, so the map
// holds only keys with a connection open.
func (z *limitZone) release(key string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.open[key] <= 1 {
		delete(z.open, key)
	} else {
		z.open[key]--
	}
	z.total--
}

var (
	_ caddy.Provisioner  = (*L4Limit)(nil)
	_ caddy.CleanerUpper = (*L4Limit)(nil)
	_ layer4.NextHandler = (*L4Limit)(nil)
	_ caddy.Destructor   = (*limitZone)(nil)
)
