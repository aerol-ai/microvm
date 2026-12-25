package caddymod

// layer4.handlers.aerolvm_route looks up a TLS connection's sandbox at the
// sandboxd route responder and hands the address to the next handler, the
// stock layer4 proxy, as the placeholder {l4.aerolvm_route.upstream}
// (#1997).
//
// An ingress node's SNI route used to dial {l4.tls.server_name}.rt.internal
// and leave the name to the system resolver. That works only where the host
// routes *.rt.internal to the responder, which install.sh does with
// systemd-resolved. A Kubernetes pod has no such route: its only nameserver
// is the cluster DNS, which cannot reach the pod's loopback. So every
// gateway refused proxy routing at boot. This handler asks the responder
// itself, the way the owner route's aerolvm_route upstream source already
// does, so the route works wherever sandboxd's responder runs.
//
//	tls (any SNI) ─► aerolvm_route: A {sni}.rt.internal. at the responder
//	                 (cached per route for one refresh, one lookup per name
//	                 at a time, like the upstream source)
//	              ─► proxy: dial {l4.aerolvm_route.upstream}
//
// The answers keep their meaning. An A record is the address to dial (the
// owner, or this node's own LocalIP, where the loopback route hands the
// connection to the HTTPS site). A CNAME is an owner known by name: its
// target is dialed, and the system resolver looks that name up as it always
// did. NXDOMAIN or no record (a custom domain this cell does not route)
// closes the connection, as the failed dial did before.
//
// One A answer is refused: an address of this node's own interfaces that
// is not loopback. tls-mux listens on every address, so that dial lands on
// tls-mux again, misses route 0 (which matches only loopback), and comes
// back here for the same answer, again and again. The responder never
// means this node by such an address (it answers LocalIP, loopback, for
// that), but an owner address can go stale: a placement can still name an
// address this node has since taken. The connection is closed instead,
// like a name with no route. Loopback stays allowed, since route 0 hands
// it to the HTTPS site.
//
// This covers owners known by IP (machine installs advertise one). An
// owner known by name, as on the operator's Kubernetes clusters, comes as
// a CNAME, and the proxy resolves it: that name is not checked here yet.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/mholt/caddy-l4/layer4"
	"github.com/miekg/dns"
)

func init() {
	caddy.RegisterModule(L4Route{})
	caddy.RegisterModule(adminL4Route{})
}

// The contract with sandboxd (pkg/caddy/static_routes.go).
const (
	L4HandlerModuleID = "layer4.handlers." + SourceName
	L4AdminModuleID   = "admin.api.aerolvm_l4_route"
	// L4AdminPath answers 200 on a Caddy built with this handler. It is a
	// path of its own: a Caddy built with an older caddymod has the upstream
	// source (AdminPath) but not this handler, and a route naming a module
	// Caddy lacks fails the whole load.
	L4AdminPath = "/aerolvm/l4-route"
	// L4UpstreamPlaceholder is what the handler sets for the proxy to dial.
	L4UpstreamPlaceholder = "l4.aerolvm_route.upstream"
)

// errNoL4Route closes a connection the responder has no route for.
var errNoL4Route = errors.New(SourceName + ": no route")

// L4Route is the handler. Name, Port and Resolver are required.
type L4Route struct {
	// Name is the name to look up, with placeholders:
	// "{l4.tls.server_name}.rt.internal.".
	Name string `json:"name,omitempty"`
	// Port is the port to dial, with placeholders: "443".
	Port string `json:"port,omitempty"`
	// Resolver is the route responder's UDP host:port.
	Resolver string `json:"resolver,omitempty"`
	// Refresh is how long an answer, found or not, is reused. Default 1s.
	Refresh caddy.Duration `json:"refresh,omitempty"`
	// MaxEntries caps the cache. Default 16384.
	MaxEntries int `json:"max_entries,omitempty"`

	cache  *routeCache
	client *dns.Client
	sem    chan struct{}
}

// CaddyModule returns the Caddy module information.
func (L4Route) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: L4HandlerModuleID, New: func() caddy.Module { return new(L4Route) }}
}

// Provision checks the config and sets up the cache.
func (h *L4Route) Provision(caddy.Context) error {
	if h.Name == "" || h.Port == "" || h.Resolver == "" {
		return errors.New(L4HandlerModuleID + ": name, port and resolver are required")
	}
	if _, _, err := net.SplitHostPort(h.Resolver); err != nil {
		return fmt.Errorf("%s: resolver %q: %w", L4HandlerModuleID, h.Resolver, err)
	}
	if h.Refresh <= 0 {
		h.Refresh = caddy.Duration(defaultRefresh)
	}
	if h.MaxEntries <= 0 {
		h.MaxEntries = defaultMaxEntries
	}
	h.client = &dns.Client{Net: "udp", Timeout: lookupTimeout}
	h.sem = make(chan struct{}, maxLookups)
	h.cache = newRouteCache(h.MaxEntries, time.Duration(h.Refresh), time.Now, &l4Counters)
	l4Caches.add(h.cache)
	return nil
}

// Cleanup drops the cache from the admin counters.
func (h *L4Route) Cleanup() error {
	l4Caches.remove(h.cache)
	return nil
}

// Handle sets the upstream for the connection's SNI and passes it on.
func (h *L4Route) Handle(cx *layer4.Connection, next layer4.Handler) error {
	repl := cx.Replacer() // the one the proxy reads, as l4proxy gets it
	name := dns.Fqdn(strings.ToLower(repl.ReplaceAll(h.Name, "")))
	port := repl.ReplaceAll(h.Port, "")
	if _, ok := dns.IsDomainName(name); !ok || strings.HasPrefix(name, ".") {
		// No SNI, or one DNS cannot carry: no host the responder knows.
		// Not cached, as in the upstream source.
		l4Counters.notFound.Add(1)
		return errNoL4Route
	}
	dial, err := h.cache.get(cx.Context, name+" "+port, func() (string, error) { return h.lookup(name, port) })
	if err != nil {
		return err
	}
	if dial == "" {
		return fmt.Errorf("%w for %s", errNoL4Route, name)
	}
	repl.Set(L4UpstreamPlaceholder, dial)
	return next.Handle(cx)
}

// lookup asks the responder for name's A record: the address and port to
// dial, a CNAME's target and port, or "" when the responder has no route
// (NXDOMAIN, or no record) or answers an address l4Dialable refuses.
func (h *L4Route) lookup(name, port string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	defer cancel()
	resp, err := exchangeA(ctx, h.client, h.sem, h.Resolver, name, &l4Counters)
	if err != nil {
		return "", err
	}
	for _, rr := range resp.Answer {
		switch rec := rr.(type) {
		case *dns.A:
			if !l4Dialable(rec.A) {
				l4Counters.refused.Add(1)
				return "", nil
			}
			return net.JoinHostPort(rec.A.String(), port), nil
		case *dns.CNAME:
			return net.JoinHostPort(strings.TrimSuffix(rec.Target, "."), port), nil
		}
	}
	l4Counters.notFound.Add(1)
	return "", nil
}

// l4Dialable reports whether the handler may dial ip: loopback, or any
// address that is not one of this node's own (see the file comment). It is
// looser than sandboxAddress on purpose: this route dials owner nodes, and
// this node itself through loopback, not sandboxes.
func l4Dialable(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || !nodeAddrs.has(addr)
}

// l4Counters and l4Caches are the handler's own, so the admin status of each
// module counts only its own lookups.
var (
	l4Counters cacheCounters
	l4Caches   cacheSet
)

// adminL4Route is admin.api.aerolvm_l4_route: a 200 on L4AdminPath means
// this Caddy has the handler. The body is its cache counters.
type adminL4Route struct{}

// CaddyModule returns the Caddy module information.
func (adminL4Route) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: L4AdminModuleID, New: func() caddy.Module { return new(adminL4Route) }}
}

// Routes returns the admin endpoint.
func (adminL4Route) Routes() []caddy.AdminRoute {
	return []caddy.AdminRoute{{Pattern: L4AdminPath, Handler: caddy.AdminHandlerFunc(statusHandler(&l4Caches, &l4Counters))}}
}

var (
	_ caddy.Provisioner  = (*L4Route)(nil)
	_ caddy.CleanerUpper = (*L4Route)(nil)
	_ layer4.NextHandler = (*L4Route)(nil)
	_ caddy.AdminRouter  = adminL4Route{}
)
