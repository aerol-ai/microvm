package caddy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

type Client struct {
	baseURL       string
	serverID      string
	domain        string
	publicHost    string
	enabled       bool
	l4TLSListen   string
	l4TLSFallback string
	// l4PublicHost, when set, is the host raw-TCP exposures are dialled at
	// instead of the domain (SB_L4_PUBLIC_HOST).
	l4PublicHost string
	// l4FallbackProxyProtocol makes every tls-mux route that hands a
	// connection to l4TLSFallback send a PROXY v2 header first
	// (SB_L4_FALLBACK_PROXY_PROTOCOL, CEO review D12).
	l4FallbackProxyProtocol bool
	httpClient              *http.Client

	// gate/batch route admin requests into an open Batch (batch.go).
	// batchMu serializes batches.
	gate    sync.RWMutex
	batch   *configEmulator
	batchMu sync.Mutex

	// adminMu serializes config mutations from every writer in the process
	// (admin_lock.go). Lock order: adminMu before gate.
	adminMu sync.Mutex

	// onDemandIssuer issues custom-domain certificates (EnsureOnDemandTLS).
	onDemandIssuer TLSIssuer
}

func New(cfg config.Config) *Client {
	// Load refuses a malformed socket URL, so an error here means a Config
	// built by hand; it is then dialed as written and fails on first use.
	socket, _ := config.CaddyAdminSocket(cfg.CaddyAdminURL)
	baseURL := strings.TrimRight(cfg.CaddyAdminURL, "/")
	if socket != "" {
		baseURL = adminSocketBaseURL
	}
	return &Client{
		baseURL:  baseURL,
		serverID: cfg.CaddyServerID,
		domain:   cfg.Domain,
		// In cluster mode an operator points SB_INGRESS_ADVERTISE_HOST at
		// whatever fronts the ingress tier (cloud NLB, MetalLB VIP, wildcard
		// DNS RR, etc.) so SDK-returned URLs resolve there rather than at
		// this specific node. EffectivePublicHost falls back to PublicHost so
		// single-node and pre-cluster deployments stay byte-identical.
		publicHost:              cfg.EffectivePublicHost(),
		enabled:                 cfg.EnableCaddy,
		l4TLSListen:             cfg.L4TLSListen,
		l4TLSFallback:           cfg.L4TLSFallback,
		l4PublicHost:            cfg.L4PublicHost,
		l4FallbackProxyProtocol: cfg.L4FallbackProxyProtocol,
		onDemandIssuer: TLSIssuer{Internal: cfg.TLSIssuer == config.TLSIssuerInternal,
			CA: cfg.TLSACMECA, TrustedRoot: cfg.TLSACMECARoot},
		// Every admin call rides this client, so the instrumenting transport
		// (pkg/caddy/metrics.go) catches latency + error counters for all of
		// them without per-call-site instrumentation drift.
		httpClient: &http.Client{
			Timeout:   cfg.HTTPClientTimeout,
			Transport: wrapTransport(adminTransport(socket)),
		},
	}
}

// L4TLSListen returns the listen address configured for the shared TLS-SNI
// multiplexer. Empty means TLS-SNI exposure is disabled — the service layer
// should reject protocol="tls" requests and skip EnsureLayer4 of the mux.
func (c *Client) L4TLSListen() string { return c.l4TLSListen }

// L4TLSFallback returns the address caddy-l4 forwards non-sandbox SNI to
// (the regular HTTPS Caddy site that handles the API, on-demand TLS, and the
// 404 catch-all). Meaningful only when L4TLSListen is non-empty.
func (c *Client) L4TLSFallback() string { return c.l4TLSFallback }

// SNIHost is the per-sandbox subdomain caddy-l4 routes by for a TLS exposure.
// Returns empty in IP mode (no domain configured), which the service layer
// uses to detect "TLS not supported in this deployment" without sniffing.
func (c *Client) SNIHost(id string, port int) string {
	if c.domain == "" {
		return ""
	}
	return fmt.Sprintf("%s-%d.%s", id, port, c.domain)
}

func (c *Client) Enabled() bool {
	return c.enabled
}

// PublicHost returns the dial target for raw-TCP exposures. SB_L4_PUBLIC_HOST
// wins when set: the domain then fronts a load balancer that cannot carry the
// host-port pool, and raw TCP is dialled at a name that reaches the ingress
// nodes directly. Otherwise, in domain mode the base domain is returned so TCP
// URLs are consistent with HTTP sandbox URLs, and else the publicHost IP.
func (c *Client) PublicHost() string {
	if c.l4PublicHost != "" {
		return c.l4PublicHost
	}
	if c.domain != "" {
		return c.domain
	}
	return c.publicHost
}

func (c *Client) Ping(ctx context.Context) error {
	if !c.enabled {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/config/", nil)
	if err != nil {
		return err
	}
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("caddy admin returned %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) SandboxPublicURL(id string) string {
	if c.domain != "" {
		return fmt.Sprintf("https://%s.%s", id, c.domain)
	}
	return fmt.Sprintf("http://%s/%s/", c.publicHost, id)
}

func (c *Client) PortPublicURL(id string, port int) string {
	if c.domain != "" {
		return fmt.Sprintf("https://%s-%d.%s", id, port, c.domain)
	}
	return fmt.Sprintf("http://%s/%s/proxy/%d/", c.publicHost, id, port)
}

// TCPPublicEndpoint returns the URL clients dial for a raw TCP exposure
// allocated at hostPort, on PublicHost: in domain mode the base domain (e.g.
// tcp://sandbox.aerol.cloud:22534), SB_L4_PUBLIC_HOST when set, and otherwise
// publicHost. One function for the URL and the response's Host field, so the
// two cannot disagree.
func (c *Client) TCPPublicEndpoint(hostPort int) string {
	return fmt.Sprintf("tcp://%s:%d", c.PublicHost(), hostPort)
}

// TLSPublicEndpoint returns the dial target for a TLS-SNI multiplexed
// exposure. The host portion is the per-sandbox subdomain caddy-l4 uses for
// SNI matching (so the certificate the upstream presents must cover that
// name); the port is the layer4 listener address operators configured. Empty
// l4Listen means TLS-SNI mode is disabled.
func (c *Client) TLSPublicEndpoint(id string, port int, l4Listen string) string {
	if c.domain == "" || l4Listen == "" {
		return ""
	}
	listenPort := strings.TrimPrefix(l4Listen, ":")
	return fmt.Sprintf("tls://%s-%d.%s:%s", id, port, c.domain, listenPort)
}

// streamCloseDelay is set on every reverse_proxy handler sandboxd writes
// (#712). Every admin-API write that changes the config is a full Caddy
// reload, and on reload reverse_proxy closes every upgraded connection it
// carries (a WebSocket: an exec stream, aerolvm shell, a session attach, a
// user app's socket on an exposed port) with close code 1001 unless this is
// set. One user exposing a port then cut every other user's open streams on
// that node. With the delay, a stream that outlives a reload stays open for
// up to this long.
//
// The cost is memory: each such stream pins the config it started under
// until it closes or the delay ends, so Caddy holds at most one old config
// per reload in the last 10 minutes, and no more than there are such
// streams. SB_INGRESS_PROXY_ROUTING removes the per-sandbox reloads that
// make that number large. A constant, not a setting: no operator needs
// another value yet. scripts/install.sh sets the same value on the API
// site's reverse_proxy.
const streamCloseDelay = "10m"

// CustomHostnameRoute describes one operator-attached public hostname plus
// the in-container TCP port traffic should dial. TargetPort=0 means "use the
// toolbox port" (the pre-target-port default), so existing callers that only
// know hostnames can pass a zero-valued entry and preserve old behavior.
type CustomHostnameRoute struct {
	Hostname   string
	TargetPort int
	// MaskRequestHost is only set by service for user HTTP-port custom
	// domains. Toolbox-targeted domains keep the platform agent's Host intact.
	MaskRequestHost string
}

// UpsertSandboxRoute installs the HTTP ingress route for a sandbox owned by
// this node, plus one route per attached custom hostname. The default
// `sandbox-{id}` route matches ONLY `{id}.{domain}` (or the path-mode
// equivalent in IP mode) and dials the toolbox port — the custom-hostname
// routes are independent so each can dial a different in-container port
// without affecting the toolbox-served default URL.
//
// customs is the operator-attached set of (hostname, target_port) pairs from
// the custom-domains feature. Each entry is installed as a separate route
// keyed by IngressCustomDomainHTTPRouteID(id, hostname), so the per-hostname
// dial target can change independently. Passing nil/empty preserves the
// legacy single-hostname behaviour. Custom-domain routes only take effect in
// domain mode; in IP mode the field is ignored (custom domains are rejected
// at the service layer in that deployment shape).
//
// NOTE: UpsertSandboxRoute does NOT garbage-collect stale per-hostname
// routes — callers that detach a hostname must call
// DeleteCustomDomainHTTPRoute (or the reconciler must converge it).
func (c *Client) UpsertSandboxRoute(ctx context.Context, id, containerIP string, toolboxPort int, customs []CustomHostnameRoute) error {
	if !c.enabled {
		return nil
	}

	routeID := sandboxRouteID(id)
	route := map[string]any{
		"@id": routeID,
		"handle": []map[string]any{{
			"handler": "reverse_proxy",
			"upstreams": []map[string]string{{
				"dial": fmt.Sprintf("%s:%d", containerIP, toolboxPort),
			}},
			"stream_close_delay": streamCloseDelay,
		}},
		"terminal": true,
	}

	if c.domain != "" {
		route["match"] = []map[string]any{{"host": []string{fmt.Sprintf("%s.%s", id, c.domain)}}}
	} else {
		route["match"] = []map[string]any{{"path": []string{fmt.Sprintf("/%s", id), fmt.Sprintf("/%s/*", id)}}}
	}

	if err := c.upsertRoute(ctx, routeID, route); err != nil {
		return err
	}

	// Custom-hostname routes are only relevant in domain mode — IP-mode
	// deployments reject custom domains at the service layer.
	if c.domain == "" {
		return nil
	}
	for _, cd := range customs {
		host := strings.TrimSpace(strings.ToLower(cd.Hostname))
		if host == "" {
			continue
		}
		port := cd.TargetPort
		if port <= 0 {
			port = toolboxPort
		}
		if err := c.upsertCustomDomainHTTPRoute(ctx, id, host, containerIP, port, HTTPRouteOptions{MaskRequestHost: cd.MaskRequestHost}); err != nil {
			return fmt.Errorf("install custom-domain route %q: %w", host, err)
		}
	}
	return nil
}

// upsertCustomDomainHTTPRoute installs (or replaces) the per-hostname HTTP
// route for a single (sandbox, custom hostname). The route ID is stable
// across calls (IngressCustomDomainHTTPRouteID) so a re-add with the same
// port is a no-op PUT, and a port change replaces the leaf in place.
func (c *Client) upsertCustomDomainHTTPRoute(ctx context.Context, sandboxID, hostname, containerIP string, port int, opts ...HTTPRouteOptions) error {
	return c.UpsertCustomDomainHTTPRouteWithDial(ctx, sandboxID, hostname, fmt.Sprintf("%s:%d", containerIP, port), opts...)
}

// UpsertCustomDomainHTTPRouteWithDial installs (or replaces) the per-hostname HTTP
// route for a single (sandbox, custom hostname) using an explicit upstream dial
// target. WASM sandboxes use this to point at the host HTTP mediator rather than
// containerIP:guestPort.
func (c *Client) UpsertCustomDomainHTTPRouteWithDial(ctx context.Context, sandboxID, hostname, dial string, opts ...HTTPRouteOptions) error {
	if !c.enabled || c.domain == "" {
		return nil
	}
	host := strings.TrimSpace(strings.ToLower(hostname))
	if host == "" {
		return nil
	}
	routeID := IngressCustomDomainHTTPRouteID(sandboxID, host)
	route := map[string]any{
		"@id":      routeID,
		"match":    []map[string]any{{"host": []string{host}}},
		"handle":   []map[string]any{reverseProxyHandle(dial, firstRouteOption(opts))},
		"terminal": true,
	}
	return c.upsertRoute(ctx, routeID, route)
}

// DeleteCustomDomainHTTPRoute removes the per-hostname HTTP route. 404 is a
// no-op so the detach path is safe to retry and reconcile-driven GC can call
// it without first checking existence.
func (c *Client) DeleteCustomDomainHTTPRoute(ctx context.Context, sandboxID, hostname string) error {
	if !c.enabled || c.domain == "" {
		return nil
	}
	return c.deleteRoute(ctx, IngressCustomDomainHTTPRouteID(sandboxID, hostname))
}

// UpsertSandboxRouteToPeer installs the IP/path-mode ingress route for a
// sandbox owned by another node. Domain-mode clusters use caddy-l4 SNI
// pass-through instead, because the local HTTPS app sits behind the :443
// layer4 mux and remote proxying would require dynamic upstream TLS SNI.
//
// customHostnames is accepted for API parity with UpsertSandboxRoute, but
// only takes effect in domain mode; this peer-forwarding variant runs only
// in IP mode where the host matcher is unused.
func (c *Client) UpsertSandboxRouteToPeer(ctx context.Context, id, peerHost string, customHostnames []string) error {
	if !c.enabled || c.domain != "" {
		return nil
	}
	_ = customHostnames // see doc comment
	routeID := sandboxRouteID(id)
	route := map[string]any{
		"@id": routeID,
		"match": []map[string]any{{"path": []string{
			fmt.Sprintf("/%s", id),
			fmt.Sprintf("/%s/*", id),
		}}},
		"handle": []map[string]any{{
			"handler": "reverse_proxy",
			"upstreams": []map[string]string{{
				"dial": net.JoinHostPort(peerHost, "80"),
			}},
			"stream_close_delay": streamCloseDelay,
		}},
		"terminal": true,
	}
	return c.upsertRoute(ctx, routeID, route)
}

func (c *Client) DeleteSandboxRoute(ctx context.Context, id string) error {
	if !c.enabled {
		return nil
	}
	return c.deleteRoute(ctx, sandboxRouteID(id))
}

func (c *Client) UpsertPortRoute(ctx context.Context, id, containerIP string, port int, opts ...HTTPRouteOptions) error {
	if !c.enabled || c.domain == "" {
		return nil
	}
	return c.UpsertPortRouteWithDial(ctx, id, port, fmt.Sprintf("%s:%d", containerIP, port), opts...)
}

// HTTPRouteOptions tunes the reverse_proxy handler for a per-port HTTP route.
// Passed variadically so existing callers (and their regression tests) compile
// unchanged; only the mask-aware service path supplies a value.
type HTTPRouteOptions struct {
	// MaskRequestHost, when non-empty, rewrites the upstream Host header to
	// this value (E2B network.maskRequestHost) so frameworks that validate the
	// Host (Vite, webpack-dev-server, Django) accept the request. Empty => no
	// headers block is emitted and the route JSON is byte-for-byte identical to
	// a route built without options, keeping the route-shape regression tests
	// valid. This is the DIRECT-route enforcement point; the serverless wake
	// path enforces the same mask in the loopback ingress proxy instead, since
	// that proxy overwrites Host on re-dial (see pkg/api/ingressproxy).
	MaskRequestHost string
}

func firstRouteOption(opts []HTTPRouteOptions) HTTPRouteOptions {
	if len(opts) > 0 {
		return opts[0]
	}
	return HTTPRouteOptions{}
}

// reverseProxyHandle builds the reverse_proxy handler map for a per-port HTTP
// route. When opts.MaskRequestHost is set it adds a request Host rewrite;
// otherwise the returned map is exactly what the pre-options code emitted.
func reverseProxyHandle(dial string, opts HTTPRouteOptions) map[string]any {
	handle := map[string]any{
		"handler": "reverse_proxy",
		"upstreams": []map[string]string{{
			"dial": dial,
		}},
		"stream_close_delay": streamCloseDelay,
	}
	if mask := strings.TrimSpace(opts.MaskRequestHost); mask != "" {
		handle["headers"] = map[string]any{
			"request": map[string]any{
				"set": map[string][]string{
					"Host": {mask},
				},
			},
		}
	}
	return handle
}

// UpsertPortRouteWithDial installs a per-port HTTP route whose public hostname
// uses guestPort but dials an explicit upstream (used by WASM host-mediated
// listeners where the loopback port differs from the guest port).
func (c *Client) UpsertPortRouteWithDial(ctx context.Context, id string, guestPort int, dial string, opts ...HTTPRouteOptions) error {
	if !c.enabled || c.domain == "" {
		return nil
	}

	routeID := portRouteID(id, guestPort)
	route := map[string]any{
		"@id":      routeID,
		"match":    []map[string]any{{"host": []string{fmt.Sprintf("%s-%d.%s", id, guestPort, c.domain)}}},
		"handle":   []map[string]any{reverseProxyHandle(dial, firstRouteOption(opts))},
		"terminal": true,
	}

	return c.upsertRoute(ctx, routeID, route)
}

// UpsertPortRouteWithRetry is UpsertPortRoute plus a
// load_balancing.try_duration / try_interval window. Used by the
// HTTP-wake direct-bypass path (plans/warm-direct-route-bypass.md C5):
// when a warm sandbox container dies, the docker `die` event takes
// ~10ms to propagate before the route flips back to wake-aware.
// During that window Caddy may already be holding the direct route
// pointing at a now-dead IP. The retry window absorbs the gap by
// retrying the dial for tryDuration before failing — outside the
// window, Caddy returns 502 just like any direct-route service.
//
// tryDuration must be > 0; tryDuration <= 0 means "behave like the
// no-retry UpsertPortRoute" and the caller should use that method
// instead. UpsertPortRoute is kept byte-for-byte identical so the
// non-serverless surface does not inherit retry semantics it never
// asked for.
func (c *Client) UpsertPortRouteWithRetry(ctx context.Context, id, containerIP string, port int, tryDuration time.Duration, opts ...HTTPRouteOptions) error {
	if !c.enabled || c.domain == "" {
		return nil
	}
	if tryDuration <= 0 {
		return c.UpsertPortRouteWithDial(ctx, id, port, fmt.Sprintf("%s:%d", containerIP, port), opts...)
	}
	routeID := portRouteID(id, port)
	handle := reverseProxyHandle(fmt.Sprintf("%s:%d", containerIP, port), firstRouteOption(opts))
	handle["load_balancing"] = map[string]any{
		"try_duration": tryDuration.String(),
		"try_interval": "100ms",
	}
	route := map[string]any{
		"@id":      routeID,
		"match":    []map[string]any{{"host": []string{fmt.Sprintf("%s-%d.%s", id, port, c.domain)}}},
		"handle":   []map[string]any{handle},
		"terminal": true,
	}
	return c.upsertRoute(ctx, routeID, route)
}

// UpsertFencedPortRoute turns a local sandbox's per-port HTTP route into a
// 503 + Retry-After answer while the worker's ownership lease holds the
// sandbox paused (internal/service/ownership_lease.go). A paused process
// keeps its listening socket, so the proxy route would take each connection
// and never answer it. The 503 is written under the port route's own @id and
// matcher, so each swap is one PATCH in place: there is never a moment with
// no route, and never a second route that could end up behind the proxy one.
// The proxy route comes back through UpsertPortRoute*. Domain mode only, like
// UpsertPortRoute.
func (c *Client) UpsertFencedPortRoute(ctx context.Context, id string, port int) error {
	if !c.enabled || c.domain == "" {
		return nil
	}
	routeID := portRouteID(id, port)
	match := []map[string]any{{"host": []string{fmt.Sprintf("%s-%d.%s", id, port, c.domain)}}}
	return c.upsertRoute(ctx, routeID, inFluxRoute(routeID, match))
}

// UpsertFencedSandboxRoute is UpsertFencedPortRoute for a sandbox's root
// (toolbox) route and each of its custom hostnames: each URL answers 503 +
// Retry-After under the live route's own @id and matcher, so the swap there
// and back is one write in place and route order never changes. It mirrors
// UpsertSandboxRoute's modes: the root route is swapped in IP (path) mode
// too, custom hostnames exist only in domain mode.
func (c *Client) UpsertFencedSandboxRoute(ctx context.Context, id string, customHostnames []string) error {
	if !c.enabled {
		return nil
	}
	routeID := sandboxRouteID(id)
	if err := c.upsertRoute(ctx, routeID, inFluxRoute(routeID, c.inFluxMatchSandbox(id))); err != nil {
		return err
	}
	for _, h := range customHostnames {
		if err := c.UpsertFencedCustomDomainRoute(ctx, id, h); err != nil {
			return fmt.Errorf("fence custom-domain route %q: %w", h, err)
		}
	}
	return nil
}

// UpsertFencedCustomDomainRoute writes the 503 for one custom hostname under
// that hostname's route id (IngressCustomDomainHTTPRouteID), the id
// UpsertCustomDomainHTTPRouteWithDial writes the live route under.
func (c *Client) UpsertFencedCustomDomainRoute(ctx context.Context, sandboxID, hostname string) error {
	if !c.enabled || c.domain == "" {
		return nil
	}
	host := strings.TrimSpace(strings.ToLower(hostname))
	if host == "" {
		return nil
	}
	routeID := IngressCustomDomainHTTPRouteID(sandboxID, host)
	return c.upsertRoute(ctx, routeID, inFluxRoute(routeID, []map[string]any{{"host": []string{host}}}))
}

// UpsertPortRouteToPeer installs the IP/path-mode per-port route for a
// sandbox owned by another node. In domain mode this is handled by SNI
// pass-through routes in the layer4 mux.
func (c *Client) UpsertPortRouteToPeer(ctx context.Context, id string, port int, peerHost string) error {
	if !c.enabled || c.domain != "" {
		return nil
	}
	routeID := portRouteID(id, port)
	route := map[string]any{
		"@id": routeID,
		"match": []map[string]any{{"path": []string{
			fmt.Sprintf("/%s/proxy/%d", id, port),
			fmt.Sprintf("/%s/proxy/%d/*", id, port),
		}}},
		"handle": []map[string]any{{
			"handler": "reverse_proxy",
			"upstreams": []map[string]string{{
				"dial": net.JoinHostPort(peerHost, "80"),
			}},
			"stream_close_delay": streamCloseDelay,
		}},
		"terminal": true,
	}
	return c.upsertRoute(ctx, routeID, route)
}

func (c *Client) DeletePortRoute(ctx context.Context, id string, port int) error {
	if !c.enabled || c.domain == "" {
		return nil
	}
	return c.deleteRoute(ctx, portRouteID(id, port))
}

// UpsertWakeHTTPPortRoute installs a wake-aware per-port HTTP route that
// dials the loopback ingress proxy at ingressAddr instead of the container.
// The route's @id is namespaced with a "-wake" suffix so reconcile can
// distinguish it from the legacy direct route — both must never exist at
// the same time for the same sandbox+port (see D5 in the plan).
//
// The route rewrites the URI to /__ingress/http/{id}/{port}{path} before
// proxying so the ingress handler can parse the target sandbox+port out of
// the path without relying on host-header inspection.
func (c *Client) UpsertWakeHTTPPortRoute(ctx context.Context, id, ingressAddr string, port int) error {
	if !c.enabled || c.domain == "" {
		return nil
	}
	routeID := wakePortRouteID(id, port)
	route := map[string]any{
		"@id":   routeID,
		"match": []map[string]any{{"host": []string{fmt.Sprintf("%s-%d.%s", id, port, c.domain)}}},
		"handle": []map[string]any{
			{
				"handler": "rewrite",
				"uri":     fmt.Sprintf("/__ingress/http/%s/%d{http.request.uri.path}", id, port),
			},
			{
				"handler": "reverse_proxy",
				"upstreams": []map[string]string{{
					"dial": ingressAddr,
				}},
				"stream_close_delay": streamCloseDelay,
			},
		},
		"terminal": true,
	}
	return c.upsertRoute(ctx, routeID, route)
}

// DeleteWakeHTTPPortRoute removes the wake-aware route. 404 is a no-op.
func (c *Client) DeleteWakeHTTPPortRoute(ctx context.Context, id string, port int) error {
	if !c.enabled || c.domain == "" {
		return nil
	}
	return c.deleteRoute(ctx, wakePortRouteID(id, port))
}

// UpsertInFluxSandboxRoute installs an HTTP route for the sandbox's public
// hostname/path that responds with 503 Service Unavailable + Retry-After: 2.
// Used by the cluster-ingress reconciler when a placement is orphaned or
// when the owner's data-plane host hasn't gossiped yet — the alternative is
// the Caddy fallback 404, which clients can't tell apart from "sandbox does
// not exist". The route has its own @id namespace (suffix "-in-flux") so it
// can coexist with a live route during transitions; the reconciler is
// responsible for deleting the live route before installing the in-flux
// route, and vice versa.
//
// In domain mode the L4 SNI mux falls through to the local HTTPS listener
// for any SNI it doesn't recognize, so an HTTP route registered for the
// sandbox hostname captures in-flux traffic without needing a separate L4
// route.
func (c *Client) UpsertInFluxSandboxRoute(ctx context.Context, id string) error {
	if !c.enabled {
		return nil
	}
	routeID := inFluxSandboxRouteID(id)
	route := inFluxRoute(routeID, c.inFluxMatchSandbox(id))
	return c.upsertRoute(ctx, routeID, route)
}

// UpsertInFluxPortRoute mirrors UpsertInFluxSandboxRoute for per-port URLs.
func (c *Client) UpsertInFluxPortRoute(ctx context.Context, id string, port int) error {
	if !c.enabled {
		return nil
	}
	routeID := inFluxPortRouteID(id, port)
	route := inFluxRoute(routeID, c.inFluxMatchPort(id, port))
	return c.upsertRoute(ctx, routeID, route)
}

// DeleteInFluxSandboxRoute drops the in-flux 503 route once the live route
// is back. 404 is treated as success.
func (c *Client) DeleteInFluxSandboxRoute(ctx context.Context, id string) error {
	if !c.enabled {
		return nil
	}
	return c.deleteRoute(ctx, inFluxSandboxRouteID(id))
}

// DeleteInFluxPortRoute mirrors DeleteInFluxSandboxRoute for per-port URLs.
func (c *Client) DeleteInFluxPortRoute(ctx context.Context, id string, port int) error {
	if !c.enabled {
		return nil
	}
	return c.deleteRoute(ctx, inFluxPortRouteID(id, port))
}

// inFluxRoute builds the static-503 handler used by both
// UpsertInFlux*Route helpers.
func inFluxRoute(routeID string, match []map[string]any) map[string]any {
	return map[string]any{
		"@id":   routeID,
		"match": match,
		"handle": []map[string]any{{
			"handler":     "static_response",
			"status_code": 503,
			"headers": map[string][]string{
				"Retry-After":  {"2"},
				"Content-Type": {"text/plain; charset=utf-8"},
			},
			"body": "Sandbox placement in flux. Retry in a moment.\n",
		}},
		"terminal": true,
	}
}

func (c *Client) inFluxMatchSandbox(id string) []map[string]any {
	if c.domain != "" {
		return []map[string]any{{"host": []string{fmt.Sprintf("%s.%s", id, c.domain)}}}
	}
	return []map[string]any{{"path": []string{fmt.Sprintf("/%s", id), fmt.Sprintf("/%s/*", id)}}}
}

func (c *Client) inFluxMatchPort(id string, port int) []map[string]any {
	if c.domain != "" {
		return []map[string]any{{"host": []string{fmt.Sprintf("%s-%d.%s", id, port, c.domain)}}}
	}
	return []map[string]any{{"path": []string{
		fmt.Sprintf("/%s/proxy/%d", id, port),
		fmt.Sprintf("/%s/proxy/%d/*", id, port),
	}}}
}

// upsertRoute writes one route by its @id without touching the rest of the
// routes array. PATCH /id/<routeID> replaces the existing node in place; if
// it doesn't exist yet (404), we insert it at index 0 of the server's routes
// list with PUT so it sits ahead of the fallback "Sandbox not found" route.
// Per-route admin calls keep this O(1) regardless of how many sandboxes exist.
//
// The PATCH and the PUT run under one admin lock, so no other in-process
// writer can insert the same @id between them.
func (c *Client) upsertRoute(ctx context.Context, routeID string, route map[string]any) error {
	body, err := json.Marshal(route)
	if err != nil {
		return fmt.Errorf("marshal caddy route: %w", err)
	}
	return c.withAdminLock(ctx, func(ctx context.Context) error {
		return c.upsertRouteLocked(ctx, routeID, body)
	})
}

func (c *Client) upsertRouteLocked(ctx context.Context, routeID string, body []byte) error {
	patchURL := fmt.Sprintf("%s/id/%s", c.baseURL, routeID)
	status, detail, err := c.sendJSONDetail(ctx, http.MethodPatch, patchURL, body)
	if err != nil {
		return err
	}
	if status < 400 {
		return nil
	}
	if status != http.StatusNotFound {
		return caddyErr("patch caddy route", status, detail)
	}

	// Fresh route: insert at the front of the routes array. PUT to an array
	// index is Caddy's "insert before" — existing entries shift right, so
	// the catch-all fallback (if any) stays at the tail.
	insertURL := fmt.Sprintf("%s/config/apps/http/servers/%s/routes/0", c.baseURL, c.serverID)
	status, detail, err = c.sendJSONDetail(ctx, http.MethodPut, insertURL, body)
	if err != nil {
		return err
	}
	if status >= 400 {
		// Caddy rebuilds its @id index when it loads a config, and
		// /id/<routeID> answers 404 while that rebuild is in flight even
		// though the route IS in the config. The PATCH above then looks like
		// "route absent", this PUT inserts a SECOND copy, and Caddy rejects
		// the whole config with "duplicate ID ... found at ... and ...".
		//
		// The duplicate is proof the route exists, so the in-place update was
		// the right operation all along — just issued a moment too early.
		// Re-run it rather than failing the caller's start/expose_port.
		//
		// Measured live on single-node 2026-09-23: 2 of 8 stop→start cycles
		// on a public sandbox failed this way, surfacing as a bare 400 from
		// POST /v1/sandboxes/{id}/start.
		if isDuplicateRouteID(detail) {
			status, detail, err = c.sendJSONDetail(ctx, http.MethodPatch, patchURL, body)
			if err != nil {
				return err
			}
			if status < 400 {
				return nil
			}
		}
		// routeID is named explicitly: this error reaches the API as a bare
		// 400 on POST /v1/sandboxes/{id}/start, and without it there is
		// nothing tying the failure to a sandbox.
		return caddyErr("insert caddy route "+routeID, status, detail)
	}
	return nil
}

// isDuplicateRouteID reports whether Caddy rejected an insert because the @id
// is already present. Matched on the message because the admin API returns a
// plain {"error":"..."} with no code to switch on.
func isDuplicateRouteID(detail string) bool {
	return strings.Contains(detail, "duplicate ID")
}

// DeleteRouteByID is the zombie-GC entry point: the reconcile sweep finds an
// @id under apps/http or the tls-mux server that doesn't correspond to any
// sandbox row, and calls this to drop it. Wraps the same DELETE /id/<routeID>
// the typed helpers use, so 404 is still treated as success.
func (c *Client) DeleteRouteByID(ctx context.Context, routeID string) error {
	if !c.enabled || routeID == "" {
		return nil
	}
	return c.deleteRoute(ctx, routeID)
}

// DeleteTCPServer drops a layer4 server by its name (e.g. tcp-port-37412).
// Used by reconcile's zombie GC; not tied to a specific sandbox/port pair so
// the caller doesn't have to know which exposure originally owned the port.
func (c *Client) DeleteTCPServer(ctx context.Context, serverID string) error {
	if !c.enabled || serverID == "" {
		return nil
	}
	target := fmt.Sprintf("%s/config/apps/layer4/servers/%s", c.baseURL, serverID)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, target, nil)
	if err != nil {
		return err
	}
	resp, err := c.do(req)
	if err != nil {
		return fmt.Errorf("delete l4 server: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("delete l4 server failed: %d", resp.StatusCode)
	}
	return nil
}

// deleteRoute removes one route by @id. 404 is treated as success — the route
// already isn't there, which is the desired post-condition.
func (c *Client) deleteRoute(ctx context.Context, routeID string) error {
	target := fmt.Sprintf("%s/id/%s", c.baseURL, routeID)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, target, nil)
	if err != nil {
		return err
	}
	resp, err := c.do(req)
	if err != nil {
		return fmt.Errorf("delete caddy route: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("delete caddy route failed: %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) sendJSON(ctx context.Context, method, target string, body []byte) (int, error) {
	status, _, err := c.sendJSONDetail(ctx, method, target, body)
	return status, err
}

// caddyErrDetailMax bounds how much of an admin-API error body we keep. Caddy
// returns a short JSON object ({"error":"..."}), so this is generous; the cap
// only exists so a pathological response cannot blow up a log line.
const caddyErrDetailMax = 512

// sendJSONDetail is sendJSON plus the response body on an error status.
//
// WHY it exists: Caddy's admin API explains itself ("unknown object ID 'x'",
// "invalid traversal path", …) and this client used to throw that away, so
// every failure surfaced as a bare "insert caddy route failed: 400". An
// intermittent 400 on the restart path (live, 2026-09-23) could not be
// diagnosed from the daemon logs at all — only by reading Caddy's own journal
// on the box, which is not available after teardown.
//
// The body is read ONLY for status >= 400, so the success path keeps the same
// "drain nothing, close" behaviour and cost.
func (c *Client) sendJSONDetail(ctx context.Context, method, target string, body []byte) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.do(req)
	if err != nil {
		return 0, "", fmt.Errorf("%s %s: %w", method, target, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 400 {
		return resp.StatusCode, "", nil
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, caddyErrDetailMax))
	if readErr != nil {
		return resp.StatusCode, "", nil
	}
	return resp.StatusCode, strings.TrimSpace(string(raw)), nil
}

// caddyErr formats an admin-API failure with Caddy's own explanation when it
// gave one, so the status code is never the only clue.
func caddyErr(what string, status int, detail string) error {
	if err := certificateFilesError(detail); err != nil {
		return fmt.Errorf("%s failed: %d: %w", what, status, err)
	}
	if detail == "" {
		return fmt.Errorf("%s failed: %d", what, status)
	}
	return fmt.Errorf("%s failed: %d: %s", what, status, detail)
}

func sandboxRouteID(id string) string {
	return "sandbox-" + id
}

func portRouteID(id string, port int) string {
	return fmt.Sprintf("sandbox-%s-port-%d", id, port)
}

func inFluxSandboxRouteID(id string) string {
	return "sandbox-" + id + "-in-flux"
}

func inFluxPortRouteID(id string, port int) string {
	return fmt.Sprintf("sandbox-%s-port-%d-in-flux", id, port)
}

func wakePortRouteID(id string, port int) string {
	return fmt.Sprintf("sandbox-%s-port-%d-wake", id, port)
}

// IDs exposed for the zombie GC to add to its keep-set.
func SandboxRouteID(id string) string              { return sandboxRouteID(id) }
func PortRouteID(id string, port int) string       { return portRouteID(id, port) }
func InFluxSandboxRouteID(id string) string        { return inFluxSandboxRouteID(id) }
func InFluxPortRouteID(id string, port int) string { return inFluxPortRouteID(id, port) }
func WakePortRouteID(id string, port int) string   { return wakePortRouteID(id, port) }

// Layer4 admin API conventions.
//
// Each raw-TCP exposure gets its own server keyed by tcp-port-<hostPort>,
// listening on :<hostPort> and forwarding the connection to the container's
// IP:port. The route inside also carries a stable @id so reconcile can find
// it without parsing server config.
//
// TLS-SNI multiplexing reuses one shared server (tlsMuxServerID) listening
// on the operator-configured address (typically :443) and routes connections
// by SNI to the matching upstream. Each route here gets an @id so PATCH /id/
// works the same way the HTTP path already does.
const tlsMuxServerID = "tls-mux"

// tlsFallbackRouteID is the @id of the unmatched-SNI route inside tls-mux.
// Tail of the routes array; per-sandbox SNI routes are PUT at routes/0 so
// they always shadow this one. Any SNI we don't recognize — the API host
// itself, on-demand-TLS validation, plain SSL probes — ends up here and
// gets proxied to the local HTTPS listener.
const tlsFallbackRouteID = "tls-mux-fallback"

func tcpServerID(hostPort int) string {
	return fmt.Sprintf("tcp-port-%d", hostPort)
}

func tcpRouteID(id string, port int) string {
	return fmt.Sprintf("sandbox-%s-port-%d-tcp", id, port)
}

func tlsRouteID(id string, port int) string {
	return fmt.Sprintf("sandbox-%s-port-%d-tls", id, port)
}

func unixDialAddress(path string) string {
	return "unix//" + strings.TrimPrefix(path, "/")
}

func ingressSandboxSNIRouteID(id string) string {
	return fmt.Sprintf("sandbox-%s-ingress-sni", id)
}

func ingressPortSNIRouteID(id string, port int) string {
	return fmt.Sprintf("sandbox-%s-port-%d-ingress-sni", id, port)
}

func IngressSandboxSNIRouteID(id string) string {
	return ingressSandboxSNIRouteID(id)
}

func IngressPortSNIRouteID(id string, port int) string {
	return ingressPortSNIRouteID(id, port)
}

// IngressCustomDomainSNIRouteID is the stable route ID for the per-custom-
// hostname SNI passthrough route on non-owner ingress nodes (cluster mode,
// domain mode). The hostname is hashed so the ID stays within Caddy's
// route-ID size budget for very long custom hostnames and avoids embedding
// punctuation that would have to be escaped in the @id slug. The pair
// (sandboxID, hostname) yields a deterministic ID so the delta-driven
// ingress reconciler can recognize an existing route and avoid churn.
func IngressCustomDomainSNIRouteID(sandboxID, hostname string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(strings.ToLower(hostname)))
	return fmt.Sprintf("sandbox-%s-custom-%016x-ingress-sni", sandboxID, h.Sum64())
}

// IngressCustomDomainHTTPRouteID is the stable @id for the per-custom-
// hostname HTTP route installed on the owner node. Mirrors the SNI variant's
// naming so reconcile / GC code can derive both from the same (sandboxID,
// hostname) pair. The hostname is fnv64-hashed so very long hostnames stay
// within Caddy's @id size budget and the slug avoids characters that would
// have to be escaped.
func IngressCustomDomainHTTPRouteID(sandboxID, hostname string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte(strings.ToLower(hostname)))
	return fmt.Sprintf("sandbox-%s-custom-%016x-http", sandboxID, h.Sum64())
}

// EnsureOnDemandTLS idempotently installs the on-demand TLS automation
// settings used by the custom-domains feature. Safe to call on every
// sandboxd start: the two writes target leaf paths and replace prior values
// at those paths only, leaving any pre-existing wildcard policy and other
// automation knobs untouched.
//
//   - POST /config/apps/tls/automation/on_demand → the ask URL, as the http
//     permission module (PUT when the parent keys do not exist yet). Replacing
//     the leaf on every boot makes handler URL changes take effect without a
//     manual Caddy reload. The daemon-side ACME budget performs issuance
//     throttling; the deployed Caddy schema rejects the older `rate_limit`
//     field here.
//   - POST /config/apps/tls/automation/policies/... (a one-element list with
//     the catch-all policy {on_demand: true, issuers: [acme]}) only when no
//     on-demand policy is present yet. onDemandPolicy GETs
//     automation/policies and walks the list first, so a second boot never
//     inserts a duplicate.
//
// askURL must be reachable from Caddy — typically
// http://127.0.0.1:<api-port>/internal/tls-ask (the InternalIngressAddr
// listener mounts the handler via RegisterTLSAsk).
//
// The on-demand policy MUST land at the END of the policies list so the
// existing wildcard policy (matching `*.$DOMAIN`) wins first; otherwise
// Caddy attempts per-host issuance for hostnames the wildcard already
// covers, burning the Let's Encrypt quota. POST appends, which gives us
// that ordering when policies already contains the wildcard.
func (c *Client) EnsureOnDemandTLS(ctx context.Context, askURL string, burst int, interval time.Duration) error {
	if !c.enabled {
		return nil
	}
	if askURL == "" {
		return errors.New("askURL required")
	}
	if burst <= 0 || interval <= 0 {
		return errors.New("burst and interval must be > 0")
	}
	// The policy check and the append run under one admin lock so two
	// callers cannot both see "no policy" and both append one.
	return c.withAdminLock(ctx, func(ctx context.Context) error {
		return c.ensureOnDemandTLSLocked(ctx, askURL)
	})
}

func (c *Client) ensureOnDemandTLSLocked(ctx context.Context, askURL string) error {
	// The ask URL goes in as the http permission module, not the deprecated
	// "ask" field. Since Caddy 2.10, the TLS app provisions automation
	// policies before it turns "ask" into a permission, so an on-demand
	// policy behind "ask" alone fails: "on-demand TLS cannot be enabled
	// without a permission module". Caddy 2.9 converted first, which is why
	// this worked when it was written; releases built the newest Caddy until
	// the pin (2.11.x since v0.6.11), so the policy never installed and no
	// custom domain got a certificate. The http module (Caddy 2.8+) calls the
	// endpoint with ?domain= exactly as "ask" did.
	onDemand := map[string]any{"permission": map[string]any{"module": "http", "endpoint": askURL}}
	onDemandBody, err := json.Marshal(onDemand)
	if err != nil {
		return fmt.Errorf("marshal on-demand block: %w", err)
	}
	// POST sets or replaces the leaf. PUT alone was wrong: it only creates,
	// and answers 409 "key already exists" once on_demand is set, so every
	// sandboxd start while Caddy kept running (the usual restart) failed here,
	// logged and never retried, and a changed ask URL never landed. But only
	// PUT creates missing parent keys; POST into a Caddy with no
	// apps.tls.automation yet fails ("invalid traversal path"). So a refused
	// POST is retried as PUT, which cannot conflict there: no parent, no key.
	// If the PUT fails too, the POST's reason is the one to report.
	onDemandURL := c.baseURL + "/config/apps/tls/automation/on_demand"
	status, detail, err := c.sendJSONDetail(ctx, http.MethodPost, onDemandURL, onDemandBody)
	if err != nil {
		return err
	}
	if status >= 400 {
		putStatus, _, putErr := c.sendJSONDetail(ctx, http.MethodPut, onDemandURL, onDemandBody)
		if putErr != nil || putStatus >= 400 {
			return caddyErr("install on-demand settings", status, detail)
		}
	}

	idx, stored, found, err := c.onDemandPolicy(ctx)
	if err != nil {
		return err
	}
	if found {
		return c.reconcileOnDemandIssuer(ctx, idx, stored)
	}
	policy := map[string]any{
		"on_demand": true,
		"issuers":   []map[string]any{c.onDemandIssuer.config()},
	}
	// A one-element list POSTed to policies/... appends to the list, or
	// creates it when there is none, so the on-demand policy ends up last.
	// A plain POST of the object to policies only appends: with no list yet
	// Caddy sets policies to the object itself and refuses the config.
	policyBody, err := json.Marshal([]any{policy})
	if err != nil {
		return fmt.Errorf("marshal on-demand policy: %w", err)
	}
	status, detail, err = c.sendJSONDetail(ctx, http.MethodPost, c.baseURL+"/config/apps/tls/automation/policies/...", policyBody)
	if err != nil {
		return err
	}
	if status >= 400 {
		return caddyErr("install on-demand policy", status, detail)
	}
	return nil
}

// hasOnDemandPolicy reports whether the policies list already contains an
// entry with on_demand=true. Returns false (no error) when policies is
// absent — that's the fresh-Caddy case the caller handles by appending.
func (c *Client) hasOnDemandPolicy(ctx context.Context) (bool, error) {
	_, _, found, err := c.onDemandPolicy(ctx)
	return found, err
}

// onDemandPolicy finds the on_demand=true policy: its index and its issuers
// (nil when it has none).
func (c *Client) onDemandPolicy(ctx context.Context) (idx int, issuers json.RawMessage, found bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/config/apps/tls/automation/policies", nil)
	if err != nil {
		return 0, nil, false, err
	}
	resp, err := c.do(req)
	if err != nil {
		return 0, nil, false, fmt.Errorf("get policies: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return 0, nil, false, nil
	}
	if resp.StatusCode >= 400 {
		return 0, nil, false, fmt.Errorf("get policies failed: %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, false, fmt.Errorf("read policies body: %w", err)
	}
	if strings.TrimSpace(string(body)) == "null" {
		return 0, nil, false, nil
	}
	var policies []map[string]json.RawMessage
	if err := json.Unmarshal(body, &policies); err != nil {
		return 0, nil, false, fmt.Errorf("decode policies: %w", err)
	}
	for i, p := range policies {
		var onDemand bool
		if raw, ok := p["on_demand"]; ok && json.Unmarshal(raw, &onDemand) == nil && onDemand {
			return i, p["issuers"], true, nil
		}
	}
	return 0, nil, false, nil
}

// reconcileOnDemandIssuer points an existing on-demand policy at the
// configured issuer, so changing SB_TLS_ACME_CA or SB_TLS_ISSUER takes effect
// on the next start and unsetting them goes back to public ACME. A policy
// that already has it is left alone, extra fields (an account email)
// included.
func (c *Client) reconcileOnDemandIssuer(ctx context.Context, idx int, stored json.RawMessage) error {
	if c.onDemandIssuer.matches(stored) {
		return nil
	}
	body, err := json.Marshal([]map[string]any{c.onDemandIssuer.config()})
	if err != nil {
		return fmt.Errorf("marshal on-demand issuer: %w", err)
	}
	// PATCH replaces an existing key; PUT creates a missing one.
	method := http.MethodPatch
	if len(stored) == 0 || strings.TrimSpace(string(stored)) == "null" {
		method = http.MethodPut
	}
	target := fmt.Sprintf("%s/config/apps/tls/automation/policies/%d/issuers", c.baseURL, idx)
	status, err := c.sendJSON(ctx, method, target, body)
	if err != nil {
		return err
	}
	if status >= 400 {
		return fmt.Errorf("update on-demand issuer failed: %d", status)
	}
	return nil
}

// EnsureLayer4 idempotently bootstraps the layer4 app and (when tlsListen is
// non-empty) the shared SNI-mux server. Safe to call on every sandboxd start
// — the admin API treats a no-op POST as 200 and a PATCH on a missing key as
// 404, so we issue a PUT only when the path actually doesn't exist.
//
// Without this bootstrap, the very first UpsertTCPRoute would fail because
// /config/apps/layer4 doesn't exist yet on a fresh Caddy.
//
// When tlsListen is non-empty, tlsFallback must point at the local HTTPS
// listener that owned the same port before caddy-l4 took it over (the API
// site, the on-demand-TLS catch-all, etc.). caddy-l4 routes by SNI for
// sandbox subdomains and forwards the rest of the traffic — including ACME
// TLS-ALPN-01 cert validation (the acme-tls/1 handshake on :443) and any
// non-sandbox hostname — to the fallback. Empty tlsFallback with non-empty
// tlsListen is rejected; the service layer surfaces it as a config error at
// boot.
func (c *Client) EnsureLayer4(ctx context.Context, tlsListen, tlsFallback string) error {
	if !c.enabled {
		return nil
	}
	if tlsListen != "" && tlsFallback == "" {
		return errors.New("tls fallback required when tls listen is set")
	}
	// One admin lock across the GETs and the write: the tls-mux update below
	// POSTs the whole server back, so a route another goroutine inserted
	// between the GET and the POST would be dropped.
	return c.withAdminLock(ctx, func(ctx context.Context) error {
		return c.ensureLayer4Locked(ctx, tlsListen, tlsFallback)
	})
}

func (c *Client) ensureLayer4Locked(ctx context.Context, tlsListen, tlsFallback string) error {
	// Ensure /config/apps/layer4 exists. We only PUT it if it isn't there;
	// otherwise we'd clobber any servers added since last boot.
	exists, err := c.pathExists(ctx, "/config/apps/layer4")
	if err != nil {
		return err
	}
	if !exists {
		body, err := json.Marshal(map[string]any{"servers": map[string]any{}})
		if err != nil {
			return fmt.Errorf("marshal layer4 app: %w", err)
		}
		status, err := c.sendJSON(ctx, http.MethodPut, c.baseURL+"/config/apps/layer4", body)
		if err != nil {
			return err
		}
		if status >= 400 {
			return fmt.Errorf("create layer4 app failed: %d", status)
		}
	}

	// SNI mux server only matters when an operator has configured a listen
	// address. Empty tlsListen leaves caddy alone and the TLS code paths
	// short-circuit at the service layer.
	if tlsListen == "" {
		return nil
	}
	muxPath := fmt.Sprintf("/config/apps/layer4/servers/%s", tlsMuxServerID)
	server, exists, err := c.getConfigMap(ctx, muxPath)
	if err != nil {
		return err
	}
	needsPut := true
	if !exists {
		server = newTLSMuxServer(tlsListen, tlsFallback, c.l4FallbackProxyProtocol)
	} else {
		server, needsPut = ensureTLSMuxFallback(server, tlsListen, tlsFallback, c.l4FallbackProxyProtocol)
	}
	if !needsPut {
		return nil
	}
	body, err := json.Marshal(server)
	if err != nil {
		return fmt.Errorf("marshal tls mux server: %w", err)
	}
	method := http.MethodPut
	action := "create"
	if exists {
		method = http.MethodPost
		action = "update"
	}
	status, err := c.sendJSON(ctx, method, c.baseURL+muxPath, body)
	if err != nil {
		return err
	}
	if status >= 400 {
		return fmt.Errorf("%s tls mux server failed: %d", action, status)
	}
	return nil
}

func newTLSMuxServer(tlsListen, tlsFallback string, proxyProtocol bool) map[string]any {
	return map[string]any{
		"listen": []string{tlsListen},
		"routes": []any{tlsMuxFallbackRoute(tlsFallback, proxyProtocol)},
	}
}

// ensureTLSMuxFallback puts the fallback route last, in its current shape.
// A changed PROXY-protocol flag changes the route, so the next EnsureLayer4
// after a restart with the flag flipped rewrites tls-mux once; with the flag
// unchanged the server compares equal and nothing is written.
func ensureTLSMuxFallback(server map[string]any, tlsListen, tlsFallback string, proxyProtocol bool) (map[string]any, bool) {
	before, _ := json.Marshal(server)

	server["listen"] = []string{tlsListen}
	routes := l4RouteSlice(server["routes"])
	filtered := make([]any, 0, len(routes)+1)
	for _, route := range routes {
		routeMap, _ := route.(map[string]any)
		if routeMap != nil && isTLSMuxFallbackRoute(routeMap) {
			continue
		}
		filtered = append(filtered, route)
	}
	// The fallback route has no match clause and sits at the END of the
	// routes array; per-sandbox SNI routes inserted via UpsertTLSSNIRoute go
	// to routes/0, so they always win over the fallback. Only connections
	// whose SNI doesn't match any sandbox subdomain hit the proxy below.
	server["routes"] = append(filtered, tlsMuxFallbackRoute(tlsFallback, proxyProtocol))

	after, _ := json.Marshal(server)
	return server, !bytes.Equal(before, after)
}

func l4RouteSlice(v any) []any {
	switch routes := v.(type) {
	case []any:
		return routes
	case []map[string]any:
		out := make([]any, 0, len(routes))
		for _, route := range routes {
			out = append(out, route)
		}
		return out
	default:
		return nil
	}
}

func isTLSMuxFallbackRoute(route map[string]any) bool {
	if id, _ := route["@id"].(string); id == tlsFallbackRouteID {
		return true
	}
	_, hasMatch := route["match"]
	return !hasMatch
}

func tlsMuxFallbackRoute(tlsFallback string, proxyProtocol bool) map[string]any {
	return map[string]any{
		"@id":    tlsFallbackRouteID,
		"handle": []map[string]any{tlsFallbackProxy(tlsFallback, proxyProtocol)},
	}
}

// tlsFallbackProxy is the layer4 handler that hands a connection to the
// local HTTPS site. caddy-l4 dials that site from 127.0.0.1, so without a
// PROXY header Caddy, and sandboxd behind it, see every public caller as
// 127.0.0.1 (CEO review D12). With proxyProtocol the handler first sends a
// PROXY v2 header naming the real client. The site must then run the
// proxy_protocol listener wrapper (install.sh writes both in one step): its
// default policy also accepts a connection with no header, so the wrapper
// can go in before the flag, and the flag must go off before the wrapper is
// removed.
func tlsFallbackProxy(tlsFallback string, proxyProtocol bool) map[string]any {
	handler := map[string]any{
		"handler":   "proxy",
		"upstreams": []map[string]any{{"dial": []string{tlsFallback}}},
	}
	if proxyProtocol {
		handler["proxy_protocol"] = "v2"
	}
	return handler
}

// UpsertTCPRoute creates (or replaces) the layer4 server bound to hostPort.
// One server per host-port allocation; POST is Caddy admin's "set or replace
// object" for a map-child path (PUT errors with 409 when the path already
// exists), so re-running with a different upstream IP after a sandbox
// restart is the right way to refresh routing without poking at routes/0.
func (c *Client) UpsertTCPRoute(ctx context.Context, id, containerIP string, port, hostPort int) error {
	if !c.enabled {
		return nil
	}
	if hostPort <= 0 {
		return errors.New("host port must be positive")
	}
	server := map[string]any{
		"listen": []string{fmt.Sprintf(":%d", hostPort)},
		"routes": []any{
			map[string]any{
				"@id": tcpRouteID(id, port),
				"handle": []map[string]any{{
					"handler":   "proxy",
					"upstreams": []map[string]any{{"dial": []string{fmt.Sprintf("%s:%d", containerIP, port)}}},
				}},
			},
		},
	}
	body, err := json.Marshal(server)
	if err != nil {
		return fmt.Errorf("marshal tcp server: %w", err)
	}
	target := fmt.Sprintf("%s/config/apps/layer4/servers/%s", c.baseURL, tcpServerID(hostPort))
	status, err := c.sendJSON(ctx, http.MethodPost, target, body)
	if err != nil {
		return err
	}
	if status >= 400 {
		return fmt.Errorf("upsert tcp server failed: %d", status)
	}
	return nil
}

// UpsertWakeTCPRoute publishes a raw-TCP exposure in serverless mode. The
// public listener stays on hostPort, but Caddy forwards to sandboxd's
// loopback L4 wake listener and emits PROXY protocol v1 so sandboxd can map
// the connection back to this hostPort before waking the sandbox.
func (c *Client) UpsertWakeTCPRoute(ctx context.Context, id string, port, hostPort int, wakeAddr string) error {
	if !c.enabled {
		return nil
	}
	if hostPort <= 0 {
		return errors.New("host port must be positive")
	}
	if strings.TrimSpace(wakeAddr) == "" {
		return errors.New("wake address is required")
	}
	server := map[string]any{
		"listen": []string{fmt.Sprintf(":%d", hostPort)},
		"routes": []any{
			map[string]any{
				"@id": tcpRouteID(id, port),
				"handle": []map[string]any{{
					"handler":        "proxy",
					"proxy_protocol": "v1",
					"upstreams":      []map[string]any{{"dial": []string{wakeAddr}}},
				}},
			},
		},
	}
	body, err := json.Marshal(server)
	if err != nil {
		return fmt.Errorf("marshal wake tcp server: %w", err)
	}
	target := fmt.Sprintf("%s/config/apps/layer4/servers/%s", c.baseURL, tcpServerID(hostPort))
	status, err := c.sendJSON(ctx, http.MethodPost, target, body)
	if err != nil {
		return err
	}
	if status >= 400 {
		return fmt.Errorf("upsert wake tcp server failed: %d", status)
	}
	return nil
}

// UpsertFencedTCPRoute is UpsertTCPRoute for a sandbox whose node cannot
// confirm it still owns it (paused): the host port keeps its listener, but
// its one route closes each new connection at once. layer4.handlers.close
// ships in caddy-l4, which the custom Caddy build includes whole. Raw TCP has
// no way to say "retry later", but a closed connection is an answer a client
// acts on, where a proxy to the frozen process would hang it.
func (c *Client) UpsertFencedTCPRoute(ctx context.Context, id string, port, hostPort int) error {
	if !c.enabled {
		return nil
	}
	if hostPort <= 0 {
		return errors.New("host port must be positive")
	}
	server := map[string]any{
		"listen": []string{fmt.Sprintf(":%d", hostPort)},
		"routes": []any{
			map[string]any{
				"@id":    tcpRouteID(id, port),
				"handle": []map[string]any{{"handler": "close"}},
			},
		},
	}
	body, err := json.Marshal(server)
	if err != nil {
		return fmt.Errorf("marshal fenced tcp server: %w", err)
	}
	target := fmt.Sprintf("%s/config/apps/layer4/servers/%s", c.baseURL, tcpServerID(hostPort))
	status, err := c.sendJSON(ctx, http.MethodPost, target, body)
	if err != nil {
		return err
	}
	if status >= 400 {
		return fmt.Errorf("upsert fenced tcp server failed: %d", status)
	}
	return nil
}

// UpsertTCPProxyRoute creates a raw-TCP ingress server bound to hostPort that
// forwards to another node's hostPort. This is the non-owner half of stable
// cluster TCP exposure: every node can accept tcp://cluster-host:hostPort, but
// only the owner forwards from hostPort to the container.
func (c *Client) UpsertTCPProxyRoute(ctx context.Context, id string, port, hostPort int, peerHost string, peerPort int) error {
	if !c.enabled {
		return nil
	}
	if hostPort <= 0 || peerPort <= 0 {
		return errors.New("host port must be positive")
	}
	server := map[string]any{
		"listen": []string{fmt.Sprintf(":%d", hostPort)},
		"routes": []any{
			map[string]any{
				"@id": tcpRouteID(id, port),
				"handle": []map[string]any{{
					"handler":   "proxy",
					"upstreams": []map[string]any{{"dial": []string{net.JoinHostPort(peerHost, strconv.Itoa(peerPort))}}},
				}},
			},
		},
	}
	body, err := json.Marshal(server)
	if err != nil {
		return fmt.Errorf("marshal tcp proxy server: %w", err)
	}
	target := fmt.Sprintf("%s/config/apps/layer4/servers/%s", c.baseURL, tcpServerID(hostPort))
	status, err := c.sendJSON(ctx, http.MethodPost, target, body)
	if err != nil {
		return err
	}
	if status >= 400 {
		return fmt.Errorf("upsert tcp proxy server failed: %d", status)
	}
	return nil
}

// DeleteTCPRoute removes the layer4 server holding hostPort. 404 is treated
// as success — the desired post-condition is "not present", and it isn't.
func (c *Client) DeleteTCPRoute(ctx context.Context, hostPort int) error {
	if !c.enabled {
		return nil
	}
	if hostPort <= 0 {
		return nil
	}
	target := fmt.Sprintf("%s/config/apps/layer4/servers/%s", c.baseURL, tcpServerID(hostPort))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, target, nil)
	if err != nil {
		return err
	}
	resp, err := c.do(req)
	if err != nil {
		return fmt.Errorf("delete tcp server: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("delete tcp server failed: %d", resp.StatusCode)
	}
	return nil
}

// UpsertTLSSNIRoute publishes (or refreshes) one SNI route inside the shared
// tls-mux layer4 server. PATCH /id/<routeID> replaces the existing route in
// place without disturbing siblings; if the @id isn't there yet (404) we PUT
// at routes/0 so SNI matching tries it ahead of any future fallback.
//
// The handler chain is [tls, proxy]: caddy-l4 terminates TLS using Caddy's
// own cert manager (which already holds the wildcard for *.$DOMAIN, issued
// once at startup via DNS-01), then proxies the now-plaintext bytes to the
// container on its native port. The container speaks raw TCP — no cert, no
// private key, nothing TLS-related lives inside the user's sandbox. The
// connection_policies entry is intentionally empty: Caddy picks the cert by
// SNI from the shared cert manager, so there is no per-route cert config.
//
// Caller must have already called EnsureLayer4 with a non-empty tlsListen at
// least once; otherwise the routes/0 PUT will land on a missing server.
func (c *Client) UpsertTLSSNIRoute(ctx context.Context, id, sniHost, containerIP string, port int) error {
	if !c.enabled {
		return nil
	}
	routeID := tlsRouteID(id, port)
	route := map[string]any{
		"@id": routeID,
		"match": []map[string]any{{
			"tls": map[string]any{"sni": []string{sniHost}},
		}},
		"handle": []map[string]any{
			{
				"handler":             "tls",
				"connection_policies": []map[string]any{{}},
			},
			{
				"handler":   "proxy",
				"upstreams": []map[string]any{{"dial": []string{fmt.Sprintf("%s:%d", containerIP, port)}}},
			},
		},
	}
	body, err := json.Marshal(route)
	if err != nil {
		return fmt.Errorf("marshal tls sni route: %w", err)
	}
	return c.upsertTLSMuxRoute(ctx, "tls sni route", routeID, body)
}

// UpsertFencedTLSSNIRoute is UpsertTLSSNIRoute for a paused sandbox: the same
// @id and SNI matcher (read from the ClientHello, no handshake), with a
// handler that closes the connection. It is terminal, so the mux's fallback
// route never sees the connection.
func (c *Client) UpsertFencedTLSSNIRoute(ctx context.Context, id, sniHost string, port int) error {
	if !c.enabled {
		return nil
	}
	routeID := tlsRouteID(id, port)
	route := map[string]any{
		"@id": routeID,
		"match": []map[string]any{{
			"tls": map[string]any{"sni": []string{sniHost}},
		}},
		"handle": []map[string]any{{"handler": "close"}},
	}
	body, err := json.Marshal(route)
	if err != nil {
		return fmt.Errorf("marshal fenced tls sni route: %w", err)
	}
	return c.upsertTLSMuxRoute(ctx, "fenced tls sni route", routeID, body)
}

// upsertTLSMuxRoute is upsertRoute for the tls-mux layer4 server: PATCH
// /id/<routeID> in place, or insert at routes/0 (ahead of the fallback) when
// it is absent. Both requests run under one admin lock, and a "duplicate ID"
// answer to the insert means the route is there after all (see upsertRoute),
// so it is PATCHed instead of failing the caller.
func (c *Client) upsertTLSMuxRoute(ctx context.Context, what, routeID string, body []byte) error {
	return c.withAdminLock(ctx, func(ctx context.Context) error {
		patchURL := fmt.Sprintf("%s/id/%s", c.baseURL, routeID)
		status, detail, err := c.sendJSONDetail(ctx, http.MethodPatch, patchURL, body)
		if err != nil {
			return err
		}
		if status < 400 {
			return nil
		}
		if status != http.StatusNotFound {
			return caddyErr("patch "+what+" "+routeID, status, detail)
		}
		insertURL := fmt.Sprintf("%s/config/apps/layer4/servers/%s/routes/0", c.baseURL, tlsMuxServerID)
		status, detail, err = c.sendJSONDetail(ctx, http.MethodPut, insertURL, body)
		if err != nil {
			return err
		}
		if status < 400 {
			return nil
		}
		if isDuplicateRouteID(detail) {
			status, detail, err = c.sendJSONDetail(ctx, http.MethodPatch, patchURL, body)
			if err != nil {
				return err
			}
			if status < 400 {
				return nil
			}
		}
		return caddyErr("insert "+what+" "+routeID, status, detail)
	})
}

// UpsertWakeTLSSNIRoute publishes a TLS-SNI exposure in serverless mode. Caddy
// still terminates TLS at the edge, then proxies the plaintext stream to a
// sandboxd-owned Unix socket whose path identifies the sandbox/container port.
func (c *Client) UpsertWakeTLSSNIRoute(ctx context.Context, id, sniHost, socketPath string, port int) error {
	if !c.enabled {
		return nil
	}
	if strings.TrimSpace(socketPath) == "" {
		return errors.New("wake socket path is required")
	}
	routeID := tlsRouteID(id, port)
	route := map[string]any{
		"@id": routeID,
		"match": []map[string]any{{
			"tls": map[string]any{"sni": []string{sniHost}},
		}},
		"handle": []map[string]any{
			{
				"handler":             "tls",
				"connection_policies": []map[string]any{{}},
			},
			{
				"handler":   "proxy",
				"upstreams": []map[string]any{{"dial": []string{unixDialAddress(socketPath)}}},
			},
		},
	}
	body, err := json.Marshal(route)
	if err != nil {
		return fmt.Errorf("marshal wake tls sni route: %w", err)
	}
	return c.upsertTLSMuxRoute(ctx, "wake tls sni route", routeID, body)
}

// UpsertSNIPassthroughRoute publishes a layer4 SNI route that does not
// terminate TLS. Non-owner ingress nodes use this to forward domain-mode
// sandbox hosts to the owner node's :443 mux, preserving the original ClientHello
// and letting the owner perform the normal local routing.
func (c *Client) UpsertSNIPassthroughRoute(ctx context.Context, routeID, sniHost, peerHost string, peerPort int) error {
	if !c.enabled {
		return nil
	}
	if routeID == "" || sniHost == "" || peerHost == "" || peerPort <= 0 {
		return errors.New("route id, sni host, peer host, and peer port are required")
	}
	route := map[string]any{
		"@id": routeID,
		"match": []map[string]any{{
			"tls": map[string]any{"sni": []string{sniHost}},
		}},
		"handle": []map[string]any{{
			"handler":   "proxy",
			"upstreams": []map[string]any{{"dial": []string{net.JoinHostPort(peerHost, strconv.Itoa(peerPort))}}},
		}},
	}
	body, err := json.Marshal(route)
	if err != nil {
		return fmt.Errorf("marshal sni passthrough route: %w", err)
	}
	return c.upsertTLSMuxRoute(ctx, "sni passthrough route", routeID, body)
}

// DeleteTLSSNIRoute removes one SNI route by @id. 404 is treated as success
// for the same reason DeleteSandboxRoute does.
func (c *Client) DeleteTLSSNIRoute(ctx context.Context, id string, port int) error {
	if !c.enabled {
		return nil
	}
	return c.deleteRoute(ctx, tlsRouteID(id, port))
}

// Snapshot is the read side of reconcile's zombie-route detection. It walks
// the live Caddy config once and returns every entity whose name follows our
// conventions, so the service layer can compare against the DB and delete
// anything that has no matching row.
type Snapshot struct {
	// HTTPRouteIDs are the @ids of routes under apps/http that match our
	// "sandbox-..." prefix. Both the per-sandbox toolbox routes and the
	// per-port HTTP routes show up here.
	HTTPRouteIDs []string
	// L4TCPServerIDs are server names under apps/layer4 of the form
	// tcp-port-<hostPort>. Each maps 1:1 to a host-port allocation in the DB.
	L4TCPServerIDs []string
	// L4TLSRouteIDs are @ids of SNI routes inside the tls-mux server.
	L4TLSRouteIDs []string
}

func (c *Client) Snapshot(ctx context.Context) (Snapshot, error) {
	var snap Snapshot
	if !c.enabled {
		return snap, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/config/", nil)
	if err != nil {
		return snap, err
	}
	resp, err := c.do(req)
	if err != nil {
		return snap, fmt.Errorf("get caddy config: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return snap, fmt.Errorf("get caddy config failed: %d", resp.StatusCode)
	}

	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []map[string]any `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
			Layer4 struct {
				Servers map[string]struct {
					Routes []map[string]any `json:"routes"`
				} `json:"servers"`
			} `json:"layer4"`
		} `json:"apps"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&cfg); err != nil {
		return snap, fmt.Errorf("decode caddy config: %w", err)
	}

	for _, server := range cfg.Apps.HTTP.Servers {
		for _, route := range server.Routes {
			if id, _ := route["@id"].(string); strings.HasPrefix(id, "sandbox-") && !IsStaticRouteID(id) {
				snap.HTTPRouteIDs = append(snap.HTTPRouteIDs, id)
			}
		}
	}
	for serverID, server := range cfg.Apps.Layer4.Servers {
		if strings.HasPrefix(serverID, "tcp-port-") {
			snap.L4TCPServerIDs = append(snap.L4TCPServerIDs, serverID)
		}
		if serverID == tlsMuxServerID {
			for _, route := range server.Routes {
				if id, _ := route["@id"].(string); strings.HasPrefix(id, "sandbox-") && !IsStaticRouteID(id) {
					snap.L4TLSRouteIDs = append(snap.L4TLSRouteIDs, id)
				}
			}
		}
	}
	return snap, nil
}

// pathExists is a thin GET wrapper used by EnsureLayer4 to distinguish
// "needs creating" from "already there". Caddy returns 404 for missing
// config nodes; anything else either succeeds or surfaces as an error.
func (c *Client) pathExists(ctx context.Context, path string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return false, err
	}
	resp, err := c.do(req)
	if err != nil {
		return false, fmt.Errorf("get %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode >= 400 {
		return false, fmt.Errorf("get %s failed: %d", path, resp.StatusCode)
	}
	// Caddy returns "null" for a path that exists in the config tree but has
	// no value yet. Treat that as "needs creating" so the PUT actually runs.
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return false, fmt.Errorf("read %s body: %w", path, err)
	}
	return strings.TrimSpace(string(body)) != "null", nil
}

func (c *Client) getConfigMap(ctx context.Context, path string) (map[string]any, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := c.do(req)
	if err != nil {
		return nil, false, fmt.Errorf("get %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, false, nil
	}
	if resp.StatusCode >= 400 {
		return nil, false, fmt.Errorf("get %s failed: %d", path, resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, false, fmt.Errorf("read %s body: %w", path, err)
	}
	if strings.TrimSpace(string(body)) == "null" {
		return nil, false, nil
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, false, fmt.Errorf("decode %s: %w", path, err)
	}
	return out, out != nil, nil
}
