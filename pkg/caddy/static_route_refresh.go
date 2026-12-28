package caddy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"syscall"
	"time"
)

// refreshAttempts and refreshRetryWait bound how long a boot waits on an
// admin API that answers badly (a reset, a timeout) before it gives up.
var (
	refreshAttempts  = 3
	refreshRetryWait = 500 * time.Millisecond
)

// RefreshStaticSandboxRoute brings the owner's static route up to date
// when Caddy already holds an older version, and writes nothing when Caddy
// holds none or holds the current one. It reports whether it wrote.
//
// WHY before the route responder starts: a Caddy that kept running across
// a sandboxd upgrade still holds the route the older sandboxd wrote, and
// that route asks the responder names this version answers differently.
// Without this, it would keep those answers until commit rewrote it. A
// first engage still gets the route at commit (EnsureStaticSandboxRoute),
// once the router it falls back to is serving.
//
// A Caddy that is not listening holds no route to fix: Caddy starts from
// its Caddyfile, which has none, so that is no error. Any other failure
// to read or write the route is an error after a few tries, and the caller
// must then not serve the responder.
//
// One GET per boot; the write happens only on the first boot after an
// upgrade that changed the route.
func (c *Client) RefreshStaticSandboxRoute(ctx context.Context, spec StaticRouteSpec) (bool, error) {
	if !c.enabled || c.domain == "" {
		return false, nil
	}
	var wrote bool
	err := c.refreshWithRetries(ctx, func(ctx context.Context) error {
		var err error
		wrote, err = c.refreshSandboxRouteLocked(ctx, spec)
		return err
	}, func() { wrote = false })
	return wrote, err
}

// RefreshStaticIngressRoutes is RefreshStaticSandboxRoute for the three
// tls-mux routes of an ingress node (StaticIngressRoutes), and reports how
// many it wrote (#2080). The same rules: a route Caddy does not hold is
// left for commit to insert, a Caddy that is not listening holds none, and
// any other failure is an error after a few tries.
//
// WHY: a Caddy that kept running across a sandboxd upgrade holds the
// tls-mux routes the older sandboxd wrote. Without this, TLS connections
// took that older form from the responder's start until commit, which
// waits for the boot probes (up to a minute on an ingress node).
//
// Three GETs per boot; writes happen only on the first boot after an
// upgrade, or a config change, that changed a route.
func (c *Client) RefreshStaticIngressRoutes(ctx context.Context, spec StaticRouteSpec) (int, error) {
	if !c.enabled || c.domain == "" || c.l4TLSListen == "" {
		return 0, nil
	}
	var wrote int
	err := c.refreshWithRetries(ctx, func(ctx context.Context) error {
		var err error
		wrote, err = c.refreshIngressRoutesLocked(ctx, spec)
		return err
	}, func() { wrote = 0 })
	return wrote, err
}

// refreshWithRetries runs one refresh under the admin lock, tried again on
// a dropped connection. A Caddy not listening is no error: notListening
// resets what the refresh reported.
func (c *Client) refreshWithRetries(ctx context.Context, refresh func(context.Context) error, notListening func()) error {
	return c.withAdminLock(ctx, func(ctx context.Context) error {
		for attempt := 1; ; attempt++ {
			err := refresh(ctx)
			switch {
			case err == nil:
				return nil
			case adminNotListening(err):
				notListening()
				return nil
			case !IsTransientAdminError(err) || attempt >= refreshAttempts:
				return err
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(refreshRetryWait):
			}
		}
	})
}

// refreshSandboxRouteLocked compares the owner route Caddy holds with the
// one commit would write, in the same lookup form. Commit picks the form
// from the Caddy binary (HasRouteUpstream); here the route Caddy already
// loaded says it: a route on the plugin's source loaded, so this Caddy has
// the plugin. A route on the stock source is compared in the stock form,
// which every Caddy runs; commit moves it to the plugin's when it can.
// Comparing in the other form would rewrite a current route on every boot.
func (c *Client) refreshSandboxRouteLocked(ctx context.Context, spec StaticRouteSpec) (bool, error) {
	return c.refreshRouteLocked(ctx, StaticSandboxRouteID, func(cur []byte) any {
		spec.RouteUpstream = usesRouteUpstream(cur)
		return c.StaticSandboxRoute(spec)
	})
}

// refreshIngressRoutesLocked refreshes each tls-mux route in turn. The SNI
// route is compared in the dial form it loaded with, as the owner route
// is: a route on the plugin's layer4 handler loaded, so this Caddy has the
// handler. Commit picks the form from the boot probe and moves the route
// when that differs. The other two routes have one form.
func (c *Client) refreshIngressRoutesLocked(ctx context.Context, spec StaticRouteSpec) (int, error) {
	wrote := 0
	for i, route := range c.StaticIngressRoutes(spec) {
		id := route["@id"].(string)
		ok, err := c.refreshRouteLocked(ctx, id, func(cur []byte) any {
			s := spec
			s.L4Route = usesL4Route(cur)
			return c.StaticIngressRoutes(s)[i]
		})
		if err != nil {
			return wrote, err
		}
		if ok {
			wrote++
		}
	}
	return wrote, nil
}

// refreshRouteLocked reads route id and, when Caddy holds it and it is not
// what want(the route Caddy holds) is, PATCHes it to that. It never
// inserts a route.
func (c *Client) refreshRouteLocked(ctx context.Context, id string, want func(cur []byte) any) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/id/"+id, nil)
	if err != nil {
		return false, err
	}
	resp, err := c.do(req)
	if err != nil {
		return false, fmt.Errorf("get static route %s: %w", id, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode >= 400 {
		return false, fmt.Errorf("get static route %s failed: %d", id, resp.StatusCode)
	}
	cur, err := io.ReadAll(resp.Body)
	if err != nil {
		return false, fmt.Errorf("read static route %s: %w", id, err)
	}
	body, err := json.Marshal(want(cur))
	if err != nil {
		return false, fmt.Errorf("marshal static route %s: %w", id, err)
	}
	if sameJSON(cur, body) {
		return false, nil
	}
	status, err := c.sendJSON(ctx, http.MethodPatch, c.baseURL+"/id/"+id, body)
	if err != nil {
		return false, err
	}
	if status == http.StatusNotFound {
		return false, nil // removed in between: nothing left to fix
	}
	if status >= 400 {
		return false, fmt.Errorf("refresh static route %s failed: %d", id, status)
	}
	return true, nil
}

// usesL4Route reports whether a tls-mux route hands the connection to the
// plugin's layer4 handler.
func usesL4Route(route []byte) bool {
	var r struct {
		Handle []struct {
			Handler string `json:"handler"`
		} `json:"handle"`
	}
	if json.Unmarshal(route, &r) != nil {
		return false
	}
	for _, h := range r.Handle {
		if h.Handler == routeUpstreamSource {
			return true
		}
	}
	return false
}

// usesRouteUpstream reports whether a route's dynamic upstreams use the
// plugin's source (routeUpstreamSource), anywhere in its handlers.
func usesRouteUpstream(route []byte) bool {
	var v any
	if json.Unmarshal(route, &v) != nil {
		return false
	}
	var walk func(any) bool
	walk = func(v any) bool {
		switch x := v.(type) {
		case map[string]any:
			if du, ok := x["dynamic_upstreams"].(map[string]any); ok && du["source"] == routeUpstreamSource {
				return true
			}
			for _, e := range x {
				if walk(e) {
					return true
				}
			}
		case []any:
			for _, e := range x {
				if walk(e) {
					return true
				}
			}
		}
		return false
	}
	return walk(v)
}

// sameJSON reports whether a and b hold the same JSON value, whatever the
// key order. Anything that does not parse counts as different.
func sameJSON(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

// adminNotListening reports a dial that found no admin API at all: nothing
// accepts on its port.
func adminNotListening(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}
