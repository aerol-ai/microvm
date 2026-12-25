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
	err := c.withAdminLock(ctx, func(ctx context.Context) error {
		for attempt := 1; ; attempt++ {
			var err error
			wrote, err = c.refreshSandboxRouteLocked(ctx, spec)
			switch {
			case err == nil:
				return nil
			case adminNotListening(err):
				wrote = false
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
	return wrote, err
}

// refreshSandboxRouteLocked compares the owner route Caddy holds with the
// one commit would write, in the same lookup form. Commit picks the form
// from the Caddy binary (HasRouteUpstream); here the route Caddy already
// loaded says it: a route on the plugin's source loaded, so this Caddy has
// the plugin. A route on the stock source is compared in the stock form,
// which every Caddy runs; commit moves it to the plugin's when it can.
// Comparing in the other form would rewrite a current route on every boot.
func (c *Client) refreshSandboxRouteLocked(ctx context.Context, spec StaticRouteSpec) (bool, error) {
	id := StaticSandboxRouteID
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
	spec.RouteUpstream = usesRouteUpstream(cur)
	want, err := json.Marshal(c.StaticSandboxRoute(spec))
	if err != nil {
		return false, fmt.Errorf("marshal static route %s: %w", id, err)
	}
	if sameJSON(cur, want) {
		return false, nil
	}
	status, err := c.sendJSON(ctx, http.MethodPatch, c.baseURL+"/id/"+id, want)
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
